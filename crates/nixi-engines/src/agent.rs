//! Authenticated framed `nixi-agent` server & client shared across macOS `Virtualization.framework`
//! `vsock`, Windows WSL2 `wslrelay`, and Windows WHPX Named Pipe (`specs/05` §4, `06` §2–§3).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nixi_core::agent_proto::{AgentExecRequest, AgentFrame, read_frame, write_frame};
use nixi_core::error::{NixiError, Result};
use nixi_platform::process::exit_status_to_u8;
use nixi_store::narinfo::constant_time_eq;

/// Idle duration before a micro-VM coordinator pauses guest vCPUs (`specs/05` §4, `06` §3).
pub const AGENT_IDLE_PAUSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Extended idle duration before shutting down the micro-VM completely.
pub const AGENT_IDLE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Result of executing a command through [`AgentClient::exec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentExecOutput {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

struct AgentState {
    token: [u8; 32],
    shutdown: AtomicBool,
    active_streams: AtomicUsize,
    last_activity: Mutex<Instant>,
}

/// Running authenticated `nixi-agent` TCP loopback listener with RAII shutdown.
pub struct AgentServer {
    addr: SocketAddr,
    state: Arc<AgentState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl AgentServer {
    /// Starts an authenticated `nixi-agent` bound to `bind_addr` (e.g. `127.0.0.1:0`).
    pub fn start(bind_addr: &str, token: [u8; 32]) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            NixiError::general(format!("failed to bind nixi-agent on '{bind_addr}': {e}"))
        })?;
        let addr = listener
            .local_addr()
            .map_err(|e| NixiError::general(format!("failed to query nixi-agent addr: {e}")))?;

        let state = Arc::new(AgentState {
            token,
            shutdown: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            last_activity: Mutex::new(Instant::now()),
        });

        let bg = Arc::clone(&state);
        let accept_thread = thread::Builder::new()
            .name("nixi-agent-accept".to_string())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                for incoming in listener.incoming() {
                    if bg.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    workers.retain(|h| !h.is_finished());
                    let st = Arc::clone(&bg);
                    if let Ok(h) = thread::Builder::new()
                        .name("nixi-agent-worker".to_string())
                        .spawn(move || handle_agent_client(stream, &st))
                    {
                        workers.push(h);
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })
            .map_err(|e| NixiError::general(format!("failed to spawn nixi-agent thread: {e}")))?;

        Ok(Self {
            addr,
            state,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the bound loopback socket address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the number of currently active client streams.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.state.active_streams.load(Ordering::Acquire)
    }

    /// Returns elapsed idle duration since the last completed request.
    #[must_use]
    pub fn idle_duration(&self) -> Duration {
        self.state
            .last_activity
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or(Duration::ZERO)
    }

    /// Shuts down the agent server cleanly.
    pub fn shutdown(&mut self) {
        if self.state.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AgentServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_agent_client(mut stream: TcpStream, state: &AgentState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    // 1. Mandatory 256-bit constant-time token authentication before any command frame.
    let Ok(Some(AgentFrame::AuthToken(provided))) = read_frame(&mut stream) else {
        return;
    };
    if !constant_time_eq(&provided, &state.token) {
        let _ = write_frame(
            &mut stream,
            &AgentFrame::Error("authentication failed".to_string()),
        );
        return;
    }
    if write_frame(&mut stream, &AgentFrame::AuthOk).is_err() {
        return;
    }

    state.active_streams.fetch_add(1, Ordering::AcqRel);
    touch_activity(state);

    while let Ok(Some(frame)) = read_frame(&mut stream) {
        touch_activity(state);
        match frame {
            AgentFrame::Ping => {
                if write_frame(&mut stream, &AgentFrame::Pong).is_err() {
                    break;
                }
            }
            AgentFrame::ExecRequest(req) => {
                run_exec_request(&mut stream, req);
                break;
            }
            _ => break,
        }
    }

    state.active_streams.fetch_sub(1, Ordering::AcqRel);
    touch_activity(state);
}

fn run_exec_request(stream: &mut TcpStream, req: AgentExecRequest) {
    let Some(program) = req.argv.first() else {
        let _ = write_frame(stream, &AgentFrame::Error("empty argv".to_string()));
        return;
    };

    let mut cmd = Command::new(program);
    cmd.args(&req.argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !req.cwd.is_empty() {
        cmd.current_dir(&req.cwd);
    }
    if !req.env.is_empty() {
        cmd.env_clear();
        for (k, v) in &req.env {
            cmd.env(k, v);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = write_frame(
                stream,
                &AgentFrame::Error(format!("failed to spawn '{program}': {e}")),
            );
            return;
        }
    };

    // Drain incoming Stdin frames until StdinEof.
    if let Some(mut child_stdin) = child.stdin.take() {
        loop {
            match read_frame(stream) {
                Ok(Some(AgentFrame::Stdin(data))) => {
                    let _ = child_stdin.write_all(&data);
                }
                Ok(Some(AgentFrame::StdinEof)) | Ok(None) | Err(_) => break,
                _ => {}
            }
        }
    }

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let t_out = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let t_err = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let code = match child.wait() {
        Ok(st) => exit_status_to_u8(st),
        Err(_) => 1,
    };

    if let Ok(b) = t_out.join() {
        out_buf = b;
    }
    if let Ok(b) = t_err.join() {
        err_buf = b;
    }

    if !out_buf.is_empty() {
        let _ = write_frame(stream, &AgentFrame::Stdout(out_buf));
    }
    if !err_buf.is_empty() {
        let _ = write_frame(stream, &AgentFrame::Stderr(err_buf));
    }
    let _ = write_frame(stream, &AgentFrame::ExitCode(code));
}

fn touch_activity(state: &AgentState) {
    if let Ok(mut guard) = state.last_activity.lock() {
        *guard = Instant::now();
    }
}

/// Host-side client for communicating with a running [`AgentServer`].
pub struct AgentClient;

impl AgentClient {
    /// Connects to `addr`, authenticates with `token`, executes `req`, and returns captured output.
    pub fn exec(
        addr: SocketAddr,
        token: [u8; 32],
        req: AgentExecRequest,
        stdin_data: &[u8],
    ) -> Result<AgentExecOutput> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| NixiError::general(format!("failed to connect to nixi-agent: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        write_frame(&mut stream, &AgentFrame::AuthToken(token))?;
        match read_frame(&mut stream)? {
            Some(AgentFrame::AuthOk) => {}
            Some(AgentFrame::Error(msg)) => return Err(NixiError::security(msg)),
            _ => {
                return Err(NixiError::security(
                    "nixi-agent rejected authentication handshake",
                ));
            }
        }

        write_frame(&mut stream, &AgentFrame::ExecRequest(req))?;
        if !stdin_data.is_empty() {
            write_frame(&mut stream, &AgentFrame::Stdin(stdin_data.to_vec()))?;
        }
        write_frame(&mut stream, &AgentFrame::StdinEof)?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            match read_frame(&mut stream)? {
                Some(AgentFrame::Stdout(d)) => stdout.extend_from_slice(&d),
                Some(AgentFrame::Stderr(d)) => stderr.extend_from_slice(&d),
                Some(AgentFrame::ExitCode(code)) => {
                    return Ok(AgentExecOutput {
                        exit_code: code,
                        stdout,
                        stderr,
                    });
                }
                Some(AgentFrame::Error(msg)) => return Err(NixiError::general(msg)),
                None => {
                    return Err(NixiError::general(
                        "nixi-agent closed connection before ExitCode",
                    ));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_executes_command_and_rejects_wrong_token() {
        let token = [0x42u8; 32];
        let server = AgentServer::start("127.0.0.1:0", token).unwrap();

        // Wrong token must fail with security error (exit 4).
        let bad = AgentClient::exec(
            server.addr(),
            [0x00u8; 32],
            AgentExecRequest {
                argv: vec!["/bin/echo".to_string(), "hi".to_string()],
                cwd: String::new(),
                env: Vec::new(),
                is_tty: false,
                cols: 80,
                rows: 24,
            },
            b"",
        )
        .unwrap_err();
        assert_eq!(bad.exit_code(), nixi_core::exit_code::SECURITY);

        // Valid token executes command and relays stdin/stdout/exit code.
        let out = AgentClient::exec(
            server.addr(),
            token,
            AgentExecRequest {
                argv: vec!["/bin/cat".to_string()],
                cwd: String::new(),
                env: Vec::new(),
                is_tty: false,
                cols: 80,
                rows: 24,
            },
            b"hello-via-agent\n",
        )
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"hello-via-agent\n");
        assert_eq!(server.active_streams(), 0);
    }
}
