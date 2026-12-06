//! Bounded length-prefixed IPC framing protocol shared by `nixi-agent` across macOS
//! `Virtualization.framework` `vsock`, Windows WSL2 `wslrelay`/pipe, and Windows WHPX Named Pipe
//! (`specs/05` §4, `specs/06` §2–§3).

use std::io::{Read, Write};

use crate::error::{NixiError, Result};

/// Maximum single IPC frame payload size (16 MiB, `specs/05` §4).
pub const MAX_AGENT_FRAME_BYTES: usize = 16 * 1024 * 1024;

const TAG_AUTH_TOKEN: u8 = 1;
const TAG_AUTH_OK: u8 = 2;
const TAG_EXEC_REQUEST: u8 = 3;
const TAG_STDIN: u8 = 4;
const TAG_STDIN_EOF: u8 = 5;
const TAG_STDOUT: u8 = 6;
const TAG_STDERR: u8 = 7;
const TAG_WINDOW_RESIZE: u8 = 8;
const TAG_SIGNAL: u8 = 9;
const TAG_EXIT_CODE: u8 = 10;
const TAG_PING: u8 = 11;
const TAG_PONG: u8 = 12;
const TAG_ERROR: u8 = 13;

/// Command execution request sent from host `nixi` to guest `nixi-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentExecRequest {
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub is_tty: bool,
    pub cols: u16,
    pub rows: u16,
}

/// Framed message exchanged between host `nixi` and guest `nixi-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentFrame {
    AuthToken([u8; 32]),
    AuthOk,
    ExecRequest(AgentExecRequest),
    Stdin(Vec<u8>),
    StdinEof,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    WindowResize { cols: u16, rows: u16 },
    Signal(i32),
    ExitCode(u8),
    Ping,
    Pong,
    Error(String),
}

/// Encodes and writes a single length-prefixed [`AgentFrame`] (`u32 LE len` + `u8 tag` + body).
pub fn write_frame<W: Write>(writer: &mut W, frame: &AgentFrame) -> Result<()> {
    let mut payload = Vec::new();
    match frame {
        AgentFrame::AuthToken(tok) => {
            payload.push(TAG_AUTH_TOKEN);
            payload.extend_from_slice(tok);
        }
        AgentFrame::AuthOk => payload.push(TAG_AUTH_OK),
        AgentFrame::ExecRequest(req) => {
            payload.push(TAG_EXEC_REQUEST);
            encode_u32(&mut payload, req.argv.len())?;
            for a in &req.argv {
                encode_str(&mut payload, a)?;
            }
            encode_str(&mut payload, &req.cwd)?;
            encode_u32(&mut payload, req.env.len())?;
            for (k, v) in &req.env {
                encode_str(&mut payload, k)?;
                encode_str(&mut payload, v)?;
            }
            payload.push(u8::from(req.is_tty));
            payload.extend_from_slice(&req.cols.to_le_bytes());
            payload.extend_from_slice(&req.rows.to_le_bytes());
        }
        AgentFrame::Stdin(data) => {
            payload.push(TAG_STDIN);
            payload.extend_from_slice(data);
        }
        AgentFrame::StdinEof => payload.push(TAG_STDIN_EOF),
        AgentFrame::Stdout(data) => {
            payload.push(TAG_STDOUT);
            payload.extend_from_slice(data);
        }
        AgentFrame::Stderr(data) => {
            payload.push(TAG_STDERR);
            payload.extend_from_slice(data);
        }
        AgentFrame::WindowResize { cols, rows } => {
            payload.push(TAG_WINDOW_RESIZE);
            payload.extend_from_slice(&cols.to_le_bytes());
            payload.extend_from_slice(&rows.to_le_bytes());
        }
        AgentFrame::Signal(sig) => {
            payload.push(TAG_SIGNAL);
            payload.extend_from_slice(&sig.to_le_bytes());
        }
        AgentFrame::ExitCode(code) => {
            payload.push(TAG_EXIT_CODE);
            payload.push(*code);
        }
        AgentFrame::Ping => payload.push(TAG_PING),
        AgentFrame::Pong => payload.push(TAG_PONG),
        AgentFrame::Error(msg) => {
            payload.push(TAG_ERROR);
            payload.extend_from_slice(msg.as_bytes());
        }
    }

    if payload.len() > MAX_AGENT_FRAME_BYTES {
        return Err(NixiError::general(format!(
            "agent frame exceeds 16 MiB ceiling ({} bytes)",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| NixiError::general("agent frame length overflow"))?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| NixiError::general(format!("agent frame header write failed: {e}")))?;
    writer
        .write_all(&payload)
        .map_err(|e| NixiError::general(format!("agent frame payload write failed: {e}")))?;
    writer
        .flush()
        .map_err(|e| NixiError::general(format!("agent frame flush failed: {e}")))
}

/// Reads and decodes a single bounded [`AgentFrame`]. Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<AgentFrame>> {
    let mut hdr = [0u8; 4];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NixiError::general(format!("agent frame read failed: {e}"))),
    }

    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_AGENT_FRAME_BYTES {
        return Err(NixiError::security(format!(
            "invalid agent frame size: {len} bytes"
        )));
    }

    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| NixiError::general(format!("agent frame body read failed: {e}")))?;

    let tag = buf[0];
    let body = &buf[1..];
    match tag {
        TAG_AUTH_TOKEN => {
            if body.len() != 32 {
                return Err(NixiError::security("invalid AuthToken frame length"));
            }
            let mut tok = [0u8; 32];
            tok.copy_from_slice(body);
            Ok(Some(AgentFrame::AuthToken(tok)))
        }
        TAG_AUTH_OK => Ok(Some(AgentFrame::AuthOk)),
        TAG_EXEC_REQUEST => {
            let mut cur = body;
            let argc = decode_u32(&mut cur)? as usize;
            let mut argv = Vec::with_capacity(argc.min(4096));
            for _ in 0..argc {
                argv.push(decode_str(&mut cur)?);
            }
            let cwd = decode_str(&mut cur)?;
            let envc = decode_u32(&mut cur)? as usize;
            let mut env = Vec::with_capacity(envc.min(4096));
            for _ in 0..envc {
                let k = decode_str(&mut cur)?;
                let v = decode_str(&mut cur)?;
                env.push((k, v));
            }
            if cur.len() != 5 {
                return Err(NixiError::security("malformed ExecRequest TTY trailer"));
            }
            let is_tty = cur[0] != 0;
            let cols = u16::from_le_bytes([cur[1], cur[2]]);
            let rows = u16::from_le_bytes([cur[3], cur[4]]);
            Ok(Some(AgentFrame::ExecRequest(AgentExecRequest {
                argv,
                cwd,
                env,
                is_tty,
                cols,
                rows,
            })))
        }
        TAG_STDIN => Ok(Some(AgentFrame::Stdin(body.to_vec()))),
        TAG_STDIN_EOF => Ok(Some(AgentFrame::StdinEof)),
        TAG_STDOUT => Ok(Some(AgentFrame::Stdout(body.to_vec()))),
        TAG_STDERR => Ok(Some(AgentFrame::Stderr(body.to_vec()))),
        TAG_WINDOW_RESIZE => {
            if body.len() != 4 {
                return Err(NixiError::security("malformed WindowResize frame"));
            }
            let cols = u16::from_le_bytes([body[0], body[1]]);
            let rows = u16::from_le_bytes([body[2], body[3]]);
            Ok(Some(AgentFrame::WindowResize { cols, rows }))
        }
        TAG_SIGNAL => {
            if body.len() != 4 {
                return Err(NixiError::security("malformed Signal frame"));
            }
            let sig = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            Ok(Some(AgentFrame::Signal(sig)))
        }
        TAG_EXIT_CODE => {
            if body.len() != 1 {
                return Err(NixiError::security("malformed ExitCode frame"));
            }
            Ok(Some(AgentFrame::ExitCode(body[0])))
        }
        TAG_PING => Ok(Some(AgentFrame::Ping)),
        TAG_PONG => Ok(Some(AgentFrame::Pong)),
        TAG_ERROR => Ok(Some(AgentFrame::Error(
            String::from_utf8_lossy(body).into_owned(),
        ))),
        other => Err(NixiError::security(format!(
            "unknown agent frame tag {other}"
        ))),
    }
}

fn encode_u32(out: &mut Vec<u8>, n: usize) -> Result<()> {
    let v = u32::try_from(n).map_err(|_| NixiError::general("frame count overflow"))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn encode_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    encode_u32(out, s.len())?;
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn decode_u32(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        return Err(NixiError::security("truncated u32 in agent frame"));
    }
    let val = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(val)
}

fn decode_str(cur: &mut &[u8]) -> Result<String> {
    let len = decode_u32(cur)? as usize;
    if cur.len() < len {
        return Err(NixiError::security("truncated string in agent frame"));
    }
    let s = std::str::from_utf8(&cur[..len])
        .map_err(|_| NixiError::security("non-UTF-8 string in agent frame"))?
        .to_string();
    *cur = &cur[len..];
    Ok(s)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn round_trips_all_agent_frames_and_rejects_oversized() {
        let frames = vec![
            AgentFrame::AuthToken([0x5au8; 32]),
            AgentFrame::AuthOk,
            AgentFrame::ExecRequest(AgentExecRequest {
                argv: vec!["nix".to_string(), "--version".to_string()],
                cwd: "/home/alice/repo".to_string(),
                env: vec![("TERM".to_string(), "xterm-256color".to_string())],
                is_tty: true,
                cols: 120,
                rows: 40,
            }),
            AgentFrame::Stdin(b"input".to_vec()),
            AgentFrame::StdinEof,
            AgentFrame::Stdout(b"output".to_vec()),
            AgentFrame::Stderr(b"warn".to_vec()),
            AgentFrame::WindowResize { cols: 80, rows: 24 },
            AgentFrame::Signal(2),
            AgentFrame::ExitCode(0),
            AgentFrame::Ping,
            AgentFrame::Pong,
            AgentFrame::Error("boom".to_string()),
        ];

        let mut wire = Vec::new();
        for f in &frames {
            write_frame(&mut wire, f).unwrap();
        }

        let mut cur = Cursor::new(wire);
        for expected in &frames {
            let got = read_frame(&mut cur).unwrap().unwrap();
            assert_eq!(&got, expected);
        }
        assert!(read_frame(&mut cur).unwrap().is_none());

        // Oversized header (>16 MiB) must be rejected immediately.
        let bad_hdr = ((MAX_AGENT_FRAME_BYTES as u32) + 1).to_le_bytes();
        assert!(read_frame(&mut Cursor::new(bad_hdr)).is_err());
    }
}
