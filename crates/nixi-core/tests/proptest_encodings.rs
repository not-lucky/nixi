use nixi_core::nixbase32::{
    base64_decode, base64_encode, decode_nixbase32, encode_nixbase32, hex_decode, hex_encode,
    percent_encode_query_value,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn nixbase32_round_trips_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..=128)) {
        let encoded = encode_nixbase32(&data);
        prop_assert_eq!(decode_nixbase32(&encoded), Some(data));
    }

    #[test]
    fn hex_round_trips_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..=128)) {
        let encoded = hex_encode(&data);
        prop_assert_eq!(hex_decode(&encoded), Some(data));
    }

    #[test]
    fn base64_round_trips_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..=128)) {
        let encoded = base64_encode(&data);
        prop_assert_eq!(base64_decode(&encoded), Some(data));
    }

    #[test]
    fn percent_encode_only_emits_safe_ascii(data in prop::collection::vec(any::<u8>(), 0..=128)) {
        let encoded = percent_encode_query_value(&data);
        for b in encoded.bytes() {
            prop_assert!(
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b'%'),
                "unexpected byte {b:#x} in percent-encoded output"
            );
        }
    }
}
