use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keygraft::error::ErrorCode;
use keygraft::jcs::{is_canonical, parse_strict, serialize};
use keygraft::keys::{Commitment, PublicKey, RootDid, SignatureBytes};
use keygraft::registry::{decode_varint, encode_varint, Algorithm};

const ED_KEY: &str = "u7QEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ED_DID: &str = "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP";
const COMMITMENT: &str = "uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn err_code<T>(result: Result<T, keygraft::Error>) -> ErrorCode {
    result.err().expect("expected error").code()
}

fn multibase(bytes: &[u8]) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

#[test]
fn varint_roundtrip_and_registry_prefixes() {
    assert_eq!(encode_varint(0xed), vec![0xed, 0x01]);
    assert_eq!(encode_varint(0x1210), vec![0x90, 0x24]);
    assert_eq!(encode_varint(0x1211), vec![0x91, 0x24]);
    assert_eq!(encode_varint(0x1212), vec![0x92, 0x24]);
    for code in [0xed, 0x1210, 0x1211, 0x1212] {
        let encoded = encode_varint(code);
        assert_eq!(decode_varint(&encoded).unwrap(), (code, encoded.len()));
    }
}

#[test]
fn nonminimal_varint_is_rejected() {
    assert_eq!(
        decode_varint(&[0x80, 0x00]).unwrap_err().code(),
        ErrorCode::BadEncoding
    );
}

#[test]
fn ed25519_key_parses_with_exact_length() {
    let key = PublicKey::parse(ED_KEY).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Ed25519);
    assert_eq!(key.bytes().len(), 32);
    assert_eq!(key.multibase(), ED_KEY);
}

#[test]
fn unknown_and_wrong_length_keys_fail_closed() {
    let unknown = multibase(&[&[0x01], &[0u8; 32][..]].concat());
    assert_eq!(
        PublicKey::parse(&unknown).unwrap_err().code(),
        ErrorCode::UnknownAlgorithm
    );

    let short = multibase(&[&[0xed, 0x01], &[0u8; 31][..]].concat());
    assert_eq!(
        PublicKey::parse(&short).unwrap_err().code(),
        ErrorCode::BadLength
    );
}

#[test]
fn ml_dsa_65_key_uses_per_algorithm_cap_not_64_chars() {
    let key = multibase(&[&[0x91, 0x24], &[0u8; 1952][..]].concat());
    assert_eq!(key.len(), 2607);
    let parsed = PublicKey::parse(&key).unwrap();
    assert_eq!(parsed.algorithm(), Algorithm::MlDsa65);
    assert_eq!(parsed.bytes().len(), 1952);

    let too_long = format!("u{}", "A".repeat(3461));
    assert_eq!(
        PublicKey::parse(&too_long).unwrap_err().code(),
        ErrorCode::BadLength
    );
}

#[test]
fn signature_length_is_exact() {
    let sig = URL_SAFE_NO_PAD.encode([0u8; 64]);
    let parsed = SignatureBytes::parse(Algorithm::Ed25519, &sig).unwrap();
    assert_eq!(parsed.bytes().len(), 64);
    assert_eq!(
        SignatureBytes::parse(Algorithm::Ed25519, &sig[..sig.len() - 1])
            .unwrap_err()
            .code(),
        ErrorCode::BadLength
    );
    let padded = format!("{sig}AA");
    assert_eq!(
        SignatureBytes::parse(Algorithm::Ed25519, &padded)
            .unwrap_err()
            .code(),
        ErrorCode::BadLength
    );
}

#[test]
fn root_did_decodes_ed25519_key() {
    let did = RootDid::parse(ED_DID).unwrap();
    assert_eq!(did.key().bytes(), &[0u8; 32]);
    assert_eq!(
        RootDid::parse("did:key:not-base58").unwrap_err().code(),
        ErrorCode::BadDid
    );
    assert_eq!(
        RootDid::parse("did:example:zabc").unwrap_err().code(),
        ErrorCode::BadDid
    );
}

#[test]
fn commitment_requires_sha256_multihash() {
    let commitment = Commitment::parse(COMMITMENT).unwrap();
    assert_eq!(commitment.multihash().len(), 34);
    let wrong_hash = multibase(&[&[0x13, 0x20], &[0u8; 32][..]].concat());
    assert_eq!(
        Commitment::parse(&wrong_hash).unwrap_err().code(),
        ErrorCode::BadCommitment
    );
    let wrong_len = multibase(&[&[0x12, 0x1f], &[0u8; 31][..]].concat());
    assert_eq!(
        Commitment::parse(&wrong_len).unwrap_err().code(),
        ErrorCode::BadCommitment
    );
}

#[test]
fn jcs_sorts_object_keys_and_preserves_arrays() {
    let parsed = parse_strict(br#"{"b":1,"a":[true,null,"x"]}"#).unwrap();
    assert_eq!(serialize(&parsed), br#"{"a":[true,null,"x"],"b":1}"#);
    assert!(!is_canonical(br#"{"b":1,"a":[true,null,"x"]}"#, &parsed));
    let canonical = parse_strict(br#"{"a":[true,null,"x"],"b":1}"#).unwrap();
    assert!(is_canonical(br#"{"a":[true,null,"x"],"b":1}"#, &canonical));
}

#[test]
fn jcs_string_escapes_are_canonical() {
    let parsed = parse_strict(br#"{"s":"line\nfeed"}"#).unwrap();
    assert_eq!(serialize(&parsed), br#"{"s":"line\nfeed"}"#);
}

#[test]
fn strict_json_rejects_duplicate_keys_floats_negative_and_large_numbers() {
    for input in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"a":1.0}"#.as_slice(),
        br#"{"a":-1}"#.as_slice(),
        br#"{"a":9007199254740992}"#.as_slice(),
    ] {
        assert_eq!(
            parse_strict(input).unwrap_err().code(),
            ErrorCode::BadEncoding
        );
    }
}

#[test]
fn strict_json_rejects_trailing_data_and_deep_nesting() {
    assert_eq!(
        parse_strict(br#"{"a":1} {"b":2}"#).unwrap_err().code(),
        ErrorCode::BadEncoding
    );
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    assert_eq!(
        parse_strict(deep.as_bytes()).unwrap_err().code(),
        ErrorCode::BadEncoding
    );
}

#[test]
fn rfc8785_style_key_ordering_uses_string_sort() {
    let parsed = parse_strict(br#"{"10":"x","2":"y","1":"z"}"#).unwrap();
    assert_eq!(serialize(&parsed), br#"{"1":"z","10":"x","2":"y"}"#);
}

#[test]
fn err_code_helper_compiles_against_public_error_type() {
    assert_eq!(err_code(parse_strict(b"not json")), ErrorCode::BadEncoding);
}
