//! Unit tests of mfa.rs: the Java tests of org/mfa that need no database (TotpTest, BackupCodesTest, CborTest,
//! CoseKeyTest, AuthenticatorDataTest, ClientDataTest, CeremonyVerifierTest, KeyKindTest, ClientPlatformTest,
//! OtpAuthUriTest, QrSvgTest) and WebAuthnConformanceTest: the W3C vectors and a real iPhone registration.
//! What needs an organization is in tests/mfa.rs.

#[path = "../tests/common/authenticator.rs"]
mod authenticator;

use authenticator::{Algorithm, C, TestAuthenticator, b64, ec2, rsa, sha256, unb64};
use serde_json::json;

use super::*;

const ORIGIN: &str = "https://acme.example";
const RP_ID: &str = "acme.example";
const PARTY: Party<'static> = Party {
    origin: ORIGIN,
    rp_id: RP_ID,
};
const USER_HANDLE: &[u8] = b"user-handle";

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn refusal_of<T: std::fmt::Debug>(result: Result<T, Refused>) -> Refusal {
    result.expect_err("should be refused").refusal
}

// ---- TOTP -------------------------------------------------------------------------------------------------------

#[test]
fn should_match_the_hotp_vectors_from_rfc_4226() {
    // given
    let secret = b"12345678901234567890";
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
    ];
    // when
    let codes: Vec<String> = (0..10).map(|counter| totp_code(secret, counter, 6).unwrap()).collect();
    // then
    assert_eq!(codes, expected);
}

#[test]
fn should_match_the_sha1_totp_vectors_from_rfc_6238() {
    // given
    let secret = b"12345678901234567890";
    let vectors = [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];
    for (seconds, expected) in vectors {
        // when
        let step = totp_step_at(Ts::from_epoch_second(seconds).unwrap());
        // then
        assert_eq!(totp_code(secret, step, 8).unwrap(), expected, "at {seconds}");
    }
}

#[test]
fn should_keep_the_leading_zero_and_refuse_unreasonable_digits() {
    // given the RFC 6238 vector that starts with a zero
    let secret = b"12345678901234567890";
    // when
    let code = totp_code(secret, 1_111_111_109 / 30, 8).unwrap();
    // then
    assert!(code.starts_with('0'));
    assert!(totp_code(secret, 1, 0).is_err());
    assert!(totp_code(secret, 1, 9).is_err());
}

#[test]
fn should_count_thirty_second_steps() {
    // given / when / then
    assert_eq!(totp_step_at(Ts::from_epoch_second(0).unwrap()), 0);
    assert_eq!(totp_step_at(Ts::from_epoch_second(29).unwrap()), 0);
    assert_eq!(totp_step_at(Ts::from_epoch_second(30).unwrap()), 1);
    assert_eq!(totp_step_at(Ts::from_epoch_second(59).unwrap()), 1);
}

#[test]
fn should_accept_a_code_one_step_either_side_of_now_and_no_further() {
    // given
    let secret = crypto::random_bytes::<20>();
    let now = 1_000;
    let code_at = |step: i64| totp_code(&secret, step, 6).unwrap();
    // when / then
    assert_eq!(matching_step(&secret, now, &code_at(now)).unwrap(), Some(now));
    assert_eq!(matching_step(&secret, now, &code_at(now - 1)).unwrap(), Some(now - 1));
    assert_eq!(matching_step(&secret, now, &code_at(now + 1)).unwrap(), Some(now + 1));
    let far = code_at(now + 2);
    let in_window = [now - 1, now, now + 1].iter().any(|step| code_at(*step) == far);
    assert!(in_window || matching_step(&secret, now, &far).unwrap().is_none());
}

#[test]
fn should_strip_spaces_and_dashes_from_a_typed_code() {
    // given / when / then
    assert_eq!(normalize_totp("123 456").as_deref(), Some("123456"));
    assert_eq!(normalize_totp(" 123-456\n").as_deref(), Some("123456"));
    assert_eq!(normalize_totp("012345").as_deref(), Some("012345"));
}

#[test]
fn should_reject_anything_that_is_not_six_ascii_digits() {
    // given: too short, too long, letters (a Crockford O must not become a zero), Devanagari and
    // Arabic-Indic digits, full-width digits
    for typed in [
        "",
        "12345",
        "1234567",
        "12345O",
        "abcdef",
        "१२३४५६",
        "٠١٢٣٤٥",
        "１２３４５６",
    ] {
        // when / then
        assert_eq!(normalize_totp(typed), None, "{typed}");
    }
}

#[test]
fn should_write_a_secret_in_base32_and_group_it_for_typing() {
    // given RFC 4648 vectors
    assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    assert_eq!(base32(b"fooba"), "MZXW6YTB");
    assert_eq!(base32(b"f"), "MY");
    // when
    let enrolment = TotpEnrolment {
        device_id: 7,
        base32_secret: base32(b"12345678901234567890"),
    };
    // then
    assert_eq!(enrolment.base32_secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(enrolment.grouped(), "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ");
    assert_eq!(format!("{enrolment:?}"), "TotpEnrolment[deviceId=7, secret redacted]");
}

#[test]
fn should_build_the_otpauth_uri_an_authenticator_scans() {
    // given / when
    let uri = otpauth_uri("Acme: Inc", " ada@acme.test ", "ABC").unwrap();
    // then a colon inside the issuer cannot split the label
    assert_eq!(
        uri,
        "otpauth://totp/Acme%3A%20Inc:ada%40acme.test?secret=ABC&issuer=Acme%3A%20Inc&algorithm=SHA1&digits=6&period=30"
    );
    assert!(otpauth_uri(" ", "ada", "ABC").is_err());
    assert!(otpauth_uri("Acme", "", "ABC").is_err());
    assert!(
        otpauth_uri(&"x".repeat(100), "ada", "ABC")
            .unwrap()
            .contains(&format!("/{}:", "x".repeat(64)))
    );
}

#[test]
fn should_draw_a_qr_code_from_the_module_grid_only() {
    // given
    let uri = otpauth_uri("Acme", "ada", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    // when
    let svg = qr_svg(&uri, 4).unwrap();
    // then
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 "));
    assert!(svg.contains("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\"M"));
    assert!(svg.ends_with("h1v1h-1z\"/></svg>"));
    assert!(!svg.contains("otpauth"));
    assert!(qr_svg(&uri, -1).is_err());
}

// ---- backup codes, names, refs ----------------------------------------------------------------------------------

#[test]
fn should_read_a_backup_code_back_whatever_way_it_was_typed() {
    // given / when / then
    assert_eq!(normalize_backup_code("9T915-K7397").as_deref(), Some("9T915K7397"));
    assert_eq!(normalize_backup_code(" 9t915 k7397 ").as_deref(), Some("9T915K7397"));
    assert_eq!(normalize_backup_code("OIL15-K7397").as_deref(), Some("01115K7397"));
    assert_eq!(normalize_backup_code("123456"), None);
    assert_eq!(normalize_backup_code("9T915-K73977"), None);
    assert_eq!(grouped_backup_code("9T915K7397"), "9T915-K7397");
}

#[test]
fn should_keep_a_factor_name_to_one_line_of_sixty() {
    // given / when / then
    assert_eq!(factor_name(None, "Passkey"), "Passkey");
    assert_eq!(factor_name(Some("  \t "), "Passkey"), "Passkey");
    assert_eq!(factor_name(Some("  My \n  key "), "Passkey"), "My key");
    assert_eq!(factor_name(Some(&"x".repeat(80)), "Passkey"), "x".repeat(60));
}

#[test]
fn should_parse_a_factor_named_in_a_form() {
    // given / when / then
    assert_eq!(FactorRef::parse("totp:12"), Some(FactorRef::Authenticator(12)));
    assert_eq!(FactorRef::parse("key:7"), Some(FactorRef::Key(7)));
    assert_eq!(FactorRef::Key(7).value(), "key:7");
    assert_eq!(FactorRef::Authenticator(12).value(), "totp:12");
    for bad in [
        "",
        "totp",
        "totp:",
        "totp:-1",
        "totp:1x",
        "sms:1",
        "key:1234567890123456789",
        "key:+1",
    ] {
        assert_eq!(FactorRef::parse(bad), None, "{bad}");
    }
}

#[test]
fn should_name_what_a_spend_was_for() {
    // given
    let code = || Spend::accepted(SecurityEventType::MfaSuccess, "App", Amr::PasswordAndOtp);
    let backup = || Spend::accepted(SecurityEventType::BackupCodeUsed, "backup code", Amr::PasswordAndOtp);
    // when / then
    assert_eq!(code().during(Purpose::SignIn).event, SecurityEventType::MfaSuccess);
    assert_eq!(
        code().during(Purpose::PasswordReset).event,
        SecurityEventType::ResetCodeAccepted
    );
    assert_eq!(
        backup().during(Purpose::PasswordReset).event,
        SecurityEventType::ResetBackupCodeUsed
    );
    assert_eq!(
        code().during(Purpose::DelegatedSignIn).event,
        SecurityEventType::DelegationCodeAccepted
    );
    assert_eq!(
        backup().during(Purpose::DelegatedSignIn).event,
        SecurityEventType::DelegationBackupCodeUsed
    );
    assert_eq!(
        Spend::refused("x").during(Purpose::PasswordReset).event,
        SecurityEventType::MfaFailure
    );
}

#[test]
fn should_block_at_ten_failures() {
    // given / when / then
    assert_eq!(failure_budget(9), Ok(()));
    assert_eq!(failure_budget(10), Err(Outcome::Blocked));
    assert_eq!(failure_budget::RULES, ["fewer_than_ten_failures_in_an_hour"]);
}

#[test]
fn should_bind_a_challenge_to_who_asked_for_it() {
    // given
    let sign_in = Binding::sign_in("token");
    // when / then
    assert_eq!(sign_in.fingerprint(), crypto::token_hash("SIGN_IN:token"));
    assert_ne!(sign_in.fingerprint(), Binding::password_reset("token").fingerprint());
    assert_eq!(
        Binding::registration(7).fingerprint(),
        crypto::token_hash("REGISTRATION:7")
    );
    assert_eq!(
        Binding::delegated_sign_in(7).fingerprint(),
        crypto::token_hash("DELEGATED_SIGN_IN:7")
    );
    assert_eq!(format!("{sign_in:?}"), "Binding[SIGN_IN]");
    assert!(Binding::password_reset("t").is_password_reset());
}

#[test]
fn should_let_a_key_answer_win_over_a_code() {
    // given
    let binding = Binding::sign_in("t");
    // when / then
    assert!(Proof::of(Some("123456"), Some("{}"), binding.clone()).is_key_answer());
    assert!(!Proof::of(Some("123456"), Some("  "), binding.clone()).is_key_answer());
    assert!(!Proof::of(None, None, binding).is_key_answer());
}

// ---- CBOR -------------------------------------------------------------------------------------------------------

#[test]
fn should_read_every_kind_of_item_webauthn_sends() {
    // given
    let map = C::M(vec![
        (C::T("fmt"), C::T("none")),
        (C::I(1), C::I(2)),
        (C::I(-1), C::I(-300)),
        (C::T("bytes"), C::B(vec![0; 300])),
        (
            C::T("list"),
            C::A(vec![C::I(1), C::A(vec![C::Bool(true), C::Bool(false)])]),
        ),
        (C::T("nested"), C::M(vec![(C::I(3), C::I(-7))])),
    ]);
    // when
    let read = cbor_read_whole(&map.encode(), CBOR_MAX_DEPTH).unwrap();
    // then
    assert_eq!(read.named("fmt"), Some(&Cbor::Text("none".into())));
    assert_eq!(read.at(1), Some(&Cbor::Int(2)));
    assert_eq!(read.at(-1), Some(&Cbor::Int(-300)));
    assert_eq!(read.named("bytes"), Some(&Cbor::Bytes(vec![0; 300])));
    assert_eq!(
        read.named("list"),
        Some(&Cbor::Array(vec![
            Cbor::Int(1),
            Cbor::Array(vec![Cbor::Bool(true), Cbor::Bool(false)])
        ]))
    );
    assert_eq!(
        read.named("nested").and_then(|nested| nested.at(3)),
        Some(&Cbor::Int(-7))
    );
}

#[test]
fn should_say_where_an_item_ends_so_the_caller_can_read_what_follows() {
    // given
    let bytes = hex("a10102ff");
    // when
    let (item, end) = cbor_read(&bytes, 0).unwrap();
    // then
    assert_eq!(item, Cbor::Map(vec![(Cbor::Int(1), Cbor::Int(2))]));
    assert_eq!(end, 3);
}

#[test]
fn should_refuse_what_webauthn_never_sends() {
    // given
    let cases = [
        ("indefinite length byte string", "5f4100ff"),
        ("tag", "c06161"),
        ("half float", "f93c00"),
        ("null", "f6"),
        ("eight-byte length", "5b0000000000000001"),
        ("byte string longer than the input", "5a00010000"),
        ("array longer than the input", "9a00010000"),
        ("map key repeated", "a201010102"),
        ("map key that is a byte string", "a1410001"),
        ("nesting deeper than four", "818181818100"),
        ("text that is not UTF-8", "62c328"),
        ("nothing at all", ""),
    ];
    for (what, bytes) in cases {
        // when
        let read = cbor_read_whole(&hex(bytes), CBOR_MAX_DEPTH);
        // then
        assert_eq!(read.expect_err(what).refusal, Refusal::Malformed, "{what}");
    }
}

#[test]
fn should_read_deeper_nesting_only_where_the_caller_allows_it() {
    // given five nested arrays around 0
    let bytes = hex("818181818100");
    // when
    let read = cbor_read_whole(&bytes, 6).unwrap();
    // then
    let mut inner = &read;
    for _ in 0..5 {
        let Cbor::Array(items) = inner else {
            panic!("expected an array, got {inner:?}")
        };
        inner = &items[0];
    }
    assert_eq!(inner, &Cbor::Int(0));
}

#[test]
fn should_refuse_bytes_after_the_only_item() {
    // given
    let bytes = hex("0102");
    // when
    let refused = cbor_read_whole(&bytes, CBOR_MAX_DEPTH).unwrap_err();
    // then
    assert_eq!(refused.to_string(), "Malformed: CBOR item followed by 1 more bytes");
}

// ---- COSE keys --------------------------------------------------------------------------------------------------

const DATA: &[u8] = b"signed data";
/// The public key a YubiKey 5C made for an ES256 credential, as the attested credential data carries it.
const YUBIKEY_5C: &str = "a5010203262001215820de01e31c84ee01a143323a7b5a18dd14b1d77622fd7bb491682b31e315fde8ae\
    22582090bd05e9eaa380f3d02740b85d03fa29aa002261294000943af447f79952746d";

fn coordinates(key: &TestAuthenticator) -> (Vec<u8>, Vec<u8>) {
    let C::M(entries) = key.cose_key() else {
        panic!("not a map")
    };
    let bytes = |index: usize| match &entries[index].1 {
        C::B(bytes) => bytes.clone(),
        other => panic!("not bytes: {other:?}"),
    };
    (bytes(3), bytes(4))
}

#[test]
fn should_verify_a_signature_of_each_offered_algorithm() {
    for algorithm in [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256] {
        // given
        let key = TestAuthenticator::using(algorithm);
        // when
        let cose = CoseKey::parse(&key.cose_key().encode()).unwrap_or_else(|e| panic!("{algorithm:?}: {e}"));
        // then
        assert!(cose.verifies(DATA, &key.sign(DATA)), "{algorithm:?}");
        assert!(!cose.verifies(b"other", &key.sign(DATA)), "{algorithm:?}");
    }
}

#[test]
fn should_treat_a_mangled_signature_as_not_matching() {
    // given
    let key = TestAuthenticator::device_bound();
    let cose = CoseKey::parse(&key.cose_key().encode()).unwrap();
    // when
    let verified = cose.verifies(DATA, &[0x30, 0x01, 0x00]);
    // then
    assert!(!verified);
}

#[test]
fn should_read_a_real_yubikeys_key() {
    // given
    let cose = hex(YUBIKEY_5C);
    // when / then
    assert!(CoseKey::parse(&cose).is_ok());
}

#[test]
fn should_refuse_an_rsa_key_that_is_short_huge_or_has_a_bad_exponent() {
    // given
    let modulus = |bits: usize| {
        let mut bytes = vec![0xffu8; bits / 8];
        bytes[bits / 8 - 1] = 0x01;
        bytes
    };
    let f4 = [0x01, 0x00, 0x01];
    let cases = [
        ("1024 bits", rsa(&modulus(1024), &f4)),
        ("16400 bits", rsa(&modulus(16400), &f4)),
        ("exponent one", rsa(&modulus(2048), &[0x01])),
        ("even exponent", rsa(&modulus(2048), &[0x01, 0x00, 0x00])),
        ("exponent above the modulus", rsa(&modulus(2048), &vec![0xff; 257])),
    ];
    for (what, cose) in cases {
        // when / then
        assert_eq!(
            refusal_of(CoseKey::parse(&cose.encode()).map(|_| ())),
            Refusal::UnsupportedKey,
            "{what}"
        );
    }
    assert_eq!(
        rsa_key_rules::RULES,
        [
            "modulus_at_least_2048_bits",
            "modulus_at_most_8192_bits",
            "exponent_above_one",
            "exponent_is_odd",
            "exponent_at_most_33_bits"
        ]
    );
}

#[test]
fn should_refuse_an_ec_key_that_is_not_a_p256_point_for_es256() {
    // given
    let (x, y) = coordinates(&TestAuthenticator::device_bound());
    let mut off_curve = y.clone();
    off_curve[31] ^= 1;
    let mut without_x = ec2(&x, &y, -7, 1);
    if let C::M(entries) = &mut without_x {
        entries.remove(3);
    }
    let mut wrong_type = ec2(&x, &y, -7, 1);
    if let C::M(entries) = &mut wrong_type {
        entries[0].1 = C::I(1);
    }
    let parse = |cose: C| refusal_of(CoseKey::parse(&cose.encode()).map(|_| ()));
    // when / then: P-384 is curve 2; -35 is ES384
    assert_eq!(parse(ec2(&x, &y, -7, 2)), Refusal::UnsupportedKey);
    assert_eq!(parse(ec2(&x, &off_curve, -7, 1)), Refusal::UnsupportedKey);
    assert_eq!(parse(ec2(&x[..31], &y, -7, 1)), Refusal::UnsupportedKey);
    assert_eq!(parse(ec2(&x, &y, -35, 1)), Refusal::UnsupportedKey);
    assert_eq!(parse(wrong_type), Refusal::UnsupportedKey);
    assert_eq!(parse(without_x), Refusal::Malformed);
    assert_eq!(parse(C::A(vec![])), Refusal::Malformed);
}

#[test]
fn should_refuse_an_ed25519_key_of_the_wrong_length() {
    // given
    let cose = C::M(vec![
        (C::I(1), C::I(1)),
        (C::I(3), C::I(-8)),
        (C::I(-1), C::I(6)),
        (C::I(-2), C::B(vec![1; 31])),
    ]);
    // when / then
    assert_eq!(
        refusal_of(CoseKey::parse(&cose.encode()).map(|_| ())),
        Refusal::UnsupportedKey
    );
}

// ---- authenticator data -----------------------------------------------------------------------------------------

fn header(flags: u8, sign_count: u32) -> Vec<u8> {
    let mut bytes = sha256(RP_ID.as_bytes());
    bytes.push(flags);
    bytes.extend_from_slice(&sign_count.to_be_bytes());
    bytes
}

fn attested(flags: u8, credential_id: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut bytes = header(flags, 0);
    bytes.extend_from_slice(&[0; 16]);
    bytes.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    bytes.extend_from_slice(credential_id);
    bytes.extend_from_slice(rest);
    bytes
}

#[test]
fn should_read_the_header_of_an_assertion() {
    // given a counter above the signed int range
    let bytes = header(0x01 | 0x08 | 0x10, 0xffff_fff0);
    // when
    let data = parse_authenticator_data(&bytes).unwrap();
    // then
    assert_eq!(data.rp_id_hash.to_vec(), sha256(RP_ID.as_bytes()));
    assert_eq!(data.sign_count, 0xffff_fff0);
    assert!(data.user_present() && data.backup_eligible() && data.backed_up());
}

#[test]
fn should_skip_extensions_of_an_assertion_and_refuse_what_is_not_one() {
    // given
    let extensions = C::M(vec![(C::T("credProtect"), C::I(2))]).encode();
    let with = |flags: u8, tail: &[u8]| [&header(flags, 1)[..], tail].concat();
    // when / then
    assert!(parse_authenticator_data(&with(0x81, &extensions)).is_ok());
    assert_eq!(
        refusal_of(parse_authenticator_data(&with(0x81, &[]))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(parse_authenticator_data(&with(0x81, &C::I(1).encode()))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(parse_authenticator_data(&header(0x01, 1)[..36])),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(parse_authenticator_data(&with(0x41, &[]))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(parse_authenticator_data(&with(0x01, &[0]))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(parse_authenticator_data(&header(0x01 | 0x10, 1))),
        Refusal::BackupFlags
    );
    assert_eq!(
        authenticator_data_header::RULES,
        ["holds_the_37_byte_header", "backed_up_only_when_backup_eligible"]
    );
}

#[test]
fn should_cut_the_credential_and_its_key_out_of_a_registration() {
    // given
    let key = TestAuthenticator::device_bound().cose_key().encode();
    let extensions = C::M(vec![(C::T("credProtect"), C::I(2))]).encode();
    let longest = vec![7u8; 1023];
    // when
    let plain = parse_attested_data(&attested(0x41, b"credential", &key)).unwrap();
    let extended = parse_attested_data(&attested(0xc1, b"credential", &[&key[..], &extensions].concat()));
    // then
    assert_eq!(plain.credential_id, b"credential");
    assert_eq!(plain.public_key_cose, key);
    assert_eq!(extended.unwrap().public_key_cose, key);
    assert_eq!(
        parse_attested_data(&attested(0x41, &longest, &key))
            .unwrap()
            .credential_id,
        longest
    );
}

#[test]
fn should_refuse_a_registration_that_is_cut_short_or_carries_more() {
    // given
    let key = TestAuthenticator::device_bound().cose_key().encode();
    let mut runs_past = attested(0x41, b"credential", &[]);
    runs_past[54] = 0xff;
    let cases = [
        (
            "credential id longer than allowed",
            attested(0x41, &vec![7u8; 1024], &key),
        ),
        ("credential id running past the data", runs_past),
        (
            "cut inside the attested data",
            header(0x41, 0)[..37].iter().copied().chain([0; 10]).collect(),
        ),
        ("without a new credential", header(0x01, 0)),
        (
            "bytes after the new key",
            attested(0x41, b"credential", &[&key[..], &[0]].concat()),
        ),
        ("no key at all", attested(0x41, b"credential", &[])),
    ];
    for (what, bytes) in cases {
        // when / then
        assert_eq!(refusal_of(parse_attested_data(&bytes)), Refusal::Malformed, "{what}");
    }
}

// ---- client data ------------------------------------------------------------------------------------------------

#[test]
fn should_read_what_a_browser_writes() {
    // given a field a later spec adds, and a leading byte order mark
    let json = "\u{feff}{\"type\":\"webauthn.get\",\"challenge\":\"abc\",\"origin\":\"https://acme.example\",\
        \"crossOrigin\":false,\"other_keys_can_be_added_here\":\"do not compare clientDataJSON against a template\"}";
    // when
    let data = ClientData::parse(json.as_bytes()).unwrap();
    // then
    assert_eq!(data.kind, "webauthn.get");
    assert_eq!(data.challenge, "abc");
    assert_eq!(data.origin, "https://acme.example");
    assert!(!data.ran_in_frame());
}

#[test]
fn should_say_a_frame_ran_the_ceremony() {
    // given
    let base = r#""type":"webauthn.get","challenge":"abc","origin":"https://acme.example""#;
    // when
    let cross = ClientData::parse(format!("{{{base},\"crossOrigin\":true}}").as_bytes()).unwrap();
    let top = ClientData::parse(format!("{{{base},\"topOrigin\":\"https://evil.example\"}}").as_bytes()).unwrap();
    // then
    assert!(cross.ran_in_frame());
    assert!(top.ran_in_frame());
}

#[test]
fn should_refuse_client_data_that_is_not_what_a_browser_writes() {
    // given
    let base = r#""type":"webauthn.get","challenge":"abc","origin":"https://acme.example""#;
    let utf16: Vec<u8> = format!("{{{base}}}")
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not UTF-8", vec![b'{', 0xc3, 0x28, b'}']),
        ("UTF-16", utf16),
        ("something after the object", format!("{{{base}}} {{}}").into_bytes()),
        (
            "a repeated field",
            format!("{{{base},\"challenge\":\"other\"}}").into_bytes(),
        ),
        (
            "a repeated nested field",
            format!("{{{base},\"x\":{{\"a\":1,\"a\":2}}}}").into_bytes(),
        ),
        (
            "crossOrigin that is not a boolean",
            format!("{{{base},\"crossOrigin\":\"false\"}}").into_bytes(),
        ),
        (
            "topOrigin that is not text",
            format!("{{{base},\"topOrigin\":1}}").into_bytes(),
        ),
        (
            "a missing origin",
            br#"{"type":"webauthn.get","challenge":"abc"}"#.to_vec(),
        ),
        ("an array", b"[]".to_vec()),
        ("nothing", Vec::new()),
    ];
    for (what, bytes) in cases {
        // when / then
        assert_eq!(refusal_of(ClientData::parse(&bytes)), Refusal::Malformed, "{what}");
    }
}

// ---- the ceremony checks ----------------------------------------------------------------------------------------

fn registration_request() -> String {
    json!({"publicKey": {"rp": {"id": RP_ID}, "challenge": new_challenge()}}).to_string()
}

fn options_of(request_json: &str) -> CeremonyOptions {
    parse_options(request_json).unwrap()
}

fn register(key: &TestAuthenticator) -> VerifiedRegistration {
    let request = registration_request();
    verify_registration(PARTY, &key.register(&request, ORIGIN), &options_of(&request)).unwrap()
}

fn stored(registered: &VerifiedRegistration, rp_id: &str) -> SecurityKey {
    SecurityKey {
        id: 1,
        user_id: 1,
        kind: key_kind_of(registered),
        name: "Key".into(),
        rp_id: rp_id.into(),
        credential_id: registered.credential_id.clone(),
        public_key_cose: registered.public_key_cose.clone(),
        sign_count: registered.sign_count as i64,
        transports: registered.transports.clone(),
        backup_eligible: registered.backup_eligible,
        backup_state: registered.backed_up,
        created_at: Ts::from_epoch_second(0).unwrap(),
        last_used_at: None,
    }
}

/// A registered key, the stored options of a sign-in with it and its honest answer.
struct SignIn {
    authenticator: TestAuthenticator,
    key: SecurityKey,
    request: String,
    answer: String,
}

fn sign_in_with(authenticator: TestAuthenticator) -> SignIn {
    let key = stored(&register(&authenticator), RP_ID);
    let request = assertion_options(RP_ID, &[&key]);
    let answer = authenticator.assertion(&request, ORIGIN, 5);
    SignIn {
        authenticator,
        key,
        request,
        answer,
    }
}

impl SignIn {
    fn verify(&self, answer: &str) -> Result<VerifiedAssertion, Refused> {
        verify_assertion(
            PARTY,
            answer,
            &options_of(&self.request),
            (USER_HANDLE, std::slice::from_ref(&self.key)),
        )
    }
}

#[test]
fn should_add_a_key_and_sign_in_with_it_for_each_algorithm() {
    for algorithm in [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256] {
        // given
        let sign_in = sign_in_with(TestAuthenticator::using(algorithm));
        // when
        let verified = sign_in
            .verify(&sign_in.answer)
            .unwrap_or_else(|e| panic!("{algorithm:?}: {e}"));
        // then
        assert_eq!(verified.credential_id, sign_in.authenticator.credential_id);
        assert_eq!(verified.sign_count, 5);
        assert!(!verified.backed_up);
    }
}

#[test]
fn should_check_an_assertion_in_the_order_of_the_specification() {
    // given / when / then
    assert_eq!(
        credential_rules::RULES,
        [
            "credential_was_offered",
            "credential_is_the_accounts_on_this_address",
            "user_handle_is_the_accounts"
        ]
    );
    assert_eq!(
        client_data_rules::RULES,
        [
            "ceremony_type_matches",
            "answers_the_issued_challenge",
            "origin_is_the_orgs",
            "not_run_in_a_frame"
        ]
    );
    assert_eq!(
        authenticator_data_rules::RULES,
        ["rp_id_hash_is_this_hosts", "user_was_present"]
    );
    assert_eq!(
        assertion_proof_rules::RULES,
        ["backup_eligibility_unchanged", "signature_verifies"]
    );
    assert_eq!(
        new_credential_rules::RULES,
        ["authenticator_names_the_answered_credential"]
    );
    assert_eq!(signature_counter::RULES, ["counter_went_up_or_is_not_kept"]);
    assert_eq!(
        key_may_be_added::RULES,
        ["account_has_room_for_a_key", "key_is_new_to_the_org"]
    );
}

#[test]
fn should_accept_a_key_that_reports_extensions_unasked() {
    // given
    let sign_in = sign_in_with(TestAuthenticator::device_bound().reporting_extensions());
    // when / then
    assert!(sign_in.verify(&sign_in.answer).is_ok());
}

#[test]
fn should_keep_the_browsers_transports_sorted_and_unique_and_drop_malformed_ones() {
    // given
    let reported: Vec<String> = ["usb", "nfc", "usb", "USB", "", "smart-card", "a b", &"x".repeat(33)]
        .iter()
        .map(|t| t.to_string())
        .collect();
    let many: Vec<String> = (0..12).map(|i| format!("t{i:02}")).collect();
    // when / then
    assert_eq!(stored_transports(&reported), "nfc,smart-card,usb");
    assert_eq!(stored_transports(&many).split(',').count(), 8);
    assert_eq!(stored_transports(&[]), "");
}

#[test]
fn should_carry_what_the_key_says_of_itself() {
    // given / when
    let usb = register(&TestAuthenticator::device_bound());
    let synced = register(&TestAuthenticator::synced());
    // then
    assert_eq!(usb.transports, "nfc,usb");
    assert_eq!(usb.attachment, Attachment::CrossPlatform);
    assert!(!usb.backup_eligible);
    assert_eq!(synced.attachment, Attachment::Platform);
    assert!(synced.backup_eligible && synced.backed_up);
}

fn with_attestation(answer: &str, attestation: C) -> String {
    authenticator::with_response_field(answer, "attestationObject", &attestation.encode())
}

#[test]
fn should_read_the_attestation_object_for_its_shape_only() {
    // given
    let key = TestAuthenticator::device_bound();
    let request = registration_request();
    let answer = key.register(&request, ORIGIN);
    let auth_data = unb64(
        serde_json::from_str::<Value>(&answer).unwrap()["response"]["authenticatorData"]
            .as_str()
            .unwrap(),
    );
    let statement = C::M(vec![(
        C::T("x5c"),
        C::A(vec![C::A(vec![C::M(vec![(C::T("sig"), C::B(vec![1]))])])]),
    )]);
    let object = |fmt: C, statement: C, data: C| {
        with_attestation(
            &answer,
            C::M(vec![
                (C::T("fmt"), fmt),
                (C::T("attStmt"), statement),
                (C::T("authData"), data),
            ]),
        )
    };
    let verify = |answer: String| verify_registration(PARTY, &answer, &options_of(&request));
    // when / then: a statement of any shape; a format that is not text; authenticator data that is not bytes
    assert!(verify(object(C::T("packed"), statement, C::B(auth_data.clone()))).is_ok());
    assert_eq!(
        refusal_of(verify(object(C::I(1), C::M(vec![]), C::B(auth_data)))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(verify(object(C::T("none"), C::M(vec![]), C::T("data")))),
        Refusal::Malformed
    );
    assert_eq!(
        refusal_of(verify(authenticator::with_response_field(
            &answer,
            "attestationObject",
            &[]
        ))),
        Refusal::Malformed
    );
}

#[test]
fn should_refuse_a_registration_that_fails_a_check() {
    // given
    let key = TestAuthenticator::device_bound();
    let request = registration_request();
    let options = options_of(&request);
    let answer = key.register(&request, ORIGIN);
    let other_rp = json!({"publicKey": {"rp": {"id": "evil.example"}, "challenge": options.challenge}}).to_string();
    let untouched = {
        let untouched_data = |answer: &str| {
            let object = unb64(
                serde_json::from_str::<Value>(answer).unwrap()["response"]["attestationObject"]
                    .as_str()
                    .unwrap(),
            );
            let at = object.windows(32).position(|w| w == sha256(RP_ID.as_bytes())).unwrap();
            let mut edited = object.clone();
            edited[at + 32] &= !0x01;
            authenticator::with_response_field(answer, "attestationObject", &edited)
        };
        untouched_data(&answer)
    };
    let assertion = key.assertion(
        &json!({"publicKey": {"rpId": RP_ID, "challenge": options.challenge}}).to_string(),
        ORIGIN,
        1,
    );
    let other_id = authenticator::with_credential_field(
        &authenticator::with_credential_field(&answer, "id", json!(b64(b"another"))),
        "rawId",
        json!(b64(b"another")),
    );
    let cases = [
        (
            "for another rp id",
            key.register(&other_rp, ORIGIN),
            Refusal::RpIdHashMismatch,
        ),
        ("nobody touched the key for", untouched, Refusal::UserNotPresent),
        ("an assertion passed off as one", assertion, Refusal::CeremonyType),
        (
            "for another challenge",
            key.register(&registration_request(), ORIGIN),
            Refusal::ChallengeMismatch,
        ),
        (
            "answered on another site",
            key.register(&request, "https://evil.example"),
            Refusal::OriginMismatch,
        ),
        (
            "for another credential than its id",
            other_id,
            Refusal::CredentialIdMismatch,
        ),
        (
            "from a frame",
            authenticator::with_client_data(&answer, "crossOrigin", json!(true)),
            Refusal::CrossOrigin,
        ),
    ];
    for (what, answer, expected) in cases {
        // when / then
        assert_eq!(
            refusal_of(verify_registration(PARTY, &answer, &options)),
            expected,
            "{what}"
        );
    }
}

#[test]
fn should_refuse_an_assertion_that_fails_a_check() {
    // given
    let sign_in = sign_in_with(TestAuthenticator::device_bound());
    let edit = |answer: &str, change: fn(&mut Vec<u8>)| authenticator::with_authenticator_data(answer, change);
    let other_request = assertion_options(RP_ID, &[&sign_in.key]);
    let evil_request = sign_in.request.replace(RP_ID, "evil.example");
    let mut broken_signature = unb64(
        serde_json::from_str::<Value>(&sign_in.answer).unwrap()["response"]["signature"]
            .as_str()
            .unwrap(),
    );
    let last = broken_signature.len() - 1;
    broken_signature[last] ^= 1;
    let cases = [
        (
            "to another challenge",
            sign_in.authenticator.assertion(&other_request, ORIGIN, 5),
            Refusal::ChallengeMismatch,
        ),
        (
            "given on another site",
            sign_in
                .authenticator
                .assertion(&sign_in.request, "https://evil.example", 5),
            Refusal::OriginMismatch,
        ),
        (
            "from a frame",
            sign_in.authenticator.assertion_from_frame(&sign_in.request, ORIGIN, 5),
            Refusal::CrossOrigin,
        ),
        (
            "naming a top origin",
            authenticator::with_client_data(&sign_in.answer, "topOrigin", json!("https://evil.example")),
            Refusal::CrossOrigin,
        ),
        (
            "crossOrigin that is not a boolean",
            authenticator::with_client_data(&sign_in.answer, "crossOrigin", json!("no")),
            Refusal::Malformed,
        ),
        (
            "a registration's type",
            authenticator::with_client_data(&sign_in.answer, "type", json!("webauthn.create")),
            Refusal::CeremonyType,
        ),
        (
            "signed for another rp id",
            sign_in.authenticator.assertion(&evil_request, ORIGIN, 5),
            Refusal::RpIdHashMismatch,
        ),
        (
            "nobody touched the key for",
            edit(&sign_in.answer, |data| data[32] &= !0x01),
            Refusal::UserNotPresent,
        ),
        (
            "backed up without backup eligible",
            edit(&sign_in.answer, |data| data[32] |= 0x10),
            Refusal::BackupFlags,
        ),
        (
            "backup eligibility changed",
            edit(&sign_in.answer, |data| data[32] |= 0x08),
            Refusal::BackupFlags,
        ),
        (
            "a counter changed after signing",
            edit(&sign_in.answer, |data| data[36] ^= 1),
            Refusal::BadSignature,
        ),
        (
            "a broken signature",
            authenticator::with_response_field(&sign_in.answer, "signature", &broken_signature),
            Refusal::BadSignature,
        ),
        (
            "a user handle of another account",
            authenticator::with_response_field(&sign_in.answer, "userHandle", b"someone-else"),
            Refusal::UserHandleMismatch,
        ),
        (
            "an id that is not the raw id",
            authenticator::with_credential_field(&sign_in.answer, "id", json!(b64(b"another"))),
            Refusal::Malformed,
        ),
        (
            "not a credential",
            authenticator::with_credential_field(&sign_in.answer, "type", json!("password")),
            Refusal::Malformed,
        ),
        ("not JSON", "nonsense".to_string(), Refusal::Malformed),
        ("a JSON array", "[]".to_string(), Refusal::Malformed),
    ];
    for (what, answer, expected) in cases {
        // when / then
        assert_eq!(refusal_of(sign_in.verify(&answer)), expected, "{what}");
    }
}

#[test]
fn should_accept_the_accounts_own_user_handle() {
    // given
    let sign_in = sign_in_with(TestAuthenticator::synced());
    let answer = authenticator::with_response_field(&sign_in.answer, "userHandle", USER_HANDLE);
    // when
    let verified = sign_in.verify(&answer).unwrap();
    // then
    assert!(verified.backed_up);
}

#[test]
fn should_refuse_a_credential_that_was_not_offered_or_is_not_the_accounts_here() {
    // given
    let sign_in = sign_in_with(TestAuthenticator::device_bound());
    let stranger = TestAuthenticator::device_bound();
    let elsewhere = SecurityKey {
        rp_id: "old.example".into(),
        ..sign_in.key.clone()
    };
    let options = options_of(&sign_in.request);
    // when
    let not_offered = sign_in.verify(&stranger.assertion(&sign_in.request, ORIGIN, 1));
    let not_here = verify_assertion(PARTY, &sign_in.answer, &options, (USER_HANDLE, &[elsewhere]));
    let no_keys = verify_assertion(PARTY, &sign_in.answer, &options, (USER_HANDLE, &[]));
    // then
    assert_eq!(refusal_of(not_offered), Refusal::UnrequestedCredential);
    assert_eq!(refusal_of(not_here), Refusal::UnknownCredential);
    assert_eq!(refusal_of(no_keys), Refusal::UnknownCredential);
}

#[test]
fn should_tell_an_answer_to_another_challenge_from_one_that_cannot_be_read() {
    // given
    let sign_in = sign_in_with(TestAuthenticator::device_bound());
    // when / then
    assert_eq!(
        ClientData::of_answer(&sign_in.answer).map(|data| data.challenge),
        Some(options_of(&sign_in.request).challenge)
    );
    assert_eq!(ClientData::of_answer("nonsense"), None);
    assert_eq!(ClientData::of_answer("{}"), None);
    assert_eq!(ClientData::of_answer(r#"{"response":{"clientDataJSON":""}}"#), None);
}

#[test]
fn should_only_let_a_counter_go_up_unless_the_key_keeps_none() {
    // given / when / then
    assert!(signature_counter(0, 0).is_ok());
    assert!(signature_counter(0, 1).is_ok());
    assert!(signature_counter(5, 6).is_ok());
    assert!(signature_counter(5, 5).is_err());
    assert!(signature_counter(5, 4).is_err());
    assert!(signature_counter(5, 0).is_err());
    assert!(key_may_be_added(9, false).is_ok());
    assert!(key_may_be_added(10, false).is_err());
    assert!(key_may_be_added(0, true).is_err());
}

// ---- kinds, options ---------------------------------------------------------------------------------------------

#[test]
fn should_name_each_kind_in_headings_sentences_and_to_the_page() {
    // given / when / then
    assert_eq!(KeyKind::SecurityKey.default_name(), "Security key");
    assert_eq!(KeyKind::Passkey.plural(), "Passkeys");
    assert_eq!(KeyKind::SecurityKey.noun(), "security key");
    assert_eq!(KeyKind::Passkey.param(), "passkey");
    assert_eq!(KeyKind::noun_of(&[KeyKind::Passkey]), "passkey");
    assert_eq!(
        KeyKind::noun_of(&[KeyKind::SecurityKey, KeyKind::Passkey]),
        "passkey or security key"
    );
    assert_eq!(KeyKind::from_name("PASSKEY"), Some(KeyKind::Passkey));
    assert_eq!(KeyKind::from_name("passkey"), None);
    assert_eq!(
        KeyKind::Passkey.admin_removed_event(),
        SecurityEventType::AdminPasskeyRemoved
    );
}

#[test]
fn should_file_a_key_by_what_it_says_of_itself() {
    // given
    let cases = [
        ("a YubiKey", TestAuthenticator::device_bound(), KeyKind::SecurityKey),
        ("a synced passkey", TestAuthenticator::synced(), KeyKind::Passkey),
        ("Windows Hello", TestAuthenticator::platform(), KeyKind::Passkey),
        ("a phone over QR", TestAuthenticator::phone(), KeyKind::Passkey),
        (
            "not yet backed up",
            TestAuthenticator::not_yet_backed_up(),
            KeyKind::Passkey,
        ),
        (
            "a phone bound to itself",
            TestAuthenticator::phone_bound_to_itself(),
            KeyKind::Passkey,
        ),
        (
            "off the device, no transports",
            TestAuthenticator::off_the_device_without_transports(),
            KeyKind::SecurityKey,
        ),
        ("a key that says nothing", TestAuthenticator::silent(), KeyKind::Passkey),
    ];
    for (what, authenticator, expected) in cases {
        // when / then
        assert_eq!(key_kind_of(&register(&authenticator)), expected, "{what}");
    }
}

#[test]
fn should_tell_android_from_the_rest() {
    // given / when / then
    assert_eq!(ClientPlatform::of(Some("\"Android\""), None), ClientPlatform::Android);
    assert_eq!(
        ClientPlatform::of(Some("\"Windows\""), Some("Android")),
        ClientPlatform::Other
    );
    assert_eq!(
        ClientPlatform::of(None, Some("Mozilla/5.0 (Android 14; Mobile) Firefox")),
        ClientPlatform::Android
    );
    assert_eq!(
        ClientPlatform::of(None, Some("Mozilla/5.0 (X11; Linux)")),
        ClientPlatform::Other
    );
    assert_eq!(ClientPlatform::of(None, None), ClientPlatform::Other);
}

fn key_of_kind(kind: KeyKind, transports: &str, backup_eligible: bool) -> SecurityKey {
    SecurityKey {
        id: 1,
        user_id: 1,
        kind,
        name: kind.default_name().into(),
        rp_id: RP_ID.into(),
        credential_id: kind.name().as_bytes().to_vec(),
        public_key_cose: Vec::new(),
        sign_count: 0,
        transports: transports.into(),
        backup_eligible,
        backup_state: false,
        created_at: Ts::from_epoch_second(0).unwrap(),
        last_used_at: None,
    }
}

#[test]
fn should_shape_the_options_for_the_kind_asked_for() {
    // given
    let account = KeyAccount {
        user_handle: b"ext".to_vec(),
        login: "ada".into(),
        display_name: "Ada L".into(),
    };
    let hello = key_of_kind(KeyKind::Passkey, "internal", false);
    let phone = key_of_kind(KeyKind::Passkey, "hybrid,internal", false);
    let yubikey = key_of_kind(KeyKind::SecurityKey, "usb", false);
    let existing = [&hello, &phone, &yubikey];
    let request = |kind, platform| KeyRequest { kind, platform };
    let options =
        |request| authenticator::public_key(&registration_options((RP_ID, "Acme"), &account, request, &existing));
    // when
    let security_key = options(request(KeyKind::SecurityKey, ClientPlatform::Other));
    let passkey = options(request(KeyKind::Passkey, ClientPlatform::Other));
    let android = options(request(KeyKind::Passkey, ClientPlatform::Android));
    // then
    assert_eq!(security_key["rp"], json!({"id": RP_ID, "name": "Acme"}));
    assert_eq!(
        security_key["user"],
        json!({"id": b64(b"ext"), "name": "ada", "displayName": "Ada L"})
    );
    assert_eq!(
        security_key["pubKeyCredParams"],
        json!([
            {"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}
        ])
    );
    assert_eq!(security_key["attestation"], "none");
    assert_eq!(security_key["timeout"], 300_000);
    assert_eq!(security_key["hints"], json!(["security-key"]));
    assert_eq!(
        security_key["authenticatorSelection"],
        json!({
            "authenticatorAttachment": "cross-platform", "residentKey": "discouraged",
            "requireResidentKey": false, "userVerification": "preferred"
        })
    );
    // a passkey kept only on this device is left out when a security key is added
    assert_eq!(security_key["excludeCredentials"].as_array().unwrap().len(), 2);
    assert_eq!(passkey["excludeCredentials"].as_array().unwrap().len(), 3);
    assert_eq!(
        passkey["excludeCredentials"][1]["transports"],
        json!(["hybrid", "internal"])
    );
    assert_eq!(passkey["hints"], json!(["client-device", "hybrid"]));
    assert_eq!(
        passkey["authenticatorSelection"],
        json!({
            "residentKey": "discouraged", "requireResidentKey": false, "userVerification": "preferred"
        })
    );
    assert_eq!(android["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(unb64(passkey["challenge"].as_str().unwrap()).len(), 32);
    assert_eq!(account.label(), "Ada L (ada)");
}

#[test]
fn should_hand_each_kind_the_same_challenge_and_only_its_keys() {
    // given
    let passkey = key_of_kind(KeyKind::Passkey, "internal", true);
    let yubikey = key_of_kind(KeyKind::SecurityKey, "", false);
    let keys = [&passkey, &yubikey];
    let stored = assertion_options(RP_ID, &keys);
    // when
    let for_keys = authenticator::public_key(&options_for_kind(&stored, KeyKind::SecurityKey, &keys).unwrap());
    let for_passkeys = authenticator::public_key(&options_for_kind(&stored, KeyKind::Passkey, &keys).unwrap());
    let parsed = options_of(&stored);
    // then
    assert_eq!(for_keys["challenge"], for_passkeys["challenge"]);
    assert_eq!(for_keys["challenge"], parsed.challenge.as_str());
    assert_eq!(for_keys["rpId"], RP_ID);
    assert_eq!(for_keys["userVerification"], "preferred");
    assert_eq!(
        for_keys["allowCredentials"],
        json!([{"type": "public-key", "id": b64(b"SECURITY_KEY")}])
    );
    assert_eq!(for_keys["hints"], json!(["security-key"]));
    assert_eq!(
        for_passkeys["allowCredentials"],
        json!([
            {"type": "public-key", "id": b64(b"PASSKEY"), "transports": ["internal"]}
        ])
    );
    assert_eq!(parsed.allow_credentials, [b64(b"PASSKEY"), b64(b"SECURITY_KEY")]);
    assert!(parse_options("nonsense").is_err());
}

#[test]
fn should_describe_the_keys_that_can_answer_here() {
    // given
    let here = key_of_kind(KeyKind::Passkey, "", true);
    let elsewhere = SecurityKey {
        rp_id: "old.example".into(),
        ..key_of_kind(KeyKind::SecurityKey, "", false)
    };
    // when / then
    assert_eq!(describe(&[], RP_ID), KeyPrompt::None);
    assert_eq!(
        describe(&[elsewhere.clone(), elsewhere.clone()], RP_ID),
        KeyPrompt::OnlyElsewhere(vec!["old.example".into()])
    );
    assert_eq!(
        describe(&[elsewhere, here], RP_ID),
        KeyPrompt::Usable(vec![KeyGroup {
            kind: KeyKind::Passkey,
            key_names: vec!["Passkey".into()]
        }])
    );
    assert_eq!(rp_id_of("https://acme.idp.localhost:8080"), "acme.idp.localhost");
    assert_eq!(rp_id_of("https://id.acme.example"), "id.acme.example");
}

// ---- policy -----------------------------------------------------------------------------------------------------

#[test]
fn should_require_a_factor_of_whom_the_policy_names() {
    // given
    let policy = |requirement| TwoStepPolicy::new(requirement, 7).unwrap();
    let standing = |admin, in_requiring_group| Standing {
        admin,
        in_requiring_group,
    };
    // when / then
    assert!(!policy(Requirement::Off).requires(standing(true, true)));
    assert!(!policy(Requirement::Optional).requires(standing(true, false)));
    assert!(policy(Requirement::Optional).requires(standing(false, true)));
    assert!(policy(Requirement::Admins).requires(standing(true, false)));
    assert!(policy(Requirement::Admins).requires(standing(false, true)));
    assert!(!policy(Requirement::Admins).requires(standing(false, false)));
    assert!(policy(Requirement::Everyone).requires(standing(false, false)));
    assert!(!owes(true, &policy(Requirement::Everyone), standing(false, false)));
    assert_eq!(owes::RULES, ["has_no_factor_yet"]);
    assert_eq!(TwoStepPolicy::DEFAULT, policy(Requirement::Optional));
    assert_eq!(
        policy(Requirement::Admins).describe(),
        "required of: ADMINS; days to set it up: 7"
    );
    assert!(Requirement::Admins.uses_groups() && !Requirement::Everyone.uses_groups());
}

#[test]
fn should_offer_only_the_five_graces() {
    // given / when / then
    for days in [0, 3, 7, 14, 30] {
        assert_eq!(grace_problem(days), None);
    }
    assert_eq!(
        grace_problem(5).as_deref(),
        Some("Time to set up two-step sign-in must be 0, 3, 7, 14 or 30 days, got 5.")
    );
    assert!(TwoStepPolicy::new(Requirement::Everyone, -1).is_err());
}

#[test]
fn should_say_whether_a_decision_blocks_and_may_be_skipped() {
    // given
    let now = Ts::from_epoch_second(1_000).unwrap();
    let owed = |skipped| EnrolmentDecision::Owed {
        deadline: now.plus(Duration::from_secs(60)),
        skipped,
    };
    // when / then
    assert!(!EnrolmentDecision::Settled.blocks());
    assert!(owed(false).blocks());
    assert!(!owed(true).blocks());
    assert!(owed(false).can_skip_at(now));
    assert!(!owed(false).can_skip_at(now.plus(Duration::from_secs(60))));
    assert!(!EnrolmentDecision::Settled.can_skip_at(now));
}

// ---- answers made by others: WebAuthn Level 3 §16 and a real iPhone ---------------------------------------------

fn answer_of(credential_id: &[u8], response: Value) -> String {
    json!({"id": b64(credential_id), "rawId": b64(credential_id), "type": "public-key", "response": response})
        .to_string()
}

fn spec_vectors() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../communication/idp/src/test/resources/webauthn/spec-test-vectors.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    file["vectors"].as_array().unwrap().clone()
}

/// The examples this server must refuse when the key is added; every other one must pass both ceremonies.
fn must_refuse(name: &str) -> Option<Refusal> {
    match name {
        "none-es256-crossOrigin" | "none-es256-topOrigin" => Some(Refusal::CrossOrigin),
        "packed-es384" | "packed-es512" | "packed-ed448" => Some(Refusal::UnsupportedKey),
        _ => None,
    }
}

#[test]
fn should_pass_or_refuse_each_of_the_specifications_fifteen_vectors() {
    // given
    let party = Party {
        origin: "https://example.org",
        rp_id: "example.org",
    };
    let vectors = spec_vectors();
    assert_eq!(vectors.len(), 15);
    let field = |node: &Value, name: &str| hex(node[name].as_str().unwrap());
    let mut accepted = 0;
    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let registration = &vector["registration"];
        let credential_id = field(registration, "credential_id");
        let answer = answer_of(
            &credential_id,
            json!({
                "clientDataJSON": b64(&field(registration, "clientDataJSON")),
                "attestationObject": b64(&field(registration, "attestationObject")),
            }),
        );
        let options = CeremonyOptions {
            challenge: b64(&field(registration, "challenge")),
            allow_credentials: vec![],
        };
        // when
        let registered = verify_registration(party, &answer, &options);
        // then
        if let Some(expected) = must_refuse(name) {
            assert_eq!(refusal_of(registered), expected, "{name}");
            continue;
        }
        let registered = registered.unwrap_or_else(|e| panic!("{name}: {e}"));
        let key = stored(&registered, "example.org");
        let authentication = &vector["authentication"];
        let assertion = answer_of(
            &credential_id,
            json!({
                "clientDataJSON": b64(&field(authentication, "clientDataJSON")),
                "authenticatorData": b64(&field(authentication, "authenticatorData")),
                "signature": b64(&field(authentication, "signature")),
            }),
        );
        let options = CeremonyOptions {
            challenge: b64(&field(authentication, "challenge")),
            allow_credentials: vec![b64(&credential_id)],
        };
        let signed_in =
            verify_assertion(party, &assertion, &options, (&[1], &[key])).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(signed_in.credential_id, credential_id, "{name}");
        accepted += 1;
    }
    assert_eq!(accepted, 10);
}

#[test]
fn should_add_a_passkey_an_iphone_registered() {
    // given a passkey from iCloud Keychain, with the origin and the challenge it was asked on
    let party = Party {
        origin: "https://ph1.ngrok.pl",
        rp_id: "ph1.ngrok.pl",
    };
    let auth_data = unb64(
        "wqg_1MP6iRehMawqWoLT_CCv7jRTH2MHvGJMhSuy3-ddAAAAAPv8MAcVTk7MjAtuAgVX170AFKLSXW62rb_ecrFAv9f1Wj6Z1J0zpQECAyYgASFYIHgAMQhN7-NrS5Fe0KfhFKdz_Iyoz2D95OFceL1V8A8DIlggHOTpcMHOj_XEL8vUzHImqZCX41dQOP6SzwomBs-Mxys",
    );
    let answer = answer_of(
        &auth_data[55..75],
        json!({
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiNmtfeGtYTUdfdUduTHljMGU3VU1sbHhEVENMaG43MWJPQnZxd2pEWFFlcyIsIm9yaWdpbiI6Imh0dHBzOi8vcGgxLm5ncm9rLnBsIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ",
            "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViYwqg_1MP6iRehMawqWoLT_CCv7jRTH2MHvGJMhSuy3-ddAAAAAPv8MAcVTk7MjAtuAgVX170AFKLSXW62rb_ecrFAv9f1Wj6Z1J0zpQECAyYgASFYIHgAMQhN7-NrS5Fe0KfhFKdz_Iyoz2D95OFceL1V8A8DIlggHOTpcMHOj_XEL8vUzHImqZCX41dQOP6SzwomBs-Mxys",
        }),
    );
    let options = CeremonyOptions {
        challenge: "6k_xkXMG_uGnLyc0e7UMllxDTCLhn71bOBvqwjDXQes".into(),
        allow_credentials: vec![],
    };
    // when
    let registered = verify_registration(party, &answer, &options).unwrap();
    // then the iPhone's ES256 key, synced, so a passkey
    assert!(registered.backup_eligible && registered.backed_up);
    assert_eq!(key_kind_of(&registered), KeyKind::Passkey);
    assert_eq!(
        crypto::hex(&registered.public_key_cose),
        "a5010203262001215820780031084defe36b4b915ed0a7e114a773fc8ca8cf60fde4e15c78bd55f00f032258201ce4e970c1ce8ff5c42fcbd4cc7226a99097e3575038fe92cf0a2606cf8cc72b"
    );
}
