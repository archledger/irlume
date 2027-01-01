// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! RSA/SPKI ASN.1 decoding, PCR selection marshaling, and policy replay tests.

use super::*;

#[test]
fn read_only_srk_refuses_initialization() {
    let result = crate::tpm::SrkMode::ReadOnly.initialize(|| -> irlume_common::Result<()> {
        panic!("read-only unseal must not create or persist an SRK")
    });
    assert!(matches!(result, Err(irlume_common::Error::Policy(_))));
    assert_eq!(
        crate::tpm::SrkMode::Initialize
            .initialize(|| Ok(17))
            .unwrap(),
        17
    );
}

#[test]
fn rsa_spki_rejects_keys_hidden_inside_algorithm_identifier() {
    for outer_key in [false, true] {
        let mut algorithm = rsa_algorithm(true);
        algorithm.extend(key_bits(0xb7, 0)); // An illegal field in AlgorithmIdentifier.
        let mut fields = key_tlv(0x30, &algorithm);
        if outer_key {
            fields.extend(key_bits(0xa5, 0));
        }
        let pem = public_key_pem(&key_tlv(0x30, &fields));
        assert!(
            rsa_spki_parts(&pem).is_err(),
            "accepted inner key, outer={outer_key}"
        );
    }
}

#[test]
fn rsa_spki_rejects_trailing_data_inside_and_after_the_container() {
    let mut fields = key_tlv(0x30, &rsa_algorithm(true));
    fields.extend(key_bits(0xa5, 0));
    let mut outer_tail = key_tlv(0x30, &fields);
    outer_tail.extend_from_slice(&[5, 0]);
    fields.extend_from_slice(&[5, 0]);
    let inner_tail = key_tlv(0x30, &fields);
    for bytes in [inner_tail, outer_tail] {
        assert!(rsa_spki_parts(&public_key_pem(&bytes)).is_err());
    }
}

#[test]
fn rsa_spki_requires_byte_aligned_public_key_bits() {
    use der::Decode;

    for unused in [1, 7] {
        let mut fields = key_tlv(0x30, &rsa_algorithm(true));
        fields.extend(key_bits(0xa5, unused));
        assert!(rsa_spki_parts(&public_key_pem(&key_tlv(0x30, &fields))).is_err());
    }
    // Legal zero padding is still not a byte-aligned PKCS#1 payload.
    // Unlike the cases above, DER's generic BIT STRING decoder accepts it;
    // the application must explicitly require as_bytes() to succeed.
    let mut bits = key_bits(0xa5, 1);
    *bits.last_mut().unwrap() &= !1;
    let mut fields = key_tlv(0x30, &rsa_algorithm(true));
    fields.extend(bits);
    let bytes = key_tlv(0x30, &fields);
    assert!(spki::SubjectPublicKeyInfoOwned::from_der(&bytes).is_ok());
    assert!(rsa_spki_parts(&public_key_pem(&bytes)).is_err());
}

#[test]
fn rsa_spki_preserves_null_and_absent_rsa_parameters() {
    for with_null in [false, true] {
        let mut fields = key_tlv(0x30, &rsa_algorithm(with_null));
        fields.extend(key_bits(0xa5, 0));
        let (modulus, exponent) = rsa_spki_parts(&public_key_pem(&key_tlv(0x30, &fields))).unwrap();
        assert_eq!(modulus.len(), 256);
        assert_eq!(modulus[0], 0x80);
        assert!(modulus[1..].iter().all(|byte| *byte == 0xa5));
        assert_eq!(exponent, 65537);
    }
}

#[test]
fn rsa_spki_requires_the_public_key_pem_label() {
    for label in ["CERTIFICATE", "RSA PUBLIC KEY"] {
        let pem = RSA_PUB_FIXTURE.replace("PUBLIC KEY", label);
        assert!(rsa_spki_parts(&pem).is_err());
    }
}

#[test]
fn rsa_spki_parts_extracts_modulus_and_exponent() {
    let (modulus, exponent) = rsa_spki_parts(RSA_PUB_FIXTURE).expect("fixture parses");
    assert_eq!(modulus.len(), 256, "2048-bit key has a 256-byte modulus");
    assert_eq!(exponent, 65537, "the conventional RSA exponent");
    // Pin the EXACT modulus: sha256 of its big-endian bytes (openssl
    // "Modulus=" hex for this fixture). Length and top bit alone would
    // let a regression in the central extraction logic pass unnoticed.
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&modulus);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex, "bada6228f1aa0d2473962e0b416fb151261b2427bba568c6c48aa6be822e9c9c",
        "modulus bytes changed"
    );
}

#[test]
fn rsa_spki_parts_refuses_malformed_and_unsupported_keys() {
    assert!(rsa_spki_parts("not a pem").is_err());
    assert!(
        rsa_spki_parts("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_err()
    );
    // A structurally valid EC P-256 SPKI must be refused by the algorithm
    // check even though the container decodes. (openssl-generated fixture.)
    const EC_PUB_FIXTURE: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7egDfPRHj1TgRtw9ppW19+K1I/7j
UV+HrKUsvUeCjP7HZkREwl0xt89H9c1TiNQqTpXicwE4D1NeDA5ountiSQ==
-----END PUBLIC KEY-----
";
    let err = rsa_spki_parts(EC_PUB_FIXTURE).unwrap_err();
    assert!(
        err.to_string().contains("not an RSA key"),
        "EC key must be refused by the algorithm check: {err}"
    );
}

#[test]
fn srk_identity_match_accepts_ours_rejects_foreign() {
    assert!(is_irlume_srk(&srk_template().unwrap()).unwrap());
    let sealed = sealed_template(Digest::default()).unwrap();
    assert!(!is_irlume_srk(&sealed).unwrap());
}

#[test]
fn policy_or_tree_partition_and_depth_match_systemd_for_9_and_65_branches() {
    // Systemd's balanced 8-way PolicyOR partitioning:
    //   9  -> [5, 4] (depth 2)
    //   65 -> [8, 8, 7, 7, 7, 7, 7, 7, 7] -> [5, 4] -> [2] (depth 3)
    assert_eq!(policy_or_depth(1), 0);
    assert_eq!(policy_or_depth(8), 1);
    assert_eq!(policy_or_depth(9), 2);
    assert_eq!(policy_or_depth(64), 2);
    assert_eq!(policy_or_depth(65), 3);
    assert_eq!(policy_or_depth(32_768), 5);
    assert!(!policy_or_branches_supported(0));
    assert!(policy_or_branches_supported(32_768));
    assert!(!policy_or_branches_supported(32_769));

    let nine: Vec<usize> = (0..9).collect();
    let nine_sizes: Vec<usize> = (0..policy_or_n_groups(nine.len()))
        .map(|g| policy_or_group_slice(&nine, g).len())
        .collect();
    assert_eq!(nine_sizes, vec![5, 4]);
    for i in 0..9 {
        let g = policy_or_group_of(9, i);
        assert!(policy_or_group_slice(&nine, g).contains(&i));
    }

    let sixty_five: Vec<usize> = (0..65).collect();
    let l1_sizes: Vec<usize> = (0..policy_or_n_groups(sixty_five.len()))
        .map(|g| policy_or_group_slice(&sixty_five, g).len())
        .collect();
    assert_eq!(l1_sizes, vec![8, 8, 7, 7, 7, 7, 7, 7, 7]);
    for i in 0..65 {
        let g = policy_or_group_of(65, i);
        assert!(policy_or_group_slice(&sixty_five, g).contains(&i));
    }

    let make_branches = |count: usize| -> Vec<Digest> {
        (0..count)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Digest::try_from(bytes.to_vec()).unwrap()
            })
            .collect()
    };

    // 9 branches: PolicyOrTree root matches manual [5, 4] fold and software_replay.
    let b9 = make_branches(9);
    let tree9 = PolicyOrTree::build(b9.clone()).expect("9-branch tree");
    assert_eq!(tree9.levels.len(), 3);
    assert_eq!(tree9.levels[1].len(), 2);
    let manual9 = policy_or_digest(&[
        policy_or_digest(&b9[0..5]).unwrap(),
        policy_or_digest(&b9[5..9]).unwrap(),
    ])
    .unwrap();
    assert_eq!(tree9.root().value(), manual9.value());
    assert_eq!(
        software_replay(&[PolicyStep::Or(b9)]).unwrap().value(),
        manual9.value()
    );

    // 65 branches: 3 PolicyOR levels matching systemd's [8,8,7*7] -> [5,4] -> [2].
    let b65 = make_branches(65);
    let tree65 = PolicyOrTree::build(b65.clone()).expect("65-branch tree");
    assert_eq!(tree65.levels.len(), 4);
    assert_eq!(tree65.levels[1].len(), 9);
    assert_eq!(tree65.levels[2].len(), 2);
    assert_eq!(
        software_replay(&[PolicyStep::Or(b65)]).unwrap().value(),
        tree65.root().value()
    );

    // Beyond 5 levels (8^5 = 32,768) is refused.
    assert!(PolicyOrTree::build(Vec::new()).is_err());
    assert!(PolicyOrTree::build(make_branches(32_769)).is_err());
}

#[test]
fn diagnose_pcrs_dispatches_by_policy_kind_without_false_drift() {
    // Literal policy compares against the recorded seal-time snapshot.
    assert_eq!(
        diagnose_literal_pcrs(
            &[pcr(7, 0xaa), pcr(16, 0xbb)],
            &[pcr(7, 0xaa), pcr(16, 0xcc)]
        ),
        vec![16]
    );
    assert!(diagnose_literal_pcrs(&[pcr(7, 0xaa)], &[pcr(7, 0xaa)]).is_empty());

    // PcrlockNv compares against pcrlock.json predictions, so moving to another
    // predicted branch is healthy (no false drift) while an unpredicted value drifts.
    let v0 = "aa".repeat(32);
    let v1 = "bb".repeat(32);
    let plock = parse_pcrlock_json(
        format!(
            r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{v0}"]}},{{"pcr":16,"values":["{v0}","{v1}"]}}],"nvIndex":25280513}}"#
        )
        .as_bytes(),
        "test",
    )
    .unwrap();
    assert!(
        diagnose_pcrlock_pcrs(&plock, &[pcr(7, 0xaa), pcr(16, 0xbb)])
            .unwrap()
            .is_empty(),
        "a live PCR matching a different predicted branch is healthy"
    );
    assert_eq!(
        diagnose_pcrlock_pcrs(&plock, &[pcr(7, 0xaa), pcr(16, 0xcc)]).unwrap(),
        vec![16],
        "an unpredicted PCR value must be reported as drifted"
    );

    // Authorized policy verifies RSASSA-PKCS1-v1_5/SHA-256 signatures over
    // aHash(approvedPolicy || policyRef) against the envelope's signing key.
    let spki_pem_for = |priv_key: &rsa::PrivateKey| -> String {
        use der::asn1::UintRef;
        use der::Encode;
        use rsa::traits::PublicKeyParts;
        let n_bytes = priv_key.n_bytes();
        let e_bytes = priv_key.e_bytes();
        let mut pkcs1 = UintRef::new(&n_bytes).unwrap().to_der().unwrap();
        pkcs1.extend(UintRef::new(&e_bytes).unwrap().to_der().unwrap());
        let mut bit_string_body = vec![0u8];
        bit_string_body.extend(key_tlv(0x30, &pkcs1));
        let mut fields = key_tlv(0x30, &rsa_algorithm(true));
        fields.extend(key_tlv(3, &bit_string_body));
        public_key_pem(&key_tlv(0x30, &fields))
    };

    let mut rng = rand::rng();
    let envelope_priv = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let rotated_priv = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let envelope_pem = spki_pem_for(&envelope_priv);
    let envelope_pub = authorized_rsa_key(&envelope_pem).unwrap();

    let live = vec![pcr(7, 0xaa), pcr(11, 0xbb)];
    let approved = literal_auth_policy(&live).unwrap();
    let policy_ref = b"irlume-ref";
    let digest = a_hash(approved.value(), policy_ref).unwrap();
    let valid_bytes = envelope_priv
        .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), digest.value())
        .unwrap();
    let rotated_bytes = rotated_priv
        .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), digest.value())
        .unwrap();
    let mut corrupt_bytes = valid_bytes.clone();
    corrupt_bytes[0] ^= 0x80;
    let other_ref_digest = a_hash(approved.value(), b"different-ref").unwrap();
    let wrong_ref_bytes = envelope_priv
        .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), other_ref_digest.value())
        .unwrap();

    let make_sig = |pkfp: &str, sig: Vec<u8>| crate::pcrsig::PcrSignature {
        pcrs: vec![7, 11],
        pkfp: pkfp.into(),
        pol: approved.value().to_vec(),
        sig,
    };

    // 1. Valid signature + matching PCRs + matching policy_ref -> healthy.
    assert!(
        diagnose_authorized_pcrs(
            &[7, 11],
            &live,
            &envelope_pub,
            policy_ref,
            &[make_sig("env", valid_bytes.clone())],
        )
        .unwrap()
        .is_empty(),
        "a valid signature over the live policy digest must report healthy"
    );

    // 2. Corrupt / truncated signature with matching pol -> drifted (not healthy).
    for bad in [corrupt_bytes, vec![0x01]] {
        assert_eq!(
            diagnose_authorized_pcrs(
                &[7, 11],
                &live,
                &envelope_pub,
                policy_ref,
                &[make_sig("corrupt", bad)],
            )
            .unwrap(),
            vec![7, 11],
            "a corrupt signature must never report healthy"
        );
    }

    // 3. Signature from a rotated/wrong signing key -> drifted (not healthy).
    assert_eq!(
        diagnose_authorized_pcrs(
            &[7, 11],
            &live,
            &envelope_pub,
            policy_ref,
            &[make_sig("rotated", rotated_bytes.clone())],
        )
        .unwrap(),
        vec![7, 11],
        "a signature from a rotated key must never report healthy"
    );

    // 4. Signature over a different policy_ref -> drifted (not healthy).
    assert_eq!(
        diagnose_authorized_pcrs(
            &[7, 11],
            &live,
            &envelope_pub,
            policy_ref,
            &[make_sig("wrong-ref", wrong_ref_bytes)],
        )
        .unwrap(),
        vec![7, 11],
        "a signature over a different policy_ref must never report healthy"
    );

    // 5. Dual-signed entries for the same (pcrs, pol): rotated key first,
    // envelope key second -> checks all matching candidates and reports healthy.
    assert!(
        diagnose_authorized_pcrs(
            &[7, 11],
            &live,
            &envelope_pub,
            policy_ref,
            &[
                make_sig("rotated", rotated_bytes),
                make_sig("env", valid_bytes),
            ],
        )
        .unwrap()
        .is_empty(),
        "a valid signature after a rotated-key entry must still report healthy"
    );

    // 6. Missing signature -> drifted; malformed envelope key -> Policy error.
    assert_eq!(
        diagnose_authorized_pcrs(&[7, 11], &live, &envelope_pub, policy_ref, &[]).unwrap(),
        vec![7, 11],
        "missing signature for live PCRs reports the bound PCRs as drifted"
    );
    assert!(matches!(
        authorized_rsa_key("not-a-pem"),
        Err(Error::Policy(_))
    ));
}

#[test]
fn only_policy_fail_and_value_trigger_pcr_mismatch_diagnosis() {
    let code = |rc: u32| tss_esapi::Error::Tss2Error(rc.into());
    // TPM2_RC_POLICY_FAIL (0x09d, plus session-numbered format-1 forms) and TPM2_RC_VALUE (0x084 / 0x1c4).
    for policy_mismatch in [0x09d_u32, 0x99d, 0x084, 0x1c4] {
        assert!(
            is_policy_mismatch_rc(&code(policy_mismatch)),
            "{policy_mismatch:#x} must trigger PCR mismatch diagnosis"
        );
    }
    // Lockout (0x921), BadAuth (0x0a2), AuthFail (0x08e), NvLocked (0x148),
    // NvUninitialized (0x14a), PcrChanged (0x128), transport / wrapper errors must not.
    for non_mismatch in [0x921_u32, 0x0a2, 0x08e, 0x148, 0x14a, 0x128, 0x000a_000a] {
        assert!(
            !is_policy_mismatch_rc(&code(non_mismatch)),
            "{non_mismatch:#x} must never be relabelled as PCR drift"
        );
    }
    assert!(!is_policy_mismatch_rc(&tss_esapi::Error::WrapperError(
        tss_esapi::WrapperErrorKind::WrongParamSize
    )));
}

#[test]
fn authorize_digest_deterministic_and_ref_sensitive() {
    let name = [0x00, 0x0b]
        .iter()
        .chain([0xab; 32].iter())
        .copied()
        .collect::<Vec<u8>>();
    let d1 = authorize_policy_digest(&name, &[]).unwrap();
    let d2 = authorize_policy_digest(&name, &[]).unwrap();
    assert_eq!(d1.value(), d2.value(), "must be deterministic");
    assert_eq!(d1.value().len(), 32);
    let d3 = authorize_policy_digest(&name, &[0x01]).unwrap();
    assert_ne!(d1.value(), d3.value(), "policyRef must change the digest");
    let d4 = authorize_policy_digest(&[0x00, 0x0b, 0x00], &[]).unwrap();
    assert_ne!(d1.value(), d4.value(), "key Name must change the digest");
}

#[test]
fn a_hash_is_32_bytes_and_ref_sensitive() {
    let a = a_hash(&[0xaa; 32], &[]).unwrap();
    let b = a_hash(&[0xaa; 32], &[0x01]).unwrap();
    assert_eq!(a.value().len(), 32);
    assert_ne!(a.value(), b.value());
}

#[test]
fn hex32_rejects_malformed_without_panicking() {
    // 64 valid hex chars -> 32 bytes.
    let good: String = "ab".repeat(32);
    assert!(hex32(&good).is_ok());
    // Odd length must error, not panic on the trailing slice.
    assert!(hex32("abc").is_err());
    // A multibyte char (even byte length) must error, not split a boundary.
    assert!(hex32("aé").is_err());
    // Right length, non-hex digits or leading '+' sign.
    assert!(hex32(&"zz".repeat(32)).is_err());
    assert!(hex32(&format!("+1{}", "00".repeat(31))).is_err());
    assert!(hex32(&format!("+a{}", "00".repeat(31))).is_err());
    // Valid hex but wrong byte count.
    assert!(hex32("aabb").is_err());
}

#[test]
fn pcrlock_json_rejects_empty_protection_mask() {
    // A policy covering ≥1 PCR parses.
    let good = br#"{"pcrBank":"sha256","pcrValues":[{"pcr":7,"values":["aa"]}]}"#;
    assert!(parse_pcrlock_json(good, PCRLOCK_JSON).is_ok());
    // Empty protection mask (no PCRs) is refused: no measured-boot protection.
    let empty = br#"{"pcrBank":"sha256","pcrValues":[]}"#;
    assert!(matches!(
        parse_pcrlock_json(empty, PCRLOCK_JSON),
        Err(Error::Policy(_))
    ));
    // A PCR entry with no predicted values is refused (would be silently dropped).
    let novals = br#"{"pcrBank":"sha256","pcrValues":[{"pcr":7,"values":[]}]}"#;
    assert!(matches!(
        parse_pcrlock_json(novals, PCRLOCK_JSON),
        Err(Error::Policy(_))
    ));
    // Wrong bank is refused.
    let sha1 = br#"{"pcrBank":"sha1","pcrValues":[{"pcr":7,"values":["aa"]}]}"#;
    assert!(matches!(
        parse_pcrlock_json(sha1, PCRLOCK_JSON),
        Err(Error::Policy(_))
    ));
}

#[test]
fn pcrlock_json_nv_index_is_optional() {
    // With an NV index (the make-policy default): parsed and exposed.
    let with_nv =
        br#"{"pcrBank":"sha256","pcrValues":[{"pcr":7,"values":["aa"]}],"nvIndex":26196898}"#;
    assert_eq!(
        parse_pcrlock_json(with_nv, PCRLOCK_JSON)
            .expect("parse")
            .nv_index,
        Some(26_196_898)
    );
    // Without one (recovery-pin setups): still a valid prediction, but no
    // Tier 2 rung.
    let without = br#"{"pcrBank":"sha256","pcrValues":[{"pcr":7,"values":["aa"]}]}"#;
    assert_eq!(
        parse_pcrlock_json(without, PCRLOCK_JSON)
            .expect("parse")
            .nv_index,
        None
    );
}

/// #1077: only a policy the TPM refuses as unsatisfied reads as "the
/// pcrlock rung does not seal" (`TPM_RC_VALUE`, with or without a
/// parameter number, `POLICY_FAIL`, `NV_UNINITIALIZED`, `NV_LOCKED`,
/// `NV_AUTHORIZATION`, `INSUFFICIENT`, `HASH`, `AUTH_FAIL`, `BAD_AUTH`);
/// a PCR race, a retry, a TPM failure or a transport error says nothing.
#[test]
fn only_a_refused_policy_reads_as_not_sealing() {
    let code = |rc: u32| tss_esapi::Error::Tss2Error(rc.into());
    for refused in [
        0x084, 0x1c4, 0x09d, 0x14a, 0x148, 0x149, 0x09a, 0x083, 0x08e, 0x0a2,
    ] {
        assert!(policy_refused(&code(refused)), "{refused:#x}");
    }
    for operational in [0x128, 0x922, 0x101, 0x000a_000a] {
        assert!(!policy_refused(&code(operational)), "{operational:#x}");
    }
}

/// The retry decision, as a value.
///
/// The condition it keys on needs another process to extend a PCR while our
/// policy session is open, which no unit test can arrange; the CHOICE made
/// about that condition is a pure function and is what is asserted here.
/// `scripts/tpm-pcr-race-swtpm.sh` produces the real thing on hardware.
#[test]
fn only_the_pcr_counter_race_is_treated_as_retryable() {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;

    // TPM2_RC_PCR_CHANGED = TPM2_RC_VER1 (0x100) + 0x028.
    let raced = tss_esapi::Error::Tss2Error(0x128u32.into());
    assert_eq!(
        match raced {
            tss_esapi::Error::Tss2Error(rc) => rc.kind(),
            _ => None,
        },
        Some(Tss2ResponseCodeKind::PcrChanged),
        "0x128 must decode as PcrChanged, or the mapper below keys on nothing"
    );
    assert!(
        is_pcr_changed_race(&retryable_tpm_err(raced)),
        "the counter race must be retryable"
    );

    // A neighbouring code must NOT be: retrying a real policy failure would
    // spin on a machine whose PCRs genuinely no longer match.
    for other in [
        0x12f_u32, // TPM2_RC_VER1 + 0x02f, a different VER1 code
        0x99f,     // PolicyFail-class, formatted differently
        0x1,       // a bare failure
    ] {
        let e = retryable_tpm_err(tss_esapi::Error::Tss2Error(other.into()));
        assert!(
            !is_pcr_changed_race(&e),
            "rc {other:#x} must not be retried: {e}"
        );
    }

    // A wrapper-level error carries no response code at all.
    assert!(!is_pcr_changed_race(&retryable_tpm_err(
        tss_esapi::Error::WrapperError(tss_esapi::WrapperErrorKind::InvalidParam)
    )));
}

/// PCR drift and the counter race are different failures and must not be
/// confused: drift means the machine's state genuinely changed and the user
/// must re-arm, the race means "try again". Reporting the race as drift
/// would send someone to re-arm over a transient, and reporting drift as
/// the race would retry three times and still fail.
#[test]
fn the_counter_race_is_not_reported_as_pcr_drift() {
    let raced = retryable_tpm_err(tss_esapi::Error::Tss2Error(0x128u32.into()));
    assert!(is_pcr_changed_race(&raced));
    assert!(
        !is_pcr_mismatch(&raced),
        "the race must not masquerade as drift: {raced}"
    );
}

/// The retry loop's mechanics, with the TPM replaced by a counter.
///
/// The loop's behaviour is pinned here and the response-code mapping
/// above; `scripts/tpm-pcr-race-swtpm.sh` drives the real error through a
/// software TPM, where a PCR that moves the counter can be extended
/// without endangering objects belonging to other TPM consumers.
#[test]
fn the_retry_loop_reruns_the_attempt_and_then_gives_up() {
    let race = || retryable_tpm_err(tss_esapi::Error::Tss2Error(0x128u32.into()));
    // Ample for four instant closure calls, so the COUNT is what stops
    // the loop here and the budget gets its own test below. Deliberately
    // seconds and not hours: with the count bound removed the always-race
    // case below spins until the budget expires, and an hour-long budget
    // turns that from a fast assertion failure into a hung test run.
    const AMPLE: std::time::Duration = std::time::Duration::from_secs(2);

    // Fails twice, then succeeds: the caller must see the SUCCESS, and the
    // attempt must have run exactly three times.
    let mut calls = 0;
    let got = retry_on_pcr_race(3, AMPLE, || {
        calls += 1;
        if calls < 3 {
            Err(race())
        } else {
            Ok(calls)
        }
    });
    assert_eq!(got.unwrap(), 3);
    assert_eq!(calls, 3, "should have re-run twice after two races");

    // Always racing: bounded at limit+1 attempts, and the error that comes
    // back is the race itself, not something invented by the loop.
    let mut calls = 0;
    let err = retry_on_pcr_race(3, AMPLE, || {
        calls += 1;
        Err::<(), _>(race())
    })
    .expect_err("a permanent race must still fail");
    assert_eq!(calls, 4, "1 initial + 3 retries, then stop");
    assert!(
        is_pcr_changed_race(&err),
        "the original error survives: {err}"
    );

    // A non-race error must not be retried even once: retrying a genuine
    // policy failure would spin and delay the password fallback.
    let mut calls = 0;
    let err = retry_on_pcr_race(3, AMPLE, || {
        calls += 1;
        Err::<(), _>(Error::Tpm("unseal refused: policy fail".into()))
    })
    .expect_err("still an error");
    assert_eq!(calls, 1, "a non-race error must be returned immediately");
    assert!(!is_pcr_changed_race(&err));

    // Success first time: exactly one attempt.
    let mut calls = 0;
    assert_eq!(
        retry_on_pcr_race(3, AMPLE, || {
            calls += 1;
            Ok::<_, Error>(7)
        })
        .unwrap(),
        7
    );
    assert_eq!(calls, 1);
}

/// The time bound, which is the one that matters on a discrete TPM: three
/// retries there is roughly eight seconds, and this runs inside the PAM
/// auth stack where the login blocks on it.
///
/// A zero budget is the observable edge: the first failure is already past
/// it, so no retry may start even though the count allows three.
#[test]
fn the_retry_loop_stops_when_the_time_budget_is_spent() {
    let race = || retryable_tpm_err(tss_esapi::Error::Tss2Error(0x128u32.into()));

    let mut calls = 0;
    let err = retry_on_pcr_race(3, std::time::Duration::ZERO, || {
        calls += 1;
        Err::<(), _>(race())
    })
    .expect_err("still an error");
    assert_eq!(
        calls, 1,
        "a spent budget must stop the loop even with retries left"
    );
    assert!(is_pcr_changed_race(&err), "the original error survives");

    // And the budget must not truncate a run that is inside it: with room
    // to spare the count is what stops it.
    let mut calls = 0;
    let _ = retry_on_pcr_race(2, std::time::Duration::from_secs(3600), || {
        calls += 1;
        Err::<(), _>(race())
    });
    assert_eq!(
        calls, 3,
        "1 initial + 2 retries while well inside the budget"
    );
}

#[test]
fn policy_pcrs_parses_env() {
    // Default when unset is PCR 7.
    std::env::remove_var("IRLUME_PCRS");
    assert_eq!(policy_pcrs(), vec![7]);
}

/// Each PCR once, in the order first given; what does not parse is
/// skipped.
#[test]
fn a_pcr_list_names_each_pcr_once() {
    assert_eq!(parse_pcrs("7,0,7, 0 ,x,11"), vec![7, 0, 11]);
    assert_eq!(parse_pcrs(&"7,".repeat(10_000)), vec![7]);
    assert!(parse_pcrs("").is_empty());
}

/// Known answers computed independently from TCG Part 3 §23.7: the
/// composite over the values in ascending PCR order, whatever order the
/// list was given in.
#[test]
fn the_literal_policy_is_the_spec_policy_over_the_values_read() {
    assert_eq!(
        hex(&literal_auth_policy(&[pcr(7, 0x77)]).unwrap()),
        "584f1612373c93cb25fccd2c7dea58d5ebc61e4fec094958112f88a38c56f88c"
    );
    let two = "3ca24232249f78be2770f133f56cc0af778c790d532b223b28fb67a6fdffda27";
    assert_eq!(
        hex(&literal_auth_policy(&[pcr(0, 0x10), pcr(7, 0x77)]).unwrap()),
        two
    );
    assert_eq!(
        hex(&literal_auth_policy(&[pcr(7, 0x77), pcr(0, 0x10), pcr(7, 0x77)]).unwrap()),
        two,
        "order and a repeated PCR must not change the policy"
    );
    assert_eq!(
        literal_auth_policy(&[]).unwrap().value(),
        [0u8; 32],
        "no PCRs is a fresh session's digest"
    );
}

/// #1067: the T480's STMicroelectronics TPM stamped the policy of an empty
/// `pcrDigest` (this value, over PCR 7) on its sealed objects. The literal
/// policy must depend on the PCR value instead.
#[test]
fn the_literal_policy_is_never_the_empty_digest_policy() {
    let empty_digest_policy = "e987c3a4bc9a3d0af9c7bca78ccc78d06a7f3a7327f2074446f1d87833ea99d3";
    let empty = policy_pcr_digest(
        &Digest::try_from(vec![0u8; 32]).unwrap(),
        &[7],
        &Digest::default(),
    )
    .unwrap();
    assert_eq!(hex(&empty), empty_digest_policy);
    for byte in [0x00, 0x77, 0xff] {
        assert_ne!(
            hex(&literal_auth_policy(&[pcr(7, byte)]).unwrap()),
            empty_digest_policy
        );
    }
}

#[test]
fn a_pcr_without_a_sha256_value_refuses_the_seal() {
    let err = literal_auth_policy(&[
        pcr(0, 0x10),
        PcrValue {
            pcr: 7,
            value: Vec::new(),
        },
    ])
    .unwrap_err();
    assert!(
        err.to_string().contains("PCR 7 has no SHA-256 value"),
        "{err}"
    );
}

/// The literal seal's policy against what an unseal presents: a live
/// policy session over the same PCRs on this TPM (#1067).
#[test]
#[ignore = "needs a TPM; CI runs it by name on swtpm and on the real chip \
            (IRLUME_TCTI), and scripts/with-swtpm.sh runs it anywhere"]
fn a_literal_seal_commits_to_the_policy_a_live_session_presents() {
    let pcrs = [7, 0];
    let secret = b"irlume-literal-policy-live-match";
    let env = seal_with_pcrs(secret, &pcrs).expect("seal");
    let sealed = Public::unmarshall(&env.public).expect("sealed public");
    let mut ctx = open_context().expect("TPM context");
    let live = with_srk(&mut ctx, |ctx, srk| {
        with_session(ctx, Some(*srk), SessionType::Policy, |ctx, session| {
            let policy = PolicySession::try_from(session).map_err(tpm_err)?;
            ctx.policy_pcr(policy, Digest::default(), pcr_selection(&pcrs)?)
                .map_err(tpm_err)?;
            ctx.policy_get_digest(policy).map_err(tpm_err)
        })
    })
    .expect("live policy digest");
    drop(ctx);
    assert_eq!(
        sealed.auth_policy().value(),
        live.value(),
        "the sealed authPolicy must equal the live session's digest"
    );
    assert_eq!(&*unseal(&env).expect("unseal"), secret);
}

/// More PCRs than one `PCR_Read` answers (eight): the snapshot must still
/// return every value, in the order asked, and a seal over them must
/// commit to the policy a live session presents. swtpm only: on a real
/// machine several of these PCRs move while the system runs.
#[test]
#[ignore = "needs a TPM; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn a_pcr_snapshot_larger_than_one_read_is_complete() {
    // Held against the tests that move PCR 16, which this one reads.
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut pcrs: Vec<u32> = (0..=16).rev().collect();
    pcrs.push(23);
    let mut ctx = open_context().expect("TPM context");
    let (_, first, _) = ctx
        .pcr_read(pcr_selection(&pcrs).unwrap())
        .expect("one PCR_Read");
    let first: usize = first
        .get_selections()
        .iter()
        .map(|s| s.selected().len())
        .sum();
    assert!(
        first < pcrs.len(),
        "one PCR_Read answered all {first}: this test needs a partial answer"
    );
    let snapshot = read_pcr_values(&mut ctx, &pcrs).expect("snapshot");
    assert_eq!(
        snapshot.iter().map(|v| v.pcr).collect::<Vec<_>>(),
        pcrs,
        "values come back in the order asked"
    );
    for v in &snapshot {
        let single = read_pcr_values(&mut ctx, &[v.pcr]).expect("single read");
        assert_eq!(v.value.len(), 32, "PCR {} has a SHA-256 value", v.pcr);
        assert_eq!(
            v.value, single[0].value,
            "PCR {} matches its own read",
            v.pcr
        );
    }
    let live = with_srk(&mut ctx, |ctx, srk| {
        with_session(ctx, Some(*srk), SessionType::Policy, |ctx, session| {
            let policy = PolicySession::try_from(session).map_err(tpm_err)?;
            ctx.policy_pcr(policy, Digest::default(), pcr_selection(&pcrs)?)
                .map_err(tpm_err)?;
            ctx.policy_get_digest(policy).map_err(tpm_err)
        })
    })
    .expect("live policy digest");
    drop(ctx);
    let secret = b"irlume-eighteen-pcr-snapshot-sea";
    let env = seal_with_pcrs(secret, &pcrs).expect("seal");
    let sealed = Public::unmarshall(&env.public).expect("sealed public");
    assert_eq!(sealed.auth_policy().value(), live.value());
    assert_eq!(&*unseal(&env).expect("unseal"), secret);
}

#[test]
fn a_tpm_without_its_required_properties_is_not_identified() {
    let stm = Some(u32::from_be_bytes(*b"STM "));
    let id = identity_from(stm, [None; 4], Some(0x0001_0301)).expect("identified");
    assert_eq!((id.manufacturer.as_str(), id.vendor.as_str()), ("STM", ""));
    assert_eq!(id.firmware, (1, 769));
    let missing = identity_from(None, [None; 4], Some(1)).unwrap_err();
    assert!(missing.to_string().contains("manufacturer"), "{missing}");
    let missing = identity_from(stm, [None; 4], None).unwrap_err();
    assert!(
        missing.to_string().contains("firmware version"),
        "{missing}"
    );
}

/// Every lockout property is required, each missing one is named, and the
/// values land in the right fields.
#[test]
fn a_tpm_without_its_lockout_properties_reports_no_lockout_state() {
    let all = [Some(0x204), Some(2), Some(32), Some(7200), Some(86400)];
    let lockout = lockout_from(all, false).expect("read");
    assert!(lockout.lockout_auth_set && lockout.in_lockout);
    assert_eq!(
        (
            lockout.failed_tries,
            lockout.max_tries,
            lockout.recovery_time,
            lockout.lockout_recovery
        ),
        (2, 32, 7200, 86400)
    );
    assert!(!lockout.storage_key_no_da);
    for (i, name) in [
        "permanent attributes",
        "lockout counter",
        "maximum authorization failures",
        "lockout interval",
        "lockout recovery time",
    ]
    .into_iter()
    .enumerate()
    {
        let mut missing = all;
        missing[i] = None;
        let error = lockout_from(missing, false).unwrap_err().to_string();
        assert!(error.contains(name), "{error}");
    }
}

/// ADR-0034 §2: the objects irlume seals its secrets in are DA-exempt
/// (`noDA`), and their empty authValue cannot authorize them
/// (`userWithAuth` clear), so only their policy can. A lockout then never
/// blocks them, and no wrong secret can count against the TPM's
/// dictionary-attack counter through them.
#[test]
fn sealed_objects_are_da_exempt_and_open_only_by_policy() {
    let zero = Digest::try_from(vec![0u8; 32]).expect("digest");
    let attributes = sealed_template(zero).expect("template").object_attributes();
    assert!(attributes.no_da(), "a sealed object must have noDA");
    assert!(
        !attributes.user_with_auth(),
        "a sealed object must open only by its policy"
    );
}

/// Every irlume envelope so far is sealed under the key this template
/// derives, and CreatePrimary hashes the marshaled template into the
/// derivation, so its bytes must never change: RSA, SHA-256, fixedTPM,
/// fixedParent, sensitiveDataOrigin, userWithAuth, restricted and decrypt
/// (0x00030072), no noDA, an empty authPolicy, AES-128-CFB, a null scheme,
/// 2048 bits, the default exponent and an empty `unique`.
#[test]
fn the_original_storage_key_template_is_unchanged() {
    let bytes = srk_template()
        .expect("template")
        .marshall()
        .expect("marshal");
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, "0001000b00030072000000060080004300100800000000000000");
}

/// ADR-0034 §3.1 and its 2026-10-15 amendment: the new template is the
/// original with noDA and irlume's label in `unique`, and nothing else.
/// Without the label it would be the TCG shared template, which has the
/// same shape: only a derivation, which hashes `unique` in, tells them
/// apart.
#[test]
fn the_da_exempt_template_is_the_original_with_no_da_and_irlumes_label() {
    let original = srk_template().expect("template");
    let exempt = da_exempt_srk_template().expect("template");
    assert_eq!(
        u32::from(exempt.object_attributes()),
        u32::from(original.object_attributes()) | (1 << 10),
        "the only attribute added is noDA (bit 10)"
    );
    let (
        Public::Rsa {
            name_hashing_algorithm: original_hash,
            auth_policy: original_policy,
            parameters: original_parameters,
            ..
        },
        Public::Rsa {
            name_hashing_algorithm,
            auth_policy,
            parameters,
            unique,
            ..
        },
    ) = (&original, &exempt)
    else {
        panic!("both storage keys are RSA");
    };
    assert_eq!(name_hashing_algorithm, original_hash);
    assert_eq!(auth_policy, original_policy);
    assert_eq!(parameters, original_parameters);
    let mut label = DA_EXEMPT_SRK_LABEL.to_vec();
    label.resize(256, 0);
    assert_eq!(unique.value(), label.as_slice());

    // The derivation input, pinned: the label decides the key, so a
    // change here would leave every envelope under the new key behind.
    let marshaled = exempt.marshall().expect("marshal");
    assert_eq!(marshaled.len(), 282);
    assert_eq!(
        irlume_common::sha256_hex(&marshaled),
        "a2d290239a5dccbd8d9b4a9982352741847f55939e559d3ffc3a00b282a11543"
    );

    let shared = tcg_shared_rsa_srk_template();
    assert!(has_template_shape(&shared, &exempt));
    assert_ne!(
        shared.marshall().expect("marshal"),
        marshaled,
        "the label must make the template, and so the key, irlume's own"
    );
    assert!(
        !is_irlume_srk(&exempt).expect("shape"),
        "a DA-exempt key is never a parent for an envelope under the original key"
    );
}

/// ADR-0034 §3.2 acceptance: the new key's handle is 0x81010003 by
/// default, the one after an `IRLUME_SRK_HANDLE` override, and 0x817FFFFE
/// for an override of 0x817FFFFF; never outside the owner range. An
/// override in the platform range, outside the persistent range, or that
/// does not parse as the original key's lookup reads it (a capital `0X`
/// included, which that lookup also rejects) is refused.
#[test]
fn the_da_exempt_key_goes_next_to_the_original_key_in_the_owner_range() {
    let plan = |value| da_exempt_key_plan_for(value).map(|plan| (plan.preferred, plan.original));
    assert_eq!(plan(None), Ok((0x8101_0003, 0x8101_0002)));
    assert_eq!(plan(Some("0x81020000")), Ok((0x8102_0001, 0x8102_0000)));
    assert_eq!(plan(Some(" 81000010\n")), Ok((0x8100_0011, 0x8100_0010)));
    assert_eq!(plan(Some("0x817FFFFF")), Ok((0x817F_FFFE, 0x817F_FFFF)));
    for refused in [
        "0x81800000",
        "0x81ffffff",
        "0x01000000",
        "zz",
        "",
        "0X81010002",
    ] {
        assert!(plan(Some(refused)).is_err(), "{refused:?}");
    }
}

/// A handle scan asks again after the last handle of a page while the TPM
/// says more remain, and stops when it does not; a page that claims more
/// without moving on is an error, not an endless loop.
#[test]
fn a_persistent_handle_scan_pages_until_the_tpm_has_no_more() {
    let first = TPM2_PERSISTENT_FIRST;
    assert_eq!(
        next_handle_page(false, first, &[]).expect("last page"),
        None
    );
    assert_eq!(
        next_handle_page(false, first, &[0x8100_0001]).expect("last page"),
        None
    );
    assert_eq!(
        next_handle_page(true, first, &[0x8100_0001, 0x8101_0002]).expect("next page"),
        Some(0x8101_0003)
    );
    assert!(next_handle_page(true, first, &[]).is_err());
    assert!(next_handle_page(true, 0x8101_0003, &[0x8100_0001]).is_err());
    assert!(next_handle_page(true, first, &[TPM2_PERSISTENT_LAST]).is_err());
}

#[test]
fn property_words_read_as_trimmed_ascii() {
    assert_eq!(property_text(&[u32::from_be_bytes(*b"STM ")]), "STM");
    assert_eq!(property_text(&[u32::from_be_bytes(*b"AMD\0")]), "AMD");
    assert_eq!(
        property_text(&[
            u32::from_be_bytes(*b"SLB9"),
            u32::from_be_bytes(*b"670\0"),
            0,
            0
        ]),
        "SLB9670"
    );
    assert_eq!(property_text(&[0x0102_0304]), "");
    // swtpm's vendor string pads its words with spaces.
    assert_eq!(
        property_text(&[u32::from_be_bytes(*b"SW  "), u32::from_be_bytes(*b" TPM")]),
        "SW TPM"
    );
}

#[test]
fn the_pcr_bank_is_ready_only_with_extended_sha256_values() {
    let value = |pcr, byte: u8, len| PcrValue {
        pcr,
        value: vec![byte; len],
    };
    assert_eq!(
        classify_pcr_bank(&[value(7, 0x11, 32)]),
        PcrBankReadiness::Ready(vec![7])
    );
    assert_eq!(
        classify_pcr_bank(&[value(0, 0x11, 32), value(7, 0, 0)]),
        PcrBankReadiness::Missing(vec![7]),
        "no SHA-256 value: the bank is not active"
    );
    assert_eq!(
        classify_pcr_bank(&[value(7, 0, 32), value(11, 0, 32)]),
        PcrBankReadiness::Unextended(vec![7]),
        "a zero firmware PCR was never measured; a zero OS PCR may be unused"
    );
    assert_eq!(
        classify_pcr_bank(&[value(11, 0, 32)]),
        PcrBankReadiness::Ready(vec![11])
    );
}

/// The storage-key check reads the key a seal persisted, and swtpm's key
/// carries no ROCA fingerprint.
#[test]
#[ignore = "needs a TPM; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn the_storage_key_check_reads_the_persisted_key() {
    seal_with_pcrs(b"irlume-storage-key-check-secret!", &[7]).expect("seal");
    assert_eq!(storage_key_check().expect("check"), StorageKeyCheck::Clean);
}

/// Only a key with the ROCA fingerprint is compared with the key irlume's
/// template derives, and the comparison decides `derived`.
#[test]
fn only_a_roca_key_is_compared_with_the_derived_one() {
    assert_eq!(
        roca_verdict(false, 0x8101_0002, || panic!("a clean key is not derived")).unwrap(),
        StorageKeyCheck::Clean
    );
    for derived in [DerivedKey::Same, DerivedKey::Unaffected, DerivedKey::Other] {
        assert_eq!(
            roca_verdict(true, 0x8100_0005, || Ok(derived)).unwrap(),
            StorageKeyCheck::RocaFingerprint {
                handle: 0x8100_0005,
                derived: Some(derived)
            }
        );
    }
    assert_eq!(
        roca_verdict(true, 0x8101_0002, || Err(Error::Tpm("owner auth".into()))).unwrap(),
        StorageKeyCheck::RocaFingerprint {
            handle: 0x8101_0002,
            derived: None
        },
        "a failed comparison keeps the fingerprint"
    );
}

/// Real seal→unseal round-trip on the host TPM. Ignored by default: needs
/// /dev/tpmrm0 and write access (run as root or a tss-group member).
#[test]
#[ignore = "requires a TPM: real /dev/tpmrm0 (root), or swtpm via IRLUME_TCTI (CI does this)"]
fn seal_unseal_roundtrip_real_tpm() {
    let secret = b"irlume-keyring-secret-roundtrip!";
    let env = seal_with_pcrs(secret, &[7]).expect("seal");
    let got = unseal(&env).expect("unseal");
    assert_eq!(&*got, secret, "round-trip must match");
}

#[test]
fn an_explicit_tcti_is_the_only_candidate() {
    assert_eq!(
        tcti_candidates(Some("swtpm:host=127.0.0.1,port=2321")),
        vec!["swtpm:host=127.0.0.1,port=2321"]
    );
    assert_eq!(
        tcti_candidates(Some(TCTI_RESOURCE_MANAGER)),
        vec![TCTI_RESOURCE_MANAGER],
        "pinning the manager must not also try the raw device"
    );
}

#[test]
fn the_default_tries_the_raw_device_then_the_resource_manager() {
    assert_eq!(
        tcti_candidates(None),
        vec![TCTI_RAW_DEVICE, TCTI_RESOURCE_MANAGER]
    );
}

#[test]
fn a_failed_raw_open_falls_back_and_a_failed_fallback_reports_its_own_error() {
    let tried = std::cell::RefCell::new(Vec::new());
    let result = open_context_from(None, |tcti| {
        tried.borrow_mut().push(tcti.to_string());
        Err(Error::Tpm(format!("cannot open {tcti}")))
    });
    assert_eq!(
        tried.into_inner(),
        vec![
            TCTI_RAW_DEVICE.to_string(),
            TCTI_RESOURCE_MANAGER.to_string()
        ],
        "raw first, manager second, nothing else"
    );
    let err = match result {
        Ok(_) => panic!("both transports failed, so no context can exist"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains(TCTI_RESOURCE_MANAGER),
        "the error a caller sees is the last transport's: {err}"
    );
}

#[test]
fn an_explicit_tcti_that_fails_is_not_retried_elsewhere() {
    let tried = std::cell::RefCell::new(Vec::new());
    let result = open_context_from(Some("device:/dev/tpmrm9"), |tcti| {
        tried.borrow_mut().push(tcti.to_string());
        Err(Error::Tpm("no such device".into()))
    });
    assert_eq!(tried.into_inner(), vec!["device:/dev/tpmrm9".to_string()]);
    assert!(result.is_err());
}

#[test]
fn a_sweep_touches_only_handles_that_appeared_after_the_marker() {
    // Loaded now: a foreign session recorded at the start, plus two of ours.
    let prior = [0x0200_0000];
    let loaded = [0x0200_0000, 0x0200_0001, 0x8000_0000];
    assert_eq!(
        handles_to_flush(&loaded, &prior),
        vec![0x0200_0001, 0x8000_0000]
    );
    assert!(handles_to_flush(&prior, &prior).is_empty());
    assert!(handles_to_flush(&[], &prior).is_empty());
}

#[test]
fn the_marker_round_trips_and_ignores_garbage_lines() {
    let handles = [0x0200_0000, 0x0300_0000, 0x8000_0001];
    let text = format_marker(&handles);
    assert_eq!(parse_marker(&text), handles);
    assert_eq!(parse_marker(""), Vec::<u32>::new());
    assert_eq!(parse_marker("nonsense\n0x80000002\n"), vec![0x8000_0002]);
}

#[test]
fn no_lock_directory_means_no_marker_and_no_recovery() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let previous = std::env::var_os("IRLUME_TPM_MARKER_DIR");
    std::env::set_var("IRLUME_TPM_MARKER_DIR", "/nonexistent/irlume-marker-dir");
    let path = marker_path();
    match previous {
        Some(v) => std::env::set_var("IRLUME_TPM_MARKER_DIR", v),
        None => std::env::remove_var("IRLUME_TPM_MARKER_DIR"),
    }
    assert!(path.is_none());
}

#[test]
fn marker_helpers_reject_symlinks_writable_dirs_and_fifos_and_write_0600_atomically() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let base = std::path::PathBuf::from(crate::test_tmp_dir("tpm-marker-hardened"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Symlink directory (with and without trailing slash) must be refused.
    let link_dir = base.join("link-dir");
    let real_dir = base.join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let err = open_verified_marker_dir(&link_dir).unwrap_err();
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
        "symlink marker dir must fail with ELOOP or ENOTDIR, got: {err}"
    );
    let trailing_link_dir = std::path::PathBuf::from(format!("{}/", link_dir.display()));
    let err = open_verified_marker_dir(&trailing_link_dir).unwrap_err();
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
        "trailing-slash symlink marker dir must fail without following, got: {err}"
    );

    // Symlinked ancestor directory and non-sticky writable ancestor must be refused.
    let ancestor_link = base.join("ancestor-link");
    let ancestor_real = base.join("ancestor-real");
    let nested_leaf = ancestor_real.join("leaf");
    std::fs::create_dir_all(&nested_leaf).unwrap();
    std::fs::set_permissions(&ancestor_real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&nested_leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&ancestor_real, &ancestor_link).unwrap();
    let err = open_verified_marker_dir(&ancestor_link.join("leaf")).unwrap_err();
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
        "symlinked ancestor dir must fail, got: {err}"
    );
    let writable_ancestor = base.join("writable-ancestor");
    let writable_ancestor_leaf = writable_ancestor.join("leaf");
    std::fs::create_dir_all(&writable_ancestor_leaf).unwrap();
    std::fs::set_permissions(&writable_ancestor, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::set_permissions(
        &writable_ancestor_leaf,
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let err = open_verified_marker_dir(&writable_ancestor_leaf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // Relative paths and `..` traversals must be rejected before opening.
    assert_eq!(
        open_verified_marker_dir(std::path::Path::new("relative/dir"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        open_verified_marker_dir(&real_dir.join("../real-dir"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );

    // Group-writable leaf directory must be refused.
    let writable_dir = base.join("writable-dir");
    std::fs::create_dir_all(&writable_dir).unwrap();
    std::fs::set_permissions(&writable_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let err = open_verified_marker_dir(&writable_dir).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // Verified directory: round-trip write -> 0600 regular file -> read -> unlinkat on drop.
    let dir_fd = open_verified_marker_dir(&real_dir).expect("verified 0700 dir");
    assert_eq!(read_verified_marker(&dir_fd).unwrap(), None);
    let content = format_marker(&[0x0200_0001, 0x8000_0000]);
    let marker_id = write_verified_marker(&dir_fd, content.as_bytes()).expect("atomic 0600 write");
    let marker = real_dir.join(MARKER_FILENAME);
    let mode = std::fs::symlink_metadata(&marker).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "marker file must be created 0600");
    assert_eq!(
        read_verified_marker(&dir_fd).unwrap().as_deref(),
        Some(content.as_str())
    );
    // Dropping a RawConversation with a mismatched inode must NOT unlink a newer marker.
    drop(RawConversation {
        dir_fd: open_verified_marker_dir(&real_dir).unwrap(),
        marker_id: (marker_id.0, marker_id.1.wrapping_add(1)),
    });
    assert!(
        marker.exists(),
        "RawConversation drop must not unlink a marker with a different inode"
    );
    // Matching inode unlinks cleanly on drop.
    drop(RawConversation {
        dir_fd: open_verified_marker_dir(&real_dir).unwrap(),
        marker_id,
    });
    assert!(
        !marker.exists(),
        "RawConversation drop must unlinkat marker when inode matches"
    );

    // Pre-existing colliding temp file at the next sequence number must retry cleanly.
    let next_seq = MARKER_TEMP_SEQ.load(std::sync::atomic::Ordering::Relaxed);
    let colliding = real_dir.join(format!(
        ".{MARKER_FILENAME}.tmp-{}-{next_seq}",
        std::process::id()
    ));
    std::fs::write(&colliding, b"stale-temp").unwrap();
    let retried_id = write_verified_marker(&dir_fd, b"0x80000002\n")
        .expect("EEXIST on colliding temp filename must retry with incremented seq");
    assert_eq!(
        read_verified_marker(&dir_fd).unwrap().as_deref(),
        Some("0x80000002\n")
    );
    assert!(
        colliding.exists(),
        "retried write must leave unrelated pre-existing file untouched"
    );
    std::fs::remove_file(&colliding).unwrap();
    drop(RawConversation {
        dir_fd: open_verified_marker_dir(&real_dir).unwrap(),
        marker_id: retried_id,
    });
    assert!(!marker.exists());

    // Source invariant: TpmContext must declare `_conversation` before `ctx`
    // so Rust drops the marker while `/dev/tpm0` is still held open.
    let tpm_src = include_str!("../../tpm.rs");
    let struct_start = tpm_src
        .find("pub(crate) struct TpmContext {")
        .expect("TpmContext definition");
    let struct_body = &tpm_src[struct_start..struct_start + 500];
    let conv_pos = struct_body
        .find("_conversation: Option<RawConversation>")
        .expect("_conversation field");
    let ctx_pos = struct_body.find("ctx: Context").expect("ctx field");
    assert!(
        conv_pos < ctx_pos,
        "TpmContext must declare `_conversation` before `ctx` so the marker drops before the TPM handle"
    );

    // Symlink at marker leaf pointing to a canary must fail with ELOOP on read
    // and never overwrite the canary on atomic renameat.
    let canary = base.join("canary.txt");
    std::fs::write(&canary, b"untouched").unwrap();
    std::os::unix::fs::symlink(&canary, &marker).unwrap();
    let read_err = read_verified_marker(&dir_fd).unwrap_err();
    assert_eq!(read_err.raw_os_error(), Some(libc::ELOOP), "{read_err}");
    write_verified_marker(&dir_fd, b"0x80000001\n").expect("renameat replaces symlink safely");
    assert_eq!(std::fs::read(&canary).unwrap(), b"untouched");
    assert!(std::fs::symlink_metadata(&marker)
        .unwrap()
        .file_type()
        .is_file());
    std::fs::remove_file(&marker).unwrap();

    // FIFO at marker leaf must fail non-blockingly on read.
    let fifo_c = std::ffi::CString::new(marker.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `fifo_c` is a valid NUL-terminated path for `mkfifo`.
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let fifo_err = read_verified_marker(&dir_fd).unwrap_err();
    assert_eq!(
        fifo_err.kind(),
        std::io::ErrorKind::InvalidData,
        "{fifo_err}"
    );
    std::fs::remove_file(&marker).unwrap();

    // Oversized marker must be rejected by bounded read.
    std::fs::write(&marker, vec![b'0'; MARKER_MAX_BYTES + 1]).unwrap();
    let big_err = read_verified_marker(&dir_fd).unwrap_err();
    assert_eq!(big_err.kind(), std::io::ErrorKind::InvalidData, "{big_err}");

    let _ = std::fs::remove_dir_all(&base);
}

/// The crash-recovery path, for real, with the ownership rule: first a
/// foreign raw client leaves an HMAC session loaded and exits; then a child
/// on the production path records the marker (the foreign session is in
/// it), leaks a policy session and a transient object, and exits without
/// a single flush. The next production open must sweep exactly irlume's
/// two leaks, leave the foreign session loaded, remove
/// the stale marker, and a full unseal must still succeed afterwards.
#[test]
#[ignore = "requires the raw TPM device (root); leaks and then reclaims chip slots on purpose"]
fn a_raw_open_sweeps_handles_a_dead_process_left_loaded() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let previous_tcti = std::env::var_os("IRLUME_TCTI");
    let previous_dir = std::env::var_os("IRLUME_TPM_MARKER_DIR");
    let marker_dir = std::path::PathBuf::from(crate::test_tmp_dir("tpm-marker"));
    let _ = std::fs::remove_dir_all(&marker_dir);
    std::fs::create_dir_all(&marker_dir).expect("marker dir");
    std::fs::set_permissions(
        &marker_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("marker dir 0700");
    std::env::remove_var("IRLUME_TCTI");
    std::env::set_var("IRLUME_TPM_MARKER_DIR", &marker_dir);
    let marker = marker_dir.join("tpm-raw-conversation");
    let raw = || {
        let conf = TctiNameConf::from_str(TCTI_RAW_DEVICE).map_err(tpm_err)?;
        Context::new(conf).map_err(tpm_err)
    };
    let encode = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let run_child = |mode: &str, env: &SealedEnvelope| -> Result<()> {
        let exe = std::env::current_exe().map_err(|e| Error::Io(e.to_string()))?;
        let status = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "tpm::tests::leak_raw_handles_then_exit_helper",
                "--test-threads=1",
            ])
            .env("IRLUME_TEST_LEAK_RAW_HANDLES", mode)
            .env("IRLUME_TEST_LEAK_PUBLIC", encode(&env.public))
            .env("IRLUME_TEST_LEAK_PRIVATE", encode(&env.private))
            .env("IRLUME_TPM_MARKER_DIR", &marker_dir)
            .env_remove("IRLUME_TCTI")
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| Error::Io(e.to_string()))?;
        assert!(status.success(), "leak helper ({mode}) exited {status}");
        Ok(())
    };
    let flush_everything = |ctx: &mut Context| -> Result<()> {
        for range in SWEEP_RANGES {
            for handle in loaded_handles(ctx, range)? {
                if let Ok(object) = ctx.tr_from_tpm_public(handle) {
                    let _ = ctx.flush_context(object);
                }
            }
        }
        Ok(())
    };
    let outcome = (|| -> Result<()> {
        // Start from a clean chip: a failed earlier run of this test may
        // have left its fixtures loaded, and the preconditions are exact.
        let mut cleaner = raw()?;
        flush_everything(&mut cleaner)?;
        assert!(
            loaded_handle_numbers(&mut cleaner)?.is_empty(),
            "chip clean at start"
        );
        drop(cleaner);
        // Sealed before any child holds the exclusive device.
        let env = seal_with_pcrs(b"leak-fixture", &[7])?;
        assert!(!marker.exists(), "a normal conversation leaves no marker");

        run_child("foreign", &env)?;
        let mut observer = raw()?;
        let foreign = loaded_handle_numbers(&mut observer)?;
        drop(observer);
        assert_eq!(
            foreign.len(),
            1,
            "precondition: one foreign session loaded: {foreign:x?}"
        );

        run_child("leak", &env)?;
        assert!(
            marker.exists(),
            "the dead conversation left its marker behind"
        );
        assert_eq!(
            parse_marker(&std::fs::read_to_string(&marker).map_err(|e| Error::Io(e.to_string()))?),
            foreign,
            "the marker recorded the foreign session as prior state"
        );
        let mut observer = raw()?;
        let before = loaded_handle_numbers(&mut observer)?;
        drop(observer);
        assert_eq!(
            before.len(),
            3,
            "precondition: foreign + two of ours loaded, saw {before:x?}"
        );

        // The production open: recover, then usable.
        let mut ctx = open_context()?;
        let after = loaded_handle_numbers(&mut ctx)?;
        assert_eq!(
            after, foreign,
            "exactly irlume's leaks were swept; the foreign session survived"
        );
        assert!(marker.exists(), "this conversation holds its own marker");
        let _ = read_pcr_values(&mut ctx, &[7])?;
        drop(ctx);
        assert!(!marker.exists(), "a normal exit removed the marker");

        let got = unseal(&env)?;
        assert_eq!(&*got, b"leak-fixture");

        // Clean up the foreign session we planted (it is ours to flush).
        let mut cleaner = raw()?;
        flush_everything(&mut cleaner)?;
        assert!(
            loaded_handle_numbers(&mut cleaner)?.is_empty(),
            "left the chip clean"
        );
        Ok(())
    })();
    match previous_tcti {
        Some(v) => std::env::set_var("IRLUME_TCTI", v),
        None => std::env::remove_var("IRLUME_TCTI"),
    }
    match previous_dir {
        Some(v) => std::env::set_var("IRLUME_TPM_MARKER_DIR", v),
        None => std::env::remove_var("IRLUME_TPM_MARKER_DIR"),
    }
    let _ = std::fs::remove_dir_all(&marker_dir);
    outcome.expect("foreign preserved, own leaks swept, reuse over the raw device");
}

/// The production default (raw device, manager fallback) against the host
/// TPM: a seal→unseal round trip with `IRLUME_TCTI` unset. On a machine
/// where the raw device opens this exercises the stale-slot sweep and the
/// exclusive-open path; where it does not, the fallback. Either way the
/// secret must come back intact.
#[test]
#[ignore = "requires a real TPM (root); run with IRLUME_TCTI unset so the default transport order is exercised"]
fn seal_unseal_roundtrip_default_transport_order() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let previous = std::env::var_os("IRLUME_TCTI");
    std::env::remove_var("IRLUME_TCTI");
    let secret = b"irlume-transport-order-roundtrip";
    let outcome = seal_with_pcrs(secret, &[7]).and_then(|env| unseal(&env));
    match previous {
        Some(v) => std::env::set_var("IRLUME_TCTI", v),
        None => std::env::remove_var("IRLUME_TCTI"),
    }
    let got = outcome.expect("seal then unseal over the default transport order");
    assert_eq!(&*got, secret, "round-trip must match");
}

/// The uninstall path's TPM cleanup (audit F4, 2026-09-17): after a seal
/// persisted the SRK, eviction must remove exactly our key, and a second
/// call must report the already-clean state. The Foreign arm is exercised
/// for real: an ordinary RSA key CREATED under a parent carries an
/// RNG-drawn modulus while sharing our exact public template - the
/// same-template different-modulus key the #757 review asked for - and it
/// must be left untouched.
#[test]
#[ignore = "requires a TPM: real /dev/tpmrm0 (root), or swtpm via IRLUME_TCTI (CI does this)"]
fn evict_persistent_srk_removes_ours_then_reports_absent() {
    // Persist the SRK the way production does: first seal derives and
    // evict-controls it to the persistent handle.
    let env = seal_with_pcrs(b"srk-eviction-probe", &[7]).expect("seal to persist the SRK");
    drop(unseal(&env).expect("unseal probe"));
    assert_eq!(
        evict_persistent_srk().expect("evict after persisting"),
        SrkEviction::Evicted,
        "our persisted SRK must be evicted"
    );
    assert_eq!(
        evict_persistent_srk().expect("second evict"),
        SrkEviction::Absent,
        "a clean handle must report Absent, not an error"
    );
}

/// The check the ROCA advice relies on: irlume's own persisted SRK is the
/// key its template derives; a key with irlume's template planted at the
/// handle is not, though irlume would seal under it.
#[test]
#[ignore = "needs a TPM; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_the_derived_key_check_tells_a_planted_key_from_irlumes() {
    let persisted = || {
        let mut ctx = open_context().expect("context");
        let wanted = TpmHandle::Persistent(persistent_srk_handle().expect("handle"));
        let object = ctx.tr_from_tpm_public(wanted).expect("a key at the handle");
        let (public, _, _) = ctx
            .read_public(KeyHandle::from(ESYS_TR::from(object)))
            .expect("read public");
        (ctx, public)
    };
    seal_with_pcrs(b"irlume-derived-key-check-secret!", &[7]).expect("seal");
    let (mut ctx, public) = persisted();
    assert_eq!(
        derived_srk(&mut ctx, &public).expect("derive"),
        DerivedKey::Same
    );
    drop(ctx);

    plant_foreign_key_at_srk_handle(srk_template().expect("template"));
    let (mut ctx, public) = persisted();
    assert!(is_irlume_srk(&public).expect("template check"));
    // swtpm derives no key with the ROCA fingerprint.
    assert_eq!(
        derived_srk(&mut ctx, &public).expect("derive"),
        DerivedKey::Unaffected
    );
    drop(ctx);
    remove_foreign_key_at_srk_handle();
}

/// A foreign RSA-2048 key with our exact template at our handle must
/// survive an eviction attempt (the destructive-path identity contract).
#[test]
#[ignore = "requires a TPM: real /dev/tpmrm0 (root), or swtpm via IRLUME_TCTI (CI does this)"]
fn evict_persistent_srk_never_touches_a_same_template_foreign_key() {
    plant_foreign_key_at_srk_handle(srk_template().expect("template"));
    assert_eq!(
        evict_persistent_srk().expect("evict probe"),
        SrkEviction::Foreign,
        "a same-template key with a foreign modulus must be reported, never evicted"
    );

    // The foreign key is still there; remove it so the instance is clean,
    // then the handle reports Absent as the post-uninstall state.
    remove_foreign_key_at_srk_handle();
    assert_eq!(
        evict_persistent_srk().expect("post-cleanup probe"),
        SrkEviction::Absent
    );
}

/// ADR-0034 §3 and its 2026-10-15 amendment: the DA-exempt key is found
/// at any owner handle and evicted, while another stack's TCG storage key
/// (systemd's RSA key at 0x81000001) and a key with irlume's DA-exempt
/// template but a random modulus stay. The label gives irlume a key of its
/// own, so the TCG key's modulus differs from irlume's.
///
/// swtpm only. The fixture persists keys at three fixed handles and
/// evicts what is there afterwards, and the eviction under test removes
/// irlume's DA-exempt key wherever it is. On a real machine 0x81000001
/// usually holds systemd's storage key, so the test refuses any transport
/// but swtpm ([`open_context`] obeys an explicit `IRLUME_TCTI` alone), and
/// any handle of its own that is already taken, before it writes anything.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_only_irlumes_da_exempt_key_is_evicted() {
    const SHARED: u32 = 0x8100_0001;
    const OURS: u32 = 0x8101_0003;
    const PLANTED: u32 = 0x8101_0004;
    assert!(
        std::env::var("IRLUME_TCTI").is_ok_and(|tcti| tcti.starts_with("swtpm:")),
        "this fixture writes persistent handles: run it on swtpm, never on a real TPM"
    );
    let exempt = da_exempt_srk_template().expect("template");
    let mut ctx = open_context().expect("context");
    let taken: Vec<String> = persistent_handles(&mut ctx)
        .expect("handle scan")
        .into_iter()
        .filter(|handle| [SHARED, OURS, PLANTED].contains(handle))
        .map(|handle| format!("{handle:#010x}"))
        .collect();
    assert!(
        taken.is_empty(),
        "the fixture's handles {} are taken; it touches nothing it did not place",
        taken.join(", ")
    );
    let (shared, shared_public) =
        create_storage_key(&mut ctx, tcg_shared_rsa_srk_template()).expect("TCG storage key");
    persist_at(&mut ctx, shared, SHARED);
    let (ours, ours_public) = create_storage_key(&mut ctx, exempt.clone()).expect("irlume's key");
    persist_at(&mut ctx, ours, OURS);
    let parent = create_srk(&mut ctx).expect("transient parent");
    let planted = ctx
        .execute_with_nullauth_session(|ctx| {
            let created = ctx.create(parent, exempt, None, None, None, None)?;
            ctx.load(parent, created.out_private, created.out_public)
        })
        .expect("planted key");
    persist_at(&mut ctx, planted, PLANTED);
    let _ = ctx.flush_context(parent.into());
    drop(ctx);

    let first = evict_da_exempt_srks();
    let second = evict_da_exempt_srks();
    let left = open_context().and_then(|mut ctx| persistent_handles(&mut ctx));
    for handle in [SHARED, OURS, PLANTED] {
        evict_fixture_at(handle);
    }

    assert_ne!(
        rsa_modulus(&shared_public),
        rsa_modulus(&ours_public),
        "the TCG template and irlume's must derive different keys"
    );
    assert_eq!(first.expect("first scan"), vec![OURS]);
    assert_eq!(second.expect("second scan"), Vec::<u32>::new());
    let left = left.expect("handle scan");
    assert!(left.contains(&SHARED), "another stack's key stays");
    assert!(left.contains(&PLANTED), "a key with another modulus stays");
    assert!(!left.contains(&OURS));
}

/// #1088 on swtpm: uninstall evicts both storage keys through the TPM
/// transport and original-key handle irlumed's unit names, which this
/// process need not carry. With this process's own `IRLUME_TCTI` pointing
/// nowhere (so nothing can reach another TPM by accident) and no
/// `IRLUME_SRK_HANDLE`, the explicit transport and a handle other than the
/// default reach both keys, and a second pass finds the handle clean.
/// Through the same transport, of the keys a record keeps (ADR-0034,
/// Phase 3 amendment, "Uninstall") only the one no derivation gives, a
/// key with the DA-exempt template's shape and a random modulus as a
/// superseded weak key is, is still persisted afterwards.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_uninstall_evicts_both_keys_through_the_transport_irlumed_names() {
    const ORIGINAL: u32 = 0x8101_0010;
    const DA_EXEMPT: u32 = 0x8101_0011;
    const SUPERSEDED: u32 = 0x8101_0012;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let before = handles();
    assert!(
        [ORIGINAL, DA_EXEMPT, SUPERSEDED]
            .iter()
            .all(|handle| !before.contains(handle)),
        "the handles this test uses are taken: {before:x?}"
    );
    {
        let mut ctx = open_context().expect("context");
        let original = create_srk(&mut ctx).expect("the original template's key");
        persist_at(&mut ctx, original, ORIGINAL);
        let template = da_exempt_srk_template().expect("template");
        let (da_exempt, _) = create_storage_key(&mut ctx, template).expect("the DA-exempt key");
        persist_at(&mut ctx, da_exempt, DA_EXEMPT);
    }
    persist_child_at(da_exempt_srk_template().expect("template"), SUPERSEDED);
    let kept: Vec<storage_key::KeptKey> = [
        (storage_key::KeptKeyRole::Original, ORIGINAL),
        (storage_key::KeptKeyRole::DaExempt, DA_EXEMPT),
        (storage_key::KeptKeyRole::Superseded, SUPERSEDED),
    ]
    .into_iter()
    .map(|(role, handle)| storage_key::KeptKey {
        role,
        handle,
        name: storage_key::hex(&name_at_handle(handle).expect("a persisted key")),
    })
    .collect();
    let tcti = std::env::var("IRLUME_TCTI").expect("the swtpm transport");
    let handle_override = std::env::var_os("IRLUME_SRK_HANDLE");
    std::env::remove_var("IRLUME_SRK_HANDLE");
    let (kept_before, da_exempt, original, again, left) = {
        let _nowhere = crate::testenv::NoTpm::set();
        let handle = srk_handle_for(Some("0x81010010"));
        (
            storage_key::still_persisted_through(Some(&tcti), &kept),
            evict_da_exempt_srks_through(Some(&tcti)),
            evict_persistent_srk_through(Some(&tcti), handle),
            evict_persistent_srk_through(Some(&tcti), srk_handle_for(Some("81010010"))),
            storage_key::still_persisted_through(Some(&tcti), &kept),
        )
    };
    if let Some(value) = handle_override {
        std::env::set_var("IRLUME_SRK_HANDLE", value);
    }
    evict_fixture_at(ORIGINAL);
    evict_fixture_at(DA_EXEMPT);
    evict_fixture_at(SUPERSEDED);
    let after = handles();

    assert_eq!(kept_before.expect("the kept keys"), kept);
    assert_eq!(da_exempt.expect("the DA-exempt scan"), vec![DA_EXEMPT]);
    assert_eq!(original.expect("the original key"), SrkEviction::Evicted);
    assert_eq!(again.expect("a second pass"), SrkEviction::Absent);
    assert_eq!(
        left.expect("the kept keys"),
        vec![kept[2].clone()],
        "only the key no derivation gives is left"
    );
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

#[test]
fn parse_envelope_fields_exercises_valid_and_malformed_envelope_parsers() {
    let valid_public = sealed_template(Digest::try_from(vec![0x11u8; 32]).unwrap())
        .expect("sealed template")
        .marshall()
        .expect("marshall public");
    let valid = SealedEnvelope {
        version: crate::envelope::CURRENT_VERSION,
        policy: PolicyKind::Authorized {
            pubkey_pem: RSA_PUB_FIXTURE.to_owned(),
            policy_ref: vec![0x01, 0x02],
        },
        secret: crate::envelope::SecretKind::LoginPassword,
        pcrs: vec![11],
        public: valid_public.clone(),
        private: vec![0xaa, 0xbb, 0xcc],
        pcr_values: Vec::new(),
        password_wrap: None,
        uid: Some(1000),
        parent: Some(crate::envelope::ParentKey {
            handle: 0x8100_0010,
            name: format!("000b{}", "22".repeat(32)),
        }),
    };

    let json = serde_json::to_vec(&valid).expect("serialize envelope");
    let parsed: SealedEnvelope = serde_json::from_slice(&json).expect("deserialize slice");
    let (res, opened) = contexts_opened_during(|| {
        parsed.validate_version()?;
        let _ = parsed.strength_rank();
        parse_envelope_fields(&parsed)
    });
    assert_eq!(opened, 0, "pure envelope parser must never open a TPM");
    res.expect("valid Authorized envelope passes every pure parser");

    // Bad version.
    let mut bad_ver = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    bad_ver.version = 99;
    assert!(matches!(
        parse_envelope_fields(&bad_ver),
        Err(Error::Protocol(_))
    ));

    // Bad TPM2B_PUBLIC bytes.
    let mut bad_pub = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    bad_pub.public = vec![0xff, 0x00, 0x01];
    assert!(matches!(
        parse_envelope_fields(&bad_pub),
        Err(Error::Tpm(_))
    ));

    // Oversized TPM2B_PRIVATE bytes rejected by Private::try_from.
    let mut bad_priv = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    bad_priv.private = vec![0xaa; 4096];
    assert!(matches!(
        parse_envelope_fields(&bad_priv),
        Err(Error::Tpm(_))
    ));

    // Bad parent.name hex.
    let mut bad_parent = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    bad_parent.parent.as_mut().unwrap().name = "not-hex!".into();
    assert!(matches!(
        parse_envelope_fields(&bad_parent),
        Err(Error::Protocol(_))
    ));

    // Non-RSA SPKI PEM (EC P-256) and garbage PEM.
    const EC_P256_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEV3L0Z1N2w5f8+8n3y4l9v7nQ6zX2\n\
u1q0Q9K3x9t2o1p8Z7s4x5v2c6b9m0n1r2t3y4u5i6o7p8a9s0d1f2g3h4j5k6l7\n\
mw==\n\
-----END PUBLIC KEY-----\n";
    let mut ec_pem = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    ec_pem.policy = PolicyKind::Authorized {
        pubkey_pem: EC_P256_PEM.to_owned(),
        policy_ref: Vec::new(),
    };
    assert!(matches!(
        parse_envelope_fields(&ec_pem),
        Err(Error::Policy(_))
    ));

    // Combined malformed public + parent + PEM must still exercise all parsers without panicking.
    let mut all_bad = serde_json::from_slice::<SealedEnvelope>(&json).unwrap();
    all_bad.public = vec![0x00];
    all_bad.parent.as_mut().unwrap().name = "abc".into();
    all_bad.policy = PolicyKind::Authorized {
        pubkey_pem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n".into(),
        policy_ref: Vec::new(),
    };
    let (res, opened) = contexts_opened_during(|| parse_envelope_fields(&all_bad));
    assert_eq!(opened, 0);
    assert!(res.is_err());

    // Shipped fuzz seeds for Authorized and PcrlockNv must parse cleanly through every field parser.
    for seed in [
        include_bytes!("../../../../../fuzz/seeds/sealed_envelope/authorized.json").as_slice(),
        include_bytes!("../../../../../fuzz/seeds/sealed_envelope/pcrlock.json").as_slice(),
    ] {
        let env: SealedEnvelope = serde_json::from_slice(seed).expect("seed json");
        parse_envelope_fields(&env).expect("shipped fuzz seed passes pure parsers");
    }
}
