use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use pki_types::ServerName;

use super::support::*;
use super::*;
use crate::crypto::{GetRandomFailed, SecureRandom};
use crate::dfm::{
    DfmCipherSuiteEntry, DfmEchGreaseSpec, DfmError, DfmExtensionTemplate, DfmKeyShareEntry,
    DfmNamedGroupEntry, DfmProfile, DfmSessionIdMode, DfmSignatureSchemeEntry, DfmVersionEntry,
    GREASE_VALUES, default_provider, is_grease, kx_group,
};
use crate::enums::SignatureScheme;
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::Codec;
use crate::msgs::enums::NamedGroup;
use crate::msgs::handshake::{HelloRetryRequest, HelloRetryRequestExtensions, SessionId};
use crate::{CipherSuite, Error, PeerMisbehaved, ProtocolVersion, version};

#[test]
fn c05_per_connection_material_isolation_and_controlled_rng_grease_redraw() {
    // 1. Controlled deterministic RNG proves GREASE redraws per connection across ALL sites
    // and naturally allows collisions in the 16-value GREASE space (Contract #3).
    #[derive(Debug)]
    struct ControlledRng {
        fill_byte: AtomicUsize,
    }

    impl SecureRandom for ControlledRng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            let b = (self.fill_byte.load(Ordering::SeqCst) & 0xff) as u8;
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = b.wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    static CONTROLLED_RNG: ControlledRng = ControlledRng {
        fill_byte: AtomicUsize::new(0),
    };

    let controlled_provider = CryptoProvider {
        secure_random: &CONTROLLED_RNG,
        ..default_provider()
    };
    let profile = chrome_159_synthetic_profile();
    let cfg = make_dfm_client_config(
        controlled_provider,
        crate::DEFAULT_VERSIONS,
        profile.clone(),
        vec![b"h2".to_vec()],
    );

    let capture_ch = |seed: usize| -> RawParsedClientHello {
        CONTROLLED_RNG
            .fill_byte
            .store(seed, Ordering::SeqCst);
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        parse_raw_client_hello(&wire)
    };

    let ch_seed0 = capture_ch(0);
    let ch_seed5 = capture_ch(5);
    let ch_seed0_again = capture_ch(0);

    // Different RNG outputs redraw ALL GREASE sites cleanly.
    assert_eq!(ch_seed0.cipher_suites[0], GREASE_VALUES[0]);
    assert_eq!(ch_seed5.cipher_suites[0], GREASE_VALUES[5]);
    assert_ne!(ch_seed0.cipher_suites[0], ch_seed5.cipher_suites[0]);
    assert_ne!(
        ch_seed0.supported_groups().unwrap()[0],
        ch_seed5.supported_groups().unwrap()[0]
    );
    assert_ne!(
        ch_seed0.supported_versions().unwrap()[0],
        ch_seed5.supported_versions().unwrap()[0]
    );
    assert_ne!(ch_seed0.extension_types()[0], ch_seed5.extension_types()[0]);
    assert_ne!(
        ch_seed0.extension_types()[18],
        ch_seed5.extension_types()[18]
    );
    // Same RNG output produces a natural collision (no artificial sticky ban across connections).
    assert_eq!(ch_seed0.cipher_suites[0], ch_seed0_again.cipher_suites[0]);
    assert_eq!(
        ch_seed0.extension_types()[0],
        ch_seed0_again.extension_types()[0]
    );

    // 2. Real SystemRandom with shared Arc<DfmProfile>: all per-connection material is strictly unique.
    let real_cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        profile,
        vec![b"h2".to_vec()],
    );
    let mut samples = Vec::new();
    for _ in 0..4 {
        let mut c =
            ClientConnection::new(real_cfg.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut w = Vec::new();
        c.write_tls(&mut w).unwrap();
        samples.push(parse_raw_client_hello(&w));
    }
    for i in 0..samples.len() {
        assert_eq!(samples[i].session_id.len(), 32);
        for j in (i + 1)..samples.len() {
            assert_ne!(samples[i].random, samples[j].random);
            assert_ne!(samples[i].session_id, samples[j].session_id);
            assert_ne!(
                samples[i].key_shares().unwrap()[1].1,
                samples[j].key_shares().unwrap()[1].1
            );
            assert_ne!(
                samples[i].key_shares().unwrap()[2].1,
                samples[j].key_shares().unwrap()[2].1
            );
            assert_ne!(samples[i].ext(65037), samples[j].ext(65037));
        }
    }

    // 3. Empty session_id_mode emits 0-byte legacy_session_id.
    let mut empty_sid_profile = minimal_tls13_dfm_profile();
    empty_sid_profile.session_id_mode = DfmSessionIdMode::Empty;
    let empty_cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        empty_sid_profile,
        Vec::new(),
    );
    let mut c_empty =
        ClientConnection::new(empty_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w_empty = Vec::new();
    c_empty.write_tls(&mut w_empty).unwrap();
    assert!(
        parse_raw_client_hello(&w_empty)
            .session_id
            .is_empty()
    );
}

#[test]
fn r6_multi_grease_slots_distinct_per_list_reused_in_ch2_and_signature_grease_redraw() {
    // 1. >16 GREASE slots in any single list is unsatisfiable -> rejected before send.
    {
        let mut p = minimal_tls13_dfm_profile();
        let mut suites = vec![DfmCipherSuiteEntry::Grease; GREASE_VALUES.len() + 1];
        suites.push(DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ));
        p.cipher_suites = suites;
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert!(matches!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(_)))
        ));
    }

    // 2. Constant-byte RNG: multiple GREASE slots within EVERY list stay distinct,
    //    reused verbatim in CH2, redraw on seed change (including signature_algorithms),
    //    and naturally collide across independent connections with identical RNG output.
    #[derive(Debug)]
    struct ConstRng {
        byte: AtomicUsize,
    }
    impl SecureRandom for ConstRng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            buf.fill((self.byte.load(Ordering::SeqCst) & 0xff) as u8);
            Ok(())
        }
    }
    static CONST_RNG: ConstRng = ConstRng {
        byte: AtomicUsize::new(0),
    };

    let multi_grease_profile = DfmProfile {
        session_id_mode: DfmSessionIdMode::Random32,
        cipher_suites: vec![
            DfmCipherSuiteEntry::Grease,
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
            DfmCipherSuiteEntry::Grease,
        ],
        extensions: vec![
            DfmExtensionTemplate::Grease { payload_len: 0 },
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::SupportedGroups(vec![
                DfmNamedGroupEntry::Grease,
                DfmNamedGroupEntry::Group(NamedGroup::X25519),
                DfmNamedGroupEntry::Grease,
                DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
            ]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![
                DfmSignatureSchemeEntry::Grease,
                DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                DfmSignatureSchemeEntry::Grease,
            ]),
            DfmExtensionTemplate::KeyShare(vec![
                DfmKeyShareEntry::Grease,
                DfmKeyShareEntry::Group(NamedGroup::X25519),
                DfmKeyShareEntry::Grease,
            ]),
            DfmExtensionTemplate::SupportedVersions(vec![
                DfmVersionEntry::Grease,
                DfmVersionEntry::Version(ProtocolVersion::TLSv1_3),
                DfmVersionEntry::Grease,
            ]),
            DfmExtensionTemplate::Grease { payload_len: 1 },
        ],
    };

    let controlled_provider = CryptoProvider {
        secure_random: &CONST_RNG,
        ..default_provider()
    };
    let cfg = make_dfm_client_config(
        controlled_provider,
        &[&version::TLS13],
        multi_grease_profile,
        Vec::new(),
    );

    let emit = |seed: usize| -> (ClientConnection, RawParsedClientHello) {
        CONST_RNG
            .byte
            .store(seed, Ordering::SeqCst);
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w = Vec::new();
        client.write_tls(&mut w).unwrap();
        let ch = parse_raw_client_hello(&w);
        (client, ch)
    };

    let (mut c0, ch0) = emit(0);
    let (_, ch5) = emit(5);
    let (_, ch0_again) = emit(0);

    // Within a single CH, every multi-GREASE list has strictly distinct codepoints.
    assert!(is_grease(ch0.cipher_suites[0]) && is_grease(ch0.cipher_suites[2]));
    assert_ne!(ch0.cipher_suites[0], ch0.cipher_suites[2]);

    let g0 = ch0.supported_groups().unwrap();
    assert!(is_grease(g0[0]) && is_grease(g0[2]));
    assert_ne!(g0[0], g0[2]);
    let ks0 = ch0.key_shares().unwrap();
    assert_eq!(ks0[0].0, g0[0]);
    assert_eq!(ks0[2].0, g0[2]);

    let s0 = ch0.signature_algorithms().unwrap();
    assert!(is_grease(s0[0]) && is_grease(s0[2]));
    assert_ne!(s0[0], s0[2]);

    let v0 = ch0.supported_versions().unwrap();
    assert!(is_grease(v0[0]) && is_grease(v0[2]));
    assert_ne!(v0[0], v0[2]);

    let e0 = ch0.extension_types();
    assert!(is_grease(e0[0]) && is_grease(e0[6]));
    assert_ne!(e0[0], e0[6]);

    // Different RNG seeds redraw ALL 5 sites including signature_algorithms.
    assert_ne!(ch0.cipher_suites[0], ch5.cipher_suites[0]);
    assert_ne!(g0[0], ch5.supported_groups().unwrap()[0]);
    assert_ne!(s0[0], ch5.signature_algorithms().unwrap()[0]);
    assert_ne!(v0[0], ch5.supported_versions().unwrap()[0]);
    assert_ne!(e0[0], ch5.extension_types()[0]);

    // Natural cross-connection collision allowed when RNG emits identical bytes.
    assert_eq!(ch0.cipher_suites, ch0_again.cipher_suites);
    assert_eq!(ch0.signature_algorithms(), ch0_again.signature_algorithms());

    // Pure-cookie HRR CH2 reuses EVERY multi-GREASE mapping identically.
    let hrr = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::read_bytes(&{
                    let mut v = vec![ch0.session_id.len() as u8];
                    v.extend_from_slice(&ch0.session_id);
                    v
                })
                .unwrap(),
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                extensions: HelloRetryRequestExtensions {
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    cookie: Some(PayloadU16::new(vec![1, 2, 3, 4])),
                    key_share: None,
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };
    c0.read_tls(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    c0.process_new_packets().unwrap();
    let mut ch2_wire = Vec::new();
    c0.write_tls(&mut ch2_wire).unwrap();
    let ch2 = parse_raw_client_hello(&ch2_wire);
    assert_eq!(ch2.cipher_suites, ch0.cipher_suites);
    assert_eq!(ch2.supported_groups(), ch0.supported_groups());
    assert_eq!(ch2.key_shares(), ch0.key_shares());
    assert_eq!(ch2.signature_algorithms(), ch0.signature_algorithms());
    assert_eq!(ch2.supported_versions(), ch0.supported_versions());
    assert_eq!(
        &ch2.extension_types()[..7],
        ch0.extension_types().as_slice()
    );
}

#[test]
fn l2_ech_grease_wire_alignment_hrr_reuse_and_invalid_params() {
    // 1. Exact wire layout alignment across AEAD IDs (0x0001 AES-128-GCM,
    //    0x0003 ChaCha20Poly1305) and valid enc_len / payload_len combinations
    //    (including Chrome 159 `144`, plus `176`, `208`, `1`, `512`, `enc_len=0/32/128`).
    let valid_specs = [
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: 144,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0003,
            enc_len: 32,
            payload_len: 144,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0003,
            enc_len: 32,
            payload_len: 176,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0002,
            aead_id: 0x0002,
            enc_len: 0,
            payload_len: 1,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0003,
            aead_id: 0x0003,
            enc_len: 128,
            payload_len: 512,
        },
    ];

    for spec in valid_specs {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::EchGrease(spec));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());

        let mut c1 =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut c2 =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w1 = Vec::new();
        let mut w2 = Vec::new();
        c1.write_tls(&mut w1).unwrap();
        c2.write_tls(&mut w2).unwrap();
        let ch1 = parse_raw_client_hello(&w1);
        let ch2 = parse_raw_client_hello(&w2);

        let body1 = ch1
            .ext(65037)
            .expect("ECH GREASE 65037 must be emitted");
        let body2 = ch2
            .ext(65037)
            .expect("ECH GREASE 65037 must be emitted");

        let expected_len = 10 + usize::from(spec.enc_len) + usize::from(spec.payload_len);
        assert_eq!(body1.len(), expected_len);
        assert_eq!(body1[0], 0x00, "ECHClientHelloType must be outer(0)");
        assert_eq!(u16::from_be_bytes([body1[1], body1[2]]), spec.kdf_id);
        assert_eq!(u16::from_be_bytes([body1[3], body1[4]]), spec.aead_id);
        assert_eq!(u16::from_be_bytes([body1[6], body1[7]]), spec.enc_len);
        let pay_off = 8 + usize::from(spec.enc_len);
        assert_eq!(
            u16::from_be_bytes([body1[pay_off], body1[pay_off + 1]]),
            spec.payload_len
        );
        assert_eq!(body1[pay_off + 2..].len(), usize::from(spec.payload_len));
        if spec.payload_len >= 16 {
            assert_ne!(
                body1, body2,
                "per-connection ECH GREASE must be freshly random"
            );
        }
    }

    // 2. HRR CH2 verbatim reuse for ChaCha20Poly1305 (aead_id = 0x0003, payload_len = 176).
    {
        let spec = DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0003,
            enc_len: 32,
            payload_len: 176,
        };
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::EchGrease(spec));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());

        #[allow(deprecated)]
        let p256_srv = CryptoProvider {
            kx_groups: vec![kx_group::SECP256R1],
            ..crate::crypto::ring::default_provider()
        };
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server =
            ServerConnection::new(make_server_config(p256_srv, &[&version::TLS13])).unwrap();
        let ch1 =
            parse_raw_client_hello(&transfer_client_to_server(&mut client, &mut server).unwrap());
        let _ = transfer_server_to_client(&mut server, &mut client).unwrap();
        let ch2 =
            parse_raw_client_hello(&transfer_client_to_server(&mut client, &mut server).unwrap());
        assert_eq!(ch2.ext(65037), ch1.ext(65037));
        assert_eq!(ch2.ext(65037).unwrap().len(), 10 + 32 + 176);
        complete_handshake(&mut client, &mut server).unwrap();
        assert_bidirectional_app_data(&mut client, &mut server);
    }

    // 3. Invalid ECH GREASE specs rejected before sending any bytes.
    let invalid_specs = [
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: 0,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: crate::dfm::MAX_ECH_GREASE_PAYLOAD_LEN + 1,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: crate::dfm::MAX_ECH_GREASE_ENC_LEN + 1,
            payload_len: 144,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0000,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: 144,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0000,
            enc_len: 32,
            payload_len: 144,
        },
        DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0xffff, // RFC 9180 EXPORT_ONLY
            enc_len: 32,
            payload_len: 144,
        },
    ];
    for bad in invalid_specs {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::EchGrease(bad));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert!(
            matches!(
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::InvalidProfile(_)))
            ),
            "invalid ECH GREASE spec {bad:?} must fail before send"
        );
    }

    // 4. Duplicate ECH GREASE in profile rejected, and EE echoing 65037 fails closed.
    {
        let spec = DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: 144,
        };
        let mut dup = minimal_tls13_dfm_profile();
        dup.extensions
            .push(DfmExtensionTemplate::EchGrease(spec));
        dup.extensions
            .push(DfmExtensionTemplate::EchGrease(spec));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], dup, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::DuplicateExtension(65037)))
        );

        let key_log = Arc::new(CaptureKeyLog::default());
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::EchGrease(spec));
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(p));
        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        assert_eq!(
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                // Syntactically valid ServerEncryptedClientHello (1 unknown-version config).
                &[(65037, &[0x00, 0x04, 0xfe, 0x00, 0x00, 0x00])],
                SyntheticCertFlight::Plain,
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }
}
