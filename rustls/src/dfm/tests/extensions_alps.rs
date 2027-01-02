use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::{CertificateDer, ServerName, UnixTime};

use super::support::*;
use super::*;
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::dfm::{
    DfmAlpsSpec, DfmCipherSuiteEntry, DfmError, DfmExtensionTemplate, DfmNamedGroupEntry,
    DfmProfile, DfmRawExtension, DfmSessionIdMode, DfmSignatureSchemeEntry, DfmVersionEntry,
    MAX_RAW_EXTENSION_LEN, default_provider, is_grease,
};
use crate::enums::SignatureScheme;
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, ECPointFormat, ExtensionType, NamedGroup};
use crate::msgs::handshake::{
    HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry, Random, ServerExtensions,
    SessionId,
};
use crate::msgs::message::PlainMessage;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
use crate::{CipherSuite, DigitallySignedStruct, Error, PeerMisbehaved, ProtocolVersion, version};

#[test]
fn c09_raw_extension_guardrails_and_sh_ee_echo_rejection() {
    // 1. Raw > 256 B rejected before sending (0 bytes).
    let mut too_big = minimal_tls13_dfm_profile();
    too_big
        .extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![0xab; MAX_RAW_EXTENSION_LEN + 1],
        }));
    let cfg_big =
        make_dfm_client_config(default_provider(), &[&version::TLS13], too_big, Vec::new());
    assert_eq!(
        ClientConnection::new(cfg_big, ServerName::try_from("localhost").unwrap()).err(),
        Some(Error::Dfm(DfmError::RawExtensionTooLarge {
            typ: 51764,
            len: MAX_RAW_EXTENSION_LEN + 1,
        }))
    );

    // 2. Raw == 256 B succeeds on wire with exact bytes.
    let mut exact_256 = minimal_tls13_dfm_profile();
    exact_256
        .extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![0x5a; MAX_RAW_EXTENSION_LEN],
        }));
    let cfg_256 = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        exact_256,
        Vec::new(),
    );
    let mut c256 =
        ClientConnection::new(cfg_256, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w256 = Vec::new();
    c256.write_tls(&mut w256).unwrap();
    assert_eq!(
        parse_raw_client_hello(&w256).ext(51764),
        Some(vec![0x5a; MAX_RAW_EXTENSION_LEN].as_slice())
    );

    // 3. Blacklisted IDs (35, 41, 42, 65037, 65281, GREASE, managed IDs) rejected before send.
    for bad_id in [35u16, 41, 42, 65037, 65281, 0, 10, 51, 17513, 17613, 0x1a1a] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::Raw(DfmRawExtension {
                typ: bad_id,
                payload: vec![0x01],
            }));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::RawExtensionDisallowed { typ: bad_id })),
            "Raw extension 0x{bad_id:04x} must be rejected by blacklist"
        );
    }

    // 4. Duplicate Raw extension ID rejected before send.
    let mut dup = minimal_tls13_dfm_profile();
    dup.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![1],
        }));
    dup.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![2],
        }));
    let cfg_dup = make_dfm_client_config(default_provider(), &[&version::TLS13], dup, Vec::new());
    assert_eq!(
        ClientConnection::new(cfg_dup, ServerName::try_from("localhost").unwrap()).err(),
        Some(Error::Dfm(DfmError::DuplicateExtension(51764)))
    );

    // 5. Real early_data alongside DfmProfile rejected before send (Contract #3).
    let mut cfg_0rtt = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(ecdsa_p256_roots())
        .with_no_client_auth();
    cfg_0rtt.enable_early_data = true;
    cfg_0rtt.dfm_profile = Some(Arc::new(minimal_tls13_dfm_profile()));
    assert_eq!(
        ClientConnection::new(
            Arc::new(cfg_0rtt),
            ServerName::try_from("localhost").unwrap()
        )
        .err(),
        Some(Error::Dfm(DfmError::DisallowedFeatureEnabled))
    );

    // 6. TLS 1.3 ServerHello echoing Raw 51764, GREASE, SCT 18, EmptySessionTicket 35,
    //    ALPS 17613, RecordSizeLimit 28 (illegal cleartext placement in TLS 1.3 SH),
    //    DelegatedCredentials 34 (deferred), or ECH 65037 MUST fail closed!
    let mut echo_profile = chrome_159_synthetic_profile();
    echo_profile
        .extensions
        .push(DfmExtensionTemplate::RecordSizeLimit(16385));
    let echo_cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        echo_profile,
        vec![b"h2".to_vec()],
    );

    let rsl_valid_body = 16385u16.to_be_bytes();
    for (echo_ext_id, echo_body) in [
        (51764u16, &[][..]),
        (18u16, &[][..]),
        (35u16, &[][..]),
        (17613u16, &[][..]),
        (28u16, &rsl_valid_body[..]),
        (34u16, &[][..]),
        // Syntactically valid empty retry_configs list for ECH (65037) so it passes decode
        // and is caught by unsolicited-extension rejection.
        (65037u16, &[0x00, 0x02, 0x00, 0x00][..]),
    ] {
        let mut client =
            ClientConnection::new(echo_cfg.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);

        let raw_sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            true,
            Some((NamedGroup::X25519, &[0x77; 32])),
            echo_ext_id,
            echo_body,
        );
        let mut injected = false;
        if raw_sh_wire
            .windows(2)
            .any(|w| w == echo_ext_id.to_be_bytes())
        {
            injected = true;
        }
        assert!(
            injected,
            "SH echo injection hook must hit for ext {echo_ext_id}"
        );

        client
            .read_tls(&mut raw_sh_wire.as_slice())
            .unwrap();
        let res = client.process_new_packets();
        if echo_ext_id == 65037 {
            // ServerEncryptedClientHello with invalid/empty list may fail at decode or unsolicited check;
            // either way it MUST fail closed.
            assert!(
                matches!(
                    res,
                    Err(Error::PeerMisbehaved(
                        PeerMisbehaved::UnsolicitedServerHelloExtension
                    )) | Err(Error::InvalidMessage(_))
                ),
                "SH echoing ext 65037 must fail closed, got {res:?}"
            );
        } else if echo_ext_id == 28 {
            // RecordSizeLimit (28) was offered in CH, so TLS 1.3 ServerHello echo MUST
            // fail closed as an illegal cleartext extension placement (RFC 8449 §4).
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnexpectedCleartextExtension
                )),
                "TLS 1.3 SH echoing offered ext 28 must fail closed as UnexpectedCleartextExtension"
            );
        } else {
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedServerHelloExtension
                )),
                "SH echoing ext {echo_ext_id} must fail closed"
            );
        }
    }

    // Also test GREASE extension echoed in ServerHello -> rejected!
    {
        let mut client =
            ClientConnection::new(echo_cfg.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let grease_ext_id = ch.extension_types()[0];
        assert!(is_grease(grease_ext_id));

        let raw_sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            true,
            Some((NamedGroup::X25519, &[0x77; 32])),
            grease_ext_id,
            &[],
        );
        client
            .read_tls(&mut raw_sh_wire.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            ))
        );
    }

    // 7. TLS 1.3 EncryptedExtensions echoing Raw 51764, ALPS 17613 (without ALPN),
    //    DelegatedCredentials 34 (deferred), SCT 18, and GREASE MUST fail closed!
    //    (Offered RecordSizeLimit 28 in TLS 1.3 EE is now negotiated per RFC 8449;
    //    unoffered ext 28 echo rejection is verified separately below and in dedicated RSL tests.)
    for echo_ee_ext in [Some(51764u16), Some(17613), Some(34), Some(18), None] {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(crate::DEFAULT_VERSIONS)
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        #[cfg(not(feature = "brotli"))]
        cfg.cert_decompressors
            .push(&RFC7932_BROTLI_DECOMPRESSOR);
        cfg.dfm_profile = echo_cfg.dfm_profile.clone();

        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let target_ext_id = echo_ee_ext.unwrap_or_else(|| {
            let g = ch.extension_types()[0];
            assert!(is_grease(g));
            g
        });

        // Feed valid TLS 1.3 ServerHello so client derives server handshake traffic secret.
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x21; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch.session_id.len() as u8];
                        v.extend_from_slice(&ch.session_id);
                        v
                    })
                    .unwrap(),
                    extensions: Box::new(ServerExtensions {
                        selected_version: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[0x55; 32][..])),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        client
            .read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .expect("server handshake traffic secret must be logged");

        // Build raw EncryptedExtensions message echoing `echo_ee_ext` and encrypt it with server HS key.
        let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let okm = crate::crypto::tls13::OkmBlock::new(&secret);
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&okm);
        let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref());
        let mut encrypter = suite.aead_alg.encrypter(key, iv);

        // Handshake message: type=EncryptedExtensions(0x08), u24 len=6, u16 exts_len=4, u16 typ, u16 0
        let mut ee_hs = vec![0x08, 0x00, 0x00, 0x06, 0x00, 0x04];
        ee_hs.extend_from_slice(&target_ext_id.to_be_bytes());
        ee_hs.extend_from_slice(&0u16.to_be_bytes());
        let plain_ee = PlainMessage {
            typ: crate::ContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(ee_hs),
        };
        let enc_ee = encrypter
            .encrypt(plain_ee.borrow_outbound(), 0)
            .expect("encrypt synthetic EE");

        client
            .read_tls(&mut enc_ee.encode().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            )),
            "EncryptedExtensions echoing ext 0x{target_ext_id:04x} must fail closed"
        );
    }

    // 8. TLS 1.2 ServerHello echoing RenegotiationInfo (65281) when client sent NEITHER ext 65281 NOR SCSV MUST fail closed!
    let no_ri_profile = DfmProfile {
        session_id_mode: DfmSessionIdMode::Empty,
        cipher_suites: vec![DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        )],
        extensions: vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                NamedGroup::X25519,
            )]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                SignatureScheme::ECDSA_NISTP256_SHA256,
            )]),
        ],
    };
    let no_ri_cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS12],
        no_ri_profile,
        Vec::new(),
    );
    let mut c_nori =
        ClientConnection::new(no_ri_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w_nori = Vec::new();
    c_nori.write_tls(&mut w_nori).unwrap();
    let sh_ri = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0x19; 32]),
                compression_method: Compression::Null,
                cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions {
                    renegotiation_info: Some(PayloadU8::new(Vec::new())),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    c_nori
        .read_tls(&mut sh_ri.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        c_nori.process_new_packets(),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnsolicitedServerHelloExtension
        ))
    );

    // 9. TLS 1.3 CertificateVerify using advertise-only ML-DSA (0x0904) MUST fail closed!
    {
        #[derive(Debug)]
        struct AcceptCertSkipChain;
        impl ServerCertVerifier for AcceptCertSkipChain {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let key_log = Arc::new(CaptureKeyLog::default());
        let mut mldsa_profile = minimal_tls13_dfm_profile();
        mldsa_profile.extensions[2] = DfmExtensionTemplate::SignatureAlgorithms(vec![
            DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
            DfmSignatureSchemeEntry::Scheme(SignatureScheme::from(0x0904u16)),
        ]);
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptCertSkipChain))
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(mldsa_profile));

        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x25; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch.session_id.len() as u8];
                        v.extend_from_slice(&ch.session_id);
                        v
                    })
                    .unwrap(),
                    extensions: Box::new(ServerExtensions {
                        selected_version: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[0x66; 32][..])),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        client
            .read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .expect("server handshake traffic secret");
        let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let okm = crate::crypto::tls13::OkmBlock::new(&secret);
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&okm);
        let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref());
        let mut encrypter = suite.aead_alg.encrypter(key, iv);

        // Seq 0: empty EncryptedExtensions
        let ee = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::EncryptedExtensions(Box::new(ServerExtensions::default())),
            )),
        });
        let enc_ee = encrypter
            .encrypt(ee.borrow_outbound(), 0)
            .unwrap();
        client
            .read_tls(&mut enc_ee.encode().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        // Seq 1: TLS 1.3 Certificate
        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let cert_msg = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateTls13(
                    crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None),
                ),
            )),
        });
        let enc_cert = encrypter
            .encrypt(cert_msg.borrow_outbound(), 1)
            .unwrap();
        client
            .read_tls(&mut enc_cert.encode().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        // Seq 2: TLS 1.3 CertificateVerify signed with advertise-only ML-DSA (0x0904)
        let cv = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                    SignatureScheme::from(0x0904u16),
                    vec![0x99; 64],
                )),
            )),
        });
        let enc_cv = encrypter
            .encrypt(cv.borrow_outbound(), 2)
            .unwrap();
        client
            .read_tls(&mut enc_cv.encode().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
            ))
        );
    }
}

#[test]
fn r3_raw_rejects_all_known_and_reserved_extension_types() {
    for known_or_reserved in [
        1u16,   // max_fragment_length
        2,      // client_certificate_url
        12,     // srp
        14,     // use_srtp
        15,     // heartbeat
        17,     // status_request_v2 (IANA assigned, not in rustls ExtensionType)
        22,     // encrypt_then_mac (IANA assigned, not in rustls ExtensionType)
        24,     // token_binding (IANA assigned)
        28,     // record_size_limit (IANA assigned / L2)
        34,     // delegated_credential (RFC 9345)
        40,     // Reserved (IANA)
        46,     // Reserved / ticket_early_data_info
        48,     // oid_filters
        49,     // post_handshake_auth
        52,     // transparency_info (IANA assigned)
        56,     // external_session_id (IANA assigned)
        62,     // tls_flags (IANA assigned)
        63,     // dane_clientid (IANA assigned)
        0x3374, // 13172 next_protocol_negotiation
        17513,  // application_settings_old (ALPS)
        17613,  // application_settings (ALPS)
        0x754f, // 30031 channel_id_old
        0x7550, // 30032 channel_id
        35655,  // legacy NSS padding
        64768,  // ech_outer_extensions
        65037,  // encrypted_client_hello
        65280,  // Reserved for Private Use start
        65281,  // renegotiation_info
        65445,  // quic_transport_parameters_draft
        65486,  // esni draft
    ] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::Raw(DfmRawExtension {
                typ: known_or_reserved,
                payload: vec![0x01],
            }));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::RawExtensionDisallowed {
                typ: known_or_reserved
            })),
            "Raw extension {known_or_reserved} must be rejected before sending"
        );
    }

    // ADR-0026 / Contract frozen fixture exception: 51764 remains permitted up to 256 B.
    let mut allowed_51764 = minimal_tls13_dfm_profile();
    allowed_51764
        .extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![0x00],
        }));
    let cfg_51764 = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        allowed_51764,
        Vec::new(),
    );
    let mut c =
        ClientConnection::new(cfg_51764, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w = Vec::new();
    c.write_tls(&mut w).unwrap();
    assert_eq!(parse_raw_client_hello(&w).ext(51764), Some(&[0x00][..]));
}

#[test]
fn r7_ee_and_sh_extension_context_enforcement() {
    let mut profile = minimal_tls13_dfm_profile();
    profile
        .extensions
        .push(DfmExtensionTemplate::StatusRequest);

    // Helper to run TLS 1.3 handshake up to EncryptedExtensions and inject raw EE extension.
    let run_ee_case = |do_cookie_hrr: bool, ext_id: u16, ext_body: &[u8]| -> Result<(), Error> {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(profile.clone()));

        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

        if do_cookie_hrr {
            let hrr = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                        legacy_version: ProtocolVersion::TLSv1_2,
                        session_id: SessionId::read_bytes(&{
                            let mut v = vec![ch1.session_id.len() as u8];
                            v.extend_from_slice(&ch1.session_id);
                            v
                        })
                        .unwrap(),
                        cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                        extensions: HelloRetryRequestExtensions {
                            supported_versions: Some(ProtocolVersion::TLSv1_3),
                            cookie: Some(PayloadU16::new(vec![0xaa, 0xbb, 0xcc])),
                            key_share: None,
                            ..HelloRetryRequestExtensions::default()
                        },
                    }),
                )),
            };
            client
                .read_tls(&mut hrr.into_wire_bytes().as_slice())
                .unwrap();
            client.process_new_packets().unwrap();
            let mut ch2_wire = Vec::new();
            client.write_tls(&mut ch2_wire).unwrap();
        }

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x21; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch1.session_id.len() as u8];
                        v.extend_from_slice(&ch1.session_id);
                        v
                    })
                    .unwrap(),
                    extensions: Box::new(ServerExtensions {
                        selected_version: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[0x55; 32][..])),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        client
            .read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let okm = crate::crypto::tls13::OkmBlock::new(&secret);
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&okm);
        let mut encrypter = suite.aead_alg.encrypter(
            derive_traffic_key(expander.as_ref(), suite.aead_alg),
            derive_traffic_iv(expander.as_ref()),
        );

        let ext_total = 4 + ext_body.len();
        let hs_len = 2 + ext_total;
        let mut ee_hs = vec![
            0x08,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
            ((ext_total >> 8) & 0xff) as u8,
            (ext_total & 0xff) as u8,
        ];
        ee_hs.extend_from_slice(&ext_id.to_be_bytes());
        ee_hs.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ee_hs.extend_from_slice(ext_body);

        let plain_ee = PlainMessage {
            typ: crate::ContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(ee_hs),
        };
        let enc_ee = encrypter
            .encrypt(plain_ee.borrow_outbound(), 0)
            .unwrap();
        client
            .read_tls(&mut enc_ee.encode().as_slice())
            .unwrap();
        client.process_new_packets().map(|_| ())
    };

    // 1. EE with status_request (5) -> MUST fail closed.
    assert_eq!(
        run_ee_case(false, 5, &[]),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::DisallowedEncryptedExtension
        ))
    );
    // 2. EE with signature_algorithms (13) -> MUST fail closed.
    assert_eq!(
        run_ee_case(false, 13, &[0x00, 0x02, 0x04, 0x03]),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnsolicitedEncryptedExtension
        ))
    );
    // 3. EE with cookie (44) after HRR CH2 sent cookie -> MUST fail closed.
    assert_eq!(
        run_ee_case(true, 44, &[0x00, 0x03, 0xaa, 0xbb, 0xcc]),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnsolicitedEncryptedExtension
        ))
    );
    // 4. EE with supported_groups (10) -> legal per RFC 8446 §4.2.7, MUST succeed!
    assert_eq!(run_ee_case(false, 10, &[0x00, 0x02, 0x00, 0x1d]), Ok(()));

    // 5. TLS 1.2 SH with status_request (5) -> legal, MUST succeed past ServerHello!
    let tls12_profile = DfmProfile {
        session_id_mode: DfmSessionIdMode::Empty,
        cipher_suites: vec![DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        )],
        extensions: vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::ExtendedMasterSecret,
            DfmExtensionTemplate::StatusRequest,
            DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                NamedGroup::X25519,
            )]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                SignatureScheme::ECDSA_NISTP256_SHA256,
            )]),
        ],
    };
    let cfg12 = make_dfm_client_config(
        default_provider(),
        &[&version::TLS12],
        tls12_profile,
        Vec::new(),
    );
    let mut c12 = ClientConnection::new(cfg12, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w12 = Vec::new();
    c12.write_tls(&mut w12).unwrap();
    let sh12 = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0x18; 32]),
                compression_method: Compression::Null,
                cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions {
                    extended_master_secret_ack: Some(()),
                    certificate_status_request_ack: Some(()),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    c12.read_tls(&mut sh12.into_wire_bytes().as_slice())
        .unwrap();
    c12.process_new_packets()
        .expect("TLS 1.2 ServerHello with offered status_request must succeed");
}

#[test]
fn r10_dfm_profile_vs_no_profile_server_hello_unknown_extension() {
    // 1. Feature `dfm` enabled, `dfm_profile: None` -> upstream behavior preserved.
    let no_profile_cfg = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(ecdsa_p256_roots())
        .with_no_client_auth();
    let mut c_none = ClientConnection::new(
        Arc::new(no_profile_cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut w_none = Vec::new();
    c_none.write_tls(&mut w_none).unwrap();
    let ch_none = parse_raw_client_hello(&w_none);
    let sh_none = build_raw_server_hello_with_extra_ext(
        &ch_none.session_id,
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        true,
        Some((NamedGroup::X25519, &[0x77; 32])),
        u16::from(ExtensionType::EllipticCurves),
        &[0x00, 0x02, 0x00, 0x1d],
    );
    c_none
        .read_tls(&mut sh_none.as_slice())
        .unwrap();
    assert_ne!(
        c_none.process_new_packets(),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnexpectedCleartextExtension
        )),
        "dfm_profile=None must preserve non-DFM SH unknown_extensions behavior"
    );

    // 2. Feature `dfm` enabled, `dfm_profile: Some(...)` -> unknown ext in SH rejected.
    let dfm_cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        minimal_tls13_dfm_profile(),
        Vec::new(),
    );
    let mut c_dfm =
        ClientConnection::new(dfm_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w_dfm = Vec::new();
    c_dfm.write_tls(&mut w_dfm).unwrap();
    let ch_dfm = parse_raw_client_hello(&w_dfm);
    let sh_dfm = build_raw_server_hello_with_extra_ext(
        &ch_dfm.session_id,
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        true,
        Some((NamedGroup::X25519, &[0x77; 32])),
        u16::from(ExtensionType::EllipticCurves),
        &[0x00, 0x02, 0x00, 0x1d],
    );
    c_dfm
        .read_tls(&mut sh_dfm.as_slice())
        .unwrap();
    assert_eq!(
        c_dfm.process_new_packets(),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnexpectedCleartextExtension
        ))
    );
}

#[test]
fn l2_alps_17613_and_17513_ee_consumption_and_negatives() {
    let make_alps_profile = |alps: Option<DfmAlpsSpec>, include_tls12: bool| {
        let mut p = minimal_tls13_dfm_profile();
        if include_tls12 {
            p.cipher_suites
                .push(DfmCipherSuiteEntry::Suite(
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ));
            p.extensions[4] = DfmExtensionTemplate::SupportedVersions(vec![
                DfmVersionEntry::Version(ProtocolVersion::TLSv1_3),
                DfmVersionEntry::Version(ProtocolVersion::TLSv1_2),
            ]);
        }
        p.extensions
            .push(DfmExtensionTemplate::Alpn);
        if let Some(spec) = alps {
            p.extensions
                .push(DfmExtensionTemplate::Alps(spec));
        }
        p
    };

    /// Independently encodes a TLS length-prefixed protocol list (`u16 || (u8 || proto)*`)
    /// from scenario inputs without touching production `dfm::engine`.
    fn encode_wire_protocol_list(protocols: &[&[u8]]) -> Vec<u8> {
        let mut items = Vec::new();
        for proto in protocols {
            items.push(proto.len() as u8);
            items.extend_from_slice(proto);
        }
        let mut body = Vec::with_capacity(2 + items.len());
        body.extend_from_slice(&(items.len() as u16).to_be_bytes());
        body.extend_from_slice(&items);
        body
    }

    /// Independently asserts actual emitted CH wire extensions at extension boundaries:
    /// - target ALPS codepoint (`17513` or `17613`) present exactly once, the other absent,
    ///   and body bytes match the scenario's ALPS protocol list;
    /// - unoffered ALPS asserts both `17513` and `17613` are absent;
    /// - ALPN (`16`) present exactly once (when non-empty) with exact scenario bytes.
    fn assert_ch_alps_and_alpn(
        ch: &RawParsedClientHello,
        expected_alps: Option<(u16, &[&[u8]])>,
        expected_alpn: &[&[u8]],
    ) {
        let alpn_entries: Vec<&[u8]> = ch
            .extensions
            .iter()
            .filter(|(typ, _)| *typ == 16)
            .map(|(_, body)| body.as_slice())
            .collect();
        if expected_alpn.is_empty() {
            assert!(
                alpn_entries.is_empty(),
                "CH must not emit ALPN when none configured"
            );
        } else {
            assert_eq!(alpn_entries.len(), 1, "CH must emit ALPN (16) exactly once");
            assert_eq!(
                alpn_entries[0],
                encode_wire_protocol_list(expected_alpn).as_slice(),
                "CH ALPN (16) wire bytes must match scenario input"
            );
        }

        let old_alps: Vec<&[u8]> = ch
            .extensions
            .iter()
            .filter(|(typ, _)| *typ == 17513)
            .map(|(_, body)| body.as_slice())
            .collect();
        let new_alps: Vec<&[u8]> = ch
            .extensions
            .iter()
            .filter(|(typ, _)| *typ == 17613)
            .map(|(_, body)| body.as_slice())
            .collect();

        match expected_alps {
            Some((17513, protos)) => {
                assert_eq!(
                    old_alps.len(),
                    1,
                    "CH must emit old ALPS codepoint 17513 exactly once"
                );
                assert!(
                    new_alps.is_empty(),
                    "CH must NOT emit new ALPS codepoint 17613 when 17513 is configured"
                );
                assert_eq!(
                    old_alps[0],
                    encode_wire_protocol_list(protos).as_slice(),
                    "CH ALPS 17513 protocol list wire bytes must match scenario input"
                );
            }
            Some((17613, protos)) => {
                assert_eq!(
                    new_alps.len(),
                    1,
                    "CH must emit new ALPS codepoint 17613 exactly once"
                );
                assert!(
                    old_alps.is_empty(),
                    "CH must NOT emit old ALPS codepoint 17513 when 17613 is configured"
                );
                assert_eq!(
                    new_alps[0],
                    encode_wire_protocol_list(protos).as_slice(),
                    "CH ALPS 17613 protocol list wire bytes must match scenario input"
                );
            }
            Some((other, _)) => panic!("unexpected ALPS test codepoint {other}"),
            None => {
                assert!(
                    old_alps.is_empty(),
                    "CH must NOT emit ALPS 17513 when ALPS is unoffered"
                );
                assert!(
                    new_alps.is_empty(),
                    "CH must NOT emit ALPS 17613 when ALPS is unoffered"
                );
            }
        }
    }

    let run_ee = |profile: DfmProfile,
                  alpn: Vec<Vec<u8>>,
                  expected_alps: Option<(u16, &[&[u8]])>,
                  check_selected_alpn: bool,
                  ee_exts: &[(u16, &[u8])]|
     -> Result<(), Error> {
        let expected_alpn = alpn.clone();
        let expected_alpn_refs: Vec<&[u8]> = expected_alpn
            .iter()
            .map(Vec::as_slice)
            .collect();
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(crate::DEFAULT_VERSIONS)
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.alpn_protocols = alpn;
        cfg.check_selected_alpn = check_selected_alpn;
        cfg.dfm_profile = Some(Arc::new(profile));
        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        drive_synthetic_tls13_flight_to_finished_with_ch_check(
            &mut client,
            &key_log,
            ee_exts,
            SyntheticCertFlight::Plain,
            |ch| assert_ch_alps_and_alpn(ch, expected_alps, &expected_alpn_refs),
        )
    };

    let alpn_h2 = encode_selected_alpn_ext_body(b"h2");
    let alpn_h1 = encode_selected_alpn_ext_body(b"http/1.1");
    // Non-empty HTTP/2 SETTINGS frame payload for ALPS EE testing.
    let non_empty_alps_payload: &[u8] = &[0x00, 0x03, 0x00, 0x00, 0x00, 0x64];

    // 1. Positive E2E to Finished: both 17613 (new) and 17513 (old), with both
    //    empty and non-empty EE ALPS payloads when ALPN matches ALPS ∩ ALPN.
    for &(use_new, codepoint) in &[(true, 17613u16), (false, 17513u16)] {
        for payload in [&[][..], non_empty_alps_payload] {
            let profile = make_alps_profile(
                Some(DfmAlpsSpec {
                    use_new_codepoint: use_new,
                    protocols: vec![b"h2".to_vec()],
                }),
                false,
            );
            run_ee(
                profile,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                Some((codepoint, &[b"h2"])),
                true,
                &[(16, &alpn_h2), (codepoint, payload)],
            )
            .unwrap_or_else(|e| {
                panic!(
                    "ALPS codepoint {codepoint} (payload_len={}) must succeed with matching ALPN h2, got {e:?}",
                    payload.len()
                )
            });
        }
    }

    // 2. Profile offering BOTH 17513 and 17613 MUST be rejected before send.
    {
        let mut dual = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: true,
                protocols: vec![b"h2".to_vec()],
            }),
            false,
        );
        dual.extensions
            .push(DfmExtensionTemplate::Alps(DfmAlpsSpec {
                use_new_codepoint: false,
                protocols: vec![b"h2".to_vec()],
            }));
        let cfg = make_dfm_client_config(
            default_provider(),
            &[&version::TLS13],
            dual,
            vec![b"h2".to_vec()],
        );
        assert!(matches!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(_)))
        ));
    }

    // 3. Codepoint mismatch: offered 17613 -> EE echoes 17513, and vice versa.
    for &(use_new, expected_codepoint, wrong_codepoint) in
        &[(true, 17613u16, 17513u16), (false, 17513u16, 17613u16)]
    {
        let profile = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: use_new,
                protocols: vec![b"h2".to_vec()],
            }),
            false,
        );
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec()],
                Some((expected_codepoint, &[b"h2"])),
                true,
                &[(16, &alpn_h2), (wrong_codepoint, &[])],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 4. Unoffered ALPS: CH did not offer ALPS, EE negotiates ALPN h2 and echoes 17613/17513.
    for codepoint in [17613u16, 17513u16] {
        let profile = make_alps_profile(None, false);
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec()],
                None,
                true,
                &[(16, &alpn_h2), (codepoint, non_empty_alps_payload)],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 5. No negotiated ALPN in EE -> both 17613 and 17513 rejected.
    for &(use_new, codepoint) in &[(true, 17613u16), (false, 17513u16)] {
        let profile = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: use_new,
                protocols: vec![b"h2".to_vec()],
            }),
            false,
        );
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec()],
                Some((codepoint, &[b"h2"])),
                true,
                &[(codepoint, &[])],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 6. Negotiated ALPN NOT in ALPS list (`http/1.1` in ALPN, only `h2` in ALPS) -> rejected.
    {
        let profile = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: true,
                protocols: vec![b"h2".to_vec()],
            }),
            false,
        );
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                Some((17613, &[b"h2"])),
                true,
                &[(16, &alpn_h1), (17613, &[])],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 7. Negotiated ALPN in ALPS list but NOT in client ALPN list (even when
    //    check_selected_alpn=false) -> rejected because ALPN ∩ ALPS does not contain it.
    {
        let profile = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: true,
                protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            }),
            false,
        );
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec()],
                Some((17613, &[b"h2", b"http/1.1"])),
                false,
                &[(16, &alpn_h1), (17613, &[])],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 8. Duplicate ALPS in EE (`17613` twice, `17513` twice) -> DuplicateExtension,
    //    and sending BOTH `17613` and `17513` in EE -> UnsolicitedEncryptedExtension.
    for &(use_new, codepoint) in &[(true, 17613u16), (false, 17513u16)] {
        let profile = make_alps_profile(
            Some(DfmAlpsSpec {
                use_new_codepoint: use_new,
                protocols: vec![b"h2".to_vec()],
            }),
            false,
        );
        assert_eq!(
            run_ee(
                profile.clone(),
                vec![b"h2".to_vec()],
                Some((codepoint, &[b"h2"])),
                true,
                &[(16, &alpn_h2), (codepoint, &[]), (codepoint, &[])],
            ),
            Err(Error::InvalidMessage(
                crate::InvalidMessage::DuplicateExtension(codepoint)
            ))
        );
        assert_eq!(
            run_ee(
                profile,
                vec![b"h2".to_vec()],
                Some((codepoint, &[b"h2"])),
                true,
                &[(16, &alpn_h2), (17613, &[]), (17513, &[])],
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }

    // 9. ServerHello echoing 17613 or 17513 in BOTH TLS 1.3 and TLS 1.2 MUST fail closed.
    for &(use_new, codepoint) in &[(true, 17613u16), (false, 17513u16)] {
        for is_tls13 in [true, false] {
            let profile = make_alps_profile(
                Some(DfmAlpsSpec {
                    use_new_codepoint: use_new,
                    protocols: vec![b"h2".to_vec()],
                }),
                true,
            );
            let cfg = make_dfm_client_config(
                default_provider(),
                crate::DEFAULT_VERSIONS,
                profile,
                vec![b"h2".to_vec()],
            );
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            assert_ch_alps_and_alpn(&ch, Some((codepoint, &[b"h2"])), &[b"h2"]);
            let sh_wire = if is_tls13 {
                build_raw_server_hello_with_extra_ext(
                    &ch.session_id,
                    CipherSuite::TLS13_AES_128_GCM_SHA256,
                    true,
                    Some((NamedGroup::X25519, &[0x55; 32])),
                    codepoint,
                    &[],
                )
            } else {
                build_raw_server_hello_with_extra_ext(
                    &ch.session_id,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    false,
                    None,
                    codepoint,
                    &[],
                )
            };
            client
                .read_tls(&mut sh_wire.as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedServerHelloExtension
                )),
                "SH (tls13={is_tls13}) echoing ALPS {codepoint} must fail closed"
            );
        }
    }
}

#[test]
fn issue50_tls12_empty_session_ticket_rfc5077_compat_and_zero_resumption() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use crate::client::{ClientSessionStore, Resumption};
    use crate::msgs::enums::AlertLevel;
    use crate::msgs::persist;
    use crate::{AlertDescription, ContentType, HandshakeKind, InvalidMessage};

    #[derive(Debug, Default)]
    struct RecordingSessionStore {
        set_tls12: AtomicUsize,
        get_tls12: AtomicUsize,
        remove_tls12: AtomicUsize,
        insert_tls13: AtomicUsize,
        take_tls13: AtomicUsize,
        set_kx_hint: AtomicUsize,
    }

    impl ClientSessionStore for RecordingSessionStore {
        fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {
            self.set_kx_hint
                .fetch_add(1, Ordering::Relaxed);
        }

        fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
            None
        }

        fn set_tls12_session(
            &self,
            _: ServerName<'static>,
            _: persist::Tls12ClientSessionValue,
        ) {
            self.set_tls12
                .fetch_add(1, Ordering::Relaxed);
        }

        fn tls12_session(&self, _: &ServerName<'_>) -> Option<persist::Tls12ClientSessionValue> {
            self.get_tls12
                .fetch_add(1, Ordering::Relaxed);
            None
        }

        fn remove_tls12_session(&self, _: &ServerName<'static>) {
            self.remove_tls12
                .fetch_add(1, Ordering::Relaxed);
        }

        fn insert_tls13_ticket(
            &self,
            _: ServerName<'static>,
            _: persist::Tls13ClientSessionValue,
        ) {
            self.insert_tls13
                .fetch_add(1, Ordering::Relaxed);
        }

        fn take_tls13_ticket(
            &self,
            _: &ServerName<'static>,
        ) -> Option<persist::Tls13ClientSessionValue> {
            self.take_tls13
                .fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    let make_tls12_ticket_server = || {
        let (certs, key) = ecdsa_p256_server_cert_and_key();
        let mut cfg = ServerConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        cfg.ticketer = crate::crypto::ring::Ticketer::new().unwrap();
        Arc::new(cfg)
    };

    let make_tls12_profile = |offer_scsv: bool, offer_empty_ticket: bool| {
        let mut cipher_suites = vec![DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        )];
        if offer_scsv {
            cipher_suites.push(DfmCipherSuiteEntry::Suite(
                CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
            ));
        }
        let mut extensions = vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::ExtendedMasterSecret,
            DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                NamedGroup::X25519,
            )]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                SignatureScheme::ECDSA_NISTP256_SHA256,
            )]),
        ];
        if offer_empty_ticket {
            extensions.push(DfmExtensionTemplate::EmptySessionTicket);
        }
        DfmProfile {
            session_id_mode: DfmSessionIdMode::Empty,
            cipher_suites,
            extensions,
        }
    };

    let assert_fatal_alert = |client: &mut ClientConnection, expected: AlertDescription| {
        let mut alert_wire = Vec::new();
        client.write_tls(&mut alert_wire).unwrap();
        let alerts: Vec<_> = parse_tls_records(&alert_wire)
            .into_iter()
            .filter_map(|m| match m.payload {
                MessagePayload::Alert(a) => Some((a.level, a.description)),
                _ => None,
            })
            .collect();
        assert_eq!(alerts, vec![(AlertLevel::Fatal, expected)]);
    };

    // P01 + C-02: Real TLS 1.2 server with RFC 5077 Ticketer echoes session_ticket_ack +
    // sends NewSessionTicket; client completes full handshake twice with zero session storage,
    // covering both offered_renegotiation_scsv = false and true.
    let server_cfg = make_tls12_ticket_server();
    for offer_scsv in [false, true] {
        let store = Arc::new(RecordingSessionStore::default());
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.resumption = Resumption::store(store.clone());
        cfg.dfm_profile = Some(Arc::new(make_tls12_profile(offer_scsv, true)));
        let client_cfg = Arc::new(cfg);

        for attempt in 0..2 {
            let mut client = ClientConnection::new(
                client_cfg.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(server_cfg.clone()).unwrap();

            let _ch = transfer_client_to_server(&mut client, &mut server).unwrap();
            let sh_flight = transfer_server_to_client(&mut server, &mut client).unwrap();
            let sh = extract_server_hello(&sh_flight);
            assert!(
                sh.session_ticket_ack.is_some(),
                "real TLS 1.2 ticket server must echo session_ticket_ack (offer_scsv={offer_scsv}, attempt={attempt})"
            );
            assert_eq!(
                sh.renegotiation_info.is_some(),
                offer_scsv,
                "renegotiation_info echo must match SCSV offer"
            );

            // Client sends CKE+CCS+Finished; server replies with plaintext NewSessionTicket + CCS + encrypted Finished.
            let _client_fin = transfer_client_to_server(&mut client, &mut server).unwrap();
            let server_fin = transfer_server_to_client(&mut server, &mut client).unwrap();
            let mut fin_reader = Reader::init(&server_fin);
            let first_rec = OutboundOpaqueMessage::read(&mut fin_reader)
                .unwrap()
                .into_plain_message();
            let first_msg = Message::try_from(first_rec).unwrap();
            assert!(
                matches!(
                    first_msg.payload,
                    MessagePayload::Handshake {
                        parsed: HandshakeMessagePayload(HandshakePayload::NewSessionTicket(_)),
                        ..
                    }
                ),
                "real TLS 1.2 ticket server must send NewSessionTicket before CCS"
            );
            assert!(!client.is_handshaking());
            assert!(!server.is_handshaking());
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            assert_bidirectional_app_data(&mut client, &mut server);
        }

        assert_eq!(store.set_tls12.load(Ordering::Relaxed), 0);
        assert_eq!(store.get_tls12.load(Ordering::Relaxed), 0);
        assert_eq!(store.remove_tls12.load(Ordering::Relaxed), 0);
        assert_eq!(store.insert_tls13.load(Ordering::Relaxed), 0);
        assert_eq!(store.take_tls13.load(Ordering::Relaxed), 0);
        assert_eq!(store.set_kx_hint.load(Ordering::Relaxed), 0);
    }

    // Negative 1: TLS 1.2 DFM without EmptySessionTicket MUST still reject ServerHello ext 35
    // (both with offered_renegotiation_scsv = false and true).
    for offer_scsv in [false, true] {
        let cfg = make_dfm_client_config(
            default_provider(),
            &[&version::TLS12],
            make_tls12_profile(offer_scsv, false),
            Vec::new(),
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            false,
            None,
            u16::from(ExtensionType::SessionTicket),
            &[],
        );
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            )),
            "TLS 1.2 SH echoing ext 35 without EmptySessionTicket must fail (offer_scsv={offer_scsv})"
        );
        assert_fatal_alert(&mut client, AlertDescription::UnsupportedExtension);
    }

    // Negative 2: TLS 1.2 DFM offering EmptySessionTicket (without RenegotiationInfo/SCSV)
    // MUST still reject unsolicited RenegotiationInfo (65281).
    {
        let cfg = make_dfm_client_config(
            default_provider(),
            &[&version::TLS12],
            make_tls12_profile(false, true),
            Vec::new(),
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            false,
            None,
            u16::from(ExtensionType::RenegotiationInfo),
            &[0x00],
        );
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            )),
        );
        assert_fatal_alert(&mut client, AlertDescription::UnsupportedExtension);
    }

    // P02: TLS 1.3 ServerHello echoing ext 35 when CH offered EmptySessionTicket MUST still
    // fail closed with UnsolicitedServerHelloExtension + fatal UnsupportedExtension alert.
    {
        let cfg = make_dfm_client_config(
            default_provider(),
            crate::DEFAULT_VERSIONS,
            chrome_159_synthetic_profile(),
            vec![b"h2".to_vec()],
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        assert_eq!(
            ch.ext(u16::from(ExtensionType::SessionTicket)),
            Some(&[][..])
        );
        let sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            true,
            Some((NamedGroup::X25519, &[0x77; 32])),
            u16::from(ExtensionType::SessionTicket),
            &[],
        );
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            )),
        );
        assert_fatal_alert(&mut client, AlertDescription::UnsupportedExtension);
    }

    // Boundary 1: Non-empty SessionTicket (ext 35) payload in TLS 1.2 ServerHello MUST fail decode.
    {
        let cfg = make_dfm_client_config(
            default_provider(),
            &[&version::TLS12],
            make_tls12_profile(false, true),
            Vec::new(),
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let sh_wire = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            false,
            None,
            u16::from(ExtensionType::SessionTicket),
            &[0x01],
        );
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::InvalidMessage(InvalidMessage::TrailingData("Empty"))),
        );
        assert_fatal_alert(&mut client, AlertDescription::DecodeError);
    }

    // Boundary 2: TLS 1.2 server echoes ext 35 in ServerHello but omits NewSessionTicket before CCS
    // -> rejected with InappropriateMessage (RFC 5077 §3.3 ExpectNewTicket state machine enforced).
    {
        let cfg = make_dfm_client_config(
            default_provider(),
            &[&version::TLS12],
            make_tls12_profile(false, true),
            Vec::new(),
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        let _ = transfer_client_to_server(&mut client, &mut server).unwrap();
        let _ = transfer_server_to_client(&mut server, &mut client).unwrap();
        let _ = transfer_client_to_server(&mut client, &mut server).unwrap();

        let mut server_fin = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut server_fin).unwrap();
        }
        // Strip the NewSessionTicket record and feed ChangeCipherSpec directly.
        let mut reader = Reader::init(&server_fin);
        let mut stripped = Vec::new();
        let mut dropped_nst = false;
        while reader.any_left() {
            let opaque = OutboundOpaqueMessage::read(&mut reader).unwrap();
            if !dropped_nst && opaque.typ == ContentType::Handshake {
                dropped_nst = true;
                continue;
            }
            stripped.extend_from_slice(&opaque.encode());
        }
        assert!(dropped_nst);

        client
            .read_tls(&mut stripped.as_slice())
            .unwrap();
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::InappropriateMessage {
                got_type: ContentType::ChangeCipherSpec,
                ..
            })
        ));
    }
}
