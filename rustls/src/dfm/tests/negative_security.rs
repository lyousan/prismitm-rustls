use alloc::boxed::Box;
use alloc::format;
#[cfg(feature = "logging")]
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(feature = "logging")]
use std::sync::Mutex;

use pki_types::{CertificateDer, ServerName, UnixTime};

use super::support::*;
use super::*;
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::crypto::verify_tls12_signature;
use crate::dfm::{
    DfmCipherSuiteEntry, DfmEchGreaseSpec, DfmExtensionTemplate, DfmNamedGroupEntry, DfmProfile,
    DfmRawExtension, DfmSessionIdMode, DfmSignatureSchemeEntry, default_provider,
};
use crate::enums::SignatureScheme;
use crate::msgs::base::PayloadU8;
#[cfg(feature = "logging")]
use crate::msgs::base::PayloadU16;
#[cfg(feature = "logging")]
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, ECCurveType, ECPointFormat, NamedGroup};
use crate::msgs::handshake::{
    CertificateChain, EcParameters, Random, ServerEcdhParams, ServerExtensions, ServerKeyExchange,
    ServerKeyExchangeParams, ServerKeyExchangePayload, SessionId,
};
#[cfg(feature = "logging")]
use crate::msgs::handshake::{HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry};
use crate::{
    CertificateError, CipherSuite, DigitallySignedStruct, Error, PeerMisbehaved, ProtocolVersion,
    version,
};

#[test]
fn c04_tls12_dfm_tampered_ske_signature_rejected_including_skip_cert_verifier() {
    #[derive(Debug)]
    struct SkipUpstreamIdentityKeepSig {
        algs: crate::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for SkipUpstreamIdentityKeepSig {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(message, cert, dss, &self.algs)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            crate::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algs.supported_schemes()
        }
    }

    let tls12_profile = DfmProfile {
        session_id_mode: DfmSessionIdMode::Empty,
        cipher_suites: vec![
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
        ],
        extensions: vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::ExtendedMasterSecret,
            DfmExtensionTemplate::RenegotiationInfo,
            DfmExtensionTemplate::SupportedGroups(vec![
                DfmNamedGroupEntry::Group(NamedGroup::X25519),
                DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
                DfmNamedGroupEntry::Group(NamedGroup::secp521r1),
            ]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![
                DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                DfmSignatureSchemeEntry::Scheme(SignatureScheme::from(0x0904u16)),
            ]),
        ],
    };

    let run = |skip_cert: bool, tamper_sig: bool| -> Result<(), Error> {
        let provider = default_provider();
        let mut cfg = if skip_cert {
            ClientConfig::builder_with_provider(provider.clone().into())
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipUpstreamIdentityKeepSig {
                    algs: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth()
        } else {
            ClientConfig::builder_with_provider(provider.into())
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth()
        };
        cfg.dfm_profile = Some(Arc::new(tls12_profile.clone()));
        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut server =
            ServerConnection::new(make_server_config(default_provider(), &[&version::TLS12]))
                .unwrap();

        let _ = transfer_client_to_server(&mut client, &mut server)?;
        let mut flight = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut flight).unwrap();
        }

        let mut saw_ske = false;
        let mut pos = 0usize;
        while pos + 5 <= flight.len() {
            let ct = flight[pos];
            let rlen = u16::from_be_bytes([flight[pos + 3], flight[pos + 4]]) as usize;
            let rs = pos + 5;
            let re = rs + rlen;
            if ct == 0x16 {
                let mut hp = rs;
                while hp + 4 <= re {
                    let ht = flight[hp];
                    let hl = ((flight[hp + 1] as usize) << 16)
                        | ((flight[hp + 2] as usize) << 8)
                        | (flight[hp + 3] as usize);
                    let be = hp + 4 + hl;
                    if ht == 0x0c {
                        saw_ske = true;
                        if tamper_sig {
                            flight[be - 1] ^= 0x01;
                        }
                    }
                    hp = be;
                }
            }
            pos = re;
        }
        assert!(saw_ske, "TLS 1.2 SKE tamper injection hook must hit");

        let mut slice = flight.as_slice();
        while !slice.is_empty() {
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets()?;
        }
        complete_handshake(&mut client, &mut server)
    };

    run(false, false).expect("untampered TLS 1.2 DFM handshake must succeed");
    assert_eq!(
        run(false, true),
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    );
    run(true, false)
        .expect("untampered TLS 1.2 DFM handshake with SkipUpstreamIdentity must succeed");
    assert_eq!(
        run(true, true),
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    );

    // Also assert SKE with advertise-only P-521 or unoffered active P-384 and ML-DSA sig fail closed.
    let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipUpstreamIdentityKeepSig {
            algs: default_provider().signature_verification_algorithms,
        }))
        .with_no_client_auth();
    cfg.dfm_profile = Some(Arc::new(tls12_profile));
    let cfg = Arc::new(cfg);

    for (bad_group, bad_sig, expected_err) in [
        (
            NamedGroup::X25519,
            SignatureScheme::from(0x0904u16), // advertise-only ML-DSA
            Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme),
        ),
        (
            NamedGroup::X25519,
            SignatureScheme::ECDSA_NISTP384_SHA384, // active in verifier, NOT offered in CH1
            Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme),
        ),
        (
            NamedGroup::secp521r1, // advertise-only P-521
            SignatureScheme::ECDSA_NISTP256_SHA256,
            Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup),
        ),
        (
            NamedGroup::secp384r1, // active in provider, NOT offered in CH1
            SignatureScheme::ECDSA_NISTP256_SHA256,
            Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup),
        ),
    ] {
        // Note: for group tests we need a valid signature or a custom verifier that accepts sigs
        // so we reach step 4a (group check).
        #[derive(Debug)]
        struct AcceptSigForGroupCheck;
        impl ServerCertVerifier for AcceptSigForGroupCheck {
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
                vec![
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                ]
            }
        }

        let use_cfg =
            if expected_err == Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup) {
                let mut c2 = ClientConfig::builder_with_provider(default_provider().into())
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptSigForGroupCheck))
                    .with_no_client_auth();
                c2.dfm_profile = cfg.dfm_profile.clone();
                Arc::new(c2)
            } else {
                cfg.clone()
            };

        let mut client =
            ClientConnection::new(use_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w = Vec::new();
        client.write_tls(&mut w).unwrap();

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x10; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions {
                        extended_master_secret_ack: Some(()),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        let cert = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::Certificate(CertificateChain(vec![CertificateDer::from(
                    &b"dummy"[..],
                )])),
            )),
        };
        let ske = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Known(
                    ServerKeyExchange {
                        dss: DigitallySignedStruct::new(bad_sig, vec![0xaa; 64]),
                        params: ServerKeyExchangeParams::Ecdh(ServerEcdhParams {
                            curve_params: EcParameters {
                                curve_type: ECCurveType::NamedCurve,
                                named_group: bad_group,
                            },
                            public: PayloadU8::new(vec![0xbb; 32]),
                        }),
                    },
                )),
            )),
        };
        let done = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHelloDone,
            )),
        };

        let mut err = Ok(());
        for msg in [sh, cert, ske, done] {
            client
                .read_tls(&mut msg.into_wire_bytes().as_slice())
                .unwrap();
            if let Err(e) = client.process_new_packets() {
                err = Err(e);
                break;
            }
        }
        assert_eq!(err, Err(expected_err));
    }
}

#[test]
fn r1_dfm_trace_redacts_connection_material() {
    // 1. Direct Debug redaction check on public DfmRawExtension, DfmProfile, ClientConfig,
    //    plus internal DfmWireExtensions and DfmConnectionState ({:?} and {:#?}).
    let sentinel_raw: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
    let raw_ext = DfmRawExtension {
        typ: 51764,
        payload: sentinel_raw.to_vec(),
    };
    let mut p = minimal_tls13_dfm_profile();
    p.extensions
        .push(DfmExtensionTemplate::Raw(raw_ext.clone()));
    p.extensions
        .push(DfmExtensionTemplate::EchGrease(DfmEchGreaseSpec {
            kdf_id: 0x0001,
            aead_id: 0x0001,
            enc_len: 32,
            payload_len: 64,
        }));

    let cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        p.clone(),
        vec![b"h2".to_vec()],
    );
    for (label, formatted) in [
        ("DfmRawExtension {:?}", format!("{raw_ext:?}")),
        ("DfmRawExtension {:#?}", format!("{raw_ext:#?}")),
        ("DfmProfile {:?}", format!("{p:?}")),
        ("DfmProfile {:#?}", format!("{p:#?}")),
        ("ClientConfig {:?}", format!("{cfg:?}")),
        ("ClientConfig {:#?}", format!("{cfg:#?}")),
    ] {
        assert!(
            !formatted.contains("222, 173, 190, 239")
                && !formatted.contains("222,\n")
                && !formatted.contains("deadbeef")
                && !formatted.contains("payload:"),
            "{label} must not leak DfmRawExtension payload bytes"
        );
        assert!(
            formatted.contains("51764") && formatted.contains("len: 4"),
            "{label} must preserve redacted typ/len metadata"
        );
    }

    let state =
        crate::dfm::DfmConnectionState::new(&p, cfg.crypto_provider().secure_random).unwrap();
    let state_dbg = format!("{state:?}");
    if let Some(ech_body) = &state.ech_grease_body {
        let ech_slice = format!("{:?}", &ech_body[8..16]);
        assert!(
            !state_dbg.contains(&ech_slice),
            "DfmConnectionState Debug must not leak ECH GREASE bytes"
        );
    }

    let plan =
        crate::dfm::engine::validate_profile(&p, &cfg, crate::common_state::Protocol::Tcp).unwrap();
    let mut kx_state = crate::common_state::KxState::None;
    let shares = crate::dfm::engine::start_initial_key_shares(&plan, &cfg, &mut kx_state).unwrap();
    let sid = SessionId::random(cfg.crypto_provider().secure_random).unwrap();
    let built = crate::dfm::engine::build_client_hello(
        &p,
        &state,
        &cfg,
        crate::common_state::Protocol::Tcp,
        &ServerName::try_from("localhost").unwrap(),
        &sid,
        &crate::msgs::handshake::ClientExtensionsInput::default(),
        &shares,
        None,
        false,
    )
    .unwrap();
    let wire_dbg = format!("{:?}", built.wire_extensions);
    assert!(
        !wire_dbg.contains("222, 173, 190, 239") && !wire_dbg.contains("deadbeef"),
        "DfmWireExtensions Debug must not leak raw extension payload bytes"
    );

    // 2. Real TRACE + DEBUG capture over:
    //    (a) CH1 -> HRR (with sentinel cookie) -> CH2 -> SH
    //    (b) Full TLS 1.3 handshake (EE, CertificateRequest, Certificate, CV, Finished, app data)
    //    (c) Full TLS 1.2 handshake (SH, Certificate, OCSP CertificateStatus, SKE, CertificateRequest, Finished, app data)
    #[cfg(feature = "logging")]
    {
        struct TraceCaptureLogger;
        static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());
        static TARGET_TID: Mutex<Option<std::thread::ThreadId>> = Mutex::new(None);
        static LOGGER: TraceCaptureLogger = TraceCaptureLogger;

        impl log::Log for TraceCaptureLogger {
            fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, record: &log::Record<'_>) {
                if matches!(record.level(), log::Level::Trace | log::Level::Debug)
                    && !record
                        .target()
                        .starts_with("rustls::server")
                {
                    let target = *TARGET_TID.lock().unwrap();
                    if target == Some(std::thread::current().id()) {
                        CAPTURED.lock().unwrap().push(format!(
                            "{}: {}",
                            record.level(),
                            record.args()
                        ));
                    }
                }
            }
            fn flush(&self) {}
        }

        if log::set_logger(&LOGGER).is_err() {
            // Another unit test in this binary already installed env_logger; re-exec just this
            // test in an isolated subprocess so TRACE/DEBUG capture is never skipped.
            assert!(
                std::env::var_os("PRISMITM_R1_TRACE_CHILD").is_none(),
                "failed to install TraceCaptureLogger in isolated child process"
            );
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env("PRISMITM_R1_TRACE_CHILD", "1")
                .args([
                    "--exact",
                    "dfm::tests::negative_security::r1_dfm_trace_redacts_connection_material",
                ])
                .status()
                .expect("spawn isolated trace capture test");
            assert!(
                status.success(),
                "isolated TRACE/DEBUG capture test failed (status={status})"
            );
            return;
        }
        *TARGET_TID.lock().unwrap() = Some(std::thread::current().id());
        log::set_max_level(log::LevelFilter::Trace);
        CAPTURED.lock().unwrap().clear();

        // (a) Synthetic HRR + SH trace check.
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

        let cookie_bytes: [u8; 8] = [0xca, 0xfe, 0xba, 0xbe, 0x99, 0x88, 0x77, 0x66];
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
                        cookie: Some(PayloadU16::new(cookie_bytes.to_vec())),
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

        let sh_random = [0xab; 32];
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random(sh_random),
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

        // Helper optional client-cert verifier carrying a sentinel DN so both TLS 1.3 and
        // TLS 1.2 servers send CertificateRequest while still allowing handshake completion.
        #[derive(Debug)]
        struct SentinelOptionalClientVerifier {
            roots: [crate::DistinguishedName; 1],
        }
        impl crate::server::danger::ClientCertVerifier for SentinelOptionalClientVerifier {
            fn offer_client_auth(&self) -> bool {
                true
            }
            fn client_auth_mandatory(&self) -> bool {
                false
            }
            fn root_hint_subjects(&self) -> &[crate::DistinguishedName] {
                &self.roots
            }
            fn verify_client_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _now: UnixTime,
            ) -> Result<crate::server::danger::ClientCertVerified, Error> {
                Ok(crate::server::danger::ClientCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let sentinel_dn_bytes: [u8; 6] = [0x30, 0x04, 0xca, 0xfe, 0xd0, 0x0d];
        let sentinel_ocsp_bytes: [u8; 8] = [0xfa, 0xce, 0xb0, 0x0c, 0x11, 0x22, 0x33, 0x44];
        let client_verifier = Arc::new(SentinelOptionalClientVerifier {
            roots: [crate::DistinguishedName::from(sentinel_dn_bytes.to_vec())],
        });
        let (cert_chain, key_der) = ecdsa_p256_server_cert_and_key();
        let leaf_der_prefix_dec = format!(
            "{}, {}, {}, {}",
            cert_chain[0].as_ref()[0],
            cert_chain[0].as_ref()[1],
            cert_chain[0].as_ref()[2],
            cert_chain[0].as_ref()[3],
        );
        let leaf_der_hex = hex::encode(&cert_chain[0].as_ref()[..16]);

        // (b) Full TLS 1.3 handshake to EE, CertificateRequest, Certificate, Finished & app data.
        let mut srv13_cfg = ServerConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_client_cert_verifier(client_verifier.clone())
            .with_single_cert_with_ocsp(
                cert_chain.clone(),
                key_der.clone_key(),
                sentinel_ocsp_bytes.to_vec(),
            )
            .unwrap();
        srv13_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let mut c13 =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s13 = ServerConnection::new(Arc::new(srv13_cfg)).unwrap();
        let ch13_wire = transfer_client_to_server(&mut c13, &mut s13).unwrap();
        let ch13 = parse_raw_client_hello(&ch13_wire);
        complete_handshake(&mut c13, &mut s13).unwrap();
        assert_bidirectional_app_data(&mut c13, &mut s13);

        // (c) Full TLS 1.2 handshake with OCSP stapling + CertificateRequest + Finished & app data.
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
                DfmExtensionTemplate::Raw(raw_ext),
            ],
        };
        let cfg12 = make_dfm_client_config(
            default_provider(),
            &[&version::TLS12],
            tls12_profile,
            Vec::new(),
        );
        let srv12_cfg = ServerConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert_with_ocsp(cert_chain, key_der, sentinel_ocsp_bytes.to_vec())
            .unwrap();
        let mut c12 =
            ClientConnection::new(cfg12, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s12 = ServerConnection::new(Arc::new(srv12_cfg)).unwrap();
        let ch12_wire = transfer_client_to_server(&mut c12, &mut s12).unwrap();
        let ch12 = parse_raw_client_hello(&ch12_wire);
        complete_handshake(&mut c12, &mut s12).unwrap();
        assert_bidirectional_app_data(&mut c12, &mut s12);

        let logs = CAPTURED.lock().unwrap().join("\n");
        *TARGET_TID.lock().unwrap() = None;
        let ch_rand_hex = hex::encode(ch1.random);
        let ch13_rand_hex = hex::encode(ch13.random);
        let ch12_rand_hex = hex::encode(ch12.random);
        let ch_sid_hex = hex::encode(&ch1.session_id);
        let ch13_sid_hex = hex::encode(&ch13.session_id);
        let sh_rand_hex = hex::encode(sh_random);
        let cookie_hex = hex::encode(cookie_bytes);
        let raw_hex = hex::encode(sentinel_raw);
        let ocsp_hex = hex::encode(sentinel_ocsp_bytes);
        let dn_hex = hex::encode(sentinel_dn_bytes);

        assert!(
            logs.contains("Sending DFM ClientHello"),
            "must emit DFM CH trace metadata"
        );
        assert!(
            logs.contains("Got DFM HRR"),
            "must emit DFM HRR trace metadata"
        );
        assert!(
            logs.contains("We got DFM ServerHello"),
            "must emit DFM SH trace metadata"
        );
        assert!(
            logs.contains("TLS1.3 DFM encrypted extensions"),
            "must emit redacted DFM EE debug metadata"
        );
        assert!(
            logs.contains("Got DFM CertificateRequest"),
            "must emit redacted DFM CertificateRequest debug metadata"
        );
        assert!(
            logs.contains("Server stapled OCSP response (len=8)"),
            "must emit redacted DFM OCSP trace metadata"
        );
        assert!(
            logs.contains("Server cert chain (certs="),
            "must emit redacted DFM server cert chain trace metadata"
        );
        for (label, forbidden) in [
            ("encoded:", "encoded:"),
            ("ServerExtensions {", "ServerExtensions {"),
            ("CertificateRequestPayload", "CertificateRequestPayload"),
            (
                "Server stapled OCSP response is",
                "Server stapled OCSP response is",
            ),
            ("Server cert is [", "Server cert is ["),
            ("ch_rand_hex", ch_rand_hex.as_str()),
            ("ch13_rand_hex", ch13_rand_hex.as_str()),
            ("ch12_rand_hex", ch12_rand_hex.as_str()),
            ("ch_sid_hex", ch_sid_hex.as_str()),
            ("ch13_sid_hex", ch13_sid_hex.as_str()),
            ("sh_rand_hex", sh_rand_hex.as_str()),
            ("cookie_hex", cookie_hex.as_str()),
            ("cookie_dec", "202, 254, 186, 190"),
            ("raw_hex", raw_hex.as_str()),
            ("raw_dec", "222, 173, 190, 239"),
            ("ocsp_hex", ocsp_hex.as_str()),
            ("ocsp_dec", "250, 206, 176, 12"),
            ("dn_hex", dn_hex.as_str()),
            ("dn_dec", "202, 254, 208, 13"),
            ("leaf_der_hex", leaf_der_hex.as_str()),
            ("leaf_der_prefix_dec", leaf_der_prefix_dec.as_str()),
        ] {
            assert!(
                !logs.contains(forbidden),
                "TRACE/DEBUG logs must not contain forbidden material marker: {label}"
            );
        }
    }
}
