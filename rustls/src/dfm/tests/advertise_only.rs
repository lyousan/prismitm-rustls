use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use pki_types::{CertificateDer, ServerName, UnixTime};

use super::support::*;
use super::*;
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::dfm::{
    DfmCipherSuiteEntry, DfmError, DfmExtensionTemplate, DfmKeyShareEntry, DfmNamedGroupEntry,
    DfmProfile, DfmSessionIdMode, DfmSignatureSchemeEntry, DfmVersionEntry, default_provider,
};
use crate::enums::SignatureScheme;
use crate::msgs::base::PayloadU8;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, ECCurveType, ECPointFormat, NamedGroup};
use crate::msgs::handshake::{
    CertificateChain, EcParameters, HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry,
    Random, ServerEcdhParams, ServerExtensions, ServerKeyExchange, ServerKeyExchangeParams,
    ServerKeyExchangePayload, SessionId,
};
use crate::msgs::message::PlainMessage;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
use crate::{
    CipherSuite, DigitallySignedStruct, Error, PeerIncompatible, PeerMisbehaved, ProtocolVersion,
    version,
};

#[test]
fn b05_advertise_only_static_rsa_and_cbc_selection_returns_typed_error() {
    let advertised_suites = [
        // 4 static RSA
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
        // 10 TLS 1.2 CBC
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    ];

    let mut suites = vec![
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
    ];
    suites.extend(
        advertised_suites
            .iter()
            .copied()
            .map(DfmCipherSuiteEntry::Suite),
    );

    let mut profile = chrome_159_synthetic_profile();
    profile.cipher_suites = suites;
    let client_cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        profile,
        vec![b"h2".to_vec()],
    );

    // 1. Valid TLS 1.2 ServerHello selecting each advertised static RSA / CBC suite -> typed B-05 error.
    for suite in advertised_suites {
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x11; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: suite,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions::default()),
                }),
            )),
        };
        client
            .read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::Dfm(DfmError::AdvertiseOnlyCipherSuiteSelected {
                suite,
                in_hello_retry_request: false,
                server_version: ProtocolVersion::TLSv1_2,
            })),
            "TLS 1.2 SH selecting {suite:?} must return typed AdvertiseOnlyCipherSuiteSelected"
        );
    }

    // 2. HelloRetryRequest selecting an advertised static RSA / CBC suite -> typed error with in_hello_retry_request=true.
    for suite in [
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    ] {
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);

        let hrr = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch.session_id.len() as u8];
                        v.extend_from_slice(&ch.session_id);
                        v
                    })
                    .unwrap(),
                    cipher_suite: suite,
                    extensions: HelloRetryRequestExtensions {
                        supported_versions: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(NamedGroup::secp256r1),
                        ..HelloRetryRequestExtensions::default()
                    },
                }),
            )),
        };
        client
            .read_tls(&mut hrr.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::Dfm(DfmError::AdvertiseOnlyCipherSuiteSelected {
                suite,
                in_hello_retry_request: true,
                server_version: ProtocolVersion::TLSv1_3,
            }))
        );
    }

    // 3. Unoffered static RSA suite (not in profile) -> SelectedUnofferedCipherSuite (distinguishable from B-05).
    let unoffered_suite = CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256;
    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut ch_wire = Vec::new();
    client.write_tls(&mut ch_wire).unwrap();
    let sh = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0x12; 32]),
                compression_method: Compression::Null,
                cipher_suite: unoffered_suite,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions::default()),
            },
        ))),
    };
    client
        .read_tls(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        client.process_new_packets(),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::SelectedUnofferedCipherSuite
        ))
    );
}

#[test]
fn c06_static_rsa_only_and_cbc_only_profiles_fail_before_sending_zero_bytes() {
    for suites in [
        vec![
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384),
        ],
        vec![
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA),
        ],
    ] {
        let mut profile = chrome_159_synthetic_profile();
        profile.cipher_suites = suites;
        let cfg = make_dfm_client_config(
            default_provider(),
            crate::DEFAULT_VERSIONS,
            profile,
            Vec::new(),
        );
        let res = ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap());
        assert_eq!(
            res.err(),
            Some(Error::Dfm(DfmError::NoActiveCipherSuites)),
            "zero-active-suite profile must fail closed before emitting any ClientHello bytes"
        );
    }
}

#[test]
fn r2_b05_illegal_advertise_only_selections_fail_with_protocol_errors() {
    let mut profile = minimal_tls13_dfm_profile();
    profile.cipher_suites = vec![
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
        DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
    ];
    profile.extensions[4] = DfmExtensionTemplate::SupportedVersions(vec![
        DfmVersionEntry::Version(ProtocolVersion::TLSv1_3),
        DfmVersionEntry::Version(ProtocolVersion::TLSv1_2),
    ]);
    let cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        profile,
        Vec::new(),
    );

    // 1. After TLS 1.3 HRR, a TLS 1.2 SH selecting advertised RSA must fail with
    //    SelectedDifferentCipherSuiteAfterRetry (NOT AdvertiseOnlyCipherSuiteSelected).
    {
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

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
                        key_share: Some(NamedGroup::secp256r1),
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

        let bad_sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x11; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions::default()),
                }),
            )),
        };
        client
            .read_tls(&mut bad_sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry
            ))
        );
    }

    // 2. First TLS 1.2 SH selecting advertised RSA with RFC 8446 §4.1.3 downgrade sentinel.
    {
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();

        let mut rand_bytes = [0x22u8; 32];
        rand_bytes[24..].copy_from_slice(&crate::tls12::DOWNGRADE_SENTINEL);
        let bad_sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random(rand_bytes),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions::default()),
                }),
            )),
        };
        client
            .read_tls(&mut bad_sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::AttemptedDowngradeToTls12WhenTls13IsSupported
            ))
        );
    }

    // 3. First TLS 1.2 SH selecting advertised CBC echoing non-empty compatibility session_id.
    {
        let mut client =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

        let bad_sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x33; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch1.session_id.len() as u8];
                        v.extend_from_slice(&ch1.session_id);
                        v
                    })
                    .unwrap(),
                    extensions: Box::new(ServerExtensions::default()),
                }),
            )),
        };
        client
            .read_tls(&mut bad_sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::ServerEchoedCompatibilitySessionId
            ))
        );
    }

    // 4. TLS 1.3 SH selecting advertised TLS 1.2 RSA suite -> SelectedUnusableCipherSuiteForVersion.
    {
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

        let bad_sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x44; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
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
            .read_tls(&mut bad_sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SelectedUnusableCipherSuiteForVersion
            ))
        );
    }

    // 5. require_ems = true: TLS 1.2 SH omitting EMS MUST fail with
    //    ExtendedMasterSecretExtensionRequired for BOTH active (0xc02b) and
    //    advertise-only (0x009c) suites; when EMS IS present, 0x009c still returns
    //    AdvertiseOnlyCipherSuiteSelected (R2).
    {
        let ems_profile = DfmProfile {
            session_id_mode: DfmSessionIdMode::Empty,
            cipher_suites: vec![
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
            ],
            extensions: vec![
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::ExtendedMasterSecret,
                DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                    NamedGroup::X25519,
                )]),
                DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                )]),
            ],
        };
        let mut ems_cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        ems_cfg.require_ems = true;
        ems_cfg.dfm_profile = Some(Arc::new(ems_profile));
        let ems_cfg = Arc::new(ems_cfg);

        for suite in [
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        ] {
            let mut client =
                ClientConnection::new(ems_cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut w = Vec::new();
            client.write_tls(&mut w).unwrap();

            let sh_no_ems = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ServerHello(ServerHelloPayload {
                        random: Random([0x55; 32]),
                        compression_method: Compression::Null,
                        cipher_suite: suite,
                        legacy_version: ProtocolVersion::TLSv1_2,
                        session_id: SessionId::empty(),
                        extensions: Box::new(ServerExtensions::default()),
                    }),
                )),
            };
            client
                .read_tls(&mut sh_no_ems.into_wire_bytes().as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerIncompatible(
                    PeerIncompatible::ExtendedMasterSecretExtensionRequired
                )),
                "require_ems=true without EMS must reject {suite:?} with ExtendedMasterSecretExtensionRequired"
            );
        }

        let mut client =
            ClientConnection::new(ems_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w = Vec::new();
        client.write_tls(&mut w).unwrap();
        let sh_with_ems = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x66; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions {
                        extended_master_secret_ack: Some(()),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        client
            .read_tls(&mut sh_with_ems.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::Dfm(DfmError::AdvertiseOnlyCipherSuiteSelected {
                suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                in_hello_retry_request: false,
                server_version: ProtocolVersion::TLSv1_2,
            })),
            "require_ems=true WITH EMS must still classify 0x009c as AdvertiseOnlyCipherSuiteSelected"
        );
    }
}

#[test]
fn r4_mldsa_canonical_u16_advertised_and_rejected_even_if_verifier_claims_support() {
    assert_eq!(SignatureScheme::from(0x0904u16), SignatureScheme::ML_DSA_44);
    assert_eq!(SignatureScheme::from(0x0905u16), SignatureScheme::ML_DSA_65);
    assert_eq!(SignatureScheme::from(0x0906u16), SignatureScheme::ML_DSA_87);

    let mldsa_schemes = [
        SignatureScheme::from(0x0904u16),
        SignatureScheme::from(0x0905u16),
        SignatureScheme::from(0x0906u16),
    ];

    // 1. Default ring verifier accepts all 3 canonical ML-DSA schemes as advertise-only on wire.
    let mut p = minimal_tls13_dfm_profile();
    p.extensions[2] = DfmExtensionTemplate::SignatureAlgorithms(vec![
        DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
        DfmSignatureSchemeEntry::Scheme(mldsa_schemes[0]),
        DfmSignatureSchemeEntry::Scheme(mldsa_schemes[1]),
        DfmSignatureSchemeEntry::Scheme(mldsa_schemes[2]),
    ]);
    let default_cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        p.clone(),
        Vec::new(),
    );
    let mut c = ClientConnection::new(default_cfg, ServerName::try_from("localhost").unwrap())
        .expect("canonical ML-DSA u16 schemes must be advertisable under default verifier");
    let mut w = Vec::new();
    c.write_tls(&mut w).unwrap();
    assert_eq!(
        parse_raw_client_hello(&w)
            .signature_algorithms()
            .unwrap(),
        vec![0x0403, 0x0904, 0x0905, 0x0906]
    );

    // 2. Even if a custom verifier claims ML-DSA support, both TLS 1.2 SKE and TLS 1.3 CV reject it.
    #[derive(Debug)]
    struct VerifierClaimingMlDsa;
    impl ServerCertVerifier for VerifierClaimingMlDsa {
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
                SignatureScheme::ML_DSA_44,
                SignatureScheme::ML_DSA_65,
                SignatureScheme::ML_DSA_87,
            ]
        }
    }

    // TLS 1.2 SKE rejection for all 3 ML-DSA schemes.
    let tls12_profile = DfmProfile {
        session_id_mode: DfmSessionIdMode::Empty,
        cipher_suites: vec![DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        )],
        extensions: vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::ExtendedMasterSecret,
            DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                NamedGroup::X25519,
            )]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![
                DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                DfmSignatureSchemeEntry::Scheme(mldsa_schemes[0]),
                DfmSignatureSchemeEntry::Scheme(mldsa_schemes[1]),
                DfmSignatureSchemeEntry::Scheme(mldsa_schemes[2]),
            ]),
        ],
    };
    let mut cfg12 = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(VerifierClaimingMlDsa))
        .with_no_client_auth();
    cfg12.dfm_profile = Some(Arc::new(tls12_profile));
    let cfg12 = Arc::new(cfg12);

    for scheme in mldsa_schemes {
        let mut client =
            ClientConnection::new(cfg12.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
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
                        dss: DigitallySignedStruct::new(scheme, vec![0xaa; 64]),
                        params: ServerKeyExchangeParams::Ecdh(ServerEcdhParams {
                            curve_params: EcParameters {
                                curve_type: ECCurveType::NamedCurve,
                                named_group: NamedGroup::X25519,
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
        assert_eq!(
            err,
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
            )),
            "TLS 1.2 SKE with {scheme:?} must be rejected even if verifier claims support"
        );
    }

    // TLS 1.3 CertificateVerify rejection for all 3 ML-DSA schemes.
    for scheme in mldsa_schemes {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut cfg13 = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(VerifierClaimingMlDsa))
            .with_no_client_auth();
        cfg13.key_log = key_log.clone();
        cfg13.dfm_profile = Some(Arc::new(p.clone()));

        let mut client =
            ClientConnection::new(Arc::new(cfg13), ServerName::try_from("localhost").unwrap())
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

        let ee = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::EncryptedExtensions(Box::new(ServerExtensions::default())),
            )),
        });
        client
            .read_tls(
                &mut encrypter
                    .encrypt(ee.borrow_outbound(), 0)
                    .unwrap()
                    .encode()
                    .as_slice(),
            )
            .unwrap();
        client.process_new_packets().unwrap();

        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let cert_msg = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateTls13(
                    crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None),
                ),
            )),
        });
        client
            .read_tls(
                &mut encrypter
                    .encrypt(cert_msg.borrow_outbound(), 1)
                    .unwrap()
                    .encode()
                    .as_slice(),
            )
            .unwrap();
        client.process_new_packets().unwrap();

        let cv = PlainMessage::from(Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                    scheme,
                    vec![0x99; 64],
                )),
            )),
        });
        client
            .read_tls(
                &mut encrypter
                    .encrypt(cv.borrow_outbound(), 2)
                    .unwrap()
                    .encode()
                    .as_slice(),
            )
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
            )),
            "TLS 1.3 CV with {scheme:?} must be rejected even if verifier claims support"
        );
    }
}

#[test]
fn r15_advertise_only_policy_precedes_custom_crypto_provider() {
    #[derive(Debug)]
    struct CountingAdvertiseOnlyKxGroup {
        group: NamedGroup,
        starts: AtomicUsize,
    }

    impl crate::crypto::SupportedKxGroup for CountingAdvertiseOnlyKxGroup {
        fn start(&self) -> Result<Box<dyn crate::crypto::ActiveKeyExchange>, Error> {
            self.starts
                .fetch_add(1, Ordering::SeqCst);
            Err(Error::General(format!(
                "sentinel-advertise-only-kx-started:{:?}",
                self.group
            )))
        }

        fn name(&self) -> NamedGroup {
            self.group
        }
    }

    static P521_GROUP: CountingAdvertiseOnlyKxGroup = CountingAdvertiseOnlyKxGroup {
        group: NamedGroup::secp521r1,
        starts: AtomicUsize::new(0),
    };
    static KYBER_OLD_GROUP: CountingAdvertiseOnlyKxGroup = CountingAdvertiseOnlyKxGroup {
        group: NamedGroup::Unknown(0x6399),
        starts: AtomicUsize::new(0),
    };
    static P256_KYBER_OLD_GROUP: CountingAdvertiseOnlyKxGroup = CountingAdvertiseOnlyKxGroup {
        group: NamedGroup::Unknown(0x639a),
        starts: AtomicUsize::new(0),
    };
    P521_GROUP
        .starts
        .store(0, Ordering::SeqCst);
    KYBER_OLD_GROUP
        .starts
        .store(0, Ordering::SeqCst);
    P256_KYBER_OLD_GROUP
        .starts
        .store(0, Ordering::SeqCst);

    // Build a custom CryptoProvider that advertises P-521, obsolete Kyber 0x6399 (IANA 25497),
    // obsolete Kyber 0x639a (IANA 25498), AND static RSA 0x009c as if they were supported.
    let crate::SupportedCipherSuite::Tls12(base_tls12) =
        crate::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    else {
        unreachable!();
    };
    let custom_rsa_suite: &'static crate::Tls12CipherSuite =
        Box::leak(Box::new(crate::Tls12CipherSuite {
            common: crate::suites::CipherSuiteCommon {
                suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                ..base_tls12.common
            },
            prf_provider: base_tls12.prf_provider,
            kx: base_tls12.kx,
            sign: base_tls12.sign,
            aead_alg: base_tls12.aead_alg,
        }));

    let mut custom_provider = default_provider();
    custom_provider
        .kx_groups
        .push(&P521_GROUP);
    custom_provider
        .kx_groups
        .push(&KYBER_OLD_GROUP);
    custom_provider
        .kx_groups
        .push(&P256_KYBER_OLD_GROUP);
    custom_provider
        .cipher_suites
        .push(crate::SupportedCipherSuite::Tls12(custom_rsa_suite));

    let advertise_only_groups = [
        NamedGroup::secp521r1,
        NamedGroup::Unknown(0x6399),
        NamedGroup::Unknown(0x639a),
    ];

    // 1. CH1 explicitly requesting KeyShare for P-521, 0x6399, or 0x639a MUST be rejected
    //    at ClientConnection::new with 0 start() calls.
    for adv_group in advertise_only_groups {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions[1] = DfmExtensionTemplate::SupportedGroups(vec![
            DfmNamedGroupEntry::Group(NamedGroup::X25519),
            DfmNamedGroupEntry::Group(adv_group),
        ]);
        p.extensions[3] = DfmExtensionTemplate::KeyShare(vec![
            DfmKeyShareEntry::Group(NamedGroup::X25519),
            DfmKeyShareEntry::Group(adv_group),
        ]);
        let cfg =
            make_dfm_client_config(custom_provider.clone(), &[&version::TLS13], p, Vec::new());
        let err = ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err();
        assert!(
            matches!(err, Some(Error::Dfm(DfmError::InvalidProfile(_)))),
            "KeyShare for advertise-only {adv_group:?} must be rejected before send, got {err:?}"
        );
    }
    assert_eq!(P521_GROUP.starts.load(Ordering::SeqCst), 0);
    assert_eq!(
        KYBER_OLD_GROUP
            .starts
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        P256_KYBER_OLD_GROUP
            .starts
            .load(Ordering::SeqCst),
        0
    );

    // 2. CH1 advertising P-521, 0x6399 & 0x639a in supported_groups (with only X25519 key_share):
    //    all appear on wire in exact order, and HRR selecting any MUST fail closed with 0 start() calls.
    let mut hrr_profile = minimal_tls13_dfm_profile();
    hrr_profile.extensions[1] = DfmExtensionTemplate::SupportedGroups(vec![
        DfmNamedGroupEntry::Group(NamedGroup::X25519),
        DfmNamedGroupEntry::Group(NamedGroup::secp521r1),
        DfmNamedGroupEntry::Group(NamedGroup::Unknown(0x6399)),
        DfmNamedGroupEntry::Group(NamedGroup::Unknown(0x639a)),
    ]);
    let hrr_cfg = make_dfm_client_config(
        custom_provider.clone(),
        &[&version::TLS13],
        hrr_profile,
        Vec::new(),
    );
    for adv_group in advertise_only_groups {
        let mut client =
            ClientConnection::new(hrr_cfg.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);
        assert!(
            ch1.supported_groups()
                .unwrap()
                .contains(&u16::from(adv_group)),
            "wire supported_groups must still advertise {adv_group:?}"
        );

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
                        key_share: Some(adv_group),
                        ..HelloRetryRequestExtensions::default()
                    },
                }),
            )),
        };
        client
            .read_tls(&mut hrr.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup
            )),
            "HRR selecting advertise-only {adv_group:?} must be rejected under custom provider"
        );
    }
    assert_eq!(P521_GROUP.starts.load(Ordering::SeqCst), 0);
    assert_eq!(
        KYBER_OLD_GROUP
            .starts
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        P256_KYBER_OLD_GROUP
            .starts
            .load(Ordering::SeqCst),
        0
    );

    // 3. TLS 1.2 SKE selecting advertised P-521, 0x6399, or 0x639a under custom provider MUST
    //    reject with SelectedUnofferedKxGroup and 0 start() calls.
    {
        #[derive(Debug)]
        struct AcceptAllVerifier;
        impl ServerCertVerifier for AcceptAllVerifier {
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
                vec![SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let tls12_p = DfmProfile {
            session_id_mode: DfmSessionIdMode::Empty,
            cipher_suites: vec![DfmCipherSuiteEntry::Suite(
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            )],
            extensions: vec![
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::ExtendedMasterSecret,
                DfmExtensionTemplate::SupportedGroups(vec![
                    DfmNamedGroupEntry::Group(NamedGroup::X25519),
                    DfmNamedGroupEntry::Group(NamedGroup::secp521r1),
                    DfmNamedGroupEntry::Group(NamedGroup::Unknown(0x6399)),
                    DfmNamedGroupEntry::Group(NamedGroup::Unknown(0x639a)),
                ]),
                DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                )]),
            ],
        };
        let mut cfg12 = ClientConfig::builder_with_provider(custom_provider.clone().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllVerifier))
            .with_no_client_auth();
        cfg12.dfm_profile = Some(Arc::new(tls12_p));
        let cfg12 = Arc::new(cfg12);

        for adv_group in advertise_only_groups {
            let mut client =
                ClientConnection::new(cfg12.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut w = Vec::new();
            client.write_tls(&mut w).unwrap();

            let sh = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ServerHello(ServerHelloPayload {
                        random: Random([0x12; 32]),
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
                            dss: DigitallySignedStruct::new(
                                SignatureScheme::ECDSA_NISTP256_SHA256,
                                vec![0xaa; 64],
                            ),
                            params: ServerKeyExchangeParams::Ecdh(ServerEcdhParams {
                                curve_params: EcParameters {
                                    curve_type: ECCurveType::NamedCurve,
                                    named_group: adv_group,
                                },
                                public: PayloadU8::new(vec![0x04; 133]),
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
            assert_eq!(
                err,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::SelectedUnofferedKxGroup
                )),
                "TLS 1.2 SKE selecting advertise-only {adv_group:?} must be rejected under custom provider"
            );
        }
        assert_eq!(P521_GROUP.starts.load(Ordering::SeqCst), 0);
        assert_eq!(
            KYBER_OLD_GROUP
                .starts
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            P256_KYBER_OLD_GROUP
                .starts
                .load(Ordering::SeqCst),
            0
        );
    }

    // 4. Custom provider registering advertise-only static RSA 0x009c:
    //    (a) Profile offering ONLY 0x009c MUST still fail with NoActiveCipherSuites;
    //    (b) TLS 1.2 SH selecting 0x009c MUST still return AdvertiseOnlyCipherSuiteSelected;
    //    (c) TLS 1.3 HRR selecting 0x009c MUST still return AdvertiseOnlyCipherSuiteSelected.
    {
        let rsa_only = DfmProfile {
            session_id_mode: DfmSessionIdMode::Empty,
            cipher_suites: vec![DfmCipherSuiteEntry::Suite(
                CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
            )],
            extensions: vec![
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::ExtendedMasterSecret,
                DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                    NamedGroup::X25519,
                )]),
                DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                )]),
            ],
        };
        let rsa_only_cfg = make_dfm_client_config(
            custom_provider.clone(),
            &[&version::TLS12],
            rsa_only,
            Vec::new(),
        );
        assert_eq!(
            ClientConnection::new(rsa_only_cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::NoActiveCipherSuites)),
            "advertise-only 0x009c must never count as active even if in custom CryptoProvider"
        );

        let mut mixed = minimal_tls13_dfm_profile();
        mixed.cipher_suites = vec![
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
        ];
        mixed.extensions[4] = DfmExtensionTemplate::SupportedVersions(vec![
            DfmVersionEntry::Version(ProtocolVersion::TLSv1_3),
            DfmVersionEntry::Version(ProtocolVersion::TLSv1_2),
        ]);
        let mixed_cfg =
            make_dfm_client_config(custom_provider, crate::DEFAULT_VERSIONS, mixed, Vec::new());

        // (b) SH selecting 0x009c
        let mut c_sh = ClientConnection::new(
            mixed_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut w = Vec::new();
        c_sh.write_tls(&mut w).unwrap();
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x77; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions::default()),
                }),
            )),
        };
        c_sh.read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            c_sh.process_new_packets(),
            Err(Error::Dfm(DfmError::AdvertiseOnlyCipherSuiteSelected {
                suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                in_hello_retry_request: false,
                server_version: ProtocolVersion::TLSv1_2,
            }))
        );

        // (c) HRR selecting 0x009c
        let mut c_hrr =
            ClientConnection::new(mixed_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w = Vec::new();
        c_hrr.write_tls(&mut w).unwrap();
        let ch1 = parse_raw_client_hello(&w);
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
                    cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                    extensions: HelloRetryRequestExtensions {
                        supported_versions: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(NamedGroup::secp256r1),
                        ..HelloRetryRequestExtensions::default()
                    },
                }),
            )),
        };
        c_hrr
            .read_tls(&mut hrr.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            c_hrr.process_new_packets(),
            Err(Error::Dfm(DfmError::AdvertiseOnlyCipherSuiteSelected {
                suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
                in_hello_retry_request: true,
                server_version: ProtocolVersion::TLSv1_3,
            }))
        );
    }
}
