use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::ServerName;

use super::support::*;
use super::*;
use crate::dfm::mlkem::MLKEM768_ENCAP_LEN;
use crate::dfm::{
    DfmError, DfmExtensionTemplate, DfmKeyShareEntry, DfmNamedGroupEntry, DfmRawExtension,
    DfmSessionIdMode, MAX_RAW_EXTENSION_LEN, default_provider, is_grease, kx_group,
};
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, NamedGroup};
use crate::msgs::handshake::{
    HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry, Random, ServerExtensions,
    SessionId,
};
use crate::{CipherSuite, Error, HandshakeKind, PeerMisbehaved, ProtocolVersion, version};

#[test]
fn independent_md5_and_ja4_match_known_reference_vectors() {
    assert_eq!(md5_hex(b"771,4865,,,"), "ea1e247991e541e39bf918cb7cfa5139");
    // FoxIO JA4 worked example (mirrors prismitm-tls/src/fingerprint.rs test).
    let cipher_hash =
        sha256_12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9");
    assert_eq!(cipher_hash, "8daaf6152771");
    let ext_hash = sha256_12(
        "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601",
    );
    assert_eq!(ext_hash, "e5627efa2ab1");
}

#[test]
fn a01_a02_chrome_159_synthetic_golden_vector_direct_and_forced_hrr_to_finished() {
    let profile = chrome_159_synthetic_profile();
    let client_cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        profile,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    );

    // 1. Direct TLS 1.3 handshake (no HRR, negotiates X25519MLKEM768) + wire JA3/JA4 check.
    let mut client = ClientConnection::new(
        client_cfg.clone(),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13])).unwrap();

    let ch1_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
    let parsed_ch1 = parse_raw_client_hello(&ch1_wire);

    assert_eq!(parsed_ch1.legacy_version, 0x0303);
    assert_eq!(parsed_ch1.session_id.len(), 32);
    assert_eq!(parsed_ch1.compression_methods, vec![0x00]);
    assert_eq!(parsed_ch1.cipher_suites.len(), 16);
    assert!(is_grease(parsed_ch1.cipher_suites[0]));
    assert_eq!(
        &parsed_ch1.cipher_suites[1..],
        &[
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ]
    );

    // Verify exact extension order including 2 distinct GREASE extensions, Raw 51764, L2 slots.
    let ext_ids = parsed_ch1.extension_types();
    assert_eq!(ext_ids.len(), 19, "CH1 > 511 B omits RFC 7685 Padding");
    let g_ext0 = ext_ids[0];
    let g_ext1 = ext_ids[18];
    assert!(is_grease(g_ext0) && is_grease(g_ext1) && g_ext0 != g_ext1);
    assert_eq!(parsed_ch1.extensions[0].1.len(), 0);
    assert_eq!(parsed_ch1.extensions[18].1, vec![0x00]);
    assert_eq!(
        &ext_ids[1..18],
        &[
            0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613, 51764, 65037
        ]
    );
    assert_eq!(parsed_ch1.ext(51764), Some(&[0x00][..]));
    assert_eq!(parsed_ch1.ext(35), Some(&[][..]));
    assert_eq!(parsed_ch1.ext(18), Some(&[][..]));
    assert_eq!(parsed_ch1.ext(65281), Some(&[0x00][..]));
    assert!(parsed_ch1.ext(21).is_none());

    // Verify GREASE consistency between supported_groups and key_share (RFC 8701).
    let groups = parsed_ch1.supported_groups().unwrap();
    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..], &[0x11ec, 0x001d, 0x0017, 0x0018]);
    let shares = parsed_ch1.key_shares().unwrap();
    assert_eq!(shares.len(), 3);
    assert_eq!(shares[0].0, groups[0]);
    assert_eq!(shares[0].1, vec![0x00]);
    assert_eq!(shares[1].0, 0x11ec);
    assert_eq!(shares[1].1.len(), MLKEM768_ENCAP_LEN + X25519_LEN);
    assert_eq!(shares[2].0, 0x001d);
    assert_eq!(shares[2].1.len(), X25519_LEN);

    // Verify supported_versions GREASE + TLS 1.3 + TLS 1.2.
    let vers = parsed_ch1.supported_versions().unwrap();
    assert_eq!(vers.len(), 3);
    assert!(is_grease(vers[0]));
    assert_eq!(&vers[1..], &[0x0304, 0x0303]);

    // Verify ML-DSA advertised in signature_algorithms.
    let sigs = parsed_ch1
        .signature_algorithms()
        .unwrap();
    assert_eq!(
        sigs,
        vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0904, 0x0905, 0x0906
        ]
    );

    // Verify concrete golden JA3 canonical, MD5 digest, and JA4 literals for #15 cross-check.
    let (ja3_canonical, ja3_digest) = parsed_ch1.ja3();
    assert_eq!(ja3_canonical, CHROME_159_GOLDEN_JA3_CANONICAL);
    assert_eq!(ja3_digest, CHROME_159_GOLDEN_JA3_MD5);
    assert_eq!(parsed_ch1.ja4(), CHROME_159_GOLDEN_JA4);

    complete_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_bidirectional_app_data(&mut client, &mut server);

    // 2. Forced HRR to Finished (server only supports secp256r1 -> HRR -> CH2 -> Finished).
    #[allow(deprecated)]
    let p256_server_provider = CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1],
        ..crate::crypto::ring::default_provider()
    };
    let mut hrr_client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut hrr_server =
        ServerConnection::new(make_server_config(p256_server_provider, &[&version::TLS13]))
            .unwrap();

    let hrr_ch1_wire = transfer_client_to_server(&mut hrr_client, &mut hrr_server).unwrap();
    let hrr_ch1 = parse_raw_client_hello(&hrr_ch1_wire);
    let _hrr_wire = transfer_server_to_client(&mut hrr_server, &mut hrr_client).unwrap();
    assert_eq!(
        hrr_client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    let hrr_ch2_wire = transfer_client_to_server(&mut hrr_client, &mut hrr_server).unwrap();
    let hrr_ch2 = parse_raw_client_hello(&hrr_ch2_wire);

    // Contract #5: CH2 reuses random, SID, all GREASE codepoints, ECH GREASE, and relative order.
    assert_eq!(hrr_ch2.random, hrr_ch1.random);
    assert_eq!(hrr_ch2.session_id, hrr_ch1.session_id);
    assert_eq!(hrr_ch2.cipher_suites, hrr_ch1.cipher_suites);
    assert_eq!(hrr_ch2.supported_groups(), hrr_ch1.supported_groups());
    assert_eq!(hrr_ch2.supported_versions(), hrr_ch1.supported_versions());
    assert_eq!(hrr_ch2.ext(65037), hrr_ch1.ext(65037));

    // Group-change HRR: CH2 key_share contains ONLY the newly requested secp256r1 share.
    let ch2_shares = hrr_ch2.key_shares().unwrap();
    assert_eq!(ch2_shares.len(), 1);
    assert_eq!(ch2_shares[0].0, u16::from(NamedGroup::secp256r1));

    // CH2 reuses CH1's exact extension order; because CH2 already exceeds 511 B
    // with ECH GREASE, RFC 7685 omits Padding (exact 256..=511 B padding boundaries
    // are verified in `rfc7685_padding_boundaries_and_transcript_consistency`).
    assert!(hrr_ch2.handshake_len >= 512);
    assert_eq!(hrr_ch2.extension_types(), hrr_ch1.extension_types());
    assert!(hrr_ch2.ext(21).is_none());

    complete_handshake(&mut hrr_client, &mut hrr_server).unwrap();
    assert_eq!(
        hrr_client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        hrr_server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        hrr_client
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::secp256r1
    );
    assert_bidirectional_app_data(&mut hrr_client, &mut hrr_server);
}

#[test]
fn hrr_cookie_only_preserves_all_shares_and_cookie_with_offered_group_fails_closed() {
    let profile = chrome_159_synthetic_profile();
    let client_cfg = make_dfm_client_config(
        default_provider(),
        crate::DEFAULT_VERSIONS,
        profile,
        vec![b"h2".to_vec()],
    );

    // 1. Pure-cookie HRR (key_share: None) keeps ALL CH1 shares (GREASE + hybrid + X25519).
    let mut client = ClientConnection::new(
        client_cfg.clone(),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut ch1_wire = Vec::new();
    client.write_tls(&mut ch1_wire).unwrap();
    let ch1 = parse_raw_client_hello(&ch1_wire);

    let cookie_bytes = vec![0xde, 0xad, 0xbe, 0xef, 0x42];
    let hrr_cookie_only = Message {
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
                    cookie: Some(PayloadU16::new(cookie_bytes.clone())),
                    key_share: None,
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };
    client
        .read_tls(
            &mut hrr_cookie_only
                .into_wire_bytes()
                .as_slice(),
        )
        .unwrap();
    client.process_new_packets().unwrap();

    let mut ch2_wire = Vec::new();
    client.write_tls(&mut ch2_wire).unwrap();
    let ch2 = parse_raw_client_hello(&ch2_wire);

    assert_eq!(ch2.random, ch1.random);
    assert_eq!(ch2.session_id, ch1.session_id);
    assert_eq!(ch2.key_shares(), ch1.key_shares());
    assert_eq!(ch2.ext(65037), ch1.ext(65037));
    // Cookie inserted preserving all CH1 extension relative order.
    let ch2_ids = ch2.extension_types();
    assert_eq!(&ch2_ids[..19], ch1.extension_types().as_slice());
    assert_eq!(ch2_ids[19], 44);
    assert_eq!(&ch2.ext(44).unwrap()[2..], cookie_bytes.as_slice());

    // 2. HRR with BOTH cookie AND an already-offered group (X25519) MUST fail closed (Contract #5).
    let mut client2 = ClientConnection::new(
        client_cfg.clone(),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut ch1_wire2 = Vec::new();
    client2
        .write_tls(&mut ch1_wire2)
        .unwrap();
    let ch1_2 = parse_raw_client_hello(&ch1_wire2);

    let hrr_cookie_offered_group = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::read_bytes(&{
                    let mut v = vec![ch1_2.session_id.len() as u8];
                    v.extend_from_slice(&ch1_2.session_id);
                    v
                })
                .unwrap(),
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                extensions: HelloRetryRequestExtensions {
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    cookie: Some(PayloadU16::new(vec![1, 2, 3])),
                    key_share: Some(NamedGroup::X25519),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };
    client2
        .read_tls(
            &mut hrr_cookie_offered_group
                .into_wire_bytes()
                .as_slice(),
        )
        .unwrap();
    assert_eq!(
        client2.process_new_packets(),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup
        ))
    );

    // 3. HRR requesting advertise-only groups (P-521, old Kyber 0x6399/0xfe31) MUST fail closed.
    let mut adv_profile = minimal_tls13_dfm_profile();
    adv_profile.extensions[1] = DfmExtensionTemplate::SupportedGroups(vec![
        DfmNamedGroupEntry::Group(NamedGroup::X25519),
        DfmNamedGroupEntry::Group(NamedGroup::secp521r1),
        DfmNamedGroupEntry::Group(NamedGroup::Unknown(0x6399)),
        DfmNamedGroupEntry::Group(NamedGroup::Unknown(0xfe31)),
    ]);
    let adv_cfg = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        adv_profile,
        Vec::new(),
    );
    for bad_group in [
        NamedGroup::secp521r1,
        NamedGroup::Unknown(0x6399),
        NamedGroup::Unknown(0xfe31),
        NamedGroup::secp384r1, // active in provider, NOT offered in CH1
    ] {
        let mut c =
            ClientConnection::new(adv_cfg.clone(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut w = Vec::new();
        c.write_tls(&mut w).unwrap();
        let p = parse_raw_client_hello(&w);
        let hrr = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![p.session_id.len() as u8];
                        v.extend_from_slice(&p.session_id);
                        v
                    })
                    .unwrap(),
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    extensions: HelloRetryRequestExtensions {
                        supported_versions: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(bad_group),
                        ..HelloRetryRequestExtensions::default()
                    },
                }),
            )),
        };
        c.read_tls(&mut hrr.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            c.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup
            )),
            "HRR selecting {bad_group:?} must fail closed"
        );
    }

    // 4. TLS 1.3 ServerHello with mismatched session_id MUST fail closed (Contract #5).
    for sid_mode in [DfmSessionIdMode::Random32, DfmSessionIdMode::Empty] {
        let mut p = minimal_tls13_dfm_profile();
        p.session_id_mode = sid_mode;
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        let mut c = ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w = Vec::new();
        c.write_tls(&mut w).unwrap();
        let wrong_sid = match sid_mode {
            DfmSessionIdMode::Random32 => SessionId::empty(),
            DfmSessionIdMode::Empty => SessionId::random(default_provider().secure_random).unwrap(),
        };
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x33; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: wrong_sid,
                    extensions: Box::new(ServerExtensions {
                        selected_version: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[0x44; 32][..])),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        c.read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            c.process_new_packets(),
            Err(Error::Dfm(DfmError::ServerHelloSessionIdMismatch))
        );
    }
}

#[test]
fn rfc7685_padding_boundaries_and_transcript_consistency() {
    // Measure base unpadded length of a minimal TLS 1.3 profile with Padding slot.
    let make_profile_with_raw_len = |raw_len: Option<usize>| {
        let mut p = minimal_tls13_dfm_profile();
        if let Some(len) = raw_len {
            p.extensions
                .push(DfmExtensionTemplate::Raw(DfmRawExtension {
                    typ: 51764,
                    payload: vec![0xaa; len],
                }));
        }
        p.extensions
            .push(DfmExtensionTemplate::Padding);
        p
    };

    // Baseline (< 256 B): no padding emitted.
    let cfg_small = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        make_profile_with_raw_len(None),
        Vec::new(),
    );
    let mut c =
        ClientConnection::new(cfg_small, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w = Vec::new();
    c.write_tls(&mut w).unwrap();
    let base = parse_raw_client_hello(&w);
    assert!(base.handshake_len < 256);
    assert!(base.ext(21).is_none());

    // Tune raw extension payload so unpadded handshake_len lands at exact target sizes:
    // Adding Raw(51764, len) adds (4 + len) bytes.
    let target_300_raw = 300 - base.handshake_len - 4;
    assert!(target_300_raw <= MAX_RAW_EXTENSION_LEN);
    let cfg_300 = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        make_profile_with_raw_len(Some(target_300_raw)),
        Vec::new(),
    );
    let mut c300 =
        ClientConnection::new(cfg_300, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s300 =
        ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13])).unwrap();
    let w300 = transfer_client_to_server(&mut c300, &mut s300).unwrap();
    let p300 = parse_raw_client_hello(&w300);
    assert_eq!(p300.handshake_len, 512);
    let pad300 = p300
        .ext(21)
        .expect("Padding must be emitted for 300 B CH");
    assert_eq!(pad300.len(), 512 - 300 - 4);
    assert!(pad300.iter().all(|&b| b == 0));
    // Complete handshake to verify transcript hash matches padded wire bytes 100%.
    complete_handshake(&mut c300, &mut s300).unwrap();
    assert_bidirectional_app_data(&mut c300, &mut s300);

    // Unpadded length = 510 B (in 509..=511): 0-byte Padding extension pushes total to 514 B >= 512 B.
    // Use two distinct Raw extensions to reach 510 B without exceeding 256 B per Raw ext.
    let delta_510 = 510 - base.handshake_len;
    let r1 = 200usize;
    let r2 = delta_510 - (4 + r1) - 4;
    assert!(r2 <= MAX_RAW_EXTENSION_LEN);
    let mut p510 = minimal_tls13_dfm_profile();
    p510.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![0x11; r1],
        }));
    p510.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51765,
            payload: vec![0x22; r2],
        }));
    p510.extensions
        .push(DfmExtensionTemplate::Padding);
    let cfg_510 = make_dfm_client_config(default_provider(), &[&version::TLS13], p510, Vec::new());
    let mut c510 =
        ClientConnection::new(cfg_510, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut s510 =
        ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13])).unwrap();
    let w510 = transfer_client_to_server(&mut c510, &mut s510).unwrap();
    let parsed_510 = parse_raw_client_hello(&w510);
    assert_eq!(parsed_510.ext(21), Some(&[][..]));
    assert_eq!(parsed_510.handshake_len, 514);
    complete_handshake(&mut c510, &mut s510).unwrap();

    // Unpadded length = 512 B: Padding MUST be omitted.
    let mut p512 = minimal_tls13_dfm_profile();
    p512.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51764,
            payload: vec![0x11; r1],
        }));
    p512.extensions
        .push(DfmExtensionTemplate::Raw(DfmRawExtension {
            typ: 51765,
            payload: vec![0x22; r2 + 2],
        }));
    p512.extensions
        .push(DfmExtensionTemplate::Padding);
    let cfg_512 = make_dfm_client_config(default_provider(), &[&version::TLS13], p512, Vec::new());
    let mut c512 =
        ClientConnection::new(cfg_512, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut w512 = Vec::new();
    c512.write_tls(&mut w512).unwrap();
    let parsed_512 = parse_raw_client_hello(&w512);
    assert_eq!(parsed_512.handshake_len, 512);
    assert!(parsed_512.ext(21).is_none());
}

#[test]
fn r5_key_share_must_be_same_order_subsequence_of_supported_groups() {
    // 1. Reversed real groups rejected before send.
    let mut rev = minimal_tls13_dfm_profile();
    rev.extensions[1] = DfmExtensionTemplate::SupportedGroups(vec![
        DfmNamedGroupEntry::Group(NamedGroup::X25519),
        DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
    ]);
    rev.extensions[3] = DfmExtensionTemplate::KeyShare(vec![
        DfmKeyShareEntry::Group(NamedGroup::secp256r1),
        DfmKeyShareEntry::Group(NamedGroup::X25519),
    ]);
    let cfg_rev = make_dfm_client_config(default_provider(), &[&version::TLS13], rev, Vec::new());
    assert!(matches!(
        ClientConnection::new(cfg_rev, ServerName::try_from("localhost").unwrap()).err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));

    // 2. Reversed GREASE order relative to real group rejected before send.
    for (groups, shares) in [
        (
            vec![
                DfmNamedGroupEntry::Group(NamedGroup::X25519),
                DfmNamedGroupEntry::Grease,
                DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
            ],
            vec![
                DfmKeyShareEntry::Grease,
                DfmKeyShareEntry::Group(NamedGroup::X25519),
            ],
        ),
        (
            vec![
                DfmNamedGroupEntry::Grease,
                DfmNamedGroupEntry::Group(NamedGroup::X25519),
                DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
            ],
            vec![
                DfmKeyShareEntry::Group(NamedGroup::X25519),
                DfmKeyShareEntry::Grease,
            ],
        ),
    ] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions[1] = DfmExtensionTemplate::SupportedGroups(groups);
        p.extensions[3] = DfmExtensionTemplate::KeyShare(shares);
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert!(matches!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(_)))
        ));
    }

    // 3. Non-contiguous same-order subsequence (with GREASE) succeeds.
    let mut non_contig = minimal_tls13_dfm_profile();
    non_contig.extensions[1] = DfmExtensionTemplate::SupportedGroups(vec![
        DfmNamedGroupEntry::Grease,
        DfmNamedGroupEntry::Group(NamedGroup::X25519MLKEM768),
        DfmNamedGroupEntry::Group(NamedGroup::X25519),
        DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
        DfmNamedGroupEntry::Group(NamedGroup::secp384r1),
    ]);
    non_contig.extensions[3] = DfmExtensionTemplate::KeyShare(vec![
        DfmKeyShareEntry::Grease,
        DfmKeyShareEntry::Group(NamedGroup::X25519),
        DfmKeyShareEntry::Group(NamedGroup::secp384r1),
    ]);
    let cfg_ok = make_dfm_client_config(
        default_provider(),
        &[&version::TLS13],
        non_contig,
        Vec::new(),
    );
    let mut client =
        ClientConnection::new(cfg_ok, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let ch = parse_raw_client_hello(&wire);
    let groups = ch.supported_groups().unwrap();
    let ks = ch.key_shares().unwrap();
    assert_eq!(ks.len(), 3);
    assert_eq!(ks[0].0, groups[0]);
    assert_eq!(ks[1].0, u16::from(NamedGroup::X25519));
    assert_eq!(ks[2].0, u16::from(NamedGroup::secp384r1));
}

#[test]
fn r8_alpn_length_validation_before_encoding_on_standard_and_explicit_entries() {
    let mut profile = minimal_tls13_dfm_profile();
    profile
        .extensions
        .push(DfmExtensionTemplate::Alpn);

    let make_cfg = |alpn: Vec<Vec<u8>>| {
        make_dfm_client_config(
            default_provider(),
            &[&version::TLS13],
            profile.clone(),
            alpn,
        )
    };

    // 1. 0 B ALPN item rejected on both standard and explicit ALPN entrypoints (no panic).
    assert!(matches!(
        ClientConnection::new(
            make_cfg(vec![Vec::new()]),
            ServerName::try_from("localhost").unwrap()
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));
    assert!(matches!(
        ClientConnection::new_with_alpn(
            make_cfg(Vec::new()),
            ServerName::try_from("localhost").unwrap(),
            vec![b"h2".to_vec(), Vec::new()]
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));

    // 2. 256 B ALPN item rejected on both standard and explicit entrypoints (no u8 truncation).
    assert!(matches!(
        ClientConnection::new(
            make_cfg(vec![vec![b'a'; 256]]),
            ServerName::try_from("localhost").unwrap()
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));
    assert!(matches!(
        ClientConnection::new_with_alpn(
            make_cfg(Vec::new()),
            ServerName::try_from("localhost").unwrap(),
            vec![vec![b'b'; 256]]
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));

    // 3. Total encoded ALPN list exceeding extension u16 budget rejected (no debug_assert panic).
    let oversized: Vec<Vec<u8>> = (0..257)
        .map(|_| vec![b'x'; 255])
        .collect();
    assert_eq!(
        ClientConnection::new(
            make_cfg(oversized.clone()),
            ServerName::try_from("localhost").unwrap()
        )
        .err(),
        Some(Error::Dfm(DfmError::ClientHelloTooLarge))
    );
    assert_eq!(
        ClientConnection::new_with_alpn(
            make_cfg(Vec::new()),
            ServerName::try_from("localhost").unwrap(),
            oversized
        )
        .err(),
        Some(Error::Dfm(DfmError::ClientHelloTooLarge))
    );

    // 4. UnbufferedClientConnection standard & explicit ALPN entrypoints also reject 0 B / 256 B.
    assert!(matches!(
        crate::client::UnbufferedClientConnection::new(
            make_cfg(vec![Vec::new()]),
            ServerName::try_from("localhost").unwrap()
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));
    assert!(matches!(
        crate::client::UnbufferedClientConnection::new_with_alpn(
            make_cfg(Vec::new()),
            ServerName::try_from("localhost").unwrap(),
            vec![vec![b'c'; 256]]
        )
        .err(),
        Some(Error::Dfm(DfmError::InvalidProfile(_)))
    ));

    // 5. 255 B ALPN boundary succeeds with exact wire encoding.
    let max_item = vec![b'z'; 255];
    let mut c255 = ClientConnection::new_with_alpn(
        make_cfg(Vec::new()),
        ServerName::try_from("localhost").unwrap(),
        vec![max_item.clone()],
    )
    .unwrap();
    let mut w255 = Vec::new();
    c255.write_tls(&mut w255).unwrap();
    assert_eq!(parse_raw_client_hello(&w255).alpn(), Some(vec![max_item]));
}

#[test]
fn r15_default_provider_advertises_obsolete_kyber_drafts_in_exact_order() {
    // Under the default provider, both IANA-registered obsolete Kyber drafts:
    // - 0x6399 (IANA 25497, X25519Kyber768Draft00)
    // - 0x639a (IANA 25498, SecP256r1Kyber768Draft00)
    // MUST be accepted as advertise-only in `supported_groups` (with normal X25519 key_share)
    // and emitted on wire in the exact configured group order.
    let cases: &[(&str, &[NamedGroup])] = &[
        (
            "0x6399 alone",
            &[NamedGroup::Unknown(0x6399), NamedGroup::X25519],
        ),
        (
            "0x639a alone",
            &[NamedGroup::Unknown(0x639a), NamedGroup::X25519],
        ),
        (
            "both 0x6399 and 0x639a interleaved",
            &[
                NamedGroup::Unknown(0x6399),
                NamedGroup::X25519,
                NamedGroup::Unknown(0x639a),
                NamedGroup::secp256r1,
            ],
        ),
    ];

    for (label, groups) in cases {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions[1] = DfmExtensionTemplate::SupportedGroups(
            groups
                .iter()
                .copied()
                .map(DfmNamedGroupEntry::Group)
                .collect(),
        );
        p.extensions[3] =
            DfmExtensionTemplate::KeyShare(vec![DfmKeyShareEntry::Group(NamedGroup::X25519)]);

        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        let mut client = ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap())
            .unwrap_or_else(|e| {
                panic!("default provider must allow advertise-only {label}, got {e:?}")
            });

        let mut ch1_wire = Vec::new();
        client.write_tls(&mut ch1_wire).unwrap();
        let ch1 = parse_raw_client_hello(&ch1_wire);

        let expected_wire: Vec<u16> = groups
            .iter()
            .copied()
            .map(u16::from)
            .collect();
        assert_eq!(
            ch1.supported_groups(),
            Some(expected_wire),
            "CH1 wire supported_groups must preserve exact order for {label}"
        );
        let ks_groups: Vec<u16> = ch1
            .key_shares()
            .unwrap()
            .into_iter()
            .map(|(g, _)| g)
            .collect();
        assert_eq!(
            ks_groups,
            vec![u16::from(NamedGroup::X25519)],
            "CH1 key_share must contain only active X25519 for {label}"
        );
    }

    // Preserve existing advertise-only group classifications alongside 0x639a.
    for adv in [
        NamedGroup::secp521r1,
        NamedGroup::Unknown(0x6399),
        NamedGroup::Unknown(0x639a),
        NamedGroup::Unknown(0xfe30),
        NamedGroup::Unknown(0xfe31),
        NamedGroup::Unknown(0xfe32),
    ] {
        assert!(
            crate::dfm::is_advertise_only_named_group(adv),
            "{adv:?} must remain advertise-only"
        );
    }
    for active in [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
        NamedGroup::X25519MLKEM768,
    ] {
        assert!(
            !crate::dfm::is_advertise_only_named_group(active),
            "{active:?} must not be advertise-only"
        );
    }
}
