use alloc::vec;
use alloc::vec::Vec;
use std::io::{Read, Write};

use libcrux_ml_kem::{SHARED_SECRET_SIZE, mlkem768};
use pki_types::pem::PemObject;
use pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use ring::agreement;
use ring::rand::{SecureRandom as _, SystemRandom};
use zeroize::Zeroize;

use super::mlkem::{MLKEM768_CIPHERTEXT_LEN, MLKEM768_ENCAP_LEN};
use super::{ALL_KX_GROUPS, DEFAULT_KX_GROUPS, default_provider, kx_group};
use crate::crypto::CryptoProvider;
use crate::msgs::codec::Reader;
use crate::msgs::enums::{Compression, NamedGroup};
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, KeyShareEntry, Random,
    ServerExtensions, ServerHelloPayload, SessionId,
};
use crate::msgs::message::{Message, MessagePayload, OutboundOpaqueMessage};
use crate::sync::Arc;
use crate::{
    CertificateError, CipherSuite, ClientConfig, ClientConnection, Error, HandshakeKind,
    PeerIncompatible, PeerMisbehaved, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, version,
};

const X25519_LEN: usize = 32;

fn ecdsa_p256_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(include_bytes!(
            "../../../test-ca/ecdsa-p256/ca.der"
        )))
        .expect("embedded ecdsa-p256 CA must parse");
    roots
}

fn rsa_2048_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(include_bytes!(
            "../../../test-ca/rsa-2048/ca.der"
        )))
        .expect("embedded rsa-2048 CA must parse");
    roots
}

fn ecdsa_p256_server_cert_and_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certs: Vec<_> =
        CertificateDer::pem_slice_iter(include_bytes!("../../../test-ca/ecdsa-p256/end.fullchain"))
            .map(|item| item.expect("embedded server cert chain must parse"))
            .collect();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../../test-ca/ecdsa-p256/end.key"))
        .expect("embedded server key must parse");
    (certs, key)
}

fn make_client_config(
    provider: CryptoProvider,
    versions: &[&'static crate::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(versions)
            .expect("client protocol versions must be valid")
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth(),
    )
}

fn make_server_config(
    provider: CryptoProvider,
    versions: &[&'static crate::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let (certs, key) = ecdsa_p256_server_cert_and_key();
    Arc::new(
        ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(versions)
            .expect("server protocol versions must be valid")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert and key must match"),
    )
}

fn parse_tls_records(wire: &[u8]) -> Vec<Message<'static>> {
    let mut reader = Reader::init(wire);
    let mut messages = Vec::new();
    while reader.any_left() {
        let opaque = OutboundOpaqueMessage::read(&mut reader)
            .expect("TLS record must parse")
            .into_plain_message();
        let message = Message::try_from(opaque).expect("TLS plaintext message must decode");
        messages.push(message.into_owned());
    }
    messages
}

fn extract_client_hello(wire: &[u8]) -> ClientHelloPayload {
    for msg in parse_tls_records(wire) {
        if let MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(ch)),
            ..
        } = msg.payload
        {
            return ch;
        }
    }
    panic!("no ClientHello record found in flight");
}

fn extract_server_hello(wire: &[u8]) -> ServerHelloPayload {
    for msg in parse_tls_records(wire) {
        if let MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(sh)),
            ..
        } = msg.payload
        {
            return sh;
        }
    }
    panic!("no ServerHello record found in flight");
}

fn transfer_client_to_server(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    while client.wants_write() {
        client
            .write_tls(&mut buf)
            .expect("in-memory client write_tls must not fail");
    }
    if !buf.is_empty() {
        let mut slice = buf.as_slice();
        while !slice.is_empty() {
            server
                .read_tls(&mut slice)
                .expect("in-memory server read_tls must not fail");
            server.process_new_packets()?;
        }
    }
    Ok(buf)
}

fn transfer_server_to_client(
    server: &mut ServerConnection,
    client: &mut ClientConnection,
) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    while server.wants_write() {
        server
            .write_tls(&mut buf)
            .expect("in-memory server write_tls must not fail");
    }
    if !buf.is_empty() {
        let mut slice = buf.as_slice();
        while !slice.is_empty() {
            client
                .read_tls(&mut slice)
                .expect("in-memory client read_tls must not fail");
            client.process_new_packets()?;
        }
    }
    Ok(buf)
}

fn complete_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), Error> {
    for _ in 0..16 {
        let _ = transfer_client_to_server(client, server)?;
        let _ = transfer_server_to_client(server, client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not converge within 16 flights");
}

fn assert_bidirectional_app_data(client: &mut ClientConnection, server: &mut ServerConnection) {
    let request = b"ping-x25519-mlkem768";
    client
        .writer()
        .write_all(request)
        .expect("client plaintext write");
    transfer_client_to_server(client, server).expect("deliver client app data");

    let mut received = vec![0u8; request.len()];
    server
        .reader()
        .read_exact(&mut received)
        .expect("server plaintext read");
    assert_eq!(received.as_slice(), request);

    let response = b"pong-x25519-mlkem768";
    server
        .writer()
        .write_all(response)
        .expect("server plaintext write");
    transfer_server_to_client(server, client).expect("deliver server app data");

    let mut echoed = vec![0u8; response.len()];
    client
        .reader()
        .read_exact(&mut echoed)
        .expect("client plaintext read");
    assert_eq!(echoed.as_slice(), response);
}

#[test]
fn provider_exposes_expected_hybrid_kx_groups_and_ring_defaults() {
    let provider = default_provider();
    assert!(!provider.fips());
    assert_eq!(provider.kx_groups.len(), DEFAULT_KX_GROUPS.len());
    assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert_eq!(provider.kx_groups[1].name(), NamedGroup::X25519);
    assert_eq!(provider.kx_groups[2].name(), NamedGroup::secp256r1);
    assert_eq!(provider.kx_groups[3].name(), NamedGroup::secp384r1);
    assert_eq!(ALL_KX_GROUPS.last().unwrap().name(), NamedGroup::MLKEM768);
    assert_eq!(
        provider.cipher_suites.len(),
        crate::crypto::ring::DEFAULT_CIPHER_SUITES.len()
    );
}

#[test]
fn x25519_mlkem768_wire_order_is_mlkem768_then_x25519() {
    let client_akx = kx_group::X25519MLKEM768
        .start()
        .expect("hybrid start must succeed");
    assert_eq!(client_akx.group(), NamedGroup::X25519MLKEM768);
    assert!(client_akx.ffdhe_group().is_none());

    let client_share = client_akx.pub_key().to_vec();
    assert_eq!(client_share.len(), MLKEM768_ENCAP_LEN + X25519_LEN);

    let (mlkem_ek_bytes, x25519_client_pk) = client_share.split_at(MLKEM768_ENCAP_LEN);
    let (hybrid_group, hybrid_classical_pk) = client_akx
        .hybrid_component()
        .expect("X25519MLKEM768 must expose X25519 hybrid component");
    assert_eq!(hybrid_group, NamedGroup::X25519);
    assert_eq!(hybrid_classical_pk, x25519_client_pk);

    // Independently execute server-side ML-KEM-768 encapsulation + X25519 DH to prove
    // exact wire order ML-KEM-768 || X25519 on shares and shared secret.
    let pk = mlkem768::MlKem768PublicKey::try_from(mlkem_ek_bytes)
        .expect("leading 1184 bytes must be ML-KEM-768 public key");
    assert!(mlkem768::validate_public_key(&pk));

    let rng = SystemRandom::new();
    let mut seed = [0u8; SHARED_SECRET_SIZE];
    rng.fill(&mut seed)
        .expect("system RNG fill");
    let (ct, mut expected_mlkem_ss) = mlkem768::encapsulate(&pk, seed);
    seed.zeroize();

    let server_x25519_sk =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).expect("x25519 keygen");
    let server_x25519_pk = server_x25519_sk
        .compute_public_key()
        .expect("x25519 pubkey");
    let mut expected_x25519_ss = agreement::agree_ephemeral(
        server_x25519_sk,
        &agreement::UnparsedPublicKey::new(&agreement::X25519, x25519_client_pk),
        |ss| ss.to_vec(),
    )
    .expect("x25519 agreement");

    let mut server_share = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + X25519_LEN);
    server_share.extend_from_slice(ct.as_ref());
    server_share.extend_from_slice(server_x25519_pk.as_ref());
    assert_eq!(server_share.len(), MLKEM768_CIPHERTEXT_LEN + X25519_LEN);

    let client_ss = client_akx
        .complete(&server_share)
        .expect("client hybrid complete must succeed");

    let mut expected_combined = Vec::with_capacity(SHARED_SECRET_SIZE + X25519_LEN);
    expected_combined.extend_from_slice(&expected_mlkem_ss);
    expected_combined.extend_from_slice(&expected_x25519_ss);
    let mut reversed_combined = Vec::with_capacity(SHARED_SECRET_SIZE + X25519_LEN);
    reversed_combined.extend_from_slice(&expected_x25519_ss);
    reversed_combined.extend_from_slice(&expected_mlkem_ss);

    assert_eq!(client_ss.secret_bytes().len(), 64);
    assert!(
        client_ss.secret_bytes() == expected_combined.as_slice(),
        "shared secret must concatenate ML-KEM-768 || X25519"
    );
    assert!(
        client_ss.secret_bytes() != reversed_combined.as_slice(),
        "shared secret must not be in reversed X25519 || ML-KEM-768 order"
    );

    expected_mlkem_ss.zeroize();
    expected_x25519_ss.zeroize();
    expected_combined.zeroize();
    reversed_combined.zeroize();

    // Also verify SupportedKxGroup::start_and_complete round-trip.
    let client_akx2 = kx_group::X25519MLKEM768
        .start()
        .expect("second hybrid start");
    let server_kx = kx_group::X25519MLKEM768
        .start_and_complete(client_akx2.pub_key())
        .expect("server start_and_complete");
    assert_eq!(server_kx.group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        server_kx.pub_key.len(),
        MLKEM768_CIPHERTEXT_LEN + X25519_LEN
    );
    let client_ss2 = client_akx2
        .complete(&server_kx.pub_key)
        .expect("second client complete");
    assert!(
        client_ss2.secret_bytes() == server_kx.secret.secret_bytes(),
        "client and server hybrid shared secrets must match"
    );
}

#[test]
fn pq_groups_are_restricted_to_tls13() {
    for group in [kx_group::X25519MLKEM768, kx_group::MLKEM768] {
        assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(!group.fips());
        assert!(group.ffdhe_group().is_none());
    }
}

#[test]
fn malformed_hybrid_and_mlkem_shares_fail_closed() {
    let valid_client = kx_group::X25519MLKEM768
        .start()
        .expect("valid hybrid start");
    let valid_client_share = valid_client.pub_key().to_vec();

    // Wrong lengths on server side (start_and_complete).
    for bad_len in [
        0,
        32,
        MLKEM768_ENCAP_LEN,
        MLKEM768_ENCAP_LEN + X25519_LEN - 1,
        MLKEM768_ENCAP_LEN + X25519_LEN + 1,
    ] {
        let bad_share = vec![0x42u8; bad_len];
        let err = kx_group::X25519MLKEM768
            .start_and_complete(&bad_share)
            .err()
            .expect("malformed length must be rejected");
        assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
    }

    // Invalid ML-KEM-768 encapsulation key (all 0xff coefficients >= q=3329) + valid X25519 share.
    let mut bad_pq_share = vec![0xffu8; MLKEM768_ENCAP_LEN];
    bad_pq_share.extend_from_slice(&valid_client_share[MLKEM768_ENCAP_LEN..]);
    let err = kx_group::X25519MLKEM768
        .start_and_complete(&bad_pq_share)
        .err()
        .expect("FIPS 203 invalid ML-KEM public key must be rejected");
    assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));

    // Valid ML-KEM-768 public key + all-zero low-order X25519 point.
    let mut bad_x25519_share = valid_client_share[..MLKEM768_ENCAP_LEN].to_vec();
    bad_x25519_share.extend_from_slice(&[0u8; X25519_LEN]);
    let err = kx_group::X25519MLKEM768
        .start_and_complete(&bad_x25519_share)
        .err()
        .expect("all-zero X25519 share must be rejected");
    assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));

    // Wrong lengths on client side (complete).
    for bad_len in [
        0,
        32,
        MLKEM768_CIPHERTEXT_LEN,
        MLKEM768_CIPHERTEXT_LEN + X25519_LEN - 1,
        MLKEM768_CIPHERTEXT_LEN + X25519_LEN + 1,
    ] {
        let akx = kx_group::X25519MLKEM768
            .start()
            .expect("hybrid start");
        let bad_server_share = vec![0x24u8; bad_len];
        let err = akx
            .complete(&bad_server_share)
            .err()
            .expect("malformed server share length must be rejected");
        assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
    }

    // Standalone MLKEM768 rejects invalid modulus and bad ciphertext length.
    let err = kx_group::MLKEM768
        .start_and_complete(&[0xffu8; MLKEM768_ENCAP_LEN])
        .err()
        .expect("invalid standalone ML-KEM pk must fail");
    assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));

    let mlkem_akx = kx_group::MLKEM768
        .start()
        .expect("standalone mlkem start");
    let err = mlkem_akx
        .complete(&[0u8; MLKEM768_CIPHERTEXT_LEN - 1])
        .err()
        .expect("truncated ML-KEM ciphertext must fail");
    assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
}

#[test]
fn tls13_x25519_mlkem768_handshake_succeeds_without_hrr() {
    let client_cfg = make_client_config(default_provider(), &[&version::TLS13]);
    let server_cfg = make_server_config(default_provider(), &[&version::TLS13]);

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    let ch_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
    let ch = extract_client_hello(&ch_wire);
    let key_shares = ch
        .extensions
        .key_shares
        .as_ref()
        .expect("TLS 1.3 ClientHello must carry key_shares");
    assert_eq!(key_shares.len(), 2);
    assert_eq!(key_shares[0].group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        key_shares[0].payload.0.len(),
        MLKEM768_ENCAP_LEN + X25519_LEN
    );
    assert_eq!(key_shares[1].group, NamedGroup::X25519);
    assert_eq!(key_shares[1].payload.0.len(), X25519_LEN);
    // Classical hybrid component in key_shares[1] must match trailing 32 bytes of hybrid share.
    assert!(
        &key_shares[0].payload.0[MLKEM768_ENCAP_LEN..] == key_shares[1].payload.0.as_slice(),
        "hybrid_component X25519 share must match trailing X25519 bytes of X25519MLKEM768 share"
    );

    let sh_wire = transfer_server_to_client(&mut server, &mut client).unwrap();
    let sh = extract_server_hello(&sh_wire);
    let server_share = sh
        .extensions
        .key_share
        .as_ref()
        .expect("TLS 1.3 ServerHello must carry key_share");
    assert_eq!(server_share.group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        server_share.payload.0.len(),
        MLKEM768_CIPHERTEXT_LEN + X25519_LEN
    );

    complete_handshake(&mut client, &mut server).unwrap();

    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::X25519MLKEM768
    );

    assert_bidirectional_app_data(&mut client, &mut server);
}

#[test]
fn tls13_only_x25519_mlkem768_offers_single_key_share_and_completes() {
    let only_hybrid = CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    };
    let mut client = ClientConnection::new(
        make_client_config(only_hybrid, &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13])).unwrap();

    let ch_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
    let ch = extract_client_hello(&ch_wire);
    let key_shares = ch
        .extensions
        .key_shares
        .as_ref()
        .unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        key_shares[0].payload.0.len(),
        MLKEM768_ENCAP_LEN + X25519_LEN
    );

    complete_handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_bidirectional_app_data(&mut client, &mut server);
}

#[test]
fn tls13_hybrid_client_interops_with_classical_ring_server_without_hrr() {
    let client_cfg = make_client_config(default_provider(), &[&version::TLS13]);
    let server_cfg =
        make_server_config(crate::crypto::ring::default_provider(), &[&version::TLS13]);

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    complete_handshake(&mut client, &mut server).unwrap();

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::X25519
    );
    assert_bidirectional_app_data(&mut client, &mut server);
}

#[test]
fn tls13_hrr_upgrades_from_classical_share_to_x25519_mlkem768() {
    let client_provider = CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1, kx_group::X25519MLKEM768],
        ..default_provider()
    };
    let server_provider = CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    };

    let mut client = ClientConnection::new(
        make_client_config(client_provider, &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(server_provider, &[&version::TLS13])).unwrap();

    // Flight 1: ClientHello with only secp256r1 key_share.
    let ch1_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
    let ch1 = extract_client_hello(&ch1_wire);
    let ch1_shares = ch1
        .extensions
        .key_shares
        .as_ref()
        .unwrap();
    assert_eq!(ch1_shares.len(), 1);
    assert_eq!(ch1_shares[0].group, NamedGroup::secp256r1);

    // Flight 2: Server sends HelloRetryRequest requesting X25519MLKEM768.
    let hrr_wire = transfer_server_to_client(&mut server, &mut client).unwrap();
    let hrr_records = parse_tls_records(&hrr_wire);
    let requested_group = hrr_records
        .iter()
        .find_map(|msg| match &msg.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(hrr)),
                ..
            } => hrr.extensions.key_share,
            _ => None,
        })
        .expect("server must send HelloRetryRequest with key_share");
    assert_eq!(requested_group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    // Flight 3: ClientHello2 echoes session_id and supplies X25519MLKEM768 key_share.
    let ch2_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
    let ch2 = extract_client_hello(&ch2_wire);
    assert!(
        ch1.session_id.as_ref() == ch2.session_id.as_ref(),
        "CH2 must echo CH1 legacy_session_id"
    );
    let ch2_shares = ch2
        .extensions
        .key_shares
        .as_ref()
        .unwrap();
    assert_eq!(ch2_shares.len(), 1);
    assert_eq!(ch2_shares[0].group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        ch2_shares[0].payload.0.len(),
        MLKEM768_ENCAP_LEN + X25519_LEN
    );

    complete_handshake(&mut client, &mut server).unwrap();

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::X25519MLKEM768
    );

    assert_bidirectional_app_data(&mut client, &mut server);
}

#[test]
fn tls13_hrr_from_hybrid_client_to_secp256r1_server_succeeds() {
    let server_provider = CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1],
        ..crate::crypto::ring::default_provider()
    };

    let mut client = ClientConnection::new(
        make_client_config(default_provider(), &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(server_provider, &[&version::TLS13])).unwrap();

    complete_handshake(&mut client, &mut server).unwrap();

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .expect("negotiated group")
            .name(),
        NamedGroup::secp256r1
    );

    assert_bidirectional_app_data(&mut client, &mut server);
}

#[test]
fn consecutive_handshakes_generate_independent_key_material() {
    let client_cfg = make_client_config(default_provider(), &[&version::TLS13]);
    let server_cfg = make_server_config(default_provider(), &[&version::TLS13]);

    struct CapturedHandshake {
        client_random: [u8; 32],
        client_session_id: Vec<u8>,
        client_mlkem_ek: Vec<u8>,
        client_x25519_pk: Vec<u8>,
        server_random: [u8; 32],
        server_mlkem_ct: Vec<u8>,
        server_x25519_pk: Vec<u8>,
    }

    let mut captured = Vec::new();
    for _ in 0..4 {
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg.clone()).unwrap();

        let ch_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
        let ch = extract_client_hello(&ch_wire);
        let hybrid_client_share = ch
            .extensions
            .key_shares
            .as_ref()
            .unwrap()
            .iter()
            .find(|ks| ks.group == NamedGroup::X25519MLKEM768)
            .expect("hybrid client key share")
            .payload
            .0
            .as_slice();

        let sh_wire = transfer_server_to_client(&mut server, &mut client).unwrap();
        let sh = extract_server_hello(&sh_wire);
        let hybrid_server_share = sh
            .extensions
            .key_share
            .as_ref()
            .expect("hybrid server key share")
            .payload
            .0
            .as_slice();

        complete_handshake(&mut client, &mut server).unwrap();
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );

        assert_eq!(ch.session_id.as_ref().len(), 32);
        captured.push(CapturedHandshake {
            client_random: ch.random.0,
            client_session_id: ch.session_id.as_ref().to_vec(),
            client_mlkem_ek: hybrid_client_share[..MLKEM768_ENCAP_LEN].to_vec(),
            client_x25519_pk: hybrid_client_share[MLKEM768_ENCAP_LEN..].to_vec(),
            server_random: sh.random.0,
            server_mlkem_ct: hybrid_server_share[..MLKEM768_CIPHERTEXT_LEN].to_vec(),
            server_x25519_pk: hybrid_server_share[MLKEM768_CIPHERTEXT_LEN..].to_vec(),
        });
    }

    for i in 0..captured.len() {
        for j in (i + 1)..captured.len() {
            assert!(
                captured[i].client_random != captured[j].client_random,
                "handshakes {i} and {j} must not reuse client_random"
            );
            assert!(
                captured[i].client_session_id != captured[j].client_session_id,
                "handshakes {i} and {j} must not reuse legacy_session_id"
            );
            assert!(
                captured[i].client_mlkem_ek != captured[j].client_mlkem_ek,
                "handshakes {i} and {j} must not reuse ML-KEM-768 encapsulation key"
            );
            assert!(
                captured[i].client_x25519_pk != captured[j].client_x25519_pk,
                "handshakes {i} and {j} must not reuse client X25519 key share"
            );
            assert!(
                captured[i].server_random != captured[j].server_random,
                "handshakes {i} and {j} must not reuse server_random"
            );
            assert!(
                captured[i].server_mlkem_ct != captured[j].server_mlkem_ct,
                "handshakes {i} and {j} must not reuse ML-KEM-768 ciphertext"
            );
            assert!(
                captured[i].server_x25519_pk != captured[j].server_x25519_pk,
                "handshakes {i} and {j} must not reuse server X25519 key share"
            );
        }
    }
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_tampered_server_key_exchange_signature_is_rejected() {
    use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use crate::crypto::verify_tls12_signature;
    use crate::msgs::handshake::ServerKeyExchangePayload;
    use crate::pki_types::UnixTime;
    use crate::{DigitallySignedStruct, SignatureScheme};

    /// Mirrors Prismitm's ADR-0011 §7 debug posture: skips certificate trust
    /// chain checks while strictly enforcing TLS 1.2 handshake signature verification.
    #[derive(Debug)]
    struct SkipCertVerifyKeepHandshakeSig {
        algs: crate::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for SkipCertVerifyKeepHandshakeSig {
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

    fn run_tls12_with_optional_ske_tamper(
        client_cfg: Arc<ClientConfig>,
        tamper_sig: bool,
    ) -> Result<(), Error> {
        let server_cfg = make_server_config(default_provider(), &[&version::TLS12]);
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        let _ = transfer_client_to_server(&mut client, &mut server)?;

        let mut server_flight = Vec::new();
        while server.wants_write() {
            server
                .write_tls(&mut server_flight)
                .unwrap();
        }

        // Walk TLS 1.2 handshake records (which may coalesce multiple handshake messages)
        // and locate the ServerKeyExchange message.
        let mut saw_ske = false;
        let mut pos = 0usize;
        while pos + 5 <= server_flight.len() {
            let content_type = server_flight[pos];
            let rec_len =
                u16::from_be_bytes([server_flight[pos + 3], server_flight[pos + 4]]) as usize;
            let rec_start = pos + 5;
            let rec_end = rec_start + rec_len;
            assert!(rec_end <= server_flight.len(), "truncated TLS record");

            if content_type == 0x16 {
                let mut hs_pos = rec_start;
                while hs_pos + 4 <= rec_end {
                    let hs_type = server_flight[hs_pos];
                    let hs_len = ((server_flight[hs_pos + 1] as usize) << 16)
                        | ((server_flight[hs_pos + 2] as usize) << 8)
                        | (server_flight[hs_pos + 3] as usize);
                    let body_start = hs_pos + 4;
                    let body_end = body_start + hs_len;
                    assert!(body_end <= rec_end, "truncated TLS handshake message");

                    if hs_type == 0x0c {
                        let parsed =
                            ServerKeyExchangePayload::Unknown(crate::msgs::base::Payload::new(
                                server_flight[body_start..body_end].to_vec(),
                            ))
                            .unwrap_given_kxa(crate::crypto::KeyExchangeAlgorithm::ECDHE)
                            .expect("ServerKeyExchange must decode as ECDHE");
                        assert!(
                            !parsed.dss.signature().is_empty(),
                            "SKE signature must be non-empty"
                        );
                        saw_ske = true;
                        if tamper_sig {
                            // The final byte of ServerKeyExchange is the last byte of dss.signature().
                            server_flight[body_end - 1] ^= 0x01;
                        }
                    }

                    hs_pos = body_end;
                }
            }

            pos = rec_end;
        }
        assert!(
            saw_ske,
            "TLS 1.2 server flight must contain ServerKeyExchange"
        );

        let mut slice = server_flight.as_slice();
        while !slice.is_empty() {
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets()?;
        }

        complete_handshake(&mut client, &mut server)
    }

    let standard_client = make_client_config(default_provider(), &[&version::TLS12]);
    run_tls12_with_optional_ske_tamper(standard_client.clone(), false)
        .expect("untampered TLS 1.2 handshake must succeed");
    assert_eq!(
        run_tls12_with_optional_ske_tamper(standard_client, true),
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    );

    let provider = default_provider();
    let skip_cert_client = Arc::new(
        ClientConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifyKeepHandshakeSig {
                algs: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth(),
    );
    run_tls12_with_optional_ske_tamper(skip_cert_client.clone(), false)
        .expect("untampered TLS 1.2 handshake with SkipCertVerifyKeepHandshakeSig must succeed");
    assert_eq!(
        run_tls12_with_optional_ske_tamper(skip_cert_client, true),
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    );
}

#[test]
fn certificate_trust_and_hostname_verification_remain_enforced() {
    // Untrusted CA root (rsa-2048 CA cannot verify ecdsa-p256 server cert).
    let wrong_ca_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(rsa_2048_roots())
            .with_no_client_auth(),
    );
    let server_cfg = make_server_config(default_provider(), &[&version::TLS13]);
    let mut client = ClientConnection::new(
        wrong_ca_client_cfg,
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
    assert_eq!(
        complete_handshake(&mut client, &mut server),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );

    // Hostname mismatch must still be rejected.
    let mut client = ClientConnection::new(
        make_client_config(default_provider(), &[&version::TLS13]),
        ServerName::try_from("wrong-host.invalid").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();
    assert!(matches!(
        complete_handshake(&mut client, &mut server),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidForNameContext { .. }
        ))
    ));
}

#[test]
fn unsupported_algorithms_and_disjoint_groups_fail_closed() {
    // 1. Disjoint KX groups (client: X25519MLKEM768 only; server: secp256r1 only).
    let client_only_hybrid = CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..default_provider()
    };
    let server_only_p256 = CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1],
        ..crate::crypto::ring::default_provider()
    };
    let mut client = ClientConnection::new(
        make_client_config(client_only_hybrid, &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(server_only_p256, &[&version::TLS13])).unwrap();
    assert_eq!(
        transfer_client_to_server(&mut client, &mut server),
        Err(Error::PeerIncompatible(
            PeerIncompatible::NoKxGroupsInCommon
        ))
    );

    // 2. Disjoint TLS 1.3 cipher suites.
    let client_aes256 = CryptoProvider {
        cipher_suites: vec![crate::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384],
        ..default_provider()
    };
    let server_chacha = CryptoProvider {
        cipher_suites: vec![crate::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        ..default_provider()
    };
    let mut client = ClientConnection::new(
        make_client_config(client_aes256, &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(server_chacha, &[&version::TLS13])).unwrap();
    assert_eq!(
        transfer_client_to_server(&mut client, &mut server),
        Err(Error::PeerIncompatible(
            PeerIncompatible::NoCipherSuitesInCommon
        ))
    );

    // 3. ServerHello selecting an unoffered static RSA or CBC suite must fail closed.
    for forbidden_suite in [
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    ] {
        let mut client = ClientConnection::new(
            make_client_config(default_provider(), crate::DEFAULT_VERSIONS),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x11u8; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: forbidden_suite,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: alloc::boxed::Box::new(ServerExtensions::default()),
                }),
            )),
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

    // 4. ServerHello selecting an unoffered KX group (e.g. secp521r1) in TLS 1.3 key_share must fail closed.
    let mut client = ClientConnection::new(
        make_client_config(default_provider(), &[&version::TLS13]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut ch_wire = Vec::new();
    client.write_tls(&mut ch_wire).unwrap();
    let ch = extract_client_hello(&ch_wire);

    let sh = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0x22u8; 32]),
                compression_method: Compression::Null,
                cipher_suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: ch.session_id,
                extensions: alloc::boxed::Box::new(ServerExtensions {
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    key_share: Some(KeyShareEntry::new(NamedGroup::secp521r1, &[0x04; 133][..])),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    client
        .read_tls(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        client.process_new_packets(),
        Err(Error::PeerMisbehaved(PeerMisbehaved::WrongGroupForKeyShare))
    );
}

// ============================================================================
// L1 Full-Control Engine Tests (Ticket #14 / ADR-0026 / Wave Invariants #1-#8)
// ============================================================================

#[cfg(feature = "tls12")]
mod l1_tests {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use pki_types::{CertificateDer, ServerName, UnixTime};
    use ring::digest::{SHA256, digest as sha256_digest};

    use super::*;
    use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use crate::crypto::{GetRandomFailed, SecureRandom, verify_tls12_signature};
    use crate::dfm::{
        DfmAlpsSpec, DfmCipherSuiteEntry, DfmEchGreaseSpec, DfmError, DfmExtensionTemplate,
        DfmKeyShareEntry, DfmNamedGroupEntry, DfmProfile, DfmRawExtension, DfmSessionIdMode,
        DfmSignatureSchemeEntry, DfmVersionEntry, GREASE_VALUES, MAX_RAW_EXTENSION_LEN, is_grease,
    };
    use crate::enums::{CertificateCompressionAlgorithm, SignatureScheme};
    use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
    use crate::msgs::codec::Codec;
    use crate::msgs::enums::{ECCurveType, ECPointFormat, ExtensionType, PskKeyExchangeMode};
    use crate::msgs::handshake::{
        CertificateChain, EcParameters, HelloRetryRequest, HelloRetryRequestExtensions,
        ServerEcdhParams, ServerKeyExchange, ServerKeyExchangeParams, ServerKeyExchangePayload,
    };
    use crate::msgs::message::PlainMessage;
    use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
    use crate::{DigitallySignedStruct, KeyLog};

    // ------------------------------------------------------------------------
    // Independent raw TLS ClientHello wire parser + JA3 / JA4 verifier
    // (Does NOT use rustls's own ClientHelloPayload::read decoder!)
    // ------------------------------------------------------------------------

    #[derive(Debug, Clone)]
    struct RawParsedClientHello {
        handshake_len: usize,
        legacy_version: u16,
        random: [u8; 32],
        session_id: Vec<u8>,
        cipher_suites: Vec<u16>,
        compression_methods: Vec<u8>,
        extensions: Vec<(u16, Vec<u8>)>,
    }

    impl RawParsedClientHello {
        fn ext(&self, typ: u16) -> Option<&[u8]> {
            self.extensions
                .iter()
                .find(|(t, _)| *t == typ)
                .map(|(_, data)| data.as_slice())
        }

        fn extension_types(&self) -> Vec<u16> {
            self.extensions
                .iter()
                .map(|(t, _)| *t)
                .collect()
        }

        fn supported_groups(&self) -> Option<Vec<u16>> {
            let body = self.ext(10)?;
            assert!(body.len() >= 2);
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            assert_eq!(body.len(), 2 + list_len);
            assert_eq!(list_len % 2, 0);
            Some(
                body[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect(),
            )
        }

        fn ec_point_formats(&self) -> Option<Vec<u8>> {
            let body = self.ext(11)?;
            assert!(!body.is_empty());
            let list_len = body[0] as usize;
            assert_eq!(body.len(), 1 + list_len);
            Some(body[1..].to_vec())
        }

        fn signature_algorithms(&self) -> Option<Vec<u16>> {
            let body = self.ext(13)?;
            assert!(body.len() >= 2);
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            assert_eq!(body.len(), 2 + list_len);
            assert_eq!(list_len % 2, 0);
            Some(
                body[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect(),
            )
        }

        fn supported_versions(&self) -> Option<Vec<u16>> {
            let body = self.ext(43)?;
            assert!(!body.is_empty());
            let list_len = body[0] as usize;
            assert_eq!(body.len(), 1 + list_len);
            assert_eq!(list_len % 2, 0);
            Some(
                body[1..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect(),
            )
        }

        fn key_shares(&self) -> Option<Vec<(u16, Vec<u8>)>> {
            let body = self.ext(51)?;
            assert!(body.len() >= 2);
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            assert_eq!(body.len(), 2 + list_len);
            let mut pos = 2;
            let mut out = Vec::new();
            while pos < body.len() {
                let group = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let klen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4;
                assert!(pos + klen <= body.len());
                out.push((group, body[pos..pos + klen].to_vec()));
                pos += klen;
            }
            Some(out)
        }

        fn alpn(&self) -> Option<Vec<Vec<u8>>> {
            let body = self.ext(16)?;
            assert!(body.len() >= 2);
            let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            assert_eq!(body.len(), 2 + list_len);
            let mut pos = 2;
            let mut out = Vec::new();
            while pos < body.len() {
                let plen = body[pos] as usize;
                pos += 1;
                assert!(pos + plen <= body.len());
                out.push(body[pos..pos + plen].to_vec());
                pos += plen;
            }
            Some(out)
        }

        fn ja3(&self) -> (String, String) {
            let ciphers = self
                .cipher_suites
                .iter()
                .copied()
                .filter(|c| !is_grease(*c))
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join("-");
            let exts = self
                .extensions
                .iter()
                .map(|(t, _)| *t)
                .filter(|t| !is_grease(*t))
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                .join("-");
            let groups = self
                .supported_groups()
                .unwrap_or_default()
                .into_iter()
                .filter(|g| !is_grease(*g))
                .map(|g| g.to_string())
                .collect::<Vec<_>>()
                .join("-");
            let point_fmts = self
                .ec_point_formats()
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join("-");
            let canonical = format!(
                "{},{},{},{},{}",
                self.legacy_version, ciphers, exts, groups, point_fmts
            );
            let digest = md5_hex(canonical.as_bytes());
            (canonical, digest)
        }

        fn ja4(&self) -> String {
            let max_ver = self
                .supported_versions()
                .and_then(|vs| {
                    vs.into_iter()
                        .filter(|v| !is_grease(*v))
                        .max()
                })
                .unwrap_or(self.legacy_version);
            let ver_str = match max_ver {
                0x0304 => "13",
                0x0303 => "12",
                0x0302 => "11",
                0x0301 => "10",
                _ => "00",
            };
            let sni = if self.ext(0).is_some() { 'd' } else { 'i' };

            let mut ciphers: Vec<u16> = self
                .cipher_suites
                .iter()
                .copied()
                .filter(|c| !is_grease(*c))
                .collect();
            let cipher_count = ciphers.len().min(99);
            ciphers.sort_unstable();
            let cipher_hash = if ciphers.is_empty() {
                "000000000000".to_string()
            } else {
                let s = ciphers
                    .iter()
                    .map(|c| format!("{c:04x}"))
                    .collect::<Vec<_>>()
                    .join(",");
                sha256_12(&s)
            };

            let ext_count = self
                .extensions
                .iter()
                .map(|(t, _)| *t)
                .filter(|t| !is_grease(*t))
                .count()
                .min(99);
            let mut hashed_exts: Vec<u16> = self
                .extensions
                .iter()
                .map(|(t, _)| *t)
                .filter(|t| !is_grease(*t) && *t != 0 && *t != 16)
                .collect();
            hashed_exts.sort_unstable();
            let ext_list = hashed_exts
                .iter()
                .map(|e| format!("{e:04x}"))
                .collect::<Vec<_>>()
                .join(",");
            let sig_list = self
                .signature_algorithms()
                .unwrap_or_default()
                .into_iter()
                .filter(|s| !is_grease(*s))
                .map(|s| format!("{s:04x}"))
                .collect::<Vec<_>>()
                .join(",");
            let ext_hash = if hashed_exts.is_empty() {
                "000000000000".to_string()
            } else if sig_list.is_empty() {
                sha256_12(&ext_list)
            } else {
                sha256_12(&format!("{ext_list}_{sig_list}"))
            };

            let alpn = match self
                .alpn()
                .and_then(|v| v.into_iter().next())
            {
                Some(first) if !first.is_empty() => {
                    let a = first[0];
                    let b = first[first.len() - 1];
                    if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() {
                        format!("{}{}", a as char, b as char)
                    } else {
                        let hx: String = first
                            .iter()
                            .map(|x| format!("{x:02x}"))
                            .collect();
                        format!(
                            "{}{}",
                            hx.chars().next().unwrap_or('0'),
                            hx.chars().next_back().unwrap_or('0')
                        )
                    }
                }
                _ => "00".to_string(),
            };

            format!("t{ver_str}{sni}{cipher_count:02}{ext_count:02}{alpn}_{cipher_hash}_{ext_hash}")
        }
    }

    fn sha256_12(input: &str) -> String {
        let d = sha256_digest(&SHA256, input.as_bytes());
        d.as_ref()[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Minimal pure-Rust RFC 1321 MD5 for offline JA3 verification in tests.
    fn md5_hex(input: &[u8]) -> String {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];

        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());

        let (mut a0, mut b0, mut c0, mut d0) =
            (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);

        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for (i, word) in chunk.chunks_exact(4).enumerate() {
                m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                let sum = a
                    .wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g]);
                b = b.wrapping_add(sum.rotate_left(S[i]));
                a = tmp;
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&a0.to_le_bytes());
        out[4..8].copy_from_slice(&b0.to_le_bytes());
        out[8..12].copy_from_slice(&c0.to_le_bytes());
        out[12..16].copy_from_slice(&d0.to_le_bytes());
        out.iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Independently reassembles TLS Handshake records from raw wire bytes and
    /// parses the ClientHello message without invoking rustls's decoder.
    fn parse_raw_client_hello(wire: &[u8]) -> RawParsedClientHello {
        let mut hs_stream = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= wire.len() {
            let content_type = wire[pos];
            let rec_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            pos += 5;
            assert!(pos + rec_len <= wire.len(), "truncated TLS record");
            if content_type == 0x16 {
                hs_stream.extend_from_slice(&wire[pos..pos + rec_len]);
            }
            pos += rec_len;
        }
        assert_eq!(pos, wire.len(), "trailing bytes after TLS records");
        assert!(hs_stream.len() >= 4, "missing Handshake header");
        assert_eq!(hs_stream[0], 0x01, "expected ClientHello handshake type");
        let body_len = ((hs_stream[1] as usize) << 16)
            | ((hs_stream[2] as usize) << 8)
            | (hs_stream[3] as usize);
        let handshake_len = 4 + body_len;
        assert!(handshake_len <= hs_stream.len(), "truncated ClientHello");
        let body = &hs_stream[4..handshake_len];

        let mut p = 0usize;
        let legacy_version = u16::from_be_bytes([body[p], body[p + 1]]);
        p += 2;
        let mut random = [0u8; 32];
        random.copy_from_slice(&body[p..p + 32]);
        p += 32;
        let sid_len = body[p] as usize;
        p += 1;
        let session_id = body[p..p + sid_len].to_vec();
        p += sid_len;
        let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        assert_eq!(cs_len % 2, 0);
        let cipher_suites = body[p..p + cs_len]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        p += cs_len;
        let comp_len = body[p] as usize;
        p += 1;
        let compression_methods = body[p..p + comp_len].to_vec();
        p += comp_len;

        let mut extensions = Vec::new();
        if p < body.len() {
            let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
            p += 2;
            let exts_end = p + exts_len;
            assert_eq!(
                exts_end,
                body.len(),
                "ClientHello extensions length mismatch"
            );
            while p < exts_end {
                let typ = u16::from_be_bytes([body[p], body[p + 1]]);
                let elen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
                p += 4;
                assert!(p + elen <= exts_end, "truncated extension 0x{typ:04x}");
                extensions.push((typ, body[p..p + elen].to_vec()));
                p += elen;
            }
        }
        assert_eq!(p, body.len());

        RawParsedClientHello {
            handshake_len,
            legacy_version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
        }
    }

    // ------------------------------------------------------------------------
    // Canonical Chrome 159.0.8154.113 Synthetic Golden Vector (Contract #1)
    // ------------------------------------------------------------------------

    /// Canonical Chrome `159.0.8154.113` (macOS arm64) synthetic L1 ClientHello profile.
    ///
    /// Shared benchmark vector between #14 (`prismitm-rustls`) and #15 (`prismitm-tls`).
    fn chrome_159_synthetic_profile() -> DfmProfile {
        DfmProfile {
            session_id_mode: DfmSessionIdMode::Random32,
            cipher_suites: vec![
                DfmCipherSuiteEntry::Grease,
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_256_GCM_SHA384),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384),
                DfmCipherSuiteEntry::Suite(
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ),
                DfmCipherSuiteEntry::Suite(
                    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                ),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA),
            ],
            extensions: vec![
                DfmExtensionTemplate::Grease { payload_len: 0 },
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::ExtendedMasterSecret,
                DfmExtensionTemplate::RenegotiationInfo,
                DfmExtensionTemplate::SupportedGroups(vec![
                    DfmNamedGroupEntry::Grease,
                    DfmNamedGroupEntry::Group(NamedGroup::X25519MLKEM768),
                    DfmNamedGroupEntry::Group(NamedGroup::X25519),
                    DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
                    DfmNamedGroupEntry::Group(NamedGroup::secp384r1),
                ]),
                DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                DfmExtensionTemplate::EmptySessionTicket,
                DfmExtensionTemplate::Alpn,
                DfmExtensionTemplate::StatusRequest,
                DfmExtensionTemplate::SignatureAlgorithms(vec![
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PSS_SHA256),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PKCS1_SHA256),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP384_SHA384),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PSS_SHA384),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PKCS1_SHA384),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PSS_SHA512),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PKCS1_SHA512),
                    // Advertise-only post-quantum ML-DSA schemes via canonical u16 conversion (Contract #6 / R4).
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::from(0x0904u16)),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::from(0x0905u16)),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::from(0x0906u16)),
                ]),
                DfmExtensionTemplate::SignedCertificateTimestamp,
                DfmExtensionTemplate::KeyShare(vec![
                    DfmKeyShareEntry::Grease,
                    DfmKeyShareEntry::Group(NamedGroup::X25519MLKEM768),
                    DfmKeyShareEntry::Group(NamedGroup::X25519),
                ]),
                DfmExtensionTemplate::PskKeyExchangeModes(vec![PskKeyExchangeMode::PSK_DHE_KE]),
                DfmExtensionTemplate::SupportedVersions(vec![
                    DfmVersionEntry::Grease,
                    DfmVersionEntry::Version(ProtocolVersion::TLSv1_3),
                    DfmVersionEntry::Version(ProtocolVersion::TLSv1_2),
                ]),
                DfmExtensionTemplate::CompressCertificate(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ]),
                DfmExtensionTemplate::Alps(DfmAlpsSpec {
                    use_new_codepoint: true,
                    protocols: vec![b"h2".to_vec()],
                }),
                DfmExtensionTemplate::Raw(DfmRawExtension {
                    typ: 51764,
                    payload: vec![0x00],
                }),
                DfmExtensionTemplate::EchGrease(DfmEchGreaseSpec {
                    kdf_id: 0x0001,
                    aead_id: 0x0001,
                    enc_len: 32,
                    payload_len: 144,
                }),
                DfmExtensionTemplate::Grease { payload_len: 1 },
                DfmExtensionTemplate::Padding,
            ],
        }
    }

    const CHROME_159_GOLDEN_JA3_CANONICAL: &str = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-51764-65037,4588-29-23-24,0";
    const CHROME_159_GOLDEN_JA3_MD5: &str = "b5528a804c15ae4de2f50a4b4d979bcc";
    const CHROME_159_GOLDEN_JA4: &str = "t13d1517h2_8daaf6152771_922a85523ee2";

    /// Encodes `input` as a strictly RFC 7932 compliant Brotli byte stream using
    /// `WBITS = 16` and standard uncompressed meta-blocks (`ISLAST = 0`, `MNIBBLES = 4`,
    /// `ISUNCOMPRESSED = 1`), terminated by an empty final meta-block (`ISLAST = 1`,
    /// `ISLASTEMPTY = 1`, byte `0x03`). Every output byte stream is valid RFC 7932 Brotli
    /// decodable by any standard Brotli decoder.
    fn rfc7932_brotli_encode_uncompressed(input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            // WBITS=16 (bit 0 = 0), ISLAST=1 (bit 1 = 1), ISLASTEMPTY=1 (bit 2 = 1), pad=00000.
            return vec![0x06];
        }
        let mut out = Vec::with_capacity(input.len() + (input.len() / 65536 + 1) * 3 + 1);
        for (idx, chunk) in input.chunks(65536).enumerate() {
            let mlen_m1 = (chunk.len() - 1) as u32;
            let header: u32 = if idx == 0 {
                // Bit 0: WBITS=0 (16), Bit 1: ISLAST=0, Bits 2..3: MNIBBLES=00 (4 nibbles),
                // Bits 4..19: MLEN-1, Bit 20: ISUNCOMPRESSED=1, Bits 21..23: 000 pad.
                (mlen_m1 << 4) | (1u32 << 20)
            } else {
                // Byte-aligned subsequent meta-block:
                // Bit 0: ISLAST=0, Bits 1..2: MNIBBLES=00 (4 nibbles),
                // Bits 3..18: MLEN-1, Bit 19: ISUNCOMPRESSED=1, Bits 20..23: 0000 pad.
                (mlen_m1 << 3) | (1u32 << 19)
            };
            out.push(header as u8);
            out.push((header >> 8) as u8);
            out.push((header >> 16) as u8);
            out.extend_from_slice(chunk);
        }
        // Final byte-aligned empty last meta-block: ISLAST=1 (bit 0), ISLASTEMPTY=1 (bit 1).
        out.push(0x03);
        out
    }

    /// Strictly parses and decodes an RFC 7932 Brotli uncompressed meta-block stream
    /// (verifying `WBITS`, `MNIBBLES`, `ISUNCOMPRESSED`, zero alignment padding bits,
    /// final empty meta-block, no trailing garbage, and exact expected output length).
    fn rfc7932_brotli_decode_uncompressed(
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), crate::compress::DecompressionFailed> {
        struct BitReader<'a> {
            bytes: &'a [u8],
            byte_pos: usize,
            bit_pos: u8,
        }
        impl<'a> BitReader<'a> {
            fn read_bits(&mut self, n: u8) -> Result<u32, crate::compress::DecompressionFailed> {
                let mut val = 0u32;
                for i in 0..n {
                    let b = *self
                        .bytes
                        .get(self.byte_pos)
                        .ok_or(crate::compress::DecompressionFailed)?;
                    let bit = (b >> self.bit_pos) & 1;
                    val |= u32::from(bit) << i;
                    self.bit_pos += 1;
                    if self.bit_pos == 8 {
                        self.bit_pos = 0;
                        self.byte_pos += 1;
                    }
                }
                Ok(val)
            }
            fn align_zero(&mut self) -> Result<(), crate::compress::DecompressionFailed> {
                if self.bit_pos != 0 {
                    let rem = 8 - self.bit_pos;
                    if self.read_bits(rem)? != 0 {
                        return Err(crate::compress::DecompressionFailed);
                    }
                }
                Ok(())
            }
            fn read_exact_bytes(
                &mut self,
                dst: &mut [u8],
            ) -> Result<(), crate::compress::DecompressionFailed> {
                if self.bit_pos != 0 {
                    return Err(crate::compress::DecompressionFailed);
                }
                let end = self
                    .byte_pos
                    .checked_add(dst.len())
                    .ok_or(crate::compress::DecompressionFailed)?;
                let slice = self
                    .bytes
                    .get(self.byte_pos..end)
                    .ok_or(crate::compress::DecompressionFailed)?;
                dst.copy_from_slice(slice);
                self.byte_pos = end;
                Ok(())
            }
        }

        let mut br = BitReader {
            bytes: input,
            byte_pos: 0,
            bit_pos: 0,
        };
        // Stream header: accept WBITS = 16 (single 0 bit).
        if br.read_bits(1)? != 0 {
            return Err(crate::compress::DecompressionFailed);
        }

        let mut out_pos = 0usize;
        loop {
            let is_last = br.read_bits(1)?;
            if is_last == 1 {
                let is_last_empty = br.read_bits(1)?;
                if is_last_empty != 1 {
                    return Err(crate::compress::DecompressionFailed);
                }
                br.align_zero()?;
                break;
            }
            let mnibbles_code = br.read_bits(2)?;
            if mnibbles_code == 3 {
                return Err(crate::compress::DecompressionFailed);
            }
            let nibble_count = (mnibbles_code + 4) as u8;
            let mlen_m1 = br.read_bits(nibble_count * 4)?;
            let mlen = (mlen_m1 as usize) + 1;
            let is_uncompressed = br.read_bits(1)?;
            if is_uncompressed != 1 {
                return Err(crate::compress::DecompressionFailed);
            }
            br.align_zero()?;
            let next_pos = out_pos
                .checked_add(mlen)
                .ok_or(crate::compress::DecompressionFailed)?;
            if next_pos > output.len() {
                return Err(crate::compress::DecompressionFailed);
            }
            br.read_exact_bytes(&mut output[out_pos..next_pos])?;
            out_pos = next_pos;
        }

        if br.byte_pos != input.len() || out_pos != output.len() {
            return Err(crate::compress::DecompressionFailed);
        }
        Ok(())
    }

    #[cfg(not(feature = "brotli"))]
    #[derive(Debug)]
    struct Rfc7932BrotliDecompressor;

    #[cfg(not(feature = "brotli"))]
    impl crate::compress::CertDecompressor for Rfc7932BrotliDecompressor {
        fn decompress(
            &self,
            input: &[u8],
            output: &mut [u8],
        ) -> Result<(), crate::compress::DecompressionFailed> {
            rfc7932_brotli_decode_uncompressed(input, output)
        }

        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            CertificateCompressionAlgorithm::Brotli
        }
    }

    #[cfg(not(feature = "brotli"))]
    static RFC7932_BROTLI_DECOMPRESSOR: Rfc7932BrotliDecompressor = Rfc7932BrotliDecompressor;

    fn make_dfm_client_config(
        provider: CryptoProvider,
        versions: &[&'static crate::SupportedProtocolVersion],
        profile: DfmProfile,
        alpn: Vec<Vec<u8>>,
    ) -> Arc<ClientConfig> {
        #[cfg(not(feature = "brotli"))]
        let needs_rfc7932_brotli = profile.extensions.iter().any(|ext| {
            matches!(
                ext,
                DfmExtensionTemplate::CompressCertificate(algs)
                    if algs.contains(&CertificateCompressionAlgorithm::Brotli)
            )
        });
        let mut cfg = ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(versions)
            .expect("valid versions")
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        #[cfg(not(feature = "brotli"))]
        if needs_rfc7932_brotli
            && !cfg
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == CertificateCompressionAlgorithm::Brotli)
        {
            cfg.cert_decompressors
                .push(&RFC7932_BROTLI_DECOMPRESSOR);
        }
        cfg.alpn_protocols = alpn;
        cfg.dfm_profile = Some(Arc::new(profile));
        Arc::new(cfg)
    }

    fn minimal_tls13_dfm_profile() -> DfmProfile {
        DfmProfile {
            session_id_mode: DfmSessionIdMode::Random32,
            cipher_suites: vec![
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
                DfmCipherSuiteEntry::Suite(CipherSuite::TLS13_AES_256_GCM_SHA384),
            ],
            extensions: vec![
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::SupportedGroups(vec![
                    DfmNamedGroupEntry::Group(NamedGroup::X25519),
                    DfmNamedGroupEntry::Group(NamedGroup::secp256r1),
                ]),
                DfmExtensionTemplate::SignatureAlgorithms(vec![
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    DfmSignatureSchemeEntry::Scheme(SignatureScheme::RSA_PSS_SHA256),
                ]),
                DfmExtensionTemplate::KeyShare(vec![DfmKeyShareEntry::Group(NamedGroup::X25519)]),
                DfmExtensionTemplate::SupportedVersions(vec![DfmVersionEntry::Version(
                    ProtocolVersion::TLSv1_3,
                )]),
            ],
        }
    }

    /// Captures TLS 1.3 traffic secrets and TLS 1.2 `CLIENT_RANDOM` master secret
    /// so offline tests can encrypt/decrypt synthetic flights and assert exact wire sizes.
    #[derive(Debug, Default)]
    struct CaptureKeyLog {
        server_hs_secret: Mutex<Option<Vec<u8>>>,
        client_hs_secret: Mutex<Option<Vec<u8>>>,
        client_app_secret: Mutex<Option<Vec<u8>>>,
        server_app_secret: Mutex<Option<Vec<u8>>>,
        master_secret: Mutex<Option<Vec<u8>>>,
    }

    impl KeyLog for CaptureKeyLog {
        fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
            match label {
                "SERVER_HANDSHAKE_TRAFFIC_SECRET" => {
                    *self.server_hs_secret.lock().unwrap() = Some(secret.to_vec());
                }
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => {
                    *self.client_hs_secret.lock().unwrap() = Some(secret.to_vec());
                }
                "CLIENT_TRAFFIC_SECRET_0" => {
                    *self.client_app_secret.lock().unwrap() = Some(secret.to_vec());
                }
                "SERVER_TRAFFIC_SECRET_0" => {
                    *self.server_app_secret.lock().unwrap() = Some(secret.to_vec());
                }
                "CLIENT_RANDOM" => {
                    *self.master_secret.lock().unwrap() = Some(secret.to_vec());
                }
                _ => {}
            }
        }
    }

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
            ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13]))
                .unwrap();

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
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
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
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0904, 0x0905,
                0x0906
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
            let mut c =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut w = Vec::new();
            c.write_tls(&mut w).unwrap();
            let wrong_sid = match sid_mode {
                DfmSessionIdMode::Random32 => SessionId::empty(),
                DfmSessionIdMode::Empty => {
                    SessionId::random(default_provider().secure_random).unwrap()
                }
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x44; 32][..],
                            )),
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
            ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13]))
                .unwrap();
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
        let cfg_510 =
            make_dfm_client_config(default_provider(), &[&version::TLS13], p510, Vec::new());
        let mut c510 =
            ClientConnection::new(cfg_510, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s510 =
            ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13]))
                .unwrap();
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
        let cfg_512 =
            make_dfm_client_config(default_provider(), &[&version::TLS13], p512, Vec::new());
        let mut c512 =
            ClientConnection::new(cfg_512, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w512 = Vec::new();
        c512.write_tls(&mut w512).unwrap();
        let parsed_512 = parse_raw_client_hello(&w512);
        assert_eq!(parsed_512.handshake_len, 512);
        assert!(parsed_512.ext(21).is_none());
    }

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
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x12; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: unoffered_suite,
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
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::SelectedUnofferedCipherSuite
            ))
        );
    }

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

            let use_cfg = if expected_err
                == Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup)
            {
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
        let cfg_dup =
            make_dfm_client_config(default_provider(), &[&version::TLS13], dup, Vec::new());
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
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
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x19; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: Box::new(ServerExtensions {
                        renegotiation_info: Some(PayloadU8::new(Vec::new())),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x66; 32][..],
                            )),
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

    /// Encodes a raw TLS record containing a ServerHello with an arbitrary extra
    /// extension ID (including unknown / Raw / GREASE IDs) for C-09 echo tests.
    fn build_raw_server_hello_with_extra_ext(
        session_id: &[u8],
        suite: CipherSuite,
        tls13: bool,
        key_share: Option<(NamedGroup, &[u8])>,
        extra_ext_id: u16,
        extra_ext_body: &[u8],
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        if tls13 {
            u16::from(ExtensionType::SupportedVersions).encode(&mut exts);
            2u16.encode(&mut exts);
            ProtocolVersion::TLSv1_3.encode(&mut exts);
        }
        if let Some((group, pub_key)) = key_share {
            u16::from(ExtensionType::KeyShare).encode(&mut exts);
            ((4 + pub_key.len()) as u16).encode(&mut exts);
            group.encode(&mut exts);
            (pub_key.len() as u16).encode(&mut exts);
            exts.extend_from_slice(pub_key);
        }
        extra_ext_id.encode(&mut exts);
        (extra_ext_body.len() as u16).encode(&mut exts);
        exts.extend_from_slice(extra_ext_body);

        let mut sh_body = Vec::new();
        ProtocolVersion::TLSv1_2.encode(&mut sh_body);
        sh_body.extend_from_slice(&[0x42u8; 32]);
        (session_id.len() as u8).encode(&mut sh_body);
        sh_body.extend_from_slice(session_id);
        suite.encode(&mut sh_body);
        0u8.encode(&mut sh_body); // Compression::Null
        (exts.len() as u16).encode(&mut sh_body);
        sh_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x02); // HandshakeType::ServerHello
        let hl = sh_body.len();
        hs.push(((hl >> 16) & 0xff) as u8);
        hs.push(((hl >> 8) & 0xff) as u8);
        hs.push((hl & 0xff) as u8);
        hs.extend_from_slice(&sh_body);

        let mut rec = Vec::new();
        rec.push(0x16); // ContentType::Handshake
        ProtocolVersion::TLSv1_2.encode(&mut rec);
        (hs.len() as u16).encode(&mut rec);
        rec.extend_from_slice(&hs);
        rec
    }

    // ------------------------------------------------------------------------
    // Round 2 Fixer Regression Tests (R1-R10)
    // ------------------------------------------------------------------------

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
            crate::dfm::engine::validate_profile(&p, &cfg, crate::common_state::Protocol::Tcp)
                .unwrap();
        let mut kx_state = crate::common_state::KxState::None;
        let shares =
            crate::dfm::engine::start_initial_key_shares(&plan, &cfg, &mut kx_state).unwrap();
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
                        "dfm::tests::l1_tests::r1_dfm_trace_redacts_connection_material",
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
                    DfmExtensionTemplate::SignatureAlgorithms(vec![
                        DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    ]),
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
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
                    DfmCipherSuiteEntry::Suite(
                        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    ),
                    DfmCipherSuiteEntry::Suite(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256),
                ],
                extensions: vec![
                    DfmExtensionTemplate::ServerName,
                    DfmExtensionTemplate::ExtendedMasterSecret,
                    DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                        NamedGroup::X25519,
                    )]),
                    DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                    DfmExtensionTemplate::SignatureAlgorithms(vec![
                        DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    ]),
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
                let mut client = ClientConnection::new(
                    ems_cfg.clone(),
                    ServerName::try_from("localhost").unwrap(),
                )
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x66; 32][..],
                            )),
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
        let cfg_rev =
            make_dfm_client_config(default_provider(), &[&version::TLS13], rev, Vec::new());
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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
    fn r7_ee_and_sh_extension_context_enforcement() {
        let mut profile = minimal_tls13_dfm_profile();
        profile
            .extensions
            .push(DfmExtensionTemplate::StatusRequest);

        // Helper to run TLS 1.3 handshake up to EncryptedExtensions and inject raw EE extension.
        let run_ee_case = |do_cookie_hrr: bool,
                           ext_id: u16,
                           ext_body: &[u8]|
         -> Result<(), Error> {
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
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
        let mut c12 =
            ClientConnection::new(cfg12, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut w12 = Vec::new();
        c12.write_tls(&mut w12).unwrap();
        let sh12 = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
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
                }),
            )),
        };
        c12.read_tls(&mut sh12.into_wire_bytes().as_slice())
            .unwrap();
        c12.process_new_packets()
            .expect("TLS 1.2 ServerHello with offered status_request must succeed");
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
    fn r9_compress_certificate_requires_matching_decompressor_and_matches_wire() {
        // 1. Without a configured Brotli decompressor, CompressCertificate([Brotli]) MUST fail before send.
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::CompressCertificate(vec![
                CertificateCompressionAlgorithm::Brotli,
            ]));
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.cert_decompressors.clear();
        cfg.dfm_profile = Some(Arc::new(p));
        assert!(matches!(
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(_)))
        ));

        // 2. Verify RFC 7932 uncompressed Brotli codec round-trip, corruption rejection,
        //    and cross-interoperability with rustls's built-in Brotli decompressor when enabled.
        let sample = b"prismitm-rfc7932-brotli-certificate-compression-probe-payload";
        let encoded_rfc7932 = rfc7932_brotli_encode_uncompressed(sample);
        let mut decoded_rfc7932 = vec![0u8; sample.len()];
        rfc7932_brotli_decode_uncompressed(&encoded_rfc7932, &mut decoded_rfc7932)
            .expect("RFC 7932 stream must decode cleanly");
        assert_eq!(decoded_rfc7932.as_slice(), sample);
        let mut corrupt = encoded_rfc7932.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        assert!(
            rfc7932_brotli_decode_uncompressed(&corrupt, &mut vec![0u8; sample.len()]).is_err(),
            "corrupted RFC 7932 stream must fail decoding"
        );
        #[cfg(feature = "brotli")]
        {
            let mut real_decoded = vec![0u8; sample.len()];
            crate::compress::BROTLI_DECOMPRESSOR
                .decompress(&encoded_rfc7932, &mut real_decoded)
                .expect("real brotli crate must decode our RFC 7932 uncompressed stream");
            assert_eq!(real_decoded.as_slice(), sample);
        }

        // 3. Instrumented real Brotli (when `brotli` feature is enabled) or RFC 7932 standard
        //    uncompressed Brotli (when `brotli` feature is off): explicitly assert that the server
        //    compressed AND the client actually received & decompressed algorithm 2 (Brotli)
        //    CompressedCertificate (zero silent fallback to plain Certificate), preserved exact
        //    Chrome 159 golden JA3/JA4, and completed Finished + bidirectional application data.
        #[derive(Debug)]
        struct ObservingBrotliCompressor {
            calls: AtomicUsize,
            compressed_len: AtomicUsize,
            uncompressed_len: AtomicUsize,
        }
        impl crate::compress::CertCompressor for ObservingBrotliCompressor {
            fn compress(
                &self,
                input: Vec<u8>,
                level: crate::compress::CompressionLevel,
            ) -> Result<Vec<u8>, crate::compress::CompressionFailed> {
                self.uncompressed_len
                    .store(input.len(), Ordering::SeqCst);
                #[cfg(feature = "brotli")]
                let out = crate::compress::BROTLI_COMPRESSOR.compress(input, level)?;
                #[cfg(not(feature = "brotli"))]
                let out = {
                    let _ = level;
                    rfc7932_brotli_encode_uncompressed(&input)
                };
                self.compressed_len
                    .store(out.len(), Ordering::SeqCst);
                self.calls
                    .fetch_add(1, Ordering::SeqCst);
                Ok(out)
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                CertificateCompressionAlgorithm::Brotli
            }
        }

        #[derive(Debug)]
        struct ObservingBrotliDecompressor {
            calls: AtomicUsize,
            decompressed_len: AtomicUsize,
        }
        impl crate::compress::CertDecompressor for ObservingBrotliDecompressor {
            fn decompress(
                &self,
                input: &[u8],
                output: &mut [u8],
            ) -> Result<(), crate::compress::DecompressionFailed> {
                #[cfg(feature = "brotli")]
                crate::compress::BROTLI_DECOMPRESSOR.decompress(input, output)?;
                #[cfg(not(feature = "brotli"))]
                rfc7932_brotli_decode_uncompressed(input, output)?;
                self.decompressed_len
                    .store(output.len(), Ordering::SeqCst);
                self.calls
                    .fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                CertificateCompressionAlgorithm::Brotli
            }
        }

        static OBS_COMPRESSOR: ObservingBrotliCompressor = ObservingBrotliCompressor {
            calls: AtomicUsize::new(0),
            compressed_len: AtomicUsize::new(0),
            uncompressed_len: AtomicUsize::new(0),
        };
        static OBS_DECOMPRESSOR: ObservingBrotliDecompressor = ObservingBrotliDecompressor {
            calls: AtomicUsize::new(0),
            decompressed_len: AtomicUsize::new(0),
        };
        OBS_COMPRESSOR
            .calls
            .store(0, Ordering::SeqCst);
        OBS_COMPRESSOR
            .compressed_len
            .store(0, Ordering::SeqCst);
        OBS_COMPRESSOR
            .uncompressed_len
            .store(0, Ordering::SeqCst);
        OBS_DECOMPRESSOR
            .calls
            .store(0, Ordering::SeqCst);
        OBS_DECOMPRESSOR
            .decompressed_len
            .store(0, Ordering::SeqCst);

        let mut chrome_cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(crate::DEFAULT_VERSIONS)
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        chrome_cfg.cert_decompressors = vec![&OBS_DECOMPRESSOR];
        chrome_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        chrome_cfg.dfm_profile = Some(Arc::new(chrome_159_synthetic_profile()));

        let (cert_chain, key_der) = ecdsa_p256_server_cert_and_key();
        let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .unwrap();
        srv_cfg.cert_compressors = vec![&OBS_COMPRESSOR];

        let mut client = ClientConnection::new(
            Arc::new(chrome_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
        let ch_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
        let parsed = parse_raw_client_hello(&ch_wire);
        let (ja3_canonical, ja3_digest) = parsed.ja3();
        assert_eq!(ja3_canonical, CHROME_159_GOLDEN_JA3_CANONICAL);
        assert_eq!(ja3_digest, CHROME_159_GOLDEN_JA3_MD5);
        assert_eq!(parsed.ja4(), CHROME_159_GOLDEN_JA4);
        assert_eq!(parsed.ext(27), Some(&[0x02, 0x00, 0x02][..]));

        complete_handshake(&mut client, &mut server).unwrap();
        assert_bidirectional_app_data(&mut client, &mut server);

        assert_eq!(
            OBS_COMPRESSOR
                .calls
                .load(Ordering::SeqCst),
            1,
            "server must actually compress certificate with algorithm 2 (Brotli)"
        );
        assert_eq!(
            OBS_DECOMPRESSOR
                .calls
                .load(Ordering::SeqCst),
            1,
            "client must actually receive and decompress CompressedCertificate (algorithm 2), not fall back to plain Certificate"
        );
        assert_eq!(
            OBS_DECOMPRESSOR
                .decompressed_len
                .load(Ordering::SeqCst),
            OBS_COMPRESSOR
                .uncompressed_len
                .load(Ordering::SeqCst),
            "decompressed certificate payload length must match uncompressed certificate length"
        );
        assert!(
            OBS_DECOMPRESSOR
                .decompressed_len
                .load(Ordering::SeqCst)
                > 0
        );
        #[cfg(feature = "brotli")]
        assert!(
            OBS_COMPRESSOR
                .compressed_len
                .load(Ordering::SeqCst)
                < OBS_COMPRESSOR
                    .uncompressed_len
                    .load(Ordering::SeqCst),
            "real brotli compression must shrink the certificate payload"
        );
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
                    DfmExtensionTemplate::SignatureAlgorithms(vec![
                        DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    ]),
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
                let mut client = ClientConnection::new(
                    cfg12.clone(),
                    ServerName::try_from("localhost").unwrap(),
                )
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
                        HandshakePayload::Certificate(CertificateChain(vec![
                            CertificateDer::from(&b"dummy"[..]),
                        ])),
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
                    DfmExtensionTemplate::SignatureAlgorithms(vec![
                        DfmSignatureSchemeEntry::Scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
                    ]),
                ],
            };
            let rsa_only_cfg = make_dfm_client_config(
                custom_provider.clone(),
                &[&version::TLS12],
                rsa_only,
                Vec::new(),
            );
            assert_eq!(
                ClientConnection::new(rsa_only_cfg, ServerName::try_from("localhost").unwrap())
                    .err(),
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
                ClientConnection::new(mixed_cfg, ServerName::try_from("localhost").unwrap())
                    .unwrap();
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

    // ------------------------------------------------------------------------
    // Wave 1 · Ticket #15 (Stage A): Chrome L2 server-interaction extensions
    // (RFC 8879 zlib+brotli 100 KiB bounded cert compression, ALPS 17513/17613,
    // and ECH GREASE 65037 wire alignment)
    // ------------------------------------------------------------------------

    fn adler32(data: &[u8]) -> u32 {
        const MOD_ADLER: u32 = 65521;
        let mut a = 1u32;
        let mut b = 0u32;
        for &byte in data {
            a = (a + u32::from(byte)) % MOD_ADLER;
            b = (b + a) % MOD_ADLER;
        }
        (b << 16) | a
    }

    /// Minimal strictly RFC 1950/1951 stored-block zlib encoder for offline tests
    /// when the optional `zlib` feature is disabled.
    fn rfc1950_zlib_encode_stored(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() + (input.len() / 65535 + 1) * 5 + 6);
        out.extend_from_slice(&[0x78, 0x01]);
        if input.is_empty() {
            out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
        } else {
            let chunks: Vec<&[u8]> = input.chunks(65535).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                let is_final = if idx + 1 == chunks.len() { 1u8 } else { 0u8 };
                let len = chunk.len() as u16;
                let nlen = !len;
                out.push(is_final);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&nlen.to_le_bytes());
                out.extend_from_slice(chunk);
            }
        }
        out.extend_from_slice(&adler32(input).to_be_bytes());
        out
    }

    /// Minimal strictly RFC 1950/1951 stored-block zlib decoder.
    fn rfc1950_zlib_decode_stored(
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), crate::compress::DecompressionFailed> {
        if input.len() < 6 || input[0] != 0x78 || input[1] != 0x01 {
            return Err(crate::compress::DecompressionFailed);
        }
        let mut pos = 2usize;
        let mut out_pos = 0usize;
        let end_of_deflate = input.len() - 4;
        loop {
            if pos + 5 > end_of_deflate {
                return Err(crate::compress::DecompressionFailed);
            }
            let header = input[pos];
            let is_final = header & 1;
            let btype = (header >> 1) & 0x03;
            if btype != 0 || (header >> 3) != 0 {
                return Err(crate::compress::DecompressionFailed);
            }
            let len = u16::from_le_bytes([input[pos + 1], input[pos + 2]]);
            let nlen = u16::from_le_bytes([input[pos + 3], input[pos + 4]]);
            if len != !nlen {
                return Err(crate::compress::DecompressionFailed);
            }
            pos += 5;
            let end = pos + usize::from(len);
            if end > end_of_deflate || out_pos + usize::from(len) > output.len() {
                return Err(crate::compress::DecompressionFailed);
            }
            output[out_pos..out_pos + usize::from(len)].copy_from_slice(&input[pos..end]);
            pos = end;
            out_pos += usize::from(len);
            if is_final == 1 {
                break;
            }
        }
        if pos != end_of_deflate || out_pos != output.len() {
            return Err(crate::compress::DecompressionFailed);
        }
        let expected_adler = u32::from_be_bytes([
            input[end_of_deflate],
            input[end_of_deflate + 1],
            input[end_of_deflate + 2],
            input[end_of_deflate + 3],
        ]);
        if adler32(output) != expected_adler {
            return Err(crate::compress::DecompressionFailed);
        }
        Ok(())
    }

    /// Compact deterministic LZ back-reference codec used ONLY when optional
    /// `brotli`/`zlib` crate features are disabled so 64 KiB–100 KiB chains of
    /// repeated certs still compress far below the 64 KiB wire deframer cap.
    #[cfg(not(all(feature = "brotli", feature = "zlib")))]
    fn compact_test_lz_encode(input: &[u8]) -> Vec<u8> {
        let mut dict: alloc::collections::BTreeMap<[u8; 8], usize> =
            alloc::collections::BTreeMap::new();
        let mut out = Vec::new();
        let mut lit_start = 0usize;
        let mut i = 0usize;

        let flush_lits = |out: &mut Vec<u8>, slice: &[u8]| {
            for chunk in slice.chunks(usize::from(u16::MAX)) {
                out.push(0xfe);
                (chunk.len() as u16).encode(out);
                out.extend_from_slice(chunk);
            }
        };

        while i + 8 <= input.len() {
            let key: [u8; 8] = input[i..i + 8].try_into().unwrap();
            if let Some(&prev) = dict.get(&key) {
                let mut mlen = 8usize;
                while i + mlen < input.len()
                    && mlen < usize::from(u16::MAX)
                    && input[prev + mlen] == input[i + mlen]
                {
                    mlen += 1;
                }
                if mlen >= 12 {
                    if i > lit_start {
                        flush_lits(&mut out, &input[lit_start..i]);
                    }
                    out.push(0xff);
                    (prev as u32).encode(&mut out);
                    (mlen as u16).encode(&mut out);
                    i += mlen;
                    lit_start = i;
                    continue;
                }
            } else {
                dict.insert(key, i);
            }
            i += 1;
        }
        if lit_start < input.len() {
            flush_lits(&mut out, &input[lit_start..]);
        }
        out
    }

    #[cfg(not(all(feature = "brotli", feature = "zlib")))]
    fn compact_test_lz_decode(
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), crate::compress::DecompressionFailed> {
        let mut i = 0usize;
        let mut out_pos = 0usize;
        while i < input.len() {
            match input[i] {
                0xfe => {
                    if i + 3 > input.len() {
                        return Err(crate::compress::DecompressionFailed);
                    }
                    let len = usize::from(u16::from_be_bytes([input[i + 1], input[i + 2]]));
                    i += 3;
                    if i + len > input.len() || out_pos + len > output.len() {
                        return Err(crate::compress::DecompressionFailed);
                    }
                    output[out_pos..out_pos + len].copy_from_slice(&input[i..i + len]);
                    i += len;
                    out_pos += len;
                }
                0xff => {
                    if i + 7 > input.len() {
                        return Err(crate::compress::DecompressionFailed);
                    }
                    let off = u32::from_be_bytes([
                        input[i + 1],
                        input[i + 2],
                        input[i + 3],
                        input[i + 4],
                    ]) as usize;
                    let len = usize::from(u16::from_be_bytes([input[i + 5], input[i + 6]]));
                    i += 7;
                    if off >= out_pos || out_pos + len > output.len() {
                        return Err(crate::compress::DecompressionFailed);
                    }
                    for k in 0..len {
                        output[out_pos + k] = output[off + k];
                    }
                    out_pos += len;
                }
                _ => return Err(crate::compress::DecompressionFailed),
            }
        }
        if out_pos != output.len() {
            return Err(crate::compress::DecompressionFailed);
        }
        Ok(())
    }

    /// Builds a valid WebPKI-verifiable ECDSA P-256 certificate chain + OCSP
    /// padding whose encoded TLS 1.3 `CertificatePayloadTls13` has exact length
    /// `target_len` (must be >= base chain length + 16).
    fn build_exact_len_cert_chain_and_ocsp(
        target_len: usize,
    ) -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        Vec<u8>,
    ) {
        let (mut certs, key) = ecdsa_p256_server_cert_and_key();
        let inter = certs[1].clone();
        loop {
            let next_len = crate::msgs::handshake::CertificatePayloadTls13::new(
                certs
                    .iter()
                    .chain(core::iter::once(&inter)),
                Some(&[]),
            )
            .get_encoding()
            .len();
            if next_len + 16 <= target_len {
                certs.push(inter.clone());
            } else {
                break;
            }
        }
        let base_with_empty_ocsp =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), Some(&[]))
                .get_encoding()
                .len();
        assert!(
            target_len >= base_with_empty_ocsp,
            "target_len {target_len} smaller than base {base_with_empty_ocsp}"
        );
        let ocsp = vec![0x5a; target_len - base_with_empty_ocsp];
        let actual_len =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), Some(&ocsp))
                .get_encoding()
                .len();
        assert_eq!(actual_len, target_len);
        (certs, key, ocsp)
    }

    /// Encodes a single TLS 1.3 handshake message (`typ || u24 len || body`).
    fn wrap_hs_msg(typ: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push(typ);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.extend_from_slice(body);
        out
    }

    /// Encodes an `EncryptedExtensions` handshake message from raw `(ext_id, body)` pairs
    /// (preserving order and permitting duplicates for negative testing).
    fn encode_raw_ee_hs(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut exts_bytes = Vec::new();
        for &(id, body) in exts {
            id.encode(&mut exts_bytes);
            (body.len() as u16).encode(&mut exts_bytes);
            exts_bytes.extend_from_slice(body);
        }
        let mut payload = Vec::with_capacity(2 + exts_bytes.len());
        (exts_bytes.len() as u16).encode(&mut payload);
        payload.extend_from_slice(&exts_bytes);
        wrap_hs_msg(0x08, &payload)
    }

    /// Encodes a TLS 1.3 ALPN extension body (`u16 list_len || u8 len || proto`).
    fn encode_selected_alpn_ext_body(proto: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + proto.len());
        ((1 + proto.len()) as u16).encode(&mut out);
        (proto.len() as u8).encode(&mut out);
        out.extend_from_slice(proto);
        out
    }

    enum SyntheticCertFlight {
        Plain,
        Compressed {
            alg: CertificateCompressionAlgorithm,
            uncompressed_len: u32,
            compressed: Vec<u8>,
            /// If true, sign CertificateVerify over uncompressed Certificate transcript
            /// instead of CompressedCertificate transcript (must fail verification).
            sign_uncompressed_transcript: bool,
            /// If true, flip one bit in the CertificateVerify signature.
            tamper_cv_sig: bool,
        },
    }

    /// Drives a full synthetic TLS 1.3 server flight (`SH -> EE -> Cert/CompressedCert -> CV -> Finished`)
    /// against `client`, using the real ECDSA P-256 server cert & key and `CaptureKeyLog`.
    fn drive_synthetic_tls13_flight_to_finished(
        client: &mut ClientConnection,
        key_log: &CaptureKeyLog,
        ee_exts: &[(u16, &[u8])],
        cert_flight: SyntheticCertFlight,
    ) -> Result<(), Error> {
        drive_synthetic_tls13_flight_to_finished_with_ch_check(
            client,
            key_log,
            ee_exts,
            cert_flight,
            |_| {},
        )
    }

    /// Variant of [`drive_synthetic_tls13_flight_to_finished`] that exposes the
    /// independently parsed raw ClientHello wire bytes to `inspect_ch` before the
    /// synthetic server flight begins.
    fn drive_synthetic_tls13_flight_to_finished_with_ch_check(
        client: &mut ClientConnection,
        key_log: &CaptureKeyLog,
        ee_exts: &[(u16, &[u8])],
        cert_flight: SyntheticCertFlight,
        inspect_ch: impl FnOnce(&RawParsedClientHello),
    ) -> Result<(), Error> {
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        inspect_ch(&ch);
        // Extract raw ClientHello handshake message bytes across TLS records.
        let mut ch_hs = Vec::new();
        {
            let mut pos = 0usize;
            while pos < ch_wire.len() {
                assert_eq!(ch_wire[pos], 0x16);
                let rec_len = u16::from_be_bytes([ch_wire[pos + 3], ch_wire[pos + 4]]) as usize;
                ch_hs.extend_from_slice(&ch_wire[pos + 5..pos + 5 + rec_len]);
                pos += 5 + rec_len;
            }
        }

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x31; 32]),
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
        let sh_wire = sh.into_wire_bytes();
        let sh_rec_len = u16::from_be_bytes([sh_wire[3], sh_wire[4]]) as usize;
        let sh_hs = sh_wire[5..5 + sh_rec_len].to_vec();

        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        client.process_new_packets()?;

        let secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .expect("server handshake traffic secret must be logged");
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
        let mut seq = 0u64;
        let mut send_hs = |client: &mut ClientConnection, hs_bytes: Vec<u8>| -> Result<(), Error> {
            for chunk in hs_bytes.chunks(16000) {
                let plain = PlainMessage {
                    typ: crate::ContentType::Handshake,
                    version: ProtocolVersion::TLSv1_2,
                    payload: Payload::new(chunk.to_vec()),
                };
                let enc = encrypter
                    .encrypt(plain.borrow_outbound(), seq)
                    .expect("encrypt synthetic HS");
                seq += 1;
                client
                    .read_tls(&mut enc.encode().as_slice())
                    .unwrap();
                client.process_new_packets()?;
            }
            Ok(())
        };

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_hs);
        transcript.extend_from_slice(&sh_hs);

        let ee_hs = encode_raw_ee_hs(ee_exts);
        transcript.extend_from_slice(&ee_hs);
        send_hs(client, ee_hs)?;

        let (certs, key_der) = ecdsa_p256_server_cert_and_key();
        let plain_cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let plain_cert_hs = wrap_hs_msg(0x0b, &plain_cert_payload);

        let (cert_hs_on_wire, transcript_for_cv, tamper_cv_sig) = match cert_flight {
            SyntheticCertFlight::Plain => {
                transcript.extend_from_slice(&plain_cert_hs);
                (plain_cert_hs, transcript.clone(), false)
            }
            SyntheticCertFlight::Compressed {
                alg,
                uncompressed_len,
                compressed,
                sign_uncompressed_transcript,
                tamper_cv_sig,
            } => {
                let mut body = Vec::new();
                alg.encode(&mut body);
                crate::msgs::codec::u24(uncompressed_len).encode(&mut body);
                crate::msgs::codec::u24(compressed.len() as u32).encode(&mut body);
                body.extend_from_slice(&compressed);
                let comp_hs = wrap_hs_msg(0x19, &body);
                let mut alt_transcript = transcript.clone();
                alt_transcript.extend_from_slice(&plain_cert_hs);
                transcript.extend_from_slice(&comp_hs);
                let cv_t = if sign_uncompressed_transcript {
                    alt_transcript
                } else {
                    transcript.clone()
                };
                (comp_hs, cv_t, tamper_cv_sig)
            }
        };
        send_hs(client, cert_hs_on_wire)?;

        // Sign CertificateVerify with real ECDSA P-256 key.
        let signing_key = default_provider()
            .key_provider
            .load_private_key(key_der)
            .unwrap();
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let cv_hash = suite
            .common
            .hash_provider
            .hash(&transcript_for_cv);
        let verify_msg = crate::tls13::construct_server_verify_message(&cv_hash);
        let mut sig = signer
            .sign(verify_msg.as_ref())
            .unwrap();
        if tamper_cv_sig {
            *sig.last_mut().unwrap() ^= 0x01;
        }
        let mut cv_body = Vec::new();
        SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cv_body);
        (sig.len() as u16).encode(&mut cv_body);
        cv_body.extend_from_slice(&sig);
        let cv_hs = wrap_hs_msg(0x0f, &cv_body);
        transcript.extend_from_slice(&cv_hs);
        send_hs(client, cv_hs)?;

        // Compute server Finished verify_data = HMAC(finished_key, Hash(transcript)).
        let fin_hash = suite
            .common
            .hash_provider
            .hash(&transcript);
        let finished_key = crate::tls13::key_schedule::hkdf_expand_label_block(
            expander.as_ref(),
            b"finished",
            &[],
        );
        let verify_data = suite
            .hkdf_provider
            .hmac_sign(&finished_key, fin_hash.as_ref());
        let fin_hs = wrap_hs_msg(0x14, verify_data.as_ref());
        send_hs(client, fin_hs)?;

        assert!(
            !client.is_handshaking(),
            "TLS 1.3 client must reach Finished after valid synthetic server flight"
        );
        Ok(())
    }

    #[test]
    fn l2_cert_compression_zlib_and_brotli_dual_order_and_bounded_100kib() {
        // 1. Cross-check RFC 1950 stored zlib helper (and interop with zlib-rs when enabled).
        let probe = b"prismitm-rfc1950-zlib-certificate-compression-probe";
        let z_enc = rfc1950_zlib_encode_stored(probe);
        let mut z_dec = vec![0u8; probe.len()];
        rfc1950_zlib_decode_stored(&z_enc, &mut z_dec).unwrap();
        assert_eq!(z_dec.as_slice(), probe);
        #[cfg(feature = "zlib")]
        {
            let mut real_dec = vec![0u8; probe.len()];
            crate::compress::ZLIB_DECOMPRESSOR
                .decompress(&z_enc, &mut real_dec)
                .unwrap();
            assert_eq!(real_dec.as_slice(), probe);
        }

        // Observing Brotli & Zlib compressors/decompressors that use real crates when
        // features are enabled and compact/standard offline codecs otherwise.
        #[derive(Debug)]
        struct L2Comp {
            alg: CertificateCompressionAlgorithm,
            calls: AtomicUsize,
            #[allow(dead_code)]
            compact_fallback: bool,
        }
        impl crate::compress::CertCompressor for L2Comp {
            fn compress(
                &self,
                input: Vec<u8>,
                level: crate::compress::CompressionLevel,
            ) -> Result<Vec<u8>, crate::compress::CompressionFailed> {
                let out = match self.alg {
                    CertificateCompressionAlgorithm::Brotli => {
                        #[cfg(feature = "brotli")]
                        {
                            crate::compress::BROTLI_COMPRESSOR.compress(input, level)?
                        }
                        #[cfg(not(feature = "brotli"))]
                        {
                            let _ = level;
                            if self.compact_fallback {
                                compact_test_lz_encode(&input)
                            } else {
                                rfc7932_brotli_encode_uncompressed(&input)
                            }
                        }
                    }
                    CertificateCompressionAlgorithm::Zlib => {
                        #[cfg(feature = "zlib")]
                        {
                            crate::compress::ZLIB_COMPRESSOR.compress(input, level)?
                        }
                        #[cfg(not(feature = "zlib"))]
                        {
                            let _ = level;
                            if self.compact_fallback {
                                compact_test_lz_encode(&input)
                            } else {
                                rfc1950_zlib_encode_stored(&input)
                            }
                        }
                    }
                    _ => return Err(crate::compress::CompressionFailed),
                };
                self.calls
                    .fetch_add(1, Ordering::SeqCst);
                Ok(out)
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                self.alg
            }
        }

        #[derive(Debug)]
        struct L2Decomp {
            alg: CertificateCompressionAlgorithm,
            calls: AtomicUsize,
            last_out_len: AtomicUsize,
            #[allow(dead_code)]
            compact_fallback: bool,
        }
        impl crate::compress::CertDecompressor for L2Decomp {
            fn decompress(
                &self,
                input: &[u8],
                output: &mut [u8],
            ) -> Result<(), crate::compress::DecompressionFailed> {
                match self.alg {
                    CertificateCompressionAlgorithm::Brotli => {
                        #[cfg(feature = "brotli")]
                        crate::compress::BROTLI_DECOMPRESSOR.decompress(input, output)?;
                        #[cfg(not(feature = "brotli"))]
                        if self.compact_fallback {
                            compact_test_lz_decode(input, output)?;
                        } else {
                            rfc7932_brotli_decode_uncompressed(input, output)?;
                        }
                    }
                    CertificateCompressionAlgorithm::Zlib => {
                        #[cfg(feature = "zlib")]
                        crate::compress::ZLIB_DECOMPRESSOR.decompress(input, output)?;
                        #[cfg(not(feature = "zlib"))]
                        if self.compact_fallback {
                            compact_test_lz_decode(input, output)?;
                        } else {
                            rfc1950_zlib_decode_stored(input, output)?;
                        }
                    }
                    _ => return Err(crate::compress::DecompressionFailed),
                }
                self.last_out_len
                    .store(output.len(), Ordering::SeqCst);
                self.calls
                    .fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                self.alg
            }
        }

        static BROTLI_COMP: L2Comp = L2Comp {
            alg: CertificateCompressionAlgorithm::Brotli,
            calls: AtomicUsize::new(0),
            compact_fallback: false,
        };
        static ZLIB_COMP: L2Comp = L2Comp {
            alg: CertificateCompressionAlgorithm::Zlib,
            calls: AtomicUsize::new(0),
            compact_fallback: false,
        };
        static BROTLI_DECOMP: L2Decomp = L2Decomp {
            alg: CertificateCompressionAlgorithm::Brotli,
            calls: AtomicUsize::new(0),
            last_out_len: AtomicUsize::new(0),
            compact_fallback: false,
        };
        static ZLIB_DECOMP: L2Decomp = L2Decomp {
            alg: CertificateCompressionAlgorithm::Zlib,
            calls: AtomicUsize::new(0),
            last_out_len: AtomicUsize::new(0),
            compact_fallback: false,
        };

        // 2. Dual-order wire verification ([Brotli, Zlib] vs [Zlib, Brotli]) and E2E
        //    handshake to Finished + app data for both Zlib and Brotli.
        let dual_cases: &[(
            &[CertificateCompressionAlgorithm],
            &[u8],
            &L2Comp,
            &L2Decomp,
        )] = &[
            (
                &[
                    CertificateCompressionAlgorithm::Brotli,
                    CertificateCompressionAlgorithm::Zlib,
                ],
                &[0x04, 0x00, 0x02, 0x00, 0x01],
                &BROTLI_COMP,
                &BROTLI_DECOMP,
            ),
            (
                &[
                    CertificateCompressionAlgorithm::Zlib,
                    CertificateCompressionAlgorithm::Brotli,
                ],
                &[0x04, 0x00, 0x01, 0x00, 0x02],
                &ZLIB_COMP,
                &ZLIB_DECOMP,
            ),
        ];

        for &(offer_order, expected_ext27, srv_comp, cli_decomp) in dual_cases {
            srv_comp
                .calls
                .store(0, Ordering::SeqCst);
            cli_decomp
                .calls
                .store(0, Ordering::SeqCst);

            let mut profile = minimal_tls13_dfm_profile();
            profile
                .extensions
                .push(DfmExtensionTemplate::CompressCertificate(
                    offer_order.to_vec(),
                ));
            let mut cli_cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cli_cfg.cert_decompressors = vec![&BROTLI_DECOMP, &ZLIB_DECOMP];
            cli_cfg.dfm_profile = Some(Arc::new(profile));

            let (certs, key) = ecdsa_p256_server_cert_and_key();
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            srv_cfg.cert_compressors = vec![srv_comp];

            let mut client = ClientConnection::new(
                Arc::new(cli_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            let ch_wire = transfer_client_to_server(&mut client, &mut server).unwrap();
            let parsed = parse_raw_client_hello(&ch_wire);
            assert_eq!(parsed.ext(27), Some(expected_ext27));

            complete_handshake(&mut client, &mut server).unwrap();
            assert_bidirectional_app_data(&mut client, &mut server);
            assert_eq!(srv_comp.calls.load(Ordering::SeqCst), 1);
            assert_eq!(cli_decomp.calls.load(Ordering::SeqCst), 1);
        }

        // 3. 64 KiB–100 KiB decompressed certificate chain bounds (C-07):
        //    - 72 KiB and exact 100 KiB (102_400 B) PASS under DFM (both Brotli & Zlib);
        //    - 72 KiB (>64 KiB) REJECTED on non-DFM connection (`dfm_profile: None`);
        //    - 100 KiB + 1 B (102_401 B) REJECTED under DFM BEFORE calling decompressor.
        static LARGE_BROTLI_COMP: L2Comp = L2Comp {
            alg: CertificateCompressionAlgorithm::Brotli,
            calls: AtomicUsize::new(0),
            compact_fallback: true,
        };
        static LARGE_ZLIB_COMP: L2Comp = L2Comp {
            alg: CertificateCompressionAlgorithm::Zlib,
            calls: AtomicUsize::new(0),
            compact_fallback: true,
        };
        static LARGE_BROTLI_DECOMP: L2Decomp = L2Decomp {
            alg: CertificateCompressionAlgorithm::Brotli,
            calls: AtomicUsize::new(0),
            last_out_len: AtomicUsize::new(0),
            compact_fallback: true,
        };
        static LARGE_ZLIB_DECOMP: L2Decomp = L2Decomp {
            alg: CertificateCompressionAlgorithm::Zlib,
            calls: AtomicUsize::new(0),
            last_out_len: AtomicUsize::new(0),
            compact_fallback: true,
        };

        for &(target_len, alg, comp, decomp) in &[
            (
                72 * 1024usize,
                CertificateCompressionAlgorithm::Brotli,
                &LARGE_BROTLI_COMP,
                &LARGE_BROTLI_DECOMP,
            ),
            (
                100 * 1024usize,
                CertificateCompressionAlgorithm::Brotli,
                &LARGE_BROTLI_COMP,
                &LARGE_BROTLI_DECOMP,
            ),
            (
                100 * 1024usize,
                CertificateCompressionAlgorithm::Zlib,
                &LARGE_ZLIB_COMP,
                &LARGE_ZLIB_DECOMP,
            ),
        ] {
            comp.calls.store(0, Ordering::SeqCst);
            decomp.calls.store(0, Ordering::SeqCst);
            decomp
                .last_out_len
                .store(0, Ordering::SeqCst);

            let (certs, key, ocsp) = build_exact_len_cert_chain_and_ocsp(target_len);
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert_with_ocsp(certs, key, ocsp)
                .unwrap();
            srv_cfg.cert_compressors = vec![comp];

            let mut profile = minimal_tls13_dfm_profile();
            profile
                .extensions
                .push(DfmExtensionTemplate::StatusRequest);
            profile
                .extensions
                .push(DfmExtensionTemplate::CompressCertificate(vec![alg]));
            let mut cli_cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cli_cfg.cert_decompressors = vec![decomp];
            cli_cfg.dfm_profile = Some(Arc::new(profile));

            let mut client = ClientConnection::new(
                Arc::new(cli_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            complete_handshake(&mut client, &mut server).unwrap();
            assert_bidirectional_app_data(&mut client, &mut server);
            assert_eq!(comp.calls.load(Ordering::SeqCst), 1);
            assert_eq!(decomp.calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                decomp
                    .last_out_len
                    .load(Ordering::SeqCst),
                target_len
            );
        }

        // Non-DFM connection (`dfm_profile: None`) MUST keep upstream 64 KiB cap.
        {
            LARGE_BROTLI_DECOMP
                .calls
                .store(0, Ordering::SeqCst);
            let (certs, key, ocsp) = build_exact_len_cert_chain_and_ocsp(64 * 1024 + 1);
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert_with_ocsp(certs, key, ocsp)
                .unwrap();
            srv_cfg.cert_compressors = vec![&LARGE_BROTLI_COMP];

            let mut non_dfm_cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            non_dfm_cfg.cert_decompressors = vec![&LARGE_BROTLI_DECOMP];
            assert!(non_dfm_cfg.dfm_profile.is_none());

            let mut client = ClientConnection::new(
                Arc::new(non_dfm_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            assert_eq!(
                complete_handshake(&mut client, &mut server),
                Err(Error::InvalidMessage(
                    crate::InvalidMessage::MessageTooLarge
                ))
            );
            assert_eq!(
                LARGE_BROTLI_DECOMP
                    .calls
                    .load(Ordering::SeqCst),
                0,
                "non-DFM must reject >64 KiB before calling decompressor"
            );
        }

        // DFM connection MUST fail closed on 100 KiB + 1 B (102_401 B, C-07) before decompression.
        {
            LARGE_BROTLI_DECOMP
                .calls
                .store(0, Ordering::SeqCst);
            let (certs, key, ocsp) = build_exact_len_cert_chain_and_ocsp(100 * 1024 + 1);
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert_with_ocsp(certs, key, ocsp)
                .unwrap();
            srv_cfg.cert_compressors = vec![&LARGE_BROTLI_COMP];

            let mut profile = minimal_tls13_dfm_profile();
            profile
                .extensions
                .push(DfmExtensionTemplate::StatusRequest);
            profile
                .extensions
                .push(DfmExtensionTemplate::CompressCertificate(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ]));
            let mut cli_cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cli_cfg.cert_decompressors = vec![&LARGE_BROTLI_DECOMP];
            cli_cfg.dfm_profile = Some(Arc::new(profile));

            let mut client = ClientConnection::new(
                Arc::new(cli_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            assert_eq!(
                complete_handshake(&mut client, &mut server),
                Err(Error::InvalidMessage(
                    crate::InvalidMessage::MessageTooLarge
                ))
            );
            assert_eq!(
                LARGE_BROTLI_DECOMP
                    .calls
                    .load(Ordering::SeqCst),
                0,
                "DFM must reject >100 KiB before allocating/calling decompressor"
            );
        }
    }

    #[test]
    fn l2_cert_compression_transcript_proof_and_fail_closed_negatives() {
        #[derive(Debug)]
        struct TestZlibDecomp;
        impl crate::compress::CertDecompressor for TestZlibDecomp {
            fn decompress(
                &self,
                input: &[u8],
                output: &mut [u8],
            ) -> Result<(), crate::compress::DecompressionFailed> {
                #[cfg(feature = "zlib")]
                return crate::compress::ZLIB_DECOMPRESSOR.decompress(input, output);
                #[cfg(not(feature = "zlib"))]
                return rfc1950_zlib_decode_stored(input, output);
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                CertificateCompressionAlgorithm::Zlib
            }
        }
        #[derive(Debug)]
        struct TestBrotliDecomp;
        impl crate::compress::CertDecompressor for TestBrotliDecomp {
            fn decompress(
                &self,
                input: &[u8],
                output: &mut [u8],
            ) -> Result<(), crate::compress::DecompressionFailed> {
                #[cfg(feature = "brotli")]
                return crate::compress::BROTLI_DECOMPRESSOR.decompress(input, output);
                #[cfg(not(feature = "brotli"))]
                return rfc7932_brotli_decode_uncompressed(input, output);
            }
            fn algorithm(&self) -> CertificateCompressionAlgorithm {
                CertificateCompressionAlgorithm::Brotli
            }
        }
        static TEST_ZLIB_DECOMP: TestZlibDecomp = TestZlibDecomp;
        static TEST_BROTLI_DECOMP: TestBrotliDecomp = TestBrotliDecomp;

        let compress_zlib = |data: &[u8]| -> Vec<u8> {
            #[cfg(feature = "zlib")]
            {
                crate::compress::ZLIB_COMPRESSOR
                    .compress(
                        data.to_vec(),
                        crate::compress::CompressionLevel::Interactive,
                    )
                    .unwrap()
            }
            #[cfg(not(feature = "zlib"))]
            {
                rfc1950_zlib_encode_stored(data)
            }
        };

        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let plain_cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let compressed_valid = compress_zlib(&plain_cert_payload);

        let make_client =
            |offered_algs: Vec<CertificateCompressionAlgorithm>,
             decompressors: Vec<&'static dyn crate::compress::CertDecompressor>| {
                let key_log = Arc::new(CaptureKeyLog::default());
                let mut profile = minimal_tls13_dfm_profile();
                profile
                    .extensions
                    .push(DfmExtensionTemplate::CompressCertificate(offered_algs));
                let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_root_certificates(ecdsa_p256_roots())
                    .with_no_client_auth();
                cfg.key_log = key_log.clone();
                cfg.cert_decompressors = decompressors;
                cfg.dfm_profile = Some(Arc::new(profile));
                let client = ClientConnection::new(
                    Arc::new(cfg),
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap();
                (client, key_log)
            };

        // 1. Positive control: CompressedCertificate transcript hashes the compressed wire message.
        {
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Zlib],
                vec![&TEST_ZLIB_DECOMP],
            );
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid.clone(),
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            )
            .expect("compressed transcript flight must succeed through Finished");
        }

        // 2. Transcript proof: signing CertificateVerify over UNCOMPRESSED Certificate
        //    transcript MUST fail signature verification.
        {
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Zlib],
                vec![&TEST_ZLIB_DECOMP],
            );
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid.clone(),
                    sign_uncompressed_transcript: true,
                    tamper_cv_sig: false,
                },
            );
            assert!(
                matches!(
                    res,
                    Err(Error::InvalidCertificate(CertificateError::BadSignature))
                ),
                "signing over uncompressed transcript must fail with BadSignature, got {res:?}"
            );
        }

        // 3. Tampered compressed payload MUST fail decompression fail-closed.
        {
            let mut tampered = compressed_valid.clone();
            *tampered.last_mut().unwrap() ^= 0xff;
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Zlib],
                vec![&TEST_ZLIB_DECOMP],
            );
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: tampered,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidCertCompression
                ))
            );
        }

        // 4. Server returning unoffered compression algorithm (even if configured in client
        //    cert_decompressors) MUST fail closed.
        {
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Brotli],
                vec![&TEST_BROTLI_DECOMP, &TEST_ZLIB_DECOMP],
            );
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid.clone(),
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::SelectedUnofferedCertCompression
                ))
            );
        }

        // 5. Trailing dirty bytes after decompressed CertificatePayloadTls13 MUST fail closed.
        {
            let mut dirty_plain = plain_cert_payload.clone();
            dirty_plain.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            let dirty_compressed = compress_zlib(&dirty_plain);
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Zlib],
                vec![&TEST_ZLIB_DECOMP],
            );
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: dirty_plain.len() as u32,
                    compressed: dirty_compressed,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert!(
                matches!(
                    res,
                    Err(Error::InvalidMessage(crate::InvalidMessage::TrailingData(
                        _
                    )))
                ),
                "trailing dirty bytes after decompressed CertificatePayloadTls13 must fail with TrailingData, got {res:?}"
            );
        }

        // 6. Tampered CertificateVerify signature on compressed cert MUST fail closed.
        {
            let (mut client, key_log) = make_client(
                vec![CertificateCompressionAlgorithm::Zlib],
                vec![&TEST_ZLIB_DECOMP],
            );
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[],
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: true,
                },
            );
            assert!(
                matches!(
                    res,
                    Err(Error::InvalidCertificate(CertificateError::BadSignature))
                ),
                "tampered CV signature must fail closed, got {res:?}"
            );
        }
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
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut c2 =
                ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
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

            let p256_srv = CryptoProvider {
                kx_groups: vec![kx_group::SECP256R1],
                ..crate::crypto::ring::default_provider()
            };
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut server =
                ServerConnection::new(make_server_config(p256_srv, &[&version::TLS13])).unwrap();
            let ch1 = parse_raw_client_hello(
                &transfer_client_to_server(&mut client, &mut server).unwrap(),
            );
            let _ = transfer_server_to_client(&mut server, &mut client).unwrap();
            let ch2 = parse_raw_client_hello(
                &transfer_client_to_server(&mut client, &mut server).unwrap(),
            );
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
            let cfg =
                make_dfm_client_config(default_provider(), &[&version::TLS13], dup, Vec::new());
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

    #[cfg(feature = "brotli")]
    fn brotli_encode_exact_with_wbits(
        data: &[u8],
        wbits: u32,
        non_last_metablock: bool,
    ) -> Vec<u8> {
        struct BitWriter {
            buf: Vec<u8>,
            cur: u64,
            bits: u32,
        }
        impl BitWriter {
            fn new() -> Self {
                Self {
                    buf: Vec::new(),
                    cur: 0,
                    bits: 0,
                }
            }
            fn push_bits(&mut self, value: u64, count: u32) {
                self.cur |= value << self.bits;
                self.bits += count;
                while self.bits >= 8 {
                    self.buf.push((self.cur & 0xff) as u8);
                    self.cur >>= 8;
                    self.bits -= 8;
                }
            }
            fn align_byte(&mut self) {
                let rem = self.bits % 8;
                if rem != 0 {
                    self.push_bits(0, 8 - rem);
                }
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.buf.push((self.cur & 0xff) as u8);
                }
                self.buf
            }
        }

        assert!(
            !data.is_empty(),
            "test brotli encoder requires non-empty payload"
        );
        let mut bw = BitWriter::new();
        // RFC 7932 §9.1 WBITS encoding (LSB-first):
        // wbits == 16 -> bit 0
        // wbits in 18..=24 -> bit 1, then 3 bits (wbits - 17)
        if wbits == 16 {
            bw.push_bits(0, 1);
        } else {
            assert!((18..=24).contains(&wbits));
            bw.push_bits(1, 1);
            bw.push_bits(u64::from(wbits - 17), 3);
        }

        if non_last_metablock {
            assert!(
                data.len() >= 2,
                "non-last metablock fixture needs at least 2 bytes"
            );
            let (head, tail) = data.split_at(data.len() - 1);
            for chunk in head.chunks(65_536) {
                let mlen = chunk.len() as u64;
                bw.push_bits(0, 1); // ISLAST = 0 (forces full 1<<wbits ringbuffer)
                bw.push_bits(0, 2); // MNIBBLES = 4
                bw.push_bits(mlen - 1, 16);
                bw.push_bits(1, 1); // ISUNCOMPRESSED = 1
                bw.align_byte();
                bw.buf.extend_from_slice(chunk);
            }
            // Second non-empty block carrying the exact final byte before empty ISLAST
            // so brotli-decompressor cannot fold the first block into ISLAST.
            bw.push_bits(0, 1);
            bw.push_bits(0, 2);
            bw.push_bits(0, 16); // len 1
            bw.push_bits(1, 1);
            bw.align_byte();
            bw.buf.push(tail[0]);
        } else {
            for chunk in data.chunks(65_536) {
                let mlen = chunk.len() as u64;
                bw.push_bits(0, 1);
                bw.push_bits(0, 2);
                bw.push_bits(mlen - 1, 16);
                bw.push_bits(1, 1);
                bw.align_byte();
                bw.buf.extend_from_slice(chunk);
            }
        }
        bw.push_bits(1, 1); // ISLAST = 1
        bw.push_bits(1, 1); // ISLASTEMPTY = 1
        bw.finish()
    }

    #[cfg(feature = "zlib")]
    #[test]
    fn l2_builtin_zlib_rejects_trailing_compressed_bytes_and_keeps_100kib() {
        let mut profile = chrome_159_synthetic_profile();
        for ext in &mut profile.extensions {
            if let DfmExtensionTemplate::CompressCertificate(algs) = ext {
                *algs = vec![CertificateCompressionAlgorithm::Zlib];
            }
        }

        let make_default_dfm_client = |profile: DfmProfile| {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(crate::DEFAULT_VERSIONS)
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            // Keep production default_cert_decompressors() untouched.
            cfg.key_log = key_log.clone();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            cfg.dfm_profile = Some(Arc::new(profile));
            let client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            (client, key_log)
        };

        let alpn_h2 = encode_selected_alpn_ext_body(b"h2");
        let ee_exts: &[(u16, &[u8])] = &[(16, &alpn_h2), (17613, &[])];
        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let plain_cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let compressed_valid = crate::compress::ZLIB_COMPRESSOR
            .compress(
                plain_cert_payload.clone(),
                crate::compress::CompressionLevel::Interactive,
            )
            .unwrap();

        // 1. Valid control through production default_cert_decompressors() succeeds.
        {
            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid.clone(),
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            )
            .expect("valid builtin zlib compressed cert must succeed");
        }

        // 2. Trailing 4 bytes after zlib stream end MUST fail closed.
        {
            let mut trailing = compressed_valid;
            trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Zlib,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: trailing,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidCertCompression
                )),
                "builtin zlib must reject trailing bytes after stream end, got {res:?}"
            );
        }

        // 3. Exact 100 KiB (102_400 B) certificate chain via production default_cert_decompressors().
        {
            let (certs_100k, key_100k, ocsp_100k) = build_exact_len_cert_chain_and_ocsp(100 * 1024);
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert_with_ocsp(certs_100k, key_100k, ocsp_100k)
                .unwrap();
            srv_cfg.cert_compressors = vec![crate::compress::ZLIB_COMPRESSOR];

            let (mut client, _key_log) = make_default_dfm_client(profile);
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            complete_handshake(&mut client, &mut server)
                .expect("100 KiB builtin zlib certificate chain must succeed under DFM");
            assert_bidirectional_app_data(&mut client, &mut server);
        }
    }

    #[cfg(feature = "brotli")]
    #[test]
    fn l2_builtin_brotli_rejects_trailing_compressed_bytes_and_keeps_100kib() {
        let profile = chrome_159_synthetic_profile();

        let make_default_dfm_client = |profile: DfmProfile| {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(crate::DEFAULT_VERSIONS)
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            // Keep production default_cert_decompressors() untouched.
            cfg.key_log = key_log.clone();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            cfg.dfm_profile = Some(Arc::new(profile));
            let client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            (client, key_log)
        };

        let alpn_h2 = encode_selected_alpn_ext_body(b"h2");
        let ee_exts: &[(u16, &[u8])] = &[(16, &alpn_h2), (17613, &[])];
        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let plain_cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let compressed_valid = crate::compress::BROTLI_COMPRESSOR
            .compress(
                plain_cert_payload.clone(),
                crate::compress::CompressionLevel::Interactive,
            )
            .unwrap();

        // 1. Valid control through production default_cert_decompressors() succeeds.
        {
            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Brotli,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: compressed_valid.clone(),
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            )
            .expect("valid builtin brotli compressed cert must succeed");
        }

        // 2. Trailing 4 bytes after Brotli stream end MUST fail closed.
        {
            let mut trailing = compressed_valid;
            trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Brotli,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: trailing,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidCertCompression
                )),
                "builtin brotli must reject trailing bytes after stream end, got {res:?}"
            );
        }

        // 3. Exact 100 KiB (102_400 B) certificate chain via production default_cert_decompressors().
        {
            let (certs_100k, key_100k, ocsp_100k) = build_exact_len_cert_chain_and_ocsp(100 * 1024);
            let mut srv_cfg = ServerConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert_with_ocsp(certs_100k, key_100k, ocsp_100k)
                .unwrap();
            srv_cfg.cert_compressors = vec![crate::compress::BROTLI_COMPRESSOR];

            let (mut client, _key_log) = make_default_dfm_client(profile);
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            complete_handshake(&mut client, &mut server)
                .expect("100 KiB builtin brotli certificate chain must succeed under DFM");
            assert_bidirectional_app_data(&mut client, &mut server);
        }
    }

    #[cfg(feature = "brotli")]
    #[test]
    fn l2_builtin_brotli_enforces_512kib_working_memory_budget() {
        let profile = chrome_159_synthetic_profile();

        let make_default_dfm_client = |profile: DfmProfile| {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(crate::DEFAULT_VERSIONS)
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            // Keep production default_cert_decompressors() untouched.
            cfg.key_log = key_log.clone();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            cfg.dfm_profile = Some(Arc::new(profile));
            let client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            (client, key_log)
        };

        let alpn_h2 = encode_selected_alpn_ext_body(b"h2");
        let ee_exts: &[(u16, &[u8])] = &[(16, &alpn_h2), (17613, &[])];
        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let plain_cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();

        // 1. Valid working-memory contrast: non-last metablock WBITS=18 (~256 KiB <= 512 KiB) succeeds.
        {
            let w18 = brotli_encode_exact_with_wbits(&plain_cert_payload, 18, true);
            let mut out = vec![0u8; plain_cert_payload.len()];
            let peak = crate::dfm::compress::decompress_brotli_bounded_with_budget(
                &w18,
                &mut out,
                crate::dfm::compress::DFM_BROTLI_MAX_WORKING_MEMORY_BYTES,
            )
            .expect("WBITS=18 fits within 512 KiB budget");
            assert_eq!(out, plain_cert_payload);
            assert!(
                ((1 << 18)..=crate::dfm::compress::DFM_BROTLI_MAX_WORKING_MEMORY_BYTES)
                    .contains(&peak),
                "expected WBITS=18 peak working memory in [256 KiB, 512 KiB], got {peak}"
            );
            let mut small_out = vec![0u8; plain_cert_payload.len()];
            assert!(
                crate::dfm::compress::decompress_brotli_bounded_with_budget(
                    &w18,
                    &mut small_out,
                    64 * 1024,
                )
                .is_err(),
                "WBITS=18 non-last metablock must be rejected under 64 KiB budget before allocation"
            );

            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Brotli,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: w18,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            )
            .expect("WBITS=18 non-last metablock fits within 512 KiB working memory budget");
        }

        // 2. Working-memory cap enforcement: non-last metablock WBITS=19 (>512 KiB) and
        //    WBITS=20 (>=1 MiB) MUST fail closed before exceeding 512 KiB budget.
        for wbits in [19u32, 20u32] {
            let over_budget = brotli_encode_exact_with_wbits(&plain_cert_payload, wbits, true);
            let (mut client, key_log) = make_default_dfm_client(profile.clone());
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Brotli,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: over_budget,
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidCertCompression
                )),
                "builtin brotli WBITS={wbits} non-last metablock must fail 512 KiB working memory cap, got {res:?}"
            );
        }

        // 3. Large-window Brotli header (RFC 7932 §9.1 0x11) MUST fail closed before allocation.
        {
            let (mut client, key_log) = make_default_dfm_client(profile);
            let res = drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                ee_exts,
                SyntheticCertFlight::Compressed {
                    alg: CertificateCompressionAlgorithm::Brotli,
                    uncompressed_len: plain_cert_payload.len() as u32,
                    compressed: vec![0x11, 0x00, 0x03],
                    sign_uncompressed_transcript: false,
                    tamper_cv_sig: false,
                },
            );
            assert_eq!(
                res,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidCertCompression
                )),
                "large-window brotli header 0x11 must fail closed, got {res:?}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // RFC 8449 RecordSizeLimit (ext 28) Tests (#16A)
    // ------------------------------------------------------------------------

    fn parse_raw_tls_records(wire: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < wire.len() {
            assert!(
                pos + 5 <= wire.len(),
                "truncated TLS record header at offset {pos}"
            );
            let typ = wire[pos];
            let ver = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]);
            let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert!(
                pos + 5 + len <= wire.len(),
                "truncated TLS record body at offset {pos} (len={len})"
            );
            out.push((typ, ver, wire[pos + 5..pos + 5 + len].to_vec()));
            pos += 5 + len;
        }
        out
    }

    fn tls13_aes128_gcm_key_iv(
        secret: &[u8],
    ) -> (ring::aead::LessSafeKey, crate::crypto::cipher::Iv) {
        let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let okm = crate::crypto::tls13::OkmBlock::new(secret);
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&okm);
        let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref());
        let aead_key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, key.as_ref()).unwrap(),
        );
        (aead_key, iv)
    }

    /// Decrypts a single TLS 1.3 AES-128-GCM ciphertext payload and returns the raw
    /// `TLSInnerPlaintext` BEFORE unpadding (content || ContentType || padding).
    fn tls13_decrypt_raw_inner(secret: &[u8], seq: u64, ciphertext: &[u8]) -> Vec<u8> {
        let (aead_key, iv) = tls13_aes128_gcm_key_iv(secret);
        let nonce =
            ring::aead::Nonce::assume_unique_for_key(crate::crypto::cipher::Nonce::new(&iv, seq).0);
        let aad = ring::aead::Aad::from(crate::crypto::cipher::make_tls13_aad(ciphertext.len()));
        let mut buf = ciphertext.to_vec();
        let plain = aead_key
            .open_in_place(nonce, aad, &mut buf)
            .expect("TLS 1.3 AEAD open must succeed");
        plain.to_vec()
    }

    /// Encrypts a synthetic TLS 1.3 AES-128-GCM record with explicit trailing zero padding
    /// and returns complete wire record bytes (`5B header + ciphertext + 16B tag`).
    fn tls13_encrypt_record_with_padding(
        secret: &[u8],
        seq: u64,
        inner_typ: u8,
        content: &[u8],
        zero_padding_len: usize,
    ) -> Vec<u8> {
        let (aead_key, iv) = tls13_aes128_gcm_key_iv(secret);
        let mut buf = Vec::with_capacity(content.len() + 1 + zero_padding_len + 16);
        buf.extend_from_slice(content);
        buf.push(inner_typ);
        buf.resize(content.len() + 1 + zero_padding_len, 0u8);
        let total_ct_len = buf.len() + 16;
        let nonce =
            ring::aead::Nonce::assume_unique_for_key(crate::crypto::cipher::Nonce::new(&iv, seq).0);
        let aad = ring::aead::Aad::from(crate::crypto::cipher::make_tls13_aad(total_ct_len));
        aead_key
            .seal_in_place_append_tag(nonce, aad, &mut buf)
            .expect("TLS 1.3 AEAD seal must succeed");
        let mut rec = Vec::with_capacity(5 + buf.len());
        rec.push(0x17);
        ProtocolVersion::TLSv1_2.encode(&mut rec);
        (buf.len() as u16).encode(&mut rec);
        rec.extend_from_slice(&buf);
        rec
    }

    fn extract_plaintext_fatal_alert(wire: &[u8]) -> Option<crate::AlertDescription> {
        for (typ, _ver, payload) in parse_raw_tls_records(wire) {
            if typ == 0x15 && payload.len() == 2 && payload[0] == 2 {
                return Some(crate::AlertDescription::from(payload[1]));
            }
        }
        None
    }

    fn extract_tls13_fatal_alert(
        wire: &[u8],
        secret: &[u8],
        start_seq: u64,
    ) -> Option<crate::AlertDescription> {
        let mut seq = start_seq;
        for (typ, _ver, payload) in parse_raw_tls_records(wire) {
            if typ == 0x15 && payload.len() == 2 && payload[0] == 2 {
                return Some(crate::AlertDescription::from(payload[1]));
            }
            if typ == 0x17 {
                let mut inner = tls13_decrypt_raw_inner(secret, seq, &payload);
                seq += 1;
                while inner.last() == Some(&0) {
                    inner.pop();
                }
                if let Some(inner_typ) = inner.pop() {
                    if inner_typ == 0x15 && inner.len() == 2 && inner[0] == 2 {
                        return Some(crate::AlertDescription::from(inner[1]));
                    }
                }
            }
        }
        None
    }

    fn minimal_tls12_dfm_profile() -> DfmProfile {
        DfmProfile {
            session_id_mode: DfmSessionIdMode::Empty,
            cipher_suites: vec![DfmCipherSuiteEntry::Suite(
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            )],
            extensions: vec![
                DfmExtensionTemplate::ServerName,
                DfmExtensionTemplate::ExtendedMasterSecret,
                DfmExtensionTemplate::RenegotiationInfo,
                DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                    NamedGroup::X25519,
                )]),
                DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
                DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                )]),
            ],
        }
    }

    type SyntheticTls12ServerFlight = (
        Box<dyn crate::crypto::cipher::MessageDecrypter>,
        Box<dyn crate::crypto::cipher::MessageEncrypter>,
        Vec<u8>,
    );

    /// Drives a full synthetic TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256 handshake with
    /// custom `ServerHello` extensions and returns the server's `(decrypter, encrypter)`
    /// pair plus the client's raw wire flight emitted between `ServerHelloDone` and
    /// handshake completion so callers can assert exact wire record sizes and test
    /// inbound server records.
    fn drive_synthetic_tls12_handshake(
        client: &mut ClientConnection,
        sh_exts_raw: &[(u16, &[u8])],
    ) -> Result<SyntheticTls12ServerFlight, Error> {
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let mut ch_hs = Vec::new();
        for (typ, _, body) in parse_raw_tls_records(&ch_wire) {
            assert_eq!(typ, 0x16);
            ch_hs.extend_from_slice(&body);
        }

        let server_random = [0x44u8; 32];
        let mut exts = Vec::new();
        // Always echo ExtendedMasterSecret and RenegotiationInfo when client offered them.
        if ch
            .ext(u16::from(ExtensionType::ExtendedMasterSecret))
            .is_some()
        {
            u16::from(ExtensionType::ExtendedMasterSecret).encode(&mut exts);
            0u16.encode(&mut exts);
        }
        if ch
            .ext(u16::from(ExtensionType::RenegotiationInfo))
            .is_some()
        {
            u16::from(ExtensionType::RenegotiationInfo).encode(&mut exts);
            1u16.encode(&mut exts);
            0u8.encode(&mut exts);
        }
        for (ext_id, body) in sh_exts_raw {
            ext_id.encode(&mut exts);
            (body.len() as u16).encode(&mut exts);
            exts.extend_from_slice(body);
        }

        let mut sh_body = Vec::new();
        ProtocolVersion::TLSv1_2.encode(&mut sh_body);
        sh_body.extend_from_slice(&server_random);
        0u8.encode(&mut sh_body); // empty session_id
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.encode(&mut sh_body);
        0u8.encode(&mut sh_body); // Compression::Null
        (exts.len() as u16).encode(&mut sh_body);
        sh_body.extend_from_slice(&exts);
        let sh_hs = wrap_hs_msg(0x02, &sh_body);

        let send_plain_hs = |client: &mut ClientConnection, hs: &[u8]| -> Result<(), Error> {
            let mut rec = Vec::with_capacity(5 + hs.len());
            rec.push(0x16);
            ProtocolVersion::TLSv1_2.encode(&mut rec);
            (hs.len() as u16).encode(&mut rec);
            rec.extend_from_slice(hs);
            client
                .read_tls(&mut rec.as_slice())
                .unwrap();
            client.process_new_packets()?;
            Ok(())
        };

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_hs);
        transcript.extend_from_slice(&sh_hs);
        send_plain_hs(client, &sh_hs)?;

        // Certificate
        let (certs, key_der) = ecdsa_p256_server_cert_and_key();
        let cert_chain = CertificateChain(certs);
        let mut cert_body = Vec::new();
        cert_chain.encode(&mut cert_body);
        let cert_hs = wrap_hs_msg(0x0b, &cert_body);
        transcript.extend_from_slice(&cert_hs);
        send_plain_hs(client, &cert_hs)?;

        // ServerKeyExchange (X25519 signed with ECDSA P-256)
        let server_kx = crate::crypto::ring::kx_group::X25519
            .start()
            .unwrap();
        let server_pub = server_kx.pub_key().to_vec();
        let params = ServerEcdhParams::new(&*server_kx);
        let mut params_bytes = Vec::new();
        params.encode(&mut params_bytes);

        let mut sig_input = Vec::new();
        sig_input.extend_from_slice(&ch.random);
        sig_input.extend_from_slice(&server_random);
        sig_input.extend_from_slice(&params_bytes);
        let signing_key = default_provider()
            .key_provider
            .load_private_key(key_der)
            .unwrap();
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let sig = signer.sign(&sig_input).unwrap();
        let ske = ServerKeyExchangePayload::Known(ServerKeyExchange {
            params: ServerKeyExchangeParams::Ecdh(params),
            dss: DigitallySignedStruct::new(SignatureScheme::ECDSA_NISTP256_SHA256, sig),
        });
        let mut ske_body = Vec::new();
        ske.encode(&mut ske_body);
        let ske_hs = wrap_hs_msg(0x0c, &ske_body);
        transcript.extend_from_slice(&ske_hs);
        send_plain_hs(client, &ske_hs)?;

        // ServerHelloDone
        let shd_hs = wrap_hs_msg(0x0e, &[]);
        transcript.extend_from_slice(&shd_hs);
        send_plain_hs(client, &shd_hs)?;

        // Collect client flight: ClientKeyExchange (plaintext HS) + CCS + Finished (encrypted HS).
        let mut client_flight = Vec::new();
        client
            .write_tls(&mut client_flight)
            .unwrap();
        let client_recs = parse_raw_tls_records(&client_flight);

        let mut cke_hs = Vec::new();
        let mut seen_ccs = false;
        let mut client_fin_ct: Option<Vec<u8>> = None;
        for (typ, _ver, body) in &client_recs {
            if !seen_ccs {
                if *typ == 0x16 {
                    cke_hs.extend_from_slice(body);
                } else if *typ == 0x14 {
                    seen_ccs = true;
                }
            } else if *typ == 0x16 {
                client_fin_ct = Some(body.clone());
            }
        }
        assert!(seen_ccs, "TLS 1.2 client must emit ChangeCipherSpec");
        assert_eq!(cke_hs[0], 0x10, "expected ClientKeyExchange");
        let cke_len =
            ((cke_hs[1] as usize) << 16) | ((cke_hs[2] as usize) << 8) | (cke_hs[3] as usize);
        let cke_body = &cke_hs[4..4 + cke_len];
        let pub_len = cke_body[0] as usize;
        let client_pub = &cke_body[1..1 + pub_len];
        transcript.extend_from_slice(&cke_hs);

        let crate::SupportedCipherSuite::Tls12(suite) =
            crate::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        else {
            unreachable!("expected TLS 1.2 suite");
        };
        let ems_seed = ch
            .ext(u16::from(ExtensionType::ExtendedMasterSecret))
            .map(|_| {
                suite
                    .common
                    .hash_provider
                    .hash(&transcript)
            });
        let randoms = crate::conn::ConnectionRandoms {
            client: ch.random,
            server: server_random,
        };
        let secrets = crate::tls12::ConnectionSecrets::from_key_exchange(
            server_kx, client_pub, ems_seed, randoms, suite,
        )
        .expect("TLS 1.2 ConnectionSecrets must succeed");
        let (mut srv_dec, mut srv_enc) = secrets.make_cipher_pair(crate::Side::Server);

        // Decrypt client Finished (seq 0) and include in transcript.
        let mut fin_ct = client_fin_ct.expect("client must send encrypted Finished");
        let fin_plain = srv_dec
            .decrypt(
                crate::crypto::cipher::InboundOpaqueMessage::new(
                    crate::ContentType::Handshake,
                    ProtocolVersion::TLSv1_2,
                    &mut fin_ct,
                ),
                0,
            )
            .expect("decrypt client TLS 1.2 Finished");
        let expected_cfin = secrets.client_verify_data(
            &suite
                .common
                .hash_provider
                .hash(&transcript),
        );
        assert_eq!(
            fin_plain.payload,
            wrap_hs_msg(0x14, &expected_cfin).as_slice()
        );
        transcript.extend_from_slice(fin_plain.payload);

        // Send server CCS + encrypted Finished (seq 0).
        let ccs_rec = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
        client
            .read_tls(&mut ccs_rec.as_slice())
            .unwrap();
        client.process_new_packets()?;

        let sfin_verify = secrets.server_verify_data(
            &suite
                .common
                .hash_provider
                .hash(&transcript),
        );
        let sfin_hs = wrap_hs_msg(0x14, &sfin_verify);
        let sfin_enc = srv_enc
            .encrypt(
                PlainMessage {
                    typ: crate::ContentType::Handshake,
                    version: ProtocolVersion::TLSv1_2,
                    payload: Payload::new(sfin_hs),
                }
                .borrow_outbound(),
                0,
            )
            .unwrap();
        client
            .read_tls(&mut sfin_enc.encode().as_slice())
            .unwrap();
        client.process_new_packets()?;

        assert!(
            !client.is_handshaking(),
            "TLS 1.2 client must complete handshake"
        );
        let _ = server_pub;
        Ok((srv_dec, srv_enc, client_flight))
    }

    #[test]
    fn rsl_profile_validation_and_client_hello_wire_emission() {
        // 1. Valid values emit ext 28 with exact 2-byte big-endian u16 in exact template position.
        for (limit, expected_bytes) in [
            (64u16, [0x00u8, 0x40]),
            (512, [0x02, 0x00]),
            (4096, [0x10, 0x00]),
            (16384, [0x40, 0x00]),
            (16385, [0x40, 0x01]),
        ] {
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .insert(2, DfmExtensionTemplate::RecordSizeLimit(limit));
            let cfg =
                make_dfm_client_config(default_provider(), crate::DEFAULT_VERSIONS, p, Vec::new());
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            assert_eq!(ch.extension_types()[2], 28);
            assert_eq!(ch.ext(28), Some(expected_bytes.as_slice()));
        }

        // 2. Dual-version (TLS 1.3 + TLS 1.2) profile accepts 16385 per RFC 8449 §4 (Firefox behavior).
        {
            let mut p = chrome_159_synthetic_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
            let cfg = make_dfm_client_config(
                default_provider(),
                crate::DEFAULT_VERSIONS,
                p,
                vec![b"h2".to_vec()],
            );
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            assert_eq!(ch.ext(28), Some(&[0x40u8, 0x01][..]));
        }

        // 3. Pure TLS 1.2 profile accepts 64..=16384 and rejects 16385 (> 2^14).
        {
            let mut p_ok = minimal_tls12_dfm_profile();
            p_ok.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16384));
            let cfg_ok =
                make_dfm_client_config(default_provider(), &[&version::TLS12], p_ok, Vec::new());
            let mut c =
                ClientConnection::new(cfg_ok, ServerName::try_from("localhost").unwrap()).unwrap();
            let mut ch_wire = Vec::new();
            c.write_tls(&mut ch_wire).unwrap();
            assert_eq!(
                parse_raw_client_hello(&ch_wire).ext(28),
                Some(&[0x40u8, 0x00][..])
            );

            let mut p_bad = minimal_tls12_dfm_profile();
            p_bad
                .extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
            let cfg_bad =
                make_dfm_client_config(default_provider(), &[&version::TLS12], p_bad, Vec::new());
            assert_eq!(
                ClientConnection::new(cfg_bad, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::InvalidProfile(
                    "record_size_limit exceeds protocol version maximum"
                )))
            );
        }

        // 4. Values < 64 (0, 63) and > 16385 (16386, 20000) fail before sending bytes.
        for bad_small in [0u16, 1, 63] {
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(bad_small));
            let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
            assert_eq!(
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::InvalidProfile(
                    "record_size_limit < 64"
                )))
            );
        }
        for bad_large in [16386u16, 20000, u16::MAX] {
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(bad_large));
            let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
            assert_eq!(
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::InvalidProfile(
                    "record_size_limit exceeds protocol version maximum"
                )))
            );
        }

        // 5. Duplicate RecordSizeLimit and Raw passthrough for ext 28 / deferred ext 34 rejected.
        {
            let mut p_dup = minimal_tls13_dfm_profile();
            p_dup
                .extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(512));
            p_dup
                .extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(4096));
            let cfg =
                make_dfm_client_config(default_provider(), &[&version::TLS13], p_dup, Vec::new());
            assert_eq!(
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::DuplicateExtension(28)))
            );
        }
        for forbidden_raw in [28u16, 34u16] {
            let mut p_raw = minimal_tls13_dfm_profile();
            p_raw
                .extensions
                .push(DfmExtensionTemplate::Raw(DfmRawExtension {
                    typ: forbidden_raw,
                    payload: vec![0x00, 0x40],
                }));
            let cfg =
                make_dfm_client_config(default_provider(), &[&version::TLS13], p_raw, Vec::new());
            assert_eq!(
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
                Some(Error::Dfm(DfmError::RawExtensionDisallowed {
                    typ: forbidden_raw
                }))
            );
        }
    }

    #[test]
    fn rsl_tls13_negotiation_wire_fragmentation_and_client_handshake_flight() {
        // 1. Negotiate 64 / 512 / 4096 / 16385 / 20000 (clamped to 16385) and verify wire-level
        //    ciphertext length, pre-unpadding TLSInnerPlaintext length, and exact content length!
        for (peer_limit, expected_effective) in [
            (64u16, 64usize),
            (512, 512),
            (4096, 4096),
            (16385, 16385),
            (20000, 16385),
        ] {
            let expected_max_content = expected_effective - 1;
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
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
            let peer_body = peer_limit.to_be_bytes();
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[(28, &peer_body[..])],
                SyntheticCertFlight::Plain,
            )
            .expect("TLS 1.3 RSL handshake must succeed");

            // Drain client Finished flight first and check handshake record size too.
            let mut fin_wire = Vec::new();
            client.write_tls(&mut fin_wire).unwrap();
            let client_hs_secret = key_log
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .expect("client HS secret logged");
            let mut hs_seq = 0u64;
            for (typ, _ver, payload) in parse_raw_tls_records(&fin_wire) {
                if typ == 0x17 {
                    assert!(payload.len() <= expected_effective + 16);
                    let inner = tls13_decrypt_raw_inner(&client_hs_secret, hs_seq, &payload);
                    hs_seq += 1;
                    assert!(
                        inner.len() <= expected_effective,
                        "client HS inner plaintext {} > {expected_effective}",
                        inner.len()
                    );
                }
            }
            assert!(hs_seq >= 1, "client must have emitted encrypted Finished");

            // Send multi-record application payload so we hit the exact full-fragment boundary.
            let payload_len = (expected_max_content * 2) + 17;
            let app_payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i * 31 + 7) & 0xff) as u8)
                .collect();
            let mut app_wire = Vec::new();
            let mut written = 0usize;
            while written < app_payload.len() {
                let n = Write::write(&mut client.writer(), &app_payload[written..]).unwrap();
                assert!(n > 0);
                written += n;
                client.write_tls(&mut app_wire).unwrap();
            }

            let client_app_secret = key_log
                .client_app_secret
                .lock()
                .unwrap()
                .clone()
                .expect("client app secret logged");
            let app_recs = parse_raw_tls_records(&app_wire);
            assert!(
                app_recs.len() >= 3,
                "expected >= 3 records for peer_limit={peer_limit}, got {}",
                app_recs.len()
            );

            let mut reassembled = Vec::new();
            let mut max_observed_content = 0usize;
            let mut max_observed_inner = 0usize;

            for (app_seq, (typ, _ver, ct)) in app_recs.into_iter().enumerate() {
                assert_eq!(typ, 0x17);
                assert!(
                    ct.len() <= expected_effective + 16,
                    "peer_limit={peer_limit}: wire ciphertext len {} > {}",
                    ct.len(),
                    expected_effective + 16
                );
                let inner = tls13_decrypt_raw_inner(&client_app_secret, app_seq as u64, &ct);
                assert!(
                    inner.len() <= expected_effective,
                    "peer_limit={peer_limit}: TLSInnerPlaintext len {} > {expected_effective}",
                    inner.len()
                );
                assert_eq!(
                    *inner.last().unwrap(),
                    0x17,
                    "inner ContentType must be ApplicationData"
                );
                let content = &inner[..inner.len() - 1];
                assert!(
                    content.len() <= expected_max_content,
                    "peer_limit={peer_limit}: content len {} > {expected_max_content}",
                    content.len()
                );
                max_observed_inner = max_observed_inner.max(inner.len());
                max_observed_content = max_observed_content.max(content.len());
                reassembled.extend_from_slice(content);
            }

            // Prove exact arithmetic (not off by 1, not over-subtracting header/tag):
            assert_eq!(
                max_observed_content, expected_max_content,
                "peer_limit={peer_limit}: full fragment must hit exact {expected_max_content} B content"
            );
            assert_eq!(
                max_observed_inner, expected_effective,
                "peer_limit={peer_limit}: full fragment must hit exact {expected_effective} B TLSInnerPlaintext"
            );
            assert_eq!(reassembled, app_payload);
        }

        // 2. Verify timing: immediately after TLS 1.3 EE (L=64), a multi-record client
        //    Certificate + CertificateVerify + Finished handshake flight strictly obeys <= 63 B content!
        {
            let key_log = Arc::new(CaptureKeyLog::default());
            let (client_certs, client_key) = ecdsa_p256_server_cert_and_key();
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_client_auth_cert(client_certs, client_key)
                .unwrap();
            cfg.key_log = key_log.clone();
            cfg.dfm_profile = Some(Arc::new(p));

            let mut client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            let mut ch_hs = Vec::new();
            for (typ, _, body) in parse_raw_tls_records(&ch_wire) {
                assert_eq!(typ, 0x16);
                ch_hs.extend_from_slice(&body);
            }

            let sh = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ServerHello(ServerHelloPayload {
                        random: Random([0x51; 32]),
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
                            ..ServerExtensions::default()
                        }),
                    }),
                )),
            };
            let sh_wire = sh.into_wire_bytes();
            let sh_rec_len = u16::from_be_bytes([sh_wire[3], sh_wire[4]]) as usize;
            let sh_hs = sh_wire[5..5 + sh_rec_len].to_vec();
            client
                .read_tls(&mut sh_wire.as_slice())
                .unwrap();
            client.process_new_packets().unwrap();

            let srv_hs_secret = key_log
                .server_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap();
            let okm = crate::crypto::tls13::OkmBlock::new(&srv_hs_secret);
            let expander = suite
                .hkdf_provider
                .expander_for_okm(&okm);
            let mut srv_seq = 0u64;
            let mut send_hs = |client: &mut ClientConnection, hs: Vec<u8>| {
                let rec = tls13_encrypt_record_with_padding(&srv_hs_secret, srv_seq, 0x16, &hs, 0);
                srv_seq += 1;
                client
                    .read_tls(&mut rec.as_slice())
                    .unwrap();
                client.process_new_packets().unwrap();
            };

            let mut transcript = Vec::new();
            transcript.extend_from_slice(&ch_hs);
            transcript.extend_from_slice(&sh_hs);

            // EE echoing RecordSizeLimit(64)
            let ee_hs = encode_raw_ee_hs(&[(28, &64u16.to_be_bytes())]);
            transcript.extend_from_slice(&ee_hs);
            send_hs(&mut client, ee_hs);

            // CertificateRequest (empty context + signature_algorithms=[ECDSA_NISTP256_SHA256])
            let mut cr_body = vec![0u8]; // context len 0
            let mut cr_exts = Vec::new();
            u16::from(ExtensionType::SignatureAlgorithms).encode(&mut cr_exts);
            4u16.encode(&mut cr_exts);
            2u16.encode(&mut cr_exts);
            SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cr_exts);
            (cr_exts.len() as u16).encode(&mut cr_body);
            cr_body.extend_from_slice(&cr_exts);
            let cr_hs = wrap_hs_msg(0x0d, &cr_body);
            transcript.extend_from_slice(&cr_hs);
            send_hs(&mut client, cr_hs);

            // Server Certificate + CertificateVerify + Finished
            let (certs, key_der) = ecdsa_p256_server_cert_and_key();
            let cert_payload =
                crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None)
                    .get_encoding();
            let cert_hs = wrap_hs_msg(0x0b, &cert_payload);
            transcript.extend_from_slice(&cert_hs);
            send_hs(&mut client, cert_hs);

            let signing_key = default_provider()
                .key_provider
                .load_private_key(key_der)
                .unwrap();
            let signer = signing_key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap();
            let cv_hash = suite
                .common
                .hash_provider
                .hash(&transcript);
            let sig = signer
                .sign(crate::tls13::construct_server_verify_message(&cv_hash).as_ref())
                .unwrap();
            let mut cv_body = Vec::new();
            SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cv_body);
            (sig.len() as u16).encode(&mut cv_body);
            cv_body.extend_from_slice(&sig);
            let cv_hs = wrap_hs_msg(0x0f, &cv_body);
            transcript.extend_from_slice(&cv_hs);
            send_hs(&mut client, cv_hs);

            let fin_hash = suite
                .common
                .hash_provider
                .hash(&transcript);
            let fin_key = crate::tls13::key_schedule::hkdf_expand_label_block(
                expander.as_ref(),
                b"finished",
                &[],
            );
            let verify_data = suite
                .hkdf_provider
                .hmac_sign(&fin_key, fin_hash.as_ref());
            let fin_hs = wrap_hs_msg(0x14, verify_data.as_ref());
            send_hs(&mut client, fin_hs);

            let mut client_hs_wire = Vec::new();
            client
                .write_tls(&mut client_hs_wire)
                .unwrap();
            let client_hs_secret = key_log
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let mut cseq = 0u64;
            let mut max_hs_content = 0usize;
            for (typ, _ver, ct) in parse_raw_tls_records(&client_hs_wire) {
                if typ == 0x17 {
                    assert!(ct.len() <= 64 + 16);
                    let inner = tls13_decrypt_raw_inner(&client_hs_secret, cseq, &ct);
                    cseq += 1;
                    assert!(inner.len() <= 64);
                    assert_eq!(*inner.last().unwrap(), 0x16);
                    max_hs_content = max_hs_content.max(inner.len() - 1);
                }
            }
            assert!(
                cseq >= 5,
                "client Certificate+CV+Finished flight under L=64 must span multiple <=63B records, got {cseq}"
            );
            assert_eq!(
                max_hs_content, 63,
                "client handshake flight must hit exact 63 B content limit under L=64"
            );
        }
    }

    #[test]
    fn rsl_tls12_negotiation_wire_fragmentation() {
        for (offer_tls13_too, offered_limit, peer_limit, expected_effective) in [
            (false, 16384u16, 64u16, 64usize),
            (false, 16384, 512, 512),
            (false, 16384, 16384, 16384),
            (false, 16384, 20000, 16384),
            // Dual-version CH offering 16385, server picks TLS 1.2 and echoes 20000 -> clamped 16384.
            (true, 16385, 20000, 16384),
        ] {
            let mut p = if offer_tls13_too {
                let mut p = chrome_159_synthetic_profile();
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(offered_limit));
                p
            } else {
                let mut p = minimal_tls12_dfm_profile();
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(offered_limit));
                p
            };
            // Ensure no unexpected ALPN requirements for synthetic TLS 1.2 server.
            p.extensions
                .retain(|e| !matches!(e, DfmExtensionTemplate::Alpn));

            let versions = if offer_tls13_too {
                crate::DEFAULT_VERSIONS
            } else {
                &[&version::TLS12][..]
            };
            let cfg = make_dfm_client_config(default_provider(), versions, p, Vec::new());
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();

            let peer_body = peer_limit.to_be_bytes();
            let (mut srv_dec, _srv_enc, client_flight) =
                drive_synthetic_tls12_handshake(&mut client, &[(28, &peer_body[..])])
                    .expect("TLS 1.2 RSL handshake must succeed");

            // Check handshake flight records emitted right after ServerHello obey <= expected_effective.
            for (typ, _ver, body) in parse_raw_tls_records(&client_flight) {
                if typ == 0x16 {
                    // Plaintext CKE <= expected_effective; encrypted Finished <= expected_effective + 24.
                    assert!(body.len() <= expected_effective + 24);
                }
            }

            // Write multi-record ApplicationData and verify wire + decrypted lengths.
            let payload_len = (expected_effective * 2) + 19;
            let app_payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i * 17 + 3) & 0xff) as u8)
                .collect();
            let mut app_wire = Vec::new();
            let mut written = 0usize;
            while written < app_payload.len() {
                let n = Write::write(&mut client.writer(), &app_payload[written..]).unwrap();
                assert!(n > 0);
                written += n;
                client.write_tls(&mut app_wire).unwrap();
            }

            let recs = parse_raw_tls_records(&app_wire);
            assert!(
                recs.len() >= 3,
                "TLS 1.2 peer_limit={peer_limit}: expected >= 3 app records, got {}",
                recs.len()
            );
            let mut reassembled = Vec::new();
            let mut max_plain_len = 0usize;
            for (seq, (typ, _ver, mut ct)) in (1u64..).zip(recs) {
                assert_eq!(typ, 0x17);
                // TLS 1.2 AES-128-GCM overhead = 8B explicit nonce + 16B tag = 24B.
                assert!(
                    ct.len() <= expected_effective + 24,
                    "TLS 1.2 peer_limit={peer_limit}: ciphertext len {} > {}",
                    ct.len(),
                    expected_effective + 24
                );
                let plain = srv_dec
                    .decrypt(
                        crate::crypto::cipher::InboundOpaqueMessage::new(
                            crate::ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_2,
                            &mut ct,
                        ),
                        seq,
                    )
                    .expect("decrypt TLS 1.2 client app data");
                assert!(
                    plain.payload.len() <= expected_effective,
                    "TLS 1.2 peer_limit={peer_limit}: plaintext {} > {expected_effective}",
                    plain.payload.len()
                );
                max_plain_len = max_plain_len.max(plain.payload.len());
                reassembled.extend_from_slice(plain.payload);
            }
            assert_eq!(
                max_plain_len, expected_effective,
                "TLS 1.2 peer_limit={peer_limit}: full fragment must hit exact {expected_effective} B"
            );
            assert_eq!(reassembled, app_payload);
        }
    }

    #[test]
    fn rsl_no_server_echo_completes_with_default_limits() {
        // Real rustls::ServerConnection does not echo ext 28. Even when client offers
        // RecordSizeLimit(512), handshake MUST succeed, server records > 512 B MUST be
        // accepted (extension not negotiated), and client outbound records keep 16384 B ceiling.
        for (is_tls13, versions) in [
            (true, &[&version::TLS13][..]),
            (false, &[&version::TLS12][..]),
        ] {
            let mut p = if is_tls13 {
                minimal_tls13_dfm_profile()
            } else {
                minimal_tls12_dfm_profile()
            };
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(512));
            let client_cfg = make_dfm_client_config(default_provider(), versions, p, Vec::new());
            let mut client =
                ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut server =
                ServerConnection::new(make_server_config(default_provider(), versions)).unwrap();

            complete_handshake(&mut client, &mut server)
                .expect("handshake without server ext 28 echo must succeed");

            // Server sends 2048 B (> client's un-negotiated 512 offer) -> accepted!
            let srv_payload = vec![0xabu8; 2048];
            Write::write_all(&mut server.writer(), &srv_payload).unwrap();
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client
                .read_tls(&mut wire.as_slice())
                .unwrap();
            client
                .process_new_packets()
                .expect("un-negotiated RSL must NOT trigger record_overflow");
            let mut got = vec![0u8; srv_payload.len()];
            Read::read_exact(&mut client.reader(), &mut got).unwrap();
            assert_eq!(got, srv_payload);

            // Client sends 4096 B -> emitted as a single record (default 16384 ceiling, not 512).
            let cli_payload = vec![0xcdu8; 4096];
            Write::write_all(&mut client.writer(), &cli_payload).unwrap();
            let mut cli_wire = Vec::new();
            client.write_tls(&mut cli_wire).unwrap();
            let recs = parse_raw_tls_records(&cli_wire);
            assert_eq!(
                recs.len(),
                1,
                "without server ext 28 echo, client must keep default 16384 B fragment ceiling"
            );
        }
    }

    #[test]
    fn rsl_interacts_with_client_config_max_fragment_size_using_min() {
        // Case A: ClientConfig::max_fragment_size = Some(48) -> 43 B payload (< peer RSL 512).
        // Case B: ClientConfig::max_fragment_size = Some(200) -> 195 B payload (> peer RSL 64).
        for (cfg_mfs, peer_rsl, expected_tls13_content, expected_tls12_content) in [
            (Some(48usize), 512u16, 43usize, 43usize),
            (Some(200usize), 64u16, 63usize, 64usize),
        ] {
            // TLS 1.3
            {
                let key_log = Arc::new(CaptureKeyLog::default());
                let mut p = minimal_tls13_dfm_profile();
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(16385));
                let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_root_certificates(ecdsa_p256_roots())
                    .with_no_client_auth();
                cfg.max_fragment_size = cfg_mfs;
                cfg.key_log = key_log.clone();
                cfg.dfm_profile = Some(Arc::new(p));
                let mut client = ClientConnection::new(
                    Arc::new(cfg),
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap();
                let peer_body = peer_rsl.to_be_bytes();
                drive_synthetic_tls13_flight_to_finished(
                    &mut client,
                    &key_log,
                    &[(28, &peer_body[..])],
                    SyntheticCertFlight::Plain,
                )
                .unwrap();
                let mut drain = Vec::new();
                client.write_tls(&mut drain).unwrap();

                let data = vec![0x5au8; 250];
                Write::write_all(&mut client.writer(), &data).unwrap();
                let mut app_wire = Vec::new();
                client.write_tls(&mut app_wire).unwrap();

                let app_secret = key_log
                    .client_app_secret
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap();
                let mut max_content = 0usize;
                for (seq, (typ, _, ct)) in parse_raw_tls_records(&app_wire)
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(typ, 0x17);
                    let inner = tls13_decrypt_raw_inner(&app_secret, seq as u64, &ct);
                    let content_len = inner.len() - 1;
                    assert!(content_len <= expected_tls13_content);
                    max_content = max_content.max(content_len);
                }
                assert_eq!(max_content, expected_tls13_content);
            }

            // TLS 1.2
            {
                let mut p = minimal_tls12_dfm_profile();
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(16384));
                let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .with_root_certificates(ecdsa_p256_roots())
                    .with_no_client_auth();
                cfg.max_fragment_size = cfg_mfs;
                cfg.dfm_profile = Some(Arc::new(p));
                let mut client = ClientConnection::new(
                    Arc::new(cfg),
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap();
                let peer_body = peer_rsl.to_be_bytes();
                let (mut srv_dec, _, _) =
                    drive_synthetic_tls12_handshake(&mut client, &[(28, &peer_body[..])]).unwrap();

                let data = vec![0x5bu8; 250];
                Write::write_all(&mut client.writer(), &data).unwrap();
                let mut app_wire = Vec::new();
                client.write_tls(&mut app_wire).unwrap();

                let mut max_content = 0usize;
                for (idx, (typ, _, mut ct)) in parse_raw_tls_records(&app_wire)
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(typ, 0x17);
                    let plain = srv_dec
                        .decrypt(
                            crate::crypto::cipher::InboundOpaqueMessage::new(
                                crate::ContentType::ApplicationData,
                                ProtocolVersion::TLSv1_2,
                                &mut ct,
                            ),
                            (idx + 1) as u64,
                        )
                        .unwrap();
                    assert!(plain.payload.len() <= expected_tls12_content);
                    max_content = max_content.max(plain.payload.len());
                }
                assert_eq!(max_content, expected_tls12_content);
            }
        }
    }

    #[test]
    fn rsl_negatives_malformed_out_of_range_misplaced_unsolicited_duplicate_and_ext34() {
        let make_tls13_client = |offer_rsl: bool| {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut p = minimal_tls13_dfm_profile();
            if offer_rsl {
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(16385));
            }
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cfg.key_log = key_log.clone();
            cfg.dfm_profile = Some(Arc::new(p));
            let client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            (client, key_log)
        };

        let make_tls12_client = |offer_rsl: bool| {
            let mut p = minimal_tls12_dfm_profile();
            if offer_rsl {
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(16384));
            }
            let cfg = make_dfm_client_config(default_provider(), &[&version::TLS12], p, Vec::new());
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap()
        };

        // 1. Out-of-range (< 64: 0 and 63) -> DfmError::InvalidRecordSizeLimit + fatal illegal_parameter!
        for bad_val in [0u16, 63u16] {
            let body = bad_val.to_be_bytes();
            // TLS 1.3 EE
            let (mut c13, kl13) = make_tls13_client(true);
            let res13 = drive_synthetic_tls13_flight_to_finished(
                &mut c13,
                &kl13,
                &[(28, &body[..])],
                SyntheticCertFlight::Plain,
            );
            assert_eq!(
                res13,
                Err(Error::Dfm(DfmError::InvalidRecordSizeLimit(bad_val)))
            );
            let mut alert_wire = Vec::new();
            c13.write_tls(&mut alert_wire).unwrap();
            let cli_hs = kl13
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
                Some(crate::AlertDescription::IllegalParameter)
            );

            // TLS 1.2 SH
            let mut c12 = make_tls12_client(true);
            let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &body[..])]);
            assert_eq!(
                res12.err(),
                Some(Error::Dfm(DfmError::InvalidRecordSizeLimit(bad_val)))
            );
            let mut alert12 = Vec::new();
            c12.write_tls(&mut alert12).unwrap();
            assert_eq!(
                extract_plaintext_fatal_alert(&alert12),
                Some(crate::AlertDescription::IllegalParameter)
            );
        }

        // 2. Malformed payload length != 2 (0B, 1B, 3B) -> InvalidMessage + fatal decode_error!
        for bad_body in [&[][..], &[0x40][..], &[0x00, 0x40, 0x01][..]] {
            // TLS 1.3 EE
            let (mut c13, kl13) = make_tls13_client(true);
            let res13 = drive_synthetic_tls13_flight_to_finished(
                &mut c13,
                &kl13,
                &[(28, bad_body)],
                SyntheticCertFlight::Plain,
            );
            assert!(
                matches!(res13, Err(Error::InvalidMessage(_))),
                "TLS 1.3 EE malformed len={} must fail decode, got {res13:?}",
                bad_body.len()
            );
            let mut alert_wire = Vec::new();
            c13.write_tls(&mut alert_wire).unwrap();
            let cli_hs = kl13
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
                Some(crate::AlertDescription::DecodeError)
            );

            // TLS 1.2 SH
            let mut c12 = make_tls12_client(true);
            let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, bad_body)]);
            assert!(
                matches!(res12.err(), Some(Error::InvalidMessage(_))),
                "TLS 1.2 SH malformed len={} must fail decode",
                bad_body.len()
            );
            let mut alert12 = Vec::new();
            c12.write_tls(&mut alert12).unwrap();
            assert_eq!(
                extract_plaintext_fatal_alert(&alert12),
                Some(crate::AlertDescription::DecodeError)
            );
        }

        // 3. Duplicate ext 28 -> InvalidMessage::DuplicateExtension(28) + fatal illegal_parameter!
        {
            let b = 512u16.to_be_bytes();
            let (mut c13, kl13) = make_tls13_client(true);
            let res13 = drive_synthetic_tls13_flight_to_finished(
                &mut c13,
                &kl13,
                &[(28, &b[..]), (28, &b[..])],
                SyntheticCertFlight::Plain,
            );
            assert_eq!(
                res13,
                Err(Error::InvalidMessage(
                    crate::InvalidMessage::DuplicateExtension(28)
                ))
            );
            let mut alert_wire = Vec::new();
            c13.write_tls(&mut alert_wire).unwrap();
            let cli_hs = kl13
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
                Some(crate::AlertDescription::IllegalParameter)
            );

            let mut c12 = make_tls12_client(true);
            let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &b[..]), (28, &b[..])]);
            assert_eq!(
                res12.err(),
                Some(Error::InvalidMessage(
                    crate::InvalidMessage::DuplicateExtension(28)
                ))
            );
            let mut alert12 = Vec::new();
            c12.write_tls(&mut alert12).unwrap();
            assert_eq!(
                extract_plaintext_fatal_alert(&alert12),
                Some(crate::AlertDescription::IllegalParameter)
            );
        }

        // 4. Misplaced TLS 1.3 ServerHello echoing ext 28 when offered in CH -> UnexpectedCleartextExtension + fatal illegal_parameter!
        {
            let (mut c13, _) = make_tls13_client(true);
            let mut ch_wire = Vec::new();
            c13.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            let raw_sh = build_raw_server_hello_with_extra_ext(
                &ch.session_id,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                true,
                Some((NamedGroup::X25519, &[0x77; 32])),
                28,
                &512u16.to_be_bytes(),
            );
            c13.read_tls(&mut raw_sh.as_slice())
                .unwrap();
            assert_eq!(
                c13.process_new_packets(),
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnexpectedCleartextExtension
                ))
            );
            let mut alert_wire = Vec::new();
            c13.write_tls(&mut alert_wire).unwrap();
            assert_eq!(
                extract_plaintext_fatal_alert(&alert_wire),
                Some(crate::AlertDescription::IllegalParameter)
            );
        }

        // 5. Unsolicited ext 28 echo (client did NOT offer RecordSizeLimit) in TLS 1.3 SH/EE & TLS 1.2 SH!
        {
            let valid_body = 512u16.to_be_bytes();
            // TLS 1.3 EE
            let (mut c13_ee, kl13) = make_tls13_client(false);
            let res_ee = drive_synthetic_tls13_flight_to_finished(
                &mut c13_ee,
                &kl13,
                &[(28, &valid_body[..])],
                SyntheticCertFlight::Plain,
            );
            assert_eq!(
                res_ee,
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedEncryptedExtension
                ))
            );

            // TLS 1.3 SH
            let (mut c13_sh, _) = make_tls13_client(false);
            let mut ch_wire = Vec::new();
            c13_sh.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            let raw_sh = build_raw_server_hello_with_extra_ext(
                &ch.session_id,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                true,
                Some((NamedGroup::X25519, &[0x77; 32])),
                28,
                &valid_body,
            );
            c13_sh
                .read_tls(&mut raw_sh.as_slice())
                .unwrap();
            assert_eq!(
                c13_sh.process_new_packets(),
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedServerHelloExtension
                ))
            );
            let mut alert_wire = Vec::new();
            c13_sh
                .write_tls(&mut alert_wire)
                .unwrap();
            assert_eq!(
                extract_plaintext_fatal_alert(&alert_wire),
                Some(crate::AlertDescription::UnsupportedExtension)
            );

            // TLS 1.2 SH
            let mut c12 = make_tls12_client(false);
            let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &valid_body[..])]);
            assert_eq!(
                res12.err(),
                Some(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedServerHelloExtension
                ))
            );
        }

        // 6. Deferred RFC 9345 Delegated Credentials (ext 34) echoed in TLS 1.2 SH / TLS 1.3 EE fails closed.
        {
            let mut c12 = make_tls12_client(true);
            assert_eq!(
                drive_synthetic_tls12_handshake(&mut c12, &[(34, &[0x00, 0x02, 0x04, 0x03])]).err(),
                Some(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedServerHelloExtension
                ))
            );

            let (mut c13, kl13) = make_tls13_client(true);
            assert_eq!(
                drive_synthetic_tls13_flight_to_finished(
                    &mut c13,
                    &kl13,
                    &[(34, &[0x00, 0x02, 0x04, 0x03])],
                    SyntheticCertFlight::Plain,
                ),
                Err(Error::PeerMisbehaved(
                    PeerMisbehaved::UnsolicitedEncryptedExtension
                ))
            );
        }
    }

    #[test]
    fn rsl_inbound_record_overflow_tls13_and_tls12() {
        // 1. TLS 1.3: Client offers RecordSizeLimit(64), server echoes RecordSizeLimit(512).
        //    Asymmetric limits: server -> client max TLSInnerPlaintext = 64 (content <= 63 without padding).
        let setup_tls13_64 = || {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(64));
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

            // Drive synthetic TLS 1.3 flight chunking server HS records to <= 63 B content (<= 64 B inner)!
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);
            let mut ch_hs = Vec::new();
            for (typ, _, body) in parse_raw_tls_records(&ch_wire) {
                assert_eq!(typ, 0x16);
                ch_hs.extend_from_slice(&body);
            }
            let sh = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ServerHello(ServerHelloPayload {
                        random: Random([0x61; 32]),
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
                            ..ServerExtensions::default()
                        }),
                    }),
                )),
            };
            let sh_wire = sh.into_wire_bytes();
            let sh_rec_len = u16::from_be_bytes([sh_wire[3], sh_wire[4]]) as usize;
            let sh_hs = sh_wire[5..5 + sh_rec_len].to_vec();
            client
                .read_tls(&mut sh_wire.as_slice())
                .unwrap();
            client.process_new_packets().unwrap();

            let srv_hs_secret = key_log
                .server_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap();
            let okm = crate::crypto::tls13::OkmBlock::new(&srv_hs_secret);
            let expander = suite
                .hkdf_provider
                .expander_for_okm(&okm);
            let mut srv_seq = 0u64;
            let mut send_hs_chunked = |client: &mut ClientConnection, hs: &[u8]| {
                for chunk in hs.chunks(63) {
                    let rec =
                        tls13_encrypt_record_with_padding(&srv_hs_secret, srv_seq, 0x16, chunk, 0);
                    srv_seq += 1;
                    client
                        .read_tls(&mut rec.as_slice())
                        .unwrap();
                    client.process_new_packets().unwrap();
                }
            };

            let mut transcript = Vec::new();
            transcript.extend_from_slice(&ch_hs);
            transcript.extend_from_slice(&sh_hs);

            let ee_hs = encode_raw_ee_hs(&[(28, &512u16.to_be_bytes())]);
            transcript.extend_from_slice(&ee_hs);
            send_hs_chunked(&mut client, &ee_hs);

            let (certs, key_der) = ecdsa_p256_server_cert_and_key();
            let cert_payload =
                crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None)
                    .get_encoding();
            let cert_hs = wrap_hs_msg(0x0b, &cert_payload);
            transcript.extend_from_slice(&cert_hs);
            send_hs_chunked(&mut client, &cert_hs);

            let signing_key = default_provider()
                .key_provider
                .load_private_key(key_der)
                .unwrap();
            let signer = signing_key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .unwrap();
            let cv_hash = suite
                .common
                .hash_provider
                .hash(&transcript);
            let sig = signer
                .sign(crate::tls13::construct_server_verify_message(&cv_hash).as_ref())
                .unwrap();
            let mut cv_body = Vec::new();
            SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cv_body);
            (sig.len() as u16).encode(&mut cv_body);
            cv_body.extend_from_slice(&sig);
            let cv_hs = wrap_hs_msg(0x0f, &cv_body);
            transcript.extend_from_slice(&cv_hs);
            send_hs_chunked(&mut client, &cv_hs);

            let fin_hash = suite
                .common
                .hash_provider
                .hash(&transcript);
            let fin_key = crate::tls13::key_schedule::hkdf_expand_label_block(
                expander.as_ref(),
                b"finished",
                &[],
            );
            let verify_data = suite
                .hkdf_provider
                .hmac_sign(&fin_key, fin_hash.as_ref());
            let fin_hs = wrap_hs_msg(0x14, verify_data.as_ref());
            send_hs_chunked(&mut client, &fin_hs);

            // Drain client Finished flight so app-data alerts are cleanly isolated.
            let mut drain = Vec::new();
            client.write_tls(&mut drain).unwrap();
            let srv_app_secret = key_log
                .server_app_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let cli_app_secret = key_log
                .client_app_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            (client, srv_app_secret, cli_app_secret)
        };

        // 1a. Exact 63B content (+ 1B type = 64B inner) -> ACCEPTED; 64B content (+ 1B type = 65B inner) -> record_overflow!
        {
            let (mut client, srv_app, cli_app) = setup_tls13_64();
            let ok_rec = tls13_encrypt_record_with_padding(&srv_app, 0, 0x17, &[0x41u8; 63], 0);
            client
                .read_tls(&mut ok_rec.as_slice())
                .unwrap();
            client
                .process_new_packets()
                .expect("TLS 1.3 63B content + 1B type = 64B inner must be accepted");
            let mut got = [0u8; 63];
            Read::read_exact(&mut client.reader(), &mut got).unwrap();
            assert_eq!(got, [0x41u8; 63]);

            let bad_rec = tls13_encrypt_record_with_padding(&srv_app, 1, 0x17, &[0x42u8; 64], 0);
            client
                .read_tls(&mut bad_rec.as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerSentOversizedRecord)
            );
            let mut alert_wire = Vec::new();
            client
                .write_tls(&mut alert_wire)
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
                Some(crate::AlertDescription::RecordOverflow)
            );
        }

        // 1b. Padded TLS 1.3 record: 50B content + 1B type + 14B zero padding = 65B inner (> 64) -> record_overflow!
        {
            let (mut client, srv_app, cli_app) = setup_tls13_64();
            let padded_bad =
                tls13_encrypt_record_with_padding(&srv_app, 0, 0x17, &[0x43u8; 50], 14);
            client
                .read_tls(&mut padded_bad.as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerSentOversizedRecord)
            );
            let mut alert_wire = Vec::new();
            client
                .write_tls(&mut alert_wire)
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
                Some(crate::AlertDescription::RecordOverflow)
            );
        }

        // 1c. Oversized EncryptedExtensions record itself (padded to 65B inner > 64 while echoing ext 28) -> record_overflow!
        {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(64));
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
            let mut ch_wire = Vec::new();
            client.write_tls(&mut ch_wire).unwrap();
            let ch = parse_raw_client_hello(&ch_wire);

            let sh = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ServerHello(ServerHelloPayload {
                        random: Random([0x62; 32]),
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
                            key_share: Some(KeyShareEntry::new(
                                NamedGroup::X25519,
                                &[0x55; 32][..],
                            )),
                            ..ServerExtensions::default()
                        }),
                    }),
                )),
            };
            client
                .read_tls(&mut sh.into_wire_bytes().as_slice())
                .unwrap();
            client.process_new_packets().unwrap();

            let srv_hs = key_log
                .server_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let cli_hs = key_log
                .client_hs_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let ee_hs = encode_raw_ee_hs(&[(28, &512u16.to_be_bytes())]);
            let pad_needed = 65usize.saturating_sub(ee_hs.len() + 1);
            let oversized_ee =
                tls13_encrypt_record_with_padding(&srv_hs, 0, 0x16, &ee_hs, pad_needed);
            client
                .read_tls(&mut oversized_ee.as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerSentOversizedRecord)
            );
            let mut alert_wire = Vec::new();
            client
                .write_tls(&mut alert_wire)
                .unwrap();
            assert_eq!(
                extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
                Some(crate::AlertDescription::RecordOverflow)
            );
        }

        // 2. TLS 1.2: Client offers RecordSizeLimit(64), server echoes RecordSizeLimit(512).
        //    Server -> client 64B plaintext accepted; 65B plaintext -> record_overflow!
        {
            let mut p = minimal_tls12_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(64));
            let cfg = make_dfm_client_config(default_provider(), &[&version::TLS12], p, Vec::new());
            let mut client =
                ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
            let (mut srv_dec, mut srv_enc, _) =
                drive_synthetic_tls12_handshake(&mut client, &[(28, &512u16.to_be_bytes())])
                    .unwrap();

            // seq 1: 64B ApplicationData -> ACCEPTED
            let ok_rec = srv_enc
                .encrypt(
                    PlainMessage {
                        typ: crate::ContentType::ApplicationData,
                        version: ProtocolVersion::TLSv1_2,
                        payload: Payload::new(vec![0x71u8; 64]),
                    }
                    .borrow_outbound(),
                    1,
                )
                .unwrap();
            client
                .read_tls(&mut ok_rec.encode().as_slice())
                .unwrap();
            client
                .process_new_packets()
                .expect("TLS 1.2 64B plaintext must be accepted under L_cli=64");
            let mut got = [0u8; 64];
            Read::read_exact(&mut client.reader(), &mut got).unwrap();
            assert_eq!(got, [0x71u8; 64]);

            // seq 2: 65B ApplicationData -> REJECTED with PeerSentOversizedRecord + RecordOverflow!
            let bad_rec = srv_enc
                .encrypt(
                    PlainMessage {
                        typ: crate::ContentType::ApplicationData,
                        version: ProtocolVersion::TLSv1_2,
                        payload: Payload::new(vec![0x72u8; 65]),
                    }
                    .borrow_outbound(),
                    2,
                )
                .unwrap();
            client
                .read_tls(&mut bad_rec.encode().as_slice())
                .unwrap();
            assert_eq!(
                client.process_new_packets(),
                Err(Error::PeerSentOversizedRecord)
            );
            let mut alert_wire = Vec::new();
            client
                .write_tls(&mut alert_wire)
                .unwrap();
            let alert_recs = parse_raw_tls_records(&alert_wire);
            assert_eq!(alert_recs.len(), 1);
            assert_eq!(alert_recs[0].0, 0x15);
            let mut ct = alert_recs[0].2.clone();
            let plain_alert = srv_dec
                .decrypt(
                    crate::crypto::cipher::InboundOpaqueMessage::new(
                        crate::ContentType::Alert,
                        ProtocolVersion::TLSv1_2,
                        &mut ct,
                    ),
                    1, // seq 0 was client Finished
                )
                .unwrap();
            assert_eq!(
                plain_alert.payload,
                &[2u8, u8::from(crate::AlertDescription::RecordOverflow)]
            );
        }
    }

    fn make_rsl_tls13_test_client(
        dfm: bool,
        offer_rsl: bool,
    ) -> (ClientConnection, Arc<CaptureKeyLog>) {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        if dfm {
            let mut p = minimal_tls13_dfm_profile();
            if offer_rsl {
                p.extensions
                    .push(DfmExtensionTemplate::RecordSizeLimit(4096));
            }
            cfg.dfm_profile = Some(Arc::new(p));
        }
        (
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap(),
            key_log,
        )
    }

    fn drive_rsl_sh_and_ee(
        client: &mut ClientConnection,
        key_log: &CaptureKeyLog,
        ee_exts: &[(u16, &[u8])],
    ) -> (Vec<u8>, u64) {
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x63; 32]),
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
        let sh_wire = sh.into_wire_bytes();
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let srv_hs_secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let ee_hs = encode_raw_ee_hs(ee_exts);
        let rec = tls13_encrypt_record_with_padding(&srv_hs_secret, 0, 0x16, &ee_hs, 0);
        client
            .read_tls(&mut rec.as_slice())
            .unwrap();
        client.process_new_packets().unwrap();
        (srv_hs_secret, 1)
    }

    #[test]
    fn rsl_misplaced_ext28_in_certificate_request() {
        let encode_cr_with_extra_ext = |extra_ext: Option<(u16, &[u8])>| -> Vec<u8> {
            let mut cr_body = vec![0u8]; // empty context
            let mut cr_exts = Vec::new();
            u16::from(ExtensionType::SignatureAlgorithms).encode(&mut cr_exts);
            4u16.encode(&mut cr_exts);
            2u16.encode(&mut cr_exts);
            SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cr_exts);
            if let Some((typ, val)) = extra_ext {
                typ.encode(&mut cr_exts);
                (val.len() as u16).encode(&mut cr_exts);
                cr_exts.extend_from_slice(val);
            }
            (cr_exts.len() as u16).encode(&mut cr_body);
            cr_body.extend_from_slice(&cr_exts);
            wrap_hs_msg(0x0d, &cr_body)
        };

        let rsl_512 = 512u16.to_be_bytes();
        let (mut client, kl) = make_rsl_tls13_test_client(true, true);
        let (srv_hs, seq) = drive_rsl_sh_and_ee(&mut client, &kl, &[(28, &rsl_512[..])]);
        let cr_hs = encode_cr_with_extra_ext(Some((28, &rsl_512[..])));
        let rec = tls13_encrypt_record_with_padding(&srv_hs, seq, 0x16, &cr_hs, 0);
        client
            .read_tls(&mut rec.as_slice())
            .unwrap();
        let res = client.process_new_packets();
        assert_eq!(
            res,
            Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
                crate::HandshakeType::CertificateRequest
            )))
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        let cli_hs = kl
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::IllegalParameter)
        );

        // Truly unknown extension 0x9999 in DFM CR must still be ignored.
        let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
        let (srv_hs_unk, seq_unk) = drive_rsl_sh_and_ee(&mut c_unk, &kl_unk, &[(28, &rsl_512[..])]);
        let cr_unk = encode_cr_with_extra_ext(Some((0x9999, &[0x01, 0x02])));
        let rec_unk = tls13_encrypt_record_with_padding(&srv_hs_unk, seq_unk, 0x16, &cr_unk, 0);
        c_unk
            .read_tls(&mut rec_unk.as_slice())
            .unwrap();
        c_unk
            .process_new_packets()
            .expect("unknown extension 0x9999 in DFM CR must stay ignored");

        // Non-DFM client receiving CR with ext 28 preserves upstream ignore behavior.
        let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
        let (srv_hs_non, seq_non) = drive_rsl_sh_and_ee(&mut c_non, &kl_non, &[]);
        let rec_non = tls13_encrypt_record_with_padding(&srv_hs_non, seq_non, 0x16, &cr_hs, 0);
        c_non
            .read_tls(&mut rec_non.as_slice())
            .unwrap();
        c_non
            .process_new_packets()
            .expect("non-DFM CR with ext 28 must preserve upstream behavior");
    }

    #[test]
    fn rsl_misplaced_ext28_in_new_session_ticket() {
        let encode_nst_with_extra_ext = |extra_ext: Option<(u16, &[u8])>| -> Vec<u8> {
            let mut body = Vec::new();
            3600u32.encode(&mut body); // lifetime
            0x11223344u32.encode(&mut body); // age_add
            1u8.encode(&mut body); // nonce len
            body.push(0x01); // nonce
            4u16.encode(&mut body); // ticket len (non-empty)
            body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            let mut exts = Vec::new();
            if let Some((typ, val)) = extra_ext {
                typ.encode(&mut exts);
                (val.len() as u16).encode(&mut exts);
                exts.extend_from_slice(val);
            }
            (exts.len() as u16).encode(&mut body);
            body.extend_from_slice(&exts);
            wrap_hs_msg(0x04, &body)
        };

        let rsl_512 = 512u16.to_be_bytes();
        let (mut client, kl) = make_rsl_tls13_test_client(true, true);
        drive_synthetic_tls13_flight_to_finished(
            &mut client,
            &kl,
            &[(28, &rsl_512[..])],
            SyntheticCertFlight::Plain,
        )
        .unwrap();
        let mut cli_fin = Vec::new();
        client.write_tls(&mut cli_fin).unwrap();

        let srv_app = kl
            .server_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let cli_app = kl
            .client_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let nst_hs = encode_nst_with_extra_ext(Some((28, &rsl_512[..])));
        let rec = tls13_encrypt_record_with_padding(&srv_app, 0, 0x16, &nst_hs, 0);
        client
            .read_tls(&mut rec.as_slice())
            .unwrap();
        let res = client.process_new_packets();
        assert_eq!(
            res,
            Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
                crate::HandshakeType::NewSessionTicket
            )))
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
            Some(crate::AlertDescription::IllegalParameter)
        );

        // Truly unknown extension 0x9999 in DFM NST must still be ignored.
        let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
        drive_synthetic_tls13_flight_to_finished(
            &mut c_unk,
            &kl_unk,
            &[(28, &rsl_512[..])],
            SyntheticCertFlight::Plain,
        )
        .unwrap();
        let mut fin_unk = Vec::new();
        c_unk.write_tls(&mut fin_unk).unwrap();
        let srv_app_unk = kl_unk
            .server_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let nst_unk = encode_nst_with_extra_ext(Some((0x9999, &[0x01, 0x02])));
        let rec_unk = tls13_encrypt_record_with_padding(&srv_app_unk, 0, 0x16, &nst_unk, 0);
        c_unk
            .read_tls(&mut rec_unk.as_slice())
            .unwrap();
        c_unk
            .process_new_packets()
            .expect("unknown extension 0x9999 in DFM NST must stay ignored");

        // Non-DFM client receiving NST with ext 28 preserves upstream ignore behavior.
        let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
        drive_synthetic_tls13_flight_to_finished(
            &mut c_non,
            &kl_non,
            &[],
            SyntheticCertFlight::Plain,
        )
        .unwrap();
        let mut fin_non = Vec::new();
        c_non.write_tls(&mut fin_non).unwrap();
        let srv_app_non = kl_non
            .server_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let rec_non = tls13_encrypt_record_with_padding(&srv_app_non, 0, 0x16, &nst_hs, 0);
        c_non
            .read_tls(&mut rec_non.as_slice())
            .unwrap();
        c_non
            .process_new_packets()
            .expect("non-DFM NST with ext 28 must preserve upstream behavior");
    }

    #[test]
    fn rsl_misplaced_ext28_in_hello_retry_request() {
        let encode_raw_hrr_with_extra_ext =
            |session_id: &[u8], extra_ext: (u16, &[u8])| -> Vec<u8> {
                let mut exts = Vec::new();
                // supported_versions = TLS 1.3
                u16::from(ExtensionType::SupportedVersions).encode(&mut exts);
                2u16.encode(&mut exts);
                ProtocolVersion::TLSv1_3.encode(&mut exts);
                // cookie = [0x01, 0x02]
                u16::from(ExtensionType::Cookie).encode(&mut exts);
                4u16.encode(&mut exts);
                2u16.encode(&mut exts);
                exts.extend_from_slice(&[0x01, 0x02]);
                // extra extension
                extra_ext.0.encode(&mut exts);
                (extra_ext.1.len() as u16).encode(&mut exts);
                exts.extend_from_slice(extra_ext.1);

                let mut body = Vec::new();
                ProtocolVersion::TLSv1_2.encode(&mut body);
                body.extend_from_slice(&[
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]);
                (session_id.len() as u8).encode(&mut body);
                body.extend_from_slice(session_id);
                CipherSuite::TLS13_AES_128_GCM_SHA256.encode(&mut body);
                0u8.encode(&mut body);
                (exts.len() as u16).encode(&mut body);
                body.extend_from_slice(&exts);

                let hs = wrap_hs_msg(0x02, &body);
                let mut rec = vec![0x16u8];
                ProtocolVersion::TLSv1_2.encode(&mut rec);
                (hs.len() as u16).encode(&mut rec);
                rec.extend_from_slice(&hs);
                rec
            };

        let rsl_512 = 512u16.to_be_bytes();

        // Offered RSL in DFM HRR -> fatal illegal_parameter
        let (mut c_off, _) = make_rsl_tls13_test_client(true, true);
        let mut ch_wire = Vec::new();
        c_off.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let hrr_rsl = encode_raw_hrr_with_extra_ext(&ch.session_id, (28, &rsl_512[..]));
        c_off
            .read_tls(&mut hrr_rsl.as_slice())
            .unwrap();
        assert_eq!(
            c_off.process_new_packets(),
            Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
                crate::HandshakeType::HelloRetryRequest
            )))
        );
        let mut alert_wire = Vec::new();
        c_off
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert_wire),
            Some(crate::AlertDescription::IllegalParameter)
        );

        // Unoffered RSL in DFM HRR -> UnknownHelloRetryRequestExtension + unsupported_extension
        let (mut c_unoff, _) = make_rsl_tls13_test_client(true, false);
        let mut ch_unoff = Vec::new();
        c_unoff
            .write_tls(&mut ch_unoff)
            .unwrap();
        let ch_u = parse_raw_client_hello(&ch_unoff);
        let hrr_u = encode_raw_hrr_with_extra_ext(&ch_u.session_id, (28, &rsl_512[..]));
        c_unoff
            .read_tls(&mut hrr_u.as_slice())
            .unwrap();
        assert_eq!(
            c_unoff.process_new_packets(),
            Err(Error::InvalidMessage(
                crate::InvalidMessage::UnknownHelloRetryRequestExtension
            ))
        );
        let mut alert_u = Vec::new();
        c_unoff.write_tls(&mut alert_u).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert_u),
            Some(crate::AlertDescription::UnsupportedExtension)
        );

        // Truly unknown ext 0x9999 in DFM HRR -> UnknownHelloRetryRequestExtension + unsupported_extension
        let (mut c_unk, _) = make_rsl_tls13_test_client(true, true);
        let mut ch_unk = Vec::new();
        c_unk.write_tls(&mut ch_unk).unwrap();
        let ch_k = parse_raw_client_hello(&ch_unk);
        let hrr_k = encode_raw_hrr_with_extra_ext(&ch_k.session_id, (0x9999, &[0x01, 0x02]));
        c_unk
            .read_tls(&mut hrr_k.as_slice())
            .unwrap();
        assert_eq!(
            c_unk.process_new_packets(),
            Err(Error::InvalidMessage(
                crate::InvalidMessage::UnknownHelloRetryRequestExtension
            ))
        );
        let mut alert_k = Vec::new();
        c_unk.write_tls(&mut alert_k).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert_k),
            Some(crate::AlertDescription::UnsupportedExtension)
        );
    }

    #[test]
    fn rsl_misplaced_ext28_in_certificate() {
        let encode_cert_with_entry_ext = |ext_id: u16, ext_val: &[u8]| -> Vec<u8> {
            let (certs, _) = ecdsa_p256_server_cert_and_key();
            let cert_der = certs[0].as_ref();
            let mut ext_bytes = Vec::new();
            ext_id.encode(&mut ext_bytes);
            (ext_val.len() as u16).encode(&mut ext_bytes);
            ext_bytes.extend_from_slice(ext_val);

            let mut entry = Vec::new();
            crate::msgs::codec::u24(cert_der.len() as u32).encode(&mut entry);
            entry.extend_from_slice(cert_der);
            (ext_bytes.len() as u16).encode(&mut entry);
            entry.extend_from_slice(&ext_bytes);

            let mut body = vec![0u8]; // empty context
            crate::msgs::codec::u24(entry.len() as u32).encode(&mut body);
            body.extend_from_slice(&entry);
            wrap_hs_msg(0x0b, &body)
        };

        let rsl_512 = 512u16.to_be_bytes();
        let (mut c_dfm, kl) = make_rsl_tls13_test_client(true, true);
        let (srv_hs, seq) = drive_rsl_sh_and_ee(&mut c_dfm, &kl, &[(28, &rsl_512[..])]);
        let cert_rsl = encode_cert_with_entry_ext(28, &rsl_512[..]);
        let rec = tls13_encrypt_record_with_padding(&srv_hs, seq, 0x16, &cert_rsl, 0);
        c_dfm
            .read_tls(&mut rec.as_slice())
            .unwrap();
        assert_eq!(
            c_dfm.process_new_packets(),
            Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
                crate::HandshakeType::Certificate
            )))
        );
        let mut alert_wire = Vec::new();
        c_dfm
            .write_tls(&mut alert_wire)
            .unwrap();
        let cli_hs = kl
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::IllegalParameter)
        );

        // Truly unknown ext 0x9999 in DFM Certificate -> UnknownCertificateExtension + decode_error
        let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
        let (srv_hs_u, seq_u) = drive_rsl_sh_and_ee(&mut c_unk, &kl_unk, &[(28, &rsl_512[..])]);
        let cert_unk = encode_cert_with_entry_ext(0x9999, &[0x01, 0x02]);
        let rec_u = tls13_encrypt_record_with_padding(&srv_hs_u, seq_u, 0x16, &cert_unk, 0);
        c_unk
            .read_tls(&mut rec_u.as_slice())
            .unwrap();
        assert_eq!(
            c_unk.process_new_packets(),
            Err(Error::InvalidMessage(
                crate::InvalidMessage::UnknownCertificateExtension
            ))
        );
        let mut alert_u = Vec::new();
        c_unk.write_tls(&mut alert_u).unwrap();
        let cli_hs_u = kl_unk
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_u, &cli_hs_u, 0),
            Some(crate::AlertDescription::DecodeError)
        );

        // Non-DFM Certificate with ext 28 -> preserves UnknownCertificateExtension + decode_error
        let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
        let (srv_hs_n, seq_n) = drive_rsl_sh_and_ee(&mut c_non, &kl_non, &[]);
        let rec_n = tls13_encrypt_record_with_padding(&srv_hs_n, seq_n, 0x16, &cert_rsl, 0);
        c_non
            .read_tls(&mut rec_n.as_slice())
            .unwrap();
        assert_eq!(
            c_non.process_new_packets(),
            Err(Error::InvalidMessage(
                crate::InvalidMessage::UnknownCertificateExtension
            ))
        );
        let mut alert_n = Vec::new();
        c_non.write_tls(&mut alert_n).unwrap();
        let cli_hs_n = kl_non
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_n, &cli_hs_n, 0),
            Some(crate::AlertDescription::DecodeError)
        );
    }
}
