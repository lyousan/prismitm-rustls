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
