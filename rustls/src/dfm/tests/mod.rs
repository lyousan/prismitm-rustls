use alloc::vec;
use alloc::vec::Vec;
use std::io::{Read, Write};

use pki_types::pem::PemObject;
use pki_types::{CertificateDer, PrivateKeyDer};

use crate::crypto::CryptoProvider;
use crate::msgs::codec::Reader;
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, ServerHelloPayload,
};
use crate::msgs::message::{Message, MessagePayload, OutboundOpaqueMessage};
use crate::sync::Arc;
use crate::{ClientConfig, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection};

#[cfg(feature = "tls12")]
mod advertise_only;
#[cfg(feature = "tls12")]
mod client_hello;
#[cfg(feature = "tls12")]
mod compression;
#[cfg(all(feature = "tls12", any(feature = "zlib", feature = "brotli")))]
mod compression_builtin;
#[cfg(feature = "tls12")]
mod ech_grease;
#[cfg(feature = "tls12")]
mod extensions_alps;
mod hybrid_kem;
#[cfg(feature = "tls12")]
mod negative_security;
#[cfg(feature = "tls12")]
mod record_size_limit;
#[cfg(feature = "tls12")]
mod record_size_limit_negatives;
#[cfg(feature = "tls12")]
mod support;

const X25519_LEN: usize = 32;

fn ecdsa_p256_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(include_bytes!(
            "../../../../test-ca/ecdsa-p256/ca.der"
        )))
        .expect("embedded ecdsa-p256 CA must parse");
    roots
}

fn rsa_2048_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(include_bytes!(
            "../../../../test-ca/rsa-2048/ca.der"
        )))
        .expect("embedded rsa-2048 CA must parse");
    roots
}

fn ecdsa_p256_server_cert_and_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(include_bytes!(
        "../../../../test-ca/ecdsa-p256/end.fullchain"
    ))
    .map(|item| item.expect("embedded server cert chain must parse"))
    .collect();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("../../../../test-ca/ecdsa-p256/end.key"))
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
