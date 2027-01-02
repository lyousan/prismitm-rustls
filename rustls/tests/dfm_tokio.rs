//! Offline integration tests for `rustls::tokio` (adapted from `tokio-rustls` 0.26.5).
//!
//! Runs as an external consumer crate to prove `rustls::tokio` operates directly
//! on this fork's `ClientConfig`, `ServerConfig`, and `CryptoProvider` types with
//! zero duplicate `rustls` crate dependency.

#![cfg(all(feature = "tokio", feature = "ring"))]
#![allow(clippy::disallowed_types)]

use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::io::{self, IoSlice};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::server::Acceptor;
#[cfg(feature = "dfm")]
use rustls::tokio::TlsStream;
use rustls::tokio::{LazyConfigAcceptor, TlsAcceptor, TlsConnector};
use rustls::{
    CertificateError, ClientConfig, Error, ProtocolVersion, RootCertStore, ServerConfig, version,
};
#[cfg(feature = "dfm")]
use rustls::{HandshakeKind, NamedGroup};
use rustls_test::KeyType;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn active_provider() -> CryptoProvider {
    #[cfg(feature = "dfm")]
    {
        rustls::dfm::default_provider()
    }
    #[cfg(not(feature = "dfm"))]
    {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
    }
}

fn root_store_for(kt: KeyType) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(kt.ca_cert().into_owned())
        .unwrap();
    roots
}

fn make_client_config(
    provider: CryptoProvider,
    ca: KeyType,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(root_store_for(ca))
            .with_no_client_auth(),
    )
}

fn make_server_config(
    provider: CryptoProvider,
    kt: KeyType,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(kt.get_chain(), kt.get_key())
            .unwrap(),
    )
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 5)) as u8))
        .collect()
}

/// Transport wrapper that injects short reads, short writes, and periodic
/// `Poll::Pending` backpressure to exercise AsyncRead/AsyncWrite buffering.
struct BackpressureIo<T> {
    inner: T,
    max_read: usize,
    max_write: usize,
    read_polls: usize,
    write_polls: usize,
    flush_polls: usize,
}

impl<T> BackpressureIo<T> {
    fn new(inner: T, max_read: usize, max_write: usize) -> Self {
        Self {
            inner,
            max_read,
            max_write,
            read_polls: 0,
            write_polls: 0,
            flush_polls: 0,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for BackpressureIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_polls += 1;
        if self.read_polls % 3 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let cap = buf.remaining().min(self.max_read);
        let mut tmp = vec![0u8; cap];
        let mut sub = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(sub.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for BackpressureIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_polls += 1;
        if self.write_polls % 3 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let len = buf.len().min(self.max_write);
        Pin::new(&mut self.inner).poll_write(cx, &buf[..len])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_polls += 1;
        if self.flush_polls % 2 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Immediate-EOF mock transport (reused from upstream `tokio-rustls` stream tests).
#[derive(Debug)]
struct EofIo;

impl AsyncRead for EofIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for EofIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn async_handshake_and_bidirectional_data_over_duplex() {
    timeout(TEST_TIMEOUT, async {
        #[allow(deprecated)]
        let client_cfg = make_client_config(
            rustls::crypto::ring::default_provider(),
            KeyType::EcdsaP256,
            &[&version::TLS13],
        );
        #[allow(deprecated)]
        let server_cfg = make_server_config(
            rustls::crypto::ring::default_provider(),
            KeyType::EcdsaP256,
            &[&version::TLS13],
        );

        let connector = TlsConnector::from(client_cfg);
        let acceptor = TlsAcceptor::from(server_cfg);
        let (client_io, server_io) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut stream = acceptor
                .accept(server_io)
                .await
                .unwrap();
            assert_eq!(
                stream.get_ref().1.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            let mut req = [0u8; 16];
            stream
                .read_exact(&mut req)
                .await
                .unwrap();
            assert_eq!(&req, b"hello-ring-async");
            stream
                .write_all(b"world-ring-async")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            let mut eof = [0u8; 8];
            assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
        });

        let mut stream = connector
            .connect(localhost(), client_io)
            .await
            .unwrap();
        assert_eq!(
            stream.get_ref().1.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        stream
            .write_all(b"hello-ring-async")
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .await
            .unwrap();
        assert_eq!(resp, b"world-ring-async");

        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .expect("duplex handshake test timed out");
}

#[cfg(feature = "dfm")]
#[tokio::test]
async fn async_dfm_x25519_mlkem768_handshake_and_data_over_localhost_tcp() {
    timeout(TEST_TIMEOUT, async {
        let client_cfg = make_client_config(
            rustls::dfm::default_provider(),
            KeyType::EcdsaP256,
            &[&version::TLS13],
        );
        let server_cfg = make_server_config(
            rustls::dfm::default_provider(),
            KeyType::EcdsaP256,
            &[&version::TLS13],
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let connector = TlsConnector::from(client_cfg);

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut unified: TlsStream<TcpStream> = TlsStream::from(tls);
            assert_eq!(
                unified
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                unified.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );

            let mut buf = [0u8; 20];
            unified
                .read_exact(&mut buf)
                .await
                .unwrap();
            assert_eq!(&buf, b"ping-dfm-tokio-local");
            unified
                .write_all(b"pong-dfm-tokio-local")
                .await
                .unwrap();
            unified.flush().await.unwrap();
            unified.shutdown().await.unwrap();
            let mut tail = [0u8; 4];
            assert_eq!(unified.read(&mut tail).await.unwrap(), 0);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(localhost(), tcp)
            .await
            .unwrap();
        let mut unified: TlsStream<TcpStream> = TlsStream::from(tls);
        assert_eq!(
            unified
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );

        unified
            .write_all(b"ping-dfm-tokio-local")
            .await
            .unwrap();
        unified.flush().await.unwrap();
        let mut resp = Vec::new();
        unified
            .read_to_end(&mut resp)
            .await
            .unwrap();
        assert_eq!(resp, b"pong-dfm-tokio-local");
        unified.shutdown().await.unwrap();

        server_task.await.unwrap();
    })
    .await
    .expect("localhost TCP dfm handshake test timed out");
}

#[cfg(feature = "dfm")]
#[tokio::test]
async fn async_dfm_hrr_x25519_mlkem768_over_duplex() {
    #[derive(Debug)]
    struct FirstGroupOnly;

    impl rustls::client::KeyShareSelector for FirstGroupOnly {
        fn select_key_shares(
            &self,
            _hint: Option<usize>,
            _supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
        ) -> rustls::client::KeyShareSelection {
            rustls::client::KeyShareSelection::new().with(0)
        }
    }

    timeout(TEST_TIMEOUT, async {
        let client_provider = CryptoProvider {
            kx_groups: vec![
                rustls::dfm::kx_group::SECP256R1,
                rustls::dfm::kx_group::X25519MLKEM768,
            ],
            ..rustls::dfm::default_provider()
        };
        let server_provider = CryptoProvider {
            kx_groups: vec![rustls::dfm::kx_group::X25519MLKEM768],
            ..rustls::dfm::default_provider()
        };

        let mut client_cfg = (*make_client_config(
            client_provider,
            KeyType::EcdsaP256,
            &[&version::TLS13],
        ))
        .clone();
        client_cfg.kx_selector = &FirstGroupOnly;
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let acceptor = TlsAcceptor::from(make_server_config(
            server_provider,
            KeyType::EcdsaP256,
            &[&version::TLS13],
        ));
        let (client_io, server_io) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor
                .accept(server_io)
                .await
                .unwrap();
            assert_eq!(
                tls.get_ref().1.handshake_kind(),
                Some(HandshakeKind::FullWithHelloRetryRequest)
            );
            assert_eq!(
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                NamedGroup::X25519MLKEM768
            );
            let mut req = [0u8; 8];
            tls.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"hrr-ping");
            tls.write_all(b"hrr-pong")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
            let mut tail = [0u8; 4];
            assert_eq!(tls.read(&mut tail).await.unwrap(), 0);
        });

        let mut tls = connector
            .connect(localhost(), client_io)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            NamedGroup::X25519MLKEM768
        );
        tls.write_all(b"hrr-ping")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp)
            .await
            .unwrap();
        assert_eq!(resp, b"hrr-pong");
        tls.shutdown().await.unwrap();

        server_task.await.unwrap();
    })
    .await
    .expect("async HRR test timed out");
}

#[tokio::test]
async fn async_certificate_rejection_enforces_ca_and_hostname() {
    timeout(TEST_TIMEOUT, async {
        let server_cfg =
            make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let acceptor = TlsAcceptor::from(server_cfg);

        // 1. Untrusted CA root must fail with UnknownIssuer (and FallibleConnect returns IO).
        let wrong_ca_connector = TlsConnector::from(make_client_config(
            active_provider(),
            KeyType::Rsa2048,
            &[&version::TLS13],
        ));
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_acceptor = acceptor.clone();
        let server_task = tokio::spawn(async move { server_acceptor.accept(server_io).await });

        let (err, _recovered_io) = wrong_ca_connector
            .connect(localhost(), client_io)
            .into_fallible()
            .await
            .expect_err("untrusted CA must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let inner = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<Error>())
            .expect("io::Error must wrap rustls::Error");
        assert_eq!(
            *inner,
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );
        let _ = server_task.await.unwrap();

        // 2. Hostname mismatch must fail with NotValidForNameContext.
        let valid_ca_connector = TlsConnector::from(make_client_config(
            active_provider(),
            KeyType::EcdsaP256,
            &[&version::TLS13],
        ));
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });

        let err = valid_ca_connector
            .connect(
                ServerName::try_from("wrong-host.invalid").unwrap(),
                client_io,
            )
            .await
            .expect_err("hostname mismatch must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let inner = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<Error>())
            .expect("io::Error must wrap rustls::Error");
        assert!(matches!(
            inner,
            Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
        ));
        let _ = server_task.await.unwrap();
    })
    .await
    .expect("certificate rejection test timed out");
}

#[tokio::test]
async fn async_backpressure_and_short_writes_preserve_byte_integrity() {
    timeout(TEST_TIMEOUT, async {
        let client_cfg =
            make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let server_cfg =
            make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);

        let connector = TlsConnector::from(client_cfg);
        let acceptor = TlsAcceptor::from(server_cfg);

        // Tight 256-byte duplex buffer + forced short reads (23 B), short writes (17 B),
        // periodic Poll::Pending, and small rustls internal buffer limits (4 KiB).
        let (raw_client, raw_server) = tokio::io::duplex(256);
        let client_io = BackpressureIo::new(raw_client, 23, 17);
        let server_io = BackpressureIo::new(raw_server, 19, 13);

        let c2s_payload = deterministic_payload(96 * 1024, 0x3a);
        let s2c_payload = deterministic_payload(96 * 1024, 0x95);

        let expected_c2s = c2s_payload.clone();
        let server_send = s2c_payload.clone();
        let server_task = tokio::spawn(async move {
            let server_tls = acceptor
                .accept_with(server_io, |conn| conn.set_buffer_limit(Some(4096)))
                .await
                .unwrap();
            let (mut reader, mut writer) = tokio::io::split(server_tls);

            let read_fut = async {
                let mut got = Vec::with_capacity(expected_c2s.len());
                reader
                    .read_to_end(&mut got)
                    .await
                    .unwrap();
                got
            };
            let write_fut = async {
                // Exercise vectored writes across small slices under backpressure.
                let mut offset = 0usize;
                while offset < server_send.len() {
                    let end1 = (offset + 509).min(server_send.len());
                    let end2 = (end1 + 733).min(server_send.len());
                    let slices = [
                        IoSlice::new(&server_send[offset..end1]),
                        IoSlice::new(&server_send[end1..end2]),
                    ];
                    let n = writer
                        .write_vectored(&slices)
                        .await
                        .unwrap();
                    assert!(n > 0);
                    offset += n;
                }
                writer.flush().await.unwrap();
                writer.shutdown().await.unwrap();
            };

            let (got, ()) = tokio::join!(read_fut, write_fut);
            assert_eq!(got.len(), expected_c2s.len());
            assert_eq!(got, expected_c2s);
        });

        let client_tls = connector
            .connect_with(localhost(), client_io, |conn| {
                conn.set_buffer_limit(Some(4096));
            })
            .await
            .unwrap();
        let (mut reader, mut writer) = tokio::io::split(client_tls);

        let read_fut = async {
            let mut got = Vec::with_capacity(s2c_payload.len());
            reader
                .read_to_end(&mut got)
                .await
                .unwrap();
            got
        };
        let write_fut = async {
            writer
                .write_all(&c2s_payload)
                .await
                .unwrap();
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
        };

        let (got, ()) = tokio::join!(read_fut, write_fut);
        assert_eq!(got.len(), s2c_payload.len());
        assert_eq!(got, s2c_payload);

        server_task.await.unwrap();
    })
    .await
    .expect("backpressure and short-write test timed out");
}

#[tokio::test]
async fn async_close_notify_eof_and_premature_truncation_errors() {
    timeout(TEST_TIMEOUT, async {
        let client_cfg =
            make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let server_cfg =
            make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let connector = TlsConnector::from(client_cfg);
        let acceptor = TlsAcceptor::from(server_cfg);

        // 1. Clean close_notify produces Ok(0) EOF after payload.
        {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let acceptor = acceptor.clone();
            let server_task = tokio::spawn(async move {
                let mut tls = acceptor
                    .accept(server_io)
                    .await
                    .unwrap();
                tls.write_all(b"clean-shutdown-body")
                    .await
                    .unwrap();
                tls.flush().await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let mut tls = connector
                .connect(localhost(), client_io)
                .await
                .unwrap();
            let mut out = Vec::new();
            tls.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"clean-shutdown-body");
            let mut extra = [0u8; 4];
            assert_eq!(tls.read(&mut extra).await.unwrap(), 0);
            server_task.await.unwrap();
        }

        // 2. Dropping raw transport without close_notify yields UnexpectedEof error.
        {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let acceptor = acceptor.clone();
            let server_task = tokio::spawn(async move {
                let mut tls = acceptor
                    .accept(server_io)
                    .await
                    .unwrap();
                tls.write_all(b"truncated-body")
                    .await
                    .unwrap();
                tls.flush().await.unwrap();
                // Drop underlying stream directly without sending TLS close_notify.
                let (raw_io, _session) = tls.into_inner();
                drop(raw_io);
            });

            let mut tls = connector
                .connect(localhost(), client_io)
                .await
                .unwrap();
            let mut first = [0u8; 14];
            tls.read_exact(&mut first)
                .await
                .unwrap();
            assert_eq!(&first, b"truncated-body");

            let mut tail = [0u8; 8];
            let err = tls
                .read(&mut tail)
                .await
                .expect_err("closing transport without close_notify must error");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            server_task.await.unwrap();
        }

        // 3. Premature EOF during handshake (read EOF & write WriteZero).
        {
            let (client_io, server_io) = tokio::io::duplex(4096);
            drop(server_io);
            let err = connector
                .connect(localhost(), client_io)
                .await
                .expect_err("EOF before ServerHello must fail");
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ),
                "unexpected error kind: {:?}",
                err.kind()
            );

            let err = connector
                .connect(localhost(), EofIo)
                .await
                .expect_err("write-zero transport during handshake must fail");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        }
    })
    .await
    .expect("close_notify and truncation test timed out");
}

#[tokio::test]
async fn async_half_close_drains_remaining_data_without_deadlock() {
    timeout(TEST_TIMEOUT, async {
        let client_cfg =
            make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let server_cfg =
            make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let connector = TlsConnector::from(client_cfg);
        let acceptor = TlsAcceptor::from(server_cfg);

        let request_bytes = deterministic_payload(8 * 1024, 0x11);
        let response_bytes = deterministic_payload(32 * 1024, 0x77);

        // Case A: In-memory bounded duplex(512).
        {
            let (client_io, server_io) = tokio::io::duplex(512);
            let acceptor = acceptor.clone();
            let req_expected = request_bytes.clone();
            let resp_send = response_bytes.clone();

            let server_task = tokio::spawn(async move {
                let mut tls = acceptor
                    .accept(server_io)
                    .await
                    .unwrap();
                let mut got = Vec::new();
                tls.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, req_expected);

                // Write multi-record response AFTER peer has sent close_notify & half-closed.
                tls.write_all(&resp_send).await.unwrap();
                tls.flush().await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let mut tls = connector
                .connect(localhost(), client_io)
                .await
                .unwrap();
            tls.write_all(&request_bytes)
                .await
                .unwrap();
            tls.flush().await.unwrap();
            // Half-close client write direction (sends close_notify + duplex write shutdown).
            tls.shutdown().await.unwrap();

            // Client must still cleanly receive all remaining server data (via AsyncBufRead)
            // and server close_notify.
            let mut got_resp = Vec::new();
            tokio::io::copy_buf(&mut tls, &mut got_resp)
                .await
                .unwrap();
            assert_eq!(got_resp, response_bytes);
            server_task.await.unwrap();
        }

        // Case B: Real localhost TCP half-close (FIN in client->server direction).
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let req_expected = request_bytes.clone();
            let resp_send = response_bytes.clone();

            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut got = Vec::new();
                tls.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, req_expected);

                tls.write_all(&resp_send).await.unwrap();
                tls.flush().await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect(localhost(), tcp)
                .await
                .unwrap();
            tls.write_all(&request_bytes)
                .await
                .unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();

            let mut got_resp = Vec::new();
            tls.read_to_end(&mut got_resp)
                .await
                .unwrap();
            assert_eq!(got_resp, response_bytes);
            server_task.await.unwrap();
        }
    })
    .await
    .expect("half-close remaining-data test timed out");
}

#[tokio::test]
async fn async_lazy_config_acceptor_inspects_sni_and_completes() {
    timeout(TEST_TIMEOUT, async {
        let client_cfg =
            make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let server_cfg =
            make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
        let connector = TlsConnector::from(client_cfg);
        let (client_io, server_io) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let start = LazyConfigAcceptor::new(Acceptor::default(), server_io)
                .await
                .unwrap();
            assert_eq!(start.client_hello().server_name(), Some("localhost"));
            let mut tls = start
                .into_stream(server_cfg)
                .await
                .unwrap();
            let mut buf = [0u8; 9];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"lazy-ping");
            tls.write_all(b"lazy-pong")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
            let mut tail = [0u8; 4];
            assert_eq!(tls.read(&mut tail).await.unwrap(), 0);
        });

        let mut tls = connector
            .connect(localhost(), client_io)
            .await
            .unwrap();
        tls.write_all(b"lazy-ping")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp)
            .await
            .unwrap();
        assert_eq!(resp, b"lazy-pong");
        tls.shutdown().await.unwrap();

        server_task.await.unwrap();
    })
    .await
    .expect("lazy config acceptor test timed out");
}

// ============================================================================
// R3 regressions: post-handshake AsyncWrite zero-progress & real backpressure
// ============================================================================

#[derive(Default)]
struct CountingWakeState {
    wakes: AtomicUsize,
}

fn counting_waker(state: &Arc<CountingWakeState>) -> Waker {
    fn clone_raw(ptr: *const ()) -> RawWaker {
        let arc = unsafe { Arc::from_raw(ptr as *const CountingWakeState) };
        let cloned = arc.clone();
        core::mem::forget(arc);
        RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
    }
    fn wake_raw(ptr: *const ()) {
        let arc = unsafe { Arc::from_raw(ptr as *const CountingWakeState) };
        arc.wakes.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref_raw(ptr: *const ()) {
        let arc = unsafe { Arc::from_raw(ptr as *const CountingWakeState) };
        arc.wakes.fetch_add(1, Ordering::SeqCst);
        core::mem::forget(arc);
    }
    fn drop_raw(ptr: *const ()) {
        let _ = unsafe { Arc::from_raw(ptr as *const CountingWakeState) };
    }
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(clone_raw, wake_raw, wake_by_ref_raw, drop_raw);

    let ptr = Arc::into_raw(state.clone()) as *const ();
    unsafe { Waker::from_raw(RawWaker::new(ptr, &VTABLE)) }
}

enum WriteGateMode {
    PassThrough,
    LimitedPassThrough(usize),
    WriteZero,
    /// Returns `Poll::Pending` and stores the caller's waker without self-waking.
    PendingGate,
}

struct WriteGateState {
    mode: WriteGateMode,
    write_calls: usize,
    write_zero_hits: usize,
    pending_hits: usize,
    saved_waker: Option<Waker>,
}

impl WriteGateState {
    fn new() -> Self {
        Self {
            mode: WriteGateMode::PassThrough,
            write_calls: 0,
            write_zero_hits: 0,
            pending_hits: 0,
            saved_waker: None,
        }
    }
}

struct WriteGatedIo<T> {
    inner: T,
    state: Arc<Mutex<WriteGateState>>,
}

impl<T> WriteGatedIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<WriteGateState>>) {
        let state = Arc::new(Mutex::new(WriteGateState::new()));
        (
            Self {
                inner,
                state: state.clone(),
            },
            state,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteGatedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteGatedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock().unwrap();
        st.write_calls += 1;
        match st.mode {
            WriteGateMode::PassThrough => {
                drop(st);
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            WriteGateMode::LimitedPassThrough(max_len) => {
                drop(st);
                let len = buf.len().min(max_len);
                Pin::new(&mut self.inner).poll_write(cx, &buf[..len])
            }
            WriteGateMode::WriteZero => {
                st.write_zero_hits += 1;
                Poll::Ready(Ok(0))
            }
            WriteGateMode::PendingGate => {
                st.pending_hits += 1;
                st.saved_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn establish_write_gated_pair() -> (
    rustls::tokio::client::TlsStream<WriteGatedIo<tokio::io::DuplexStream>>,
    Arc<Mutex<WriteGateState>>,
    rustls::tokio::server::TlsStream<tokio::io::DuplexStream>,
) {
    let client_cfg = make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let server_cfg = make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let connector = TlsConnector::from(client_cfg);
    let acceptor = TlsAcceptor::from(server_cfg);

    let (client_raw, server_raw) = tokio::io::duplex(4096);
    let (client_io, gate) = WriteGatedIo::new(client_raw);

    let (client_tls, server_tls) = tokio::join!(
        connector.connect(localhost(), client_io),
        acceptor.accept(server_raw),
    );
    (client_tls.unwrap(), gate, server_tls.unwrap())
}

async fn run_full_buffer_write_zero_case(vectored: bool) {
    let (mut client_tls, gate, mut server_tls) = establish_write_gated_pair().await;
    assert!(!client_tls.get_ref().1.is_handshaking());
    client_tls
        .get_mut()
        .1
        .set_buffer_limit(Some(64));

    let wake_state = Arc::new(CountingWakeState::default());
    let waker = counting_waker(&wake_state);
    let mut cx = Context::from_waker(&waker);

    // Empty input returns Ready(Ok(0)) without touching transport.
    let calls_before_empty = gate.lock().unwrap().write_calls;
    let empty_res = if vectored {
        let empty_slices = [IoSlice::new(&[]), IoSlice::new(&[])];
        Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &empty_slices)
    } else {
        Pin::new(&mut client_tls).poll_write(&mut cx, &[])
    };
    assert!(matches!(empty_res, Poll::Ready(Ok(0))));
    assert_eq!(gate.lock().unwrap().write_calls, calls_before_empty);

    // Inject underlying Ready(Ok(0)) without registering any waker.
    gate.lock().unwrap().mode = WriteGateMode::WriteZero;

    let payload = deterministic_payload(128, if vectored { 0x52 } else { 0x41 });
    // 1) First poll accepts 64 bytes into rustls, then transport returns Ready(Ok(0)).
    // Must return Ready(Ok(64)) so accepted bytes are neither lost nor duplicated.
    let first_res = if vectored {
        let first_slices = [IoSlice::new(&payload[..40]), IoSlice::new(&payload[40..96])];
        Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &first_slices)
    } else {
        Pin::new(&mut client_tls).poll_write(&mut cx, &payload)
    };
    match first_res {
        Poll::Ready(Ok(n)) => assert_eq!(n, 64),
        other => panic!("expected Ready(Ok(64)) for accepted prefix, got {other:?}"),
    }
    assert!(
        gate.lock().unwrap().write_zero_hits >= 1,
        "WriteZero injection must hit on first poll"
    );

    // 2) Buffer is now full (`wants_write() == true`, `writer().write() == Ok(0)`).
    // Transport returns Ready(Ok(0)) without registering a waker.
    // Must return Ready(Ok(0)) immediately instead of unregistered Poll::Pending.
    let hits_before = gate.lock().unwrap().write_zero_hits;
    let second_res = if vectored {
        let rem_slices = [IoSlice::new(&payload[64..96]), IoSlice::new(&payload[96..])];
        Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &rem_slices)
    } else {
        Pin::new(&mut client_tls).poll_write(&mut cx, &payload[64..])
    };
    match second_res {
        Poll::Ready(Ok(0)) => {}
        other => panic!(
            "full buffer + transport Ready(Ok(0)) ({}) must return Ready(Ok(0)), got {other:?}",
            if vectored { "vectored" } else { "plain" }
        ),
    }
    assert!(
        gate.lock().unwrap().write_zero_hits > hits_before,
        "WriteZero injection must hit on full-buffer poll"
    );
    assert_eq!(wake_state.wakes.load(Ordering::SeqCst), 0);

    if !vectored {
        // AsyncWriteExt::write_all must fail boundedly with WriteZero.
        let err = client_tls
            .write_all(&payload[64..])
            .await
            .expect_err("write_all on WriteZero transport must fail");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    // Re-enable transport and verify exact 64 accepted bytes arrive without loss/duplication.
    gate.lock().unwrap().mode = WriteGateMode::PassThrough;
    client_tls.flush().await.unwrap();
    client_tls.shutdown().await.unwrap();

    let mut received = Vec::new();
    server_tls
        .read_to_end(&mut received)
        .await
        .unwrap();
    assert_eq!(received, &payload[..64]);
}

#[tokio::test]
async fn async_write_full_buffer_transport_write_zero_plain() {
    timeout(TEST_TIMEOUT, run_full_buffer_write_zero_case(false))
        .await
        .expect("full-buffer plain WriteZero regression timed out");
}

#[tokio::test]
async fn async_write_full_buffer_transport_write_zero_vectored() {
    timeout(TEST_TIMEOUT, run_full_buffer_write_zero_case(true))
        .await
        .expect("full-buffer vectored WriteZero regression timed out");
}

// Independent OS-thread watchdog so an in-poll infinite loop (old R3 behavior)
// deterministically fails within 500ms instead of hanging the Tokio worker thread.
async fn run_zero_capacity_watchdog_case(vectored: bool) {
    let (mut client_tls, _gate, _server_tls) = establish_write_gated_pair().await;
    assert!(!client_tls.get_ref().1.is_handshaking());
    assert!(
        !client_tls.get_ref().1.wants_write(),
        "post-handshake stream must have no pending TLS records"
    );
    client_tls
        .get_mut()
        .1
        .set_buffer_limit(Some(0));

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let wake_state = Arc::new(CountingWakeState::default());
        let waker = counting_waker(&wake_state);
        let mut cx = Context::from_waker(&waker);
        let poll_res = if vectored {
            let slices = [IoSlice::new(b"abc"), IoSlice::new(b"def")];
            Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &slices)
        } else {
            Pin::new(&mut client_tls).poll_write(&mut cx, b"abcdef")
        };
        let _ = tx.send((
            matches!(poll_res, Poll::Ready(Ok(0))),
            format!("{poll_res:?}"),
            wake_state.wakes.load(Ordering::SeqCst),
        ));
    });

    let (is_ready_zero, debug_str, wakes) = rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_else(|_| {
            panic!(
                "watchdog fired: {} hung in infinite loop with zero-capacity buffer limit",
                if vectored {
                    "poll_write_vectored"
                } else {
                    "poll_write"
                }
            )
        });
    handle.join().unwrap();
    assert!(
        is_ready_zero,
        "zero-capacity buffer limit must return Ready(Ok(0)), got {debug_str}"
    );
    assert_eq!(wakes, 0);
}

#[tokio::test]
async fn async_write_zero_capacity_buffer_limit_plain() {
    run_zero_capacity_watchdog_case(false).await;
}

#[tokio::test]
async fn async_write_zero_capacity_buffer_limit_vectored() {
    run_zero_capacity_watchdog_case(true).await;
}

#[tokio::test]
async fn async_write_real_pending_backpressure_and_normal_control() {
    timeout(TEST_TIMEOUT, async {
        // Real non-self-waking Pending backpressure for both plain and vectored writes,
        // plus normal passthrough control verification.
        for vectored in [false, true] {
            let (mut client_tls, gate, mut server_tls) = establish_write_gated_pair().await;
            client_tls
                .get_mut()
                .1
                .set_buffer_limit(Some(64));

            let payload = deterministic_payload(192, if vectored { 0x61 } else { 0x71 });
            let wake_state = Arc::new(CountingWakeState::default());
            let waker = counting_waker(&wake_state);
            let mut cx = Context::from_waker(&waker);

            // Activate real non-self-waking Pending gate.
            gate.lock().unwrap().mode = WriteGateMode::PendingGate;

            // 1) First poll accepts 64 bytes into rustls, then transport returns Pending.
            let n1 = if vectored {
                let slices = [IoSlice::new(&payload[..30]), IoSlice::new(&payload[30..96])];
                match Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &slices) {
                    Poll::Ready(Ok(n)) => n,
                    other => panic!("expected Ready(Ok(64)), got {other:?}"),
                }
            } else {
                match Pin::new(&mut client_tls).poll_write(&mut cx, &payload) {
                    Poll::Ready(Ok(n)) => n,
                    other => panic!("expected Ready(Ok(64)), got {other:?}"),
                }
            };
            assert_eq!(n1, 64);
            assert_eq!(wake_state.wakes.load(Ordering::SeqCst), 0);

            // 2) Buffer is now full; next poll must return genuine Poll::Pending
            // with waker registered by transport and ZERO self-wakes.
            let pending_before = gate.lock().unwrap().pending_hits;
            let poll2 = if vectored {
                let slices = [
                    IoSlice::new(&payload[64..128]),
                    IoSlice::new(&payload[128..]),
                ];
                Pin::new(&mut client_tls).poll_write_vectored(&mut cx, &slices)
            } else {
                Pin::new(&mut client_tls).poll_write(&mut cx, &payload[64..])
            };
            assert!(
                matches!(poll2, Poll::Pending),
                "real backpressure must return Poll::Pending, got {poll2:?}"
            );
            assert!(gate.lock().unwrap().pending_hits > pending_before);
            assert_eq!(
                wake_state.wakes.load(Ordering::SeqCst),
                0,
                "Pending backpressure must not busy-spin via self-wakeup"
            );

            // 3) External readiness signal releases the gate with short transport writes (19 B)
            // and invokes the stored waker.
            let saved_waker = {
                let mut st = gate.lock().unwrap();
                st.mode = WriteGateMode::LimitedPassThrough(19);
                st.saved_waker
                    .take()
                    .expect("transport must have stored waker")
            };
            saved_waker.wake();
            assert_eq!(wake_state.wakes.load(Ordering::SeqCst), 1);

            // 4) Drive remaining payload + normal control tail through the stream and verify
            // exact byte integrity on the server side (no loss, no duplication).
            let mut offset = n1;
            while offset < payload.len() {
                let n = if vectored {
                    let mid = (offset + 37).min(payload.len());
                    let slices = [
                        IoSlice::new(&payload[offset..mid]),
                        IoSlice::new(&payload[mid..]),
                    ];
                    client_tls
                        .write_vectored(&slices)
                        .await
                        .unwrap()
                } else {
                    client_tls
                        .write(&payload[offset..])
                        .await
                        .unwrap()
                };
                assert!(n > 0);
                offset += n;
            }

            // Normal control write with full passthrough.
            gate.lock().unwrap().mode = WriteGateMode::PassThrough;
            let control_tail = b"-normal-control-tail";
            client_tls
                .write_all(control_tail)
                .await
                .unwrap();
            client_tls.flush().await.unwrap();
            client_tls.shutdown().await.unwrap();

            let mut expected = payload.clone();
            expected.extend_from_slice(control_tail);
            let mut received = Vec::new();
            server_tls
                .read_to_end(&mut received)
                .await
                .unwrap();
            assert_eq!(received, expected);
        }
    })
    .await
    .expect("real Pending backpressure test timed out");
}

// ============================================================================
// R4 regressions: client & server poll_read must preserve prefix AND errors
// ============================================================================

#[derive(Clone, Copy)]
enum ReadFault {
    ErrorOnce(io::ErrorKind),
    CorruptTlsRecordOnce,
}

struct ReadFaultState {
    armed: bool,
    saw_data_after_arm: bool,
    fault: Option<ReadFault>,
    fault_hits: usize,
    eof_after_fault: bool,
}

impl ReadFaultState {
    fn new() -> Self {
        Self {
            armed: false,
            saw_data_after_arm: false,
            fault: None,
            fault_hits: 0,
            eof_after_fault: false,
        }
    }

    fn arm(&mut self, fault: ReadFault) {
        self.armed = true;
        self.saw_data_after_arm = false;
        self.fault = Some(fault);
        self.fault_hits = 0;
        self.eof_after_fault = false;
    }
}

struct ReadFaultIo<T> {
    inner: T,
    state: Arc<Mutex<ReadFaultState>>,
}

impl<T> ReadFaultIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<ReadFaultState>>) {
        let state = Arc::new(Mutex::new(ReadFaultState::new()));
        (
            Self {
                inner,
                state: state.clone(),
            },
            state,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ReadFaultIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().unwrap();
        if st.eof_after_fault {
            return Poll::Ready(Ok(()));
        }
        if st.armed && st.saw_data_after_arm {
            if let Some(fault) = st.fault.take() {
                st.fault_hits += 1;
                st.eof_after_fault = true;
                return match fault {
                    ReadFault::ErrorOnce(kind) => {
                        Poll::Ready(Err(io::Error::new(kind, "injected transport read fault")))
                    }
                    ReadFault::CorruptTlsRecordOnce => {
                        // Valid TLS 1.3 ApplicationData header (24-byte bogus ciphertext) -> DecryptError.
                        let mut corrupt = [0xAAu8; 5 + 24];
                        corrupt[0] = 0x17;
                        corrupt[1] = 0x03;
                        corrupt[2] = 0x03;
                        corrupt[3] = 0x00;
                        corrupt[4] = 24;
                        let n = buf.remaining().min(corrupt.len());
                        buf.put_slice(&corrupt[..n]);
                        Poll::Ready(Ok(()))
                    }
                };
            }
        }
        let armed = st.armed;
        drop(st);

        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if armed && matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.state
                .lock()
                .unwrap()
                .saw_data_after_arm = true;
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ReadFaultIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Establishes a post-handshake TLS pair with both directions warmed up (draining any
/// post-handshake TLS 1.3 NewSessionTicket messages) and fault injection attached to
/// either the client or server transport.
async fn establish_read_fault_client() -> (
    rustls::tokio::client::TlsStream<ReadFaultIo<tokio::io::DuplexStream>>,
    Arc<Mutex<ReadFaultState>>,
    rustls::tokio::server::TlsStream<tokio::io::DuplexStream>,
) {
    let client_cfg = make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let server_cfg = make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let connector = TlsConnector::from(client_cfg);
    let acceptor = TlsAcceptor::from(server_cfg);

    let (client_raw, server_raw) = tokio::io::duplex(4096);
    let (client_io, fault_state) = ReadFaultIo::new(client_raw);

    let (client_res, server_res) = tokio::join!(
        connector.connect(localhost(), client_io),
        acceptor.accept(server_raw),
    );
    let (mut client_tls, mut server_tls) = (client_res.unwrap(), server_res.unwrap());

    // Warmup exchange to drain any post-handshake tickets cleanly before arming faults.
    server_tls
        .write_all(b"w")
        .await
        .unwrap();
    server_tls.flush().await.unwrap();
    let mut b = [0u8; 1];
    client_tls
        .read_exact(&mut b)
        .await
        .unwrap();
    assert_eq!(&b, b"w");

    (client_tls, fault_state, server_tls)
}

async fn establish_read_fault_server() -> (
    rustls::tokio::client::TlsStream<tokio::io::DuplexStream>,
    rustls::tokio::server::TlsStream<ReadFaultIo<tokio::io::DuplexStream>>,
    Arc<Mutex<ReadFaultState>>,
) {
    let client_cfg = make_client_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let server_cfg = make_server_config(active_provider(), KeyType::EcdsaP256, &[&version::TLS13]);
    let connector = TlsConnector::from(client_cfg);
    let acceptor = TlsAcceptor::from(server_cfg);

    let (client_raw, server_raw) = tokio::io::duplex(4096);
    let (server_io, fault_state) = ReadFaultIo::new(server_raw);

    let (client_res, server_res) = tokio::join!(
        connector.connect(localhost(), client_raw),
        acceptor.accept(server_io),
    );
    let (mut client_tls, mut server_tls) = (client_res.unwrap(), server_res.unwrap());

    client_tls
        .write_all(b"w")
        .await
        .unwrap();
    client_tls.flush().await.unwrap();
    let mut b = [0u8; 1];
    server_tls
        .read_exact(&mut b)
        .await
        .unwrap();
    assert_eq!(&b, b"w");

    (client_tls, server_tls, fault_state)
}

#[tokio::test]
async fn async_read_client_short_data_then_connection_aborted_preserves_prefix_and_error() {
    timeout(TEST_TIMEOUT, async {
        let (mut client_tls, fault_state, mut server_tls) = establish_read_fault_client().await;
        let prefix = b"client-short-prefix";

        server_tls
            .write_all(prefix)
            .await
            .unwrap();
        server_tls.flush().await.unwrap();
        fault_state
            .lock()
            .unwrap()
            .arm(ReadFault::ErrorOnce(io::ErrorKind::ConnectionAborted));

        let mut got = Vec::new();
        let err = client_tls
            .read_to_end(&mut got)
            .await
            .expect_err("ConnectionAborted after short data must not be reported as clean EOF");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(got, prefix);
        assert_eq!(
            fault_state.lock().unwrap().fault_hits,
            1,
            "ConnectionAborted injection must have fired"
        );
    })
    .await
    .expect("client ConnectionAborted regression timed out");
}

#[tokio::test]
async fn async_read_server_short_data_then_connection_aborted_preserves_prefix_and_error() {
    timeout(TEST_TIMEOUT, async {
        let (mut client_tls, mut server_tls, fault_state) = establish_read_fault_server().await;
        let prefix = b"server-short-prefix";

        client_tls
            .write_all(prefix)
            .await
            .unwrap();
        client_tls.flush().await.unwrap();
        fault_state
            .lock()
            .unwrap()
            .arm(ReadFault::ErrorOnce(io::ErrorKind::ConnectionAborted));

        let mut got = Vec::new();
        let err = server_tls
            .read_to_end(&mut got)
            .await
            .expect_err("ConnectionAborted after short data must not be reported as clean EOF");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(got, prefix);
        assert_eq!(
            fault_state.lock().unwrap().fault_hits,
            1,
            "ConnectionAborted injection must have fired"
        );
    })
    .await
    .expect("server ConnectionAborted regression timed out");
}

#[tokio::test]
async fn async_read_both_sides_short_data_then_one_shot_reset_and_corrupt_record() {
    timeout(TEST_TIMEOUT, async {
        // 1. Client: short data followed by one-shot ConnectionReset.
        {
            let (mut client_tls, fault_state, mut server_tls) = establish_read_fault_client().await;
            let prefix = b"client-reset-prefix";
            server_tls
                .write_all(prefix)
                .await
                .unwrap();
            server_tls.flush().await.unwrap();
            fault_state
                .lock()
                .unwrap()
                .arm(ReadFault::ErrorOnce(io::ErrorKind::ConnectionReset));

            let mut got = Vec::new();
            let err = client_tls
                .read_to_end(&mut got)
                .await
                .expect_err("one-shot ConnectionReset must surface");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(got, prefix);
            assert_eq!(fault_state.lock().unwrap().fault_hits, 1);
        }

        // 2. Server: short data followed by one-shot ConnectionReset.
        {
            let (mut client_tls, mut server_tls, fault_state) = establish_read_fault_server().await;
            let prefix = b"server-reset-prefix";
            client_tls
                .write_all(prefix)
                .await
                .unwrap();
            client_tls.flush().await.unwrap();
            fault_state
                .lock()
                .unwrap()
                .arm(ReadFault::ErrorOnce(io::ErrorKind::ConnectionReset));

            let mut got = Vec::new();
            let err = server_tls
                .read_to_end(&mut got)
                .await
                .expect_err("one-shot ConnectionReset must surface");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(got, prefix);
            assert_eq!(fault_state.lock().unwrap().fault_hits, 1);
        }

        // 3. Client: short data followed by corrupt TLS record (InvalidData / DecryptError).
        {
            let (mut client_tls, fault_state, mut server_tls) = establish_read_fault_client().await;
            let prefix = b"client-corrupt-prefix";
            server_tls
                .write_all(prefix)
                .await
                .unwrap();
            server_tls.flush().await.unwrap();
            fault_state
                .lock()
                .unwrap()
                .arm(ReadFault::CorruptTlsRecordOnce);

            let mut got = Vec::new();
            let err = client_tls
                .read_to_end(&mut got)
                .await
                .expect_err("corrupt TLS record must surface as InvalidData");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<Error>())
                    .is_some(),
                "expected wrapped rustls::Error"
            );
            assert_eq!(got, prefix);
            assert_eq!(fault_state.lock().unwrap().fault_hits, 1);
        }

        // 4. Server: short data followed by corrupt TLS record (InvalidData / DecryptError).
        {
            let (mut client_tls, mut server_tls, fault_state) = establish_read_fault_server().await;
            let prefix = b"server-corrupt-prefix";
            client_tls
                .write_all(prefix)
                .await
                .unwrap();
            client_tls.flush().await.unwrap();
            fault_state
                .lock()
                .unwrap()
                .arm(ReadFault::CorruptTlsRecordOnce);

            let mut got = Vec::new();
            let err = server_tls
                .read_to_end(&mut got)
                .await
                .expect_err("corrupt TLS record must surface as InvalidData");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<Error>())
                    .is_some(),
                "expected wrapped rustls::Error"
            );
            assert_eq!(got, prefix);
            assert_eq!(fault_state.lock().unwrap().fault_hits, 1);
        }
    })
    .await
    .expect("co-origin read error regression timed out");
}

#[tokio::test]
async fn async_read_both_sides_clean_close_notify_and_true_eof_controls() {
    timeout(TEST_TIMEOUT, async {
        // 1. Client & Server clean close_notify after short prefix.
        {
            let (mut client_tls, _fault_state, mut server_tls) =
                establish_read_fault_client().await;
            server_tls
                .write_all(b"clean-client-read")
                .await
                .unwrap();
            server_tls.flush().await.unwrap();
            server_tls.shutdown().await.unwrap();

            let mut got = Vec::new();
            client_tls
                .read_to_end(&mut got)
                .await
                .unwrap();
            assert_eq!(got, b"clean-client-read");
            let mut extra = [0u8; 4];
            assert_eq!(
                client_tls
                    .read(&mut extra)
                    .await
                    .unwrap(),
                0
            );
        }
        {
            let (mut client_tls, mut server_tls, _fault_state) =
                establish_read_fault_server().await;
            client_tls
                .write_all(b"clean-server-read")
                .await
                .unwrap();
            client_tls.flush().await.unwrap();
            client_tls.shutdown().await.unwrap();

            let mut got = Vec::new();
            server_tls
                .read_to_end(&mut got)
                .await
                .unwrap();
            assert_eq!(got, b"clean-server-read");
            let mut extra = [0u8; 4];
            assert_eq!(
                server_tls
                    .read(&mut extra)
                    .await
                    .unwrap(),
                0
            );
        }

        // 2. Client & Server true transport EOF without close_notify after short prefix.
        {
            let (mut client_tls, _fault_state, mut server_tls) =
                establish_read_fault_client().await;
            server_tls
                .write_all(b"unclean-client-read")
                .await
                .unwrap();
            server_tls.flush().await.unwrap();
            let (raw, _sess) = server_tls.into_inner();
            drop(raw);

            let mut got = Vec::new();
            let err = client_tls
                .read_to_end(&mut got)
                .await
                .expect_err("true EOF without close_notify must yield UnexpectedEof");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(got, b"unclean-client-read");
        }
        {
            let (mut client_tls, mut server_tls, _fault_state) =
                establish_read_fault_server().await;
            client_tls
                .write_all(b"unclean-server-read")
                .await
                .unwrap();
            client_tls.flush().await.unwrap();
            let (raw, _sess) = client_tls.into_inner();
            drop(raw);

            let mut got = Vec::new();
            let err = server_tls
                .read_to_end(&mut got)
                .await
                .expect_err("true EOF without close_notify must yield UnexpectedEof");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(got, b"unclean-server-read");
        }

        // 3. AsyncBufRead (copy_buf) also observes prefix + ConnectionAborted cleanly.
        {
            let (mut client_tls, fault_state, mut server_tls) = establish_read_fault_client().await;
            let prefix = b"bufread-prefix";
            server_tls
                .write_all(prefix)
                .await
                .unwrap();
            server_tls.flush().await.unwrap();
            fault_state
                .lock()
                .unwrap()
                .arm(ReadFault::ErrorOnce(io::ErrorKind::ConnectionAborted));

            let mut got = Vec::new();
            let err = tokio::io::copy_buf(&mut client_tls, &mut got)
                .await
                .expect_err("copy_buf must observe ConnectionAborted after prefix");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(got, prefix);
            assert_eq!(fault_state.lock().unwrap().fault_hits, 1);
        }
    })
    .await
    .expect("clean close_notify and true EOF control test timed out");
}
