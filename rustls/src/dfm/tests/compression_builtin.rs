use alloc::vec;
#[cfg(feature = "brotli")]
use alloc::vec::Vec;

use pki_types::ServerName;

use super::compression::build_exact_len_cert_chain_and_ocsp;
use super::support::*;
use super::*;
#[cfg(feature = "zlib")]
use crate::dfm::DfmExtensionTemplate;
use crate::dfm::{DfmProfile, default_provider};
use crate::enums::CertificateCompressionAlgorithm;
use crate::msgs::codec::Codec;
use crate::{Error, PeerMisbehaved, version};

#[cfg(feature = "brotli")]
fn brotli_encode_exact_with_wbits(data: &[u8], wbits: u32, non_last_metablock: bool) -> Vec<u8> {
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
            ((1 << 18)..=crate::dfm::compress::DFM_BROTLI_MAX_WORKING_MEMORY_BYTES).contains(&peak),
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
