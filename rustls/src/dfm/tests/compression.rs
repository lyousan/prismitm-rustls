use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use pki_types::{CertificateDer, ServerName};

use super::support::*;
use super::*;
use crate::dfm::{DfmError, DfmExtensionTemplate, default_provider};
use crate::enums::CertificateCompressionAlgorithm;
use crate::msgs::codec::Codec;
use crate::{CertificateError, Error, PeerMisbehaved, version};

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
                let off =
                    u32::from_be_bytes([input[i + 1], input[i + 2], input[i + 3], input[i + 4]])
                        as usize;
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
pub(super) fn build_exact_len_cert_chain_and_ocsp(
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
            Some(&[0x5a]),
        )
        .get_encoding()
        .len();
        if next_len + 15 <= target_len {
            certs.push(inter.clone());
        } else {
            break;
        }
    }
    let base_with_1b_ocsp =
        crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), Some(&[0x5a]))
            .get_encoding()
            .len();
    assert!(
        target_len >= base_with_1b_ocsp,
        "target_len {target_len} smaller than base {base_with_1b_ocsp}"
    );
    let ocsp = vec![0x5a; target_len - base_with_1b_ocsp + 1];
    let actual_len =
        crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), Some(&ocsp))
            .get_encoding()
            .len();
    assert_eq!(actual_len, target_len);
    (certs, key, ocsp)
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
            let client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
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
