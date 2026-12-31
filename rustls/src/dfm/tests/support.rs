use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use std::sync::Mutex;

use ring::digest::{SHA256, digest as sha256_digest};

use super::*;
use crate::dfm::{
    DfmAlpsSpec, DfmCipherSuiteEntry, DfmEchGreaseSpec, DfmExtensionTemplate, DfmKeyShareEntry,
    DfmNamedGroupEntry, DfmProfile, DfmRawExtension, DfmSessionIdMode, DfmSignatureSchemeEntry,
    DfmVersionEntry, default_provider, is_grease,
};
use crate::enums::{CertificateCompressionAlgorithm, SignatureScheme};
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{
    Compression, ECPointFormat, ExtensionType, NamedGroup, PskKeyExchangeMode,
};
use crate::msgs::handshake::{KeyShareEntry, Random, ServerExtensions, SessionId};
use crate::msgs::message::PlainMessage;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
use crate::{CipherSuite, Error, KeyLog, ProtocolVersion};

// ------------------------------------------------------------------------
// Independent raw TLS ClientHello wire parser + JA3 / JA4 verifier
// (Does NOT use rustls's own ClientHelloPayload::read decoder!)
// ------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct RawParsedClientHello {
    pub(super) handshake_len: usize,
    pub(super) legacy_version: u16,
    pub(super) random: [u8; 32],
    pub(super) session_id: Vec<u8>,
    pub(super) cipher_suites: Vec<u16>,
    pub(super) compression_methods: Vec<u8>,
    pub(super) extensions: Vec<(u16, Vec<u8>)>,
}

impl RawParsedClientHello {
    pub(super) fn ext(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, data)| data.as_slice())
    }

    pub(super) fn extension_types(&self) -> Vec<u16> {
        self.extensions
            .iter()
            .map(|(t, _)| *t)
            .collect()
    }

    pub(super) fn supported_groups(&self) -> Option<Vec<u16>> {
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

    pub(super) fn ec_point_formats(&self) -> Option<Vec<u8>> {
        let body = self.ext(11)?;
        assert!(!body.is_empty());
        let list_len = body[0] as usize;
        assert_eq!(body.len(), 1 + list_len);
        Some(body[1..].to_vec())
    }

    pub(super) fn signature_algorithms(&self) -> Option<Vec<u16>> {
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

    pub(super) fn supported_versions(&self) -> Option<Vec<u16>> {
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

    pub(super) fn key_shares(&self) -> Option<Vec<(u16, Vec<u8>)>> {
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

    pub(super) fn alpn(&self) -> Option<Vec<Vec<u8>>> {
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

    pub(super) fn ja3(&self) -> (String, String) {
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

    pub(super) fn ja4(&self) -> String {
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

pub(super) fn sha256_12(input: &str) -> String {
    let d = sha256_digest(&SHA256, input.as_bytes());
    d.as_ref()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Minimal pure-Rust RFC 1321 MD5 for offline JA3 verification in tests.
pub(super) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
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
pub(super) fn parse_raw_client_hello(wire: &[u8]) -> RawParsedClientHello {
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
    let body_len =
        ((hs_stream[1] as usize) << 16) | ((hs_stream[2] as usize) << 8) | (hs_stream[3] as usize);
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
pub(super) fn chrome_159_synthetic_profile() -> DfmProfile {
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
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
            DfmCipherSuiteEntry::Suite(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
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

pub(super) const CHROME_159_GOLDEN_JA3_CANONICAL: &str = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-51764-65037,4588-29-23-24,0";
pub(super) const CHROME_159_GOLDEN_JA3_MD5: &str = "b5528a804c15ae4de2f50a4b4d979bcc";
pub(super) const CHROME_159_GOLDEN_JA4: &str = "t13d1517h2_8daaf6152771_922a85523ee2";

/// Encodes `input` as a strictly RFC 7932 compliant Brotli byte stream using
/// `WBITS = 16` and standard uncompressed meta-blocks (`ISLAST = 0`, `MNIBBLES = 4`,
/// `ISUNCOMPRESSED = 1`), terminated by an empty final meta-block (`ISLAST = 1`,
/// `ISLASTEMPTY = 1`, byte `0x03`). Every output byte stream is valid RFC 7932 Brotli
/// decodable by any standard Brotli decoder.
pub(super) fn rfc7932_brotli_encode_uncompressed(input: &[u8]) -> Vec<u8> {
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
pub(super) fn rfc7932_brotli_decode_uncompressed(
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
pub(super) struct Rfc7932BrotliDecompressor;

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
pub(super) static RFC7932_BROTLI_DECOMPRESSOR: Rfc7932BrotliDecompressor =
    Rfc7932BrotliDecompressor;

pub(super) fn make_dfm_client_config(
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

pub(super) fn minimal_tls13_dfm_profile() -> DfmProfile {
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
pub(super) struct CaptureKeyLog {
    pub(super) server_hs_secret: Mutex<Option<Vec<u8>>>,
    pub(super) client_hs_secret: Mutex<Option<Vec<u8>>>,
    pub(super) client_app_secret: Mutex<Option<Vec<u8>>>,
    pub(super) server_app_secret: Mutex<Option<Vec<u8>>>,
    pub(super) master_secret: Mutex<Option<Vec<u8>>>,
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

/// Encodes a raw TLS record containing a ServerHello with an arbitrary extra
/// extension ID (including unknown / Raw / GREASE IDs) for C-09 echo tests.
pub(super) fn build_raw_server_hello_with_extra_ext(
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

/// Encodes a single TLS 1.3 handshake message (`typ || u24 len || body`).
pub(super) fn wrap_hs_msg(typ: u8, body: &[u8]) -> Vec<u8> {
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
pub(super) fn encode_raw_ee_hs(exts: &[(u16, &[u8])]) -> Vec<u8> {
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
pub(super) fn encode_selected_alpn_ext_body(proto: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + proto.len());
    ((1 + proto.len()) as u16).encode(&mut out);
    (proto.len() as u8).encode(&mut out);
    out.extend_from_slice(proto);
    out
}

pub(super) enum SyntheticCertFlight {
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
pub(super) fn drive_synthetic_tls13_flight_to_finished(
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
pub(super) fn drive_synthetic_tls13_flight_to_finished_with_ch_check(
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
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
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
            },
        ))),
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
    let finished_key =
        crate::tls13::key_schedule::hkdf_expand_label_block(expander.as_ref(), b"finished", &[]);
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
