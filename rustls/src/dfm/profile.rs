//! Strategy-only L1 ClientHello full-control profile and typed errors (ADR-0026).
//!
//! [`DfmProfile`] holds only structural templates and policy choices. It never
//! stores per-connection random material (`client_random`, `legacy_session_id`
//! bytes, ephemeral `key_share` keys, concrete GREASE codepoints, or ECH GREASE
//! payloads), resumption tickets, PSK binders, or real ECH inner ciphertexts.

use alloc::vec::Vec;
use core::fmt;

use crate::enums::{
    CertificateCompressionAlgorithm, CipherSuite, ProtocolVersion, SignatureScheme,
};
use crate::msgs::enums::{ECPointFormat, NamedGroup, PskKeyExchangeMode};

/// RFC 8701 GREASE 16-bit codepoints.
pub const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Hard per-extension payload limit in bytes for controlled unknown extension
/// passthrough (`DfmRawExtension`, ADR-0026 / C-09).
pub const MAX_RAW_EXTENSION_LEN: usize = 256;

/// Hard per-extension zero-payload limit for RFC 8701 GREASE extensions.
pub const MAX_GREASE_EXTENSION_PAYLOAD_LEN: usize = 32;

/// Hard payload length limit for synthetic ECH GREASE payloads.
pub const MAX_ECH_GREASE_PAYLOAD_LEN: u16 = 512;

/// Hard encapsulated key length limit for synthetic ECH GREASE `enc` fields.
pub const MAX_ECH_GREASE_ENC_LEN: u16 = 128;

/// Returns `true` if `value` is one of the 16 RFC 8701 GREASE codepoints.
#[inline]
pub const fn is_grease(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0x00ff)
}

/// Returns `true` if `suite` is an allowed advertise-only cipher suite
/// (4 static RSA + common TLS 1.2 CBC / DHE suites).
///
/// ponytail: Static RSA suites lack handshake signatures (ADR-0011 §7) and must
/// never be activated in `CryptoProvider`; TLS 1.2 CBC/DHE suites are omitted
/// by `ring` and remain advertise-only to match browser JA3/JA4 cipher hashes
/// while failing closed with [`DfmError::AdvertiseOnlyCipherSuiteSelected`] if
/// a peer actually selects one. Upgrade condition: never enable static RSA;
/// only activate CBC if a future ADR explicitly authorizes legacy CBC interop.
pub const fn is_advertise_only_cipher_suite(suite: CipherSuite) -> bool {
    matches!(
        suite,
        // 4 static RSA suites (never active: no handshake signature, ADR-0011 §7)
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA // 0x002f
            | CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA // 0x0035
            | CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256 // 0x009c
            | CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384 // 0x009d
            // Additional static RSA CBC SHA-256 suites
            | CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256 // 0x003c
            | CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256 // 0x003d
            // 10+ TLS 1.2 ECDHE / DHE CBC suites
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA // 0xc009
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA // 0xc00a
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA // 0xc013
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA // 0xc014
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 // 0xc023
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 // 0xc024
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 // 0xc027
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 // 0xc028
            | CipherSuite::TLS_DHE_DSS_WITH_AES_128_CBC_SHA // 0x0032
            | CipherSuite::TLS_DHE_RSA_WITH_AES_128_CBC_SHA // 0x0033
            | CipherSuite::TLS_DHE_DSS_WITH_AES_256_CBC_SHA // 0x0038
            | CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA // 0x0039
            | CipherSuite::TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 // 0x0067
            | CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 // 0x006b
            | CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 // 0x009e
            | CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 // 0x009f
            | CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA // 0x000a
    )
}

/// Returns `true` if `group` is an allowed advertise-only named group
/// (`P-521`, obsolete Kyber drafts, etc.).
///
/// ponytail: `secp521r1` (`0x0019`), `X448` (`0x001e`), and deprecated Kyber
/// drafts (`0x6399`, `0xfe30`–`0xfe32`) are not implemented in the pure-Rust
/// `ring` + `libcrux-ml-kem` provider and remain advertise-only (fail-closed if
/// selected by SH/HRR/SKE). Upgrade condition: add real `SupportedKxGroup`
/// implementations if public-web telemetry shows active negotiation requiring
/// `P-521` or `secp256r1MLKEM768`.
pub const fn is_advertise_only_named_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::secp521r1
            | NamedGroup::X448
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM1024
            | NamedGroup::FFDHE2048
            | NamedGroup::FFDHE3072
            | NamedGroup::FFDHE4096
            | NamedGroup::FFDHE6144
            | NamedGroup::FFDHE8192
            | NamedGroup::Unknown(0x6399) // X25519Kyber768Draft00
            | NamedGroup::Unknown(0xfe30) // Obsolete Kyber draft
            | NamedGroup::Unknown(0xfe31) // P256Kyber768Draft00 / obsolete Kyber draft
            | NamedGroup::Unknown(0xfe32) // Obsolete Kyber draft
    )
}

/// Returns `true` if `scheme` is an allowed advertise-only signature scheme
/// (post-quantum `ML-DSA` `0x0904`–`0x0906`, legacy browser-advertised schemes).
///
/// ponytail: `ML-DSA` (`0x0904`–`0x0906`) and legacy SHA-1 / Ed448 schemes are
/// not backed by `ring`'s `WebPkiSupportedAlgorithms` and remain advertise-only
/// (fail-closed if selected in SKE or CertificateVerify). Upgrade condition:
/// wire real pure-Rust ML-DSA verification once servers negotiate ML-DSA
/// certificates widely on the public web.
pub const fn is_advertise_only_signature_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::Unknown(0x0904) // mldsa44
            | SignatureScheme::Unknown(0x0905) // mldsa65
            | SignatureScheme::Unknown(0x0906) // mldsa87
            | SignatureScheme::RSA_PKCS1_SHA1 // 0x0201
            | SignatureScheme::ECDSA_SHA1_Legacy // 0x0203
            | SignatureScheme::ED448 // 0x0808
    )
}

/// Returns `true` if extension type `typ` is blacklisted from
/// [`DfmExtensionTemplate::Raw`] passthrough (GREASE, state/resumption/ECH
/// extensions `35`/`41`/`42`/`65037`, and all rustls-managed or reserved L2
/// extensions).
pub const fn is_disallowed_raw_extension(typ: u16) -> bool {
    if is_grease(typ) {
        return true;
    }
    matches!(
        typ,
        0 // server_name
            | 5 // status_request
            | 10 // supported_groups
            | 11 // ec_point_formats
            | 13 // signature_algorithms
            | 16 // alpn
            | 18 // signed_certificate_timestamp
            | 19 // client_certificate_type
            | 20 // server_certificate_type
            | 21 // padding
            | 23 // extended_master_secret
            | 27 // compress_certificate
            | 28 // record_size_limit
            | 35 // session_ticket (C-09 blacklist)
            | 41 // pre_shared_key (C-09 blacklist)
            | 42 // early_data (C-09 blacklist)
            | 43 // supported_versions
            | 44 // cookie
            | 45 // psk_key_exchange_modes
            | 47 // certificate_authorities
            | 50 // signature_algorithms_cert
            | 51 // key_share
            | 57 // quic_transport_parameters
            | 58 // ticket_request
            | 17513 // application_settings_old (ALPS)
            | 17613 // application_settings (ALPS)
            | 64768 // ech_outer_extensions (0xfd00)
            | 65037 // encrypted_client_hello (0xfe0d, C-09 blacklist)
            | 65281 // renegotiation_info (0xff01)
            | 65445 // quic_transport_parameters_draft (0xffa5)
    )
}

/// Strategy for generating `ClientHello.legacy_session_id` per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmSessionIdMode {
    /// Emit a 0-byte `legacy_session_id`.
    Empty,
    /// Generate a fresh 32-byte random `legacy_session_id` via
    /// `CryptoProvider::secure_random` on every connection (reused in HRR CH2).
    Random32,
}

/// An entry in [`DfmProfile::cipher_suites`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmCipherSuiteEntry {
    /// Emit a fresh per-connection random GREASE cipher suite codepoint.
    Grease,
    /// Emit an exact cipher suite (active provider suite, advertise-only suite,
    /// or `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`).
    Suite(CipherSuite),
}

/// An entry in `DfmExtensionTemplate::SupportedVersions`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmVersionEntry {
    /// Emit a fresh per-connection random GREASE protocol version codepoint.
    Grease,
    /// Emit an exact protocol version (`TLSv1_3` or `TLSv1_2`).
    Version(ProtocolVersion),
}

/// An entry in `DfmExtensionTemplate::SupportedGroups`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmNamedGroupEntry {
    /// Emit a fresh per-connection random GREASE named group (shared with
    /// `DfmKeyShareEntry::Grease` per RFC 8701 §3.1).
    Grease,
    /// Emit an exact named group (active provider group or advertise-only group).
    Group(NamedGroup),
}

/// An entry in `DfmExtensionTemplate::SignatureAlgorithms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmSignatureSchemeEntry {
    /// Emit a fresh per-connection random GREASE signature scheme.
    Grease,
    /// Emit an exact signature scheme (active verifier scheme or advertise-only scheme).
    Scheme(SignatureScheme),
}

/// An entry in `DfmExtensionTemplate::KeyShare`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmKeyShareEntry {
    /// Emit a GREASE key_share entry matching the connection's GREASE named
    /// group with a 1-byte `0x00` payload.
    Grease,
    /// Generate a fresh ephemeral key share for this active TLS 1.3 group.
    Group(NamedGroup),
}

/// Shape specification for a per-connection synthetic ECH GREASE extension (`65037`).
///
/// Contains only protocol shape parameters; `config_id`, `enc`, and `payload`
/// bytes are drawn freshly from `CryptoProvider::secure_random` per connection
/// and reused verbatim across HRR CH1 -> CH2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfmEchGreaseSpec {
    /// HPKE KDF ID (e.g. `0x0001` for HKDF-SHA256).
    pub kdf_id: u16,
    /// HPKE AEAD ID (e.g. `0x0001` for AES-128-GCM, `0x0003` for ChaCha20Poly1305).
    pub aead_id: u16,
    /// Length of the random `enc` field in bytes (typically `32`; max `128`).
    pub enc_len: u16,
    /// Length of the random `payload` field in bytes (`1..=512`, e.g. `144`).
    pub payload_len: u16,
}

/// Forward L2 slot specification for ALPS (`17513` old or `17613` new).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DfmAlpsSpec {
    /// `true` for new codepoint `17613` (`0x44cd`), `false` for `17513` (`0x4469`).
    pub use_new_codepoint: bool,
    /// Ordered list of ALPS protocol identifiers (each `1..=255` bytes).
    pub protocols: Vec<Vec<u8>>,
}

/// Controlled unknown extension passthrough (`ClientExtension::Raw`, C-09).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DfmRawExtension {
    /// Wire extension type ID (must not be GREASE or blacklisted).
    pub typ: u16,
    /// Raw extension body bytes (must be `<= MAX_RAW_EXTENSION_LEN`).
    pub payload: Vec<u8>,
}

/// Exact-order extension template entry for [`DfmProfile::extensions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DfmExtensionTemplate {
    /// RFC 8701 GREASE extension with a per-connection random extension ID
    /// (distinct across multiple GREASE extension slots in the same
    /// ClientHello) and `payload_len` zero bytes (max 32; Chrome uses 0 and 1).
    Grease {
        /// Number of zero bytes in the GREASE extension body.
        payload_len: u8,
    },
    /// Extension `0` (`server_name` / SNI).
    ServerName,
    /// Extension `5` (`status_request`, default OCSP).
    StatusRequest,
    /// Extension `10` (`supported_groups`) in exact template order.
    SupportedGroups(Vec<DfmNamedGroupEntry>),
    /// Extension `11` (`ec_point_formats`) in exact template order.
    EcPointFormats(Vec<ECPointFormat>),
    /// Extension `13` (`signature_algorithms`) in exact template order.
    SignatureAlgorithms(Vec<DfmSignatureSchemeEntry>),
    /// Extension `16` (`ALPN`). Uses the connection's ALPN protocols; omitted if empty.
    Alpn,
    /// Extension `18` (`signed_certificate_timestamp`, empty advertise-only).
    SignedCertificateTimestamp,
    /// Extension `21` (`padding`, RFC 7685). Emits all-zero padding iff the
    /// unpadded ClientHello handshake message length (including the 4-byte
    /// handshake header) is in `256..=511` bytes, bringing total length to at
    /// least `512` bytes.
    Padding,
    /// Extension `23` (`extended_master_secret`).
    ExtendedMasterSecret,
    /// Extension `27` (`compress_certificate`, RFC 8879) — L2 forward slot.
    CompressCertificate(Vec<CertificateCompressionAlgorithm>),
    /// Extension `28` (`record_size_limit`, RFC 8449) — L2 forward slot.
    RecordSizeLimit(u16),
    /// Extension `35` (`session_ticket`, empty 0-byte advertise-only slot).
    ///
    /// Never carries resumption ticket data and never enters `sent_extensions`.
    EmptySessionTicket,
    /// Extension `43` (`supported_versions`) in exact template order.
    SupportedVersions(Vec<DfmVersionEntry>),
    /// Extension `44` (`cookie`, RFC 8446). Omitted in CH1; emitted at this
    /// position in CH2 when HRR supplies a cookie.
    Cookie,
    /// Extension `45` (`psk_key_exchange_modes`) in exact template order.
    PskKeyExchangeModes(Vec<PskKeyExchangeMode>),
    /// Extension `51` (`key_share`) in exact template order.
    KeyShare(Vec<DfmKeyShareEntry>),
    /// Extension `17513` / `17613` (`ALPS`) — L2 forward slot.
    Alps(DfmAlpsSpec),
    /// Extension `65037` (`ECH GREASE` synthetic placeholder) — L2 forward slot.
    EchGrease(DfmEchGreaseSpec),
    /// Extension `65281` (`renegotiation_info`, empty initial `[0x00]`).
    RenegotiationInfo,
    /// Controlled unknown extension passthrough (`<= 256` B, blacklist enforced,
    /// never added to `sent_extensions`).
    Raw(DfmRawExtension),
}

/// Strategy-only L1 ClientHello full-control profile (ADR-0026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DfmProfile {
    /// How `legacy_session_id` is generated on each connection.
    pub session_id_mode: DfmSessionIdMode,
    /// Exact wire-order cipher suites.
    pub cipher_suites: Vec<DfmCipherSuiteEntry>,
    /// Exact wire-order ClientHello extensions.
    pub extensions: Vec<DfmExtensionTemplate>,
}

/// Typed errors returned by the DFM L1 engine (ADR-0026).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfmError {
    /// No active cipher suite usable for the offered TLS version(s) exists in
    /// the profile (e.g. C-06 static-RSA-only list); rejected before sending
    /// any ClientHello bytes.
    NoActiveCipherSuites,
    /// The server selected an advertise-only cipher suite (e.g. static RSA or
    /// TLS 1.2 CBC) in `ServerHello` or `HelloRetryRequest` (B-05).
    AdvertiseOnlyCipherSuiteSelected {
        /// The advertise-only cipher suite selected by the server.
        suite: CipherSuite,
        /// `true` if selected in `HelloRetryRequest`, `false` in `ServerHello`.
        in_hello_retry_request: bool,
        /// Protocol version negotiated/indicated by the peer message.
        server_version: ProtocolVersion,
    },
    /// A cipher suite entry is neither active, nor SCSV, nor in the allowed
    /// advertise-only table, or uses a raw GREASE value instead of `Grease`.
    InvalidCipherSuite(CipherSuite),
    /// Duplicate cipher suite in `DfmProfile::cipher_suites`.
    DuplicateCipherSuite(CipherSuite),
    /// Duplicate extension type ID in the finalized ClientHello.
    DuplicateExtension(u16),
    /// A [`DfmRawExtension`] payload exceeded [`MAX_RAW_EXTENSION_LEN`] (256 B).
    RawExtensionTooLarge {
        /// Wire extension type ID.
        typ: u16,
        /// Actual payload length in bytes.
        len: usize,
    },
    /// A [`DfmRawExtension`] used a GREASE, sensitive blacklisted, or
    /// rustls-managed extension ID.
    RawExtensionDisallowed {
        /// Wire extension type ID.
        typ: u16,
    },
    /// The finalized ClientHello or one of its length-prefixed vectors exceeded
    /// TLS wire length limits.
    ClientHelloTooLarge,
    /// Real ECH or 0-RTT early data was enabled on `ClientConfig` alongside a
    /// [`DfmProfile`].
    DisallowedFeatureEnabled,
    /// Invalid profile structure or inconsistent template parameters (rejected
    /// before encoding/sending ClientHello).
    InvalidProfile(&'static str),
    /// TLS 1.3 `ServerHello` did not echo the client's `legacy_session_id`.
    ServerHelloSessionIdMismatch,
}

impl fmt::Display for DfmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveCipherSuites => {
                f.write_str("DFM profile offers no active cipher suites for the offered versions")
            }
            Self::AdvertiseOnlyCipherSuiteSelected {
                suite,
                in_hello_retry_request,
                server_version,
            } => write!(
                f,
                "peer selected advertise-only cipher suite {suite:?} in {} ({server_version:?})",
                if *in_hello_retry_request {
                    "HelloRetryRequest"
                } else {
                    "ServerHello"
                }
            ),
            Self::InvalidCipherSuite(suite) => {
                write!(f, "invalid or unsupported DFM cipher suite {suite:?}")
            }
            Self::DuplicateCipherSuite(suite) => {
                write!(f, "duplicate DFM cipher suite {suite:?}")
            }
            Self::DuplicateExtension(typ) => {
                write!(f, "duplicate DFM ClientHello extension 0x{typ:04x}")
            }
            Self::RawExtensionTooLarge { typ, len } => write!(
                f,
                "raw extension 0x{typ:04x} length {len} exceeds limit {MAX_RAW_EXTENSION_LEN}"
            ),
            Self::RawExtensionDisallowed { typ } => {
                write!(f, "raw extension 0x{typ:04x} is disallowed")
            }
            Self::ClientHelloTooLarge => {
                f.write_str("finalized DFM ClientHello exceeds wire limits")
            }
            Self::DisallowedFeatureEnabled => {
                f.write_str("real ECH and 0-RTT early data are disallowed with DfmProfile")
            }
            Self::InvalidProfile(reason) => write!(f, "invalid DFM profile: {reason}"),
            Self::ServerHelloSessionIdMismatch => {
                f.write_str("TLS 1.3 ServerHello legacy_session_id_echo mismatch")
            }
        }
    }
}

impl From<DfmError> for crate::Error {
    #[inline]
    fn from(e: DfmError) -> Self {
        Self::Dfm(e)
    }
}
