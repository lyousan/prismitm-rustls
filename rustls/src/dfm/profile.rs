//! Strategy-only L1 ClientHello full-control profile and typed errors (ADR-0026).
//!
//! [`DfmProfile`] holds only structural templates and policy choices. It never
//! stores per-connection random material (`client_random`, `legacy_session_id`
//! bytes, ephemeral `key_share` keys, concrete GREASE codepoints, or ECH GREASE
//! payloads), resumption tickets, PSK binders, or real ECH inner ciphertexts.

use alloc::vec::Vec;
use core::fmt;

use crate::enums::{
    CertificateCompressionAlgorithm, CipherSuite, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::msgs::enums::{ECPointFormat, ExtensionType, NamedGroup, PskKeyExchangeMode};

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

/// Minimum valid RFC 8449 `record_size_limit` value in octets.
pub const MIN_RECORD_SIZE_LIMIT: u16 = 64;

/// Maximum RFC 8449 `record_size_limit` value for TLS 1.2 (`2^14` octets).
pub const MAX_RECORD_SIZE_LIMIT_TLS12: u16 = 16384;

/// Maximum RFC 8449 `record_size_limit` value for TLS 1.3 (`2^14 + 1` octets,
/// including the 1-byte `TLSInnerPlaintext` content type).
pub const MAX_RECORD_SIZE_LIMIT_TLS13: u16 = 16385;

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
pub fn is_advertise_only_cipher_suite(suite: CipherSuite) -> bool {
    matches!(
        u16::from(suite),
        // 4 static RSA suites (never active: no handshake signature, ADR-0011 §7)
        0x002f // TLS_RSA_WITH_AES_128_CBC_SHA
            | 0x0035 // TLS_RSA_WITH_AES_256_CBC_SHA
            | 0x009c // TLS_RSA_WITH_AES_128_GCM_SHA256
            | 0x009d // TLS_RSA_WITH_AES_256_GCM_SHA384
            // Additional static RSA CBC SHA-256 suites
            | 0x003c // TLS_RSA_WITH_AES_128_CBC_SHA256
            | 0x003d // TLS_RSA_WITH_AES_256_CBC_SHA256
            // 10+ TLS 1.2 ECDHE / DHE CBC suites
            | 0xc009 // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
            | 0xc00a // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
            | 0xc013 // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            | 0xc014 // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
            | 0xc023 // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
            | 0xc024 // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
            | 0xc027 // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
            | 0xc028 // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
            | 0x0032 // TLS_DHE_DSS_WITH_AES_128_CBC_SHA
            | 0x0033 // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
            | 0x0038 // TLS_DHE_DSS_WITH_AES_256_CBC_SHA
            | 0x0039 // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
            | 0x0067 // TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
            | 0x006b // TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
            | 0x009e // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            | 0x009f // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
            | 0x000a // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    )
}

/// Returns `true` if `group` is an allowed advertise-only named group
/// (`P-521`, obsolete Kyber drafts, etc.).
///
/// ponytail: `secp521r1` (`0x0019`), `X448` (`0x001e`), and deprecated Kyber
/// drafts (`0x6399`, `0x639a`, `0xfe30`–`0xfe32`) are not implemented in the
/// pure-Rust `ring` + `libcrux-ml-kem` provider and remain advertise-only
/// (fail-closed if selected by SH/HRR/SKE). Upgrade condition: add real
/// `SupportedKxGroup` implementations if public-web telemetry shows active
/// negotiation requiring `P-521` or `secp256r1MLKEM768`.
pub fn is_advertise_only_named_group(group: NamedGroup) -> bool {
    matches!(
        u16::from(group),
        0x0019 // secp521r1
            | 0x001e // X448
            | 0x11eb // secp256r1MLKEM768
            | 0x0200 // MLKEM512
            | 0x0202 // MLKEM1024
            | 0x0100 // FFDHE2048
            | 0x0101 // FFDHE3072
            | 0x0102 // FFDHE4096
            | 0x0103 // FFDHE6144
            | 0x0104 // FFDHE8192
            | 0x6399 // X25519Kyber768Draft00 (IANA 25497)
            | 0x639a // SecP256r1Kyber768Draft00 (IANA 25498)
            | 0xfe30 // Obsolete Kyber draft
            | 0xfe31 // Obsolete Kyber draft
            | 0xfe32 // Obsolete Kyber draft
    )
}

/// Returns `true` if `scheme` is an allowed advertise-only signature scheme
/// (post-quantum `ML-DSA` `0x0904`–`0x0906`, legacy browser-advertised schemes).
///
/// Matched by wire `u16` codepoint so named enum variants (`SignatureScheme::ML_DSA_44`)
/// and raw `SignatureScheme::Unknown(0x0904)` are treated identically.
///
/// ponytail: `ML-DSA` (`0x0904`–`0x0906`) and legacy SHA-1 / Ed448 schemes are
/// not backed by `ring`'s `WebPkiSupportedAlgorithms` and remain advertise-only
/// (fail-closed if selected in SKE or CertificateVerify). Upgrade condition:
/// wire real pure-Rust ML-DSA verification once servers negotiate ML-DSA
/// certificates widely on the public web.
pub fn is_advertise_only_signature_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        u16::from(scheme),
        0x0904 // ML_DSA_44 (mldsa44)
            | 0x0905 // ML_DSA_65 (mldsa65)
            | 0x0906 // ML_DSA_87 (mldsa87)
            | 0x0201 // RSA_PKCS1_SHA1
            | 0x0203 // ECDSA_SHA1_Legacy
            | 0x0808 // ED448
    )
}

/// Returns `true` if extension type `typ` is disallowed for
/// [`DfmExtensionTemplate::Raw`] passthrough.
///
/// Disallows:
/// - RFC 8701 GREASE codepoints;
/// - All rustls-modeled [`ExtensionType`] variants (including state/resumption/ECH
///   extensions `35`, `41`, `42`, `64768`, `65037`, `65281`);
/// - All IANA "TLS ExtensionType Values" assigned and reserved IDs not modeled in
///   `rustls::ExtensionType`, including the contiguous `0..=63` range (`17`
///   `status_request_v2`, `22` `encrypt_then_mac`, `28` `record_size_limit`, `34`
///   `delegated_credential`, `40`/`46` Reserved, `56` `external_session_id`, `62`
///   `tls_flags`, `63` `dane_clientid`) and known high/private-use IDs (`13172`,
///   `17513`, `17613`, `30031`, `30032`, `35655`, `64768`, `65037`, `65280..=65535`).
///
/// Contract / ADR-0026 frozen fixture exception: `51764` (`0xca34`, temporarily
/// registered by IANA for `trust_anchors`) is intentionally permitted as a
/// controlled `Raw` passthrough (`<= MAX_RAW_EXTENSION_LEN`, never added to
/// `sent_extensions`, so any SH/EE echo still fails closed).
pub fn is_disallowed_raw_extension(typ: u16) -> bool {
    // ADR-0026 / Contract frozen fixture exception (Chrome 159 `51764`): allowed up to
    // MAX_RAW_EXTENSION_LEN (256 B) and never added to `sent_extensions` (SH/EE echo rejected).
    if typ == 51764 {
        return false;
    }
    if is_grease(typ) {
        return true;
    }
    if !matches!(ExtensionType::from(typ), ExtensionType::Unknown(_)) {
        return true;
    }
    matches!(
        typ,
        // ponytail: RFC 9345 `delegated_credential` (ext 34) is intentionally deferred
        // out of #16; keep it disallowed for Raw passthrough and fail-closed on any
        // SH/EE echo until a future ADR explicitly scopes delegated credential verification.
        0..=63 // IANA assigned & reserved block (17, 22, 24..=26, 28..=34, 36..=40, 46, 52..=56, 59..=63)
            | 13172 // 0x3374 next_protocol_negotiation
            | 17513 // 0x4469 application_settings_old (ALPS L2 forward slot)
            | 17613 // 0x44cd application_settings (ALPS L2 forward slot)
            | 30031 // 0x754f channel_id_old
            | 30032 // 0x7550 channel_id
            | 35655 // 0x8b47 legacy NSS padding
            | 64768 // 0xfd00 ech_outer_extensions
            | 65037 // 0xfe0d encrypted_client_hello
            | 65280..=65535 // 0xff00..=0xffff IANA Reserved for Private Use (incl. 65281, 65445, 65486)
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
#[derive(Clone, PartialEq, Eq)]
pub struct DfmRawExtension {
    /// Wire extension type ID (must not be GREASE or blacklisted).
    pub typ: u16,
    /// Raw extension body bytes (must be `<= MAX_RAW_EXTENSION_LEN`).
    pub payload: Vec<u8>,
}

impl fmt::Debug for DfmRawExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfmRawExtension")
            .field("typ", &self.typ)
            .field("len", &self.payload.len())
            .finish()
    }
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
    /// Extension `28` (`record_size_limit`, RFC 8449).
    ///
    /// Validated against `>= 64` and the offered protocol ceiling (`16385` when
    /// TLS 1.3 is offered, `16384` for pure TLS 1.2). Negotiated in TLS 1.3
    /// `EncryptedExtensions` or TLS 1.2 `ServerHello`.
    ///
    /// ponytail: RFC 9345 `delegated_credential` (ext 34) is intentionally omitted
    /// and deferred out of #16; upgrade only under an explicit future ADR.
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
    /// Peer echoed an invalid RFC 8449 `record_size_limit` value (`< 64`).
    InvalidRecordSizeLimit(u16),
    /// Peer sent RFC 8449 `record_size_limit` (ext 28) in a disallowed TLS 1.3 handshake message.
    MisplacedRecordSizeLimit(HandshakeType),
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
            Self::InvalidRecordSizeLimit(limit) => {
                write!(
                    f,
                    "peer sent invalid RFC 8449 record_size_limit {limit} (< 64)"
                )
            }
            Self::MisplacedRecordSizeLimit(handshake_type) => {
                write!(
                    f,
                    "peer sent misplaced RFC 8449 record_size_limit in {handshake_type:?}"
                )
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
