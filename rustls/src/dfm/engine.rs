//! Internal DFM L1 per-connection state, validation, and exact wire encoding.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use pki_types::ServerName;

use super::profile::{
    DfmAlpsSpec, DfmCipherSuiteEntry, DfmEchGreaseSpec, DfmError, DfmExtensionTemplate,
    DfmKeyShareEntry, DfmNamedGroupEntry, DfmProfile, DfmSignatureSchemeEntry, DfmVersionEntry,
    GREASE_VALUES, MAX_ECH_GREASE_ENC_LEN, MAX_ECH_GREASE_PAYLOAD_LEN,
    MAX_GREASE_EXTENSION_PAYLOAD_LEN, MAX_RAW_EXTENSION_LEN, MAX_RECORD_SIZE_LIMIT_TLS12,
    MAX_RECORD_SIZE_LIMIT_TLS13, MIN_RECORD_SIZE_LIMIT, is_advertise_only_cipher_suite,
    is_advertise_only_named_group, is_advertise_only_signature_scheme, is_disallowed_raw_extension,
    is_grease,
};
use crate::client::ClientConfig;
use crate::common_state::{CommonState, KxState, Protocol};
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm, SecureRandom};
use crate::enums::{
    AlertDescription, CertificateCompressionAlgorithm, CipherSuite, ProtocolVersion,
    SignatureScheme,
};
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::base::{NonEmpty, PayloadU16};
use crate::msgs::codec::Codec;
use crate::msgs::enums::{ECPointFormat, ExtensionType, NamedGroup};
use crate::msgs::handshake::{
    CertificateStatusRequest, ClientExtensionsInput, KeyShareEntry, ServerNamePayload, SessionId,
    SupportedProtocolVersions,
};

/// RFC 7685 ClientHello padding trigger bounds (inclusive, including 4B handshake header).
const PADDING_MIN_TRIGGER_LEN: usize = 256;
const PADDING_MAX_TRIGGER_LEN: usize = 511;
const PADDING_TARGET_MIN_LEN: usize = 512;

/// Finalized exact-order wire extensions attached to `ClientExtensions`.
#[derive(Clone)]
pub(crate) struct DfmWireExtensions {
    entries: Vec<(u16, Vec<u8>)>,
}

impl fmt::Debug for DfmWireExtensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfmWireExtensions")
            .field("count", &self.entries.len())
            .finish()
    }
}

impl DfmWireExtensions {
    #[cfg(feature = "logging")]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        if self.entries.is_empty() {
            return;
        }
        let total_len: usize = self
            .entries
            .iter()
            .map(|(_, body)| 4 + body.len())
            .sum();
        debug_assert!(total_len <= usize::from(u16::MAX));
        (total_len as u16).encode(bytes);
        for (typ, body) in &self.entries {
            typ.encode(bytes);
            debug_assert!(body.len() <= usize::from(u16::MAX));
            (body.len() as u16).encode(bytes);
            bytes.extend_from_slice(body);
        }
    }
}

/// Per-connection GREASE codepoints drawn freshly from `SecureRandom` and
/// reused verbatim across HRR CH1 -> CH2.
#[derive(Clone)]
pub(crate) struct DfmGreaseState {
    pub(crate) cipher_suites: Vec<u16>,
    pub(crate) supported_groups: Vec<u16>,
    pub(crate) supported_versions: Vec<u16>,
    pub(crate) signature_algorithms: Vec<u16>,
    pub(crate) extension_types: Vec<u16>,
}

impl fmt::Debug for DfmGreaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfmGreaseState")
            .field("cipher_suite_slots", &self.cipher_suites.len())
            .field("supported_group_slots", &self.supported_groups.len())
            .field("supported_version_slots", &self.supported_versions.len())
            .field(
                "signature_algorithm_slots",
                &self.signature_algorithms.len(),
            )
            .field("extension_slots", &self.extension_types.len())
            .finish()
    }
}

/// Per-connection DFM handshake state created once in `ClientHelloInput::new`
/// and reused across HRR CH1 -> CH2.
#[derive(Clone)]
pub(crate) struct DfmConnectionState {
    pub(crate) grease: DfmGreaseState,
    /// Fresh per-connection ECH GREASE wire body (reused verbatim in HRR CH2).
    pub(crate) ech_grease_body: Option<Vec<u8>>,
}

impl fmt::Debug for DfmConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfmConnectionState")
            .field("grease", &self.grease)
            .field(
                "ech_grease_len",
                &self
                    .ech_grease_body
                    .as_ref()
                    .map(Vec::len),
            )
            .finish()
    }
}

/// Snapshot of the single ALPS extension (`17513` or `17613`) offered in CH1/CH2.
#[derive(Clone, Debug)]
pub(crate) struct DfmOfferedAlps {
    pub(crate) codepoint: u16,
    pub(crate) protocols: Vec<Vec<u8>>,
}

/// Snapshot of actually offered active DFM parameters stored on
/// `ClientConnectionData` for strict SH / HRR / SKE / CV / EE validation.
#[derive(Clone, Debug)]
pub(crate) struct DfmOfferedSnapshot {
    pub(crate) offered_tls12: bool,
    pub(crate) offered_tls13: bool,
    pub(crate) offered_renegotiation_scsv: bool,
    pub(crate) offered_empty_session_ticket: bool,
    pub(crate) active_groups: Vec<NamedGroup>,
    pub(crate) active_sig_schemes: Vec<SignatureScheme>,
    pub(crate) cert_compression_algs: Vec<CertificateCompressionAlgorithm>,
    pub(crate) alps: Option<DfmOfferedAlps>,
    pub(crate) offered_record_size_limit: Option<u16>,
}

/// Validated metadata extracted from a [`DfmProfile`] against a [`ClientConfig`].
pub(crate) struct ValidatedDfmPlan {
    pub(crate) versions: SupportedProtocolVersions,
    pub(crate) active_groups: Vec<NamedGroup>,
    pub(crate) active_sig_schemes: Vec<SignatureScheme>,
    pub(crate) initial_key_share_groups: Vec<NamedGroup>,
    /// Maps each `DfmKeyShareEntry::Grease` in template order to its matched
    /// `DfmNamedGroupEntry::Grease` slot index in `supported_groups`.
    pub(crate) key_share_grease_slots: Vec<usize>,
    pub(crate) offered_cert_compression_algs: Vec<CertificateCompressionAlgorithm>,
    pub(crate) offered_alps: Option<DfmOfferedAlps>,
    pub(crate) offered_record_size_limit: Option<u16>,
    pub(crate) offered_renegotiation_scsv: bool,
}

/// Output of building a finalized DFM ClientHello (CH1 or CH2).
pub(crate) struct BuiltDfmClientHello {
    pub(crate) supported_versions: SupportedProtocolVersions,
    pub(crate) cipher_suites: Vec<CipherSuite>,
    pub(crate) wire_extensions: DfmWireExtensions,
    pub(crate) sent_extensions: Vec<ExtensionType>,
    pub(crate) offered_cert_compression: bool,
    pub(crate) snapshot: DfmOfferedSnapshot,
}

fn draw_distinct_grease_from(raw: &[u8]) -> Vec<u16> {
    let mut remaining: Vec<u16> = GREASE_VALUES.to_vec();
    let mut out = Vec::with_capacity(raw.len());
    for &byte in raw {
        let idx = usize::from(byte) % remaining.len();
        out.push(remaining.remove(idx));
    }
    out
}

impl DfmConnectionState {
    pub(crate) fn new(
        profile: &DfmProfile,
        secure_random: &dyn SecureRandom,
    ) -> Result<Self, Error> {
        let grease_suite_count = profile
            .cipher_suites
            .iter()
            .filter(|e| matches!(e, DfmCipherSuiteEntry::Grease))
            .count();
        let grease_group_count = profile
            .extensions
            .iter()
            .find_map(|e| match e {
                DfmExtensionTemplate::SupportedGroups(groups) => Some(
                    groups
                        .iter()
                        .filter(|g| matches!(g, DfmNamedGroupEntry::Grease))
                        .count(),
                ),
                _ => None,
            })
            .unwrap_or(0);
        let grease_version_count = profile
            .extensions
            .iter()
            .find_map(|e| match e {
                DfmExtensionTemplate::SupportedVersions(versions) => Some(
                    versions
                        .iter()
                        .filter(|v| matches!(v, DfmVersionEntry::Grease))
                        .count(),
                ),
                _ => None,
            })
            .unwrap_or(0);
        let grease_sig_count = profile
            .extensions
            .iter()
            .find_map(|e| match e {
                DfmExtensionTemplate::SignatureAlgorithms(schemes) => Some(
                    schemes
                        .iter()
                        .filter(|s| matches!(s, DfmSignatureSchemeEntry::Grease))
                        .count(),
                ),
                _ => None,
            })
            .unwrap_or(0);
        let grease_ext_count = profile
            .extensions
            .iter()
            .filter(|e| matches!(e, DfmExtensionTemplate::Grease { .. }))
            .count();

        if grease_suite_count > GREASE_VALUES.len()
            || grease_group_count > GREASE_VALUES.len()
            || grease_version_count > GREASE_VALUES.len()
            || grease_sig_count > GREASE_VALUES.len()
            || grease_ext_count > GREASE_VALUES.len()
        {
            return Err(DfmError::InvalidProfile("too many GREASE slots in a single list").into());
        }

        // Draw fresh random bytes for every GREASE slot on this connection.
        // Multiple GREASE slots within the same offered list are sampled without
        // replacement so no list contains duplicate codepoints, while independent
        // connections draw independently and naturally allow cross-connection collisions.
        let total = grease_suite_count
            + grease_group_count
            + grease_version_count
            + grease_sig_count
            + grease_ext_count;
        let mut raw = vec![0u8; total];
        if !raw.is_empty() {
            secure_random.fill(&mut raw)?;
        }

        let mut offset = 0usize;
        let cipher_suites = draw_distinct_grease_from(&raw[offset..offset + grease_suite_count]);
        offset += grease_suite_count;
        let supported_groups = draw_distinct_grease_from(&raw[offset..offset + grease_group_count]);
        offset += grease_group_count;
        let supported_versions =
            draw_distinct_grease_from(&raw[offset..offset + grease_version_count]);
        offset += grease_version_count;
        let signature_algorithms =
            draw_distinct_grease_from(&raw[offset..offset + grease_sig_count]);
        offset += grease_sig_count;
        let extension_types = draw_distinct_grease_from(&raw[offset..offset + grease_ext_count]);

        let ech_grease_body = match profile
            .extensions
            .iter()
            .find_map(|ext| match ext {
                DfmExtensionTemplate::EchGrease(spec) => Some(*spec),
                _ => None,
            }) {
            Some(spec) => Some(generate_ech_grease_body(spec, secure_random)?),
            None => None,
        };

        Ok(Self {
            grease: DfmGreaseState {
                cipher_suites,
                supported_groups,
                supported_versions,
                signature_algorithms,
                extension_types,
            },
            ech_grease_body,
        })
    }
}

/// Validates ALPN protocol entries BEFORE conversion to `ProtocolName` / wire encoding (R8).
///
/// An empty outer slice means no ALPN extension will be emitted. When non-empty,
/// every entry must be `1..=255` bytes (RFC 7301 §3.1) and the encoded
/// `ProtocolNameList` plus its 2-byte list header must fit within a single TLS
/// extension (`<= u16::MAX`).
pub(crate) fn validate_alpn_protocols(alpn_protocols: &[Vec<u8>]) -> Result<(), Error> {
    if alpn_protocols.is_empty() {
        return Ok(());
    }
    let mut total = 0usize;
    for proto in alpn_protocols {
        if proto.is_empty() || proto.len() > usize::from(u8::MAX) {
            return Err(DfmError::InvalidProfile("invalid ALPN protocol length").into());
        }
        total = total
            .checked_add(1 + proto.len())
            .ok_or(DfmError::ClientHelloTooLarge)?;
        if total > usize::from(u16::MAX) - 2 {
            return Err(DfmError::ClientHelloTooLarge.into());
        }
    }
    Ok(())
}

/// RFC 9180 §7.3 HPKE `Export-only` AEAD ID (forbidden in ECH `HpkeSymmetricCipherSuite`).
const HPKE_AEAD_EXPORT_ONLY: u16 = 0xffff;

fn generate_ech_grease_body(
    spec: DfmEchGreaseSpec,
    secure_random: &dyn SecureRandom,
) -> Result<Vec<u8>, Error> {
    if spec.kdf_id == 0 || spec.aead_id == 0 || spec.aead_id == HPKE_AEAD_EXPORT_ONLY {
        return Err(DfmError::InvalidProfile("invalid ECH GREASE cipher suite").into());
    }
    if spec.payload_len == 0 || spec.payload_len > MAX_ECH_GREASE_PAYLOAD_LEN {
        return Err(DfmError::InvalidProfile("invalid ECH GREASE payload_len").into());
    }
    if spec.enc_len > MAX_ECH_GREASE_ENC_LEN {
        return Err(DfmError::InvalidProfile("invalid ECH GREASE enc_len").into());
    }

    let mut config_id = [0u8; 1];
    secure_random.fill(&mut config_id)?;

    let mut enc = vec![0u8; usize::from(spec.enc_len)];
    if !enc.is_empty() {
        secure_random.fill(&mut enc)?;
    }

    let mut payload = vec![0u8; usize::from(spec.payload_len)];
    secure_random.fill(&mut payload)?;

    // draft-ietf-tls-esni-18 §6.2 outer ECHClientHello:
    // type(0) || kdf_id(u16) || aead_id(u16) || config_id(u8) || enc<0..2^16-1> || payload<1..2^16-1>
    let mut out = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + enc.len() + 2 + payload.len());
    out.push(0u8); // ECHClientHelloType::outer
    spec.kdf_id.encode(&mut out);
    spec.aead_id.encode(&mut out);
    out.push(config_id[0]);
    spec.enc_len.encode(&mut out);
    out.extend_from_slice(&enc);
    spec.payload_len.encode(&mut out);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Validates a [`DfmProfile`] against `config` and `protocol` BEFORE encoding
/// or sending any ClientHello bytes.
pub(crate) fn validate_profile(
    profile: &DfmProfile,
    config: &ClientConfig,
    protocol: Protocol,
) -> Result<ValidatedDfmPlan, Error> {
    // Disallow real ECH and 0-RTT early data (Contract #3).
    if config.enable_early_data || config.ech_mode.is_some() {
        return Err(DfmError::DisallowedFeatureEnabled.into());
    }

    // 1. Inspect extensions for duplicate structural slots, raw guardrails, and offered versions.
    let mut seen_non_grease_ext_ids: BTreeSet<u16> = BTreeSet::new();
    let mut grease_ext_slots = 0usize;
    let mut versions_entry: Option<&[DfmVersionEntry]> = None;
    let mut groups_entry: Option<&[DfmNamedGroupEntry]> = None;
    let mut sigalgs_entry: Option<&[DfmSignatureSchemeEntry]> = None;
    let mut key_shares_entry: Option<&[DfmKeyShareEntry]> = None;
    let mut cert_comp_entry: Option<&[CertificateCompressionAlgorithm]> = None;
    let mut alps_entry: Option<&DfmAlpsSpec> = None;
    let mut record_size_limit_entry: Option<u16> = None;

    for ext in &profile.extensions {
        match ext {
            DfmExtensionTemplate::Grease { payload_len } => {
                grease_ext_slots += 1;
                if grease_ext_slots > GREASE_VALUES.len() {
                    return Err(DfmError::InvalidProfile("too many GREASE extension slots").into());
                }
                if usize::from(*payload_len) > MAX_GREASE_EXTENSION_PAYLOAD_LEN {
                    return Err(
                        DfmError::InvalidProfile("GREASE extension payload too large").into(),
                    );
                }
            }
            DfmExtensionTemplate::Raw(raw) => {
                if raw.payload.len() > MAX_RAW_EXTENSION_LEN {
                    return Err(DfmError::RawExtensionTooLarge {
                        typ: raw.typ,
                        len: raw.payload.len(),
                    }
                    .into());
                }
                if is_disallowed_raw_extension(raw.typ) {
                    return Err(DfmError::RawExtensionDisallowed { typ: raw.typ }.into());
                }
                if !seen_non_grease_ext_ids.insert(raw.typ) {
                    return Err(DfmError::DuplicateExtension(raw.typ).into());
                }
            }
            other => {
                let id = static_extension_id(other);
                if !seen_non_grease_ext_ids.insert(id) {
                    return Err(DfmError::DuplicateExtension(id).into());
                }
                match other {
                    DfmExtensionTemplate::SupportedVersions(v) => versions_entry = Some(v),
                    DfmExtensionTemplate::SupportedGroups(g) => groups_entry = Some(g),
                    DfmExtensionTemplate::SignatureAlgorithms(s) => sigalgs_entry = Some(s),
                    DfmExtensionTemplate::KeyShare(ks) => key_shares_entry = Some(ks),
                    DfmExtensionTemplate::CompressCertificate(algs) => cert_comp_entry = Some(algs),
                    DfmExtensionTemplate::EcPointFormats(fmts) => {
                        if fmts.is_empty() || fmts.len() > 255 {
                            return Err(DfmError::InvalidProfile(
                                "invalid ec_point_formats length",
                            )
                            .into());
                        }
                        if !fmts.contains(&ECPointFormat::Uncompressed) {
                            return Err(DfmError::InvalidProfile(
                                "ec_point_formats must include Uncompressed",
                            )
                            .into());
                        }
                    }
                    DfmExtensionTemplate::PskKeyExchangeModes(modes)
                        if modes.is_empty() || modes.len() > 255 =>
                    {
                        return Err(DfmError::InvalidProfile(
                            "invalid psk_key_exchange_modes length",
                        )
                        .into());
                    }
                    DfmExtensionTemplate::RecordSizeLimit(limit) => {
                        if *limit < MIN_RECORD_SIZE_LIMIT {
                            return Err(DfmError::InvalidProfile("record_size_limit < 64").into());
                        }
                        record_size_limit_entry = Some(*limit);
                    }
                    DfmExtensionTemplate::Alps(spec) => {
                        if alps_entry.is_some() {
                            return Err(DfmError::InvalidProfile("duplicate ALPS extension").into());
                        }
                        if spec.protocols.is_empty() {
                            return Err(DfmError::InvalidProfile("empty ALPS protocols").into());
                        }
                        let mut total = 0usize;
                        for proto in &spec.protocols {
                            if proto.is_empty() || proto.len() > 255 {
                                return Err(DfmError::InvalidProfile(
                                    "invalid ALPS protocol length",
                                )
                                .into());
                            }
                            total = total.saturating_add(1 + proto.len());
                        }
                        if total > usize::from(u16::MAX) - 2 {
                            return Err(DfmError::ClientHelloTooLarge.into());
                        }
                        alps_entry = Some(spec);
                    }
                    DfmExtensionTemplate::EchGrease(spec)
                        if spec.kdf_id == 0
                            || spec.aead_id == 0
                            || spec.aead_id == HPKE_AEAD_EXPORT_ONLY
                            || spec.payload_len == 0
                            || spec.payload_len > MAX_ECH_GREASE_PAYLOAD_LEN
                            || spec.enc_len > MAX_ECH_GREASE_ENC_LEN =>
                    {
                        return Err(DfmError::InvalidProfile("invalid ECH GREASE spec").into());
                    }
                    _ => {}
                }
            }
        }
    }

    // 2. Validate offered TLS versions.
    let versions = if let Some(v_list) = versions_entry {
        if v_list.is_empty() || v_list.len() > 127 {
            return Err(DfmError::InvalidProfile("invalid supported_versions length").into());
        }
        let mut tls12 = false;
        let mut tls13 = false;
        let mut grease_version_slots = 0usize;
        let mut seen_versions: BTreeSet<u16> = BTreeSet::new();
        for entry in v_list {
            match entry {
                DfmVersionEntry::Grease => {
                    grease_version_slots += 1;
                    if grease_version_slots > GREASE_VALUES.len() {
                        return Err(DfmError::InvalidProfile(
                            "too many GREASE supported_versions slots",
                        )
                        .into());
                    }
                }
                DfmVersionEntry::Version(v) => {
                    if is_grease(u16::from(*v)) {
                        return Err(DfmError::InvalidProfile(
                            "use DfmVersionEntry::Grease for GREASE",
                        )
                        .into());
                    }
                    if !seen_versions.insert(u16::from(*v)) {
                        return Err(DfmError::InvalidProfile("duplicate protocol version").into());
                    }
                    match *v {
                        ProtocolVersion::TLSv1_3 => {
                            if !config.supports_version(ProtocolVersion::TLSv1_3, protocol) {
                                return Err(DfmError::InvalidProfile(
                                    "TLS 1.3 offered by profile but disabled in ClientConfig",
                                )
                                .into());
                            }
                            tls13 = true;
                        }
                        ProtocolVersion::TLSv1_2 => {
                            if protocol == Protocol::Quic
                                || !config.supports_version(ProtocolVersion::TLSv1_2, protocol)
                            {
                                return Err(DfmError::InvalidProfile(
                                    "TLS 1.2 offered by profile but disabled in ClientConfig",
                                )
                                .into());
                            }
                            tls12 = true;
                        }
                        _ => {
                            return Err(DfmError::InvalidProfile(
                                "only TLS 1.2 and TLS 1.3 are supported",
                            )
                            .into());
                        }
                    }
                }
            }
        }
        if !tls12 && !tls13 {
            return Err(DfmError::InvalidProfile("no active TLS version offered").into());
        }
        SupportedProtocolVersions { tls13, tls12 }
    } else {
        // Omitting supported_versions implies pure TLS 1.2 (e.g. curl --tlsv1.2).
        if protocol == Protocol::Quic
            || !config.supports_version(ProtocolVersion::TLSv1_2, protocol)
        {
            return Err(DfmError::InvalidProfile(
                "supported_versions omitted but TLS 1.2 disabled in ClientConfig",
            )
            .into());
        }
        SupportedProtocolVersions {
            tls13: false,
            tls12: true,
        }
    };

    // 2b. Validate RFC 8449 record_size_limit against offered protocol versions & transport.
    if let Some(limit) = record_size_limit_entry {
        if protocol == Protocol::Quic {
            return Err(DfmError::InvalidProfile("record_size_limit disallowed in QUIC").into());
        }
        let max_limit = if versions.tls13 {
            MAX_RECORD_SIZE_LIMIT_TLS13
        } else {
            MAX_RECORD_SIZE_LIMIT_TLS12
        };
        if limit > max_limit {
            return Err(DfmError::InvalidProfile(
                "record_size_limit exceeds protocol version maximum",
            )
            .into());
        }
    }

    // 3. Validate cipher suites (exact order, advertise-only, and C-06 >= 1 active suite).
    if profile.cipher_suites.is_empty() || profile.cipher_suites.len() > 32767 {
        return Err(DfmError::InvalidProfile("invalid cipher_suites length").into());
    }
    let mut seen_suites: BTreeSet<u16> = BTreeSet::new();
    let mut grease_suite_slots = 0usize;
    let mut active_tls13_suites = 0usize;
    let mut active_tls12_suites = 0usize;
    let mut active_tls12_ecdhe = false;
    let mut offered_renegotiation_scsv = false;

    for entry in &profile.cipher_suites {
        match entry {
            DfmCipherSuiteEntry::Grease => {
                grease_suite_slots += 1;
                if grease_suite_slots > GREASE_VALUES.len() {
                    return Err(
                        DfmError::InvalidProfile("too many GREASE cipher_suite slots").into(),
                    );
                }
            }
            DfmCipherSuiteEntry::Suite(suite) => {
                let raw_id = u16::from(*suite);
                let canonical_suite = CipherSuite::from(raw_id);
                if is_grease(raw_id) {
                    return Err(DfmError::InvalidCipherSuite(canonical_suite).into());
                }
                if !seen_suites.insert(raw_id) {
                    return Err(DfmError::DuplicateCipherSuite(canonical_suite).into());
                }
                if canonical_suite == CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV {
                    offered_renegotiation_scsv = true;
                    continue;
                }
                // Enforce advertise-only cipher suite policy BEFORE CryptoProvider lookup
                // so static RSA / TLS 1.2 CBC/DHE suites never activate under custom providers (R15).
                if is_advertise_only_cipher_suite(canonical_suite) {
                    // Advertise-only: emitted on wire, rejected fail-closed if selected in SH / HRR.
                } else if let Some(active) = config.find_cipher_suite(canonical_suite, protocol) {
                    match active.version().version {
                        ProtocolVersion::TLSv1_3 if versions.tls13 => {
                            active_tls13_suites += 1;
                        }
                        ProtocolVersion::TLSv1_2 if versions.tls12 => {
                            active_tls12_suites += 1;
                            if active
                                .key_exchange_algorithms()
                                .contains(&KeyExchangeAlgorithm::ECDHE)
                            {
                                active_tls12_ecdhe = true;
                            }
                        }
                        _ => {
                            // Suite is in provider, but its TLS version isn't offered in this profile.
                        }
                    }
                } else {
                    return Err(DfmError::InvalidCipherSuite(canonical_suite).into());
                }
            }
        }
    }

    if active_tls13_suites + active_tls12_suites == 0 {
        return Err(DfmError::NoActiveCipherSuites.into());
    }

    // 4. Validate supported_groups.
    let mut active_groups = Vec::new();
    let mut grease_group_slots = 0usize;
    let mut all_offered_groups: BTreeSet<u16> = BTreeSet::new();

    if let Some(g_list) = groups_entry {
        if g_list.is_empty() || g_list.len() > 32767 {
            return Err(DfmError::InvalidProfile("invalid supported_groups length").into());
        }
        for entry in g_list {
            match entry {
                DfmNamedGroupEntry::Grease => {
                    grease_group_slots += 1;
                    if grease_group_slots > GREASE_VALUES.len() {
                        return Err(DfmError::InvalidProfile(
                            "too many GREASE supported_groups slots",
                        )
                        .into());
                    }
                }
                DfmNamedGroupEntry::Group(group) => {
                    let raw_id = u16::from(*group);
                    let canonical_group = NamedGroup::from(raw_id);
                    if is_grease(raw_id) {
                        return Err(DfmError::InvalidProfile(
                            "use DfmNamedGroupEntry::Grease for GREASE",
                        )
                        .into());
                    }
                    if !all_offered_groups.insert(raw_id) {
                        return Err(DfmError::InvalidProfile("duplicate supported_group").into());
                    }
                    // Enforce advertise-only named group policy BEFORE CryptoProvider lookup
                    // so P-521 / obsolete Kyber etc. only enter supported_groups and never activate (R15).
                    if is_advertise_only_named_group(canonical_group) {
                        // Advertise-only: permitted in supported_groups, never active or share-generating.
                    } else {
                        let active_for_any = (versions.tls13
                            && config
                                .find_kx_group(canonical_group, ProtocolVersion::TLSv1_3)
                                .is_some())
                            || (versions.tls12
                                && config
                                    .find_kx_group(canonical_group, ProtocolVersion::TLSv1_2)
                                    .is_some());
                        if active_for_any {
                            active_groups.push(canonical_group);
                        } else {
                            return Err(DfmError::InvalidProfile("unsupported named group").into());
                        }
                    }
                }
            }
        }
    } else if versions.tls13 || active_tls12_ecdhe {
        return Err(DfmError::InvalidProfile("supported_groups extension required").into());
    }

    if versions.tls13
        && !active_groups.iter().any(|g| {
            config
                .find_kx_group(*g, ProtocolVersion::TLSv1_3)
                .is_some()
        })
    {
        return Err(DfmError::InvalidProfile("no active TLS 1.3 named group offered").into());
    }

    if active_tls12_ecdhe
        && !active_groups.iter().any(|g| {
            config
                .find_kx_group(*g, ProtocolVersion::TLSv1_2)
                .is_some()
        })
    {
        return Err(DfmError::InvalidProfile("no active TLS 1.2 named group offered").into());
    }

    // 5. Validate key_share entries as an exact RFC 8446 §4.2.8 same-order subsequence
    //    of supported_groups (including GREASE slot correspondence per RFC 8701 §3.1).
    let mut initial_key_share_groups = Vec::new();
    let mut key_share_grease_slots = Vec::new();
    match (versions.tls13, key_shares_entry) {
        (true, Some(ks_list)) => {
            let g_list = groups_entry.ok_or(DfmError::InvalidProfile(
                "supported_groups extension required",
            ))?;
            let mut seen_ks: BTreeSet<u16> = BTreeSet::new();
            let mut sg_cursor = 0usize;
            let mut sg_grease_seen = 0usize;
            for entry in ks_list {
                match entry {
                    DfmKeyShareEntry::Grease => {
                        if grease_group_slots == 0 {
                            return Err(DfmError::InvalidProfile(
                                "GREASE key_share requires GREASE in supported_groups",
                            )
                            .into());
                        }
                        let mut matched_slot = None;
                        while sg_cursor < g_list.len() {
                            let is_g = matches!(g_list[sg_cursor], DfmNamedGroupEntry::Grease);
                            sg_cursor += 1;
                            if is_g {
                                matched_slot = Some(sg_grease_seen);
                                sg_grease_seen += 1;
                                break;
                            }
                        }
                        let Some(slot) = matched_slot else {
                            return Err(DfmError::InvalidProfile(
                                "key_share entries must follow supported_groups order",
                            )
                            .into());
                        };
                        key_share_grease_slots.push(slot);
                    }
                    DfmKeyShareEntry::Group(group) => {
                        let raw_id = u16::from(*group);
                        let canonical_group = NamedGroup::from(raw_id);
                        if is_grease(raw_id) {
                            return Err(DfmError::InvalidProfile(
                                "use DfmKeyShareEntry::Grease for GREASE",
                            )
                            .into());
                        }
                        if !seen_ks.insert(raw_id) {
                            return Err(
                                DfmError::InvalidProfile("duplicate key_share group").into()
                            );
                        }
                        if !all_offered_groups.contains(&raw_id) {
                            return Err(DfmError::InvalidProfile(
                                "key_share group must appear in supported_groups",
                            )
                            .into());
                        }
                        if is_advertise_only_named_group(canonical_group)
                            || !active_groups.contains(&canonical_group)
                            || config
                                .find_kx_group(canonical_group, ProtocolVersion::TLSv1_3)
                                .is_none()
                        {
                            return Err(DfmError::InvalidProfile(
                                "key_share group must be an active TLS 1.3 group",
                            )
                            .into());
                        }
                        let mut found = false;
                        while sg_cursor < g_list.len() {
                            let item = g_list[sg_cursor];
                            sg_cursor += 1;
                            match item {
                                DfmNamedGroupEntry::Grease => sg_grease_seen += 1,
                                DfmNamedGroupEntry::Group(g) if u16::from(g) == raw_id => {
                                    found = true;
                                    break;
                                }
                                DfmNamedGroupEntry::Group(_) => {}
                            }
                        }
                        if !found {
                            return Err(DfmError::InvalidProfile(
                                "key_share entries must follow supported_groups order",
                            )
                            .into());
                        }
                        initial_key_share_groups.push(canonical_group);
                    }
                }
            }
            if initial_key_share_groups.is_empty() {
                return Err(DfmError::InvalidProfile(
                    "TLS 1.3 key_share must include at least one active group",
                )
                .into());
            }
        }
        (true, None) => {
            return Err(
                DfmError::InvalidProfile("key_share extension required for TLS 1.3").into(),
            );
        }
        (false, Some(_)) => {
            return Err(
                DfmError::InvalidProfile("key_share extension disallowed without TLS 1.3").into(),
            );
        }
        (false, None) => {}
    }

    // 6. Validate signature_algorithms.
    let verifier_schemes = config
        .verifier
        .supported_verify_schemes();
    let Some(sig_list) = sigalgs_entry else {
        return Err(DfmError::InvalidProfile("signature_algorithms extension required").into());
    };
    if sig_list.is_empty() || sig_list.len() > 32767 {
        return Err(DfmError::InvalidProfile("invalid signature_algorithms length").into());
    }
    let mut seen_sigs: BTreeSet<u16> = BTreeSet::new();
    let mut grease_sig_slots = 0usize;
    let mut active_sig_schemes = Vec::new();
    for entry in sig_list {
        match entry {
            DfmSignatureSchemeEntry::Grease => {
                grease_sig_slots += 1;
                if grease_sig_slots > GREASE_VALUES.len() {
                    return Err(DfmError::InvalidProfile(
                        "too many GREASE signature_algorithms slots",
                    )
                    .into());
                }
            }
            DfmSignatureSchemeEntry::Scheme(scheme) => {
                let raw_id = u16::from(*scheme);
                let canonical_scheme = SignatureScheme::from(raw_id);
                if is_grease(raw_id) {
                    return Err(DfmError::InvalidProfile(
                        "use DfmSignatureSchemeEntry::Grease for GREASE",
                    )
                    .into());
                }
                if !seen_sigs.insert(raw_id) {
                    return Err(DfmError::InvalidProfile("duplicate signature scheme").into());
                }
                // Enforce advertise-only policy by wire codepoint BEFORE checking verifier support
                // so advertise-only schemes (e.g. ML-DSA 0x0904-0x0906) never enter active_sig_schemes (R4).
                if is_advertise_only_signature_scheme(canonical_scheme) {
                    // Advertise-only: permitted on wire, rejected if peer selects in SKE / CV.
                } else if verifier_schemes
                    .iter()
                    .any(|v| u16::from(*v) == raw_id)
                {
                    active_sig_schemes.push(canonical_scheme);
                } else {
                    return Err(DfmError::InvalidProfile("unsupported signature scheme").into());
                }
            }
        }
    }
    if active_sig_schemes.is_empty() {
        return Err(DfmError::InvalidProfile("no active signature schemes offered").into());
    }

    // 7. Validate CompressCertificate L2 slot if present (RFC 8879 §3-4, R9).
    //    Every advertised compression algorithm must be backed by a configured
    //    CertDecompressor so the wire offer and acceptable set never diverge.
    let mut offered_cert_compression_algs = Vec::new();
    if let Some(algs) = cert_comp_entry {
        if !versions.tls13 {
            return Err(DfmError::InvalidProfile("compress_certificate requires TLS 1.3").into());
        }
        if algs.is_empty() || algs.len() > 127 {
            return Err(DfmError::InvalidProfile("invalid compress_certificate length").into());
        }
        let mut seen_algs: BTreeSet<u16> = BTreeSet::new();
        for alg in algs {
            if !seen_algs.insert(u16::from(*alg)) {
                return Err(
                    DfmError::InvalidProfile("duplicate compress_certificate algorithm").into(),
                );
            }
            if !config
                .cert_decompressors
                .iter()
                .any(|dec| dec.algorithm() == *alg)
            {
                return Err(DfmError::InvalidProfile(
                    "compress_certificate algorithm lacks configured decompressor",
                )
                .into());
            }
            offered_cert_compression_algs.push(*alg);
        }
    }

    let offered_alps = alps_entry
        .filter(|_| versions.tls13)
        .map(|spec| DfmOfferedAlps {
            codepoint: alps_wire_codepoint(spec),
            protocols: spec.protocols.clone(),
        });

    Ok(ValidatedDfmPlan {
        versions,
        active_groups,
        active_sig_schemes,
        initial_key_share_groups,
        key_share_grease_slots,
        offered_cert_compression_algs,
        offered_alps,
        offered_record_size_limit: record_size_limit_entry,
        offered_renegotiation_scsv,
    })
}

/// Starts all initial active TLS 1.3 key shares listed in `profile`.
pub(crate) fn start_initial_key_shares(
    plan: &ValidatedDfmPlan,
    config: &ClientConfig,
    kx_state: &mut KxState,
) -> Result<Vec<Box<dyn ActiveKeyExchange>>, Error> {
    let mut shares = Vec::with_capacity(plan.initial_key_share_groups.len());
    for (idx, group) in plan
        .initial_key_share_groups
        .iter()
        .enumerate()
    {
        if is_advertise_only_named_group(*group) {
            return Err(
                DfmError::InvalidProfile("advertise-only group cannot start key share").into(),
            );
        }
        let Some(skxg) = config.find_kx_group(*group, ProtocolVersion::TLSv1_3) else {
            return Err(DfmError::InvalidProfile("missing active TLS 1.3 kx group").into());
        };
        if idx == 0 {
            *kx_state = KxState::Start(skxg);
        }
        shares.push(skxg.start()?);
    }
    Ok(shares)
}

/// Finalizes cipher suites, exact-order extensions (including GREASE, L2 slots,
/// cookie on HRR, and RFC 7685 Padding), length checks, duplicate ID checks, and
/// `sent_extensions` BEFORE `ClientHelloPayload` encoding and transcript hashing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_client_hello(
    profile: &DfmProfile,
    plan: &ValidatedDfmPlan,
    state: &DfmConnectionState,
    config: &ClientConfig,
    server_name: &ServerName<'_>,
    session_id: &SessionId,
    extra_exts: &ClientExtensionsInput<'_>,
    active_key_shares: &[Box<dyn ActiveKeyExchange>],
    retry_cookie: Option<&PayloadU16<NonEmpty>>,
    hrr_changed_group: bool,
) -> Result<BuiltDfmClientHello, Error> {
    // 1. Finalize cipher suites in exact template order and verify final uniqueness.
    let mut cipher_suites = Vec::with_capacity(profile.cipher_suites.len());
    let mut final_suites: BTreeSet<u16> = BTreeSet::new();
    let mut grease_suite_cursor = 0usize;
    for entry in &profile.cipher_suites {
        let suite = match entry {
            DfmCipherSuiteEntry::Grease => {
                let id = state
                    .grease
                    .cipher_suites
                    .get(grease_suite_cursor)
                    .copied()
                    .ok_or(DfmError::InvalidProfile(
                        "GREASE cipher_suite cursor overflow",
                    ))?;
                grease_suite_cursor += 1;
                CipherSuite::from(id)
            }
            DfmCipherSuiteEntry::Suite(suite) => *suite,
        };
        if !final_suites.insert(u16::from(suite)) {
            return Err(DfmError::DuplicateCipherSuite(suite).into());
        }
        cipher_suites.push(suite);
    }

    // 2. Finalize extensions in exact template order (deferring Padding until length is known).
    let mut encoded_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(profile.extensions.len() + 1);
    let mut sent_extensions: Vec<ExtensionType> = Vec::new();
    let mut padding_slot_index: Option<usize> = None;
    let mut emitted_cookie = false;
    let mut offered_empty_session_ticket = false;
    let mut grease_ext_cursor = 0usize;

    for ext in &profile.extensions {
        match ext {
            DfmExtensionTemplate::Grease { payload_len } => {
                let typ = state
                    .grease
                    .extension_types
                    .get(grease_ext_cursor)
                    .copied()
                    .ok_or(DfmError::InvalidProfile("GREASE extension cursor overflow"))?;
                grease_ext_cursor += 1;
                // GREASE extensions are NEVER added to sent_extensions (Contract #4).
                encoded_exts.push((typ, vec![0u8; usize::from(*payload_len)]));
            }
            DfmExtensionTemplate::ServerName => {
                if config.enable_sni {
                    if let ServerName::DnsName(dns_name) = server_name {
                        let mut body = Vec::new();
                        ServerNamePayload::from(dns_name).encode(&mut body);
                        encoded_exts.push((u16::from(ExtensionType::ServerName), body));
                        sent_extensions.push(ExtensionType::ServerName);
                    }
                }
            }
            DfmExtensionTemplate::StatusRequest => {
                let mut body = Vec::new();
                CertificateStatusRequest::build_ocsp().encode(&mut body);
                encoded_exts.push((u16::from(ExtensionType::StatusRequest), body));
                // Permitted in TLS 1.2 ServerHello; TLS 1.3 EncryptedExtensions explicitly rejects it (R7).
                sent_extensions.push(ExtensionType::StatusRequest);
            }
            DfmExtensionTemplate::SupportedGroups(groups) => {
                let mut body = Vec::with_capacity(2 + groups.len() * 2);
                ((groups.len() * 2) as u16).encode(&mut body);
                let mut grease_group_cursor = 0usize;
                let mut final_groups: BTreeSet<u16> = BTreeSet::new();
                for g in groups {
                    let wire_id = match g {
                        DfmNamedGroupEntry::Grease => {
                            let id = state
                                .grease
                                .supported_groups
                                .get(grease_group_cursor)
                                .copied()
                                .ok_or(DfmError::InvalidProfile(
                                    "GREASE supported_groups cursor overflow",
                                ))?;
                            grease_group_cursor += 1;
                            id
                        }
                        DfmNamedGroupEntry::Group(group) => u16::from(*group),
                    };
                    if !final_groups.insert(wire_id) {
                        return Err(DfmError::InvalidProfile("duplicate supported_group").into());
                    }
                    wire_id.encode(&mut body);
                }
                encoded_exts.push((u16::from(ExtensionType::EllipticCurves), body));
                sent_extensions.push(ExtensionType::EllipticCurves);
            }
            DfmExtensionTemplate::EcPointFormats(fmts) => {
                let mut body = Vec::with_capacity(1 + fmts.len());
                (fmts.len() as u8).encode(&mut body);
                for fmt in fmts {
                    fmt.encode(&mut body);
                }
                encoded_exts.push((u16::from(ExtensionType::ECPointFormats), body));
                sent_extensions.push(ExtensionType::ECPointFormats);
            }
            DfmExtensionTemplate::SignatureAlgorithms(schemes) => {
                let mut body = Vec::with_capacity(2 + schemes.len() * 2);
                ((schemes.len() * 2) as u16).encode(&mut body);
                let mut grease_sig_cursor = 0usize;
                let mut final_sigs: BTreeSet<u16> = BTreeSet::new();
                for s in schemes {
                    let wire_id = match s {
                        DfmSignatureSchemeEntry::Grease => {
                            let id = state
                                .grease
                                .signature_algorithms
                                .get(grease_sig_cursor)
                                .copied()
                                .ok_or(DfmError::InvalidProfile(
                                    "GREASE signature_algorithms cursor overflow",
                                ))?;
                            grease_sig_cursor += 1;
                            id
                        }
                        DfmSignatureSchemeEntry::Scheme(scheme) => u16::from(*scheme),
                    };
                    if !final_sigs.insert(wire_id) {
                        return Err(DfmError::InvalidProfile("duplicate signature scheme").into());
                    }
                    wire_id.encode(&mut body);
                }
                // RFC 8446 §4.2: signature_algorithms is CH/CR-only, never valid in SH or EE (R7).
                encoded_exts.push((u16::from(ExtensionType::SignatureAlgorithms), body));
            }
            DfmExtensionTemplate::Alpn => {
                if let Some(protocols) = &extra_exts.protocols {
                    if !protocols.is_empty() {
                        let mut list_len = 0usize;
                        for proto in protocols {
                            let len = proto.as_ref().len();
                            if len == 0 || len > usize::from(u8::MAX) {
                                return Err(DfmError::InvalidProfile(
                                    "invalid ALPN protocol length",
                                )
                                .into());
                            }
                            list_len = list_len
                                .checked_add(1 + len)
                                .ok_or(DfmError::ClientHelloTooLarge)?;
                            if list_len > usize::from(u16::MAX) - 2 {
                                return Err(DfmError::ClientHelloTooLarge.into());
                            }
                        }
                        let mut body = Vec::with_capacity(2 + list_len);
                        protocols.encode(&mut body);
                        encoded_exts.push((u16::from(ExtensionType::ALProtocolNegotiation), body));
                        sent_extensions.push(ExtensionType::ALProtocolNegotiation);
                    }
                }
            }
            DfmExtensionTemplate::SignedCertificateTimestamp => {
                // Advertise-only empty RFC 6962 slot: NEVER added to sent_extensions (Contract #4).
                encoded_exts.push((u16::from(ExtensionType::SCT), Vec::new()));
            }
            DfmExtensionTemplate::Padding => {
                // Record exact template position; compute RFC 7685 padding after all other exts.
                padding_slot_index = Some(encoded_exts.len());
            }
            DfmExtensionTemplate::ExtendedMasterSecret => {
                encoded_exts.push((u16::from(ExtensionType::ExtendedMasterSecret), Vec::new()));
                sent_extensions.push(ExtensionType::ExtendedMasterSecret);
            }
            DfmExtensionTemplate::CompressCertificate(_) => {
                // Wire offer strictly matches the validated `offered_cert_compression_algs` (R9).
                let algs = &plan.offered_cert_compression_algs;
                let mut body = Vec::with_capacity(1 + algs.len() * 2);
                ((algs.len() * 2) as u8).encode(&mut body);
                for alg in algs {
                    alg.encode(&mut body);
                }
                // RFC 8879: compress_certificate is never echoed in SH/EE -> not in sent_extensions.
                encoded_exts.push((u16::from(ExtensionType::CompressCertificate), body));
            }
            DfmExtensionTemplate::RecordSizeLimit(limit) => {
                let mut body = Vec::with_capacity(2);
                limit.encode(&mut body);
                encoded_exts.push((u16::from(ExtensionType::RecordSizeLimit), body));
                sent_extensions.push(ExtensionType::RecordSizeLimit);
            }
            DfmExtensionTemplate::EmptySessionTicket => {
                // Strictly empty 0-byte slot; never resumes. Not added to sent_extensions so
                // TLS 1.3 ServerHello echo still fails closed; TLS 1.2 ServerHello echo is
                // permitted via `DfmOfferedSnapshot::offered_empty_session_ticket` (RFC 5077).
                encoded_exts.push((u16::from(ExtensionType::SessionTicket), Vec::new()));
                offered_empty_session_ticket = true;
            }
            DfmExtensionTemplate::SupportedVersions(versions) => {
                let mut body = Vec::with_capacity(1 + versions.len() * 2);
                ((versions.len() * 2) as u8).encode(&mut body);
                let mut grease_ver_cursor = 0usize;
                let mut final_versions: BTreeSet<u16> = BTreeSet::new();
                for v in versions {
                    let wire_id = match v {
                        DfmVersionEntry::Grease => {
                            let id = state
                                .grease
                                .supported_versions
                                .get(grease_ver_cursor)
                                .copied()
                                .ok_or(DfmError::InvalidProfile(
                                    "GREASE supported_versions cursor overflow",
                                ))?;
                            grease_ver_cursor += 1;
                            id
                        }
                        DfmVersionEntry::Version(ver) => u16::from(*ver),
                    };
                    if !final_versions.insert(wire_id) {
                        return Err(DfmError::InvalidProfile("duplicate protocol version").into());
                    }
                    wire_id.encode(&mut body);
                }
                encoded_exts.push((u16::from(ExtensionType::SupportedVersions), body));
                sent_extensions.push(ExtensionType::SupportedVersions);
            }
            DfmExtensionTemplate::Cookie => {
                if let Some(cookie) = retry_cookie {
                    let mut body = Vec::new();
                    cookie.encode(&mut body);
                    // RFC 8446 §4.2: cookie is CH2/HRR-only, never valid in SH or EE (R7).
                    encoded_exts.push((u16::from(ExtensionType::Cookie), body));
                    emitted_cookie = true;
                }
            }
            DfmExtensionTemplate::PskKeyExchangeModes(modes) => {
                let mut body = Vec::with_capacity(1 + modes.len());
                (modes.len() as u8).encode(&mut body);
                for mode in modes {
                    mode.encode(&mut body);
                }
                // Never added to sent_extensions (servers never echo psk_key_exchange_modes).
                encoded_exts.push((u16::from(ExtensionType::PSKKeyExchangeModes), body));
            }
            DfmExtensionTemplate::KeyShare(ks_template) => {
                let mut share_entries: Vec<KeyShareEntry> = Vec::new();
                let mut final_ks_groups: BTreeSet<u16> = BTreeSet::new();
                if hrr_changed_group {
                    // RFC 8446 §4.2.8 & Contract #5: on HRR group change, emit ONLY the single
                    // newly requested active key share.
                    for akx in active_key_shares {
                        let wire_id = u16::from(akx.group());
                        if !final_ks_groups.insert(wire_id) {
                            return Err(
                                DfmError::InvalidProfile("duplicate key_share group").into()
                            );
                        }
                        share_entries.push(KeyShareEntry::new(akx.group(), akx.pub_key()));
                    }
                } else {
                    // CH1 or pure-cookie HRR: emit all key shares (including GREASE) in exact template order.
                    let mut ks_grease_cursor = 0usize;
                    for entry in ks_template {
                        match entry {
                            DfmKeyShareEntry::Grease => {
                                let sg_slot = plan
                                    .key_share_grease_slots
                                    .get(ks_grease_cursor)
                                    .copied()
                                    .ok_or(DfmError::InvalidProfile(
                                        "GREASE key_share cursor overflow",
                                    ))?;
                                ks_grease_cursor += 1;
                                let wire_id = state
                                    .grease
                                    .supported_groups
                                    .get(sg_slot)
                                    .copied()
                                    .ok_or(DfmError::InvalidProfile(
                                        "GREASE key_share group slot overflow",
                                    ))?;
                                if !final_ks_groups.insert(wire_id) {
                                    return Err(DfmError::InvalidProfile(
                                        "duplicate key_share group",
                                    )
                                    .into());
                                }
                                share_entries.push(KeyShareEntry::new(
                                    NamedGroup::from(wire_id),
                                    &[0x00][..],
                                ));
                            }
                            DfmKeyShareEntry::Group(group) => {
                                let raw_id = u16::from(*group);
                                let canonical_group = NamedGroup::from(raw_id);
                                if !final_ks_groups.insert(raw_id) {
                                    return Err(DfmError::InvalidProfile(
                                        "duplicate key_share group",
                                    )
                                    .into());
                                }
                                let akx = active_key_shares
                                    .iter()
                                    .find(|k| k.group() == canonical_group)
                                    .ok_or(DfmError::InvalidProfile(
                                        "missing active key share for template group",
                                    ))?;
                                share_entries.push(KeyShareEntry::new(akx.group(), akx.pub_key()));
                            }
                        }
                    }
                }

                let mut ks_list_len = 0usize;
                for entry in &share_entries {
                    ks_list_len = ks_list_len
                        .checked_add(4 + entry.payload.0.len())
                        .ok_or(DfmError::ClientHelloTooLarge)?;
                    if ks_list_len > usize::from(u16::MAX) - 2 {
                        return Err(DfmError::ClientHelloTooLarge.into());
                    }
                }
                let mut body = Vec::with_capacity(2 + ks_list_len);
                share_entries.encode(&mut body);
                encoded_exts.push((u16::from(ExtensionType::KeyShare), body));
                sent_extensions.push(ExtensionType::KeyShare);
            }
            DfmExtensionTemplate::Alps(spec) => {
                let typ = alps_wire_codepoint(spec);
                let mut list_bytes = Vec::new();
                for proto in &spec.protocols {
                    (proto.len() as u8).encode(&mut list_bytes);
                    list_bytes.extend_from_slice(proto);
                }
                let mut body = Vec::with_capacity(2 + list_bytes.len());
                (list_bytes.len() as u16).encode(&mut body);
                body.extend_from_slice(&list_bytes);
                // ALPS (17513/17613) is NEVER added to sent_extensions; it is consumed
                // exclusively in TLS 1.3 EncryptedExtensions when negotiated ALPN matches ALPN ∩ ALPS.
                encoded_exts.push((typ, body));
            }
            DfmExtensionTemplate::EchGrease(_) => {
                let body = state
                    .ech_grease_body
                    .clone()
                    .ok_or(DfmError::InvalidProfile("missing ECH GREASE state"))?;
                // Synthetic ECH GREASE: NEVER in sent_extensions (SH/EE/HRR ECH echo rejected).
                encoded_exts.push((u16::from(ExtensionType::EncryptedClientHello), body));
            }
            DfmExtensionTemplate::RenegotiationInfo => {
                // RFC 5746 initial handshake renegotiation_info payload: length-prefixed empty [0x00].
                encoded_exts.push((u16::from(ExtensionType::RenegotiationInfo), vec![0x00]));
                sent_extensions.push(ExtensionType::RenegotiationInfo);
            }
            DfmExtensionTemplate::Raw(raw) => {
                // Controlled unknown extension: NEVER added to sent_extensions (C-09).
                encoded_exts.push((raw.typ, raw.payload.clone()));
            }
        }
    }

    // If HRR supplied a cookie and the template did not contain an explicit Cookie slot,
    // insert `cookie` immediately before the Padding slot (or at the end), preserving the
    // relative order of every CH1 extension (Contract #5).
    if let Some(cookie) = retry_cookie {
        if !emitted_cookie {
            let mut body = Vec::new();
            cookie.encode(&mut body);
            let insert_at = padding_slot_index.unwrap_or(encoded_exts.len());
            // RFC 8446 §4.2: cookie is CH2/HRR-only, never valid in SH or EE (R7).
            encoded_exts.insert(insert_at, (u16::from(ExtensionType::Cookie), body));
            if let Some(pad_idx) = &mut padding_slot_index {
                *pad_idx += 1;
            }
        }
    }

    // 3. Apply RFC 7685 Padding at the exact Padding slot if templated (Contract #4).
    // Handshake message length including 4-byte Handshake header:
    //   4 (hs header) + 2 (legacy_version) + 32 (random) + 1 + sid_len
    //   + 2 + 2*ciphers + 2 (compression_methods) + 2 (extensions length) + sum(4 + ext_len)
    let prefix_with_hs_header =
        4usize + 2 + 32 + 1 + session_id.as_ref().len() + 2 + cipher_suites.len() * 2 + 2;
    let exts_bytes_before_padding: usize =
        encoded_exts
            .iter()
            .try_fold(0usize, |acc, (_, body)| {
                if body.len() > usize::from(u16::MAX) {
                    return Err(Error::from(DfmError::ClientHelloTooLarge));
                }
                acc.checked_add(4 + body.len())
                    .ok_or_else(|| Error::from(DfmError::ClientHelloTooLarge))
            })?;

    if let Some(pad_idx) = padding_slot_index {
        let unpadded_total = prefix_with_hs_header
            .checked_add(2)
            .and_then(|v| v.checked_add(exts_bytes_before_padding))
            .ok_or(DfmError::ClientHelloTooLarge)?;

        if (PADDING_MIN_TRIGGER_LEN..=PADDING_MAX_TRIGGER_LEN).contains(&unpadded_total) {
            let needed = PADDING_TARGET_MIN_LEN - unpadded_total;
            let pad_len = needed.saturating_sub(4);
            // Padding extension (21) is NEVER added to sent_extensions (servers never echo padding).
            encoded_exts.insert(
                pad_idx,
                (u16::from(ExtensionType::Padding), vec![0u8; pad_len]),
            );
        }
    }

    // 4. Final duplicate extension ID and total wire length verification before snapshot/encoding.
    let mut final_ids: BTreeSet<u16> = BTreeSet::new();
    let mut total_exts_len = 0usize;
    for (typ, body) in &encoded_exts {
        if !final_ids.insert(*typ) {
            return Err(DfmError::DuplicateExtension(*typ).into());
        }
        if body.len() > usize::from(u16::MAX) {
            return Err(DfmError::ClientHelloTooLarge.into());
        }
        total_exts_len = total_exts_len
            .checked_add(4 + body.len())
            .ok_or(DfmError::ClientHelloTooLarge)?;
    }
    if total_exts_len > usize::from(u16::MAX) {
        return Err(DfmError::ClientHelloTooLarge.into());
    }
    let total_payload_len = (prefix_with_hs_header - 4)
        .checked_add(if encoded_exts.is_empty() {
            0
        } else {
            2 + total_exts_len
        })
        .ok_or(DfmError::ClientHelloTooLarge)?;
    if total_payload_len > 0x00ff_ffff {
        return Err(DfmError::ClientHelloTooLarge.into());
    }

    let offered_cert_compression = plan.versions.tls13
        && !plan
            .offered_cert_compression_algs
            .is_empty();

    let snapshot = DfmOfferedSnapshot {
        offered_tls12: plan.versions.tls12,
        offered_tls13: plan.versions.tls13,
        offered_renegotiation_scsv: plan.offered_renegotiation_scsv,
        offered_empty_session_ticket,
        active_groups: plan.active_groups.clone(),
        active_sig_schemes: plan.active_sig_schemes.clone(),
        cert_compression_algs: plan.offered_cert_compression_algs.clone(),
        alps: plan.offered_alps.clone(),
        offered_record_size_limit: plan.offered_record_size_limit,
    };

    Ok(BuiltDfmClientHello {
        supported_versions: plan.versions,
        cipher_suites,
        wire_extensions: DfmWireExtensions {
            entries: encoded_exts,
        },
        sent_extensions,
        offered_cert_compression,
        snapshot,
    })
}

/// Wire extension type IDs for ALPS (old `17513` vs new `17613`).
const ALPS_OLD_CODEPOINT: u16 = 17513;
const ALPS_NEW_CODEPOINT: u16 = 17613;

/// Single source of truth mapping [`DfmAlpsSpec`] to its TLS wire extension ID.
#[inline]
const fn alps_wire_codepoint(spec: &DfmAlpsSpec) -> u16 {
    if spec.use_new_codepoint {
        ALPS_NEW_CODEPOINT
    } else {
        ALPS_OLD_CODEPOINT
    }
}

fn static_extension_id(ext: &DfmExtensionTemplate) -> u16 {
    match ext {
        DfmExtensionTemplate::ServerName => u16::from(ExtensionType::ServerName),
        DfmExtensionTemplate::StatusRequest => u16::from(ExtensionType::StatusRequest),
        DfmExtensionTemplate::SupportedGroups(_) => u16::from(ExtensionType::EllipticCurves),
        DfmExtensionTemplate::EcPointFormats(_) => u16::from(ExtensionType::ECPointFormats),
        DfmExtensionTemplate::SignatureAlgorithms(_) => {
            u16::from(ExtensionType::SignatureAlgorithms)
        }
        DfmExtensionTemplate::Alpn => u16::from(ExtensionType::ALProtocolNegotiation),
        DfmExtensionTemplate::SignedCertificateTimestamp => u16::from(ExtensionType::SCT),
        DfmExtensionTemplate::Padding => u16::from(ExtensionType::Padding),
        DfmExtensionTemplate::ExtendedMasterSecret => {
            u16::from(ExtensionType::ExtendedMasterSecret)
        }
        DfmExtensionTemplate::CompressCertificate(_) => {
            u16::from(ExtensionType::CompressCertificate)
        }
        DfmExtensionTemplate::RecordSizeLimit(_) => u16::from(ExtensionType::RecordSizeLimit),
        DfmExtensionTemplate::EmptySessionTicket => u16::from(ExtensionType::SessionTicket),
        DfmExtensionTemplate::SupportedVersions(_) => u16::from(ExtensionType::SupportedVersions),
        DfmExtensionTemplate::Cookie => u16::from(ExtensionType::Cookie),
        DfmExtensionTemplate::PskKeyExchangeModes(_) => {
            u16::from(ExtensionType::PSKKeyExchangeModes)
        }
        DfmExtensionTemplate::KeyShare(_) => u16::from(ExtensionType::KeyShare),
        DfmExtensionTemplate::Alps(spec) => alps_wire_codepoint(spec),
        DfmExtensionTemplate::EchGrease(_) => u16::from(ExtensionType::EncryptedClientHello),
        DfmExtensionTemplate::RenegotiationInfo => u16::from(ExtensionType::RenegotiationInfo),
        DfmExtensionTemplate::Raw(raw) => raw.typ,
        DfmExtensionTemplate::Grease { .. } => unreachable!("GREASE handled separately"),
    }
}

/// Validates and applies a peer-echoed RFC 8449 `record_size_limit` extension
/// (TLS 1.3 `EncryptedExtensions` or TLS 1.2 `ServerHello`).
pub(crate) fn apply_peer_record_size_limit(
    common: &mut CommonState,
    offered_limit: Option<u16>,
    peer_limit: Option<u16>,
    version: ProtocolVersion,
) -> Result<(), Error> {
    let Some(peer_limit) = peer_limit else {
        return Ok(());
    };
    let Some(offered_limit) = offered_limit else {
        return Err(common.send_fatal_alert(
            AlertDescription::UnsupportedExtension,
            if version == ProtocolVersion::TLSv1_3 {
                PeerMisbehaved::UnsolicitedEncryptedExtension
            } else {
                PeerMisbehaved::UnsolicitedServerHelloExtension
            },
        ));
    };

    if peer_limit < MIN_RECORD_SIZE_LIMIT {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            DfmError::InvalidRecordSizeLimit(peer_limit),
        ));
    }

    let (outbound_max_payload, inbound_max_record) = match version {
        ProtocolVersion::TLSv1_3 => {
            let effective_peer = peer_limit.min(MAX_RECORD_SIZE_LIMIT_TLS13);
            // RFC 8449 §4: TLS 1.3 limit covers TLSInnerPlaintext (content + 1B ContentType + padding).
            let outbound_payload = usize::from(effective_peer - 1);
            let inbound_limit = usize::from(offered_limit.min(MAX_RECORD_SIZE_LIMIT_TLS13));
            (outbound_payload, inbound_limit)
        }
        ProtocolVersion::TLSv1_2 => {
            let effective_peer = peer_limit.min(MAX_RECORD_SIZE_LIMIT_TLS12);
            // RFC 8449 §4: TLS 1.2 limit covers TLSPlaintext.fragment.
            let outbound_payload = usize::from(effective_peer);
            let inbound_limit = usize::from(offered_limit.min(MAX_RECORD_SIZE_LIMIT_TLS12));
            (outbound_payload, inbound_limit)
        }
        _ => return Ok(()),
    };

    common.clamp_outbound_record_payload_limit(outbound_max_payload);
    if let Err(err) = common
        .record_layer
        .set_inbound_record_size_limit(inbound_max_record)
    {
        return Err(common.send_fatal_alert(AlertDescription::RecordOverflow, err));
    }
    Ok(())
}
