//! Pure-Rust hybrid [`CryptoProvider`] and DFM support (ADR-0026).
//!
//! Combines `ring` classical primitives with `libcrux-ml-kem` (`ML-KEM-768`) to
//! provide standardized `X25519MLKEM768` (`0x11ec`, wire order
//! `ML-KEM-768 || X25519`) key exchange without `aws-lc-rs` or CMake.

mod hybrid;
mod mlkem;
#[cfg(all(test, feature = "std"))]
mod tests;

use crate::crypto::{CryptoProvider, SupportedKxGroup};

/// Key exchange groups supported by the pure-Rust hybrid provider.
///
/// [`DEFAULT_KX_GROUPS`] prioritizes [`kx_group::X25519MLKEM768`] followed by
/// classical `ring` groups. [`ALL_KX_GROUPS`] additionally includes standalone
/// [`kx_group::MLKEM768`].
pub mod kx_group {
    pub use super::hybrid::X25519MLKEM768;
    pub use super::mlkem::MLKEM768;
    pub use crate::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
}

/// Default key exchange groups for the pure-Rust hybrid provider.
///
/// Prioritizes `X25519MLKEM768` (`0x11ec`) while retaining classical `X25519`,
/// `secp256r1`, and `secp384r1` so rustls's built-in hybrid component
/// optimization and classical fallbacks work seamlessly.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// All key exchange groups supported by the pure-Rust hybrid provider.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    kx_group::MLKEM768,
];

/// Returns a pure-Rust [`CryptoProvider`] combining `ring` with
/// `libcrux-ml-kem` (`X25519MLKEM768` preferred by default).
///
/// Preserves all `ring` cipher suites, WebPKI signature verification
/// algorithms, `SecureRandom`, and `KeyProvider` unchanged.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        ..crate::crypto::ring::default_provider()
    }
}
