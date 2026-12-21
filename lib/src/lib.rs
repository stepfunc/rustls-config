#![doc = include_str!("../README.md")]

#[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc"))]
compile_error!("Features 'crypto-ring' and 'crypto-aws-lc' are mutually exclusive and cannot be enabled together");

#[cfg(not(any(feature = "crypto-ring", feature = "crypto-aws-lc")))]
compile_error!("'crypto-ring' OR 'crypto-aws-lc-rs' must be enabled");

/// The crypto provider that the crate's feature selects
#[cfg(feature = "crypto-ring")]
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    // rustls deprecates this provider for its lack of post-quantum key exchange
    #[allow(deprecated)]
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// The crypto provider that the crate's feature selects
#[cfg(feature = "crypto-aws-lc")]
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Client configurations
pub mod client;
/// Server configurations
pub mod server;

mod error;
mod name;
mod versions;

pub use error::*;
pub use name::*;
pub use versions::*;

pub(crate) mod common_name;
pub(crate) mod pem;
pub(crate) mod self_signed;
