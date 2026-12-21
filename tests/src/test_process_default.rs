//! A process has one default crypto provider, so this test has a test executable to itself

mod common;

use common::{ca_san_dir, handshake, self_signed_dir};
use sfio_rustls_config::{ClientNameVerification, ProtocolVersions, ServerNameVerification};
use tokio_rustls::rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};

#[cfg(feature = "crypto-ring")]
fn feature_provider() -> CryptoProvider {
    #[allow(deprecated)]
    tokio_rustls::rustls::crypto::ring::default_provider()
}

#[cfg(feature = "crypto-aws-lc")]
fn feature_provider() -> CryptoProvider {
    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
}

/// A provider that no configuration or handshake can use
fn unusable_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: Vec::new(),
        kx_groups: Vec::new(),
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        ..feature_provider()
    }
}

#[tokio::test]
async fn the_process_default_provider_is_not_used() {
    unusable_provider().install_default().unwrap();
    let versions = ProtocolVersions::v13_only();

    let dir = ca_san_dir();
    let server = sfio_rustls_config::server::authority(
        versions,
        ClientNameVerification::None,
        &dir.join("ca.crt"),
        &dir.join("server.crt"),
        &dir.join("server.key"),
        None,
    )
    .unwrap();
    let client = sfio_rustls_config::client::authority(
        versions,
        ServerNameVerification::SanOrCommonName,
        &dir.join("ca.crt"),
        &dir.join("client.crt"),
        &dir.join("client.key"),
        None,
    )
    .unwrap();
    handshake("server42", client, server).await.assert_success();

    // jim and bill each expect the other's certificate
    let dir = self_signed_dir();
    let (bill, jim) = (dir.join("bill.crt"), dir.join("jim.crt"));
    let server =
        sfio_rustls_config::server::self_signed(versions, &bill, &jim, &dir.join("jim.key"), None)
            .unwrap();
    let client =
        sfio_rustls_config::client::self_signed(versions, &jim, &bill, &dir.join("bill.key"), None)
            .unwrap();
    handshake("whatever", client, server).await.assert_success();
}
