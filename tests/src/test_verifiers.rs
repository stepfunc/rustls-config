mod common;

use common::{ca_san_dir, certs_dir, connect, handshake, self_signed_dir, HandshakeResult};
use sfio_rustls_config::{ClientNameVerification, ProtocolVersions, ServerNameVerification};
use std::convert::TryInto;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn ca_subject_only_dir() -> PathBuf {
    certs_dir().join("authority").join("subject_cn_only")
}

fn ca_repeated_attribute_dir() -> PathBuf {
    certs_dir()
        .join("authority")
        .join("subject_repeats_attribute")
}

fn get_self_signed_server_config() -> ServerConfig {
    sfio_rustls_config::server::self_signed(
        ProtocolVersions::v13_only(),
        &self_signed_dir().join("bill.crt"),
        &self_signed_dir().join("jim.crt"),
        &self_signed_dir().join("jim.key"),
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn self_signed_verifier_works() {
    let server_config = get_self_signed_server_config();

    // this config pairs with the server config, i.e. jim and bill want to talk
    let client_config = sfio_rustls_config::client::self_signed(
        ProtocolVersions::v13_only(),
        &self_signed_dir().join("jim.crt"),
        &self_signed_dir().join("bill.crt"),
        &self_signed_dir().join("bill.key"),
        None,
    )
    .unwrap();

    let (client, server) = connect().await;

    let connector = TlsConnector::from(Arc::new(client_config));
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let server_task = tokio::spawn(acceptor.accept(server));

    // doesn't matter what this is b/c it won't be checked
    let name: ServerName = "whatever".try_into().unwrap();

    let _client = connector.connect(name, client).await.unwrap();
    let _server = server_task.await.unwrap();
}

#[tokio::test]
async fn self_signed_verifier_rejects_wrong_cert() {
    let server_config = get_self_signed_server_config();

    // this client config conflicts with the server config
    let client_config = sfio_rustls_config::client::self_signed(
        ProtocolVersions::v13_only(),
        &self_signed_dir().join("ted.crt"),
        &self_signed_dir().join("bill.crt"),
        &self_signed_dir().join("bill.key"),
        None,
    )
    .unwrap();

    let (client, server) = connect().await;

    let connector = TlsConnector::from(Arc::new(client_config));
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let server_task = tokio::spawn(acceptor.accept(server));

    // doesn't matter what this is b/c it won't be checked
    let name: ServerName = "whatever".try_into().unwrap();

    // both client and server should fail
    connector.connect(name, client).await.unwrap_err();
    server_task.await.unwrap().unwrap_err();
}

#[test]
fn a_configuration_that_allows_no_protocol_version_is_an_error() {
    let none = ProtocolVersions::new();
    let dir = self_signed_dir();
    let (peer, local, key) = (
        dir.join("bill.crt"),
        dir.join("jim.crt"),
        dir.join("jim.key"),
    );
    sfio_rustls_config::client::self_signed(none, &peer, &local, &key, None).unwrap_err();
    sfio_rustls_config::server::self_signed(none, &peer, &local, &key, None).unwrap_err();

    let dir = ca_san_dir();
    let (ca, client, key) = (
        dir.join("ca.crt"),
        dir.join("client.crt"),
        dir.join("client.key"),
    );
    let name = ServerNameVerification::SanOrCommonName;
    sfio_rustls_config::client::authority(none, name, &ca, &client, &key, None).unwrap_err();
    let name = ClientNameVerification::None;
    sfio_rustls_config::server::authority(none, name, &ca, &client, &key, None).unwrap_err();
}

#[tokio::test]
async fn can_disable_server_name_verification_entirely() {
    perform_ca_handshake(
        "wrong_name",
        ProtocolVersions::v13_only(),
        ca_san_dir(),
        ClientNameVerification::None,
        ServerNameVerification::DisableNameVerification,
    )
    .await
    .assert_success();
}

#[tokio::test]
async fn can_verify_server_name_in_san_extension() {
    perform_ca_handshake(
        "server42",
        ProtocolVersions::v13_only(),
        ca_san_dir(),
        ClientNameVerification::None,
        ServerNameVerification::SanOrCommonName,
    )
    .await
    .assert_success();
}

#[tokio::test]
async fn does_not_verify_server_name_in_common_name_when_san_is_present() {
    perform_ca_handshake(
        "myserver",
        ProtocolVersions::v13_only(),
        ca_san_dir(),
        ClientNameVerification::None,
        ServerNameVerification::SanOrCommonName,
    )
    .await
    .assert_failure()
}

#[tokio::test]
async fn can_verify_server_name_in_common_name_when_san_is_absent() {
    perform_ca_handshake(
        "myserver",
        ProtocolVersions::v13_only(),
        ca_subject_only_dir(),
        ClientNameVerification::None,
        ServerNameVerification::SanOrCommonName,
    )
    .await
    .assert_success();
}

#[tokio::test]
async fn can_verify_server_name_in_common_name_when_the_subject_repeats_an_attribute() {
    perform_ca_handshake(
        "myserver",
        ProtocolVersions::v13_only(),
        ca_repeated_attribute_dir(),
        ClientNameVerification::None,
        ServerNameVerification::SanOrCommonName,
    )
    .await
    .assert_success();
}

#[tokio::test]
async fn can_verify_client_name_in_common_name_when_the_subject_repeats_an_attribute() {
    perform_ca_handshake(
        "whatever",
        ProtocolVersions::v13_only(),
        ca_repeated_attribute_dir(),
        ClientNameVerification::SanOrCommonName("myclient".try_into().unwrap()),
        ServerNameVerification::DisableNameVerification,
    )
    .await
    .assert_success();
}

#[tokio::test]
async fn rejects_server_whose_common_name_differs() {
    perform_ca_handshake(
        "myclient",
        ProtocolVersions::v13_only(),
        ca_subject_only_dir(),
        ClientNameVerification::None,
        ServerNameVerification::SanOrCommonName,
    )
    .await
    .assert_failure();
}

#[tokio::test]
async fn rejects_client_whose_common_name_differs() {
    perform_ca_handshake(
        "whatever",
        ProtocolVersions::v12_only(),
        ca_subject_only_dir(),
        ClientNameVerification::SanOrCommonName("myserver".try_into().unwrap()),
        ServerNameVerification::DisableNameVerification,
    )
    .await
    .assert_failure();
}

#[tokio::test]
async fn rejects_wrong_client_name() {
    perform_ca_handshake(
        "whatever",
        ProtocolVersions::v12_only(),
        ca_subject_only_dir(),
        ClientNameVerification::SanExtOnly("myclient".try_into().unwrap()),
        ServerNameVerification::DisableNameVerification,
    )
    .await
    .assert_failure();
}

async fn perform_ca_handshake(
    name: &'static str,
    versions: ProtocolVersions,
    path: PathBuf,
    client_name_verification: ClientNameVerification,
    server_name_verification: ServerNameVerification,
) -> HandshakeResult {
    let server_config = sfio_rustls_config::server::authority(
        versions,
        client_name_verification,
        &path.join("ca.crt"),
        &path.join("server.crt"),
        &path.join("server.key"),
        None,
    )
    .unwrap();

    let client_config = sfio_rustls_config::client::authority(
        versions,
        server_name_verification,
        &path.join("ca.crt"),
        &path.join("client.crt"),
        &path.join("client.key"),
        None,
    )
    .unwrap();

    handshake(name, client_config, server_config).await
}
