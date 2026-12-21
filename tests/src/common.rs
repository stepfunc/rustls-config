//! What the test executables share
// each executable uses a part of this
#![allow(dead_code)]

use std::convert::TryInto;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub fn certs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("certs")
}

pub fn self_signed_dir() -> PathBuf {
    certs_dir().join("self-signed")
}

pub fn ca_san_dir() -> PathBuf {
    certs_dir().join("authority").join("san")
}

pub async fn connect() -> (TcpStream, TcpStream) {
    fn local_host(port: u16) -> SocketAddr {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into()
    }

    let listener = tokio::net::TcpListener::bind(local_host(0)).await.unwrap();
    let assigned_port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(local_host(assigned_port)).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();

    (client, server)
}

#[must_use]
pub struct HandshakeResult {
    client: std::io::Result<tokio_rustls::client::TlsStream<TcpStream>>,
    server: std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>,
}

impl HandshakeResult {
    pub fn assert_success(self) {
        self.server.expect("server handshake failed");
        self.client.expect("client handshake failed");
    }

    pub fn assert_failure(self) {
        self.server.expect_err("server handshake did NOT fail");
        self.client.expect_err("client handshake did NOT fail");
    }
}

/// Run a handshake between the two configurations, with the client asking for `name`
pub async fn handshake(
    name: &'static str,
    client_config: ClientConfig,
    server_config: ServerConfig,
) -> HandshakeResult {
    let (client, server) = connect().await;

    let connector = TlsConnector::from(Arc::new(client_config));
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let server_task = tokio::spawn(acceptor.accept(server));

    let name: ServerName = name.try_into().unwrap();

    let client = connector.connect(name, client).await;
    let server = server_task.await.unwrap();

    HandshakeResult { client, server }
}
