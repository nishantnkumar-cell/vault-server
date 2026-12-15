//! Checks a running server the way the vault's clients connect: TLS 1.3 with
//! X25519MLKEM768 only, trusting only the server's own authority. CI uses it
//! instead of curl, whose OpenSSL on the runners has no ML-KEM.
//!
//!     cargo run --example tls-probe -- CA.pem https://localhost:8443/
//!
//! Prints the agreed TLS version and key exchange and the first line of the
//! answer to `GET /`; exits non-zero unless that answer is the empty 404 a stranger gets.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let (Some(ca), Some(url)) = (a.get(1), a.get(2)) else {
        anyhow::bail!("usage: tls-probe CA.pem https://HOST:PORT/");
    };
    let authority = url
        .strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .ok_or_else(|| anyhow::anyhow!("not an https:// address: {url}"))?;
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    let addr = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:443")
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(ca)?)?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(vault_server::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(&addr).await?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(host.to_owned())?, tcp)
        .await?;
    let (_, session) = tls.get_ref();
    println!(
        "{:?}, {:?}",
        session.protocol_version().unwrap(),
        session.negotiated_key_exchange_group().unwrap().name()
    );
    tls.write_all(
        format!("GET / HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let first = String::from_utf8_lossy(&answer);
    let first = first.lines().next().unwrap_or_default();
    println!("{first}");
    anyhow::ensure!(
        first.starts_with("HTTP/1.1 404"),
        "the server did not give a stranger its empty 404"
    );
    Ok(())
}
