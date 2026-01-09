use crypto_backend::crypto::aead::{encrypt_whole, generate_dek};
use crypto_backend::crypto::blob::EncryptedBlob;

use std::{env, fs, io, path::PathBuf};
use tokio_rustls::rustls;

#[tokio::main]
async fn main() -> io::Result<()> {
    // Usage:
    // cargo run --bin client -- <file_path> [name] [https_host:port]
    //
    // Example:
    // cargo run --bin client -- ./drawing.pdf drawing.pdf localhost:8443

    let mut args = env::args().skip(1);
    let file_path = args
        .next()
        .map(PathBuf::from)
        .expect("usage: client <file_path> [name] [host:port]");
    let name = args
        .next()
        .unwrap_or_else(|| file_path.file_name().unwrap().to_string_lossy().to_string());
    let hostport = args.next().unwrap_or_else(|| "localhost:8443".to_string());

    let plaintext = fs::read(&file_path)?;

    // AAD: bind ciphertext to name (must be identical on decrypt)
    let aad = format!("name={name};v=1");

    let dek = generate_dek().expect("failed to generate dek");

    let blob: EncryptedBlob =
        encrypt_whole(&plaintext, aad.as_bytes(), &dek).expect("encrypt failed");

    // --- DEMO ONLY: write DEK where server expects it ---
    // In real design: wrap DEK to server pubkey and send wrapped key.
    fs::create_dir_all("server_deks")?;
    fs::write(format!("server_deks/{}.dek", sanitize_filename(&name)), dek)?;

    // Upload over HTTPS using hyper + tokio-rustls
    let resp = https_post_blob(&hostport, &name, blob.to_bytes()).await?;
    println!("{resp}");
    Ok(())
}

async fn https_post_blob(hostport: &str, name: &str, body: Vec<u8>) -> io::Result<String> {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, StatusCode};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    let _host = hostport.split(':').next().unwrap_or("localhost");
    let _port = hostport.split(':').nth(1).unwrap_or("8443");

    // Build a high-level hyper client using hyper-rustls and the provided rustls config.
    use hyper_rustls::HttpsConnectorBuilder;

    let https = HttpsConnectorBuilder::new()
        .with_tls_config(insecure_client_tls_config())
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(https);

    let uri = format!(
        "https://{hostport}/upload?name={}",
        urlencoding::encode(name)
    );
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/octet-stream")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| io::Error::other(format!("request build: {e}")))?;

    let resp = client
        .request(req)
        .await
        .map_err(|e| io::Error::other(format!("send: {e}")))?;

    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(format!("collect body: {e}")))?;
    let text = String::from_utf8_lossy(&collected.to_bytes()).to_string();

    if status != StatusCode::OK {
        return Err(io::Error::other(format!("server error {status}: {text}")));
    }
    Ok(text)
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Insecure TLS config for local dev: accepts any cert.
/// For real usage, load CA roots or pin the server cert.
fn insecure_client_tls_config() -> rustls::ClientConfig {
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::UnixTime;
    use rustls::{Error as TlsError, SignatureScheme};
    use std::sync::Arc;

    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ]
        }
    }

    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth()
}
