use axum::{
    Router,
    body::Bytes,
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
};
// removed unused `service_fn` import
use rustls::pki_types::pem::PemObject;
use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::fs;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
#[allow(unused_imports)]
use tower::util::CallAll;

use crypto_backend::crypto::aead::decrypt_whole;
use crypto_backend::crypto::blob::EncryptedBlob;

#[derive(Clone)]
struct AppState {
    // Demo storage paths
    storage_dir: PathBuf,
    dek_dir: PathBuf,
}

#[derive(Debug, serde::Deserialize)]
struct UploadQuery {
    name: String,
}

#[tokio::main()]
async fn main() -> io::Result<()> {
    // ---- configure paths ----
    let storage_dir = PathBuf::from("server_storage");
    let dek_dir = PathBuf::from("server_deks");
    fs::create_dir_all(&storage_dir).await?;
    fs::create_dir_all(&dek_dir).await?;

    let state = AppState {
        storage_dir,
        dek_dir,
    };

    // ---- axum router ----
    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/upload", post(upload))
        .with_state(state);

    // ---- TLS ----
    // Put your PEM files here (server cert + private key).
    // For quick local testing you can generate with:
    // openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"
    let tls_config = load_rustls_config("cert.pem", "key.pem")?;
    let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let addr: SocketAddr = "0.0.0.0:8443".parse().unwrap();
    let listener = TcpListener::bind(addr).await?;
    println!("Server listening on https://{addr}");

    loop {
        let (tcp, peer) = listener.accept().await?;
        let tls_acceptor = tls_acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls = match tls_acceptor.accept(tcp).await {
                Ok(tls) => tls,
                Err(e) => {
                    eprintln!("[tls] accept error from {peer}: {e}");
                    return;
                }
            };

            // hyper 1.x + axum: adapt the TLS stream and Router for hyper
            let service = hyper_util::service::TowerToHyperService::new(app);
            let io = hyper_util::rt::tokio::TokioIo::new(tls);

            let conn = hyper::server::conn::http1::Builder::new().serve_connection(io, service);

            if let Err(e) = conn.await {
                eprintln!("[http] connection error from {peer}: {e}");
            }
        });
    }
}

async fn upload(
    State(st): State<AppState>,
    Query(q): Query<UploadQuery>,
    body: Bytes,
) -> (StatusCode, String) {
    // 1) Parse encrypted blob
    let blob = match EncryptedBlob::from_bytes(&body) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("bad blob: {e}")),
    };

    // 1b) Ensure the request name matches the AAD the client bound into the blob.
    let expected_aad = format!("name={};v=1", q.name);
    if blob.header.aad != expected_aad.as_bytes() {
        return (
            StatusCode::BAD_REQUEST,
            "name does not match blob AAD".to_string(),
        );
    }

    // 2) Load the DEK associated with this "name" (demo approach).
    //    In a real design, the blob would include wrapped_dek and the server would unwrap it.
    let dek_path = st
        .dek_dir
        .join(format!("{}.dek", sanitize_filename(&q.name)));
    let dek = match load_dek(&dek_path).await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                format!("missing/invalid dek: {e}"),
            );
        }
    };

    // 3) Decrypt
    let plaintext = match decrypt_whole(&blob, &dek) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("decrypt failed: {e}")),
    };

    // 4) Store both encrypted + plaintext (demo). For ITAR, you’d usually store encrypted only.
    let safe = sanitize_filename(&q.name);
    let enc_path = st.storage_dir.join(format!("{safe}.encblob"));
    let plain_path = st.storage_dir.join(format!("{safe}.plain"));

    if let Err(e) = tokio::fs::write(&enc_path, blob.to_bytes()).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("store enc failed: {e}"),
        );
    }
    if let Err(e) = tokio::fs::write(&plain_path, plaintext).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("store plain failed: {e}"),
        );
    }

    (
        StatusCode::OK,
        format!("stored as {enc_path:?} and {plain_path:?}"),
    )
}

async fn load_dek(path: &Path) -> io::Result<[u8; 32]> {
    let b = tokio::fs::read(path).await?;
    if b.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dek file is not 32 bytes",
        ));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&b);
    Ok(dek)
}

fn sanitize_filename(name: &str) -> String {
    // very simple – good enough for demo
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

fn load_rustls_config(cert_path: &str, key_path: &str) -> io::Result<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| io::Error::other(format!("cert read: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::other(format!("cert parse: {e}")))?;

    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| io::Error::other(format!("key read/parse: {e}")))?;

    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::other(format!("tls config: {e}")))?;

    Ok(cfg)
}
