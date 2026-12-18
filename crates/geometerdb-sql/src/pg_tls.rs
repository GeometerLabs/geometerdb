// Purpose: Pure-Rust rustls TLS connector, URL sslmode/sslrootcert parser, and libpq-compatible certificate verifiers for PostgreSQL.
// Architectural layer: crates/geometerdb-sql (PostgreSQL TLS transport layer).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::TlsConnector;

use crate::models::{PostgresSslMode, StoreError};

/// Environment variable overriding default `sslmode` when the URL does not specify `sslmode`.
pub const ENV_POSTGRES_SSLMODE: &str = "GEOMETERDB_POSTGRES_SSLMODE";

/// Environment variable specifying a PEM CA certificate bundle path when the URL does not specify `sslrootcert`.
pub const ENV_POSTGRES_CA_CERT: &str = "GEOMETERDB_POSTGRES_CA_CERT";

/// Parsed PostgreSQL connection URL with `sslmode` and `sslrootcert` extracted and stripped
/// so `tokio_postgres::Config` never rejects `verify-ca`, `verify-full`, or `sslrootcert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPostgresTlsUrl {
    /// Connection string with `sslmode` and `sslrootcert` parameters stripped.
    pub sanitized_url: String,
    /// Effective resolved `PostgresSslMode` (`URL > config > env > Prefer`).
    pub ssl_mode: PostgresSslMode,
    /// Effective resolved PEM CA certificate path (`URL > config > env`).
    pub ca_cert_path: Option<String>,
}

/// Parse `sslmode` and `sslrootcert` from a PostgreSQL URL or libpq key-value connection string,
/// stripping both parameters from `sanitized_url` and applying config + environment fallbacks.
pub fn parse_postgres_url_tls(
    url: &str,
    config_ssl_mode: Option<PostgresSslMode>,
    config_ca_cert: Option<&str>,
) -> Result<ParsedPostgresTlsUrl, StoreError> {
    let env_sslmode = std::env::var(ENV_POSTGRES_SSLMODE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_ca_cert = std::env::var(ENV_POSTGRES_CA_CERT)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    resolve_postgres_url_tls(
        url,
        config_ssl_mode,
        config_ca_cert,
        env_sslmode.as_deref(),
        env_ca_cert.as_deref(),
    )
}

fn resolve_postgres_url_tls(
    url: &str,
    config_ssl_mode: Option<PostgresSslMode>,
    config_ca_cert: Option<&str>,
    env_sslmode: Option<&str>,
    env_ca_cert: Option<&str>,
) -> Result<ParsedPostgresTlsUrl, StoreError> {
    let trimmed = url.trim();
    let (sanitized_url, url_ssl_mode, url_ca_cert) = if trimmed.starts_with("postgres://")
        || trimmed.starts_with("postgresql://")
    {
        strip_url_tls_params(trimmed)?
    } else {
        strip_kv_tls_params(trimmed)?
    };

    let parsed_env_sslmode = match env_sslmode {
        Some(raw) if !raw.trim().is_empty() => Some(PostgresSslMode::parse(raw)?),
        _ => None,
    };

    let ssl_mode = url_ssl_mode
        .or(config_ssl_mode)
        .or(parsed_env_sslmode)
        .unwrap_or(PostgresSslMode::Prefer);

    let ca_cert_path = url_ca_cert
        .or_else(|| {
            config_ca_cert
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            env_ca_cert
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });

    Ok(ParsedPostgresTlsUrl {
        sanitized_url,
        ssl_mode,
        ca_cert_path,
    })
}

fn strip_url_tls_params(
    url: &str,
) -> Result<(String, Option<PostgresSslMode>, Option<String>), StoreError> {
    let (without_frag, fragment) = match url.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (url, None),
    };

    let Some((base, query)) = without_frag.split_once('?') else {
        return Ok((url.to_string(), None, None));
    };

    let mut url_ssl_mode: Option<PostgresSslMode> = None;
    let mut url_ca_cert: Option<String> = None;
    let mut kept_params: Vec<&str> = Vec::new();

    for segment in query.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (key, raw_val) = match segment.split_once('=') {
            Some((k, v)) => (k, v),
            None => (segment, ""),
        };
        if key.eq_ignore_ascii_case("sslmode") {
            let decoded = percent_decode(raw_val)?;
            url_ssl_mode = Some(PostgresSslMode::parse(&decoded)?);
        } else if key.eq_ignore_ascii_case("sslrootcert") {
            let decoded = percent_decode(raw_val)?;
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                url_ca_cert = Some(trimmed.to_string());
            }
        } else {
            kept_params.push(segment);
        }
    }

    let mut sanitized = String::from(base);
    if !kept_params.is_empty() {
        sanitized.push('?');
        sanitized.push_str(&kept_params.join("&"));
    }
    if let Some(frag) = fragment {
        sanitized.push('#');
        sanitized.push_str(frag);
    }

    Ok((sanitized, url_ssl_mode, url_ca_cert))
}

fn strip_kv_tls_params(
    conninfo: &str,
) -> Result<(String, Option<PostgresSslMode>, Option<String>), StoreError> {
    let mut url_ssl_mode: Option<PostgresSslMode> = None;
    let mut url_ca_cert: Option<String> = None;
    let mut kept_tokens: Vec<&str> = Vec::new();

    let bytes = conninfo.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let token_start = i;
        while i < len && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_end = i;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            // Bare token without '='; keep untouched for tokio_postgres to parse/error.
            kept_tokens.push(&conninfo[token_start..key_end]);
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let mut value = String::new();
        if i < len && bytes[i] == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    value.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'\'' {
                    i += 1;
                    break;
                } else {
                    let ch = conninfo[i..].chars().next().unwrap();
                    value.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else {
            while i < len && !bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\\' && i + 1 < len {
                    value.push(bytes[i + 1] as char);
                    i += 2;
                } else {
                    let ch = conninfo[i..].chars().next().unwrap();
                    value.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        let token_end = i;
        let key = &conninfo[token_start..key_end];
        if key.eq_ignore_ascii_case("sslmode") {
            url_ssl_mode = Some(PostgresSslMode::parse(&value)?);
        } else if key.eq_ignore_ascii_case("sslrootcert") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                url_ca_cert = Some(trimmed.to_string());
            }
        } else {
            kept_tokens.push(&conninfo[token_start..token_end]);
        }
    }

    Ok((kept_tokens.join(" "), url_ssl_mode, url_ca_cert))
}

fn percent_decode(input: &str) -> Result<String, StoreError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(StoreError::Tls(format!(
                    "truncated percent-escape in postgres URL parameter '{input}'"
                )));
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or_else(|| {
                StoreError::Tls(format!(
                    "invalid percent-escape in postgres URL parameter '{input}'"
                ))
            })?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or_else(|| {
                StoreError::Tls(format!(
                    "invalid percent-escape in postgres URL parameter '{input}'"
                ))
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| {
        StoreError::Tls(format!(
            "non-UTF-8 percent-decoded postgres URL parameter '{input}': {e}"
        ))
    })
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build a pure-Rust `rustls::ClientConfig` (backed by `ring`) for the given `PostgresSslMode`
/// and optional PEM CA certificate path.
///
/// Returns `Ok(None)` when `ssl_mode == PostgresSslMode::Disable`.
pub fn build_client_config(
    ssl_mode: PostgresSslMode,
    ca_cert_path: Option<&str>,
) -> Result<Option<Arc<ClientConfig>>, StoreError> {
    if ssl_mode == PostgresSslMode::Disable {
        return Ok(None);
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| StoreError::Tls(format!("failed to initialize rustls protocol versions: {e}")))?;

    let effective_mode = match ssl_mode {
        PostgresSslMode::Disable => unreachable!(),
        PostgresSslMode::Require if ca_cert_path.is_some() => PostgresSslMode::VerifyCa,
        PostgresSslMode::Prefer if ca_cert_path.is_some() => PostgresSslMode::VerifyCa,
        other => other,
    };

    let config = match effective_mode {
        PostgresSslMode::VerifyFull => {
            let roots = load_root_cert_store(ca_cert_path)?;
            let verifier = WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .map_err(|e| {
                StoreError::Tls(format!("failed to build verify-full server verifier: {e}"))
            })?;
            builder.with_webpki_verifier(verifier).with_no_client_auth()
        }
        PostgresSslMode::VerifyCa => {
            let roots = load_root_cert_store(ca_cert_path)?;
            let inner = WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .map_err(|e| {
                StoreError::Tls(format!("failed to build verify-ca server verifier: {e}"))
            })?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(VerifyCaServerCertVerifier { inner }))
                .with_no_client_auth()
        }
        PostgresSslMode::Require | PostgresSslMode::Prefer => {
            let verifier = NoVerifyServerCertVerifier {
                supported: provider.signature_verification_algorithms,
            };
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
        PostgresSslMode::Disable => unreachable!(),
    };

    Ok(Some(Arc::new(config)))
}

fn load_root_cert_store(ca_cert_path: Option<&str>) -> Result<RootCertStore, StoreError> {
    let mut store = RootCertStore::empty();

    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        tracing::warn!(
            error_count = native.errors.len(),
            loaded_count = native.certs.len(),
            "non-fatal errors while loading platform native root certificates"
        );
    }
    store.add_parsable_certificates(native.certs);

    if let Some(path) = ca_cert_path {
        let pem_bytes = std::fs::read(path).map_err(|e| {
            StoreError::Tls(format!(
                "failed to read postgres CA certificate file '{path}': {e}"
            ))
        })?;
        let mut parsed_certs: Vec<CertificateDer<'static>> = Vec::new();
        for cert_res in CertificateDer::pem_slice_iter(&pem_bytes) {
            let cert = cert_res.map_err(|e| {
                StoreError::Tls(format!(
                    "failed to parse PEM certificate in '{path}': {e}"
                ))
            })?;
            parsed_certs.push(cert);
        }
        if parsed_certs.is_empty() {
            return Err(StoreError::Tls(format!(
                "postgres CA certificate file '{path}' contained no PEM CERTIFICATE blocks"
            )));
        }
        let (added, _ignored) = store.add_parsable_certificates(parsed_certs);
        if added == 0 {
            return Err(StoreError::Tls(format!(
                "postgres CA certificate file '{path}' contained no valid X.509 trust anchors"
            )));
        }
    }

    if store.is_empty() {
        return Err(StoreError::Tls(
            "no trusted root CA certificates available for PostgreSQL TLS verification; \
             supply `sslrootcert` or set GEOMETERDB_POSTGRES_CA_CERT"
                .to_string(),
        ));
    }

    Ok(store)
}

/// Server certificate verifier for `sslmode=verify-ca`: validates the full X.509 certificate
/// chain, trust anchor, expiry, and TLS handshake signatures via `WebPkiServerVerifier`,
/// while permitting hostname / SAN mismatches.
#[derive(Debug)]
struct VerifyCaServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for VerifyCaServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            // WebPkiServerVerifier verifies the full trust-anchor chain, validity window, and
            // revocation status BEFORE invoking verify_server_name; only hostname mismatch is allowed.
            Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Server certificate verifier for `sslmode=require` / `sslmode=prefer` (without CA bundle):
/// encrypts transport and verifies TLS 1.2/1.3 handshake signatures without validating CA chain.
#[derive(Debug)]
struct NoVerifyServerCertVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoVerifyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Pure-Rust `tokio_postgres::tls::MakeTlsConnect` factory backed by `tokio-rustls`.
#[derive(Clone, Debug)]
pub struct RustlsMakeTlsConnect {
    config: Arc<ClientConfig>,
}

impl RustlsMakeTlsConnect {
    /// Wrap an already-built `rustls::ClientConfig`.
    pub fn new(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }

    /// Build a connector for the given `PostgresSslMode` and optional CA certificate path.
    /// Returns `Ok(None)` when `ssl_mode == PostgresSslMode::Disable`.
    pub fn from_ssl_mode(
        ssl_mode: PostgresSslMode,
        ca_cert_path: Option<&str>,
    ) -> Result<Option<Self>, StoreError> {
        Ok(build_client_config(ssl_mode, ca_cert_path)?.map(Self::new))
    }
}

impl<S> MakeTlsConnect<S> for RustlsMakeTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsTlsStream<S>;
    type TlsConnect = RustlsTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        let normalized = domain.trim_matches(|c| c == '[' || c == ']');
        let server_name = ServerName::try_from(normalized.to_string()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name '{domain}'"),
            )
        })?;
        Ok(RustlsTlsConnect {
            server_name,
            connector: TlsConnector::from(Arc::clone(&self.config)),
        })
    }
}

/// Per-connection `tokio_postgres::tls::TlsConnect` instance performing the async rustls handshake.
pub struct RustlsTlsConnect {
    server_name: ServerName<'static>,
    connector: TlsConnector,
}

impl<S> TlsConnect<S> for RustlsTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        let connector = self.connector;
        let server_name = self.server_name;
        Box::pin(async move {
            let tls_stream = connector.connect(server_name, stream).await?;
            Ok(RustlsTlsStream(tls_stream))
        })
    }
}

/// TLS-wrapped PostgreSQL stream exposing `AsyncRead`, `AsyncWrite`, and `ChannelBinding`.
pub struct RustlsTlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S> AsyncRead for RustlsTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for RustlsTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S> TlsStream for RustlsTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        let (_, session) = self.0.get_ref();
        if let Some(leaf) = session.peer_certificates().and_then(|certs| certs.first()) {
            let digest = Sha256::digest(leaf.as_ref());
            ChannelBinding::tls_server_end_point(digest.to_vec())
        } else {
            ChannelBinding::none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_extracts_and_strips_sslmode_and_sslrootcert() {
        // 1. sslmode=require
        let p = resolve_postgres_url_tls(
            "postgres://memory_app:secret@db.internal:5432/geometer?sslmode=require",
            None,
            None,
            None,
            None,
        )
        .expect("parse require url");
        assert_eq!(p.ssl_mode, PostgresSslMode::Require);
        assert_eq!(p.ca_cert_path, None);
        assert_eq!(
            p.sanitized_url,
            "postgres://memory_app:secret@db.internal:5432/geometer"
        );
        p.sanitized_url
            .parse::<tokio_postgres::Config>()
            .expect("sanitized url must parse in tokio_postgres");

        // 2. sslmode=verify-full&sslrootcert=... with surrounding standard params preserved
        let p = resolve_postgres_url_tls(
            "postgresql://memory_app:secret@db.example.com:5432/geometer?application_name=geometer&sslmode=verify-full&sslrootcert=%2Ftmp%2Fca.pem&connect_timeout=5",
            None,
            None,
            None,
            None,
        )
        .expect("parse verify-full url");
        assert_eq!(p.ssl_mode, PostgresSslMode::VerifyFull);
        assert_eq!(p.ca_cert_path.as_deref(), Some("/tmp/ca.pem"));
        assert_eq!(
            p.sanitized_url,
            "postgresql://memory_app:secret@db.example.com:5432/geometer?application_name=geometer&connect_timeout=5"
        );
        p.sanitized_url
            .parse::<tokio_postgres::Config>()
            .expect("sanitized verify-full url must parse in tokio_postgres");

        // 3. sslmode=verify-ca
        let p = resolve_postgres_url_tls(
            "postgres://memory_app@localhost:5432/geometer?sslmode=verify-ca&sslrootcert=/etc/ssl/pg-ca.pem",
            None,
            None,
            None,
            None,
        )
        .expect("parse verify-ca url");
        assert_eq!(p.ssl_mode, PostgresSslMode::VerifyCa);
        assert_eq!(p.ca_cert_path.as_deref(), Some("/etc/ssl/pg-ca.pem"));
        assert_eq!(
            p.sanitized_url,
            "postgres://memory_app@localhost:5432/geometer"
        );
        p.sanitized_url
            .parse::<tokio_postgres::Config>()
            .expect("sanitized verify-ca url must parse in tokio_postgres");

        // 4. sslmode=disable
        let p = resolve_postgres_url_tls(
            "postgres://localhost/geometer?sslmode=disable",
            None,
            None,
            None,
            None,
        )
        .expect("parse disable url");
        assert_eq!(p.ssl_mode, PostgresSslMode::Disable);
        assert_eq!(p.sanitized_url, "postgres://localhost/geometer");

        // 5. Default prefer when unspecified anywhere
        let p = resolve_postgres_url_tls("postgres://localhost/geometer", None, None, None, None)
            .expect("parse default prefer url");
        assert_eq!(p.ssl_mode, PostgresSslMode::Prefer);
        assert_eq!(p.ca_cert_path, None);
        assert_eq!(p.sanitized_url, "postgres://localhost/geometer");

        // 6. Env var overrides default when URL omits sslmode/sslrootcert, but URL wins if present
        let p_env = resolve_postgres_url_tls(
            "postgres://localhost/geometer",
            None,
            None,
            Some("verify-full"),
            Some("/etc/ssl/env-ca.pem"),
        )
        .expect("env fallback");
        assert_eq!(p_env.ssl_mode, PostgresSslMode::VerifyFull);
        assert_eq!(p_env.ca_cert_path.as_deref(), Some("/etc/ssl/env-ca.pem"));

        let p_url_wins = resolve_postgres_url_tls(
            "postgres://localhost/geometer?sslmode=require",
            Some(PostgresSslMode::VerifyFull),
            Some("/etc/ssl/cfg-ca.pem"),
            Some("disable"),
            Some("/etc/ssl/env-ca.pem"),
        )
        .expect("url wins over config and env");
        assert_eq!(p_url_wins.ssl_mode, PostgresSslMode::Require);
        assert_eq!(
            p_url_wins.ca_cert_path.as_deref(),
            Some("/etc/ssl/cfg-ca.pem")
        );

        // 7. Key-value conninfo format strips sslmode/sslrootcert cleanly
        let p_kv = resolve_postgres_url_tls(
            "host=db.example.com port=5432 user=memory_app sslmode=verify-full sslrootcert='/etc/ssl/pg ca.pem'",
            None,
            None,
            None,
            None,
        )
        .expect("parse kv conninfo");
        assert_eq!(p_kv.ssl_mode, PostgresSslMode::VerifyFull);
        assert_eq!(p_kv.ca_cert_path.as_deref(), Some("/etc/ssl/pg ca.pem"));
        assert_eq!(
            p_kv.sanitized_url,
            "host=db.example.com port=5432 user=memory_app"
        );
        p_kv.sanitized_url
            .parse::<tokio_postgres::Config>()
            .expect("sanitized kv conninfo must parse in tokio_postgres");

        // 8. Invalid sslmode returns StoreError::Tls
        let err = resolve_postgres_url_tls(
            "postgres://localhost/geometer?sslmode=allow-invalid",
            None,
            None,
            None,
            None,
        )
        .expect_err("invalid sslmode must fail");
        assert!(matches!(err, StoreError::Tls(_)));
    }

    #[test]
    fn client_config_builds_for_all_five_ssl_modes_and_implements_make_tls_connect() {
        fn assert_make_tls<T: MakeTlsConnect<tokio_postgres::Socket> + MakeTlsConnect<tokio::net::TcpStream>>() {}
        assert_make_tls::<RustlsMakeTlsConnect>();

        assert!(
            build_client_config(PostgresSslMode::Disable, None)
                .expect("disable mode")
                .is_none()
        );
        assert!(
            build_client_config(PostgresSslMode::Prefer, None)
                .expect("prefer mode")
                .is_some()
        );
        assert!(
            build_client_config(PostgresSslMode::Require, None)
                .expect("require mode")
                .is_some()
        );
        assert!(
            build_client_config(PostgresSslMode::VerifyCa, None)
                .expect("verify-ca mode")
                .is_some()
        );
        assert!(
            build_client_config(PostgresSslMode::VerifyFull, None)
                .expect("verify-full mode")
                .is_some()
        );

        // Missing CA cert path must fail cleanly with StoreError::Tls.
        let missing_err = build_client_config(
            PostgresSslMode::VerifyFull,
            Some("/nonexistent/geometerdb-test-missing-ca.pem"),
        )
        .expect_err("missing ca cert must fail");
        assert!(matches!(missing_err, StoreError::Tls(_)));

        // Verify make_tls_connect accepts both DNS hostnames and IP addresses (including bracketed IPv6).
        let mut connector = RustlsMakeTlsConnect::from_ssl_mode(PostgresSslMode::Require, None)
            .expect("require connector")
            .expect("some connector");
        assert!(
            <RustlsMakeTlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                &mut connector,
                "db.example.com"
            )
            .is_ok()
        );
        assert!(
            <RustlsMakeTlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                &mut connector,
                "127.0.0.1"
            )
            .is_ok()
        );
        assert!(
            <RustlsMakeTlsConnect as MakeTlsConnect<tokio::net::TcpStream>>::make_tls_connect(
                &mut connector,
                "[::1]"
            )
            .is_ok()
        );
    }
}
