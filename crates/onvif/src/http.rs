//! One SOAP request, over TLS to a pinned certificate or over plain HTTP,
//! and what came back.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST, WWW_AUTHENTICATE};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use gantry_protect::Fingerprint;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::xml::MAX_DOCUMENT;
use crate::Error;

pub const TIMEOUT: Duration = Duration::from_secs(10);

/// How the camera is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Plain,
    /// TLS, and only to a camera presenting exactly this certificate.
    Tls(Fingerprint),
}

impl Transport {
    fn usual_port(self) -> u16 {
        match self {
            Self::Plain => 80,
            Self::Tls(_) => 443,
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

pub struct Reply {
    pub status: u16,
    /// Each `WWW-Authenticate` header the camera sent.
    pub challenges: Vec<String>,
    pub body: String,
}

/// The `Host` header for an address, with brackets around a bare IPv6 one.
fn authority(host: &str, port: u16, usual: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
    if port == usual {
        host
    } else {
        format!("{host}:{port}")
    }
}

pub async fn post(
    transport: Transport,
    host: &str,
    port: u16,
    path: &str,
    action: &str,
    authorization: Option<&str>,
    body: String,
) -> Result<Reply, Error> {
    let protocol = |error: &dyn std::fmt::Display| Error::Protocol(error.to_string());
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(HOST, authority(host, port, transport.usual_port()))
        .header(CONTENT_TYPE, format!(r#"application/soap+xml; charset=utf-8; action="{action}""#));
    if let Some(authorization) = authorization {
        request = request.header(AUTHORIZATION, authorization);
    }
    let request = request.body(Full::new(Bytes::from(body))).map_err(|error| protocol(&error))?;

    let exchange = async {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let stream: Box<dyn Stream> = match transport {
            Transport::Plain => Box::new(TcpStream::connect((bare, port)).await.map_err(Error::Connect)?),
            Transport::Tls(pin) => Box::new(gantry_protect::connect_pinned(bare, port, pin).await.map_err(|error| {
                let text = error.to_string();
                if text.contains("fingerprint mismatch") {
                    // The shared pinning code words this for a console.
                    let presented = text.rsplit("presented ").next().unwrap_or_default();
                    Error::CertificateMismatch(format!("it presented {presented}"))
                } else {
                    Error::Connect(error)
                }
            })?),
        };
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|error| protocol(&error))?;
        let driver = tokio::spawn(connection);
        let response = sender.send_request(request).await.map_err(|error| protocol(&error))?;
        let status = response.status().as_u16();
        let challenges = response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        let body = Limited::new(response.into_body(), MAX_DOCUMENT)
            .collect()
            .await
            .map_err(|error| Error::Protocol(format!("reading the answer: {error}")))?
            .to_bytes();
        driver.abort();
        Ok(Reply { status, challenges, body: String::from_utf8_lossy(&body).into_owned() })
    };
    tokio::time::timeout(TIMEOUT, exchange).await.map_err(|_| Error::Timeout(TIMEOUT.as_secs()))?
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_host_header_names_the_port_only_when_it_is_unusual() {
        assert_eq!(super::authority("192.0.2.10", 80, 80), "192.0.2.10");
        assert_eq!(super::authority("192.0.2.10", 8000, 80), "192.0.2.10:8000");
        assert_eq!(super::authority("192.0.2.10", 443, 443), "192.0.2.10");
        assert_eq!(super::authority("192.0.2.10", 80, 443), "192.0.2.10:80");
        assert_eq!(super::authority("2001:db8::1", 80, 80), "[2001:db8::1]");
        assert_eq!(super::authority("[2001:db8::1]", 8080, 80), "[2001:db8::1]:8080");
    }
}
