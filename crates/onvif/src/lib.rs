//! A small, read-only ONVIF client: enough to find a camera, ask what it
//! is, where its video is and which events it reports. It never changes
//! anything on the camera.
//!
//! Where a camera offers ONVIF over TLS it is used, with the camera's
//! certificate pinned as Gantry pins a UniFi console's, and a connection
//! made that way is never left for a plain one. Many cameras only offer
//! plain HTTP, with no certificate to check. Either way the password is
//! only ever used to compute a digest, never sent, and requests only ever
//! go to the address the caller gave: where a camera names another host
//! for one of its services, the name is ignored.

mod auth;
mod camera;
mod digest_hash;
mod discovery;
mod http;
mod time;
mod xml;

pub use camera::{Camera, Exchange, Information, Profile, Service, EVENTS, MEDIA, MEDIA2};
pub use gantry_protect::{fetch_fingerprint, BadFingerprint, Fingerprint};
pub use http::Transport;
pub use discovery::{discover, parse_matches, probe, Found};

/// The path every ONVIF device answers its device service on.
pub const DEVICE_PATH: &str = "/onvif/device_service";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not reach the camera: {0}")]
    Connect(#[source] std::io::Error),
    #[error("the camera did not answer within {0} seconds")]
    Timeout(u64),
    #[error("the camera rejected the username or password")]
    BadCredentials,
    #[error("the camera signed this user in but does not let it ask for this")]
    NotAllowed,
    #[error("the camera only offers sign-in that would send the password as it is; refusing")]
    PasswordInTheClear,
    #[error("the camera wants a sign-in method this version does not know ({0})")]
    UnknownSignIn(String),
    #[error("the camera's certificate is not the one pinned ({0})")]
    CertificateMismatch(String),
    #[error("the camera names an https address for this service while being spoken to over plain HTTP")]
    Https,
    #[error("the camera answered {0}")]
    Status(u16),
    #[error("the camera refused: {0}")]
    Fault(String),
    #[error("the camera does not offer {0}")]
    NoService(&'static str),
    #[error("unexpected answer from the camera: {0}")]
    Protocol(String),
}
