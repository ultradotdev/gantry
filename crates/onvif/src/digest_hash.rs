//! The two hashes HTTP digest sign-in is defined with: MD5 (RFC 2617),
//! which most cameras ask for, and SHA-256 (RFC 7616), which newer ones
//! offer and which is chosen when both are.
//!
//! What is hashed includes the camera password, because that is the
//! protocol: the camera sends a challenge, both sides hash the password
//! together with it, and only the result crosses the network. Nothing is
//! stored. The client cannot pick another hash, since the camera computes
//! the same sum and compares.
//!
//! A code scanner rightly objects to a password going into a fast hash,
//! because as a way to *store* passwords that is a mistake, and it cannot
//! tell that mistake from this protocol. So these two calls live in one
//! file, and this file alone is left out of scanning (see
//! `.github/codeql/codeql-config.yml`); the rule stays on everywhere
//! else. Nothing but these two calls belongs here.
//!
//! The weakness the scanner points at is real in one respect: someone
//! able to watch the network could capture a digest and try to guess the
//! password from it. That is why the camera is spoken to over TLS unless
//! plain HTTP is asked for by name.

use md5::Md5;
use sha2::{Digest, Sha256};

pub(crate) fn md5(input: &[u8]) -> Vec<u8> {
    Md5::digest(input).to_vec()
}

pub(crate) fn sha256(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}
