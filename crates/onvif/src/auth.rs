//! The two ways ONVIF lets a client prove it knows the password without
//! sending it: HTTP digest, which the standard asks for, and the older
//! username token inside the message, which many cameras still want.
//! Sign-in that would send the password itself is never used.

use base64::Engine;
use sha1::{Digest, Sha1};

use crate::digest_hash;
use crate::xml::escape;

const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Random bytes as lowercase hex.
pub fn random_hex<const N: usize>() -> String {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("operating system random source failed");
    hex(&bytes)
}

/// The security header for a username token: the digest is
/// `Base64(SHA-1(nonce + created + password))`, over the nonce's bytes.
pub fn username_token(username: &str, password: &str, nonce: &[u8], created: &str) -> String {
    let mut hash = Sha1::new();
    hash.update(nonce);
    hash.update(created.as_bytes());
    hash.update(password.as_bytes());
    let digest = BASE64.encode(hash.finalize());
    format!(
        concat!(
            r#"<wsse:Security s:mustUnderstand="1" "#,
            r#"xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" "#,
            r#"xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">"#,
            "<wsse:UsernameToken><wsse:Username>{}</wsse:Username>",
            r#"<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{}</wsse:Password>"#,
            r#"<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{}</wsse:Nonce>"#,
            "<wsu:Created>{}</wsu:Created></wsse:UsernameToken></wsse:Security>"
        ),
        escape(username),
        digest,
        BASE64.encode(nonce),
        created
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Md5,
    Sha256,
}

impl Algorithm {
    fn hash(self, text: &str) -> String {
        match self {
            Self::Md5 => hex(&digest_hash::md5(text.as_bytes())),
            Self::Sha256 => hex(&digest_hash::sha256(text.as_bytes())),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }
}

/// What a camera asks for in a `WWW-Authenticate: Digest` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: Algorithm,
    /// Whether the camera offers `qop=auth`.
    pub qop: bool,
    /// The camera is saying the nonce expired, not that the password is wrong.
    pub stale: bool,
}

/// What kind of sign-in a `WWW-Authenticate` header names.
#[derive(Debug, PartialEq, Eq)]
pub enum Offer {
    Digest(Challenge),
    /// Basic: the password as it is. Never answered.
    Clear,
    Other(String),
}

/// Splits `key="value", key=value` pairs; commas inside quotes belong to
/// the value.
pub(crate) fn parameters(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let Some((key, after)) = rest.split_once('=') else { break };
        let after = after.trim_start();
        let (value, remainder) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut end = quoted.len();
            let mut characters = quoted.char_indices();
            while let Some((at, character)) = characters.next() {
                match character {
                    '\\' => {
                        if let Some((_, escaped)) = characters.next() {
                            value.push(escaped);
                        }
                    }
                    '"' => {
                        end = at + 1;
                        break;
                    }
                    other => value.push(other),
                }
            }
            (value, &quoted[end.min(quoted.len())..])
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_owned(), &after[end..])
        };
        out.push((key.trim().to_ascii_lowercase(), value));
        rest = remainder.trim_start().strip_prefix(',').unwrap_or("").trim_start();
    }
    out
}

/// Reads one `WWW-Authenticate` header value.
pub fn offer(header: &str) -> Offer {
    let header = header.trim();
    let (scheme, rest) = header.split_once(char::is_whitespace).unwrap_or((header, ""));
    if scheme.eq_ignore_ascii_case("basic") {
        return Offer::Clear;
    }
    if !scheme.eq_ignore_ascii_case("digest") {
        return Offer::Other(scheme.to_owned());
    }
    let pairs = parameters(rest);
    let get = |key: &str| pairs.iter().find(|(name, _)| name == key).map(|(_, value)| value.clone());
    let algorithm = match get("algorithm").as_deref() {
        None => Algorithm::Md5,
        Some(name) if name.eq_ignore_ascii_case("md5") => Algorithm::Md5,
        Some(name) if name.eq_ignore_ascii_case("sha-256") => Algorithm::Sha256,
        Some(other) => return Offer::Other(format!("Digest {other}")),
    };
    let (Some(realm), Some(nonce)) = (get("realm"), get("nonce")) else {
        return Offer::Other("Digest without a realm or nonce".to_owned());
    };
    let qop = get("qop");
    if qop.as_deref().is_some_and(|list| !list.split(',').any(|one| one.trim().eq_ignore_ascii_case("auth"))) {
        return Offer::Other("Digest that signs the whole message".to_owned());
    }
    Offer::Digest(Challenge {
        realm,
        nonce,
        opaque: get("opaque"),
        algorithm,
        qop: qop.is_some(),
        stale: get("stale").is_some_and(|stale| stale.eq_ignore_ascii_case("true")),
    })
}

/// The strongest digest challenge among a response's headers, or why
/// there is none to answer.
pub fn choose<'a>(headers: impl Iterator<Item = &'a str>) -> Result<Challenge, crate::Error> {
    let mut best: Option<Challenge> = None;
    let mut clear = false;
    let mut other = None;
    for header in headers {
        match offer(header) {
            Offer::Digest(challenge) => {
                if best.as_ref().is_none_or(|held| held.algorithm == Algorithm::Md5 && challenge.algorithm == Algorithm::Sha256) {
                    best = Some(challenge);
                }
            }
            Offer::Clear => clear = true,
            Offer::Other(name) => other = Some(name),
        }
    }
    match (best, clear, other) {
        (Some(challenge), _, _) => Ok(challenge),
        (None, true, _) => Err(crate::Error::PasswordInTheClear),
        (None, false, Some(name)) => Err(crate::Error::UnknownSignIn(name)),
        (None, false, None) => Err(crate::Error::BadCredentials),
    }
}

/// The `Authorization` header answering a digest challenge.
pub fn authorization(
    challenge: &Challenge,
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
    count: u32,
    client_nonce: &str,
) -> String {
    let hash = |text: String| challenge.algorithm.hash(&text);
    let ha1 = hash(format!("{username}:{}:{password}", challenge.realm));
    let ha2 = hash(format!("{method}:{uri}"));
    let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = format!(
        r#"Digest username="{}", realm="{}", nonce="{}", uri="{}", algorithm={}"#,
        quoted(username),
        quoted(&challenge.realm),
        quoted(&challenge.nonce),
        quoted(uri),
        challenge.algorithm.name()
    );
    let response = if challenge.qop {
        let count = format!("{count:08x}");
        out.push_str(&format!(r#", qop=auth, nc={count}, cnonce="{client_nonce}""#));
        hash(format!("{ha1}:{}:{count}:{client_nonce}:auth:{ha2}", challenge.nonce))
    } else {
        hash(format!("{ha1}:{}:{ha2}", challenge.nonce))
    };
    out.push_str(&format!(r#", response="{response}""#));
    if let Some(opaque) = &challenge.opaque {
        out.push_str(&format!(r#", opaque="{}""#, quoted(opaque)));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// A stand-in password, made afresh on every run so that nothing in
    /// the source can be mistaken for a real one.
    pub fn word() -> String {
        random_hex::<8>()
    }

    /// The same hash from a second implementation: the `openssl` command.
    fn openssl(algorithm: &str, input: &[u8]) -> Vec<u8> {
        let mut child = Command::new("openssl")
            .args(["dgst", algorithm, "-binary"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the openssl command is needed for this test");
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap().stdout
    }

    fn field<'a>(header: &'a str, name: &str) -> &'a str {
        let start = header.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
        &header[start..start + header[start..].find('"').unwrap()]
    }

    #[test]
    fn the_username_token_digest_is_sha1_over_nonce_time_and_password() {
        let (password, created) = (word(), "2003-07-16T01:24:32Z");
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let header = username_token("ad&min", &password, &nonce, created);
        let alone = header.replace("s:mustUnderstand", "mustUnderstand");
        let document = roxmltree::Document::parse(&alone).unwrap();
        let text = |name: &str| crate::xml::anywhere(&document, name).unwrap().text().unwrap().to_owned();
        assert_eq!(text("Username"), "ad&min");
        assert_eq!(text("Created"), created);
        assert_eq!(BASE64.decode(text("Nonce")).unwrap(), nonce);
        let expected = openssl("-sha1", &[&nonce[..], created.as_bytes(), password.as_bytes()].concat());
        assert_eq!(BASE64.decode(text("Password")).unwrap(), expected);
        assert!(!header.contains(&password));
    }

    #[test]
    fn digest_answers_match_a_second_implementation() {
        for (algorithm, flag, qop) in [(Algorithm::Md5, "-md5", true), (Algorithm::Sha256, "-sha256", true), (Algorithm::Md5, "-md5", false)] {
            let password = word();
            let challenge = Challenge {
                realm: "camera".into(),
                nonce: random_hex::<8>(),
                opaque: Some("op".into()),
                algorithm,
                qop,
                stale: false,
            };
            let header = authorization(&challenge, "viewer", &password, "POST", "/onvif/device_service", 2, "abc");
            let other = |text: String| hex(&openssl(flag, text.as_bytes()));
            let ha1 = other(format!("viewer:camera:{password}"));
            let ha2 = other("POST:/onvif/device_service".to_owned());
            let expected = if qop {
                other(format!("{ha1}:{}:00000002:abc:auth:{ha2}", challenge.nonce))
            } else {
                other(format!("{ha1}:{}:{ha2}", challenge.nonce))
            };
            assert_eq!(field(&header, "response"), expected, "{header}");
            assert_eq!(header.contains("qop=auth, nc=00000002, cnonce=\"abc\""), qop);
            assert_eq!(field(&header, "opaque"), "op");
            assert!(!header.contains(&password));
        }
    }

    #[test]
    fn reads_what_a_camera_asks_for() {
        let Offer::Digest(challenge) = offer(r#"Digest realm="IP Camera(C1234)", qop="auth, auth-int", nonce="4e6a:9f=", opaque="x\"y", stale=TRUE"#) else {
            panic!("not read as digest");
        };
        assert_eq!(challenge.realm, "IP Camera(C1234)");
        assert_eq!(challenge.nonce, "4e6a:9f=");
        assert_eq!(challenge.opaque.as_deref(), Some("x\"y"));
        assert_eq!(challenge.algorithm, Algorithm::Md5);
        assert!(challenge.qop && challenge.stale);

        assert_eq!(offer(r#"Basic realm="camera""#), Offer::Clear);
        assert!(matches!(offer("Bearer"), Offer::Other(_)));
        assert!(matches!(offer(r#"Digest realm="a", nonce="b", algorithm=MD5-sess"#), Offer::Other(_)));
        assert!(matches!(offer(r#"Digest realm="a", nonce="b", qop="auth-int""#), Offer::Other(_)));
        assert!(matches!(offer(r#"Digest realm="a""#), Offer::Other(_)));
    }

    #[test]
    fn the_strongest_digest_is_chosen_and_the_clear_password_refused() {
        let md5 = r#"Digest realm="a", nonce="one", qop="auth""#;
        let sha = r#"Digest realm="a", nonce="two", qop="auth", algorithm=SHA-256"#;
        let basic = r#"Basic realm="a""#;
        assert_eq!(choose([md5, sha, basic].into_iter()).unwrap().nonce, "two");
        assert_eq!(choose([sha, md5].into_iter()).unwrap().nonce, "two");
        assert_eq!(choose([basic, md5].into_iter()).unwrap().nonce, "one");
        assert!(matches!(choose([basic].into_iter()), Err(crate::Error::PasswordInTheClear)));
        assert!(matches!(choose(["Negotiate"].into_iter()), Err(crate::Error::UnknownSignIn(_))));
        assert!(matches!(choose(std::iter::empty()), Err(crate::Error::BadCredentials)));
    }
}
