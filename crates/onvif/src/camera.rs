//! The questions asked of one camera, and the sign-in that goes with them.

use zeroize::Zeroizing;

use crate::auth::{self, Challenge};
use crate::http::{self, Reply, Transport};
use crate::{time, xml, Error, DEVICE_PATH};

pub const MEDIA: &str = "http://www.onvif.org/ver10/media/wsdl";
pub const MEDIA2: &str = "http://www.onvif.org/ver20/media/wsdl";
pub const EVENTS: &str = "http://www.onvif.org/ver10/events/wsdl";
const DEVICE: &str = "http://www.onvif.org/ver10/device/wsdl";
const SCHEMA: &str = "http://www.onvif.org/ver10/schema";

/// How the camera has shown it wants requests signed.
enum SignIn {
    /// Not asked yet: the first request goes without credentials, and the
    /// camera's refusal says which way it wants them.
    Unknown,
    Digest(Challenge),
    Token,
}

/// One answer from the camera, as it arrived.
pub struct Exchange {
    pub name: String,
    pub response: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Information {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub serial: Option<String>,
    pub hardware: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub namespace: String,
    pub address: String,
    pub version: Option<String>,
}

/// One of the camera's streams, as it describes it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Profile {
    pub token: String,
    pub name: Option<String>,
    /// The video format, in the camera's own word for it.
    pub encoding: Option<String>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub frame_rate: Option<String>,
    pub bitrate: Option<i64>,
    pub audio: Option<String>,
    /// Whether the stream is set up to carry a metadata track.
    pub metadata: bool,
    /// Whether that track is set up to carry events.
    pub metadata_events: bool,
}

/// Where a service address points, once the host it names is set aside.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    port: u16,
    path: String,
    /// The host the camera named, when it is not the one being spoken to.
    other_host: Option<String>,
}

pub struct Camera {
    transport: Transport,
    host: String,
    port: u16,
    username: String,
    password: Zeroizing<String>,
    /// Seconds the camera's clock is ahead of this one.
    offset: i64,
    sign_in: SignIn,
    /// Whether the camera has accepted a signed request. After that a
    /// refusal is about what this user may ask, not about who it is.
    proven: bool,
    count: u32,
    services: Vec<Service>,
    exchanges: Vec<Exchange>,
}

/// Splits `http://host:port/path` into whether it is https, the host, the
/// port and the path.
fn split(address: &str) -> Result<(bool, String, u16, String), Error> {
    let (secure, rest) = match address.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (false, rest),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (true, rest),
        _ => return Err(Error::Protocol("a service address that is not a web address".to_owned())),
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            (host, port.parse().map_err(|_| Error::Protocol("a service address with a bad port".to_owned()))?)
        }
        _ => (authority, if secure { 443 } else { 80 }),
    };
    Ok((secure, host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase(), port, path.to_owned()))
}

/// What the camera says is wrong, if the answer is a refusal: whether it
/// is about sign-in, and its own words.
fn fault(body: &str) -> Option<(bool, String)> {
    let document = xml::parse(body).ok()?;
    let fault = xml::path(document.root_element(), &["Body", "Fault"])?;
    let codes: Vec<&str> = fault
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "Value")
        .filter_map(|node| node.text())
        .collect();
    let sign_in = codes.iter().any(|code| {
        ["NotAuthorized", "FailedAuthentication", "Unauthorized"].iter().any(|word| code.contains(word))
    });
    let reason = xml::text(fault, &["Reason", "Text"]).unwrap_or_else(|| codes.join(" "));
    Some((sign_in, reason))
}

impl Camera {
    /// A camera at `host`, which is the only place requests will go.
    pub fn new(transport: Transport, host: &str, port: u16, username: &str, password: String) -> Self {
        Self {
            transport,
            host: host.to_owned(),
            port,
            username: username.to_owned(),
            password: Zeroizing::new(password),
            offset: 0,
            sign_in: SignIn::Unknown,
            proven: false,
            count: 0,
            services: Vec::new(),
            exchanges: Vec::new(),
        }
    }

    /// Every answer received so far, as it arrived.
    pub fn exchanges(&self) -> &[Exchange] {
        &self.exchanges
    }

    /// Which sign-in the camera accepted, once it has accepted one.
    pub fn sign_in(&self) -> Option<&'static str> {
        if !self.proven {
            return None;
        }
        match &self.sign_in {
            SignIn::Unknown => None,
            SignIn::Digest(challenge) => Some(match challenge.algorithm {
                auth::Algorithm::Md5 => "HTTP digest (MD5)",
                auth::Algorithm::Sha256 => "HTTP digest (SHA-256)",
            }),
            SignIn::Token => Some("username token"),
        }
    }

    /// Seconds the camera's clock is ahead of this computer's.
    pub fn clock_offset(&self) -> i64 {
        self.offset
    }

    fn envelope(&self, body: &str, signed: bool) -> String {
        let security = if signed && matches!(self.sign_in, SignIn::Token) {
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).expect("operating system random source failed");
            auth::username_token(&self.username, &self.password, &nonce, &time::text(time::now() + self.offset))
        } else {
            String::new()
        };
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header>{}</s:Header>"#,
                "<s:Body>{}</s:Body></s:Envelope>"
            ),
            security, body
        )
    }

    /// Sends one request and returns the answer, signing in the way the
    /// camera asks for. `signed` is false for the one call cameras must
    /// answer for anybody.
    async fn call(&mut self, name: &str, port: u16, path: &str, action: &str, body: &str, signed: bool) -> Result<String, Error> {
        let (mut tried_digest, mut tried_token) = (false, false);
        // A camera that keeps calling its own challenge out of date must
        // not be answered for ever.
        for _ in 0..6 {
            let authorization = match &self.sign_in {
                SignIn::Digest(challenge) if signed => {
                    self.count += 1;
                    Some(auth::authorization(
                        challenge,
                        &self.username,
                        &self.password,
                        "POST",
                        path,
                        self.count,
                        &auth::random_hex::<8>(),
                    ))
                }
                _ => None,
            };
            let Reply { status, challenges, body: answer } =
                http::post(self.transport, &self.host, self.port_or(port), path, action, authorization.as_deref(), self.envelope(body, signed))
                    .await?;
            self.exchanges.push(Exchange { name: name.to_owned(), response: answer.clone() });

            let refusal = fault(&answer);
            let about_sign_in = status == 401 || refusal.as_ref().is_some_and(|(sign_in, _)| *sign_in);
            if !about_sign_in {
                // Any answer other than a refusal to sign in means the
                // camera took the credentials, whatever else it says.
                self.proven |= signed && !matches!(self.sign_in, SignIn::Unknown);
                return match refusal {
                    Some((_, reason)) => Err(Error::Fault(reason)),
                    None if status == 200 => Ok(answer),
                    None => Err(Error::Status(status)),
                };
            }
            if !signed {
                return Err(Error::BadCredentials);
            }
            if self.proven {
                // The sign-in worked a moment ago. The one thing worth a
                // second request is a digest challenge that has expired;
                // anything else is this user not being let in here, and
                // trying again would only count as failed sign-ins, which
                // cameras answer by locking the account.
                let renewed = challenges.iter().map(|header| auth::offer(header)).find_map(|offer| match offer {
                    auth::Offer::Digest(challenge) if challenge.stale => Some(challenge),
                    _ => None,
                });
                match (renewed, &self.sign_in) {
                    (Some(challenge), SignIn::Digest(_)) if !tried_digest => {
                        tried_digest = true;
                        self.count = 0;
                        self.sign_in = SignIn::Digest(challenge);
                        continue;
                    }
                    _ => return Err(Error::NotAllowed),
                }
            }
            // Work out what to try next. A fresh challenge is always
            // answered once; after that the token is tried once, since
            // some cameras offer digest and accept only the token.
            let challenge = if challenges.is_empty() { None } else { Some(auth::choose(challenges.iter().map(String::as_str))) };
            match challenge {
                Some(Ok(challenge)) if !tried_digest || challenge.stale => {
                    tried_digest = true;
                    self.count = 0;
                    self.sign_in = SignIn::Digest(challenge);
                }
                Some(Err(error @ (Error::PasswordInTheClear | Error::UnknownSignIn(_)))) if tried_token => return Err(error),
                _ if !tried_token => {
                    tried_token = true;
                    self.sign_in = SignIn::Token;
                }
                _ => {
                    self.sign_in = SignIn::Unknown;
                    return Err(Error::BadCredentials);
                }
            }
        }
        self.sign_in = SignIn::Unknown;
        Err(Error::BadCredentials)
    }

    /// The port a service is on: the one its address names, or the
    /// camera's own.
    fn port_or(&self, port: u16) -> u16 {
        if port == 0 {
            self.port
        } else {
            port
        }
    }

    async fn device(&mut self, name: &str, body: &str, signed: bool) -> Result<String, Error> {
        let action = format!("{DEVICE}/{name}");
        self.call(name, 0, DEVICE_PATH, &action, body, signed).await
    }

    /// Reads the camera's clock and remembers how far it is from this
    /// one, since a username token made with the wrong time is refused.
    /// Returns the camera's time in seconds since 1970.
    pub async fn time(&mut self) -> Result<i64, Error> {
        let answer = self.device("GetSystemDateAndTime", &format!(r#"<GetSystemDateAndTime xmlns="{DEVICE}"/>"#), false).await?;
        let document = xml::parse(&answer)?;
        let utc = xml::anywhere(&document, "UTCDateTime").ok_or_else(|| Error::Protocol("no time in the answer".to_owned()))?;
        let part = |names: &[&str]| xml::number(utc, names);
        let stamp = (|| {
            time::unix(
                part(&["Date", "Year"])?,
                part(&["Date", "Month"])?,
                part(&["Date", "Day"])?,
                part(&["Time", "Hour"])?,
                part(&["Time", "Minute"])?,
                part(&["Time", "Second"])?,
            )
        })()
        .ok_or_else(|| Error::Protocol("a time that is not a time".to_owned()))?;
        self.offset = stamp - time::now();
        Ok(stamp)
    }

    pub async fn information(&mut self) -> Result<Information, Error> {
        let answer = self.device("GetDeviceInformation", &format!(r#"<GetDeviceInformation xmlns="{DEVICE}"/>"#), true).await?;
        let document = xml::parse(&answer)?;
        let found = xml::anywhere(&document, "GetDeviceInformationResponse")
            .ok_or_else(|| Error::Protocol("no device information in the answer".to_owned()))?;
        Ok(Information {
            manufacturer: xml::text(found, &["Manufacturer"]),
            model: xml::text(found, &["Model"]),
            firmware: xml::text(found, &["FirmwareVersion"]),
            serial: xml::text(found, &["SerialNumber"]),
            hardware: xml::text(found, &["HardwareId"]),
        })
    }

    /// The services the camera offers. Asked the current way first, and
    /// the older way if the camera does not know that one.
    pub async fn services(&mut self) -> Result<&[Service], Error> {
        let body = format!(r#"<GetServices xmlns="{DEVICE}"><IncludeCapability>false</IncludeCapability></GetServices>"#);
        let mut services = Vec::new();
        match self.device("GetServices", &body, true).await {
            Ok(answer) => {
                let document = xml::parse(&answer)?;
                if let Some(list) = xml::anywhere(&document, "GetServicesResponse") {
                    for service in xml::children(list, "Service") {
                        let (Some(namespace), Some(address)) = (xml::text(service, &["Namespace"]), xml::text(service, &["XAddr"])) else {
                            continue;
                        };
                        let version = xml::number(service, &["Version", "Major"])
                            .zip(xml::number(service, &["Version", "Minor"]))
                            .map(|(major, minor)| format!("{major}.{minor}"));
                        services.push(Service { namespace, address, version });
                    }
                }
            }
            Err(Error::Fault(_) | Error::Status(_)) => {}
            Err(other) => return Err(other),
        }
        if services.is_empty() {
            let body = format!(r#"<GetCapabilities xmlns="{DEVICE}"><Category>All</Category></GetCapabilities>"#);
            let answer = self.device("GetCapabilities", &body, true).await?;
            let document = xml::parse(&answer)?;
            if let Some(capabilities) = xml::anywhere(&document, "Capabilities") {
                for (name, namespace) in [("Media", MEDIA), ("Events", EVENTS)] {
                    if let Some(address) = xml::text(capabilities, &[name, "XAddr"]) {
                        services.push(Service { namespace: namespace.to_owned(), address, version: None });
                    }
                }
            }
        }
        self.services = services;
        Ok(&self.services)
    }

    /// Whether the camera listed this service. Call [`Self::services`] first.
    pub fn offers(&self, namespace: &str) -> bool {
        self.services.iter().any(|service| service.namespace == namespace)
    }

    fn target(&self, namespace: &str, what: &'static str) -> Result<Target, Error> {
        let service = self.services.iter().find(|service| service.namespace == namespace).ok_or(Error::NoService(what))?;
        let (host, port, path) = match (split(&service.address)?, self.transport) {
            // A plain conversation is not moved to a certificate nobody checked.
            ((true, ..), Transport::Plain) => return Err(Error::Https),
            ((false, host, port, path), Transport::Plain) => (host, port, path),
            // Over TLS the camera is only ever spoken to on the port whose
            // certificate was checked, so all that is taken from a
            // service's address is its path: not its port, and not a
            // plain-HTTP scheme, which would undo the point of TLS.
            ((_, host, _, path), Transport::Tls(_)) => (host, 0, path),
        };
        let same = host == self.host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        Ok(Target { port, path, other_host: (!same).then_some(host) })
    }

    /// The host a service's address names, when it is not the one being
    /// spoken to. Requests go to the camera's own address regardless.
    pub fn other_host(&self, namespace: &str) -> Option<String> {
        self.target(namespace, "").ok()?.other_host
    }

    async fn service(&mut self, namespace: &str, what: &'static str, name: &str, action: &str, body: &str) -> Result<String, Error> {
        let target = self.target(namespace, what)?;
        self.call(name, target.port, &target.path, action, body, true).await
    }

    /// The camera's streams, asked of the older media service (`MEDIA`),
    /// which cannot name H.265, or the newer one (`MEDIA2`), which can.
    pub async fn profiles(&mut self, namespace: &str) -> Result<Vec<Profile>, Error> {
        let newer = namespace == MEDIA2;
        let (name, body) = if newer {
            ("GetProfiles (media 2)", format!(r#"<GetProfiles xmlns="{MEDIA2}"><Type>All</Type></GetProfiles>"#))
        } else {
            ("GetProfiles", format!(r#"<GetProfiles xmlns="{MEDIA}"/>"#))
        };
        let answer = self.service(namespace, "a media service", name, &format!("{namespace}/GetProfiles"), &body).await?;
        let document = xml::parse(&answer)?;
        let list = xml::anywhere(&document, "GetProfilesResponse")
            .ok_or_else(|| Error::Protocol("no profiles in the answer".to_owned()))?;
        let mut profiles = Vec::new();
        for profile in xml::children(list, "Profiles") {
            let Some(token) = profile.attribute("token") else { continue };
            let (base, video, audio, metadata) = if newer {
                (xml::child(profile, "Configurations"), "VideoEncoder", "AudioEncoder", "Metadata")
            } else {
                (Some(profile), "VideoEncoderConfiguration", "AudioEncoderConfiguration", "MetadataConfiguration")
            };
            let video = base.and_then(|base| xml::child(base, video));
            let metadata = base.and_then(|base| xml::child(base, metadata));
            profiles.push(Profile {
                token: token.to_owned(),
                name: xml::text(profile, &["Name"]),
                encoding: video.and_then(|video| xml::text(video, &["Encoding"])),
                width: video.and_then(|video| xml::number(video, &["Resolution", "Width"])),
                height: video.and_then(|video| xml::number(video, &["Resolution", "Height"])),
                frame_rate: video.and_then(|video| xml::text(video, &["RateControl", "FrameRateLimit"])),
                bitrate: video.and_then(|video| xml::number(video, &["RateControl", "BitrateLimit"])),
                audio: base.and_then(|base| xml::text(base, &[audio, "Encoding"])),
                metadata: metadata.is_some(),
                metadata_events: metadata.is_some_and(|metadata| xml::child(metadata, "Events").is_some()),
            });
        }
        Ok(profiles)
    }

    /// Where a profile's video is, over RTSP.
    pub async fn stream_address(&mut self, namespace: &str, token: &str) -> Result<String, Error> {
        let token = xml::escape(token);
        let body = if namespace == MEDIA2 {
            format!(r#"<GetStreamUri xmlns="{MEDIA2}"><Protocol>RTSP</Protocol><ProfileToken>{token}</ProfileToken></GetStreamUri>"#)
        } else {
            format!(
                concat!(
                    r#"<GetStreamUri xmlns="{}"><StreamSetup><Stream xmlns="{}">RTP-Unicast</Stream>"#,
                    r#"<Transport xmlns="{}"><Protocol>RTSP</Protocol></Transport></StreamSetup>"#,
                    "<ProfileToken>{}</ProfileToken></GetStreamUri>"
                ),
                MEDIA, SCHEMA, SCHEMA, token
            )
        };
        self.address(namespace, "GetStreamUri", &body).await
    }

    /// Where a still picture from a profile can be fetched.
    pub async fn snapshot_address(&mut self, namespace: &str, token: &str) -> Result<String, Error> {
        let body = format!(r#"<GetSnapshotUri xmlns="{namespace}"><ProfileToken>{}</ProfileToken></GetSnapshotUri>"#, xml::escape(token));
        self.address(namespace, "GetSnapshotUri", &body).await
    }

    async fn address(&mut self, namespace: &str, name: &str, body: &str) -> Result<String, Error> {
        let answer = self.service(namespace, "a media service", name, &format!("{namespace}/{name}"), body).await?;
        let document = xml::parse(&answer)?;
        let response = xml::anywhere(&document, &format!("{name}Response"))
            .ok_or_else(|| Error::Protocol(format!("no answer to {name}")))?;
        // The older service wraps the address; the newer one does not.
        xml::text(response, &["MediaUri", "Uri"])
            .or_else(|| xml::text(response, &["Uri"]))
            .ok_or_else(|| Error::Protocol(format!("no address in the answer to {name}")))
    }

    /// The events the camera says it can report, as topic paths.
    pub async fn topics(&mut self) -> Result<Vec<String>, Error> {
        let action = format!("{EVENTS}/EventPortType/GetEventPropertiesRequest");
        let body = format!(r#"<GetEventProperties xmlns="{EVENTS}"/>"#);
        let answer = self.service(EVENTS, "an event service", "GetEventProperties", &action, &body).await?;
        let document = xml::parse(&answer)?;
        let set = xml::anywhere(&document, "TopicSet").ok_or_else(|| Error::Protocol("no topics in the answer".to_owned()))?;
        let mut topics = Vec::new();
        fn walk(node: roxmltree::Node<'_, '_>, path: &str, topics: &mut Vec<String>) {
            for child in node.children().filter(roxmltree::Node::is_element) {
                let name = child.tag_name().name();
                // The description of a topic's contents is not a topic.
                if name == "MessageDescription" {
                    continue;
                }
                let prefix = child.tag_name().namespace().and_then(|namespace| child.lookup_prefix(namespace));
                let own = match (path.is_empty(), prefix) {
                    (true, Some(prefix)) if !prefix.is_empty() => format!("{prefix}:{name}"),
                    (true, _) => name.to_owned(),
                    (false, _) => format!("{path}/{name}"),
                };
                let marked = child.attributes().any(|attribute| attribute.name() == "topic" && attribute.value() == "true");
                if marked || xml::child(child, "MessageDescription").is_some() {
                    topics.push(own.clone());
                }
                walk(child, &own, topics);
            }
        }
        walk(set, "", &mut topics);
        Ok(topics)
    }
}

#[cfg(test)]
mod tests;
