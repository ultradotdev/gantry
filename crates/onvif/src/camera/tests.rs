//! The camera calls, tried against a stand-in camera on this computer.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::auth::tests::word;

#[derive(Clone, Copy, PartialEq)]
enum Wants {
    Digest,
    Sha256,
    Token,
    /// Offers digest, accepts only the token.
    DigestInNameOnly,
    /// Only the password as it is.
    Clear,
}

struct StandIn {
    wants: Wants,
    password: String,
    /// Seconds its clock is ahead.
    ahead: i64,
    /// What it says its media service's address is.
    media: String,
    knows_services: bool,
    /// Refuses the media services to a user it has signed in.
    guards_media: bool,
    /// Calls its own challenge out of date once, at this request.
    expires_at: Option<usize>,
    nonce: String,
    /// Every request as it arrived, headers and all.
    seen: Mutex<Vec<String>>,
}

const NOT_AUTHORIZED: &str = concat!(
    "<env:Fault><env:Code><env:Value>env:Sender</env:Value><env:Subcode>",
    r#"<env:Value xmlns:ter="http://www.onvif.org/ver10/error">ter:NotAuthorized</env:Value>"#,
    "</env:Subcode></env:Code><env:Reason>",
    r#"<env:Text xml:lang="en">Sender not Authorized</env:Text></env:Reason></env:Fault>"#
);

const NOT_SUPPORTED: &str = concat!(
    "<env:Fault><env:Code><env:Value>env:Receiver</env:Value><env:Subcode>",
    "<env:Value>ter:ActionNotSupported</env:Value></env:Subcode></env:Code>",
    "<env:Reason><env:Text>Optional Action Not Implemented</env:Text></env:Reason></env:Fault>"
);

const INFORMATION: &str = concat!(
    "<tds:GetDeviceInformationResponse><tds:Manufacturer>Example</tds:Manufacturer>",
    "<tds:Model>EX-2000</tds:Model><tds:FirmwareVersion>V1.2.3 build 240101</tds:FirmwareVersion>",
    "<tds:SerialNumber>EX2000ABCDEF0123</tds:SerialNumber><tds:HardwareId>88</tds:HardwareId>",
    "</tds:GetDeviceInformationResponse>"
);

const PROFILES: &str = concat!(
    r#"<trt:GetProfilesResponse><trt:Profiles token="Profile_1" fixed="true"><tt:Name>mainStream</tt:Name>"#,
    r#"<tt:VideoSourceConfiguration token="v"><tt:Name>v</tt:Name></tt:VideoSourceConfiguration>"#,
    r#"<tt:VideoEncoderConfiguration token="VideoEncoderToken_1"><tt:Name>VideoEncoder_1</tt:Name>"#,
    "<tt:UseCount>1</tt:UseCount><tt:Encoding>H264</tt:Encoding>",
    "<tt:Resolution><tt:Width>2688</tt:Width><tt:Height>1520</tt:Height></tt:Resolution><tt:Quality>3</tt:Quality>",
    "<tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval>",
    "<tt:BitrateLimit>4096</tt:BitrateLimit></tt:RateControl></tt:VideoEncoderConfiguration>",
    r#"<tt:AudioEncoderConfiguration token="a"><tt:Encoding>G711</tt:Encoding></tt:AudioEncoderConfiguration>"#,
    "</trt:Profiles><trt:Profiles><tt:Name>no token, so not listed</tt:Name></trt:Profiles></trt:GetProfilesResponse>"
);

const PROFILES_2: &str = concat!(
    r#"<tr2:GetProfilesResponse><tr2:Profiles token="Profile_1" fixed="true"><tr2:Name>mainStream</tr2:Name>"#,
    r#"<tr2:Configurations><tr2:VideoEncoder token="VideoEncoderToken_1"><tt:Name>VideoEncoder_1</tt:Name>"#,
    "<tt:UseCount>1</tt:UseCount><tt:Encoding>H265</tt:Encoding>",
    "<tt:Resolution><tt:Width>2688</tt:Width><tt:Height>1520</tt:Height></tt:Resolution>",
    r#"<tt:RateControl ConstantBitRate="false"><tt:FrameRateLimit>25.000000</tt:FrameRateLimit>"#,
    "<tt:BitrateLimit>4096</tt:BitrateLimit></tt:RateControl><tt:Quality>3</tt:Quality></tr2:VideoEncoder>",
    r#"<tr2:AudioEncoder token="a"><tt:Encoding>PCMU</tt:Encoding></tr2:AudioEncoder>"#,
    r#"<tr2:Metadata token="m"><tt:Name>metadata</tt:Name><tt:PTZStatus/><tt:Events/>"#,
    "<tt:Analytics>false</tt:Analytics></tr2:Metadata></tr2:Configurations></tr2:Profiles>",
    r#"<tr2:Profiles token="Profile_2"><tr2:Name>subStream</tr2:Name><tr2:Configurations>"#,
    r#"<tr2:VideoEncoder token="VideoEncoderToken_2"><tt:Encoding>H264</tt:Encoding>"#,
    "<tt:Resolution><tt:Width>640</tt:Width><tt:Height>360</tt:Height></tt:Resolution></tr2:VideoEncoder>",
    "</tr2:Configurations></tr2:Profiles></tr2:GetProfilesResponse>"
);

const TOPICS: &str = concat!(
    "<tev:GetEventPropertiesResponse>",
    "<tev:TopicNamespaceLocation>http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation>",
    r#"<wstop:TopicSet><tns1:RuleEngine><CellMotionDetector><Motion wstop:topic="true">"#,
    r#"<tt:MessageDescription IsProperty="true"><tt:Source>"#,
    r#"<tt:SimpleItemDescription Name="VideoSourceConfigurationToken" Type="tt:ReferenceToken"/></tt:Source>"#,
    r#"<tt:Data><tt:SimpleItemDescription Name="IsMotion" Type="xs:boolean"/></tt:Data>"#,
    "</tt:MessageDescription></Motion></CellMotionDetector></tns1:RuleEngine>",
    r#"<tns1:VideoSource><MotionAlarm><tt:MessageDescription IsProperty="true"/></MotionAlarm></tns1:VideoSource>"#,
    r#"<tns1:Device><Trigger><DigitalInput wstop:topic="true"/></Trigger></tns1:Device>"#,
    "</wstop:TopicSet></tev:GetEventPropertiesResponse>"
);

impl StandIn {
    fn new(wants: Wants) -> Self {
        Self {
            wants,
            password: word(),
            ahead: 0,
            media: "http://127.0.0.1/onvif/Media".into(),
            knows_services: true,
            guards_media: false,
            expires_at: None,
            nonce: auth::random_hex::<8>(),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn challenge(&self) -> String {
        let algorithm = if self.wants == Wants::Sha256 { ", algorithm=SHA-256" } else { "" };
        format!(r#"Digest realm="stand-in", qop="auth", nonce="{}", opaque="o"{algorithm}"#, self.nonce)
    }

    fn digest_ok(&self, head: &str, path: &str) -> bool {
        let start = "authorization: digest ";
        let Some(line) = head.lines().find(|line| line.to_ascii_lowercase().starts_with(start)) else {
            return false;
        };
        let given = auth::parameters(&line[start.len()..]);
        let get = |key: &str| given.iter().find(|(name, _)| name == key).map(|(_, value)| value.clone()).unwrap_or_default();
        let auth::Offer::Digest(challenge) = auth::offer(&self.challenge()) else { return false };
        let count = u32::from_str_radix(&get("nc"), 16).unwrap_or(0);
        let expected = auth::authorization(&challenge, "viewer", &self.password, "POST", path, count, &get("cnonce"));
        let expected = auth::parameters(&expected["Digest ".len()..]);
        let response = expected.iter().find(|(name, _)| name == "response").map(|(_, value)| value.clone());
        get("username") == "viewer" && get("uri") == path && Some(get("response")) == response
    }

    fn token_ok(&self, body: &str) -> bool {
        let Ok(document) = xml::parse(body) else { return false };
        let text = |name: &str| xml::anywhere(&document, name).and_then(|node| node.text()).unwrap_or_default().to_owned();
        let created = text("Created");
        let Ok(nonce) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, text("Nonce")) else {
            return false;
        };
        // A token made with the wrong time is refused, as cameras do.
        let fresh = [-1, 0, 1].iter().any(|slip| time::text(time::now() + self.ahead + slip) == created);
        let expected = auth::username_token("viewer", &self.password, &nonce, &created);
        let digest = text("Password");
        fresh && text("Username") == "viewer" && !digest.is_empty() && expected.contains(&format!(">{digest}</wsse:Password>"))
    }

    fn answer(&self, head: &str, body: &str) -> (u16, Vec<String>, String) {
        let path = head.split_whitespace().nth(1).unwrap_or_default();
        let envelope = |inner: &str| {
            format!(
                concat!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                    r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="{}" xmlns:trt="{}" "#,
                    r#"xmlns:tr2="{}" xmlns:tev="{}" xmlns:tt="{}" xmlns:tns1="http://www.onvif.org/ver10/topics" "#,
                    r#"xmlns:wstop="http://docs.oasis-open.org/wsn/t-1"><env:Body>{}</env:Body></env:Envelope>"#
                ),
                DEVICE, MEDIA, MEDIA2, EVENTS, SCHEMA, inner
            )
        };
        let asks = |name: &str| body.contains(&format!("<{name} "));
        if asks("GetSystemDateAndTime") {
            let now = time::text(time::now() + self.ahead);
            let part = |range: std::ops::Range<usize>| now[range].parse::<i64>().unwrap();
            let inner = format!(
                concat!(
                    "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType>",
                    "<tt:DaylightSavings>false</tt:DaylightSavings><tt:UTCDateTime>",
                    "<tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time>",
                    "<tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date>",
                    "</tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
                ),
                part(11..13),
                part(14..16),
                part(17..19),
                part(0..4),
                part(5..7),
                part(8..10)
            );
            return (200, vec![], envelope(&inner));
        }
        let allowed = match self.wants {
            Wants::Digest | Wants::Sha256 => self.digest_ok(head, path),
            Wants::Token | Wants::DigestInNameOnly => self.token_ok(body),
            Wants::Clear => false,
        };
        let expired = self.expires_at == Some(self.seen.lock().unwrap().len());
        let guarded = self.guards_media && path.starts_with("/onvif/Media");
        if allowed && expired {
            return (401, vec![format!("{}, stale=true", self.challenge())], String::new());
        }
        if !allowed || guarded {
            return match self.wants {
                Wants::Token => (400, vec![], envelope(NOT_AUTHORIZED)),
                Wants::Clear => (401, vec![r#"Basic realm="stand-in""#.to_owned()], String::new()),
                _ => (401, vec![self.challenge()], String::new()),
            };
        }
        let service = |namespace: &str, address: &str, minor: u8| {
            format!(
                concat!(
                    "<tds:Service><tds:Namespace>{}</tds:Namespace><tds:XAddr>{}</tds:XAddr>",
                    "<tds:Version><tt:Major>2</tt:Major><tt:Minor>{}</tt:Minor></tds:Version></tds:Service>"
                ),
                namespace, address, minor
            )
        };
        let inner = if asks("GetDeviceInformation") {
            INFORMATION.to_owned()
        } else if asks("GetServices") {
            if !self.knows_services {
                return (500, vec![], envelope(NOT_SUPPORTED));
            }
            format!(
                "<tds:GetServicesResponse>{}{}{}{}</tds:GetServicesResponse>",
                service(DEVICE, "http://127.0.0.1/onvif/device_service", 60),
                service(MEDIA, &self.media, 60),
                service(MEDIA2, &format!("{}2", self.media), 0),
                service(EVENTS, &format!("{}/Events", self.media), 60)
            )
        } else if asks("GetCapabilities") {
            format!(
                concat!(
                    "<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Events><tt:XAddr>{0}/Events</tt:XAddr></tt:Events>",
                    "<tt:Media><tt:XAddr>{0}</tt:XAddr></tt:Media></tds:Capabilities></tds:GetCapabilitiesResponse>"
                ),
                self.media
            )
        } else if asks("GetProfiles") && body.contains(MEDIA2) {
            PROFILES_2.to_owned()
        } else if asks("GetProfiles") {
            PROFILES.to_owned()
        } else if asks("GetStreamUri") && body.contains(MEDIA2) {
            concat!(
                "<tr2:GetStreamUriResponse><tr2:Uri>",
                "rtsp://127.0.0.1:554/Streaming/Channels/101?transportmode=unicast&amp;profile=Profile_1",
                "</tr2:Uri></tr2:GetStreamUriResponse>"
            )
            .to_owned()
        } else if asks("GetStreamUri") {
            assert!(body.contains("RTP-Unicast") && body.contains("<Protocol>RTSP</Protocol>"), "{body}");
            assert!(body.contains("Profile&amp;1"), "{body}");
            concat!(
                "<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://127.0.0.1:554/Streaming/Channels/101</tt:Uri>",
                "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>",
                "<tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>"
            )
            .to_owned()
        } else if asks("GetSnapshotUri") {
            concat!(
                "<trt:GetSnapshotUriResponse><trt:MediaUri>",
                "<tt:Uri>http://127.0.0.1/onvif-http/snapshot?Profile_1</tt:Uri>",
                "</trt:MediaUri></trt:GetSnapshotUriResponse>"
            )
            .to_owned()
        } else if asks("GetEventProperties") {
            TOPICS.to_owned()
        } else {
            return (400, vec![], envelope(NOT_SUPPORTED));
        };
        (200, vec![], envelope(&inner))
    }
}

/// Answers one request on a connection, plain or TLS.
async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, serving: Arc<StandIn>) {
    {
        {
            {
                let mut read = Vec::new();
                let (head, body) = loop {
                    let mut buffer = [0u8; 4096];
                    let count = stream.read(&mut buffer).await.unwrap();
                    read.extend_from_slice(&buffer[..count]);
                    let text = String::from_utf8_lossy(&read).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length: usize = head
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase().strip_prefix("content-length: ").map(|n| n.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if body.len() >= length {
                            break (head.to_owned(), body.to_owned());
                        }
                    }
                    assert!(count > 0, "the request ended early");
                };
                serving.seen.lock().unwrap().push(format!("{head}\r\n\r\n{body}"));
                let (status, challenges, answer) = serving.answer(&head, &body);
                let mut response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n",
                    answer.len()
                );
                for challenge in challenges {
                    response.push_str(&format!("WWW-Authenticate: {challenge}\r\n"));
                }
                stream.write_all(format!("{response}\r\n{answer}").as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        }
    }
}

/// Starts the stand-in and returns a client pointed at it. The addresses
/// the stand-in gives for its services name the port it listens on.
async fn camera(mut stand_in: StandIn, password: Option<String>) -> (Camera, Arc<StandIn>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    stand_in.media = stand_in.media.replacen("/onvif/", &format!(":{port}/onvif/"), 1);
    let stand_in = Arc::new(stand_in);
    let serving = stand_in.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(serve(stream, serving.clone()));
        }
    });
    let password = password.unwrap_or_else(|| stand_in.password.clone());
    (Camera::new(Transport::Plain, "127.0.0.1", port, "viewer", password), stand_in)
}

/// The same stand-in behind TLS, with a certificate made for this run.
/// Returns the client, the stand-in, its port and its certificate's
/// fingerprint.
async fn secure_camera(stand_in: StandIn) -> (Camera, Arc<StandIn>, u16, crate::Fingerprint) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate: CertificateDer<'static> = cert.der().clone();
    let fingerprint = crate::Fingerprint::of(&certificate);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    // The same provider the client uses; see `connector` in the Protect crate's tls.rs.
    #[allow(deprecated)]
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stand_in = Arc::new(stand_in);
    let serving = stand_in.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, serving) = (acceptor.clone(), serving.clone());
            tokio::spawn(async move {
                // A client that turns away at the certificate never sends a request.
                if let Ok(stream) = acceptor.accept(tcp).await {
                    serve(stream, serving).await;
                }
            });
        }
    });
    let camera = Camera::new(Transport::Tls(fingerprint), "127.0.0.1", port, "viewer", stand_in.password.clone());
    (camera, stand_in, port, fingerprint)
}

fn never_sent(stand_in: &StandIn) {
    let seen = stand_in.seen.lock().unwrap();
    assert!(!seen.is_empty());
    for request in seen.iter() {
        assert!(!request.contains(&stand_in.password), "the password itself was sent");
        assert!(!request.to_ascii_lowercase().contains("authorization: basic"), "{request}");
    }
}

#[tokio::test]
async fn reads_everything_from_a_camera_that_wants_http_digest() {
    for wants in [Wants::Digest, Wants::Sha256] {
        let (mut camera, stand_in) = camera(StandIn::new(wants), None).await;
        camera.time().await.unwrap();
        assert!(camera.clock_offset().abs() <= 1);
        assert_eq!(camera.sign_in(), None);

        let information = camera.information().await.unwrap();
        assert_eq!(information.manufacturer.as_deref(), Some("Example"));
        assert_eq!(information.model.as_deref(), Some("EX-2000"));
        assert_eq!(information.firmware.as_deref(), Some("V1.2.3 build 240101"));
        assert_eq!(information.serial.as_deref(), Some("EX2000ABCDEF0123"));
        let expected = if wants == Wants::Sha256 { "HTTP digest (SHA-256)" } else { "HTTP digest (MD5)" };
        assert_eq!(camera.sign_in(), Some(expected));

        let services = camera.services().await.unwrap();
        assert_eq!(services.len(), 4);
        assert_eq!(services[1].version.as_deref(), Some("2.60"));
        assert!(camera.offers(MEDIA) && camera.offers(MEDIA2) && camera.offers(EVENTS));
        assert_eq!(camera.other_host(MEDIA), None);

        // The older service cannot say H.265, so it says H.264 for the same stream.
        let older = camera.profiles(MEDIA).await.unwrap();
        assert_eq!(older.len(), 1);
        assert_eq!(older[0].token, "Profile_1");
        assert_eq!(older[0].encoding.as_deref(), Some("H264"));
        assert_eq!((older[0].width, older[0].height, older[0].bitrate), (Some(2688), Some(1520), Some(4096)));
        assert_eq!(older[0].frame_rate.as_deref(), Some("25"));
        assert_eq!(older[0].audio.as_deref(), Some("G711"));
        assert!(!older[0].metadata);

        let newer = camera.profiles(MEDIA2).await.unwrap();
        assert_eq!(newer.len(), 2);
        assert_eq!(newer[0].encoding.as_deref(), Some("H265"));
        assert_eq!(newer[0].name.as_deref(), Some("mainStream"));
        assert_eq!(newer[0].audio.as_deref(), Some("PCMU"));
        assert!(newer[0].metadata && newer[0].metadata_events);
        assert_eq!((newer[1].encoding.as_deref(), newer[1].width, newer[1].metadata), (Some("H264"), Some(640), false));
        assert_eq!(newer[1].frame_rate, None);

        assert_eq!(camera.stream_address(MEDIA, "Profile&1").await.unwrap(), "rtsp://127.0.0.1:554/Streaming/Channels/101");
        assert_eq!(
            camera.stream_address(MEDIA2, "Profile_1").await.unwrap(),
            "rtsp://127.0.0.1:554/Streaming/Channels/101?transportmode=unicast&profile=Profile_1"
        );
        assert_eq!(camera.snapshot_address(MEDIA, "Profile_1").await.unwrap(), "http://127.0.0.1/onvif-http/snapshot?Profile_1");
        assert_eq!(
            camera.topics().await.unwrap(),
            ["tns1:RuleEngine/CellMotionDetector/Motion", "tns1:VideoSource/MotionAlarm", "tns1:Device/Trigger/DigitalInput"]
        );
        // One challenge was enough for the whole conversation.
        let refused = camera.exchanges().iter().filter(|exchange| exchange.response.is_empty()).count();
        assert_eq!(refused, 1);
        never_sent(&stand_in);
    }
}

#[tokio::test]
async fn a_username_token_follows_the_cameras_clock() {
    let mut stand_in = StandIn::new(Wants::Token);
    stand_in.ahead = 3600;
    let (mut camera, stand_in) = camera(stand_in, None).await;
    // With this computer's time the token is stale, and the camera says no.
    assert!(matches!(camera.information().await, Err(Error::BadCredentials)));
    camera.time().await.unwrap();
    assert!((camera.clock_offset() - 3600).abs() <= 1);
    assert_eq!(camera.information().await.unwrap().model.as_deref(), Some("EX-2000"));
    assert_eq!(camera.sign_in(), Some("username token"));
    assert_eq!(camera.services().await.unwrap().len(), 4);
    never_sent(&stand_in);
}

#[tokio::test]
async fn a_camera_that_offers_digest_and_accepts_only_the_token_is_still_read() {
    let (mut camera, stand_in) = camera(StandIn::new(Wants::DigestInNameOnly), None).await;
    assert_eq!(camera.information().await.unwrap().model.as_deref(), Some("EX-2000"));
    assert_eq!(camera.sign_in(), Some("username token"));
    never_sent(&stand_in);
}

#[tokio::test]
async fn a_wrong_password_is_said_to_be_wrong() {
    for wants in [Wants::Digest, Wants::Token, Wants::DigestInNameOnly] {
        let (mut camera, _) = camera(StandIn::new(wants), Some(word())).await;
        assert!(matches!(camera.information().await, Err(Error::BadCredentials)));
        assert_eq!(camera.sign_in(), None);
    }
}

#[tokio::test]
async fn a_user_kept_out_of_one_service_is_not_signed_in_again_and_again() {
    for wants in [Wants::Digest, Wants::Token] {
        let mut stand_in = StandIn::new(wants);
        stand_in.guards_media = true;
        let (mut camera, stand_in) = camera(stand_in, None).await;
        camera.time().await.unwrap();
        camera.information().await.unwrap();
        camera.services().await.unwrap();
        let before = stand_in.seen.lock().unwrap().len();
        // Each refused question costs exactly one request: nothing is retried,
        // since every retry would count against the account.
        assert!(matches!(camera.profiles(MEDIA).await, Err(Error::NotAllowed)));
        assert!(matches!(camera.stream_address(MEDIA2, "Profile_1").await, Err(Error::NotAllowed)));
        assert_eq!(stand_in.seen.lock().unwrap().len(), before + 2);
        // And the sign-in that works is kept for what the user may ask.
        assert!(camera.sign_in().is_some());
        assert_eq!(camera.information().await.unwrap().model.as_deref(), Some("EX-2000"));
        assert_eq!(stand_in.seen.lock().unwrap().len(), before + 3);
    }
}

#[tokio::test]
async fn an_expired_challenge_is_answered_afresh_once() {
    let mut stand_in = StandIn::new(Wants::Digest);
    // Requests: the time, the unsigned first try, the signed one, then this.
    stand_in.expires_at = Some(4);
    let (mut camera, stand_in) = camera(stand_in, None).await;
    camera.time().await.unwrap();
    camera.information().await.unwrap();
    assert_eq!(camera.services().await.unwrap().len(), 4);
    assert_eq!(stand_in.seen.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn a_wrong_password_costs_two_tries_at_most() {
    for wants in [Wants::Digest, Wants::Token, Wants::DigestInNameOnly] {
        let (mut camera, stand_in) = camera(StandIn::new(wants), Some(word())).await;
        assert!(matches!(camera.information().await, Err(Error::BadCredentials)));
        let signed = stand_in
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.to_ascii_lowercase().contains("authorization: digest") || request.contains("UsernameToken"))
            .count();
        assert!((1..=2).contains(&signed), "{signed} signed tries");
    }
}

#[tokio::test]
async fn the_password_is_never_sent_as_it_is() {
    let (mut camera, stand_in) = camera(StandIn::new(Wants::Clear), None).await;
    assert!(matches!(camera.information().await, Err(Error::PasswordInTheClear)));
    never_sent(&stand_in);
}

#[tokio::test]
async fn requests_stay_with_the_camera_whatever_host_it_names() {
    let mut stand_in = StandIn::new(Wants::Digest);
    stand_in.media = "http://198.51.100.7/onvif/Media".to_owned();
    let (mut camera, stand_in) = camera(stand_in, None).await;
    camera.services().await.unwrap();
    assert_eq!(camera.other_host(MEDIA).as_deref(), Some("198.51.100.7"));
    assert_eq!(camera.other_host(DEVICE), None);
    // The answer comes from the stand-in, so that is where the request went.
    assert_eq!(camera.profiles(MEDIA).await.unwrap().len(), 1);
    assert!(stand_in.seen.lock().unwrap().last().unwrap().starts_with("POST /onvif/Media "));
}

#[tokio::test]
async fn an_older_camera_is_asked_the_older_way() {
    let mut stand_in = StandIn::new(Wants::Digest);
    stand_in.knows_services = false;
    let (mut camera, _) = camera(stand_in, None).await;
    let services = camera.services().await.unwrap();
    assert_eq!(services.len(), 2);
    assert!(camera.offers(MEDIA) && camera.offers(EVENTS) && !camera.offers(MEDIA2));
    assert!(matches!(camera.profiles(MEDIA2).await, Err(Error::NoService(_))));
    assert_eq!(camera.profiles(MEDIA).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_plain_conversation_is_not_moved_to_an_unchecked_certificate() {
    let mut stand_in = StandIn::new(Wants::Digest);
    stand_in.media = "https://127.0.0.1/onvif/Media".to_owned();
    let (mut camera, _) = camera(stand_in, None).await;
    camera.services().await.unwrap();
    assert!(matches!(camera.profiles(MEDIA).await, Err(Error::Https)));
}

#[tokio::test]
async fn a_camera_that_is_not_there_is_said_to_be_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut camera = Camera::new(Transport::Plain, "127.0.0.1", port, "viewer", word());
    assert!(matches!(camera.time().await, Err(Error::Connect(_))));
}

#[tokio::test]
async fn over_tls_everything_stays_on_the_checked_connection() {
    // The stand-in names plain-HTTP addresses on other ports and another
    // host for its services, as cameras do. None of that is followed.
    let mut stand_in = StandIn::new(Wants::Digest);
    stand_in.media = "http://198.51.100.7:8080/onvif/Media".to_owned();
    let (mut camera, stand_in, _, _) = secure_camera(stand_in).await;
    camera.time().await.unwrap();
    assert_eq!(camera.information().await.unwrap().model.as_deref(), Some("EX-2000"));
    camera.services().await.unwrap();
    assert_eq!(camera.other_host(MEDIA).as_deref(), Some("198.51.100.7"));
    assert_eq!(camera.profiles(MEDIA).await.unwrap().len(), 1);
    assert_eq!(camera.profiles(MEDIA2).await.unwrap().len(), 2);
    assert_eq!(camera.topics().await.unwrap().len(), 3);
    // Every one of those was answered by the stand-in, which only speaks TLS.
    assert_eq!(stand_in.seen.lock().unwrap().len(), camera.exchanges().len());
    never_sent(&stand_in);
}

#[tokio::test]
async fn a_camera_with_another_certificate_is_told_nothing() {
    let (_, stand_in, port, fingerprint) = secure_camera(StandIn::new(Wants::Digest)).await;
    let (_, _, _, another) = secure_camera(StandIn::new(Wants::Digest)).await;
    assert_ne!(fingerprint, another);
    let mut camera = Camera::new(Transport::Tls(another), "127.0.0.1", port, "viewer", stand_in.password.clone());
    assert!(matches!(camera.time().await, Err(Error::CertificateMismatch(_))));
    assert!(matches!(camera.information().await, Err(Error::CertificateMismatch(_))));
    // Not one request reached it, signed or not.
    assert!(stand_in.seen.lock().unwrap().is_empty());
    // The fingerprint read without sending anything is the one to pin.
    assert_eq!(crate::fetch_fingerprint("127.0.0.1", port).await.unwrap(), fingerprint);
}

#[test]
fn service_addresses_are_taken_apart() {
    assert_eq!(split("http://192.0.2.10/onvif/Media").unwrap(), (false, "192.0.2.10".to_owned(), 80, "/onvif/Media".to_owned()));
    assert_eq!(split("HTTP://Camera.Example:8000/a?b=c").unwrap(), (false, "camera.example".to_owned(), 8000, "/a?b=c".to_owned()));
    assert_eq!(split("http://[2001:db8::10]/x").unwrap(), (false, "2001:db8::10".to_owned(), 80, "/x".to_owned()));
    assert_eq!(split("http://[2001:db8::10]:8080").unwrap(), (false, "2001:db8::10".to_owned(), 8080, "/".to_owned()));
    assert_eq!(split("http://someone@192.0.2.10/x").unwrap().1, "192.0.2.10");
    assert_eq!(split("HTTPS://192.0.2.10/x").unwrap(), (true, "192.0.2.10".to_owned(), 443, "/x".to_owned()));
    assert!(matches!(split("ftp://192.0.2.10/x"), Err(Error::Protocol(_))));
    assert!(matches!(split("http://192.0.2.10:port/x"), Err(Error::Protocol(_))));
}

#[test]
fn refusals_are_told_apart() {
    let wrap = |inner: &str| {
        format!(r#"<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"><env:Body>{inner}</env:Body></env:Envelope>"#)
    };
    assert_eq!(fault(&wrap(NOT_AUTHORIZED)), Some((true, "Sender not Authorized".to_owned())));
    assert_eq!(fault(&wrap(NOT_SUPPORTED)), Some((false, "Optional Action Not Implemented".to_owned())));
    let bare = wrap("<env:Fault><env:Code><env:Value>env:Receiver</env:Value></env:Code></env:Fault>");
    assert_eq!(fault(&bare), Some((false, "env:Receiver".to_owned())));
    assert_eq!(fault(&wrap("<a/>")), None);
    assert_eq!(fault(""), None);
}
