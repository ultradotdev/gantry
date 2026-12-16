//! `gantry onvif-check`: looks for ONVIF cameras on the network, or asks
//! one camera what it is and what it offers, without changing anything
//! on it.
//!
//! The camera is spoken to over TLS, to a certificate the user has seen
//! and named. Plain HTTP is used only when asked for in so many words.
//!
//! What it prints about one camera is meant to be pasted into an issue by
//! someone who owns a camera the developers do not, so addresses and
//! serial numbers are masked unless asked otherwise.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use gantry_onvif::{Camera, Error, Fingerprint, Profile, Transport, EVENTS, MEDIA, MEDIA2};

use crate::tty;

pub struct Options<'a> {
    /// The camera to ask, as `host` or `host:port`; none means look for
    /// cameras instead.
    pub address: Option<&'a str>,
    pub user: Option<&'a str>,
    /// Read the password from standard input rather than the terminal.
    pub stdin: bool,
    /// The certificate the camera must present, as shown by a first run.
    pub fingerprint: Option<&'a str>,
    /// Speak plain HTTP to a camera that has no TLS to offer.
    pub plain_http: bool,
    /// Where to save the camera's answers as they arrived.
    pub save: Option<&'a Path>,
    pub unmasked: bool,
}

/// Splits `host`, `host:port` or `[host]:port`; the port may be left out.
fn host_and_port(address: &str) -> Result<(String, Option<u16>)> {
    let address = address.trim();
    if address.contains("://") || address.contains('/') {
        bail!("--address takes the camera's address alone, such as 192.0.2.10 or 192.0.2.10:8000");
    }
    let (host, port) = match address.rsplit_once(':') {
        // More than one colon and no brackets is a bare IPv6 address.
        Some((host, _)) if host.contains(':') && !host.ends_with(']') => (address, None),
        Some((host, port)) => (host, Some(port)),
        None => (address, None),
    };
    let port = port.map(|port| port.parse().with_context(|| format!("{port} is not a port"))).transpose()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        bail!("--address needs the camera's address");
    }
    Ok((host.to_owned(), port))
}

/// All but the last four characters replaced, so two reports can be told
/// apart without giving the whole value away.
fn tail(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    let kept = characters.len().min(4).min(characters.len() / 2);
    let hidden = characters.len() - kept;
    format!("{}{}", "*".repeat(hidden), characters[hidden..].iter().collect::<String>())
}

/// An address from the camera with its host replaced and any username or
/// password removed. `camera` is the host being spoken to.
fn shown(address: &str, camera: &str, unmasked: bool) -> String {
    let Some((scheme, rest)) = address.split_once("://") else { return "(not an address)".to_owned() };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    // Credentials never belong in a report, masked or not.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let path = &without_sign_in(path);
    if unmasked {
        return format!("{scheme}://{authority}{path}");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, format!(":{port}")),
        _ => (authority, String::new()),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = if host.eq_ignore_ascii_case(camera) { "<camera>" } else { "<another-host>" };
    format!("{scheme}://{name}{port}{path}")
}

/// Query values whose names say they are a sign-in are blanked: some
/// cameras put the username and password there, not before the host.
fn without_sign_in(path: &str) -> String {
    let Some((before, query)) = path.split_once('?') else { return path.to_owned() };
    let telling = ["user", "usr", "login", "pass", "pwd", "auth", "token", "key", "secret"];
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if telling.iter().any(|word| name.to_ascii_lowercase().contains(word)) => format!("{name}=<removed>"),
            _ => pair.to_owned(),
        })
        .collect();
    format!("{before}?{}", pairs.join("&"))
}

/// The report with the password taken out wherever it might have ended
/// up, written plainly or percent-encoded. Nothing the camera sends back
/// should contain it, and this is what makes sure.
fn scrub(report: &str, password: &str) -> String {
    if password.is_empty() {
        return report.to_owned();
    }
    let encoded = |upper: bool| -> String {
        password
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
                other if upper => format!("%{other:02X}"),
                other => format!("%{other:02x}"),
            })
            .collect()
    };
    [password.to_owned(), encoded(true), encoded(false)]
        .iter()
        .fold(report.to_owned(), |text, form| text.replace(form.as_str(), "<password>"))
}

fn clock(offset: i64) -> String {
    match offset {
        -1..=1 => "matches this computer's".to_owned(),
        ahead if ahead > 0 => format!("{ahead} s ahead of this computer's"),
        behind => format!("{} s behind this computer's", -behind),
    }
}

/// One line describing a stream.
fn stream_line(profile: &Profile) -> String {
    let mut line = format!("  {}", profile.token);
    if let Some(name) = &profile.name {
        let _ = write!(line, " ({name})");
    }
    let _ = write!(line, ": {}", profile.encoding.as_deref().unwrap_or("no video format given"));
    if let (Some(width), Some(height)) = (profile.width, profile.height) {
        let _ = write!(line, " {width}x{height}");
    }
    if let Some(rate) = &profile.frame_rate {
        // Some cameras write 25 as 25.000000.
        let rate = if rate.contains('.') { rate.trim_end_matches('0').trim_end_matches('.') } else { rate };
        let _ = write!(line, ", {rate} fps");
    }
    if let Some(bitrate) = profile.bitrate {
        let _ = write!(line, ", {bitrate} kbps");
    }
    let _ = write!(line, ", sound {}", profile.audio.as_deref().unwrap_or("none"));
    let _ = write!(
        line,
        ", metadata track {}",
        match (profile.metadata, profile.metadata_events) {
            (true, true) => "with events",
            (true, false) => "without events",
            (false, _) => "none",
        }
    );
    line
}

/// Topics that look like motion or a detection, which decide whether the
/// camera can drive notifications and recording.
fn of_interest(topics: &[String]) -> Vec<&str> {
    let words = ["motion", "detect", "human", "people", "person", "vehicle", "face", "linecross", "intrusion", "doorbell", "digitalinput"];
    topics
        .iter()
        .filter(|topic| {
            let lowered = topic.to_ascii_lowercase();
            words.iter().any(|word| lowered.contains(word))
        })
        .map(String::as_str)
        .collect()
}

/// The part of an answer that lists topics, as it arrived, cut short if
/// it is very long.
fn topic_set(answer: &str) -> String {
    let (Some(start), Some(end)) = (answer.find("TopicSet"), answer.rfind("TopicSet")) else {
        return "  (no topic list in the answer)".to_owned();
    };
    let start = answer[..start].rfind('<').unwrap_or(start);
    let end = answer[end..].find('>').map_or(answer.len(), |at| end + at + 1);
    let mut shown: String = answer[start..end].chars().take(20_000).collect();
    if shown.len() < end - start {
        shown.push_str("\n  (cut short)");
    }
    shown
}

fn explain(error: &Error) -> String {
    format!("could not be read: {error}")
}

async fn streams(camera: &mut Camera, namespace: &str, title: &str, host: &str, unmasked: bool, out: &mut String) -> Vec<Profile> {
    let _ = writeln!(out, "\n{title}");
    let profiles = match camera.profiles(namespace).await {
        Ok(profiles) => profiles,
        Err(error) => {
            let _ = writeln!(out, "  {}", explain(&error));
            return Vec::new();
        }
    };
    if profiles.is_empty() {
        let _ = writeln!(out, "  none");
    }
    for profile in &profiles {
        let _ = writeln!(out, "{}", stream_line(profile));
        // A user the camera keeps out of this service is not asked again:
        // cameras count refusals and lock the account after a few.
        let video = camera.stream_address(namespace, &profile.token).await;
        let kept_out = matches!(video, Err(Error::NotAllowed));
        let _ = writeln!(out, "      video     {}", video.map_or_else(|error| explain(&error), |address| shown(&address, host, unmasked)));
        if kept_out {
            let _ = writeln!(out, "  (not asking this service anything more)");
            break;
        }
        let still = camera.snapshot_address(namespace, &profile.token).await;
        let kept_out = matches!(still, Err(Error::NotAllowed));
        let _ = writeln!(out, "      snapshot  {}", still.map_or_else(|error| explain(&error), |address| shown(&address, host, unmasked)));
        if kept_out {
            let _ = writeln!(out, "  (not asking this service anything more)");
            break;
        }
    }
    profiles
}

/// Asks the camera everything and returns the report. A part that cannot
/// be read is said to be so, and the rest is still asked for.
async fn report(camera: &mut Camera, host: &str, secure: bool, unmasked: bool) -> Result<String> {
    let mut out = String::new();
    let _ = writeln!(out, "Gantry {} ONVIF check (beta build)", env!("CARGO_PKG_VERSION"));
    if !unmasked {
        let _ = writeln!(out, "Addresses and the serial number are masked. Stream names are the camera's own, so read it over before sharing.");
    }
    let _ = writeln!(out);

    // The clock comes first: a camera whose time differs refuses a
    // username token made with this computer's.
    let clock_line = match camera.time().await {
        Ok(_) => clock(camera.clock_offset()),
        Err(Error::Connect(error)) => bail!("could not reach the camera at {host}: {error}"),
        Err(error @ Error::CertificateMismatch(_)) => bail!(
            "{error}.\nNothing was sent to it. If the camera's certificate was replaced on purpose, \
             run the check without --fingerprint to see the new one."
        ),
        Err(error) => explain(&error),
    };
    let information = match camera.information().await {
        Ok(information) => information,
        Err(Error::BadCredentials) => bail!(
            "the camera rejected the username or password.\n\
             On many cameras ONVIF has its own users, separate from the web page's, and is off until it is switched on.\n\
             Check both before trying again: cameras lock an account after a few wrong passwords."
        ),
        Err(error) => return Err(error).context("asking the camera what it is"),
    };
    let or_unknown = |text: &Option<String>| text.clone().unwrap_or_else(|| "not given".to_owned());
    let _ = writeln!(out, "Maker       {}", or_unknown(&information.manufacturer));
    let _ = writeln!(out, "Model       {}", or_unknown(&information.model));
    let _ = writeln!(out, "Firmware    {}", or_unknown(&information.firmware));
    let serial = information.serial.as_deref().map(|serial| if unmasked { serial.to_owned() } else { tail(serial) });
    let _ = writeln!(out, "Serial      {}", or_unknown(&serial));
    let _ = writeln!(out, "Clock       {clock_line}");
    let _ = writeln!(out, "Sign-in     {}", camera.sign_in().unwrap_or("none needed"));
    let _ = writeln!(
        out,
        "Connection  {}",
        if secure { "TLS, to the certificate named with --fingerprint" } else { "plain HTTP, because --plain-http was given" }
    );

    let _ = writeln!(out, "\nServices");
    match camera.services().await {
        Ok(services) => {
            for service in services {
                let version = service.version.as_deref().map(|version| format!(" {version}")).unwrap_or_default();
                let _ = writeln!(out, "  {}{version} at {}", service.namespace, shown(&service.address, host, unmasked));
            }
        }
        Err(error) => {
            let _ = writeln!(out, "  {}", explain(&error));
        }
    }

    let older = if camera.offers(MEDIA) {
        streams(camera, MEDIA, "Streams, as the older media service describes them", host, unmasked, &mut out).await
    } else {
        Vec::new()
    };
    let newer = if camera.offers(MEDIA2) {
        streams(camera, MEDIA2, "Streams, as the newer media service describes them", host, unmasked, &mut out).await
    } else {
        let _ = writeln!(out, "\nNo newer media service, so H.265 streams cannot be told from H.264 ones here.");
        Vec::new()
    };
    if older.is_empty() && newer.is_empty() && !camera.offers(MEDIA) && !camera.offers(MEDIA2) {
        let _ = writeln!(out, "\nThe camera lists no media service.");
    }

    let _ = writeln!(out, "\nEvents");
    if camera.offers(EVENTS) {
        match camera.topics().await {
            Ok(topics) if topics.is_empty() => {
                // Nothing recognised: show what the camera sent, which
                // holds topic names only, so it can be read by eye.
                let _ = writeln!(out, "  No topics were recognised. The camera's own list:");
                let raw = camera.exchanges().last().map(|exchange| exchange.response.as_str()).unwrap_or_default();
                let _ = writeln!(out, "{}", topic_set(raw));
            }
            Ok(topics) => {
                let interesting = of_interest(&topics);
                let _ = writeln!(out, "  {} topics, {} that look like motion or a detection:", topics.len(), interesting.len());
                for topic in &interesting {
                    let _ = writeln!(out, "    {topic}");
                }
                let _ = writeln!(out, "  All topics:");
                for topic in &topics {
                    let _ = writeln!(out, "    {topic}");
                }
            }
            Err(error) => {
                let _ = writeln!(out, "  {}", explain(&error));
            }
        }
    } else {
        let _ = writeln!(out, "  The camera lists no event service.");
    }
    Ok(out)
}

/// Writes each answer to its own file, as it arrived.
fn save(camera: &Camera, directory: &Path) -> Result<()> {
    crate::daemon::create_private_dir(directory)?;
    for (number, exchange) in camera.exchanges().iter().enumerate() {
        let name: String = exchange.name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let path = directory.join(format!("{:02}-{name}.xml", number + 1));
        std::fs::write(&path, &exchange.response).with_context(|| format!("writing {}", path.display()))?;
    }
    println!(
        "\nThe camera's {} answers are in {}.\nThey are not masked: they hold its addresses and serial number, so read them before sharing.",
        camera.exchanges().len(),
        directory.display()
    );
    Ok(())
}

async fn find() -> Result<()> {
    println!("Looking for ONVIF cameras on this network for a few seconds...\n");
    let found = gantry_onvif::discover(Duration::from_secs(4)).await.context("sending the question to the network")?;
    let cameras: Vec<_> = found.iter().filter(|(device, _)| device.is_onvif()).collect();
    if cameras.is_empty() {
        println!("None answered. That can mean:");
        println!("  - ONVIF is switched off on the camera. Many cameras ship that way.");
        println!("  - The camera is on another network, or discovery does not get through to it.");
        println!("  - macOS has not allowed this terminal to reach the local network");
        println!("    (System Settings, Privacy & Security, Local Network).");
        println!("\nIf you know the camera's address, ask it directly:\n");
        println!("    gantry onvif-check --address 192.0.2.10 --user NAME");
        return Ok(());
    }
    println!("{:<40} {:<24} MODEL", "ADDRESS", "NAME");
    for (device, from) in &cameras {
        println!(
            "{:<40} {:<24} {}",
            from,
            device.scope("name").unwrap_or_else(|| "-".to_owned()),
            device.scope("hardware").unwrap_or_else(|| "-".to_owned())
        );
    }
    println!("\nThese are addresses on your own network; there is no need to share this list.");
    println!("To see what one offers, with the name of a user on the camera:\n");
    println!("    gantry onvif-check --address {} --user NAME", cameras[0].1);
    Ok(())
}

/// The first run against a camera: reads its certificate, sends it
/// nothing, and says how to go on. Without a certificate to check there
/// is no going on unless plain HTTP is asked for.
async fn first_look(address: &str, host: &str, port: u16, user: &str) -> Result<()> {
    let seen = tokio::time::timeout(Duration::from_secs(8), gantry_onvif::fetch_fingerprint(host, port)).await;
    match seen {
        Ok(Ok(fingerprint)) => {
            println!("The camera at {host} presents a certificate with this fingerprint:\n");
            println!("    {fingerprint}\n");
            println!("Nothing was sent to the camera, and no password was asked for.");
            println!("If that is your camera, run the check against that certificate:\n");
            println!("    gantry onvif-check --address {address} --user {user} --fingerprint {fingerprint}");
            Ok(())
        }
        failed => {
            let why = match failed {
                Ok(Err(error)) => error.to_string(),
                _ => "no answer within 8 seconds".to_owned(),
            };
            bail!(
                "the camera at {host} did not offer TLS on port {port} ({why}).\n\
                 Nothing was sent to it.\n\n\
                 Best: switch HTTPS on in the camera's network settings and run this again.\n\
                 If its HTTPS is on another port, give it: --address {host}:PORT\n\n\
                 If the camera has no HTTPS, the check can use plain HTTP, but only if you ask:\n\n    \
                 gantry onvif-check --address {address} --user {user} --plain-http\n\n\
                 The password is still never sent. What crosses the network is a digest of it,\n\
                 which someone able to watch this network could capture and try to guess from.\n\
                 Use a camera user made for this, with a password used nowhere else."
            )
        }
    }
}

pub async fn run(options: Options<'_>) -> Result<()> {
    let Some(address) = options.address else {
        if options.user.is_some() || options.save.is_some() || options.fingerprint.is_some() || options.plain_http {
            bail!("say which camera with --address");
        }
        return find().await;
    };
    let (host, port) = host_and_port(address)?;
    let Some(user) = options.user else { bail!("say which user on the camera with --user NAME") };
    let (transport, port) = match (options.plain_http, options.fingerprint) {
        (true, Some(_)) => bail!("--plain-http and --fingerprint cannot go together: a plain connection has no certificate"),
        (true, None) => (Transport::Plain, port.unwrap_or(80)),
        (false, Some(text)) => {
            let pin: Fingerprint = text.parse().ok().context("--fingerprint is not a fingerprint as this command prints it")?;
            (Transport::Tls(pin), port.unwrap_or(443))
        }
        (false, None) => return first_look(address, &host, port.unwrap_or(443), user).await,
    };
    // The certificate is checked before the password is even asked for,
    // so a camera that is not the one named learns nothing.
    if let Transport::Tls(pin) = transport {
        let seen = tokio::time::timeout(Duration::from_secs(8), gantry_onvif::fetch_fingerprint(&host, port))
            .await
            .map_err(|_| anyhow::anyhow!("no answer from {host} on port {port} within 8 seconds"))?
            .with_context(|| format!("connecting to {host} on port {port}"))?;
        if seen != pin {
            bail!(
                "the camera at {host} presents a different certificate from the one named:\n\n    {seen}\n\n\
                 Nothing was sent to it and no password was asked for.\n\
                 If the camera's certificate was replaced on purpose, use that fingerprint."
            );
        }
    }
    let password = if options.stdin {
        tty::read_stdin()?
    } else {
        tty::read_password(&format!("Password for {user} on the camera (it is not sent as it is): "))?
    };
    let mut camera = Camera::new(transport, &host, port, user, password.expose().to_owned());
    let outcome = report(&mut camera, &host, transport != Transport::Plain, options.unmasked).await;
    if let Ok(text) = &outcome {
        print!("{}", scrub(text, password.expose()));
    }
    drop(password);
    // What the camera did answer is worth keeping even when the check
    // could not finish.
    if let Some(directory) = options.save {
        save(&camera, directory)?;
    }
    outcome.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_is_a_host_and_perhaps_a_port() {
        assert_eq!(host_and_port("192.0.2.10").unwrap(), ("192.0.2.10".to_owned(), None));
        assert_eq!(host_and_port(" camera.example:8000 ").unwrap(), ("camera.example".to_owned(), Some(8000)));
        assert_eq!(host_and_port("[2001:db8::10]:8080").unwrap(), ("2001:db8::10".to_owned(), Some(8080)));
        assert_eq!(host_and_port("[2001:db8::10]").unwrap(), ("2001:db8::10".to_owned(), None));
        assert_eq!(host_and_port("2001:db8::10").unwrap(), ("2001:db8::10".to_owned(), None));
        for wrong in ["http://192.0.2.10", "192.0.2.10/onvif", "192.0.2.10:port", "", ":80"] {
            assert!(host_and_port(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn serial_numbers_show_only_their_end() {
        assert_eq!(tail("EX2000ABCDEF0123"), "************0123");
        assert_eq!(tail("12345"), "***45");
        assert_eq!(tail("ab"), "*b");
        assert_eq!(tail("a"), "*");
        assert_eq!(tail(""), "");
    }

    #[test]
    fn addresses_are_masked_and_never_carry_a_password() {
        let camera = "192.0.2.10";
        assert_eq!(shown("rtsp://192.0.2.10:554/Streaming/Channels/101?a=b", camera, false), "rtsp://<camera>:554/Streaming/Channels/101?a=b");
        assert_eq!(shown("http://192.0.2.10/onvif/Media", camera, false), "http://<camera>/onvif/Media");
        assert_eq!(shown("http://198.51.100.7:8000/onvif/Media", camera, false), "http://<another-host>:8000/onvif/Media");
        assert_eq!(shown("http://[2001:db8::10]:8080/x", "2001:db8::10", false), "http://<camera>:8080/x");
        assert_eq!(shown("http://192.0.2.10", camera, false), "http://<camera>");
        assert_eq!(shown("nonsense", camera, false), "(not an address)");
        // A camera that puts the sign-in into its stream address does not get it repeated.
        let with_secret = format!("rtsp://viewer:{}@192.0.2.10:554/live", crate::test_random::word());
        assert_eq!(shown(&with_secret, camera, false), "rtsp://<camera>:554/live");
        assert_eq!(shown(&with_secret, camera, true), "rtsp://192.0.2.10:554/live");
    }

    #[test]
    fn a_sign_in_inside_an_address_is_taken_out_wherever_it_sits() {
        let secret = crate::test_random::word();
        let address = format!("http://192.0.2.10/snap.cgi?channel=1&user=viewer&pwd={secret}&size=big");
        assert_eq!(shown(&address, "192.0.2.10", false), "http://<camera>/snap.cgi?channel=1&user=<removed>&pwd=<removed>&size=big");
        assert_eq!(shown(&address, "192.0.2.10", true), "http://192.0.2.10/snap.cgi?channel=1&user=<removed>&pwd=<removed>&size=big");
        assert_eq!(without_sign_in("/a?profile=Profile_1&transportmode=unicast"), "/a?profile=Profile_1&transportmode=unicast");
        assert_eq!(without_sign_in("/a"), "/a");

        // Whatever else slips through, the password typed here is never printed.
        let odd = format!("{secret} &/{secret}");
        let report = format!("video rtsp://<camera>/live/{odd}\nname {}\nother {}", odd.replace(' ', "%20").replace('&', "%26").replace('/', "%2F"), odd.replace(' ', "%20").replace('&', "%26").replace('/', "%2f"));
        let scrubbed = scrub(&report, &odd);
        // No message on failure: it would print what must not be printed.
        assert!(!scrubbed.contains(&secret));
        assert_eq!(scrubbed.matches("<password>").count(), 3);
        // With nothing typed there is nothing to look for.
        assert_eq!(scrub("nothing to hide", &secret[..0]), "nothing to hide");
    }

    #[test]
    fn an_unrecognised_topic_list_is_shown_as_it_came() {
        let answer = r#"<e:Body><tev:GetEventPropertiesResponse><wstop:TopicSet xmlns=""><odd:Thing/></wstop:TopicSet><x/></tev:GetEventPropertiesResponse></e:Body>"#;
        assert_eq!(topic_set(answer), r#"<wstop:TopicSet xmlns=""><odd:Thing/></wstop:TopicSet>"#);
        assert_eq!(topic_set("<a/>"), "  (no topic list in the answer)");
    }

    #[test]
    fn a_stream_is_described_on_one_line() {
        let full = Profile {
            token: "Profile_1".into(),
            name: Some("mainStream".into()),
            encoding: Some("H265".into()),
            width: Some(2688),
            height: Some(1520),
            frame_rate: Some("25.000000".into()),
            bitrate: Some(4096),
            audio: Some("PCMU".into()),
            metadata: true,
            metadata_events: true,
        };
        assert_eq!(
            stream_line(&full),
            "  Profile_1 (mainStream): H265 2688x1520, 25 fps, 4096 kbps, sound PCMU, metadata track with events"
        );
        let bare = Profile { token: "p".into(), ..Profile::default() };
        assert_eq!(stream_line(&bare), "  p: no video format given, sound none, metadata track none");
        let thirty = Profile { frame_rate: Some("30".into()), metadata: true, ..bare };
        assert!(stream_line(&thirty).contains(", 30 fps,") && stream_line(&thirty).ends_with("metadata track without events"));
    }

    #[test]
    fn the_clock_and_the_topics_worth_noticing() {
        assert_eq!(clock(0), "matches this computer's");
        assert_eq!(clock(3600), "3600 s ahead of this computer's");
        assert_eq!(clock(-7), "7 s behind this computer's");
        let topics: Vec<String> = ["tns1:RuleEngine/CellMotionDetector/Motion", "tns1:Device/HardwareFailure/StorageFailure", "tns1:RuleEngine/FieldDetector/ObjectsInside"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(of_interest(&topics), ["tns1:RuleEngine/CellMotionDetector/Motion", "tns1:RuleEngine/FieldDetector/ObjectsInside"]);
    }
}
