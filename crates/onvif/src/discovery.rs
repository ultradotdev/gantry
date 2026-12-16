//! Finding cameras with WS-Discovery: one question sent to the local
//! network's discovery address, and whatever answers within the wait.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::{auth, xml};

const GROUP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 3702);

/// A device that answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The device's own identifier, meant to stay the same for its life.
    pub endpoint: String,
    pub types: Vec<String>,
    pub scopes: Vec<String>,
    /// Where it says its device service is.
    pub addresses: Vec<String>,
}

impl Found {
    /// The last part of the ONVIF scope under `kind`, such as `name` or
    /// `hardware`, with `%20` turned back into spaces.
    pub fn scope(&self, kind: &str) -> Option<String> {
        let prefix = format!("onvif://www.onvif.org/{kind}/");
        self.scopes.iter().find_map(|scope| scope.strip_prefix(&prefix)).map(|value| value.replace("%20", " "))
    }

    /// Whether it describes itself as an ONVIF device at all.
    pub fn is_onvif(&self) -> bool {
        self.scopes.iter().any(|scope| scope.starts_with("onvif://www.onvif.org"))
            || self.types.iter().any(|kind| kind.ends_with(":NetworkVideoTransmitter") || kind.ends_with(":Device"))
    }
}

/// A probe that any device may answer, and the identifier answers will
/// refer back to.
pub fn probe() -> (String, String) {
    let id = auth::random_hex::<16>();
    let id = format!("uuid:{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]);
    let message = format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">"#,
            "<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>",
            "<a:MessageID>{}</a:MessageID>",
            "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header>",
            "<s:Body><d:Probe/></s:Body></s:Envelope>"
        ),
        id
    );
    (id, message)
}

/// The devices named in one answer. An answer to somebody else's probe,
/// or anything that is not an answer, gives none.
pub fn parse_matches(text: &str, probe_id: &str) -> Vec<Found> {
    let Ok(document) = xml::parse(text) else { return Vec::new() };
    let envelope = document.root_element();
    if xml::text(envelope, &["Header", "RelatesTo"]).as_deref() != Some(probe_id) {
        return Vec::new();
    }
    let Some(matches) = xml::path(envelope, &["Body", "ProbeMatches"]) else { return Vec::new() };
    let words = |node, name: &str| {
        xml::text(node, &[name]).map(|text| text.split_whitespace().map(str::to_owned).collect()).unwrap_or_default()
    };
    xml::children(matches, "ProbeMatch")
        .filter_map(|found| {
            Some(Found {
                endpoint: xml::text(found, &["EndpointReference", "Address"])?,
                types: words(found, "Types"),
                scopes: words(found, "Scopes"),
                addresses: words(found, "XAddrs"),
            })
        })
        .collect()
}

/// Asks the local network who is there and collects answers for `wait`.
/// Each device is listed once, with the address its answer came from.
pub async fn discover(wait: Duration) -> std::io::Result<Vec<(Found, IpAddr)>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let (id, message) = probe();
    socket.send_to(message.as_bytes(), GROUP).await?;
    let deadline = tokio::time::Instant::now() + wait;
    // Datagrams get lost; the protocol has senders repeat themselves.
    let repeat = tokio::time::sleep(Duration::from_millis(250));
    tokio::pin!(repeat);
    let mut repeated = false;
    let mut found: Vec<(Found, IpAddr)> = Vec::new();
    let mut buffer = vec![0u8; 65_536];
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            () = &mut repeat, if !repeated => {
                repeated = true;
                socket.send_to(message.as_bytes(), GROUP).await?;
            }
            received = socket.recv_from(&mut buffer) => {
                let (length, from) = received?;
                for device in parse_matches(&String::from_utf8_lossy(&buffer[..length]), &id) {
                    if !found.iter().any(|(known, _)| known.endpoint == device.endpoint) {
                        found.push((device, from.ip()));
                    }
                }
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(relates_to: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
    xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
    xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
    xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <env:Header>
    <wsa:MessageID>urn:uuid:5f5a69c2-e0ae-504f-829b-00afa538ab17</wsa:MessageID>
    <wsa:RelatesTo>{relates_to}</wsa:RelatesTo>
    <wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
  </env:Header>
  <env:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <wsa:EndpointReference>
          <wsa:Address>urn:uuid:5f5a69c2-e0ae-504f-829b-00afa538ab17</wsa:Address>
        </wsa:EndpointReference>
        <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
        <d:Scopes>
          onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/Profile/Streaming
          onvif://www.onvif.org/hardware/EX-2000 onvif://www.onvif.org/name/Example%20Camera
        </d:Scopes>
        <d:XAddrs>http://192.0.2.10/onvif/device_service http://[2001:db8::10]/onvif/device_service</d:XAddrs>
        <d:MetadataVersion>10</d:MetadataVersion>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </env:Body>
</env:Envelope>"#
        )
    }

    #[test]
    fn the_probe_is_addressed_to_everyone_and_carries_its_own_identifier() {
        let (id, message) = probe();
        let (other, _) = probe();
        assert_ne!(id, other);
        assert_eq!(id.len(), "uuid:".len() + 36);
        let document = xml::parse(&message).unwrap();
        let envelope = document.root_element();
        assert_eq!(envelope.tag_name().namespace(), Some("http://www.w3.org/2003/05/soap-envelope"));
        assert_eq!(xml::text(envelope, &["Header", "MessageID"]).as_deref(), Some(id.as_str()));
        assert_eq!(xml::text(envelope, &["Header", "To"]).as_deref(), Some("urn:schemas-xmlsoap-org:ws:2005:04:discovery"));
        assert_eq!(
            xml::text(envelope, &["Header", "Action"]).as_deref(),
            Some("http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe")
        );
        let probe = xml::path(envelope, &["Body", "Probe"]).unwrap();
        assert_eq!(probe.tag_name().namespace(), Some("http://schemas.xmlsoap.org/ws/2005/04/discovery"));
    }

    #[test]
    fn reads_an_answer_to_its_own_probe_and_no_other() {
        let found = parse_matches(&answer("uuid:mine"), "uuid:mine");
        assert_eq!(found.len(), 1);
        let camera = &found[0];
        assert_eq!(camera.endpoint, "urn:uuid:5f5a69c2-e0ae-504f-829b-00afa538ab17");
        assert_eq!(camera.addresses, ["http://192.0.2.10/onvif/device_service", "http://[2001:db8::10]/onvif/device_service"]);
        assert_eq!(camera.scope("name").as_deref(), Some("Example Camera"));
        assert_eq!(camera.scope("hardware").as_deref(), Some("EX-2000"));
        assert_eq!(camera.scope("location"), None);
        assert!(camera.is_onvif());

        assert!(parse_matches(&answer("uuid:theirs"), "uuid:mine").is_empty());
        assert!(parse_matches("not xml", "uuid:mine").is_empty());
        assert!(parse_matches("<a/>", "uuid:mine").is_empty());
        let printer = Found { endpoint: "x".into(), types: vec!["i:PrintBasic".into()], scopes: vec![], addresses: vec![] };
        assert!(!printer.is_onvif());
    }
}
