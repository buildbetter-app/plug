use async_trait::async_trait;
use http::{Uri, uri::Authority};
use plug_model::ApiError;
use plug_plugin_api::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub struct AnonymousLoopbackAuthPlugin;

fn local_authority(raw: &str) -> bool {
    let Ok(authority) = raw.parse::<Authority>() else {
        return false;
    };
    let host = authority.host();
    let suffix = &raw[host.len()..];
    !raw.contains('@')
        && (suffix.is_empty() || (suffix.starts_with(':') && suffix[1..].parse::<u16>().is_ok()))
        && (host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]"))
}

fn local_origin(raw: &str) -> bool {
    raw.parse::<Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.authority().is_some_and(|a| local_authority(a.as_str()))
            && uri.path() == "/"
            && uri.query().is_none()
            && !raw.contains('#')
    })
}

fn header<'a>(req: &'a AuthenticationRequest, key: &str) -> Option<&'a str> {
    let mut values = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key));
    let (_, value) = values.next()?;
    values.next().is_none().then_some(value)
}

#[async_trait]
impl AuthenticationPlugin for AnonymousLoopbackAuthPlugin {
    fn id(&self) -> &str {
        "builtin.anonymous_loopback"
    }

    async fn authenticate(
        &self,
        req: &AuthenticationRequest,
    ) -> Result<AuthenticationOutcome, ApiError> {
        if req.bearer_token.is_some()
            || req.client_cert_subject.is_some()
            || req.headers.keys().any(|k| {
                k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case(crate::PRESENCE_HEADER)
            })
        {
            return Ok(AuthenticationOutcome::Abstain);
        }
        let local = match req.transport {
            TransportKind::UnixSocket | TransportKind::Stdio | TransportKind::Embedded => true,
            TransportKind::Http | TransportKind::Mcp => {
                let peer = req.remote_addr.as_deref().and_then(|s| {
                    s.parse::<IpAddr>()
                        .ok()
                        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
                });
                matches!(
                    peer,
                    Some(IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST))
                ) && header(req, "host").is_some_and(local_authority)
                    && header(req, "origin").is_some_and(local_origin)
            }
        };
        Ok(if local {
            AuthenticationOutcome::Authenticated(ActorContext::anonymous())
        } else {
            AuthenticationOutcome::Rejected(super::invalid())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities_are_literals_and_origins_are_single_origins() {
        for raw in ["localhost:0", "LOCALHOST:65535", "[::1]", "127.0.0.1"] {
            assert!(local_authority(raw), "{raw}");
        }
        for raw in [
            "",
            "localhost:",
            "[::1]:65536",
            "user@localhost",
            "127.1",
            "localhost/path",
        ] {
            assert!(!local_authority(raw), "{raw}");
        }
        for raw in [
            "null",
            "file://localhost",
            "http://localhost?x",
            "https://localhost#f",
            "http://localhost https://localhost",
        ] {
            assert!(!local_origin(raw), "{raw}");
        }
    }
}
