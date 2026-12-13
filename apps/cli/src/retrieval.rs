use crate::{Failure, invalid};
use std::{io::Read, net::IpAddr, time::Duration};
use unimatrix_core::{IntegrityChecked, MAX_BUNDLE, PackageId};
use ureq::http::Uri;

enum NetworkPolicy {
    HttpsOnly,
    LoopbackAllowed,
}
enum Transport {
    Tls,
    Loopback,
}
struct Target {
    uri: Uri,
    transport: Transport,
}
impl Target {
    fn parse(url: &str, policy: NetworkPolicy) -> Result<Self, Failure> {
        if url.len() > 8192 || url.contains(['?', '#']) {
            return Err(invalid("invalid_retrieval_target"));
        }
        let uri: Uri = url
            .parse()
            .map_err(|_| invalid("invalid_retrieval_target"))?;
        let authority = uri.authority().ok_or(invalid("invalid_retrieval_target"))?;
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return Err(invalid("invalid_retrieval_target"));
        }
        let transport = match uri.scheme_str() {
            Some("https") => Transport::Tls,
            Some("http") if matches!(policy, NetworkPolicy::LoopbackAllowed) => {
                let host = authority
                    .host()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let address: IpAddr = host
                    .parse()
                    .map_err(|_| invalid("invalid_retrieval_target"))?;
                if !address.is_loopback() {
                    return Err(invalid("invalid_retrieval_target"));
                }
                Transport::Loopback
            }
            _ => return Err(invalid("invalid_retrieval_target")),
        };
        Ok(Self { uri, transport })
    }
}
fn transport_error(_: impl std::fmt::Display) -> Failure {
    Failure {
        code: "retrieval_transport_failure",
        exit: 4,
    }
}
fn retrieve(target: Target, expected: PackageId) -> Result<(IntegrityChecked, Vec<u8>), Failure> {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .https_only(matches!(target.transport, Transport::Tls))
        .max_redirects(0)
        .http_status_as_error(false)
        .max_response_header_size(16 * 1024)
        .timeout_global(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(target.uri.to_string())
        .header(
            "Accept",
            "application/vnd.unimatrix.bundle, application/octet-stream",
        )
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(transport_error)?;
    match response.status().as_u16() {
        200 => (),
        404 => {
            return Err(Failure {
                code: "remote_object_unavailable",
                exit: 4,
            });
        }
        _ => {
            return Err(Failure {
                code: "retrieval_http_failure",
                exit: 4,
            });
        }
    }
    let headers = response.headers();
    for name in ["content-type", "content-encoding", "content-length"] {
        if headers.get_all(name).iter().count() > 1 {
            return Err(invalid("ambiguous_response_headers"));
        }
    }
    let media = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .ok_or(invalid("unsupported_bundle_media_type"))?;
    if !media.eq_ignore_ascii_case("application/vnd.unimatrix.bundle")
        && !media.eq_ignore_ascii_case("application/octet-stream")
    {
        return Err(invalid("unsupported_bundle_media_type"));
    }
    if let Some(encoding) = headers.get("content-encoding") {
        if !encoding
            .to_str()
            .is_ok_and(|s| s.eq_ignore_ascii_case("identity"))
        {
            return Err(invalid("unsupported_content_encoding"));
        }
    }
    if let Some(length) = headers.get("content-length") {
        let length: u64 = length
            .to_str()
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(invalid("invalid_content_length"))?;
        if length > MAX_BUNDLE as u64 {
            return Err(invalid("bundle_limit"));
        }
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_BUNDLE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(transport_error)?;
    if bytes.len() > MAX_BUNDLE {
        return Err(invalid("bundle_limit"));
    }
    let bundle = IntegrityChecked::decode(&bytes, Some(expected))?;
    Ok((bundle, bytes))
}
#[cfg(target_os = "linux")]
pub(crate) fn validate_target(url: &str, loopback: bool) -> Result<(), Failure> {
    Target::parse(
        url,
        if loopback {
            NetworkPolicy::LoopbackAllowed
        } else {
            NetworkPolicy::HttpsOnly
        },
    )
    .map(|_| ())
}
#[cfg(target_os = "linux")]
pub(crate) fn fetch_checked(
    url: &str,
    expected: PackageId,
    loopback: bool,
) -> Result<(IntegrityChecked, Vec<u8>), Failure> {
    retrieve(
        Target::parse(
            url,
            if loopback {
                NetworkPolicy::LoopbackAllowed
            } else {
                NetworkPolicy::HttpsOnly
            },
        )?,
        expected,
    )
}
pub fn run(args: &[&str]) -> Result<String, Failure> {
    let (id, url, output, policy) = match args {
        ["fetch", id, "--url", url, "--output", output] => {
            (*id, *url, *output, NetworkPolicy::HttpsOnly)
        }
        [
            "fetch",
            id,
            "--url",
            url,
            "--output",
            output,
            "--allow-loopback-http",
        ] => (*id, *url, *output, NetworkPolicy::LoopbackAllowed),
        _ => return Err(invalid("invalid_arguments")),
    };
    if !cfg!(target_os = "linux") {
        return Err(Failure {
            code: "private_output_unsupported",
            exit: 3,
        });
    }
    let expected: PackageId = id.parse()?;
    let target = Target::parse(url, policy)?;
    let (bundle, bytes) = retrieve(target, expected)?;
    crate::signatures::create(output, &bytes)?;
    Ok(serde_json::json!({"schema":"unimatrix.retrieval.v1","package":bundle.id().to_string(),"bundle_profile":bundle.profile().number(),"bytes":bytes.len(),"retrieval":"downloaded_integrity_checked","publication":"not_performed","execution":"not_performed","results":{"integrity":"passed","mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets_require_explicit_transport_authority() {
        for value in [
            "file:///tmp/a",
            "http://example.com/a",
            "https://user:secret@example.com/a",
            "https://example.com/a?token=x",
            "https://example.com/a#x",
            "/relative",
        ] {
            assert!(Target::parse(value, NetworkPolicy::HttpsOnly).is_err());
        }
        assert!(Target::parse("https://example.com/a", NetworkPolicy::HttpsOnly).is_ok());
        for value in ["http://127.0.0.1:456/a", "http://[::1]:456/a"] {
            assert!(Target::parse(value, NetworkPolicy::HttpsOnly).is_err());
            assert!(Target::parse(value, NetworkPolicy::LoopbackAllowed).is_ok());
        }
        for value in [
            "http://localhost/a",
            "http://192.0.2.1/a",
            "http://127.0.0.1.example.com/a",
        ] {
            assert!(Target::parse(value, NetworkPolicy::LoopbackAllowed).is_err());
        }
    }
}
