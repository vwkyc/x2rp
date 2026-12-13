#[cfg(not(target_os = "linux"))]
compile_error!(
    "x2rp is Linux-only (targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl)"
);

pub mod allowlist;
pub mod api;
pub mod auth;
pub mod connector_manager;
pub mod http_middleware;
pub mod proxy;
pub mod rate_limit;
pub mod security_headers;
pub mod static_files;
pub mod tls;
pub mod transport;

/// True when `host` is the configured apex `domain` or a single-label subdomain
/// (`*.domain`), compared ASCII case-insensitively.
pub fn is_apex_or_single_subdomain(host: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    let Some(prefix_len) = host.len().checked_sub(domain.len() + 1) else {
        return false;
    };
    prefix_len > 0
        && host.as_bytes()[prefix_len] == b'.'
        && host[prefix_len + 1..].eq_ignore_ascii_case(domain)
        && !host[..prefix_len].contains('.')
}
