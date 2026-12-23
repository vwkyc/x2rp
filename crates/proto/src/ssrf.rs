//! IP and SSRF validation helpers shared between server and connector.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns true for loopback targets on the server host, including IPv4-mapped forms.
/// Translated NAT64 addresses (e.g. `64:ff9b::7f00:1`) stay rejected.
pub fn is_local_direct_target_ip(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Returns true for loopback, RFC 1918 private LAN, CGNAT/Tailscale (`100.64.0.0/10`),
/// and IPv6 ULA (`fc00::/7`) targets, including IPv4-mapped forms.
/// Addresses rejected by [`is_strictly_dangerous_ip`] and NAT64 stay rejected.
pub fn is_lan_direct_target_ip(ip: IpAddr) -> bool {
    if is_strictly_dangerous_ip(ip) {
        return false;
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Blocks link-local, unspecified/0/8, multicast/broadcast, local NAT64, and metadata IPs
/// even when private LAN targets are permitted.
pub fn is_strictly_dangerous_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.octets()[0] == 0 // 0.0.0.0/8
                || v4.is_link_local() // 169.254.0.0/16 (incl. 169.254.169.254 metadata)
                || v4.is_multicast() // 224.0.0.0/4
                || v4 == Ipv4Addr::BROADCAST
                // Cloud metadata/host-agent endpoints outside link-local (Alibaba, Azure, Oracle).
                || matches!(
                    v4.octets(),
                    [100, 100, 100, 200] | [168, 63, 129, 16] | [192, 0, 0, 192]
                )
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_unicast_link_local() // fe80::/10
                || v6.is_multicast() // ff00::/8
                // Reject the RFC 8215 local-use NAT64 block (`64:ff9b:1::/48`) because prefix
                // boundaries vary per deployment.
                || s[..3] == [0x0064, 0xff9b, 0x0001]
                // Cloud IPv6 metadata endpoints (AWS, GCP, Oracle).
                || (s[0] == 0xfd00 && s[1] == 0x0ec2)
                || v6 == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
                || v6 == Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)
                || to_ipv4_synthesized(v6)
                    .is_some_and(|v4| is_strictly_dangerous_ip(IpAddr::V4(v4)))
        }
    }
}

/// Decodes IPv4 addresses embedded via IPv4-mapped (`::ffff:0:0/96`) or well-known NAT64 (`64:ff9b::/96`).
fn to_ipv4_synthesized(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    (s[..6] == [0x0064, 0xff9b, 0, 0, 0, 0])
        .then(|| Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test IP")
    }

    #[test]
    fn local_direct_target_allows_loopback_only() {
        for ok in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            assert!(is_local_direct_target_ip(ip(ok)), "{ok}");
        }
        for bad in [
            "10.0.0.1",
            "192.168.1.1",
            "1.1.1.1",
            "169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b:1:7f00:0000:0100::",
            "::7f00:1",
        ] {
            assert!(!is_local_direct_target_ip(ip(bad)), "{bad}");
        }
    }

    #[test]
    fn lan_direct_target_allows_private_lan_and_blocks_public_and_metadata() {
        for ok in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.20",
            "::ffff:192.168.1.20",
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.64.1.20",
            "fc00::1",
            "fd7a:115c:a1e0::1",
        ] {
            assert!(is_lan_direct_target_ip(ip(ok)), "{ok}");
        }
        for bad in [
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.0",
            "2606:4700:4700::1111",
            "169.254.169.254",
            "fe80::1",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "64:ff9b::c0a8:0101",
            "::c0a8:0101",
        ] {
            assert!(!is_lan_direct_target_ip(ip(bad)), "{bad}");
        }
    }

    #[test]
    fn strictly_dangerous_ip_blocks_link_local_metadata_and_multicast() {
        for bad in [
            "0.0.0.0",
            "0.0.0.1",
            "169.254.1.1",
            "fe80::1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "fd00:ec2::254",
            "fd00:ec2::1",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "::ffff:0.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::0.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "192.0.0.192",
            "::ffff:192.0.0.192",
            "64:ff9b::c000:c0",
            "64:ff9b:1:a9fe:00a9:fe00::",
            "64:ff9b:1:6464:0064:c800::",
            "64:ff9b:1:fffe::a9fe:a9fe",
            "64:ff9b:1:0808:0008:0800::",
        ] {
            assert!(is_strictly_dangerous_ip(ip(bad)), "{bad}");
        }
        for ok in [
            "127.0.0.1",
            "::1",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "64:ff9b::101:101",
        ] {
            assert!(!is_strictly_dangerous_ip(ip(ok)), "{ok}");
        }
    }
}
