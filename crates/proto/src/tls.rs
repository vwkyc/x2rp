//! TLS cipher-suite preference based on runtime CPU AES detection.

/// Whether this CPU lacks AES hardware instructions, making ChaCha20-Poly1305
/// the faster AEAD.
pub fn prefers_chacha20() -> bool {
    #[cfg(target_arch = "aarch64")]
    let aes = std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(target_arch = "x86_64")]
    let aes = std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let aes = true;
    !aes
}

/// `aws-lc-rs` crypto provider (enabling `X25519MLKEM768` hybrid post-quantum key
/// exchange first by default), retaining all default suites with TLS 1.3 ahead of TLS 1.2:
/// - `chacha_first = true`: ChaCha20-Poly1305, then AES-256-GCM, then AES-128-GCM.
/// - `chacha_first = false`: AES-256-GCM, then AES-128-GCM, then ChaCha20-Poly1305.
pub fn crypto_provider(chacha_first: bool) -> rustls::crypto::CryptoProvider {
    use rustls::CipherSuite::*;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.sort_by_key(|suite| {
        let is_tls12 = suite.tls13().is_none();
        let rank = match suite.suite() {
            TLS13_CHACHA20_POLY1305_SHA256
            | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
                if chacha_first {
                    0
                } else {
                    2
                }
            }
            TLS13_AES_256_GCM_SHA384
            | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
                if chacha_first {
                    1
                } else {
                    0
                }
            }
            _ => {
                if chacha_first {
                    2
                } else {
                    1
                }
            }
        };
        (is_tls12, rank)
    });
    provider
}

#[cfg(test)]
mod tests {
    use super::crypto_provider;

    #[test]
    fn cipher_order_tracks_aes_availability_without_dropping_suites() {
        use rustls::CipherSuite::*;

        let default_count = rustls::crypto::aws_lc_rs::DEFAULT_CIPHER_SUITES.len();

        let chacha = crypto_provider(true);
        assert_eq!(chacha.cipher_suites.len(), default_count);
        assert_eq!(
            chacha.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(
            chacha.cipher_suites[..3]
                .iter()
                .all(|s| s.tls13().is_some()),
            "TLS 1.3 suites must stay ahead of TLS 1.2"
        );
        let chacha_tls13: Vec<_> = chacha
            .cipher_suites
            .iter()
            .filter_map(|s| s.tls13().map(|s| s.common.suite))
            .collect();
        assert_eq!(
            chacha_tls13,
            [
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS13_AES_256_GCM_SHA384,
                TLS13_AES_128_GCM_SHA256,
            ]
        );

        let aes = crypto_provider(false);
        assert_eq!(aes.cipher_suites.len(), default_count);
        assert_eq!(
            aes.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(
            aes.cipher_suites[..3].iter().all(|s| s.tls13().is_some()),
            "TLS 1.3 suites must stay ahead of TLS 1.2"
        );
        let aes_tls13: Vec<_> = aes
            .cipher_suites
            .iter()
            .filter_map(|s| s.tls13().map(|s| s.common.suite))
            .collect();
        assert_eq!(
            aes_tls13,
            [
                TLS13_AES_256_GCM_SHA384,
                TLS13_AES_128_GCM_SHA256,
                TLS13_CHACHA20_POLY1305_SHA256,
            ]
        );
    }
}
