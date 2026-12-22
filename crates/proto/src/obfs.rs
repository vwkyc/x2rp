//! Authenticated ChaCha20-Poly1305 UDP obfuscation for QUIC (random per-packet IV).
//! Masks QUIC headers from DPI and rejects unauthenticated/probed datagrams before
//! Quinn sees them (preventing Stateless Reset / Version Negotiation fingerprinting).
//! Uses `aws-lc-rs` stitched AVX2/NEON assembly; QUIC/TLS remains the transport crypto.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};

const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD_LEN: usize = IV_LEN + TAG_LEN;

/// Decode a 64-char hex string into a 32-byte QUIC obfuscation secret.
pub fn decode_secret_hex(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// Quinn MTU discovery upper bound reduced by [`OVERHEAD_LEN`] so QUIC + IV +
/// Poly1305 tag fits within a typical Ethernet path (IPv6: 1500 - 40 - 8 = 1452).
pub(crate) const MTU_DISCOVERY_UPPER_BOUND: u16 = 1452 - OVERHEAD_LEN as u16;

fn aead_key(secret: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(
        UnboundKey::new(&aead::CHACHA20_POLY1305, secret)
            .expect("32-byte key is valid for CHACHA20_POLY1305"),
    )
}

pub struct ObfuscatedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: LessSafeKey,
}

thread_local! {
    static SEND_BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(Vec::with_capacity(2048));
}

impl ObfuscatedSocket {
    pub fn bind(addr: SocketAddr, secret: [u8; 32]) -> io::Result<Self> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if let SocketAddr::V6(v6) = addr
            && v6.ip().is_unspecified()
        {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        Ok(Self {
            inner: TokioRuntime.wrap_udp_socket(std::net::UdpSocket::from(socket))?,
            key: aead_key(&secret),
        })
    }
}

fn effective_segment_size(transmit: &Transmit<'_>) -> usize {
    match transmit.segment_size {
        Some(size) if size > 0 && size < transmit.contents.len() => size,
        _ => transmit.contents.len().max(1),
    }
}

fn encode_transmit<'a>(
    transmit: &Transmit<'a>,
    key: &LessSafeKey,
    out: &'a mut Vec<u8>,
) -> Transmit<'a> {
    out.clear();
    let segment_size = effective_segment_size(transmit);
    let segment_count = transmit.contents.len().div_ceil(segment_size);
    out.reserve(transmit.contents.len() + OVERHEAD_LEN * segment_count);

    let mut rng = rand::rng();
    for chunk in transmit.contents.chunks(segment_size) {
        let mut iv = [0u8; IV_LEN];
        rng.fill_bytes(&mut iv);
        out.extend_from_slice(&iv);

        let start = out.len();
        out.extend_from_slice(chunk);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::empty(),
                &mut out[start..],
            )
            .expect("ChaCha20-Poly1305 seal cannot fail for UDP datagram sizes");
        out.extend_from_slice(tag.as_ref());
    }

    Transmit {
        destination: transmit.destination,
        ecn: transmit.ecn,
        contents: out.as_slice(),
        segment_size: (segment_count > 1).then_some(segment_size + OVERHEAD_LEN),
        src_ip: transmit.src_ip,
    }
}

fn decrypt_meta_payload(buf: &mut [u8], meta: &mut RecvMeta, key: &LessSafeKey) -> io::Result<()> {
    if meta.len == 0 || meta.len > buf.len() || meta.stride <= OVERHEAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obfuscated datagram is too small",
        ));
    }

    let encrypted_len = meta.len;
    let encrypted_stride = meta.stride;
    let mut write_offset = 0usize;
    let mut segment_start = 0usize;

    while segment_start < encrypted_len {
        let segment_end = (segment_start + encrypted_stride).min(encrypted_len);
        let segment_len = segment_end - segment_start;
        if segment_len <= OVERHEAD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "obfuscated datagram segment is too small",
            ));
        }

        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&buf[segment_start..segment_start + IV_LEN]);
        let ct_start = segment_start + IV_LEN;
        let payload_len = segment_len - OVERHEAD_LEN;

        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(iv),
                Aad::empty(),
                &mut buf[ct_start..segment_end],
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfuscated datagram authentication failed",
                )
            })?;
        debug_assert_eq!(plaintext.len(), payload_len);
        buf.copy_within(ct_start..ct_start + payload_len, write_offset);

        write_offset += payload_len;
        segment_start += encrypted_stride;
    }

    meta.len = write_offset;
    meta.stride = encrypted_stride - OVERHEAD_LEN;
    Ok(())
}

impl std::fmt::Debug for ObfuscatedSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObfuscatedSocket")
            .field("local_addr", &self.inner.local_addr())
            .finish()
    }
}

impl AsyncUdpSocket for ObfuscatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        SEND_BUFFER.with(|cell| {
            let mut buf = cell.borrow_mut();
            let encoded = encode_transmit(transmit, &self.key, &mut buf);
            self.inner.try_send(&encoded)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_packets = bufs.len().min(meta.len());
        if max_packets == 0 {
            return Poll::Ready(Ok(0));
        }
        let packet_count = ready!(self.inner.poll_recv(
            cx,
            &mut bufs[..max_packets],
            &mut meta[..max_packets]
        ))?;
        if packet_count == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut valid_count = 0usize;
        for index in 0..packet_count {
            if decrypt_meta_payload(&mut bufs[index], &mut meta[index], &self.key).is_ok() {
                bufs.swap(valid_count, index);
                meta.swap(valid_count, index);
                valid_count += 1;
            }
        }
        if valid_count > 0 {
            return Poll::Ready(Ok(valid_count));
        }
        // Yield after an all-garbage batch so a flood cannot monopolize one poll.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: [u8; 32] = *b"0123456789abcdef0123456789abcdef";

    #[test]
    fn encode_and_decrypt_single_segment_roundtrip() {
        let key = aead_key(&TEST_SECRET);
        let payload = b"hello over quic";
        let transmit = Transmit {
            destination: "127.0.0.1:443".parse().expect("socket addr should parse"),
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };

        let mut encoded = Vec::new();
        let encoded_transmit = encode_transmit(&transmit, &key, &mut encoded);
        let mut recv_buf = encoded_transmit.contents.to_vec();
        let mut meta = RecvMeta {
            addr: transmit.destination,
            len: recv_buf.len(),
            stride: recv_buf.len(),
            ..RecvMeta::default()
        };

        decrypt_meta_payload(&mut recv_buf, &mut meta, &key)
            .expect("single segment should decrypt");

        assert_eq!(&recv_buf[..meta.len], payload);
        assert_eq!(meta.len, payload.len());
        assert_eq!(meta.stride, payload.len());
    }

    #[test]
    fn encode_and_decrypt_multi_segment_roundtrip() {
        let key = aead_key(&TEST_SECRET);
        let payload = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let transmit = Transmit {
            destination: "127.0.0.1:443".parse().expect("socket addr should parse"),
            ecn: None,
            contents: payload,
            segment_size: Some(10),
            src_ip: None,
        };

        let mut encoded = Vec::new();
        let encoded_transmit = encode_transmit(&transmit, &key, &mut encoded);
        let mut recv_buf = encoded_transmit.contents.to_vec();
        let mut meta = RecvMeta {
            addr: transmit.destination,
            len: recv_buf.len(),
            stride: encoded_transmit
                .segment_size
                .expect("multi-segment transmit should keep a segment size"),
            ..RecvMeta::default()
        };

        decrypt_meta_payload(&mut recv_buf, &mut meta, &key)
            .expect("multi-segment payload should decrypt");

        assert_eq!(&recv_buf[..meta.len], payload);
        assert_eq!(meta.len, payload.len());
        assert_eq!(meta.stride, 10);
    }

    #[test]
    fn decrypt_rejects_too_small_and_tampered_segments() {
        let key = aead_key(&TEST_SECRET);
        let wrong_aead = aead_key(&[0xAA; 32]);
        let mut recv_buf = vec![0u8; OVERHEAD_LEN];
        let mut meta = RecvMeta {
            addr: "127.0.0.1:443".parse().expect("socket addr should parse"),
            len: OVERHEAD_LEN,
            stride: OVERHEAD_LEN,
            ..RecvMeta::default()
        };

        assert!(decrypt_meta_payload(&mut recv_buf, &mut meta, &key).is_err());

        // Random / tampered ciphertext or tag must fail MAC verification before Quinn sees it.
        let payload = b"hello over quic";
        let transmit = Transmit {
            destination: meta.addr,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };
        let mut encoded = Vec::new();
        let encoded_transmit = encode_transmit(&transmit, &key, &mut encoded);
        for flip_idx in [IV_LEN, encoded_transmit.contents.len() - 1] {
            let mut tampered = encoded_transmit.contents.to_vec();
            tampered[flip_idx] ^= 0x01;
            let mut tmeta = RecvMeta {
                addr: meta.addr,
                len: tampered.len(),
                stride: tampered.len(),
                ..RecvMeta::default()
            };
            assert!(decrypt_meta_payload(&mut tampered, &mut tmeta, &key).is_err());
        }

        // Wrong secret must also fail authentication.
        let mut wrong_key = encoded_transmit.contents.to_vec();
        let mut wmeta = RecvMeta {
            addr: meta.addr,
            len: wrong_key.len(),
            stride: wrong_key.len(),
            ..RecvMeta::default()
        };
        assert!(decrypt_meta_payload(&mut wrong_key, &mut wmeta, &wrong_aead).is_err());
    }

    #[test]
    fn encode_empty_and_zero_segment_size_do_not_panic() {
        let key = aead_key(&TEST_SECRET);
        let empty = Transmit {
            destination: "127.0.0.1:443".parse().expect("socket addr should parse"),
            ecn: None,
            contents: b"",
            segment_size: None,
            src_ip: None,
        };
        let mut encoded = Vec::new();
        let out = encode_transmit(&empty, &key, &mut encoded);
        assert!(out.contents.is_empty());
        assert!(out.segment_size.is_none());

        let zero_seg = Transmit {
            destination: empty.destination,
            ecn: None,
            contents: b"payload",
            segment_size: Some(0),
            src_ip: None,
        };
        let out = encode_transmit(&zero_seg, &key, &mut encoded);
        assert_eq!(out.contents.len(), b"payload".len() + OVERHEAD_LEN);
        assert!(out.segment_size.is_none());
    }

    #[test]
    fn secret_hex_roundtrips_and_rejects_invalid() {
        let encoded = crate::encode_hex(&TEST_SECRET);
        assert_eq!(decode_secret_hex(&encoded), Some(TEST_SECRET));
        assert_eq!(
            decode_secret_hex(&encoded.to_ascii_uppercase()),
            Some(TEST_SECRET)
        );
        assert_eq!(decode_secret_hex("short"), None);
        assert_eq!(decode_secret_hex(&"z".repeat(64)), None);
    }
}
