//! Clean-room HAProxy PROXY Protocol v1 & v2 parser.
//!
//! Pure `std`, zero-dependency, bounded-memory parser supporting incremental byte feeds.
//! Security invariants:
//! - Rejects v1 lines longer than 107 bytes (including `\r\n`) and bare `\n` endings.
//! - Enforces strict IPv4/IPv6 family matching for `TCP4`/`TCP6` and strict port digits.
//! - Caps v2 total header size at [`MAX_PROXY_V2_HEADER_LEN`] (4096 bytes) to prevent DoS.
//! - Non-PROXY traffic (raw SSH/FTP banners) fails immediately with [`ProxyError::InvalidSignature`].

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// ASCII prefix for HAProxy PROXY Protocol v1 headers.
pub const PROXY_V1_PREFIX: &[u8] = b"PROXY ";

/// Maximum length of a v1 header line, including the trailing `\r\n` (HAProxy spec section 2.1).
pub const PROXY_V1_MAX_LEN: usize = 107;

/// 12-byte binary signature for HAProxy PROXY Protocol v2 headers.
pub const PROXY_V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Minimum fixed size of a v2 header: 12-byte signature + ver/cmd + fam/proto + u16 length.
pub const PROXY_V2_MIN_HEADER_LEN: usize = 16;

/// Hard upper bound on total v2 header size (fixed 16 bytes + address block + TLVs).
pub const MAX_PROXY_V2_HEADER_LEN: usize = 4096;

/// Parsed HAProxy PROXY Protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyVersion {
    V1,
    V2,
}

/// Parsed HAProxy PROXY Protocol command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyCommand {
    /// Health check / local connection or `UNKNOWN` — keep the raw peer IP.
    Local,
    /// Proxied client connection — use `src_addr` when present.
    Proxy,
}

/// Decoded HAProxy PROXY Protocol header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHeader {
    pub version: ProxyVersion,
    pub command: ProxyCommand,
    pub src_addr: Option<SocketAddr>,
    pub dst_addr: Option<SocketAddr>,
}

impl ProxyHeader {
    /// Resolve the effective client IP, falling back to `raw_peer` for `LOCAL`, `UNKNOWN`,
    /// `UNSPEC`, or `UNIX` headers that carry no IPv4/IPv6 client address.
    #[must_use]
    pub fn effective_client_ip(&self, raw_peer: IpAddr) -> IpAddr {
        if self.command == ProxyCommand::Proxy {
            if let Some(src) = self.src_addr {
                return src.ip();
            }
        }
        raw_peer
    }
}

/// Outcome of an incremental [`parse_proxy_header`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyParseResult {
    /// More bytes are required before a decision can be made.
    Incomplete { min_needed: usize },
    /// Complete valid header decoded; `consumed` is the exact header byte length.
    Complete {
        header: ProxyHeader,
        consumed: usize,
    },
}

/// Error returned when a buffer cannot be a valid HAProxy PROXY Protocol v1/v2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    InvalidSignature,
    HeaderTooLong,
    UnsupportedVersion(u8),
    UnsupportedCommand(u8),
    UnsupportedFamily(u8),
    InvalidLineEnding,
    MalformedHeader(&'static str),
    MalformedAddress(&'static str),
    MalformedPort,
    InvalidAddressLength { expected: usize, actual: usize },
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => write!(f, "invalid PROXY protocol signature"),
            Self::HeaderTooLong => write!(f, "PROXY protocol header exceeds maximum length"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported PROXY v2 version: {v}"),
            Self::UnsupportedCommand(c) => write!(f, "unsupported PROXY v2 command: {c}"),
            Self::UnsupportedFamily(fam) => write!(f, "unsupported PROXY v2 family/proto: 0x{fam:02x}"),
            Self::InvalidLineEnding => write!(f, "invalid PROXY v1 line ending (expected CRLF)"),
            Self::MalformedHeader(msg) => write!(f, "malformed PROXY header: {msg}"),
            Self::MalformedAddress(msg) => write!(f, "malformed PROXY address: {msg}"),
            Self::MalformedPort => write!(f, "malformed PROXY port"),
            Self::InvalidAddressLength { expected, actual } => {
                write!(
                    f,
                    "invalid PROXY v2 address payload length: expected at least {expected}, got {actual}"
                )
            }
        }
    }
}

impl Error for ProxyError {}

/// Attempt to parse a HAProxy PROXY Protocol v1 or v2 header from the start of `buf`.
///
/// # Errors
/// Returns a [`ProxyError`] if the prefix does not match v1/v2, exceeds protocol bounds,
/// or contains malformed fields.
pub fn parse_proxy_header(buf: &[u8]) -> Result<ProxyParseResult, ProxyError> {
    if buf.is_empty() {
        return Ok(ProxyParseResult::Incomplete { min_needed: 1 });
    }

    if buf[0] == b'P' {
        let prefix_len = buf.len().min(PROXY_V1_PREFIX.len());
        if buf[..prefix_len] != PROXY_V1_PREFIX[..prefix_len] {
            return Err(ProxyError::InvalidSignature);
        }
        if buf.len() < PROXY_V1_PREFIX.len() {
            return Ok(ProxyParseResult::Incomplete {
                min_needed: PROXY_V1_PREFIX.len(),
            });
        }
        return parse_proxy_v1(buf);
    }

    if buf[0] == b'\r' {
        let sig_len = buf.len().min(PROXY_V2_SIGNATURE.len());
        if buf[..sig_len] != PROXY_V2_SIGNATURE[..sig_len] {
            return Err(ProxyError::InvalidSignature);
        }
        if buf.len() < PROXY_V2_MIN_HEADER_LEN {
            return Ok(ProxyParseResult::Incomplete {
                min_needed: PROXY_V2_MIN_HEADER_LEN,
            });
        }
        return parse_proxy_v2(buf);
    }

    Err(ProxyError::InvalidSignature)
}

fn parse_proxy_v1(buf: &[u8]) -> Result<ProxyParseResult, ProxyError> {
    let scan_len = buf.len().min(PROXY_V1_MAX_LEN);
    let mut lf_pos = None;
    for (idx, &b) in buf[..scan_len].iter().enumerate() {
        if b == b'\n' {
            lf_pos = Some(idx);
            break;
        }
    }

    let Some(lf_idx) = lf_pos else {
        if buf.len() >= PROXY_V1_MAX_LEN {
            return Err(ProxyError::HeaderTooLong);
        }
        return Ok(ProxyParseResult::Incomplete {
            min_needed: buf.len() + 1,
        });
    };

    if lf_idx == 0 || buf[lf_idx - 1] != b'\r' {
        return Err(ProxyError::InvalidLineEnding);
    }

    let line = &buf[..lf_idx - 1];
    if line.iter().any(|&b| b == b'\r' || b == 0) {
        return Err(ProxyError::MalformedHeader("unexpected control byte"));
    }
    let line_str = std::str::from_utf8(line)
        .map_err(|_| ProxyError::MalformedHeader("non-UTF-8 header line"))?;
    let rest = line_str
        .strip_prefix("PROXY ")
        .ok_or(ProxyError::InvalidSignature)?;

    let consumed = lf_idx + 1;
    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return Ok(ProxyParseResult::Complete {
            header: ProxyHeader {
                version: ProxyVersion::V1,
                command: ProxyCommand::Local,
                src_addr: None,
                dst_addr: None,
            },
            consumed,
        });
    }

    let mut parts = rest.split(' ');
    let proto = parts
        .next()
        .ok_or(ProxyError::MalformedHeader("missing protocol"))?;
    let src_ip_s = parts
        .next()
        .ok_or(ProxyError::MalformedHeader("missing source IP"))?;
    let dst_ip_s = parts
        .next()
        .ok_or(ProxyError::MalformedHeader("missing destination IP"))?;
    let src_port_s = parts
        .next()
        .ok_or(ProxyError::MalformedHeader("missing source port"))?;
    let dst_port_s = parts
        .next()
        .ok_or(ProxyError::MalformedHeader("missing destination port"))?;
    if parts.next().is_some() {
        return Err(ProxyError::MalformedHeader("unexpected trailing tokens"));
    }

    let src_port = parse_strict_port(src_port_s)?;
    let dst_port = parse_strict_port(dst_port_s)?;

    let (src_ip, dst_ip) = match proto {
        "TCP4" => {
            let src = src_ip_s
                .parse::<Ipv4Addr>()
                .map_err(|_| ProxyError::MalformedAddress("invalid IPv4 source address"))?;
            let dst = dst_ip_s
                .parse::<Ipv4Addr>()
                .map_err(|_| ProxyError::MalformedAddress("invalid IPv4 destination address"))?;
            (IpAddr::V4(src), IpAddr::V4(dst))
        }
        "TCP6" => {
            let src = src_ip_s
                .parse::<Ipv6Addr>()
                .map_err(|_| ProxyError::MalformedAddress("invalid IPv6 source address"))?;
            let dst = dst_ip_s
                .parse::<Ipv6Addr>()
                .map_err(|_| ProxyError::MalformedAddress("invalid IPv6 destination address"))?;
            (IpAddr::V6(src), IpAddr::V6(dst))
        }
        _ => return Err(ProxyError::MalformedHeader("unsupported v1 protocol")),
    };

    Ok(ProxyParseResult::Complete {
        header: ProxyHeader {
            version: ProxyVersion::V1,
            command: ProxyCommand::Proxy,
            src_addr: Some(SocketAddr::new(src_ip, src_port)),
            dst_addr: Some(SocketAddr::new(dst_ip, dst_port)),
        },
        consumed,
    })
}

fn parse_strict_port(s: &str) -> Result<u16, ProxyError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::MalformedPort);
    }
    s.parse::<u16>().map_err(|_| ProxyError::MalformedPort)
}

fn parse_proxy_v2(buf: &[u8]) -> Result<ProxyParseResult, ProxyError> {
    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    if version != 0x2 {
        return Err(ProxyError::UnsupportedVersion(version));
    }

    let command = match ver_cmd & 0x0f {
        0x0 => ProxyCommand::Local,
        0x1 => ProxyCommand::Proxy,
        other => return Err(ProxyError::UnsupportedCommand(other)),
    };

    let fam_proto = buf[13];
    let payload_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let total_len = PROXY_V2_MIN_HEADER_LEN + payload_len;
    if total_len > MAX_PROXY_V2_HEADER_LEN {
        return Err(ProxyError::HeaderTooLong);
    }
    if buf.len() < total_len {
        return Ok(ProxyParseResult::Incomplete {
            min_needed: total_len,
        });
    }

    if command == ProxyCommand::Local {
        return Ok(ProxyParseResult::Complete {
            header: ProxyHeader {
                version: ProxyVersion::V2,
                command,
                src_addr: None,
                dst_addr: None,
            },
            consumed: total_len,
        });
    }

    let payload = &buf[PROXY_V2_MIN_HEADER_LEN..total_len];
    let (src_addr, dst_addr) = match fam_proto {
        // AF_UNSPEC: no address block; skip any trailing TLVs cleanly.
        0x00 => (None, None),
        // AF_INET STREAM (0x11) / DGRAM (0x12): 4+4+2+2 = 12 bytes + optional TLVs.
        0x11 | 0x12 => {
            if payload.len() < 12 {
                return Err(ProxyError::InvalidAddressLength {
                    expected: 12,
                    actual: payload.len(),
                });
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
            (
                Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
            )
        }
        // AF_INET6 STREAM (0x21) / DGRAM (0x22): 16+16+2+2 = 36 bytes + optional TLVs.
        0x21 | 0x22 => {
            if payload.len() < 36 {
                return Err(ProxyError::InvalidAddressLength {
                    expected: 36,
                    actual: payload.len(),
                });
            }
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&payload[..16]);
            dst_octets.copy_from_slice(&payload[16..32]);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
            (
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(src_octets)),
                    src_port,
                )),
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(dst_octets)),
                    dst_port,
                )),
            )
        }
        // AF_UNIX STREAM (0x31) / DGRAM (0x32): 108+108 = 216 bytes + optional TLVs.
        0x31 | 0x32 => {
            if payload.len() < 216 {
                return Err(ProxyError::InvalidAddressLength {
                    expected: 216,
                    actual: payload.len(),
                });
            }
            (None, None)
        }
        other => return Err(ProxyError::UnsupportedFamily(other)),
    };

    Ok(ProxyParseResult::Complete {
        header: ProxyHeader {
            version: ProxyVersion::V2,
            command,
            src_addr,
            dst_addr,
        },
        consumed: total_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_v2_header(ver_cmd: u8, fam_proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROXY_V2_MIN_HEADER_LEN + payload.len());
        out.extend_from_slice(PROXY_V2_SIGNATURE);
        out.push(ver_cmd);
        out.push(fam_proto);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parses_v1_tcp4_tcp6_and_unknown() {
        let raw_v4 = b"PROXY TCP4 203.0.113.10 198.51.100.1 54321 2222\r\nSSH-2.0-test\r\n";
        let res = parse_proxy_header(raw_v4).unwrap();
        let ProxyParseResult::Complete { header, consumed } = res else {
            panic!("expected complete v1 TCP4 header");
        };
        assert_eq!(header.version, ProxyVersion::V1);
        assert_eq!(header.command, ProxyCommand::Proxy);
        assert_eq!(
            header.src_addr,
            Some("203.0.113.10:54321".parse().unwrap())
        );
        assert_eq!(
            header.dst_addr,
            Some("198.51.100.1:2222".parse().unwrap())
        );
        assert_eq!(&raw_v4[consumed..], b"SSH-2.0-test\r\n");
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            header.effective_client_ip(loopback),
            "203.0.113.10".parse::<IpAddr>().unwrap()
        );

        let raw_v6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 40000 2121\r\n";
        let ProxyParseResult::Complete { header, consumed } =
            parse_proxy_header(raw_v6).unwrap()
        else {
            panic!("expected complete v1 TCP6 header");
        };
        assert_eq!(consumed, raw_v6.len());
        assert_eq!(
            header.src_addr,
            Some("[2001:db8::1]:40000".parse().unwrap())
        );

        for raw_unknown in [
            b"PROXY UNKNOWN\r\n".as_slice(),
            b"PROXY UNKNOWN ffff::1 ffff::2 1234 5678\r\n".as_slice(),
        ] {
            let ProxyParseResult::Complete { header, consumed } =
                parse_proxy_header(raw_unknown).unwrap()
            else {
                panic!("expected complete v1 UNKNOWN header");
            };
            assert_eq!(consumed, raw_unknown.len());
            assert_eq!(header.command, ProxyCommand::Local);
            assert_eq!(header.effective_client_ip(loopback), loopback);
        }
    }

    #[test]
    fn parses_v2_ipv4_ipv6_local_unix_and_tlvs() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // IPv4 + 4-byte trailing TLV (type 0x20, len 1, val 0x00)
        let mut p4 = Vec::new();
        p4.extend_from_slice(&[203, 0, 113, 42]);
        p4.extend_from_slice(&[198, 51, 100, 7]);
        p4.extend_from_slice(&51234u16.to_be_bytes());
        p4.extend_from_slice(&2222u16.to_be_bytes());
        p4.extend_from_slice(&[0x20, 0x00, 0x01, 0x00]);
        let mut buf4 = build_v2_header(0x21, 0x11, &p4);
        buf4.extend_from_slice(b"SSH-2.0");
        let ProxyParseResult::Complete { header, consumed } = parse_proxy_header(&buf4).unwrap()
        else {
            panic!("expected complete v2 IPv4");
        };
        assert_eq!(header.version, ProxyVersion::V2);
        assert_eq!(header.command, ProxyCommand::Proxy);
        assert_eq!(
            header.src_addr,
            Some("203.0.113.42:51234".parse().unwrap())
        );
        assert_eq!(
            header.dst_addr,
            Some("198.51.100.7:2222".parse().unwrap())
        );
        assert_eq!(&buf4[consumed..], b"SSH-2.0");

        // IPv6 + trailing TLV
        let src6: Ipv6Addr = "2001:db8::cafe".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::babe".parse().unwrap();
        let mut p6 = Vec::new();
        p6.extend_from_slice(&src6.octets());
        p6.extend_from_slice(&dst6.octets());
        p6.extend_from_slice(&60000u16.to_be_bytes());
        p6.extend_from_slice(&2121u16.to_be_bytes());
        p6.extend_from_slice(&[0x03, 0x00, 0x02, b'o', b'k']);
        let buf6 = build_v2_header(0x21, 0x21, &p6);
        let ProxyParseResult::Complete { header, consumed } = parse_proxy_header(&buf6).unwrap()
        else {
            panic!("expected complete v2 IPv6");
        };
        assert_eq!(consumed, buf6.len());
        assert_eq!(
            header.effective_client_ip(loopback),
            IpAddr::V6(src6)
        );

        // LOCAL command falls back to raw peer
        let buf_local = build_v2_header(0x20, 0x00, &[]);
        let ProxyParseResult::Complete { header, .. } = parse_proxy_header(&buf_local).unwrap()
        else {
            panic!("expected complete v2 LOCAL");
        };
        assert_eq!(header.command, ProxyCommand::Local);
        assert_eq!(header.effective_client_ip(loopback), loopback);

        // UNIX socket family parses cleanly and falls back to raw peer
        let buf_unix = build_v2_header(0x21, 0x31, &vec![0u8; 216]);
        let ProxyParseResult::Complete { header, .. } = parse_proxy_header(&buf_unix).unwrap()
        else {
            panic!("expected complete v2 UNIX");
        };
        assert_eq!(header.effective_client_ip(loopback), loopback);
    }

    #[test]
    fn supports_incremental_partial_feeds() {
        let v1 = b"PROXY TCP4 203.0.113.1 198.51.100.2 1234 22\r\n";
        for split in 0..v1.len() {
            assert!(
                matches!(
                    parse_proxy_header(&v1[..split]).unwrap(),
                    ProxyParseResult::Incomplete { .. }
                ),
                "expected Incomplete at split={split}"
            );
        }
        assert!(matches!(
            parse_proxy_header(v1).unwrap(),
            ProxyParseResult::Complete { consumed, .. } if consumed == v1.len()
        ));

        let mut p4 = Vec::new();
        p4.extend_from_slice(&[203, 0, 113, 9, 198, 51, 100, 9, 0x04, 0xd2, 0x08, 0xae]);
        let v2 = build_v2_header(0x21, 0x11, &p4);
        for split in 0..v2.len() {
            assert!(
                matches!(
                    parse_proxy_header(&v2[..split]).unwrap(),
                    ProxyParseResult::Incomplete { .. }
                ),
                "expected Incomplete at v2 split={split}"
            );
        }
        assert!(matches!(
            parse_proxy_header(&v2).unwrap(),
            ProxyParseResult::Complete { consumed, .. } if consumed == v2.len()
        ));
    }

    #[test]
    fn rejects_malformed_family_mismatch_oversized_and_raw_banners() {
        // Non-PROXY raw SSH and FTP banners
        assert_eq!(
            parse_proxy_header(b"SSH-2.0-OpenSSH_9.9\r\n"),
            Err(ProxyError::InvalidSignature)
        );
        assert_eq!(
            parse_proxy_header(b"USER alice\r\n"),
            Err(ProxyError::InvalidSignature)
        );
        assert_eq!(
            parse_proxy_header(b"PASS secret\r\n"),
            Err(ProxyError::InvalidSignature)
        );

        // Bare LF without CRLF
        assert_eq!(
            parse_proxy_header(b"PROXY TCP4 203.0.113.1 198.51.100.1 1 2\n"),
            Err(ProxyError::InvalidLineEnding)
        );

        // Family mismatch
        assert!(matches!(
            parse_proxy_header(b"PROXY TCP4 2001:db8::1 2001:db8::2 1 2\r\n"),
            Err(ProxyError::MalformedAddress(_))
        ));
        assert!(matches!(
            parse_proxy_header(b"PROXY TCP6 203.0.113.1 198.51.100.1 1 2\r\n"),
            Err(ProxyError::MalformedAddress(_))
        ));

        // Bad ports
        assert_eq!(
            parse_proxy_header(b"PROXY TCP4 203.0.113.1 198.51.100.1 70000 22\r\n"),
            Err(ProxyError::MalformedPort)
        );
        assert_eq!(
            parse_proxy_header(b"PROXY TCP4 203.0.113.1 198.51.100.1 +22 22\r\n"),
            Err(ProxyError::MalformedPort)
        );
        assert_eq!(
            parse_proxy_header(b"PROXY TCP4 203.0.113.1 198.51.100.1 22x 22\r\n"),
            Err(ProxyError::MalformedPort)
        );

        // Oversized v1 line (> 107 bytes without CRLF)
        let mut long_v1 = b"PROXY TCP4 ".to_vec();
        long_v1.resize(PROXY_V1_MAX_LEN, b'1');
        assert_eq!(parse_proxy_header(&long_v1), Err(ProxyError::HeaderTooLong));

        // v2 unsupported version / command / family / truncated addr / oversized
        assert_eq!(
            parse_proxy_header(&build_v2_header(0x31, 0x11, &[0u8; 12])),
            Err(ProxyError::UnsupportedVersion(3))
        );
        assert_eq!(
            parse_proxy_header(&build_v2_header(0x22, 0x11, &[0u8; 12])),
            Err(ProxyError::UnsupportedCommand(2))
        );
        assert_eq!(
            parse_proxy_header(&build_v2_header(0x21, 0x99, &[0u8; 12])),
            Err(ProxyError::UnsupportedFamily(0x99))
        );
        assert_eq!(
            parse_proxy_header(&build_v2_header(0x21, 0x11, &[0u8; 4])),
            Err(ProxyError::InvalidAddressLength {
                expected: 12,
                actual: 4
            })
        );

        let mut oversized_v2 = PROXY_V2_SIGNATURE.to_vec();
        oversized_v2.push(0x21);
        oversized_v2.push(0x11);
        oversized_v2.extend_from_slice(&(MAX_PROXY_V2_HEADER_LEN as u16).to_be_bytes());
        assert_eq!(
            parse_proxy_header(&oversized_v2),
            Err(ProxyError::HeaderTooLong)
        );
    }
}
