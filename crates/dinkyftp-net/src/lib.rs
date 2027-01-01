//! # `dinkyftp-net` — `#![forbid(unsafe_code)]` Networking, CIDR, SSRF, Rate-Limit & Socket-Tuning Primitives
//!
//! Trimmed, `#![forbid(unsafe_code)]` crate providing IPv4/IPv6 CIDR matching, SSRF bogon
//! classification, bounded-memory rate limiting, and kernel-aware TCP/UDP socket tuning.

#![forbid(unsafe_code)]

#[cfg(feature = "cidr")]
pub mod cidr;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "ratelimit")]
pub mod ratelimit;
#[cfg(feature = "ssrf")]
pub mod ssrf;
#[cfg(feature = "tune")]
pub mod tune;

#[cfg(feature = "cidr")]
pub use cidr::{escalation_subnet, normalize_ip, parse_ip, CidrSet, IpCidr};
#[cfg(feature = "proxy")]
pub use proxy::{
    parse_proxy_header, ProxyCommand, ProxyError, ProxyHeader, ProxyParseResult, ProxyVersion,
    MAX_PROXY_V2_HEADER_LEN, PROXY_V1_MAX_LEN, PROXY_V1_PREFIX, PROXY_V2_MIN_HEADER_LEN,
    PROXY_V2_SIGNATURE,
};
#[cfg(feature = "ratelimit")]
pub use ratelimit::{
    EvasiveConfig, EvasiveShield, GcraInfo, GcraLimiter, RateLimitDecision, SlidingWindowLimiter,
};
#[cfg(feature = "ssrf")]
pub use ssrf::{
    is_blocked_internal_host, is_loopback_ip, is_private_ip, is_private_or_loopback_str,
    is_private_or_reserved, validate_connect_addrs,
};
#[cfg(feature = "tune")]
pub use tune::{
    bind_tuned_listener, bind_tuned_udp_socket, configure_bulk_tcp_socket,
    configure_bulk_udp_socket, connect_tuned_tcp, probe_kernel_socket_limits, KernelBufferLimits,
    SocketRole,
};
