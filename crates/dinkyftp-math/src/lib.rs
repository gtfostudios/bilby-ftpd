//! # `dinkyftp-math` — `#![forbid(unsafe_code)]` Statistics & Linear-Time Pattern Matchers
//!
//! Trimmed, `#![forbid(unsafe_code)]` crate providing Welford/Chan `OnlineStats`, `NeumaierSum`,
//! `Ewma`, `Log2Histogram`, and linear-time ASCII/glob regex matchers.

#![forbid(unsafe_code)]

#[cfg(feature = "matchers")]
pub mod matchers;
#[cfg(feature = "stats")]
pub mod stats;

#[cfg(feature = "matchers")]
pub use matchers::{compile_ascii_regex, compile_glob_regex, glob_to_regex, AsciiLiteralSet};
#[cfg(feature = "stats")]
pub use stats::{
    median_f64, percentile_f64, percentile_u64, round2, Ewma, LatencySummary, Log2Histogram,
    OnlineStats,
};
