//! Clean-room RFC 959 / 2228 / 2428 / 2640 / 3659 / 4217 FTP/FTPS command parser & reply encoder.
//! Strictly enforces `MAX_CONTROL_LINE_LEN` (4096 B) and rejects embedded CR/LF injection.

#![forbid(unsafe_code)]

use std::fs::Metadata;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::UNIX_EPOCH;

use dinkyftp_sec::hash::HashAlgorithm;

/// Maximum accepted FTP control-channel command line length (prevents memory exhaustion).
pub const MAX_CONTROL_LINE_LEN: usize = 4096;

/// Default FTPS implicit TLS port (RFC 4217 legacy).
pub const DEFAULT_IMPLICIT_FTPS_PORT: u16 = 990;
/// Default Explicit FTPS (`AUTH TLS`) control port.
pub const DEFAULT_EXPLICIT_FTPS_PORT: u16 = 21;

/// Parsed FTP/FTPS client command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FtpCommand {
    User(String),
    Pass(String),
    Auth(String),
    Pbsz(u32),
    Prot(String),
    Ccc,
    Feat,
    Syst,
    Opts(String),
    Noop,
    Quit,
    Rein,
    Type(String),
    Mode(String),
    Stru(String),
    Pwd,
    Cwd(String),
    Cdup,
    Pasv,
    Epsv(Option<String>),
    Port(SocketAddr),
    Eprt(SocketAddr),
    List(Option<String>),
    Nlst(Option<String>),
    Mlsd(Option<String>),
    Mlst(Option<String>),
    Size(String),
    Mdtm(String),
    Rest(u64),
    Retr(String),
    Stor(String),
    Dele(String),
    Mkd(String),
    Rmd(String),
    Rnfr(String),
    Rnto(String),
    Hash(String),
    XHash(HashAlgorithm, String),
    Unknown(String),
}

/// Error returned on malformed or hostile FTP control lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    LineTooLong,
    EmptyLine,
    InvalidSyntax(&'static str),
}

/// Parse a single FTP control-channel line (with or without trailing `\r\n`).
///
/// # Errors
/// Returns `ParseError` if the line exceeds `MAX_CONTROL_LINE_LEN`, contains embedded CR/LF/NUL,
/// or has invalid structured arguments (`PORT`, `EPRT`, `PBSZ`, `REST`).
pub fn parse_command_line(raw: &str) -> Result<FtpCommand, ParseError> {
    if raw.len() > MAX_CONTROL_LINE_LEN {
        return Err(ParseError::LineTooLong);
    }
    let line = raw.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return Err(ParseError::EmptyLine);
    }
    // Reject embedded CR/LF/NUL (prevents FTP command-injection / response-splitting attacks).
    if line.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(ParseError::InvalidSyntax("control characters rejected"));
    }

    let (verb_raw, arg_opt) = match line.find(' ') {
        Some(idx) => (&line[..idx], Some(line[idx + 1..].to_owned())),
        None => (line, None),
    };
    let verb = verb_raw.to_ascii_uppercase();
    let req_arg = || {
        arg_opt
            .clone()
            .ok_or(ParseError::InvalidSyntax("missing argument"))
    };

    match verb.as_str() {
        "USER" => Ok(FtpCommand::User(req_arg()?)),
        "PASS" => Ok(FtpCommand::Pass(arg_opt.unwrap_or_default())),
        "AUTH" => Ok(FtpCommand::Auth(req_arg()?.to_ascii_uppercase())),
        "PBSZ" => {
            let n = req_arg()?
                .trim()
                .parse::<u32>()
                .map_err(|_| ParseError::InvalidSyntax("invalid PBSZ value"))?;
            Ok(FtpCommand::Pbsz(n))
        }
        "PROT" => Ok(FtpCommand::Prot(req_arg()?.trim().to_ascii_uppercase())),
        "CCC" => Ok(FtpCommand::Ccc),
        "FEAT" => Ok(FtpCommand::Feat),
        "SYST" => Ok(FtpCommand::Syst),
        "OPTS" => Ok(FtpCommand::Opts(req_arg()?)),
        "NOOP" => Ok(FtpCommand::Noop),
        "QUIT" => Ok(FtpCommand::Quit),
        "REIN" => Ok(FtpCommand::Rein),
        "TYPE" => Ok(FtpCommand::Type(req_arg()?.trim().to_ascii_uppercase())),
        "MODE" => Ok(FtpCommand::Mode(req_arg()?.trim().to_ascii_uppercase())),
        "STRU" => Ok(FtpCommand::Stru(req_arg()?.trim().to_ascii_uppercase())),
        "PWD" | "XPWD" => Ok(FtpCommand::Pwd),
        "CWD" | "XCWD" => Ok(FtpCommand::Cwd(req_arg()?)),
        "CDUP" | "XCUP" => Ok(FtpCommand::Cdup),
        "PASV" => Ok(FtpCommand::Pasv),
        "EPSV" => Ok(FtpCommand::Epsv(arg_opt)),
        "PORT" => Ok(FtpCommand::Port(parse_port_arg(&req_arg()?)?)),
        "EPRT" => Ok(FtpCommand::Eprt(parse_eprt_arg(&req_arg()?)?)),
        "LIST" => Ok(FtpCommand::List(arg_opt)),
        "NLST" => Ok(FtpCommand::Nlst(arg_opt)),
        "MLSD" => Ok(FtpCommand::Mlsd(arg_opt)),
        "MLST" => Ok(FtpCommand::Mlst(arg_opt)),
        "SIZE" => Ok(FtpCommand::Size(req_arg()?)),
        "MDTM" => Ok(FtpCommand::Mdtm(req_arg()?)),
        "REST" => {
            let n = req_arg()?
                .trim()
                .parse::<u64>()
                .map_err(|_| ParseError::InvalidSyntax("invalid REST offset"))?;
            Ok(FtpCommand::Rest(n))
        }
        "RETR" => Ok(FtpCommand::Retr(req_arg()?)),
        "STOR" => Ok(FtpCommand::Stor(req_arg()?)),
        "DELE" => Ok(FtpCommand::Dele(req_arg()?)),
        "MKD" | "XMKD" => Ok(FtpCommand::Mkd(req_arg()?)),
        "RMD" | "XRMD" => Ok(FtpCommand::Rmd(req_arg()?)),
        "RNFR" => Ok(FtpCommand::Rnfr(req_arg()?)),
        "RNTO" => Ok(FtpCommand::Rnto(req_arg()?)),
        "HASH" => Ok(FtpCommand::Hash(req_arg()?)),
        "XSHA256" => Ok(FtpCommand::XHash(HashAlgorithm::Sha256, req_arg()?)),
        "XSHA512" => Ok(FtpCommand::XHash(HashAlgorithm::Sha512, req_arg()?)),
        "XBLAKE3" => Ok(FtpCommand::XHash(HashAlgorithm::Blake3, req_arg()?)),
        "XSHA1" => Ok(FtpCommand::XHash(HashAlgorithm::Sha1, req_arg()?)),
        "XMD5" => Ok(FtpCommand::XHash(HashAlgorithm::Md5, req_arg()?)),
        _ => Ok(FtpCommand::Unknown(verb)),
    }
}

/// Parse RFC 959 `PORT h1,h2,h3,h4,p1,p2`.
fn parse_port_arg(arg: &str) -> Result<SocketAddr, ParseError> {
    let parts: Vec<&str> = arg.trim().split(',').collect();
    if parts.len() != 6 {
        return Err(ParseError::InvalidSyntax(
            "PORT requires 6 comma-separated octets",
        ));
    }
    let mut nums = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        nums[i] = p
            .parse::<u8>()
            .map_err(|_| ParseError::InvalidSyntax("invalid PORT octet"))?;
    }
    let ip = IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]));
    let port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);
    if port == 0 {
        return Err(ParseError::InvalidSyntax("PORT 0 rejected"));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Parse RFC 2428 `EPRT |proto|addr|port|` (supports IPv4 `1` and IPv6 `2`).
fn parse_eprt_arg(arg: &str) -> Result<SocketAddr, ParseError> {
    let trimmed = arg.trim();
    let delim = trimmed
        .chars()
        .next()
        .ok_or(ParseError::InvalidSyntax("empty EPRT"))?;
    if !delim.is_ascii() || !(33..=126).contains(&(delim as u8)) {
        return Err(ParseError::InvalidSyntax("invalid EPRT delimiter"));
    }
    let parts: Vec<&str> = trimmed.split(delim).collect();
    // Expected: ["", proto, addr, port, ""]
    if parts.len() != 5 || !parts[0].is_empty() || !parts[4].is_empty() {
        return Err(ParseError::InvalidSyntax("malformed EPRT syntax"));
    }
    let ip: IpAddr = parts[2]
        .parse()
        .map_err(|_| ParseError::InvalidSyntax("invalid EPRT address"))?;
    match (parts[1], ip) {
        ("1", IpAddr::V4(_)) | ("2", IpAddr::V6(_)) => {}
        _ => return Err(ParseError::InvalidSyntax("EPRT protocol/address mismatch")),
    }
    let port = parts[3]
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidSyntax("invalid EPRT port"))?;
    if port == 0 {
        return Err(ParseError::InvalidSyntax("EPRT port 0 rejected"));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Structured FTP response (single-line or RFC 959 multi-line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpReply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl FtpReply {
    #[must_use]
    pub fn single(code: u16, msg: impl Into<String>) -> Self {
        let sanitized = msg.into().replace(['\r', '\n'], " ");
        Self {
            code,
            lines: vec![sanitized],
        }
    }

    #[must_use]
    pub fn multiline(code: u16, lines: Vec<String>) -> Self {
        let sanitized = lines
            .into_iter()
            .map(|l| l.replace(['\r', '\n'], " "))
            .collect();
        Self {
            code,
            lines: sanitized,
        }
    }

    /// Encode to RFC 959 wire format (`\r\n`-terminated).
    #[must_use]
    pub fn to_wire(&self) -> String {
        if self.lines.len() <= 1 {
            let msg = self.lines.first().map(String::as_str).unwrap_or("OK");
            return format!("{} {}\r\n", self.code, msg);
        }
        let mut out = String::new();
        let last = self.lines.len() - 1;
        for (i, line) in self.lines.iter().enumerate() {
            if i == 0 {
                out.push_str(&format!("{}-{}\r\n", self.code, line));
            } else if i == last {
                out.push_str(&format!("{} {}\r\n", self.code, line));
            } else {
                out.push_str(&format!(" {}\r\n", line));
            }
        }
        out
    }
}

/// Format RFC 959 `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2).`.
#[must_use]
pub fn format_pasv_reply(ip: Ipv4Addr, port: u16) -> FtpReply {
    let [a, b, c, d] = ip.octets();
    let p1 = port >> 8;
    let p2 = port & 0xff;
    FtpReply::single(
        227,
        format!("Entering Passive Mode ({a},{b},{c},{d},{p1},{p2})."),
    )
}

/// Format RFC 2428 `229 Entering Extended Passive Mode (|||port|).`.
#[must_use]
pub fn format_epsv_reply(port: u16) -> FtpReply {
    FtpReply::single(229, format!("Entering Extended Passive Mode (|||{port}|)."))
}

/// Format a filesystem entry in RFC 3659 `MLSD`/`MLST` machine-readable format.
#[must_use]
pub fn format_mlsx_entry(name: &str, meta: &Metadata) -> String {
    let kind = if meta.is_dir() { "dir" } else { "file" };
    let size = meta.len();
    let modify = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| format_utc_yyyymmddhhmmss(d.as_secs()))
        .unwrap_or_else(|| "19700101000000".to_owned());
    format!("type={kind};size={size};modify={modify}; {name}")
}

/// Convert Unix epoch seconds to RFC 3659 `YYYYMMDDHHMMSS` UTC (zero external date crate!).
#[must_use]
pub fn format_utc_yyyymmddhhmmss(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}")
}
