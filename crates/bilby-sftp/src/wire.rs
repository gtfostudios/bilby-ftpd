//! Clean-room SFTP v3 (`draft-ietf-secsh-filexfer-02`) binary wire codec.
//! Strictly enforces `MAX_PACKET_LEN` (256 KiB) and bounds-checked decoding with zero `unsafe`.

#![forbid(unsafe_code)]

use std::fmt;

/// SFTP wire protocol version implemented by default (`draft-ietf-secsh-filexfer-02`).
pub const SFTP_PROTOCOL_VERSION: u32 = 3;

/// Maximum SFTP packet payload length (512 KiB — accommodates 255 KiB pipelined `wcp --sftp`
/// and `wallaby-rd` chunks with full packet framing headroom while bounding memory).
pub const MAX_PACKET_LEN: usize = 512 * 1024;
/// Maximum single READ/WRITE chunk length advertised via `limits@openssh.com` (255 KiB).
pub const MAX_IO_LEN: u64 = 255 * 1024;
/// Maximum simultaneous open file/directory handles per session.
pub const MAX_OPEN_HANDLES: u64 = 64;

// Packet type constants (`draft-ietf-secsh-filexfer-02` §3)
pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;
pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;
pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// Open flags (`SSH_FXF_*`)
pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_APPEND: u32 = 0x0000_0004;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

// Attribute flags (`SSH_FILEXFER_ATTR_*`)
pub const ATTR_SIZE: u32 = 0x0000_0001;
pub const ATTR_UIDGID: u32 = 0x0000_0002;
pub const ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const ATTR_ACMODTIME: u32 = 0x0000_0008;

/// SFTP v3 status codes (`draft-ietf-secsh-filexfer-02` §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StatusCode {
    Ok = 0,
    Eof = 1,
    NoSuchFile = 2,
    PermissionDenied = 3,
    Failure = 4,
    BadMessage = 5,
    NoConnection = 6,
    ConnectionLost = 7,
    OpUnsupported = 8,
}

impl StatusCode {
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            _ => Self::Failure,
        }
    }
}

/// Wire codec error (strictly bounded against truncated or oversized hostile frames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    PacketTooLarge(usize),
    Truncated,
    InvalidUtf8,
    UnsupportedPacketType(u8),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooLarge(n) => write!(f, "SFTP packet length {n} exceeds {MAX_PACKET_LEN}"),
            Self::Truncated => write!(f, "truncated SFTP packet"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in SFTP string"),
            Self::UnsupportedPacketType(t) => write!(f, "unsupported SFTP packet type {t}"),
        }
    }
}

impl std::error::Error for WireError {}

/// SFTP v3 file attributes (`ATTRS`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileAttrs {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    pub permissions: Option<u32>,
    pub atime_mtime: Option<(u32, u32)>,
}

/// Directory/realpath entry (`NAME` item).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    pub filename: String,
    pub longname: String,
    pub attrs: FileAttrs,
}

/// Decoded client → server SFTP v3 request packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpRequest {
    Init {
        version: u32,
    },
    Open {
        id: u32,
        filename: String,
        pflags: u32,
        attrs: FileAttrs,
    },
    Close {
        id: u32,
        handle: Vec<u8>,
    },
    Read {
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        len: u32,
    },
    Write {
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        data: Vec<u8>,
    },
    Lstat {
        id: u32,
        path: String,
    },
    Fstat {
        id: u32,
        handle: Vec<u8>,
    },
    OpenDir {
        id: u32,
        path: String,
    },
    ReadDir {
        id: u32,
        handle: Vec<u8>,
    },
    Remove {
        id: u32,
        filename: String,
    },
    Mkdir {
        id: u32,
        path: String,
        attrs: FileAttrs,
    },
    Rmdir {
        id: u32,
        path: String,
    },
    RealPath {
        id: u32,
        path: String,
    },
    Stat {
        id: u32,
        path: String,
    },
    Rename {
        id: u32,
        old_path: String,
        new_path: String,
    },
    Extended {
        id: u32,
        request: String,
        payload: Vec<u8>,
    },
}

/// Server → client SFTP v3 response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpResponse {
    Version {
        version: u32,
        extensions: Vec<(String, String)>,
    },
    Status {
        id: u32,
        code: StatusCode,
        message: String,
    },
    Handle {
        id: u32,
        handle: Vec<u8>,
    },
    Data {
        id: u32,
        data: Vec<u8>,
    },
    Name {
        id: u32,
        entries: Vec<NameEntry>,
    },
    Attrs {
        id: u32,
        attrs: FileAttrs,
    },
    ExtendedReply {
        id: u32,
        payload: Vec<u8>,
    },
}

// =========================================================================
// BOUNDS-CHECKED READER / WRITER HELPERS
// =========================================================================

pub struct PacketReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        let b = *self.buf.get(self.pos).ok_or(WireError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        let slice = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or(WireError::Truncated)?;
        self.pos += 4;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        let slice = self
            .buf
            .get(self.pos..self.pos + 8)
            .ok_or(WireError::Truncated)?;
        self.pos += 8;
        Ok(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>, WireError> {
        let len = self.read_u32()? as usize;
        if len > MAX_PACKET_LEN {
            return Err(WireError::PacketTooLarge(len));
        }
        let slice = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or(WireError::Truncated)?;
        self.pos += len;
        Ok(slice.to_vec())
    }

    pub fn read_string(&mut self) -> Result<String, WireError> {
        let raw = self.read_bytes()?;
        String::from_utf8(raw).map_err(|_| WireError::InvalidUtf8)
    }

    pub fn read_attrs(&mut self) -> Result<FileAttrs, WireError> {
        let flags = self.read_u32()?;
        let size = if flags & ATTR_SIZE != 0 {
            Some(self.read_u64()?)
        } else {
            None
        };
        let uid_gid = if flags & ATTR_UIDGID != 0 {
            Some((self.read_u32()?, self.read_u32()?))
        } else {
            None
        };
        let permissions = if flags & ATTR_PERMISSIONS != 0 {
            Some(self.read_u32()?)
        } else {
            None
        };
        let atime_mtime = if flags & ATTR_ACMODTIME != 0 {
            Some((self.read_u32()?, self.read_u32()?))
        } else {
            None
        };
        Ok(FileAttrs {
            size,
            uid_gid,
            permissions,
            atime_mtime,
        })
    }

    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

pub fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn write_bytes(out: &mut Vec<u8>, data: &[u8]) {
    write_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

pub fn write_string(out: &mut Vec<u8>, s: &str) {
    write_bytes(out, s.as_bytes());
}

pub fn write_attrs(out: &mut Vec<u8>, attrs: &FileAttrs) {
    let mut flags = 0u32;
    if attrs.size.is_some() {
        flags |= ATTR_SIZE;
    }
    if attrs.uid_gid.is_some() {
        flags |= ATTR_UIDGID;
    }
    if attrs.permissions.is_some() {
        flags |= ATTR_PERMISSIONS;
    }
    if attrs.atime_mtime.is_some() {
        flags |= ATTR_ACMODTIME;
    }
    write_u32(out, flags);
    if let Some(sz) = attrs.size {
        write_u64(out, sz);
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        write_u32(out, uid);
        write_u32(out, gid);
    }
    if let Some(perm) = attrs.permissions {
        write_u32(out, perm);
    }
    if let Some((atime, mtime)) = attrs.atime_mtime {
        write_u32(out, atime);
        write_u32(out, mtime);
    }
}

/// Decode a length-prefixed SFTP v3 request frame (`[u32 len][u8 type][payload...]`).
///
/// # Errors
/// Returns `WireError` if the frame exceeds `MAX_PACKET_LEN`, is truncated, or has invalid UTF-8.
pub fn decode_request_frame(frame: &[u8]) -> Result<SftpRequest, WireError> {
    let mut r = PacketReader::new(frame);
    let declared_len = r.read_u32()? as usize;
    if declared_len == 0 || declared_len > MAX_PACKET_LEN {
        return Err(WireError::PacketTooLarge(declared_len));
    }
    if r.remaining().len() < declared_len {
        return Err(WireError::Truncated);
    }
    let mut body = PacketReader::new(&r.remaining()[..declared_len]);
    let pkt_type = body.read_u8()?;

    match pkt_type {
        SSH_FXP_INIT => Ok(SftpRequest::Init {
            version: body.read_u32()?,
        }),
        SSH_FXP_OPEN => Ok(SftpRequest::Open {
            id: body.read_u32()?,
            filename: body.read_string()?,
            pflags: body.read_u32()?,
            attrs: body.read_attrs()?,
        }),
        SSH_FXP_CLOSE => Ok(SftpRequest::Close {
            id: body.read_u32()?,
            handle: body.read_bytes()?,
        }),
        SSH_FXP_READ => Ok(SftpRequest::Read {
            id: body.read_u32()?,
            handle: body.read_bytes()?,
            offset: body.read_u64()?,
            len: body.read_u32()?,
        }),
        SSH_FXP_WRITE => Ok(SftpRequest::Write {
            id: body.read_u32()?,
            handle: body.read_bytes()?,
            offset: body.read_u64()?,
            data: body.read_bytes()?,
        }),
        SSH_FXP_LSTAT => Ok(SftpRequest::Lstat {
            id: body.read_u32()?,
            path: body.read_string()?,
        }),
        SSH_FXP_FSTAT => Ok(SftpRequest::Fstat {
            id: body.read_u32()?,
            handle: body.read_bytes()?,
        }),
        SSH_FXP_OPENDIR => Ok(SftpRequest::OpenDir {
            id: body.read_u32()?,
            path: body.read_string()?,
        }),
        SSH_FXP_READDIR => Ok(SftpRequest::ReadDir {
            id: body.read_u32()?,
            handle: body.read_bytes()?,
        }),
        SSH_FXP_REMOVE => Ok(SftpRequest::Remove {
            id: body.read_u32()?,
            filename: body.read_string()?,
        }),
        SSH_FXP_MKDIR => Ok(SftpRequest::Mkdir {
            id: body.read_u32()?,
            path: body.read_string()?,
            attrs: body.read_attrs()?,
        }),
        SSH_FXP_RMDIR => Ok(SftpRequest::Rmdir {
            id: body.read_u32()?,
            path: body.read_string()?,
        }),
        SSH_FXP_REALPATH => Ok(SftpRequest::RealPath {
            id: body.read_u32()?,
            path: body.read_string()?,
        }),
        SSH_FXP_STAT => Ok(SftpRequest::Stat {
            id: body.read_u32()?,
            path: body.read_string()?,
        }),
        SSH_FXP_RENAME => Ok(SftpRequest::Rename {
            id: body.read_u32()?,
            old_path: body.read_string()?,
            new_path: body.read_string()?,
        }),
        SSH_FXP_EXTENDED => Ok(SftpRequest::Extended {
            id: body.read_u32()?,
            request: body.read_string()?,
            payload: body.remaining().to_vec(),
        }),
        other => Err(WireError::UnsupportedPacketType(other)),
    }
}

/// Encode a server → client `SftpResponse` into a caller-owned reusable buffer (`out.clear()`
/// first) to avoid per-packet heap allocations on the SFTP hot path.
pub fn encode_response_into(resp: &SftpResponse, out: &mut Vec<u8>) {
    out.clear();
    // Reserve 4-byte length prefix placeholder; backfilled after body is written.
    out.extend_from_slice(&[0u8; 4]);
    match resp {
        SftpResponse::Version {
            version,
            extensions,
        } => {
            out.push(SSH_FXP_VERSION);
            write_u32(out, *version);
            for (k, v) in extensions {
                write_string(out, k);
                write_string(out, v);
            }
        }
        SftpResponse::Status { id, code, message } => {
            out.push(SSH_FXP_STATUS);
            write_u32(out, *id);
            write_u32(out, *code as u32);
            write_string(out, message);
            write_string(out, "en");
        }
        SftpResponse::Handle { id, handle } => {
            out.push(SSH_FXP_HANDLE);
            write_u32(out, *id);
            write_bytes(out, handle);
        }
        SftpResponse::Data { id, data } => {
            out.push(SSH_FXP_DATA);
            write_u32(out, *id);
            write_bytes(out, data);
        }
        SftpResponse::Name { id, entries } => {
            out.push(SSH_FXP_NAME);
            write_u32(out, *id);
            write_u32(out, entries.len() as u32);
            for e in entries {
                write_string(out, &e.filename);
                write_string(out, &e.longname);
                write_attrs(out, &e.attrs);
            }
        }
        SftpResponse::Attrs { id, attrs } => {
            out.push(SSH_FXP_ATTRS);
            write_u32(out, *id);
            write_attrs(out, attrs);
        }
        SftpResponse::ExtendedReply { id, payload } => {
            out.push(SSH_FXP_EXTENDED_REPLY);
            write_u32(out, *id);
            out.extend_from_slice(payload);
        }
    }

    let body_len = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&body_len.to_be_bytes());
}

/// Encode a server → client `SftpResponse` into a fresh length-prefixed wire frame.
#[must_use]
pub fn encode_response_frame(resp: &SftpResponse) -> Vec<u8> {
    let mut frame = Vec::with_capacity(128);
    encode_response_into(resp, &mut frame);
    frame
}
