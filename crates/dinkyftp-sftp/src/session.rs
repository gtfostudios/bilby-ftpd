//! Stateful SFTP v3 (+ OpenSSH extensions) session engine backed by `dinkyftp-vfs::VirtualFs`.
//!
//! Security & reliability invariants:
//! - Hard cap of `MAX_OPEN_HANDLES` (64) per session (prevents handle-exhaustion DoS).
//! - Write handles stage into a hidden sibling temp file and atomically rename on `CLOSE`
//!   (auto-cleaned on Drop if the connection drops mid-upload).
//! - `REALPATH` returns strictly normalized virtual paths and never leaks host paths.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use dinkyftp_core::acl::Permissions;
use dinkyftp_vfs::{VfsError, VirtualFs};

use crate::wire::{
    write_u64, FileAttrs, NameEntry, PacketReader, SftpRequest, SftpResponse, StatusCode,
    MAX_IO_LEN, MAX_OPEN_HANDLES, MAX_PACKET_LEN, SFTP_PROTOCOL_VERSION, SSH_FXF_APPEND,
    SSH_FXF_CREAT, SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE,
};

/// Default batch size returned per `SSH_FXP_READDIR` call.
const READDIR_BATCH_SIZE: usize = 64;

/// Coalesced write buffer size (128 KiB) for staged SFTP uploads — cuts write() syscalls 4×.
const STAGED_WRITE_BUF_BYTES: usize = 128 * 1024;

enum OpenHandle {
    ReadFile {
        file: File,
        cursor_pos: u64,
    },
    StagedWrite {
        file: BufWriter<File>,
        cursor_pos: u64,
        temp_path: PathBuf,
        final_path: PathBuf,
        existed: bool,
        bytes_written: u64,
        committed: bool,
    },
    Directory {
        entries: Vec<NameEntry>,
        offset: usize,
    },
}

impl Drop for OpenHandle {
    fn drop(&mut self) {
        if let Self::StagedWrite {
            temp_path,
            committed,
            ..
        } = self
        {
            if !*committed {
                let _ = fs::remove_file(temp_path);
            }
        }
    }
}

/// Stateful per-connection SFTP v3 session.
pub struct SftpSession {
    vfs: VirtualFs,
    initialized: bool,
    next_handle_id: u64,
    handles: HashMap<Vec<u8>, OpenHandle>,
}

impl SftpSession {
    #[must_use]
    pub fn new(vfs: VirtualFs) -> Self {
        Self {
            vfs,
            initialized: false,
            next_handle_id: 1,
            handles: HashMap::new(),
        }
    }

    #[must_use]
    pub fn open_handle_count(&self) -> usize {
        self.handles.len()
    }

    /// Dispatch a single decoded SFTP v3 request and return the protocol response.
    pub fn handle_request(&mut self, req: SftpRequest) -> SftpResponse {
        match req {
            SftpRequest::Init { .. } => {
                self.initialized = true;
                SftpResponse::Version {
                    version: SFTP_PROTOCOL_VERSION,
                    extensions: vec![
                        ("posix-rename@openssh.com".to_owned(), "1".to_owned()),
                        ("hardlink@openssh.com".to_owned(), "1".to_owned()),
                        ("statvfs@openssh.com".to_owned(), "2".to_owned()),
                        ("fsync@openssh.com".to_owned(), "1".to_owned()),
                        ("limits@openssh.com".to_owned(), "1".to_owned()),
                        ("copy-data".to_owned(), "1".to_owned()),
                    ],
                }
            }
            SftpRequest::RealPath { id, path } => self.handle_realpath(id, &path),
            SftpRequest::Stat { id, path } | SftpRequest::Lstat { id, path } => {
                self.handle_stat(id, &path)
            }
            SftpRequest::Fstat { id, handle } => self.handle_fstat(id, &handle),
            SftpRequest::OpenDir { id, path } => self.handle_opendir(id, &path),
            SftpRequest::ReadDir { id, handle } => self.handle_readdir(id, &handle),
            SftpRequest::Open {
                id,
                filename,
                pflags,
                ..
            } => self.handle_open(id, &filename, pflags),
            SftpRequest::Read {
                id,
                handle,
                offset,
                len,
            } => self.handle_read(id, &handle, offset, len),
            SftpRequest::Write {
                id,
                handle,
                offset,
                data,
            } => self.handle_write(id, &handle, offset, &data),
            SftpRequest::Close { id, handle } => self.handle_close(id, &handle),
            SftpRequest::Remove { id, filename } => match self.vfs.remove_file(&filename) {
                Ok(()) => status_ok(id),
                Err(e) => vfs_err_to_status(id, e),
            },
            SftpRequest::Mkdir { id, path, .. } => match self.vfs.create_dir(&path) {
                Ok(_) => status_ok(id),
                Err(e) => vfs_err_to_status(id, e),
            },
            SftpRequest::Rmdir { id, path } => match self.vfs.remove_dir(&path) {
                Ok(()) => status_ok(id),
                Err(e) => vfs_err_to_status(id, e),
            },
            SftpRequest::Rename {
                id,
                old_path,
                new_path,
            } => match self.vfs.rename(&old_path, &new_path, false) {
                Ok(()) => status_ok(id),
                Err(e) => vfs_err_to_status(id, e),
            },
            SftpRequest::Extended {
                id,
                request,
                payload,
            } => self.handle_extended(id, &request, &payload),
        }
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> Result<Vec<u8>, StatusCode> {
        if self.handles.len() as u64 >= MAX_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        let id = self.next_handle_id;
        self.next_handle_id = self.next_handle_id.wrapping_add(1).max(1);
        let key = id.to_be_bytes().to_vec();
        self.handles.insert(key.clone(), handle);
        Ok(key)
    }

    fn handle_realpath(&self, id: u32, path: &str) -> SftpResponse {
        let query = if path.is_empty() || path == "." {
            "/"
        } else {
            path
        };
        match self.vfs.normalize_virtual_path(query) {
            Ok(norm) => SftpResponse::Name {
                id,
                entries: vec![NameEntry {
                    longname: norm.clone(),
                    filename: norm,
                    attrs: FileAttrs::default(),
                }],
            },
            Err(e) => vfs_err_to_status(id, e),
        }
    }

    fn handle_stat(&self, id: u32, path: &str) -> SftpResponse {
        match self.vfs.resolve_existing(path, Permissions::LIST) {
            Ok(phys) => match fs::metadata(phys) {
                Ok(meta) => SftpResponse::Attrs {
                    id,
                    attrs: metadata_to_attrs(&meta),
                },
                Err(e) => io_err_to_status(id, e),
            },
            Err(e) => vfs_err_to_status(id, e),
        }
    }

    fn handle_fstat(&self, id: u32, handle: &[u8]) -> SftpResponse {
        let Some(h) = self.handles.get(handle) else {
            return status_err(id, StatusCode::Failure, "invalid handle");
        };
        let meta_res = match h {
            OpenHandle::ReadFile { file, .. } => file.metadata(),
            OpenHandle::StagedWrite { file, .. } => file.get_ref().metadata(),
            OpenHandle::Directory { .. } => {
                return status_err(id, StatusCode::Failure, "handle is a directory");
            }
        };
        match meta_res {
            Ok(meta) => SftpResponse::Attrs {
                id,
                attrs: metadata_to_attrs(&meta),
            },
            Err(e) => io_err_to_status(id, e),
        }
    }

    fn handle_opendir(&mut self, id: u32, path: &str) -> SftpResponse {
        let phys = match self.vfs.resolve_existing(path, Permissions::LIST) {
            Ok(p) => p,
            Err(e) => return vfs_err_to_status(id, e),
        };
        let rd = match fs::read_dir(&phys) {
            Ok(r) => r,
            Err(e) => return io_err_to_status(id, e),
        };

        // Deduplicate & sort entries, merging any virtual folder mounts directly under `path`.
        let mut by_name: BTreeMap<String, NameEntry> = BTreeMap::new();
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            // Hide internal atomic staging temp files from directory listings.
            if name.starts_with(".dinkyftpd-stage.") {
                continue;
            }
            if let Ok(meta) = item.metadata() {
                let attrs = metadata_to_attrs(&meta);
                let longname = format_longname(&name, &meta);
                by_name.insert(
                    name.clone(),
                    NameEntry {
                        filename: name,
                        longname,
                        attrs,
                    },
                );
            }
        }
        for (mount_name, mount_root) in self.vfs.virtual_mount_children(path) {
            if let Ok(meta) = fs::metadata(&mount_root) {
                let attrs = metadata_to_attrs(&meta);
                let longname = format_longname(&mount_name, &meta);
                by_name.insert(
                    mount_name.clone(),
                    NameEntry {
                        filename: mount_name,
                        longname,
                        attrs,
                    },
                );
            }
        }

        let entries: Vec<NameEntry> = by_name.into_values().collect();
        match self.alloc_handle(OpenHandle::Directory { entries, offset: 0 }) {
            Ok(handle) => SftpResponse::Handle { id, handle },
            Err(code) => status_err(id, code, "too many open handles"),
        }
    }

    fn handle_readdir(&mut self, id: u32, handle: &[u8]) -> SftpResponse {
        let Some(OpenHandle::Directory { entries, offset }) = self.handles.get_mut(handle) else {
            return status_err(id, StatusCode::Failure, "invalid directory handle");
        };
        if *offset >= entries.len() {
            return status_err(id, StatusCode::Eof, "end of directory");
        }
        let end = (*offset + READDIR_BATCH_SIZE).min(entries.len());
        let batch = entries[*offset..end].to_vec();
        *offset = end;
        SftpResponse::Name { id, entries: batch }
    }

    fn handle_open(&mut self, id: u32, filename: &str, pflags: u32) -> SftpResponse {
        let wants_write =
            (pflags & (SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC | SSH_FXF_APPEND)) != 0;

        if !wants_write {
            // Read-only handle opened atomically via cap-std (Linux openat2 RESOLVE_BENEATH)
            if (pflags & SSH_FXF_READ) == 0 {
                return status_err(
                    id,
                    StatusCode::BadMessage,
                    "open flags must specify read or write",
                );
            }
            let file = match self.vfs.open_confined_read(filename) {
                Ok(f) => f,
                Err(e) => return vfs_err_to_status(id, e),
            };
            return match self.alloc_handle(OpenHandle::ReadFile {
                file,
                cursor_pos: 0,
            }) {
                Ok(handle) => SftpResponse::Handle { id, handle },
                Err(code) => status_err(id, code, "too many open handles"),
            };
        }

        // Write handle -> atomic staging temp file in same directory
        let (final_path, eff_perms) = match self.vfs.resolve_target(filename, Permissions::WRITE) {
            Ok(res) => res,
            Err(e) => return vfs_err_to_status(id, e),
        };
        let existed = final_path.exists();
        if existed && ((pflags & SSH_FXF_EXCL) != 0 || !eff_perms.contains(Permissions::OVERWRITE))
        {
            return status_err(
                id,
                StatusCode::PermissionDenied,
                "file exists and overwrite denied",
            );
        }
        if !existed && (pflags & SSH_FXF_CREAT) == 0 {
            return status_err(id, StatusCode::NoSuchFile, "file does not exist");
        }
        if let Err(e) = self.vfs.quota.check_add(0, u64::from(!existed)) {
            return vfs_err_to_status(id, e);
        }

        let parent = match final_path.parent() {
            Some(p) => p,
            None => return status_err(id, StatusCode::Failure, "invalid target parent"),
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_path = parent.join(format!(
            ".dinkyftpd-stage.{}.{}.{}",
            std::process::id(),
            self.next_handle_id,
            nanos
        ));

        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        let mut file = match opts.open(&temp_path) {
            Ok(f) => f,
            Err(e) => return io_err_to_status(id, e),
        };

        let mut initial_pos = 0u64;
        // Preserve existing contents on append or non-truncating overwrite.
        if existed && (pflags & SSH_FXF_TRUNC) == 0 {
            if let Ok(existing) = fs::read(&final_path) {
                if let Err(e) = file.write_all(&existing) {
                    let _ = fs::remove_file(&temp_path);
                    return io_err_to_status(id, e);
                }
                initial_pos = existing.len() as u64;
            }
        }

        match self.alloc_handle(OpenHandle::StagedWrite {
            file: BufWriter::with_capacity(STAGED_WRITE_BUF_BYTES, file),
            cursor_pos: initial_pos,
            temp_path,
            final_path,
            existed,
            bytes_written: 0,
            committed: false,
        }) {
            Ok(handle) => SftpResponse::Handle { id, handle },
            Err(code) => status_err(id, code, "too many open handles"),
        }
    }

    fn handle_read(&mut self, id: u32, handle: &[u8], offset: u64, len: u32) -> SftpResponse {
        let Some(OpenHandle::ReadFile { file, cursor_pos }) = self.handles.get_mut(handle) else {
            return status_err(id, StatusCode::Failure, "invalid read handle");
        };
        let cap = (len as usize).min(MAX_IO_LEN as usize);
        if *cursor_pos != offset {
            if let Err(e) = file.seek(SeekFrom::Start(offset)) {
                return io_err_to_status(id, e);
            }
            *cursor_pos = offset;
        }
        let mut buf = vec![0u8; cap];
        match file.read(&mut buf) {
            Ok(0) => status_err(id, StatusCode::Eof, "EOF"),
            Ok(n) => {
                *cursor_pos = cursor_pos.saturating_add(n as u64);
                buf.truncate(n);
                SftpResponse::Data { id, data: buf }
            }
            Err(e) => io_err_to_status(id, e),
        }
    }

    fn handle_write(&mut self, id: u32, handle: &[u8], offset: u64, data: &[u8]) -> SftpResponse {
        let Some(OpenHandle::StagedWrite {
            file,
            cursor_pos,
            bytes_written,
            ..
        }) = self.handles.get_mut(handle)
        else {
            return status_err(id, StatusCode::Failure, "invalid write handle");
        };
        let add_bytes = data.len() as u64;
        if let Err(e) = self
            .vfs
            .quota
            .check_add(bytes_written.saturating_add(add_bytes), 0)
        {
            return vfs_err_to_status(id, e);
        }
        if *cursor_pos != offset {
            if let Err(e) = file.seek(SeekFrom::Start(offset)) {
                return io_err_to_status(id, e);
            }
            *cursor_pos = offset;
        }
        if let Err(e) = file.write_all(data) {
            return io_err_to_status(id, e);
        }
        *cursor_pos = cursor_pos.saturating_add(add_bytes);
        *bytes_written = bytes_written.saturating_add(add_bytes);
        status_ok(id)
    }

    fn handle_close(&mut self, id: u32, handle: &[u8]) -> SftpResponse {
        let Some(mut h) = self.handles.remove(handle) else {
            return status_err(id, StatusCode::Failure, "invalid handle");
        };
        if let OpenHandle::StagedWrite {
            ref mut file,
            ref temp_path,
            ref final_path,
            existed,
            bytes_written,
            ref mut committed,
            ..
        } = h
        {
            if let Err(e) = file.flush() {
                return io_err_to_status(id, e);
            }
            if let Err(e) = file.get_ref().sync_all() {
                return io_err_to_status(id, e);
            }
            if let Err(e) = fs::rename(temp_path, final_path) {
                return io_err_to_status(id, e);
            }
            *committed = true;
            self.vfs
                .quota
                .record_add(bytes_written, u64::from(!existed));
        }
        status_ok(id)
    }

    fn handle_extended(&mut self, id: u32, request: &str, payload: &[u8]) -> SftpResponse {
        match request {
            "posix-rename@openssh.com" => {
                let mut r = PacketReader::new(payload);
                let (Ok(old_path), Ok(new_path)) = (r.read_string(), r.read_string()) else {
                    return status_err(id, StatusCode::BadMessage, "malformed posix-rename");
                };
                match self.vfs.rename(&old_path, &new_path, true) {
                    Ok(()) => status_ok(id),
                    Err(e) => vfs_err_to_status(id, e),
                }
            }
            "hardlink@openssh.com" => {
                let mut r = PacketReader::new(payload);
                let (Ok(old_path), Ok(new_path)) = (r.read_string(), r.read_string()) else {
                    return status_err(id, StatusCode::BadMessage, "malformed hardlink");
                };
                match self.vfs.hardlink(&old_path, &new_path) {
                    Ok(()) => status_ok(id),
                    Err(e) => vfs_err_to_status(id, e),
                }
            }
            "statvfs@openssh.com" => {
                let mut r = PacketReader::new(payload);
                let Ok(path) = r.read_string() else {
                    return status_err(id, StatusCode::BadMessage, "malformed statvfs");
                };
                match self.vfs.statvfs(&path) {
                    Ok(Some(st)) => {
                        let mut out = Vec::with_capacity(88);
                        write_u64(&mut out, st.f_bsize);
                        write_u64(&mut out, st.f_frsize);
                        write_u64(&mut out, st.f_blocks);
                        write_u64(&mut out, st.f_bfree);
                        write_u64(&mut out, st.f_bavail);
                        write_u64(&mut out, st.f_files);
                        write_u64(&mut out, st.f_ffree);
                        write_u64(&mut out, st.f_favail);
                        write_u64(&mut out, st.f_fsid);
                        write_u64(&mut out, st.f_flag);
                        write_u64(&mut out, st.f_namemax);
                        SftpResponse::ExtendedReply { id, payload: out }
                    }
                    Ok(None) => status_err(id, StatusCode::OpUnsupported, "statvfs unsupported"),
                    Err(e) => vfs_err_to_status(id, e),
                }
            }
            "fsync@openssh.com" => {
                let mut r = PacketReader::new(payload);
                let Ok(handle) = r.read_bytes() else {
                    return status_err(id, StatusCode::BadMessage, "malformed fsync");
                };
                match self.handles.get_mut(&handle) {
                    Some(OpenHandle::StagedWrite { file, .. }) => {
                        if let Err(e) = file.flush() {
                            return io_err_to_status(id, e);
                        }
                        match file.get_ref().sync_all() {
                            Ok(()) => status_ok(id),
                            Err(e) => io_err_to_status(id, e),
                        }
                    }
                    Some(OpenHandle::ReadFile { file, .. }) => match file.sync_all() {
                        Ok(()) => status_ok(id),
                        Err(e) => io_err_to_status(id, e),
                    },
                    _ => status_err(id, StatusCode::Failure, "invalid file handle"),
                }
            }
            "limits@openssh.com" => {
                let mut out = Vec::with_capacity(32);
                write_u64(&mut out, MAX_PACKET_LEN as u64);
                write_u64(&mut out, MAX_IO_LEN);
                write_u64(&mut out, MAX_IO_LEN);
                write_u64(&mut out, MAX_OPEN_HANDLES);
                SftpResponse::ExtendedReply { id, payload: out }
            }
            "copy-data" => self.handle_copy_data(id, payload),
            _ => status_err(id, StatusCode::OpUnsupported, "unsupported extension"),
        }
    }

    fn handle_copy_data(&mut self, id: u32, payload: &[u8]) -> SftpResponse {
        let mut r = PacketReader::new(payload);
        let (Ok(read_handle), Ok(read_offset), Ok(len), Ok(write_handle), Ok(write_offset)) = (
            r.read_bytes(),
            r.read_u64(),
            r.read_u64(),
            r.read_bytes(),
            r.read_u64(),
        ) else {
            return status_err(id, StatusCode::BadMessage, "malformed copy-data");
        };
        if read_handle == write_handle {
            return status_err(
                id,
                StatusCode::Failure,
                "source and destination handles match",
            );
        }

        // Read bounded slice from source handle into temporary buffer, then write to target.
        let mut buf = Vec::new();
        {
            let Some(OpenHandle::ReadFile { file, cursor_pos }) =
                self.handles.get_mut(&read_handle)
            else {
                return status_err(id, StatusCode::Failure, "invalid source handle");
            };
            if *cursor_pos != read_offset {
                if let Err(e) = file.seek(SeekFrom::Start(read_offset)) {
                    return io_err_to_status(id, e);
                }
                *cursor_pos = read_offset;
            }
            let max_copy = if len == 0 {
                16 * 1024 * 1024
            } else {
                len.min(16 * 1024 * 1024)
            };
            let mut limited = file.take(max_copy);
            if let Err(e) = limited.read_to_end(&mut buf) {
                return io_err_to_status(id, e);
            }
            *cursor_pos = cursor_pos.saturating_add(buf.len() as u64);
        }
        self.handle_write(id, &write_handle, write_offset, &buf)
    }
}

fn status_ok(id: u32) -> SftpResponse {
    SftpResponse::Status {
        id,
        code: StatusCode::Ok,
        message: "OK".to_owned(),
    }
}

fn status_err(id: u32, code: StatusCode, message: &str) -> SftpResponse {
    SftpResponse::Status {
        id,
        code,
        message: message.to_owned(),
    }
}

fn io_err_to_status(id: u32, err: std::io::Error) -> SftpResponse {
    let code = match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    };
    status_err(id, code, &err.to_string())
}

fn vfs_err_to_status(id: u32, err: VfsError) -> SftpResponse {
    match err {
        VfsError::PermissionDenied { .. } | VfsError::Path(_) => {
            status_err(id, StatusCode::PermissionDenied, "permission denied")
        }
        VfsError::QuotaExceeded { reason } => status_err(id, StatusCode::Failure, reason),
        VfsError::AlreadyExists(_) => status_err(id, StatusCode::Failure, "file already exists"),
        VfsError::Io(e) => io_err_to_status(id, e),
    }
}

fn metadata_to_attrs(meta: &Metadata) -> FileAttrs {
    #[cfg(unix)]
    let (uid_gid, permissions, atime_mtime) = (
        Some((meta.uid(), meta.gid())),
        Some(meta.mode()),
        Some((meta.atime() as u32, meta.mtime() as u32)),
    );
    #[cfg(not(unix))]
    let (uid_gid, permissions, atime_mtime) = (
        Some((0, 0)),
        Some(if meta.is_dir() { 0o040755 } else { 0o100644 }),
        None,
    );

    FileAttrs {
        size: Some(meta.len()),
        uid_gid,
        permissions,
        atime_mtime,
    }
}

fn format_longname(name: &str, meta: &Metadata) -> String {
    let kind = if meta.is_dir() { 'd' } else { '-' };
    let perms = if meta.is_dir() {
        "rwxr-xr-x"
    } else {
        "rw-r--r--"
    };
    format!(
        "{kind}{perms} 1 dinkyftpd dinkyftpd {:>10} Jan  1 00:00 {name}",
        meta.len()
    )
}
