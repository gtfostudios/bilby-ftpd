//! `dinkyftp-vfs` — Escape-proof virtual filesystem, virtual folder mounts, `O(n)` ACLs, quotas,
//! atomic uploads, and streaming file checksums.
//! Built strictly on `dinkyftp-sec::path`, `dinkyftp-sec::fs`, and `dinkyftp-sec::hash`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use dinkyftp_core::acl::{evaluate_permissions, CompiledAclRule, Permissions};
use dinkyftp_core::config::QuotaConfig;
use cap_std::ambient_authority;
use cap_std::fs::Dir as CapDir;
use dinkyftp_sec::fs::atomic_write_file;
use dinkyftp_sec::hash::HashAlgorithm;
use dinkyftp_sec::path::{ensure_confined_path, normalize_lex_path, PathError};

/// OpenSSH `PROTOCOL` §3.4 `statvfs@openssh.com` mount flag bits.
#[cfg(unix)]
const SSH_FXE_STATVFS_ST_RDONLY: u64 = 0x1;
#[cfg(unix)]
const SSH_FXE_STATVFS_ST_NOSUID: u64 = 0x2;

/// Filesystem usage statistics matching OpenSSH `statvfs@openssh.com` v2 wire fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatVfs {
    pub f_bsize: u64,
    pub f_frsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_favail: u64,
    pub f_fsid: u64,
    pub f_flag: u64,
    pub f_namemax: u64,
}

/// Errors returned by `VirtualFs` operations.
#[derive(Debug)]
pub enum VfsError {
    Path(PathError),
    PermissionDenied { path: String, required: Permissions },
    QuotaExceeded { reason: &'static str },
    AlreadyExists(String),
    Io(io::Error),
}

impl From<PathError> for VfsError {
    fn from(e: PathError) -> Self {
        Self::Path(e)
    }
}

impl From<io::Error> for VfsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// A single virtual folder mounted at `virtual_prefix` (e.g. `"/shared"`).
#[derive(Debug, Clone)]
pub struct VirtualMount {
    pub virtual_prefix: String,
    pub physical_root: PathBuf,
    pub permissions: Permissions,
}

impl VirtualMount {
    /// Create a canonicalized virtual mount.
    ///
    /// # Errors
    /// Returns an `io::Error` if `physical_root` cannot be canonicalized.
    pub fn new(
        virtual_prefix: impl AsRef<str>,
        physical_root: impl AsRef<Path>,
        permissions: Permissions,
    ) -> io::Result<Self> {
        let mut prefix = normalize_lex_path(virtual_prefix.as_ref())
            .to_string_lossy()
            .replace('\\', "/");
        if !prefix.starts_with('/') {
            prefix.insert(0, '/');
        }
        if prefix.len() > 1 && prefix.ends_with('/') {
            prefix.pop();
        }
        Ok(Self {
            virtual_prefix: prefix,
            physical_root: fs::canonicalize(physical_root)?,
            permissions,
        })
    }
}

/// Tracks disk byte and file-count quotas for a user session.
#[derive(Debug, Clone, Default)]
pub struct QuotaTracker {
    pub limits: QuotaConfig,
    pub used_bytes: u64,
    pub used_files: u64,
}

impl QuotaTracker {
    #[must_use]
    pub const fn new(limits: QuotaConfig, used_bytes: u64, used_files: u64) -> Self {
        Self {
            limits,
            used_bytes,
            used_files,
        }
    }

    /// Check whether adding `additional_bytes` and `additional_files` fits within quotas.
    ///
    /// # Errors
    /// Returns `VfsError::QuotaExceeded` if either limit would be exceeded.
    pub fn check_add(&self, additional_bytes: u64, additional_files: u64) -> Result<(), VfsError> {
        if self.limits.max_bytes > 0
            && self.used_bytes.saturating_add(additional_bytes) > self.limits.max_bytes
        {
            return Err(VfsError::QuotaExceeded {
                reason: "disk byte quota exceeded",
            });
        }
        if self.limits.max_files > 0
            && self.used_files.saturating_add(additional_files) > self.limits.max_files
        {
            return Err(VfsError::QuotaExceeded {
                reason: "file count quota exceeded",
            });
        }
        Ok(())
    }

    pub fn record_add(&mut self, bytes: u64, files: u64) {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        self.used_files = self.used_files.saturating_add(files);
    }
}

/// Escape-proof virtual filesystem with home jail, virtual folder mounts, `O(n)` ACLs, and quotas.
#[derive(Debug, Clone)]
pub struct VirtualFs {
    home_root: PathBuf,
    home_permissions: Permissions,
    mounts: Vec<VirtualMount>,
    acl_rules: Vec<CompiledAclRule>,
    pub quota: QuotaTracker,
}

impl VirtualFs {
    /// Construct a new confined `VirtualFs` rooted at `home_root`.
    ///
    /// # Errors
    /// Returns an `io::Error` if `home_root` cannot be canonicalized.
    pub fn new(
        home_root: impl AsRef<Path>,
        home_permissions: Permissions,
        mut mounts: Vec<VirtualMount>,
        acl_rules: Vec<CompiledAclRule>,
        quota: QuotaTracker,
    ) -> io::Result<Self> {
        // Longest virtual prefix first so nested virtual mounts win deterministically.
        mounts.sort_by_key(|a| std::cmp::Reverse(a.virtual_prefix.len()));
        Ok(Self {
            home_root: fs::canonicalize(home_root)?,
            home_permissions,
            mounts,
            acl_rules,
            quota,
        })
    }

    /// Normalize a client virtual path and reject NUL/control bytes or traversal out of `/`.
    fn normalize_virtual(client_path: &str) -> Result<String, PathError> {
        if client_path.bytes().any(|b| b == 0 || b < 0x20) {
            return Err(PathError::UnsafeSegment {
                path: client_path.to_owned(),
                reason: "control or NUL byte rejected",
            });
        }
        let with_leading = if client_path.starts_with('/') {
            client_path.to_owned()
        } else {
            format!("/{client_path}")
        };
        // Keep protocol virtual paths strictly POSIX (`/`) across all OSes;
        // on Windows, `PathBuf::push` inserts `\` which would break mount prefix matching.
        let norm = normalize_lex_path(&with_leading)
            .to_string_lossy()
            .replace('\\', "/");
        if norm.is_empty() {
            Ok("/".to_owned())
        } else if norm.starts_with('/') {
            Ok(norm)
        } else {
            Ok(format!("/{norm}"))
        }
    }

    /// Match a normalized virtual path against virtual mounts, falling back to `home_root`.
    fn select_mount<'a>(&'a self, norm_virtual: &'a str) -> (&'a Path, &'a str, Permissions) {
        for m in &self.mounts {
            if norm_virtual == m.virtual_prefix {
                return (&m.physical_root, "", m.permissions);
            }
            if let Some(rest) = norm_virtual.strip_prefix(&m.virtual_prefix) {
                if let Some(rel) = rest.strip_prefix('/') {
                    return (&m.physical_root, rel, m.permissions);
                }
            }
        }
        let rel = norm_virtual.trim_start_matches('/');
        (&self.home_root, rel, self.home_permissions)
    }

    /// Resolve an existing path and verify both confinement and `required` permissions.
    ///
    /// # Errors
    /// Returns `VfsError` on traversal/symlink escape or denied permission.
    pub fn resolve_existing(
        &self,
        client_path: &str,
        required: Permissions,
    ) -> Result<PathBuf, VfsError> {
        let norm = Self::normalize_virtual(client_path)?;
        let (root, rel, base_perms) = self.select_mount(&norm);
        let eff = evaluate_permissions(base_perms, &self.acl_rules, &norm);
        if !eff.contains(required) {
            return Err(VfsError::PermissionDenied {
                path: norm,
                required,
            });
        }
        let candidate = if rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        Ok(ensure_confined_path(root, &candidate)?)
    }

    /// Normalize a client path into its canonical virtual representation (never leaking host paths).
    ///
    /// # Errors
    /// Returns `VfsError::Path` if the path contains NUL or control bytes.
    pub fn normalize_virtual_path(&self, client_path: &str) -> Result<String, VfsError> {
        Ok(Self::normalize_virtual(client_path)?)
    }

    /// Resolve a target path for creation/write/mkdir/rename destination without requiring it to
    /// exist yet, while strictly verifying that its parent directory is confined inside the root.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, invalid path, or parent confinement escape.
    pub fn resolve_target(
        &self,
        client_path: &str,
        required: Permissions,
    ) -> Result<(PathBuf, Permissions), VfsError> {
        let norm = Self::normalize_virtual(client_path)?;
        let (root, rel, base_perms) = self.select_mount(&norm);
        if rel.is_empty() {
            return Err(VfsError::Path(PathError::Empty));
        }
        let eff = evaluate_permissions(base_perms, &self.acl_rules, &norm);
        if !eff.contains(required) {
            return Err(VfsError::PermissionDenied {
                path: norm,
                required,
            });
        }
        let candidate = root.join(rel);
        let parent = candidate.parent().ok_or(PathError::Empty)?;
        let confined_parent = ensure_confined_path(root, parent)?;
        let file_name = candidate.file_name().ok_or(PathError::Empty)?;
        Ok((confined_parent.join(file_name), eff))
    }

    /// List direct virtual mount child names visible under `virtual_dir` (e.g. `shared` under `/`).
    #[must_use]
    pub fn virtual_mount_children(&self, virtual_dir: &str) -> Vec<(String, PathBuf)> {
        let Ok(norm_dir) = Self::normalize_virtual(virtual_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for m in &self.mounts {
            let parent = m
                .virtual_prefix
                .rsplit_once('/')
                .map(|(p, _)| if p.is_empty() { "/" } else { p })
                .unwrap_or("/");
            if parent == norm_dir {
                if let Some(name) = m.virtual_prefix.rsplit('/').next() {
                    if !name.is_empty() {
                        out.push((name.to_owned(), m.physical_root.clone()));
                    }
                }
            }
        }
        out
    }

    /// Remove a regular file at `client_path` (requires `DELETE` permission).
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, or I/O failure.
    pub fn remove_file(&mut self, client_path: &str) -> Result<(), VfsError> {
        let path = self.resolve_existing(client_path, Permissions::DELETE)?;
        let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        fs::remove_file(&path)?;
        self.quota.used_bytes = self.quota.used_bytes.saturating_sub(len);
        self.quota.used_files = self.quota.used_files.saturating_sub(1);
        Ok(())
    }

    /// Create a directory at `client_path` (requires `MKDIR` permission).
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, or I/O failure.
    pub fn create_dir(&self, client_path: &str) -> Result<PathBuf, VfsError> {
        let (target, _) = self.resolve_target(client_path, Permissions::MKDIR)?;
        fs::create_dir(&target)?;
        Ok(target)
    }

    /// Remove an empty directory at `client_path` (requires `RMDIR` permission).
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, or I/O failure.
    pub fn remove_dir(&self, client_path: &str) -> Result<(), VfsError> {
        let path = self.resolve_existing(client_path, Permissions::RMDIR)?;
        fs::remove_dir(&path)?;
        Ok(())
    }

    /// Rename `old_path` to `new_path`. If `posix_overwrite` is false (standard SFTP v3 `RENAME`),
    /// fails with `VfsError::AlreadyExists` if `new_path` already exists. If `posix_overwrite` is
    /// true (`posix-rename@openssh.com`), requires `OVERWRITE` permission when target exists.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, existing target, path escape, or I/O error.
    pub fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        posix_overwrite: bool,
    ) -> Result<(), VfsError> {
        let src = self.resolve_existing(old_path, Permissions::RENAME)?;
        let (dst, dst_perms) = self.resolve_target(new_path, Permissions::RENAME)?;
        if dst.exists() && (!posix_overwrite || !dst_perms.contains(Permissions::OVERWRITE)) {
            return Err(VfsError::AlreadyExists(new_path.to_owned()));
        }
        fs::rename(src, dst)?;
        Ok(())
    }

    /// Create a hard link at `new_virtual` pointing to regular file `old_virtual`.
    /// Both paths must stay confined under the same mount root; directories, symlinks,
    /// cross-mount targets, and existing destinations are rejected.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, cross-mount link, non-file source,
    /// existing destination, quota violation, or I/O error.
    pub fn hardlink(&mut self, old_virtual: &str, new_virtual: &str) -> Result<(), VfsError> {
        let old_norm = Self::normalize_virtual(old_virtual)?;
        let new_norm = Self::normalize_virtual(new_virtual)?;
        let (old_root, old_rel, _) = self.select_mount(&old_norm);
        let (new_root, _, _) = self.select_mount(&new_norm);
        if old_rel.is_empty() {
            return Err(VfsError::Path(PathError::Empty));
        }

        // 1. Check permissions and confinement on both endpoints.
        let old_phys = self.resolve_existing(old_virtual, Permissions::READ)?;
        let (new_phys, _) = self.resolve_target(new_virtual, Permissions::WRITE)?;

        // 2. Reject cross-mount hardlinks.
        if old_root != new_root {
            return Err(VfsError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-mount hardlink rejected",
            )));
        }

        // 3. Reject directories and symlinks (both un-resolved leaf and canonical target).
        let old_candidate = old_root.join(old_rel);
        let old_leaf_meta = fs::symlink_metadata(&old_candidate)?;
        let old_meta = fs::symlink_metadata(&old_phys)?;
        if !old_leaf_meta.file_type().is_file() || !old_meta.file_type().is_file() {
            return Err(VfsError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hardlink source must be a regular file",
            )));
        }

        // 4. Refuse to overwrite an existing destination (including dangling symlinks).
        if new_phys.symlink_metadata().is_ok() {
            return Err(VfsError::AlreadyExists(new_norm));
        }

        // 5. Enforce file-count quota and link safely.
        self.quota.check_add(0, 1)?;
        fs::hard_link(&old_phys, &new_phys)?;
        self.quota.record_add(0, 1);
        Ok(())
    }

    /// Return filesystem usage statistics matching OpenSSH `statvfs@openssh.com` v2.
    /// Returns `Ok(None)` on non-Unix platforms.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, or OS I/O error.
    pub fn statvfs(&self, virtual_path: &str) -> Result<Option<StatVfs>, VfsError> {
        let resolved = self.resolve_existing(virtual_path, Permissions::LIST)?;
        #[cfg(unix)]
        {
            let st = rustix::fs::statvfs(&resolved)
                .map_err(|e| VfsError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
            let mut f_flag = 0u64;
            if st.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
                f_flag |= SSH_FXE_STATVFS_ST_RDONLY;
            }
            if st.f_flag.contains(rustix::fs::StatVfsMountFlags::NOSUID) {
                f_flag |= SSH_FXE_STATVFS_ST_NOSUID;
            }
            Ok(Some(StatVfs {
                f_bsize: st.f_bsize,
                f_frsize: st.f_frsize,
                f_blocks: st.f_blocks,
                f_bfree: st.f_bfree,
                f_bavail: st.f_bavail,
                f_files: st.f_files,
                f_ffree: st.f_ffree,
                f_favail: st.f_favail,
                f_fsid: st.f_fsid,
                f_flag,
                f_namemax: st.f_namemax,
            }))
        }
        #[cfg(not(unix))]
        {
            let _ = resolved;
            Ok(None)
        }
    }

    /// Atomically upload `data` to `client_path` (temp file + `fsync` + atomic rename).
    /// Enforces ACLs (`WRITE`, plus `OVERWRITE` if target exists), parent confinement, and quotas.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, quota violation, symlink escape, or I/O error.
    pub fn atomic_upload(
        &mut self,
        client_path: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<PathBuf, VfsError> {
        let norm = Self::normalize_virtual(client_path)?;
        let (root, rel, base_perms) = self.select_mount(&norm);
        if rel.is_empty() {
            return Err(VfsError::Path(PathError::Empty));
        }

        let eff = evaluate_permissions(base_perms, &self.acl_rules, &norm);
        if !eff.contains(Permissions::WRITE) {
            return Err(VfsError::PermissionDenied {
                path: norm,
                required: Permissions::WRITE,
            });
        }

        let candidate = root.join(rel);
        let parent = candidate.parent().ok_or(PathError::Empty)?;
        let confined_parent = ensure_confined_path(root, parent)?;
        let file_name = candidate.file_name().ok_or(PathError::Empty)?;
        let final_path = confined_parent.join(file_name);

        let existed = final_path.exists();
        if existed && !eff.contains(Permissions::OVERWRITE) {
            return Err(VfsError::AlreadyExists(norm));
        }

        let new_bytes = data.len() as u64;
        let new_files = u64::from(!existed);
        self.quota.check_add(new_bytes, new_files)?;

        atomic_write_file(&final_path, data, mode)?;
        self.quota.record_add(new_bytes, new_files);
        Ok(final_path)
    }

    /// Open an existing file for reading using capability-based `cap-std::fs::Dir`
    /// (Linux `openat2(RESOLVE_BENEATH)`), eliminating user-space symlink TOCTOU races (CWE-367).
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, symlink/traversal escape, or I/O error.
    pub fn open_confined_read(&self, client_path: &str) -> Result<File, VfsError> {
        let norm = Self::normalize_virtual(client_path)?;
        let (root, rel, base_perms) = self.select_mount(&norm);
        let eff = evaluate_permissions(base_perms, &self.acl_rules, &norm);
        if !eff.contains(Permissions::READ) {
            return Err(VfsError::PermissionDenied {
                path: norm,
                required: Permissions::READ,
            });
        }
        if rel.is_empty() {
            return Err(VfsError::Path(PathError::Empty));
        }
        // Kernel-enforced atomic boundary check via cap-std (openat2 RESOLVE_BENEATH on Linux).
        let cap_dir = CapDir::open_ambient_dir(root, ambient_authority())?;
        let cap_file = cap_dir.open(rel)?;
        Ok(cap_file.into_std())
    }

    /// Compute a streaming checksum (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`) for `client_path`
    /// using fixed 64 KiB chunks via `dinkyftp-sec::hash::HashAlgorithm::hash_reader` and
    /// kernel-enforced `openat2(RESOLVE_BENEATH)` opening.
    ///
    /// # Errors
    /// Returns `VfsError` on permission denial, path escape, or I/O failure.
    pub fn hash_file(&self, client_path: &str, algo: HashAlgorithm) -> Result<String, VfsError> {
        let mut file = self.open_confined_read(client_path)?;
        Ok(algo.hash_reader(&mut file)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_virtual_mounts_acls_quotas_and_atomic_uploads() {
        let home = tempfile::tempdir().expect("home");
        let shared = tempfile::tempdir().expect("shared");
        fs::write(shared.path().join("readme.txt"), b"abc").expect("seed");

        let mount = VirtualMount::new("/shared", shared.path(), Permissions::READ_ONLY).unwrap();
        let deny_secret =
            CompiledAclRule::new("/secret/*", Permissions::NONE, Permissions::WRITE).unwrap();
        let quota = QuotaTracker::new(
            QuotaConfig {
                max_bytes: 10,
                max_files: 2,
                ..Default::default()
            },
            0,
            0,
        );

        let mut vfs = VirtualFs::new(
            home.path(),
            Permissions::ALL.without(Permissions::OVERWRITE),
            vec![mount],
            vec![deny_secret],
            quota,
        )
        .unwrap();

        // Streaming SHA-256 on virtual mount succeeds
        let digest = vfs
            .hash_file("/shared/readme.txt", HashAlgorithm::Sha256)
            .unwrap();
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Read-only virtual mount rejects uploads
        assert!(matches!(
            vfs.atomic_upload("/shared/nope.txt", b"x", 0o640),
            Err(VfsError::PermissionDenied { .. })
        ));

        // Atomic upload into home succeeds and tracks quota
        vfs.atomic_upload("/hello.txt", b"12345", 0o640).unwrap();
        assert_eq!(vfs.quota.used_bytes, 5);
        assert_eq!(vfs.quota.used_files, 1);

        // Overwrite blocked when OVERWRITE permission is absent
        assert!(matches!(
            vfs.atomic_upload("/hello.txt", b"1", 0o640),
            Err(VfsError::AlreadyExists(_))
        ));

        // Quota exceeded blocked
        assert!(matches!(
            vfs.atomic_upload("/big.txt", b"123456", 0o640),
            Err(VfsError::QuotaExceeded { .. })
        ));

        // Traversal and NUL bytes rejected
        assert!(vfs
            .resolve_existing("/../../etc/passwd", Permissions::READ)
            .is_err());
        assert!(vfs
            .resolve_existing("/hello.txt\0.jpg", Permissions::READ)
            .is_err());
    }

    #[test]
    fn hardlink_enforces_confinement_mount_boundary_file_type_and_quota() {
        let home = tempfile::tempdir().unwrap();
        let shared = tempfile::tempdir().unwrap();
        fs::write(home.path().join("src.txt"), b"linked-data").unwrap();
        fs::create_dir(home.path().join("dir")).unwrap();
        fs::write(shared.path().join("ro.txt"), b"shared-data").unwrap();

        let mount = VirtualMount::new("/shared", shared.path(), Permissions::READ_ONLY).unwrap();
        let quota = QuotaTracker::new(
            QuotaConfig {
                max_bytes: 0,
                max_files: 2,
                ..Default::default()
            },
            0,
            1,
        );
        let mut vfs = VirtualFs::new(
            home.path(),
            Permissions::ALL,
            vec![mount],
            vec![],
            quota,
        )
        .unwrap();

        // Successful hardlink shares contents and inode (on Unix) and increments used_files.
        vfs.hardlink("/src.txt", "/dst.txt").unwrap();
        assert_eq!(fs::read(home.path().join("dst.txt")).unwrap(), b"linked-data");
        assert_eq!(vfs.quota.used_files, 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let s = fs::metadata(home.path().join("src.txt")).unwrap();
            let d = fs::metadata(home.path().join("dst.txt")).unwrap();
            assert_eq!(s.ino(), d.ino());
        }

        // Quota file limit enforced.
        assert!(matches!(
            vfs.hardlink("/src.txt", "/over.txt"),
            Err(VfsError::QuotaExceeded { .. })
        ));

        // Relax quota for remaining negative checks.
        vfs.quota.limits.max_files = 0;

        // Existing target rejected.
        assert!(matches!(
            vfs.hardlink("/src.txt", "/dst.txt"),
            Err(VfsError::AlreadyExists(_))
        ));

        // Directory rejected.
        assert!(vfs.hardlink("/dir", "/dir_link").is_err());

        // Symlink rejected (Unix).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(home.path().join("src.txt"), home.path().join("sym.txt"))
                .unwrap();
            assert!(vfs.hardlink("/sym.txt", "/sym_link").is_err());
        }

        // Cross-mount rejected.
        assert!(vfs.hardlink("/shared/ro.txt", "/escape.txt").is_err());

        // Permission denied on read-only mount target.
        assert!(matches!(
            vfs.hardlink("/shared/ro.txt", "/shared/ro_link.txt"),
            Err(VfsError::PermissionDenied { .. })
        ));

        // Path traversal is clamped inside the jail (never escapes home_root); NUL bytes and
        // symlink directory escapes are rejected.
        assert!(vfs.hardlink("/../../etc/passwd", "/pwn").is_err());
        assert!(vfs.hardlink("/src.txt", "/bad\0name").is_err());
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), home.path().join("esc_dir")).unwrap();
            assert!(vfs.hardlink("/src.txt", "/esc_dir/pwn").is_err());
            assert!(!outside.path().join("pwn").exists());
        }
        vfs.hardlink("/src.txt", "/../clamped.txt").unwrap();
        assert!(home.path().join("clamped.txt").exists());
        assert!(!home.path().parent().unwrap().join("clamped.txt").exists());

        // Missing READ permission denied.
        let no_read = VirtualFs::new(
            home.path(),
            Permissions::WRITE,
            vec![],
            vec![],
            QuotaTracker::default(),
        );
        assert!(matches!(
            no_read.unwrap().hardlink("/src.txt", "/no_read_link"),
            Err(VfsError::PermissionDenied { .. })
        ));
    }

    #[test]
    fn statvfs_returns_valid_stats_and_enforces_acl_and_confinement() {
        let home = tempfile::tempdir().unwrap();
        let deny_secret =
            CompiledAclRule::new("/secret", Permissions::NONE, Permissions::LIST).unwrap();
        fs::create_dir(home.path().join("secret")).unwrap();

        let vfs = VirtualFs::new(
            home.path(),
            Permissions::READ_ONLY,
            vec![],
            vec![deny_secret],
            QuotaTracker::default(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            let st = vfs.statvfs("/").unwrap().expect("statvfs on unix");
            assert!(st.f_bsize > 0);
            assert!(st.f_frsize > 0);
            assert!(st.f_namemax > 0);
        }
        #[cfg(not(unix))]
        {
            assert!(vfs.statvfs("/").unwrap().is_none());
        }

        assert!(matches!(
            vfs.statvfs("/secret"),
            Err(VfsError::PermissionDenied { .. })
        ));
        assert!(vfs.statvfs("/../../etc").is_err());
    }
}
