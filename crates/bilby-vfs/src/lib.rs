//! `bilby-vfs` — Escape-proof virtual filesystem, virtual folder mounts, `O(n)` ACLs, quotas,
//! atomic uploads, and streaming file checksums.
//! Built strictly on `bilby-sec::path`, `bilby-sec::fs`, and `bilby-sec::hash`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use bilby_core::acl::{evaluate_permissions, CompiledAclRule, Permissions};
use bilby_core::config::QuotaConfig;
use cap_std::ambient_authority;
use cap_std::fs::Dir as CapDir;
use bilby_sec::fs::atomic_write_file;
use bilby_sec::hash::HashAlgorithm;
use bilby_sec::path::{ensure_confined_path, normalize_lex_path, PathError};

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
    /// using fixed 64 KiB chunks via `bilby-sec::hash::HashAlgorithm::hash_reader` and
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
}
