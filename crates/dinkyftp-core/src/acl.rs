//! Granular, ReDoS-proof path ACL permissions.
//! Pattern matching uses `dinkyftp-math::matchers` (guaranteed linear-time O(n) NFA).

#![forbid(unsafe_code)]

use dinkyftp_math::matchers::{compile_ascii_regex, glob_to_regex, AsciiRegex};
use serde::{Deserialize, Serialize};

/// Bitmask of allowed filesystem operations for a user or virtual path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions(u16);

impl Permissions {
    pub const NONE: Self = Self(0);
    pub const LIST: Self = Self(1 << 0);
    pub const READ: Self = Self(1 << 1);
    pub const WRITE: Self = Self(1 << 2);
    pub const DELETE: Self = Self(1 << 3);
    pub const RENAME: Self = Self(1 << 4);
    pub const MKDIR: Self = Self(1 << 5);
    pub const RMDIR: Self = Self(1 << 6);
    pub const OVERWRITE: Self = Self(1 << 7);
    pub const CHMOD: Self = Self(1 << 8);
    pub const SYMLINK: Self = Self(1 << 9);

    pub const READ_ONLY: Self = Self(Self::LIST.0 | Self::READ.0);
    pub const ALL: Self = Self(
        Self::LIST.0
            | Self::READ.0
            | Self::WRITE.0
            | Self::DELETE.0
            | Self::RENAME.0
            | Self::MKDIR.0
            | Self::RMDIR.0
            | Self::OVERWRITE.0
            | Self::CHMOD.0
            | Self::SYMLINK.0,
    );

    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, denied: Self) -> Self {
        Self(self.0 & !denied.0)
    }

    /// Parse permission tokens (`*`, `list`, `download`, `upload`, `delete`,
    /// `rename`, `create_dirs`, `delete_dirs`, `overwrite`, `chmod`, `create_symlinks`).
    #[must_use]
    pub fn from_tokens<'a>(tokens: impl IntoIterator<Item = &'a str>) -> Self {
        let mut acc = Self::NONE;
        for raw in tokens {
            let perm = match raw.trim().to_ascii_lowercase().as_str() {
                "*" | "all" => Self::ALL,
                "list" => Self::LIST,
                "read" | "download" => Self::READ,
                "write" | "upload" => Self::WRITE,
                "delete" | "delete_files" => Self::DELETE,
                "rename" | "rename_files" | "rename_dirs" => Self::RENAME,
                "mkdir" | "create_dirs" => Self::MKDIR,
                "rmdir" | "delete_dirs" => Self::RMDIR,
                "overwrite" => Self::OVERWRITE,
                "chmod" => Self::CHMOD,
                "symlink" | "create_symlinks" => Self::SYMLINK,
                _ => Self::NONE,
            };
            acc = acc.union(perm);
        }
        acc
    }
}

/// A compiled linear-time `O(n)` path filter rule (ReDoS-immune).
#[derive(Debug, Clone)]
pub struct CompiledAclRule {
    pub pattern: String,
    matcher: AsciiRegex,
    pub allow: Permissions,
    pub deny: Permissions,
}

impl CompiledAclRule {
    /// Compile a glob pattern (e.g. `"/uploads/*"`, `"*.tmp"`) into an `O(n)` matcher.
    ///
    /// # Errors
    /// Returns an error string if the pattern exceeds safety limits or fails compilation.
    pub fn new(
        pattern: impl Into<String>,
        allow: Permissions,
        deny: Permissions,
    ) -> Result<Self, String> {
        let pattern = pattern.into();
        if pattern.len() > 256 {
            return Err("ACL glob pattern exceeds 256-byte limit".to_owned());
        }
        let regex_src = glob_to_regex(&pattern);
        let matcher = compile_ascii_regex(&regex_src, false, 64 * 1024)
            .map_err(|e| format!("invalid glob {pattern:?}: {e}"))?;
        Ok(Self {
            pattern,
            matcher,
            allow,
            deny,
        })
    }

    #[must_use]
    pub fn matches(&self, virtual_path: &str) -> bool {
        self.matcher.is_match(virtual_path.as_bytes())
    }
}

/// Evaluates effective permissions for `virtual_path` starting from `base_perms`.
/// All matching rules accumulate `allow` and subtract `deny` (deny always wins).
#[must_use]
pub fn evaluate_permissions(
    base_perms: Permissions,
    rules: &[CompiledAclRule],
    virtual_path: &str,
) -> Permissions {
    let mut allowed = base_perms;
    let mut denied = Permissions::NONE;
    for rule in rules {
        if rule.matches(virtual_path) {
            allowed = allowed.union(rule.allow);
            denied = denied.union(rule.deny);
        }
    }
    allowed.without(denied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_permission_tokens_and_enforces_deny_wins() {
        let base = Permissions::from_tokens(["list", "download", "upload"]);
        assert!(base.contains(Permissions::LIST));
        assert!(base.contains(Permissions::READ));
        assert!(base.contains(Permissions::WRITE));
        assert!(!base.contains(Permissions::DELETE));

        let deny_secrets =
            CompiledAclRule::new("/private/*", Permissions::NONE, Permissions::READ).unwrap();
        let eff = evaluate_permissions(base, &[deny_secrets], "/private/keys.pem");
        assert!(!eff.contains(Permissions::READ));
        assert!(eff.contains(Permissions::LIST));
    }
}
