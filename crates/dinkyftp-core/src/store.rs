//! Thread-safe, hot-mutable runtime directory of users and virtual folders shared across
//! `dinkyftp-sftp`, `dinkyftp-ftp`, and `dinkyftp-api` (enables zero-restart API provisioning).
//! When backed by `persist_path`, every API mutation atomically persists to disk (`0600`)
//! via `dinkyftp-sec::fs::atomic_write_file` so users survive daemon restarts and reboots.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::RwLock;

use dinkyftp_sec::fs::atomic_write_file;
use serde::Serialize;

use crate::config::UserConfig;

#[derive(Serialize)]
struct PersistedUsersDoc<'a> {
    users: &'a [UserConfig],
}

/// Shared live store of configured/API-provisioned users and named virtual folders.
#[derive(Debug, Default)]
pub struct UserDirectory {
    users: RwLock<HashMap<String, UserConfig>>,
    folders: RwLock<HashMap<String, PathBuf>>,
    persist_path: Option<PathBuf>,
}

impl UserDirectory {
    #[must_use]
    pub fn from_users(initial: impl IntoIterator<Item = UserConfig>) -> Self {
        Self::with_persistence(initial, None)
    }

    /// Create a `UserDirectory` that atomically persists user mutations to `persist_path`
    /// (`0600` TOML) whenever configured.
    #[must_use]
    pub fn with_persistence(
        initial: impl IntoIterator<Item = UserConfig>,
        persist_path: Option<PathBuf>,
    ) -> Self {
        let mut map = HashMap::new();
        for u in initial {
            map.insert(u.username.clone(), u);
        }
        Self {
            users: RwLock::new(map),
            folders: RwLock::new(HashMap::new()),
            persist_path,
        }
    }

    fn persist_locked(&self, map: &HashMap<String, UserConfig>) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        let mut list: Vec<UserConfig> = map.values().cloned().collect();
        list.sort_by(|a, b| a.username.cmp(&b.username));
        if let Ok(toml_str) = toml::to_string_pretty(&PersistedUsersDoc { users: &list }) {
            let _ = atomic_write_file(path, toml_str.as_bytes(), 0o600);
        }
    }

    #[must_use]
    pub fn get_user(&self, username: &str) -> Option<UserConfig> {
        self.users.read().ok()?.get(username).cloned()
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<UserConfig> {
        self.users
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn user_count(&self) -> usize {
        self.users.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn upsert_user(&self, mut user: UserConfig) {
        if let Ok(mut map) = self.users.write() {
            // Preserve existing password hash if an update omits the password field.
            if user.password_hash.is_none() {
                if let Some(prev) = map.get(&user.username) {
                    user.password_hash = prev.password_hash.clone();
                }
            }
            map.insert(user.username.clone(), user);
            self.persist_locked(&map);
        }
    }

    pub fn delete_user(&self, username: &str) -> bool {
        if let Ok(mut map) = self.users.write() {
            let removed = map.remove(username).is_some();
            if removed {
                self.persist_locked(&map);
            }
            return removed;
        }
        false
    }

    /// Atomically replace all users on `SIGHUP` config reload without dropping active sessions.
    pub fn replace_users(&self, next: impl IntoIterator<Item = UserConfig>) {
        if let Ok(mut map) = self.users.write() {
            map.clear();
            for u in next {
                map.insert(u.username.clone(), u);
            }
        }
    }

    #[must_use]
    pub fn get_folder(&self, name: &str) -> Option<PathBuf> {
        self.folders.read().ok()?.get(name).cloned()
    }

    #[must_use]
    pub fn list_folders(&self) -> Vec<(String, PathBuf)> {
        self.folders
            .read()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    pub fn upsert_folder(&self, name: String, mapped_path: PathBuf) {
        if let Ok(mut map) = self.folders.write() {
            map.insert(name, mapped_path);
        }
    }

    pub fn delete_folder(&self, name: &str) -> bool {
        self.folders
            .write()
            .map(|mut m| m.remove(name).is_some())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;

    #[test]
    fn atomic_persistence_survives_reload() {
        let dir = std::env::temp_dir().join(format!("dinkyftpd-persist-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let users_toml = dir.join("users.toml");
        let cfg_toml = dir.join("server.toml");

        let store = UserDirectory::with_persistence([], Some(users_toml.clone()));
        store.upsert_user(UserConfig {
            username: "persisted_user".to_owned(),
            enabled: true,
            home_dir: PathBuf::from("/tmp"),
            password_hash: Some("sha256$deadbeef".to_owned()),
            public_keys: vec![],
            permissions: vec!["*".to_owned()],
            allowed_cidrs: vec![],
            denied_cidrs: vec![],
            virtual_folders: vec![],
            acl_rules: vec![],
            quota: Default::default(),
        });

        std::fs::write(
            &cfg_toml,
            format!("users_file = {:?}\n", users_toml.display().to_string()),
        )
        .unwrap();
        let reloaded = ServerConfig::load_from_file(&cfg_toml).unwrap();
        assert_eq!(reloaded.users.len(), 1);
        assert_eq!(reloaded.users[0].username, "persisted_user");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
