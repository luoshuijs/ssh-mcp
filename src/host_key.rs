use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::settings::HostKeyPolicy;

#[derive(Clone, Debug, Deserialize, Serialize, Default)]
pub struct HostKeyStore {
    keys: BTreeMap<String, String>,
}

static STORE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

const STORE_LOCK_ATTEMPTS: usize = 100;
const STORE_LOCK_SLEEP: Duration = Duration::from_millis(50);

impl HostKeyStore {
    pub fn check(
        &mut self,
        host: &str,
        fingerprint: &str,
        policy: &HostKeyPolicy,
    ) -> AppResult<()> {
        match policy {
            HostKeyPolicy::InsecureAcceptAny => Ok(()),
            HostKeyPolicy::Strict => match self.keys.get(host) {
                Some(existing) if existing == fingerprint => Ok(()),
                _ => Err(AppError::HostKeyRejected {
                    host: host.to_string(),
                }),
            },
            HostKeyPolicy::AcceptNew => match self.keys.get(host) {
                Some(existing) if existing == fingerprint => Ok(()),
                Some(_) => Err(AppError::HostKeyRejected {
                    host: host.to_string(),
                }),
                None => {
                    self.keys.insert(host.to_string(), fingerprint.to_string());
                    Ok(())
                }
            },
        }
    }

    #[cfg(test)]
    fn fingerprint_for_test(&self, host: &str) -> Option<&str> {
        self.keys.get(host).map(String::as_str)
    }
}

pub(crate) fn check_store_path(
    path: &Path,
    host: &str,
    fingerprint: &str,
    policy: &HostKeyPolicy,
) -> AppResult<()> {
    if matches!(policy, HostKeyPolicy::InsecureAcceptAny) {
        return Ok(());
    }

    let _guard = STORE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|error| store_error(path, error.to_string()))?;
    let _file_lock = acquire_store_lock(path)?;
    let mut store = load_store(path)?;
    store.check(host, fingerprint, policy)?;

    if matches!(policy, HostKeyPolicy::AcceptNew) {
        save_store(path, &store)?;
    }

    Ok(())
}

fn acquire_store_lock(path: &Path) -> AppResult<StoreLockGuard> {
    try_acquire_store_lock(path, STORE_LOCK_ATTEMPTS, STORE_LOCK_SLEEP)
}

fn try_acquire_store_lock(
    path: &Path,
    attempts: usize,
    sleep: Duration,
) -> AppResult<StoreLockGuard> {
    let lock_path = lock_path(path);
    if let Some(parent) = lock_path.parent() {
        if parent.exists() {
            reject_insecure_permissions(parent)?;
        } else {
            fs::create_dir_all(parent).map_err(|error| store_error(parent, error))?;
            secure_created_dir(parent)?;
        }
    }

    for attempt in 0..attempts.max(1) {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                secure_created_file(&lock_path)?;
                writeln!(file, "{}", std::process::id())
                    .map_err(|error| store_error(&lock_path, error))?;
                return Ok(StoreLockGuard { path: lock_path });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if attempt + 1 < attempts.max(1) && !sleep.is_zero() {
                    thread::sleep(sleep);
                }
            }
            Err(error) => return Err(store_error(&lock_path, error)),
        }
    }

    Err(AppError::HostKeyStoreLocked {
        path: lock_path.display().to_string(),
    })
}

#[derive(Debug)]
struct StoreLockGuard {
    path: PathBuf,
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!("{extension}.lock"))
        .unwrap_or_else(|| "lock".to_string());
    path.with_extension(extension)
}

pub(crate) fn load_store(path: &Path) -> AppResult<HostKeyStore> {
    validate_store_path(path)?;
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| store_error(path, error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(HostKeyStore::default()),
        Err(error) => Err(store_error(path, error)),
    }
}

pub(crate) fn save_store(path: &Path, store: &HostKeyStore) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        if parent.exists() {
            reject_insecure_permissions(parent)?;
        } else {
            fs::create_dir_all(parent).map_err(|error| store_error(parent, error))?;
            secure_created_dir(parent)?;
        }
    }

    validate_store_path(path)?;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp_path = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("host_keys"),
        Uuid::new_v4()
    ));

    let write_result = write_temp_store(&temp_path, store).and_then(|_| {
        fs::rename(&temp_path, path).map_err(|error| store_error(path, error))?;
        sync_parent_dir(parent);
        Ok(())
    });

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    write_result
}

fn write_temp_store(path: &Path, store: &HostKeyStore) -> AppResult<()> {
    let json = serde_json::to_vec_pretty(store).map_err(|error| store_error(path, error))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| store_error(path, error))?;
    file.write_all(&json)
        .map_err(|error| store_error(path, error))?;
    file.write_all(b"\n")
        .map_err(|error| store_error(path, error))?;
    secure_created_file(path)?;
    file.sync_all().map_err(|error| store_error(path, error))
}

fn validate_store_path(path: &Path) -> AppResult<()> {
    if let Some(parent) = path.parent()
        && parent.exists()
    {
        reject_insecure_permissions(parent)?;
    }
    if path.exists() {
        reject_insecure_permissions(path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_insecure_permissions(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path)
        .map_err(|error| store_error(path, error))?
        .permissions()
        .mode();
    if mode & 0o022 != 0 {
        return Err(store_error(
            path,
            "host key trust store path is group/world writable",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_insecure_permissions(_path: &Path) -> AppResult<()> {
    // Windows ACL validation is platform-specific and not exposed through std APIs.
    // Rely on the user's profile/config-directory ACLs instead of brittle parsing.
    Ok(())
}

#[cfg(unix)]
fn secure_created_file(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| store_error(path, error))
}

#[cfg(not(unix))]
fn secure_created_file(_path: &Path) -> AppResult<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_created_dir(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| store_error(path, error))
}

#[cfg(not(unix))]
fn secure_created_dir(_path: &Path) -> AppResult<()> {
    Ok(())
}

fn sync_parent_dir(_parent: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(_parent) {
        let _ = dir.sync_all();
    }
}

fn store_error(path: &Path, error: impl ToString) -> AppError {
    AppError::ConnectionFailed {
        host: path.display().to_string(),
        message: error.to_string(),
    }
}

pub fn default_store_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ssh-mcp")
        .join("host_keys.json")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::error::AppError;
    use crate::settings::HostKeyPolicy;

    #[test]
    fn accept_new_stores_first_key_and_rejects_changed_key() {
        let mut store = super::HostKeyStore::default();

        store
            .check("example", "SHA256:first", &HostKeyPolicy::AcceptNew)
            .unwrap();
        store
            .check("example", "SHA256:first", &HostKeyPolicy::AcceptNew)
            .unwrap();
        let err = store
            .check("example", "SHA256:changed", &HostKeyPolicy::AcceptNew)
            .unwrap_err();

        assert!(matches!(err, AppError::HostKeyRejected { host } if host == "example"));
    }

    #[test]
    fn strict_rejects_unknown_key() {
        let mut store = super::HostKeyStore::default();

        let err = store
            .check("example", "SHA256:first", &HostKeyPolicy::Strict)
            .unwrap_err();

        assert!(matches!(err, AppError::HostKeyRejected { host } if host == "example"));
    }

    #[test]
    fn strict_accepts_preloaded_matching_key() {
        let mut store: super::HostKeyStore =
            serde_json::from_str(r#"{"keys":{"example":"SHA256:first"}}"#).unwrap();

        store
            .check("example", "SHA256:first", &HostKeyPolicy::Strict)
            .unwrap();
    }

    #[test]
    fn saving_then_loading_preserves_multiple_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_keys.json");
        let mut store = super::HostKeyStore::default();

        store
            .check("one", "SHA256:one", &HostKeyPolicy::AcceptNew)
            .unwrap();
        store
            .check("two", "SHA256:two", &HostKeyPolicy::AcceptNew)
            .unwrap();

        super::save_store(&path, &store).unwrap();
        let loaded = super::load_store(&path).unwrap();

        assert_eq!(loaded.fingerprint_for_test("one"), Some("SHA256:one"));
        assert_eq!(loaded.fingerprint_for_test("two"), Some("SHA256:two"));
    }

    #[test]
    fn atomic_save_writes_valid_json_to_final_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_keys.json");
        let mut store = super::HostKeyStore::default();

        store
            .check("example", "SHA256:example", &HostKeyPolicy::AcceptNew)
            .unwrap();

        super::save_store(&path, &store).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let loaded: super::HostKeyStore = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            loaded.fingerprint_for_test("example"),
            Some("SHA256:example")
        );
    }

    #[test]
    fn accept_new_style_sequential_updates_preserve_existing_host() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_keys.json");

        super::check_store_path(&path, "one", "SHA256:one", &HostKeyPolicy::AcceptNew).unwrap();
        super::check_store_path(&path, "two", "SHA256:two", &HostKeyPolicy::AcceptNew).unwrap();

        let loaded = super::load_store(&path).unwrap();
        assert_eq!(loaded.fingerprint_for_test("one"), Some("SHA256:one"));
        assert_eq!(loaded.fingerprint_for_test("two"), Some("SHA256:two"));
    }

    #[test]
    fn held_store_lock_prevents_second_bounded_acquire() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_keys.json");
        let _held = super::try_acquire_store_lock(&path, 1, std::time::Duration::ZERO).unwrap();

        let err = super::try_acquire_store_lock(&path, 1, std::time::Duration::ZERO).unwrap_err();

        assert!(
            matches!(err, AppError::HostKeyStoreLocked { path } if path.ends_with("host_keys.json.lock"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_or_world_writable_store_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_keys.json");
        fs::write(&path, r#"{"keys":{}}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();

        assert!(super::load_store(&path).is_err());
    }
}
