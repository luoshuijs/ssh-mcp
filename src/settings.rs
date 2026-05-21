use crate::error::{AppError, AppResult};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostKeyPolicy {
    Strict,
    AcceptNew,
    InsecureAcceptAny,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Settings {
    pub host_key_policy: HostKeyPolicy,
    pub session_idle_timeout_ms: u64,
    pub max_transfer_bytes: usize,
    pub max_output_bytes: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            host_key_policy: HostKeyPolicy::AcceptNew,
            session_idle_timeout_ms: 30 * 60 * 1000,
            max_transfer_bytes: 8 * 1024 * 1024,
            max_output_bytes: 1024 * 1024,
        }
    }
}

impl Settings {
    pub fn from_env() -> AppResult<Self> {
        let defaults = Settings::default();

        Ok(Self {
            host_key_policy: parse_policy(env_string("SSH_MCP_HOST_KEY_POLICY")?)?,
            session_idle_timeout_ms: parse_u64(
                "SSH_MCP_SESSION_IDLE_TIMEOUT_MS",
                env_string("SSH_MCP_SESSION_IDLE_TIMEOUT_MS")?,
                defaults.session_idle_timeout_ms,
            )?,
            max_transfer_bytes: parse_usize(
                "SSH_MCP_MAX_TRANSFER_BYTES",
                env_string("SSH_MCP_MAX_TRANSFER_BYTES")?,
                defaults.max_transfer_bytes,
            )?,
            max_output_bytes: parse_usize(
                "SSH_MCP_MAX_OUTPUT_BYTES",
                env_string("SSH_MCP_MAX_OUTPUT_BYTES")?,
                defaults.max_output_bytes,
            )?,
        })
    }

    pub fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> AppResult<Self> {
        let defaults = Settings::default();

        Ok(Self {
            host_key_policy: parse_policy(lookup("SSH_MCP_HOST_KEY_POLICY"))?,
            session_idle_timeout_ms: parse_u64(
                "SSH_MCP_SESSION_IDLE_TIMEOUT_MS",
                lookup("SSH_MCP_SESSION_IDLE_TIMEOUT_MS"),
                defaults.session_idle_timeout_ms,
            )?,
            max_transfer_bytes: parse_usize(
                "SSH_MCP_MAX_TRANSFER_BYTES",
                lookup("SSH_MCP_MAX_TRANSFER_BYTES"),
                defaults.max_transfer_bytes,
            )?,
            max_output_bytes: parse_usize(
                "SSH_MCP_MAX_OUTPUT_BYTES",
                lookup("SSH_MCP_MAX_OUTPUT_BYTES"),
                defaults.max_output_bytes,
            )?,
        })
    }
}

fn env_string(name: &str) -> AppResult<Option<String>> {
    std::env::var_os(name)
        .map(|value| {
            value.into_string().map_err(|_| AppError::InvalidSetting {
                name: name.to_string(),
                value: "<non-unicode>".to_string(),
            })
        })
        .transpose()
}

fn parse_policy(value: Option<String>) -> AppResult<HostKeyPolicy> {
    match value.as_deref().unwrap_or("accept-new") {
        "strict" => Ok(HostKeyPolicy::Strict),
        "accept-new" => Ok(HostKeyPolicy::AcceptNew),
        "insecure-accept-any" => Ok(HostKeyPolicy::InsecureAcceptAny),
        invalid => Err(AppError::InvalidSetting {
            name: "SSH_MCP_HOST_KEY_POLICY".to_string(),
            value: invalid.to_string(),
        }),
    }
}

fn parse_u64(name: &str, value: Option<String>, default: u64) -> AppResult<u64> {
    match value {
        Some(value) => value.parse().map_err(|_| AppError::InvalidSetting {
            name: name.to_string(),
            value,
        }),
        None => Ok(default),
    }
}

fn parse_usize(name: &str, value: Option<String>, default: usize) -> AppResult<usize> {
    match value {
        Some(value) => value.parse().map_err(|_| AppError::InvalidSetting {
            name: name.to_string(),
            value,
        }),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_accept_new_policy() {
        let settings = Settings::from_lookup(|_| None).unwrap();
        assert_eq!(settings.host_key_policy, HostKeyPolicy::AcceptNew);
        assert_eq!(settings.session_idle_timeout_ms, 1_800_000);
    }

    #[test]
    fn parses_explicit_values() {
        let settings = Settings::from_lookup(|name| match name {
            "SSH_MCP_HOST_KEY_POLICY" => Some("strict".to_string()),
            "SSH_MCP_SESSION_IDLE_TIMEOUT_MS" => Some("1000".to_string()),
            "SSH_MCP_MAX_TRANSFER_BYTES" => Some("2048".to_string()),
            "SSH_MCP_MAX_OUTPUT_BYTES" => Some("4096".to_string()),
            _ => None,
        })
        .unwrap();

        assert_eq!(settings.host_key_policy, HostKeyPolicy::Strict);
        assert_eq!(settings.session_idle_timeout_ms, 1000);
        assert_eq!(settings.max_transfer_bytes, 2048);
        assert_eq!(settings.max_output_bytes, 4096);
    }

    #[test]
    fn rejects_invalid_policy() {
        let err = Settings::from_lookup(|name| {
            (name == "SSH_MCP_HOST_KEY_POLICY").then(|| "bad".to_string())
        })
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidSetting { name, value }
                if name == "SSH_MCP_HOST_KEY_POLICY" && value == "bad"
        ));
    }

    #[test]
    fn rejects_invalid_numeric_value() {
        let err = Settings::from_lookup(|name| {
            (name == "SSH_MCP_MAX_OUTPUT_BYTES").then(|| "abc".to_string())
        })
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidSetting { name, value }
                if name == "SSH_MCP_MAX_OUTPUT_BYTES" && value == "abc"
        ));
    }

    #[test]
    fn from_env_rejects_non_unicode_values() {
        let name = "SSH_MCP_HOST_KEY_POLICY";
        let previous = std::env::var_os(name);

        unsafe {
            std::env::set_var(name, invalid_os_string());
        }
        let err = Settings::from_env().unwrap_err();
        restore_env(name, previous);

        assert!(matches!(
            err,
            AppError::InvalidSetting { name, value }
                if name == "SSH_MCP_HOST_KEY_POLICY" && value == "<non-unicode>"
        ));
    }

    #[cfg(unix)]
    fn invalid_os_string() -> std::ffi::OsString {
        use std::os::unix::ffi::OsStringExt;

        std::ffi::OsString::from_vec(vec![0xff])
    }

    #[cfg(windows)]
    fn invalid_os_string() -> std::ffi::OsString {
        use std::os::windows::ffi::OsStringExt;

        std::ffi::OsString::from_wide(&[0xd800])
    }

    fn restore_env(name: &str, value: Option<std::ffi::OsString>) {
        unsafe {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}
