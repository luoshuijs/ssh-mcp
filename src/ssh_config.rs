use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

use crate::error::{AppError, AppResult};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEntry {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    pub forward_agent: bool,
    pub unsupported_directives: Vec<String>,
}

impl HostEntry {
    fn from_draft(draft: HostDraft, defaults: &HostDefaults) -> Self {
        Self {
            hostname: draft
                .hostname
                .or_else(|| defaults.hostname.clone())
                .unwrap_or_else(|| draft.alias.clone()),
            user: draft.user.or_else(|| defaults.user.clone()),
            port: draft.port.or(defaults.port).unwrap_or(22),
            identity_files: if draft.identity_files.is_empty() {
                defaults.identity_files.clone()
            } else {
                draft.identity_files
            },
            identities_only: draft
                .identities_only
                .or(defaults.identities_only)
                .unwrap_or(false),
            forward_agent: draft
                .forward_agent
                .or(defaults.forward_agent)
                .unwrap_or(false),
            unsupported_directives: if draft.unsupported_directives.is_empty() {
                defaults.unsupported_directives.clone()
            } else {
                draft.unsupported_directives
            },
            alias: draft.alias,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HostDraft {
    alias: String,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<PathBuf>,
    identities_only: Option<bool>,
    forward_agent: Option<bool>,
    unsupported_directives: Vec<String>,
}

impl HostDraft {
    fn new(alias: &str) -> Self {
        Self {
            alias: alias.to_string(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HostDefaults {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<PathBuf>,
    identities_only: Option<bool>,
    forward_agent: Option<bool>,
    unsupported_directives: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SshConfig {
    hosts: Vec<HostEntry>,
}

impl SshConfig {
    pub fn load_default() -> AppResult<Self> {
        let home = dirs::home_dir().ok_or_else(|| AppError::ConfigNotFound {
            path: "home directory".to_string(),
        })?;
        let path = home.join(".ssh").join("config");
        Self::load_from_path(&path, &home)
    }

    pub fn load_from_path(path: &Path, home: &Path) -> AppResult<Self> {
        let content = std::fs::read_to_string(path).map_err(|error| {
            let path = path.display().to_string();
            if error.kind() == ErrorKind::NotFound {
                AppError::ConfigNotFound { path }
            } else {
                AppError::ConfigReadFailed {
                    path,
                    message: error.to_string(),
                }
            }
        })?;
        Self::parse(&content, home)
    }

    pub fn parse(input: &str, home: &Path) -> AppResult<Self> {
        let mut drafts = Vec::new();
        let mut current_hosts = Vec::new();
        let mut current_global_defaults = false;
        let mut global_defaults = HostDefaults::default();

        for line in input.lines() {
            let Some((directive, value)) = parse_line(line) else {
                continue;
            };

            let directive_lower = directive.to_ascii_lowercase();
            if directive_lower == "host" {
                current_hosts.clear();
                current_global_defaults = false;

                for alias in value.split_whitespace() {
                    if alias == "*" {
                        current_global_defaults = true;
                        continue;
                    }

                    if is_wildcard_alias(alias) {
                        continue;
                    }

                    drafts.push(HostDraft::new(alias));
                    current_hosts.push(drafts.len() - 1);
                }

                continue;
            }

            if current_global_defaults {
                apply_default_directive(
                    &mut global_defaults,
                    directive_lower.as_str(),
                    value,
                    home,
                )?;
            }

            for index in current_hosts.iter().copied() {
                let host = &mut drafts[index];
                apply_host_directive(host, directive_lower.as_str(), value, home)?;
            }
        }

        let hosts = drafts
            .into_iter()
            .map(|draft| HostEntry::from_draft(draft, &global_defaults))
            .collect();
        Ok(Self { hosts })
    }

    pub fn hosts(&self) -> &[HostEntry] {
        &self.hosts
    }

    pub fn resolve(&self, alias: &str) -> AppResult<HostEntry> {
        self.hosts
            .iter()
            .find(|host| host.alias == alias)
            .cloned()
            .ok_or_else(|| AppError::HostNotFound {
                host: alias.to_string(),
            })
    }
}

fn apply_host_directive(
    host: &mut HostDraft,
    directive: &str,
    value: &str,
    home: &Path,
) -> AppResult<()> {
    match directive {
        "hostname" => {
            if let Some(hostname) = first_value(value) {
                host.hostname = Some(hostname.to_string());
            }
        }
        "user" => {
            host.user = first_value(value).map(ToString::to_string);
        }
        "port" => {
            if let Some(port) = first_value(value) {
                host.port = Some(parse_port(port)?);
            }
        }
        "identityfile" => {
            if let Some(path) = first_value(value) {
                host.identity_files.push(expand_home(path, home));
            }
        }
        "identitiesonly" => {
            if let Some(value) = first_value(value) {
                host.identities_only = Some(is_yes(value));
            }
        }
        "forwardagent" => {
            if let Some(value) = first_value(value) {
                host.forward_agent = Some(is_yes(value));
            }
        }
        _ => host.unsupported_directives.push(directive.to_string()),
    }
    Ok(())
}

fn apply_default_directive(
    defaults: &mut HostDefaults,
    directive: &str,
    value: &str,
    home: &Path,
) -> AppResult<()> {
    match directive {
        "hostname" => defaults.hostname = first_value(value).map(ToString::to_string),
        "user" => defaults.user = first_value(value).map(ToString::to_string),
        "port" => {
            if let Some(port) = first_value(value) {
                defaults.port = Some(parse_port(port)?);
            }
        }
        "identityfile" => {
            if let Some(path) = first_value(value) {
                defaults.identity_files.push(expand_home(path, home));
            }
        }
        "identitiesonly" => defaults.identities_only = first_value(value).map(is_yes),
        "forwardagent" => defaults.forward_agent = first_value(value).map(is_yes),
        _ => defaults.unsupported_directives.push(directive.to_string()),
    }
    Ok(())
}

fn parse_port(port: &str) -> AppResult<u16> {
    port.parse().map_err(|_| AppError::InvalidSetting {
        name: "port".to_string(),
        value: port.to_string(),
    })
}

fn parse_line(line: &str) -> Option<(&str, &str)> {
    let line = line
        .split_once('#')
        .map_or(line, |(before, _)| before)
        .trim();
    if line.is_empty() {
        return None;
    }

    let separator = line.find(|character: char| character.is_whitespace() || character == '=')?;
    let directive = &line[..separator];
    let mut value = line[separator..].trim_start();
    if let Some(rest) = value.strip_prefix('=') {
        value = rest.trim_start();
    }

    Some((directive, value.trim()))
}

fn first_value(value: &str) -> Option<&str> {
    value.split_whitespace().find(|value| *value != "=")
}

fn is_wildcard_alias(alias: &str) -> bool {
    alias.starts_with('!') || alias.contains('*') || alias.contains('?')
}

fn is_yes(value: &str) -> bool {
    value.eq_ignore_ascii_case("yes")
}

fn expand_home(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        return home.to_path_buf();
    }

    if let Some(rest) = path.strip_prefix("~/") {
        return home.join(rest);
    }

    if let Some(rest) = path.strip_prefix("~\\") {
        return home.join(rest);
    }

    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::error::AppError;

    use super::SshConfig;

    const BASIC_CONFIG: &str = include_str!("../tests/fixtures/ssh_config_basic");

    #[test]
    fn parses_basic_supported_fields() {
        let config = SshConfig::parse(BASIC_CONFIG, Path::new("/home/alice")).unwrap();

        let prod = config.resolve("prod").unwrap();
        assert_eq!(prod.alias, "prod");
        assert_eq!(prod.hostname, "prod.example.com");
        assert_eq!(prod.user.as_deref(), Some("deploy"));
        assert_eq!(prod.port, 2222);
        assert_eq!(
            prod.identity_files,
            vec![PathBuf::from("/home/alice/.ssh/id_ed25519_prod")]
        );
        assert!(prod.identities_only);
        assert!(!prod.forward_agent);
        assert!(prod.unsupported_directives.is_empty());
    }

    #[test]
    fn expands_multiple_aliases() {
        let config = SshConfig::parse(BASIC_CONFIG, Path::new("/home/alice")).unwrap();

        assert_eq!(config.hosts().len(), 2);

        let staging = config.resolve("staging").unwrap();
        assert_eq!(staging.alias, "staging");
        assert_eq!(staging.hostname, "staging.example.com");
        assert_eq!(staging.user.as_deref(), Some("ubuntu"));
        assert!(staging.forward_agent);

        assert!(matches!(
            config.resolve("web-*"),
            Err(AppError::HostNotFound { host }) if host == "web-*"
        ));
        assert!(matches!(
            config.resolve("missing"),
            Err(AppError::HostNotFound { host }) if host == "missing"
        ));
    }

    #[test]
    fn defaults_hostname_and_port() {
        let config = SshConfig::parse("Host local\n", Path::new("/home/alice")).unwrap();

        let local = config.resolve("local").unwrap();
        assert_eq!(local.hostname, "local");
        assert_eq!(local.port, 22);
    }

    #[test]
    fn parses_key_value_forms() {
        let config = SshConfig::parse(
            "Host eq\n    HostName=eq.example.com\n    Port = 2200\n    IdentityFile=~/.ssh/id_eq\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let eq = config.resolve("eq").unwrap();
        assert_eq!(eq.hostname, "eq.example.com");
        assert_eq!(eq.port, 2200);
        assert_eq!(
            eq.identity_files,
            vec![PathBuf::from("/home/alice/.ssh/id_eq")]
        );
    }

    #[test]
    fn ignores_negated_host_patterns() {
        let config = SshConfig::parse(
            "Host * !bastion real\n    User deploy\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let real = config.resolve("real").unwrap();
        assert_eq!(real.user.as_deref(), Some("deploy"));
        assert!(matches!(
            config.resolve("!bastion"),
            Err(AppError::HostNotFound { host }) if host == "!bastion"
        ));
    }

    #[test]
    fn host_star_applies_defaults_to_later_concrete_hosts() {
        let config = SshConfig::parse(
            "Host *\n    IdentitiesOnly yes\nHost prod\n    HostName prod.example.com\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let prod = config.resolve("prod").unwrap();
        assert_eq!(prod.hostname, "prod.example.com");
        assert!(prod.identities_only);
    }

    #[test]
    fn trailing_host_star_applies_defaults_to_earlier_concrete_hosts() {
        let config = SshConfig::parse(
            "Host prod\n    HostName prod.example.com\nHost *\n    User deploy\n    IdentitiesOnly yes\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let prod = config.resolve("prod").unwrap();
        assert_eq!(prod.hostname, "prod.example.com");
        assert_eq!(prod.user.as_deref(), Some("deploy"));
        assert!(prod.identities_only);
    }

    #[test]
    fn concrete_host_overrides_host_star_defaults() {
        let config = SshConfig::parse(
            "Host *\n    User deploy\n    IdentitiesOnly yes\nHost prod\n    User root\n    IdentitiesOnly no\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let prod = config.resolve("prod").unwrap();
        assert_eq!(prod.user.as_deref(), Some("root"));
        assert!(!prod.identities_only);
    }

    #[test]
    fn concrete_host_user_overrides_trailing_host_star_user() {
        let config = SshConfig::parse(
            "Host prod\n    User root\nHost *\n    User deploy\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let prod = config.resolve("prod").unwrap();
        assert_eq!(prod.user.as_deref(), Some("root"));
    }

    #[test]
    fn records_unsupported_directives() {
        let config = SshConfig::parse(
            "Host jump\n    ProxyJump bastion\n",
            Path::new("/home/alice"),
        )
        .unwrap();

        let jump = config.resolve("jump").unwrap();
        assert_eq!(jump.unsupported_directives, vec!["proxyjump"]);
    }

    #[test]
    fn loads_config_from_path_with_home_expansion() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let config_path = temp.path().join("config");
        std::fs::write(
            &config_path,
            "Host filehost\n    HostName file.example.com\n    IdentityFile ~/.ssh/id_file\n",
        )
        .unwrap();

        let config = SshConfig::load_from_path(&config_path, &home).unwrap();

        let filehost = config.resolve("filehost").unwrap();
        assert_eq!(filehost.hostname, "file.example.com");
        assert_eq!(filehost.identity_files, vec![home.join(".ssh/id_file")]);
    }

    #[test]
    fn load_from_path_reports_missing_config_path() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("missing_config");

        let result = SshConfig::load_from_path(&config_path, temp.path());

        assert!(matches!(
            result,
            Err(AppError::ConfigNotFound { path }) if path == config_path.display().to_string()
        ));
    }

    #[test]
    fn load_from_path_reports_invalid_utf8_as_read_failure() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("config");
        std::fs::write(&config_path, [0xff, 0xfe, 0xfd]).unwrap();

        let result = SshConfig::load_from_path(&config_path, temp.path());

        assert!(matches!(
            result,
            Err(AppError::ConfigReadFailed { path, message })
                if path == config_path.display().to_string() && !message.is_empty()
        ));
    }
}
