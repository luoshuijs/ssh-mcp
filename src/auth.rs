use std::path::PathBuf;

use crate::ssh_config::HostEntry;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthMethod {
    Agent,
    IdentityFile(PathBuf),
}

pub fn auth_plan(host: &HostEntry, ssh_auth_sock: Option<String>) -> Vec<AuthMethod> {
    if host.identities_only {
        return host
            .identity_files
            .iter()
            .cloned()
            .map(AuthMethod::IdentityFile)
            .collect();
    }

    let mut methods = Vec::new();
    if should_try_agent(ssh_auth_sock.as_deref()) {
        methods.push(AuthMethod::Agent);
    }
    methods.extend(
        host.identity_files
            .iter()
            .cloned()
            .map(AuthMethod::IdentityFile),
    );
    methods
}

fn should_try_agent(ssh_auth_sock: Option<&str>) -> bool {
    if ssh_auth_sock.is_some_and(|value| !value.is_empty()) {
        return true;
    }

    // Windows OpenSSH uses a well-known named pipe even when SSH_AUTH_SOCK is absent.
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::ssh_config::HostEntry;

    use super::{AuthMethod, auth_plan};

    fn host(identity_files: Vec<PathBuf>, identities_only: bool) -> HostEntry {
        HostEntry {
            alias: "prod".to_string(),
            hostname: "prod.example.com".to_string(),
            user: None,
            port: 22,
            identity_files,
            identities_only,
            forward_agent: false,
            unsupported_directives: Vec::new(),
        }
    }

    #[test]
    fn tries_agent_before_identity_files() {
        let host = host(vec![PathBuf::from("/home/alice/.ssh/id_ed25519")], false);

        assert_eq!(
            auth_plan(&host, Some("/tmp/ssh-agent.sock".to_string())),
            vec![
                AuthMethod::Agent,
                AuthMethod::IdentityFile(PathBuf::from("/home/alice/.ssh/id_ed25519")),
            ]
        );
    }

    #[test]
    fn identities_only_disables_agent() {
        let host = host(vec![PathBuf::from("/home/alice/.ssh/id_ed25519")], true);

        assert_eq!(
            auth_plan(&host, Some("/tmp/ssh-agent.sock".to_string())),
            vec![AuthMethod::IdentityFile(PathBuf::from(
                "/home/alice/.ssh/id_ed25519"
            ))]
        );
    }

    #[test]
    fn empty_ssh_auth_sock_does_not_add_agent() {
        let host = host(vec![PathBuf::from("/home/alice/.ssh/id_ed25519")], false);

        #[cfg(not(windows))]
        assert_eq!(
            auth_plan(&host, Some(String::new())),
            vec![AuthMethod::IdentityFile(PathBuf::from(
                "/home/alice/.ssh/id_ed25519"
            ))]
        );

        #[cfg(windows)]
        assert_eq!(
            auth_plan(&host, Some(String::new())),
            vec![
                AuthMethod::Agent,
                AuthMethod::IdentityFile(PathBuf::from("/home/alice/.ssh/id_ed25519"))
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_tries_default_agent_pipe_when_ssh_auth_sock_is_missing() {
        let host = host(vec![PathBuf::from("C:/Users/alice/.ssh/id_ed25519")], false);

        assert_eq!(
            auth_plan(&host, None),
            vec![
                AuthMethod::Agent,
                AuthMethod::IdentityFile(PathBuf::from("C:/Users/alice/.ssh/id_ed25519"))
            ]
        );
    }
}
