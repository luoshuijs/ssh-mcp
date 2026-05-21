use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::ChannelMsg;
use russh::client;
use russh::keys::ssh_key::HashAlg;
use russh::keys::{PrivateKeyWithHashAlg, load_public_key, load_secret_key};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::auth::{AuthMethod, auth_plan};
use crate::error::{AppError, AppResult};
use crate::host_key::{check_store_path, default_store_path};
use crate::sessions::{SessionRegistry, ShellBuffer, ShellId};
use crate::settings::HostKeyPolicy;
use crate::ssh_config::HostEntry;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
    pub timed_out: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub closed: bool,
    pub timed_out: bool,
    pub overflowed: bool,
}

struct OpenShellParts {
    session: client::Handle<ClientHandler>,
    read_half: russh::ChannelReadHalf,
    write_half: russh::ChannelWriteHalf<russh::client::Msg>,
}

#[derive(Clone, Debug)]
pub struct SshClient {
    host_key_policy: HostKeyPolicy,
}

impl SshClient {
    pub fn new() -> Self {
        Self::with_host_key_policy(HostKeyPolicy::Strict)
    }

    pub fn with_host_key_policy(host_key_policy: HostKeyPolicy) -> Self {
        Self { host_key_policy }
    }

    pub async fn run_command(
        &self,
        host: HostEntry,
        command: String,
        timeout_ms: Option<u64>,
        max_output_bytes: usize,
    ) -> AppResult<CommandOutput> {
        run_command_with_russh(
            host,
            command,
            timeout_ms,
            max_output_bytes,
            self.host_key_policy.clone(),
        )
        .await
    }

    pub async fn open_shell(
        &self,
        host: HostEntry,
        registry: &SessionRegistry,
        pty: bool,
        timeout_ms: Option<u64>,
        max_buffer_bytes: usize,
    ) -> AppResult<ShellId> {
        let open = open_shell_remote_parts(host, self.host_key_policy.clone(), pty);
        let parts = match timeout_ms {
            Some(timeout_ms) => tokio::time::timeout(Duration::from_millis(timeout_ms), open)
                .await
                .map_err(|_| AppError::CommandTimeout { timeout_ms })?,
            None => open.await,
        }?;

        let shell = Arc::new(tokio::sync::Mutex::new(ShellBuffer {
            session: Some(parts.session),
            max_buffer_bytes,
            write_half: Some(Arc::new(parts.write_half)),
            ..ShellBuffer::default()
        }));
        let reader_task = tokio::spawn(read_shell_channel(parts.read_half, shell.clone()));
        shell.lock().await.reader_task = Some(reader_task);

        Ok(registry.insert_shell_arc(shell).await)
    }

    pub async fn write_shell(
        &self,
        registry: &SessionRegistry,
        shell_id: &str,
        data: String,
    ) -> AppResult<usize> {
        let shell = registry.get_shell(shell_id).await?;
        let write_half = {
            let shell = shell.lock().await;
            if shell.closed {
                return Err(AppError::SessionNotFound {
                    id: shell_id.to_string(),
                });
            }
            shell
                .write_half
                .clone()
                .ok_or_else(|| AppError::SessionNotFound {
                    id: shell_id.to_string(),
                })?
        };

        write_half
            .data(data.as_bytes())
            .await
            .map_err(|error| AppError::ConnectionFailed {
                host: shell_id.to_string(),
                message: error.to_string(),
            })?;
        Ok(data.len())
    }

    pub async fn read_shell(
        &self,
        registry: &SessionRegistry,
        shell_id: &str,
        timeout_ms: Option<u64>,
        max_bytes: usize,
    ) -> AppResult<ShellOutput> {
        let shell = registry.get_shell(shell_id).await?;
        let deadline =
            timeout_ms.map(|timeout_ms| Instant::now() + Duration::from_millis(timeout_ms));

        loop {
            let output = {
                let mut shell = shell.lock().await;
                drain_shell_buffer(&mut shell, max_bytes)?
            };

            if !output.stdout.is_empty() || !output.stderr.is_empty() || output.closed {
                return Ok(output);
            }

            if let Some(deadline) = deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(ShellOutput {
                        timed_out: true,
                        ..output
                    });
                }

                let remaining = deadline.saturating_duration_since(now);
                tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    pub async fn close_shell(&self, registry: &SessionRegistry, shell_id: &str) -> AppResult<bool> {
        let shell = registry.get_shell(shell_id).await?;
        let (reader_task, write_half) = {
            let mut shell = shell.lock().await;
            shell.closed = true;
            (shell.reader_task.take(), shell.write_half.take())
        };
        let _ = registry.remove_shell(shell_id).await?;

        if let Some(reader_task) = reader_task {
            reader_task.abort();
        }
        if let Some(write_half) = write_half {
            let _ = write_half.eof().await;
            let _ = write_half.close().await;
        }
        Ok(true)
    }
}

impl Default for SshClient {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ClientHandler {
    host_key_host: String,
    host_key_policy: HostKeyPolicy,
    remote_forward_target: Option<Arc<RemoteForwardTarget>>,
}

type RemoteForwardBridgeFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type RemoteForwardBridgeSender = mpsc::UnboundedSender<RemoteForwardBridgeFuture>;

#[derive(Clone, Debug)]
pub(crate) struct RemoteForwardTarget {
    pub(crate) local_host: String,
    pub(crate) local_port: u16,
    bridge_tasks: Option<RemoteForwardBridgeSender>,
}

pub(crate) struct RemoteForwardSession {
    pub(crate) session: client::Handle<ClientHandler>,
    pub(crate) bridge_tasks: RemoteForwardBridgeTasks,
    pub(crate) bridge_task_requests: mpsc::UnboundedReceiver<RemoteForwardBridgeFuture>,
}

pub(crate) struct RemoteForwardBridgeTasks {
    tasks: JoinSet<()>,
}

impl RemoteForwardTarget {
    pub(crate) fn new(local_host: String, local_port: u16) -> Self {
        Self {
            local_host,
            local_port,
            bridge_tasks: None,
        }
    }
}

impl RemoteForwardBridgeTasks {
    pub(crate) fn new() -> Self {
        Self {
            tasks: JoinSet::new(),
        }
    }

    pub(crate) fn spawn<F>(&mut self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(future);
    }

    pub(crate) async fn run(
        mut self,
        mut requests: mpsc::UnboundedReceiver<RemoteForwardBridgeFuture>,
    ) {
        loop {
            tokio::select! {
                request = requests.recv() => {
                    let Some(request) = request else {
                        break;
                    };
                    self.spawn(request);
                }
                Some(_) = self.tasks.join_next(), if !self.tasks.is_empty() => {}
            }
        }
    }
}

impl ClientHandler {
    fn new(host_key_host: String, host_key_policy: HostKeyPolicy) -> Self {
        Self {
            host_key_host,
            host_key_policy,
            remote_forward_target: None,
        }
    }

    fn with_remote_forward_target(
        host_key_host: String,
        host_key_policy: HostKeyPolicy,
        remote_forward_target: RemoteForwardTarget,
    ) -> Self {
        Self {
            host_key_host,
            host_key_policy,
            remote_forward_target: Some(Arc::new(remote_forward_target)),
        }
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        check_trusted_host_key(
            &self.host_key_host,
            server_public_key,
            &self.host_key_policy,
        )
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let Some(target) = self.remote_forward_target.clone() else {
            return Ok(());
        };
        let Some(bridge_tasks) = target.bridge_tasks.clone() else {
            return Ok(());
        };

        let _ = bridge_tasks.send(Box::pin(async move {
            let Ok(mut local) =
                TcpStream::connect((target.local_host.as_str(), target.local_port)).await
            else {
                return;
            };
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut local, &mut stream).await;
        }));
        Ok(())
    }
}

fn check_trusted_host_key(
    host: &str,
    server_public_key: &russh::keys::ssh_key::PublicKey,
    policy: &HostKeyPolicy,
) -> Result<bool, russh::Error> {
    if matches!(policy, HostKeyPolicy::InsecureAcceptAny) {
        return Ok(true);
    }

    let fingerprint = server_public_key.fingerprint(HashAlg::Sha256).to_string();
    let path = default_store_path();
    if let Err(error) = check_store_path(&path, host, &fingerprint, policy) {
        return match error {
            AppError::HostKeyRejected { .. } => Ok(false),
            error => Err(russh::Error::InvalidConfig(error.to_string())),
        };
    }

    Ok(true)
}

fn connect_error(host: String, error: russh::Error) -> AppError {
    if matches!(error, russh::Error::UnknownKey) {
        AppError::HostKeyRejected { host }
    } else {
        AppError::ConnectionFailed {
            host,
            message: error.to_string(),
        }
    }
}

async fn run_command_with_russh(
    host: HostEntry,
    command: String,
    timeout_ms: Option<u64>,
    max_output_bytes: usize,
    host_key_policy: HostKeyPolicy,
) -> AppResult<CommandOutput> {
    let session = connect_authenticated(host.clone(), host_key_policy).await?;

    let mut channel =
        session
            .channel_open_session()
            .await
            .map_err(|error| AppError::ConnectionFailed {
                host: host.alias.clone(),
                message: error.to_string(),
            })?;
    channel
        .exec(true, command)
        .await
        .map_err(|error| AppError::ConnectionFailed {
            host: host.alias.clone(),
            message: error.to_string(),
        })?;

    let mut output = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_status: None,
        timed_out: false,
    };
    let mut bytes_seen = 0;

    let read_result = async {
        read_channel_messages(&mut channel, &mut output, max_output_bytes, &mut bytes_seen).await
    };

    match timeout_ms {
        Some(timeout_ms) => {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), read_result).await {
                Ok(result) => {
                    if let Err(error) = result {
                        let _ = channel.close().await;
                        return Err(error);
                    }
                }
                Err(_) => {
                    output.timed_out = true;
                    let _ = channel.close().await;
                }
            }
        }
        None => {
            if let Err(error) = read_result.await {
                let _ = channel.close().await;
                return Err(error);
            }
        }
    }

    Ok(output)
}

pub(crate) async fn connect_authenticated(
    host: HostEntry,
    host_key_policy: HostKeyPolicy,
) -> AppResult<client::Handle<ClientHandler>> {
    let user = host
        .user
        .clone()
        .ok_or_else(|| AppError::ConnectionFailed {
            host: host.alias.clone(),
            message: "missing SSH user".to_string(),
        })?;

    let config = Arc::new(client::Config::default());
    let mut session = client::connect(
        config,
        (host.hostname.as_str(), host.port),
        ClientHandler::new(host.alias.clone(), host_key_policy),
    )
    .await
    .map_err(|error| connect_error(host.alias.clone(), error))?;

    authenticate(&mut session, &host, &user).await?;
    Ok(session)
}

pub(crate) async fn connect_authenticated_for_remote_forward(
    host: HostEntry,
    host_key_policy: HostKeyPolicy,
    mut remote_forward_target: RemoteForwardTarget,
) -> AppResult<RemoteForwardSession> {
    let user = host
        .user
        .clone()
        .ok_or_else(|| AppError::ConnectionFailed {
            host: host.alias.clone(),
            message: "missing SSH user".to_string(),
        })?;

    let (bridge_tasks, bridge_task_requests) = mpsc::unbounded_channel();
    remote_forward_target.bridge_tasks = Some(bridge_tasks);
    let config = Arc::new(client::Config::default());
    let mut session = client::connect(
        config,
        (host.hostname.as_str(), host.port),
        ClientHandler::with_remote_forward_target(
            host.alias.clone(),
            host_key_policy,
            remote_forward_target,
        ),
    )
    .await
    .map_err(|error| connect_error(host.alias.clone(), error))?;

    authenticate(&mut session, &host, &user).await?;
    Ok(RemoteForwardSession {
        session,
        bridge_tasks: RemoteForwardBridgeTasks::new(),
        bridge_task_requests,
    })
}

async fn authenticate(
    session: &mut client::Handle<ClientHandler>,
    host: &HostEntry,
    user: &str,
) -> AppResult<()> {
    let mut failure_messages = Vec::new();

    for method in auth_plan(host, std::env::var("SSH_AUTH_SOCK").ok()) {
        let authenticated = match method {
            AuthMethod::IdentityFile(path) => {
                match authenticate_identity_file(session, user, &path).await {
                    Ok(authenticated) => authenticated,
                    Err(error) => {
                        failure_messages.push(format!(
                            "identity file {}: {}",
                            path.display(),
                            error
                        ));
                        false
                    }
                }
            }
            AuthMethod::Agent => match authenticate_with_agent(session, host, user).await {
                Ok(authenticated) => authenticated,
                Err(error) => {
                    failure_messages.push(format!("agent: {error}"));
                    false
                }
            },
        };

        if authenticated {
            return Ok(());
        }
    }

    let host = if failure_messages.is_empty() {
        host.alias.clone()
    } else {
        format!("{} ({})", host.alias, failure_messages.join("; "))
    };
    Err(AppError::AuthFailed { host })
}

async fn authenticate_identity_file(
    session: &mut client::Handle<ClientHandler>,
    user: &str,
    path: &std::path::Path,
) -> Result<bool, String> {
    let key = load_secret_key(path, None).map_err(|error| error.to_string())?;
    let hash_alg = session
        .best_supported_rsa_hash()
        .await
        .map_err(|error| error.to_string())?
        .flatten();
    let result = session
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
        .await
        .map_err(|error| error.to_string())?;

    Ok(result.success())
}

#[cfg(unix)]
async fn authenticate_with_agent(
    session: &mut client::Handle<ClientHandler>,
    host: &HostEntry,
    user: &str,
) -> Result<bool, String> {
    let mut agent = russh::keys::agent::client::AgentClient::connect_env()
        .await
        .map_err(|error| error.to_string())?;
    let identities = agent
        .request_identities()
        .await
        .map_err(|error| error.to_string())?;
    for identity in ordered_agent_identities(identities, preferred_agent_identities(host)) {
        let key = identity.public_key().into_owned();
        let hash_alg = session
            .best_supported_rsa_hash()
            .await
            .map_err(|error| error.to_string())?
            .flatten();
        let result = session
            .authenticate_publickey_with(user, key, hash_alg, &mut agent)
            .await
            .map_err(|error| error.to_string())?;
        if result.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(windows)]
async fn authenticate_with_agent(
    session: &mut client::Handle<ClientHandler>,
    host: &HostEntry,
    user: &str,
) -> Result<bool, String> {
    let sock = windows_agent_pipe(std::env::var("SSH_AUTH_SOCK").ok().as_deref());
    let mut agent = russh::keys::agent::client::AgentClient::connect_named_pipe(sock)
        .await
        .map_err(|error| error.to_string())?;
    let identities = agent
        .request_identities()
        .await
        .map_err(|error| error.to_string())?;
    for identity in ordered_agent_identities(identities, preferred_agent_identities(host)) {
        let key = identity.public_key().into_owned();
        let hash_alg = session
            .best_supported_rsa_hash()
            .await
            .map_err(|error| error.to_string())?
            .flatten();
        let result = session
            .authenticate_publickey_with(user, key, hash_alg, &mut agent)
            .await
            .map_err(|error| error.to_string())?;
        if result.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(windows)]
fn windows_agent_pipe(ssh_auth_sock: Option<&str>) -> String {
    ssh_auth_sock
        .filter(|value| !value.is_empty())
        .unwrap_or(r"\\.\pipe\openssh-ssh-agent")
        .to_string()
}

fn preferred_agent_identities(host: &HostEntry) -> Vec<russh::keys::ssh_key::PublicKey> {
    host.identity_files
        .iter()
        .filter_map(|path| load_public_key(path).ok())
        .collect()
}

fn ordered_agent_identities(
    identities: Vec<russh::keys::agent::AgentIdentity>,
    preferred: Vec<russh::keys::ssh_key::PublicKey>,
) -> Vec<russh::keys::agent::AgentIdentity> {
    if preferred.is_empty() {
        return identities;
    }

    ordered_by_preference(identities, |identity| {
        let public_key = identity.public_key();
        preferred
            .iter()
            .any(|preferred| public_key.as_ref() == preferred)
    })
}

fn ordered_by_preference<T: Clone>(
    identities: Vec<T>,
    is_preferred: impl Fn(&T) -> bool,
) -> Vec<T> {
    let mut ordered = Vec::with_capacity(identities.len());
    ordered.extend(
        identities
            .iter()
            .filter(|identity| is_preferred(identity))
            .cloned(),
    );
    ordered.extend(
        identities
            .into_iter()
            .filter(|identity| !is_preferred(identity)),
    );
    ordered
}

async fn read_channel_messages(
    channel: &mut russh::Channel<russh::client::Msg>,
    output: &mut CommandOutput,
    max_output_bytes: usize,
    bytes_seen: &mut usize,
) -> AppResult<()> {
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                append_limited(&mut output.stdout, &data, max_output_bytes, bytes_seen)?;
            }
            ChannelMsg::ExtendedData { ext: 1, data } => {
                append_limited(&mut output.stderr, &data, max_output_bytes, bytes_seen)?;
            }
            ChannelMsg::ExitStatus { exit_status } => {
                output.exit_status = Some(exit_status);
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    let _ = channel.close().await;
    Ok(())
}

fn append_limited(
    output: &mut String,
    bytes: &[u8],
    limit: usize,
    bytes_seen: &mut usize,
) -> AppResult<()> {
    let next_size = bytes_seen.saturating_add(bytes.len());
    if next_size > limit {
        return Err(AppError::OutputLimitExceeded { limit });
    }

    output.push_str(&String::from_utf8_lossy(bytes));
    *bytes_seen = next_size;
    Ok(())
}

fn drain_shell_buffer(shell: &mut ShellBuffer, max_bytes: usize) -> AppResult<ShellOutput> {
    let mut output = ShellOutput {
        stdout: String::new(),
        stderr: String::new(),
        closed: shell.closed,
        timed_out: false,
        overflowed: shell.overflowed,
    };
    let mut bytes_seen = 0;

    drain_bytes(
        &mut shell.stdout,
        &mut output.stdout,
        max_bytes,
        &mut bytes_seen,
    )?;
    drain_bytes(
        &mut shell.stderr,
        &mut output.stderr,
        max_bytes,
        &mut bytes_seen,
    )?;

    Ok(output)
}

fn drain_bytes(
    source: &mut Vec<u8>,
    output: &mut String,
    max_bytes: usize,
    bytes_seen: &mut usize,
) -> AppResult<()> {
    let remaining = max_bytes.saturating_sub(*bytes_seen);
    let take = remaining.min(source.len());
    if take == 0 {
        return Ok(());
    }

    let bytes: Vec<u8> = source.drain(..take).collect();
    append_limited(output, &bytes, max_bytes, bytes_seen)
}

async fn read_shell_channel(
    mut read_half: russh::ChannelReadHalf,
    shell: Arc<tokio::sync::Mutex<ShellBuffer>>,
) {
    let mut overflow_write_half = None;
    while let Some(message) = read_half.wait().await {
        let mut shell = shell.lock().await;
        match message {
            ChannelMsg::Data { data } if append_shell_buffer_limited(&mut shell, &data, false) => {
                overflow_write_half = shell.write_half.clone();
            }
            ChannelMsg::ExtendedData { ext: 1, data }
                if append_shell_buffer_limited(&mut shell, &data, true) =>
            {
                overflow_write_half = shell.write_half.clone();
            }
            ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { ext: 1, .. } => {}
            ChannelMsg::Eof | ChannelMsg::Close => {
                shell.closed = true;
                break;
            }
            _ => {}
        }

        if overflow_write_half.is_some() {
            break;
        }
    }

    if let Some(write_half) = overflow_write_half {
        let _ = write_half.eof().await;
        let _ = write_half.close().await;
    }

    shell.lock().await.closed = true;
}

fn append_shell_buffer_limited(shell: &mut ShellBuffer, bytes: &[u8], is_stderr: bool) -> bool {
    let buffered = shell.stdout.len().saturating_add(shell.stderr.len());
    let remaining = shell.max_buffer_bytes.saturating_sub(buffered);
    let take = remaining.min(bytes.len());
    if take > 0 {
        shell_output_buffer(shell, is_stderr).extend_from_slice(&bytes[..take]);
    }

    if take < bytes.len() {
        shell.closed = true;
        shell.overflowed = true;
        return true;
    }

    false
}

async fn open_shell_remote_parts(
    host: HostEntry,
    host_key_policy: HostKeyPolicy,
    pty: bool,
) -> AppResult<OpenShellParts> {
    let host_alias = host.alias.clone();
    let session = connect_authenticated(host, host_key_policy).await?;
    let channel =
        session
            .channel_open_session()
            .await
            .map_err(|error| AppError::ConnectionFailed {
                host: host_alias.clone(),
                message: error.to_string(),
            })?;

    if pty {
        channel
            .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
            .await
            .map_err(|error| AppError::ConnectionFailed {
                host: host_alias.clone(),
                message: error.to_string(),
            })?;
    }

    channel
        .request_shell(true)
        .await
        .map_err(|error| AppError::ConnectionFailed {
            host: host_alias,
            message: error.to_string(),
        })?;

    let (read_half, write_half) = channel.split();
    Ok(OpenShellParts {
        session,
        read_half,
        write_half,
    })
}

fn shell_output_buffer(shell: &mut ShellBuffer, is_stderr: bool) -> &mut Vec<u8> {
    if is_stderr {
        &mut shell.stderr
    } else {
        &mut shell.stdout
    }
}

#[cfg(test)]
mod tests {
    use crate::error::AppError;

    #[cfg(windows)]
    #[test]
    fn windows_agent_pipe_defaults_when_ssh_auth_sock_is_missing() {
        assert_eq!(
            super::windows_agent_pipe(None),
            r"\\.\pipe\openssh-ssh-agent"
        );
    }

    #[test]
    fn ordered_agent_identities_prioritizes_configured_public_keys() {
        let identities = vec!["git", "jp", "sg", "github"];
        let ordered = super::ordered_by_preference(identities, |identity| *identity == "sg");

        assert_eq!(ordered, vec!["sg", "git", "jp", "github"]);
    }

    #[test]
    fn append_limited_tracks_combined_stdout_and_stderr_limit() {
        let mut stdout = String::new();
        let mut stderr = String::new();

        super::append_limited(&mut stdout, b"abc", 6, &mut 0).unwrap();
        super::append_limited(&mut stderr, b"def", 6, &mut 3).unwrap();

        assert_eq!(stdout, "abc");
        assert_eq!(stderr, "def");
    }

    #[test]
    fn append_limited_rejects_combined_output_over_limit() {
        let mut output = String::new();
        let err = super::append_limited(&mut output, b"abcd", 3, &mut 0).unwrap_err();

        assert!(matches!(err, AppError::OutputLimitExceeded { limit: 3 }));
        assert!(output.is_empty());
    }

    #[test]
    fn drain_shell_buffer_leaves_remainder_for_later_reads() {
        let mut shell = super::ShellBuffer {
            stdout: b"abcdef".to_vec(),
            ..super::ShellBuffer::default()
        };

        let first = super::drain_shell_buffer(&mut shell, 3).unwrap();
        let second = super::drain_shell_buffer(&mut shell, 3).unwrap();

        assert_eq!(first.stdout, "abc");
        assert_eq!(first.stderr, "");
        assert!(!first.closed);
        assert!(!first.timed_out);
        assert_eq!(second.stdout, "def");
        assert_eq!(shell.stdout, b"");
    }

    #[test]
    fn drain_shell_buffer_carries_overflow_state_to_output() {
        let mut shell = super::ShellBuffer {
            closed: true,
            overflowed: true,
            ..super::ShellBuffer::default()
        };

        let output = super::drain_shell_buffer(&mut shell, 3).unwrap();

        assert!(output.closed);
        assert!(output.overflowed);
    }

    #[tokio::test]
    async fn read_shell_times_out_when_no_buffered_output_arrives() {
        let registry = super::SessionRegistry::default();
        let shell_id = registry.insert_shell(super::ShellBuffer::default()).await;

        let output = super::SshClient::default()
            .read_shell(&registry, shell_id.as_str(), Some(1), 1024)
            .await
            .unwrap();

        assert_eq!(output.stdout, "");
        assert_eq!(output.stderr, "");
        assert!(!output.closed);
        assert!(output.timed_out);
    }

    #[test]
    fn append_shell_buffer_limited_caps_combined_stdout_and_stderr() {
        let mut shell = super::ShellBuffer {
            max_buffer_bytes: 5,
            ..super::ShellBuffer::default()
        };

        super::append_shell_buffer_limited(&mut shell, b"abc", false);
        super::append_shell_buffer_limited(&mut shell, b"def", true);

        assert_eq!(shell.stdout, b"abc");
        assert_eq!(shell.stderr, b"de");
        assert_eq!(shell.stdout.len() + shell.stderr.len(), 5);
        assert!(shell.closed);
        assert!(shell.overflowed);
    }

    #[test]
    fn append_shell_buffer_limited_zero_limit_overflows_without_buffering() {
        let mut shell = super::ShellBuffer::default();

        super::append_shell_buffer_limited(&mut shell, b"abc", false);

        assert_eq!(shell.stdout, b"");
        assert_eq!(shell.stderr, b"");
        assert!(shell.closed);
        assert!(shell.overflowed);
    }

    #[tokio::test]
    async fn remote_forward_bridge_tasks_are_aborted_when_owner_is_aborted() {
        use std::{sync::Arc, time::Duration};
        use tokio::sync::Notify;

        let started = Arc::new(Notify::new());
        let aborted = Arc::new(Notify::new());
        let owner_started = started.clone();
        let owner_aborted = aborted.clone();
        let owner = tokio::spawn(async move {
            let mut tasks = super::RemoteForwardBridgeTasks::new();
            tasks.spawn({
                let owner_started = owner_started.clone();
                let owner_aborted = owner_aborted.clone();
                async move {
                    owner_started.notify_one();
                    struct AbortNotifier(Arc<Notify>);
                    impl Drop for AbortNotifier {
                        fn drop(&mut self) {
                            self.0.notify_one();
                        }
                    }
                    let _notifier = AbortNotifier(owner_aborted);
                    std::future::pending::<()>().await;
                }
            });
            std::future::pending::<()>().await;
        });

        started.notified().await;
        owner.abort();

        tokio::time::timeout(Duration::from_secs(1), aborted.notified())
            .await
            .expect("remote forward bridge task should be aborted with owner");
    }
}
