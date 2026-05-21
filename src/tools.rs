use std::path::Path;

use rmcp::{
    ErrorData as McpError, ServerHandler,
    handler::server::{wrapper::Json, wrapper::Parameters},
    model::{CallToolResult, Content, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::error::AppError;
use crate::forwarding::{ForwardHandle, ForwardingService};
use crate::settings::Settings;
use crate::sftp::{RemoteEntry, SftpService};
use crate::ssh_client::SshClient;

#[derive(Clone)]
pub struct SshMcpServer {
    state: AppState,
}

impl SshMcpServer {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListHostsRequest {}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct HostInfo {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: i32,
    pub identity_files: Vec<String>,
    pub identities_only: bool,
    pub forward_agent: bool,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct ListHostsResponse {
    pub hosts: Vec<HostInfo>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandRequest {
    pub host: String,
    pub command: String,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RunCommandResponse {
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
    pub timed_out: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenShellRequest {
    pub host: String,
    pub pty: Option<bool>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct OpenShellResponse {
    pub shell_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteShellRequest {
    pub shell_id: String,
    pub data: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct WriteShellResponse {
    pub accepted_bytes: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadShellRequest {
    pub shell_id: String,
    pub timeout_ms: Option<u64>,
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ReadShellResponse {
    pub stdout: String,
    pub stderr: String,
    pub closed: bool,
    pub timed_out: bool,
    pub overflowed: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseShellRequest {
    pub shell_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CloseShellResponse {
    pub closed: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpPathRequest {
    pub host: String,
    pub path: String,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct SftpEntryInfo {
    pub filename: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct SftpListResponse {
    pub entries: Vec<SftpEntryInfo>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpUploadRequest {
    pub host: String,
    pub local_path: String,
    pub remote_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpDownloadRequest {
    pub host: String,
    pub remote_path: String,
    pub local_path: String,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct SftpDownloadResponse {
    pub success: bool,
    pub bytes_written: usize,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct SftpSuccessResponse {
    pub success: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ForwardLocalRequest {
    pub host: String,
    pub bind_host: String,
    pub bind_port: i32,
    pub remote_host: String,
    pub remote_port: i32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ForwardRemoteRequest {
    pub host: String,
    pub bind_host: String,
    pub bind_port: i32,
    pub local_host: String,
    pub local_port: i32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ForwardDynamicRequest {
    pub host: String,
    pub bind_host: String,
    pub bind_port: i32,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct ForwardResponse {
    pub forward_id: String,
    pub bind_host: String,
    pub bind_port: i32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseForwardRequest {
    pub forward_id: String,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct CloseForwardResponse {
    pub closed: bool,
}

#[tool_router]
impl SshMcpServer {
    #[tool(name = "list_hosts", description = "List SSH hosts from .ssh/config")]
    pub async fn list_hosts(
        &self,
        Parameters(_request): Parameters<ListHostsRequest>,
    ) -> Json<ListHostsResponse> {
        Json(ListHostsResponse {
            hosts: self
                .state
                .ssh_config
                .hosts()
                .iter()
                .map(|host| HostInfo {
                    alias: host.alias.clone(),
                    hostname: host.hostname.clone(),
                    user: host.user.clone(),
                    port: i32::from(host.port),
                    identity_files: host
                        .identity_files
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect(),
                    identities_only: host.identities_only,
                    forward_agent: host.forward_agent,
                })
                .collect(),
        })
    }

    #[tool(name = "run_command", description = "Run a command on an SSH host")]
    pub async fn run_command(
        &self,
        Parameters(request): Parameters<RunCommandRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = self
            .state
            .ssh_config
            .resolve(&request.host)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let max_output_bytes = effective_max_output_bytes(&request, &self.state.settings);
        let output = SshClient::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .run_command(host, request.command, request.timeout_ms, max_output_bytes)
            .await
            .map_err(app_error_tool_result);

        let output = match output {
            Ok(output) => output,
            Err(result) => return Ok(result),
        };

        let content = Content::json(RunCommandResponse {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_status: output.exit_status,
            timed_out: output.timed_out,
        })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(name = "open_shell", description = "Open an interactive SSH shell")]
    pub async fn open_shell(
        &self,
        Parameters(request): Parameters<OpenShellRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = self
            .state
            .ssh_config
            .resolve(&request.host)
            .map_err(app_error_tool_result);
        let host = match host {
            Ok(host) => host,
            Err(result) => return Ok(result),
        };
        let shell_id = SshClient::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .open_shell(
                host,
                &self.state.sessions,
                request.pty.unwrap_or(false),
                request.timeout_ms,
                self.state.settings.max_output_bytes,
            )
            .await
            .map_err(app_error_tool_result);

        let shell_id = match shell_id {
            Ok(shell_id) => shell_id,
            Err(result) => return Ok(result),
        };

        let content = Content::json(OpenShellResponse {
            shell_id: shell_id.as_str().to_string(),
        })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(
        name = "write_shell",
        description = "Write data to an interactive SSH shell"
    )]
    pub async fn write_shell(
        &self,
        Parameters(request): Parameters<WriteShellRequest>,
    ) -> Result<CallToolResult, McpError> {
        let accepted_bytes =
            SshClient::with_host_key_policy(self.state.settings.host_key_policy.clone())
                .write_shell(&self.state.sessions, &request.shell_id, request.data)
                .await
                .map_err(app_error_tool_result);

        let accepted_bytes = match accepted_bytes {
            Ok(accepted_bytes) => accepted_bytes,
            Err(result) => return Ok(result),
        };

        let content = Content::json(WriteShellResponse { accepted_bytes })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(
        name = "read_shell",
        description = "Read data from an interactive SSH shell"
    )]
    pub async fn read_shell(
        &self,
        Parameters(request): Parameters<ReadShellRequest>,
    ) -> Result<CallToolResult, McpError> {
        let max_bytes = effective_read_shell_max_bytes(&request, &self.state.settings);
        let timeout_ms = effective_read_shell_timeout_ms(&request, &self.state.settings);
        let output = SshClient::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .read_shell(
                &self.state.sessions,
                &request.shell_id,
                timeout_ms,
                max_bytes,
            )
            .await
            .map_err(app_error_tool_result);

        let output = match output {
            Ok(output) => output,
            Err(result) => return Ok(result),
        };

        let content = Content::json(ReadShellResponse {
            stdout: output.stdout,
            stderr: output.stderr,
            closed: output.closed,
            timed_out: output.timed_out,
            overflowed: output.overflowed,
        })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(name = "close_shell", description = "Close an interactive SSH shell")]
    pub async fn close_shell(
        &self,
        Parameters(request): Parameters<CloseShellRequest>,
    ) -> Result<CallToolResult, McpError> {
        let closed = SshClient::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .close_shell(&self.state.sessions, &request.shell_id)
            .await
            .map_err(app_error_tool_result);

        let closed = match closed {
            Ok(closed) => closed,
            Err(result) => return Ok(result),
        };

        let content = Content::json(CloseShellResponse { closed })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(name = "sftp_list", description = "List a remote directory over SFTP")]
    pub async fn sftp_list(
        &self,
        Parameters(request): Parameters<SftpPathRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let entries =
            SftpService::with_host_key_policy(self.state.settings.host_key_policy.clone())
                .list(host, request.path)
                .await
                .map_err(app_error_tool_result);
        let entries = match entries {
            Ok(entries) => entries,
            Err(result) => return Ok(result),
        };

        let content = Content::json(SftpListResponse {
            entries: entries.into_iter().map(SftpEntryInfo::from).collect(),
        })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(name = "sftp_upload", description = "Upload a local file over SFTP")]
    pub async fn sftp_upload(
        &self,
        Parameters(request): Parameters<SftpUploadRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let bytes = match read_sftp_upload_file(
            &request.local_path,
            self.state.settings.max_transfer_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let result = SftpService::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .upload(host, request.remote_path, bytes)
            .await
            .map_err(app_error_tool_result);
        if let Err(result) = result {
            return Ok(result);
        }

        let content = Content::json(SftpSuccessResponse { success: true })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(
        name = "sftp_download",
        description = "Download a remote file over SFTP to a local path"
    )]
    pub async fn sftp_download(
        &self,
        Parameters(request): Parameters<SftpDownloadRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let bytes = SftpService::with_host_key_policy(self.state.settings.host_key_policy.clone())
            .download(
                host,
                request.remote_path,
                self.state.settings.max_transfer_bytes,
            )
            .await
            .map_err(app_error_tool_result);
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(result) => return Ok(result),
        };
        let bytes_written = match write_sftp_download_file(
            &request.local_path,
            &bytes,
            self.state.settings.max_transfer_bytes,
        ) {
            Ok(bytes_written) => bytes_written,
            Err(error) => return Ok(app_error_tool_result(error)),
        };

        let content = Content::json(SftpDownloadResponse {
            success: true,
            bytes_written,
        })?;
        Ok(CallToolResult::success(vec![content]))
    }

    #[tool(name = "sftp_remove", description = "Remove a remote file over SFTP")]
    pub async fn sftp_remove(
        &self,
        Parameters(request): Parameters<SftpPathRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.sftp_success(request, SftpOperation::Remove).await
    }

    #[tool(
        name = "sftp_mkdir",
        description = "Create a remote directory over SFTP"
    )]
    pub async fn sftp_mkdir(
        &self,
        Parameters(request): Parameters<SftpPathRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.sftp_success(request, SftpOperation::Mkdir).await
    }

    #[tool(
        name = "forward_local",
        description = "Open a local SSH TCP port forward"
    )]
    pub async fn forward_local(
        &self,
        Parameters(request): Parameters<ForwardLocalRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let bind_port = match tool_port(request.bind_port) {
            Ok(port) => port,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let remote_port = match tool_port(request.remote_port) {
            Ok(port) => port,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let handle = forwarding_service(&self.state)
            .forward_local(
                host,
                request.bind_host,
                bind_port,
                request.remote_host,
                remote_port,
            )
            .await
            .map_err(app_error_tool_result);
        forward_tool_result(handle)
    }

    #[tool(
        name = "forward_remote",
        description = "Open a remote SSH TCP port forward"
    )]
    pub async fn forward_remote(
        &self,
        Parameters(request): Parameters<ForwardRemoteRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let bind_port = match tool_port(request.bind_port) {
            Ok(port) => port,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let local_port = match tool_port(request.local_port) {
            Ok(port) => port,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let handle = forwarding_service(&self.state)
            .forward_remote(
                host,
                request.bind_host,
                bind_port,
                request.local_host,
                local_port,
            )
            .await
            .map_err(app_error_tool_result);
        forward_tool_result(handle)
    }

    #[tool(
        name = "forward_dynamic",
        description = "Open a dynamic SOCKS5 SSH port forward"
    )]
    pub async fn forward_dynamic(
        &self,
        Parameters(request): Parameters<ForwardDynamicRequest>,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let bind_port = match tool_port(request.bind_port) {
            Ok(port) => port,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let handle = forwarding_service(&self.state)
            .forward_dynamic(host, request.bind_host, bind_port)
            .await
            .map_err(app_error_tool_result);
        forward_tool_result(handle)
    }

    #[tool(name = "close_forward", description = "Close an SSH port forward")]
    pub async fn close_forward(
        &self,
        Parameters(request): Parameters<CloseForwardRequest>,
    ) -> Result<CallToolResult, McpError> {
        let closed = forwarding_service(&self.state)
            .close_forward(&request.forward_id)
            .await
            .map_err(app_error_tool_result);
        let closed = match closed {
            Ok(closed) => closed,
            Err(result) => return Ok(result),
        };
        let content = Content::json(CloseForwardResponse { closed })?;
        Ok(CallToolResult::success(vec![content]))
    }
}

impl SshMcpServer {
    async fn sftp_success(
        &self,
        request: SftpPathRequest,
        operation: SftpOperation,
    ) -> Result<CallToolResult, McpError> {
        let host = match self.state.ssh_config.resolve(&request.host) {
            Ok(host) => host,
            Err(error) => return Ok(app_error_tool_result(error)),
        };
        let service =
            SftpService::with_host_key_policy(self.state.settings.host_key_policy.clone());
        let result = match operation {
            SftpOperation::Remove => service.remove(host, request.path).await,
            SftpOperation::Mkdir => service.mkdir(host, request.path).await,
        }
        .map_err(app_error_tool_result);
        if let Err(result) = result {
            return Ok(result);
        }

        let content = Content::json(SftpSuccessResponse { success: true })?;
        Ok(CallToolResult::success(vec![content]))
    }
}

enum SftpOperation {
    Remove,
    Mkdir,
}

impl From<RemoteEntry> for SftpEntryInfo {
    fn from(entry: RemoteEntry) -> Self {
        Self {
            filename: entry.filename,
            is_dir: entry.is_dir,
            size: entry.size,
        }
    }
}

fn effective_max_output_bytes(request: &RunCommandRequest, settings: &Settings) -> usize {
    request
        .max_output_bytes
        .unwrap_or(settings.max_output_bytes)
        .min(settings.max_output_bytes)
}

fn effective_read_shell_max_bytes(request: &ReadShellRequest, settings: &Settings) -> usize {
    request.max_bytes.unwrap_or(settings.max_output_bytes)
}

fn effective_read_shell_timeout_ms(request: &ReadShellRequest, settings: &Settings) -> Option<u64> {
    Some(
        request
            .timeout_ms
            .unwrap_or(settings.session_idle_timeout_ms),
    )
}

fn read_sftp_upload_file(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>, AppError> {
    let path = path.as_ref();
    let metadata = std::fs::metadata(path).map_err(|error| AppError::SftpFailed {
        message: format!(
            "failed to read local file metadata {}: {error}",
            path.display()
        ),
    })?;
    ensure_sftp_transfer_within_limit(metadata.len() as usize, limit)?;

    let bytes = std::fs::read(path).map_err(|error| AppError::SftpFailed {
        message: format!("failed to read local file {}: {error}", path.display()),
    })?;
    ensure_sftp_transfer_within_limit(bytes.len(), limit)?;
    Ok(bytes)
}

fn write_sftp_download_file(
    path: impl AsRef<Path>,
    bytes: &[u8],
    limit: usize,
) -> Result<usize, AppError> {
    let path = path.as_ref();
    ensure_sftp_transfer_within_limit(bytes.len(), limit)?;
    std::fs::write(path, bytes).map_err(|error| AppError::SftpFailed {
        message: format!("failed to write local file {}: {error}", path.display()),
    })?;
    Ok(bytes.len())
}

fn ensure_sftp_transfer_within_limit(size: usize, limit: usize) -> Result<(), AppError> {
    if size > limit {
        return Err(AppError::OutputLimitExceeded { limit });
    }

    Ok(())
}

fn tool_port(port: i32) -> Result<u16, AppError> {
    u16::try_from(port).map_err(|_| AppError::ForwardFailed {
        message: format!("port {port} is outside the valid range 0-65535"),
    })
}

fn forwarding_service(state: &AppState) -> ForwardingService {
    ForwardingService::with_registry(
        state.settings.host_key_policy.clone(),
        state.sessions.clone(),
    )
}

fn forward_tool_result(
    handle: Result<ForwardHandle, CallToolResult>,
) -> Result<CallToolResult, McpError> {
    let handle = match handle {
        Ok(handle) => handle,
        Err(result) => return Ok(result),
    };
    let content = Content::json(ForwardResponse {
        forward_id: handle.id,
        bind_host: handle.bind_host,
        bind_port: i32::from(handle.bind_port),
    })?;
    Ok(CallToolResult::success(vec![content]))
}

fn app_error_tool_result(error: AppError) -> CallToolResult {
    CallToolResult::error(vec![Content::text(error.to_string())])
}

#[tool_handler]
impl ServerHandler for SshMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::{error::AppError, settings::Settings, ssh_config::SshConfig};

    #[tokio::test]
    async fn list_hosts_maps_ssh_config_entries_to_response() {
        let ssh_config = SshConfig::parse(
            "Host prod\n    HostName prod.example.com\n    User deploy\n    Port 2222\n    IdentityFile ~/.ssh/id_prod\n    IdentitiesOnly yes\n    ForwardAgent yes\n",
            Path::new("/home/alice"),
        )
        .unwrap();
        let server = SshMcpServer::new(AppState::with_parts(Settings::default(), ssh_config));

        let Json(response) = server.list_hosts(Parameters(ListHostsRequest {})).await;

        let expected_identity = PathBuf::from("/home/alice")
            .join(".ssh/id_prod")
            .display()
            .to_string();

        assert_eq!(
            response,
            ListHostsResponse {
                hosts: vec![HostInfo {
                    alias: "prod".to_string(),
                    hostname: "prod.example.com".to_string(),
                    user: Some("deploy".to_string()),
                    port: 2222,
                    identity_files: vec![expected_identity],
                    identities_only: true,
                    forward_agent: true,
                }],
            }
        );
    }

    #[test]
    fn run_command_request_defaults_max_output_bytes_from_settings() {
        let settings = Settings {
            max_output_bytes: 4096,
            ..Settings::default()
        };
        let request = RunCommandRequest {
            host: "prod".to_string(),
            command: "uptime".to_string(),
            timeout_ms: None,
            max_output_bytes: None,
        };

        assert_eq!(super::effective_max_output_bytes(&request, &settings), 4096);
    }

    #[test]
    fn run_command_request_uses_explicit_max_output_bytes_below_settings_cap() {
        let settings = Settings {
            max_output_bytes: 4096,
            ..Settings::default()
        };
        let request = RunCommandRequest {
            host: "prod".to_string(),
            command: "uptime".to_string(),
            timeout_ms: None,
            max_output_bytes: Some(2048),
        };

        assert_eq!(super::effective_max_output_bytes(&request, &settings), 2048);
    }

    #[test]
    fn run_command_request_caps_explicit_max_output_bytes_to_settings() {
        let settings = Settings {
            max_output_bytes: 4096,
            ..Settings::default()
        };
        let request = RunCommandRequest {
            host: "prod".to_string(),
            command: "uptime".to_string(),
            timeout_ms: None,
            max_output_bytes: Some(8192),
        };

        assert_eq!(super::effective_max_output_bytes(&request, &settings), 4096);
    }

    #[test]
    fn tool_port_accepts_valid_port() {
        assert_eq!(super::tool_port(65_535).unwrap(), 65_535);
    }

    #[test]
    fn tool_port_rejects_out_of_range_port() {
        assert!(matches!(
            super::tool_port(65_536),
            Err(AppError::ForwardFailed { .. })
        ));
    }

    #[test]
    fn tool_port_rejects_negative_port() {
        assert!(matches!(
            super::tool_port(-1),
            Err(AppError::ForwardFailed { .. })
        ));
    }

    #[test]
    fn read_shell_request_defaults_max_bytes_from_settings() {
        let settings = Settings {
            max_output_bytes: 4096,
            ..Settings::default()
        };
        let request = ReadShellRequest {
            shell_id: "shell-1".to_string(),
            timeout_ms: None,
            max_bytes: None,
        };

        assert_eq!(
            super::effective_read_shell_max_bytes(&request, &settings),
            4096
        );
    }

    #[test]
    fn read_shell_request_uses_explicit_max_bytes() {
        let request = ReadShellRequest {
            shell_id: "shell-1".to_string(),
            timeout_ms: None,
            max_bytes: Some(128),
        };

        assert_eq!(
            super::effective_read_shell_max_bytes(&request, &Settings::default()),
            128
        );
    }

    #[test]
    fn read_shell_request_defaults_timeout_from_settings() {
        let settings = Settings {
            session_idle_timeout_ms: 12_345,
            ..Settings::default()
        };
        let request = ReadShellRequest {
            shell_id: "shell-1".to_string(),
            timeout_ms: None,
            max_bytes: None,
        };

        assert_eq!(
            super::effective_read_shell_timeout_ms(&request, &settings),
            Some(12_345)
        );
    }

    #[test]
    fn read_shell_request_preserves_explicit_timeout() {
        let request = ReadShellRequest {
            shell_id: "shell-1".to_string(),
            timeout_ms: Some(250),
            max_bytes: None,
        };

        assert_eq!(
            super::effective_read_shell_timeout_ms(&request, &Settings::default()),
            Some(250)
        );
    }

    #[test]
    fn read_shell_response_exposes_timeout_flag() {
        let response = ReadShellResponse {
            stdout: String::new(),
            stderr: String::new(),
            closed: false,
            timed_out: true,
            overflowed: false,
        };

        assert!(response.timed_out);
    }

    #[test]
    fn read_shell_response_exposes_overflow_flag() {
        let response = ReadShellResponse {
            stdout: String::new(),
            stderr: String::new(),
            closed: true,
            timed_out: false,
            overflowed: true,
        };

        assert!(response.overflowed);
    }

    #[test]
    fn read_sftp_upload_file_reads_local_file_under_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload.txt");
        std::fs::write(&path, b"hello").unwrap();

        let bytes = super::read_sftp_upload_file(&path, 5).unwrap();

        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn read_sftp_upload_file_rejects_local_file_over_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload.txt");
        std::fs::write(&path, b"hello").unwrap();

        let err = super::read_sftp_upload_file(&path, 4).unwrap_err();

        assert!(matches!(err, AppError::OutputLimitExceeded { limit: 4 }));
    }

    #[test]
    fn write_sftp_download_file_writes_local_file_under_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download.txt");

        let bytes_written = super::write_sftp_download_file(&path, b"hello", 5).unwrap();

        assert_eq!(bytes_written, 5);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
    }

    #[test]
    fn write_sftp_download_file_rejects_payload_over_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download.txt");

        let err = super::write_sftp_download_file(&path, b"hello", 4).unwrap_err();

        assert!(matches!(err, AppError::OutputLimitExceeded { limit: 4 }));
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn open_shell_returns_tool_error_when_host_is_not_found() {
        let server = SshMcpServer::new(AppState::with_parts(
            Settings::default(),
            SshConfig::default(),
        ));

        let result = server
            .open_shell(Parameters(OpenShellRequest {
                host: "missing".to_string(),
                pty: None,
                timeout_ms: None,
            }))
            .await
            .unwrap();

        assert_eq!(result.is_error, Some(true));
        assert_eq!(result.content.len(), 1);
    }

    #[test]
    fn app_errors_convert_to_tool_error_results() {
        let result = super::app_error_tool_result(AppError::AuthFailed {
            host: "prod".to_string(),
        });

        assert_eq!(result.is_error, Some(true));
        assert_eq!(result.content.len(), 1);
    }
}
