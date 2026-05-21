use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("SSH config was not found at {path}")]
    ConfigNotFound { path: String },
    #[error("failed to read SSH config at {path}: {message}")]
    ConfigReadFailed { path: String, message: String },
    #[error("host '{host}' was not found in SSH config")]
    HostNotFound { host: String },
    #[error("unsupported SSH config directive '{directive}' affects host '{host}'")]
    UnsupportedConfig { host: String, directive: String },
    #[error("authentication failed for host '{host}'")]
    AuthFailed { host: String },
    #[error("host key was rejected for host '{host}'")]
    HostKeyRejected { host: String },
    #[error("host key trust store is locked at {path}")]
    HostKeyStoreLocked { path: String },
    #[error("connection failed for host '{host}': {message}")]
    ConnectionFailed { host: String, message: String },
    #[error("command timed out after {timeout_ms} ms")]
    CommandTimeout { timeout_ms: u64 },
    #[error("output exceeded limit of {limit} bytes")]
    OutputLimitExceeded { limit: usize },
    #[error("session '{id}' was not found")]
    SessionNotFound { id: String },
    #[error("SFTP operation failed: {message}")]
    SftpFailed { message: String },
    #[error("forwarding operation failed: {message}")]
    ForwardFailed { message: String },
    #[error("invalid runtime setting {name}: {value}")]
    InvalidSetting { name: String, value: String },
}

pub type AppResult<T> = Result<T, AppError>;
