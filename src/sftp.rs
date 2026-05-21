use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{AppError, AppResult};
use crate::settings::HostKeyPolicy;
use crate::ssh_client::connect_authenticated;
use crate::ssh_config::HostEntry;

const DOWNLOAD_CHUNK_SIZE: usize = 8192;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteEntry {
    pub filename: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct SftpService {
    host_key_policy: HostKeyPolicy,
}

impl SftpService {
    pub fn new() -> Self {
        Self::with_host_key_policy(HostKeyPolicy::Strict)
    }

    pub fn with_host_key_policy(policy: HostKeyPolicy) -> Self {
        Self {
            host_key_policy: policy,
        }
    }

    pub async fn list(&self, host: HostEntry, path: String) -> AppResult<Vec<RemoteEntry>> {
        let sftp = self.open_sftp(host).await?;
        let entries = sftp.read_dir(path).await.map_err(sftp_error)?;

        Ok(entries
            .map(|entry| {
                let metadata = entry.metadata();
                RemoteEntry {
                    filename: entry.file_name(),
                    is_dir: metadata.is_dir(),
                    size: metadata.size,
                }
            })
            .collect())
    }

    pub async fn upload(&self, host: HostEntry, path: String, bytes: Vec<u8>) -> AppResult<()> {
        let sftp = self.open_sftp(host).await?;
        let mut file = sftp.create(path).await.map_err(sftp_error)?;
        file.write_all(&bytes).await.map_err(sftp_error)?;
        file.shutdown().await.map_err(sftp_error)
    }

    pub async fn download(
        &self,
        host: HostEntry,
        path: String,
        max_bytes: usize,
    ) -> AppResult<Vec<u8>> {
        let sftp = self.open_sftp(host).await?;
        let mut file = sftp.open(path).await.map_err(sftp_error)?;
        let mut bytes = Vec::new();
        let mut chunk = vec![0; DOWNLOAD_CHUNK_SIZE];

        loop {
            let read = match file.read(&mut chunk).await {
                Ok(read) => read,
                Err(error) => {
                    let _ = file.shutdown().await;
                    return Err(sftp_error(error));
                }
            };
            if read == 0 {
                break;
            }
            if let Err(error) = append_download_chunk_limited(&mut bytes, &chunk[..read], max_bytes)
            {
                let _ = file.shutdown().await;
                return Err(error);
            }
        }

        file.shutdown().await.map_err(sftp_error)?;
        Ok(bytes)
    }

    pub async fn remove(&self, host: HostEntry, path: String) -> AppResult<()> {
        let sftp = self.open_sftp(host).await?;
        sftp.remove_file(path).await.map_err(sftp_error)
    }

    pub async fn mkdir(&self, host: HostEntry, path: String) -> AppResult<()> {
        let sftp = self.open_sftp(host).await?;
        sftp.create_dir(path).await.map_err(sftp_error)
    }

    async fn open_sftp(&self, host: HostEntry) -> AppResult<russh_sftp::client::SftpSession> {
        let host_alias = host.alias.clone();
        let session = connect_authenticated(host, self.host_key_policy.clone()).await?;
        let channel =
            session
                .channel_open_session()
                .await
                .map_err(|error| AppError::ConnectionFailed {
                    host: host_alias.clone(),
                    message: error.to_string(),
                })?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|error| AppError::ConnectionFailed {
                host: host_alias,
                message: error.to_string(),
            })?;

        russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .map_err(sftp_error)
    }
}

impl Default for SftpService {
    fn default() -> Self {
        Self::new()
    }
}

fn sftp_error(error: impl std::fmt::Display) -> AppError {
    AppError::SftpFailed {
        message: error.to_string(),
    }
}

fn append_download_chunk_limited(bytes: &mut Vec<u8>, chunk: &[u8], limit: usize) -> AppResult<()> {
    if bytes.len().saturating_add(chunk.len()) > limit {
        return Err(AppError::OutputLimitExceeded { limit });
    }

    bytes.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::error::AppError;

    #[test]
    fn append_download_chunk_limited_rejects_chunk_that_would_exceed_limit() {
        let mut bytes = b"abcd".to_vec();

        let err = super::append_download_chunk_limited(&mut bytes, b"ef", 5).unwrap_err();

        assert!(matches!(err, AppError::OutputLimitExceeded { limit: 5 }));
        assert_eq!(bytes, b"abcd");
    }
}
