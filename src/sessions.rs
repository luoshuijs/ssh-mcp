use std::collections::HashMap;
use std::sync::Arc;

use tokio::{sync::Mutex, task::JoinHandle};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::ssh_client::ClientHandler;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ShellId(String);

impl ShellId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ForwardId(String);

impl ForwardId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ForwardId {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ForwardTask {
    task: JoinHandle<()>,
    remote_cancel: Option<RemoteForwardCancel>,
    remote_session: Option<russh::client::Handle<ClientHandler>>,
}

impl std::fmt::Debug for ForwardTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardTask")
            .field("remote_cancel", &self.remote_cancel)
            .field("has_remote_session", &self.remote_session.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteForwardCancel {
    pub bind_host: String,
    pub bind_port: u16,
}

impl ForwardTask {
    pub fn new(task: JoinHandle<()>) -> Self {
        Self {
            task,
            remote_cancel: None,
            remote_session: None,
        }
    }

    pub(crate) fn new_remote(
        task: JoinHandle<()>,
        session: russh::client::Handle<ClientHandler>,
        remote_cancel: RemoteForwardCancel,
    ) -> Self {
        Self {
            task,
            remote_cancel: Some(remote_cancel),
            remote_session: Some(session),
        }
    }

    #[cfg(test)]
    fn new_remote_cancel(task: JoinHandle<()>, remote_cancel: RemoteForwardCancel) -> Self {
        Self {
            task,
            remote_cancel: Some(remote_cancel),
            remote_session: None,
        }
    }

    pub fn remote_cancel(&self) -> Option<&RemoteForwardCancel> {
        self.remote_cancel.as_ref()
    }

    pub fn abort(self) {
        self.task.abort();
    }

    pub async fn close(self) -> AppResult<()> {
        if let (Some(session), Some(cancel)) = (&self.remote_session, &self.remote_cancel)
            && let Err(error) = session
                .cancel_tcpip_forward(cancel.bind_host.clone(), u32::from(cancel.bind_port))
                .await
        {
            self.task.abort();
            return Err(AppError::ForwardFailed {
                message: error.to_string(),
            });
        }

        self.abort();
        Ok(())
    }
}

impl Default for ShellId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
pub struct ShellBuffer {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub closed: bool,
    pub max_buffer_bytes: usize,
    pub overflowed: bool,
    pub(crate) session: Option<russh::client::Handle<ClientHandler>>,
    pub(crate) reader_task: Option<JoinHandle<()>>,
    pub(crate) write_half: Option<Arc<russh::ChannelWriteHalf<russh::client::Msg>>>,
}

impl std::fmt::Debug for ShellBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellBuffer")
            .field("stdout", &self.stdout)
            .field("stderr", &self.stderr)
            .field("closed", &self.closed)
            .field("max_buffer_bytes", &self.max_buffer_bytes)
            .field("overflowed", &self.overflowed)
            .field("has_session", &self.session.is_some())
            .field("has_reader_task", &self.reader_task.is_some())
            .field("has_write_half", &self.write_half.is_some())
            .finish()
    }
}

#[derive(Clone, Default, Debug)]
pub struct SessionRegistry {
    shells: Arc<Mutex<HashMap<String, Arc<Mutex<ShellBuffer>>>>>,
    forwards: Arc<Mutex<HashMap<String, ForwardTask>>>,
}

impl SessionRegistry {
    pub async fn insert_shell(&self, buffer: ShellBuffer) -> ShellId {
        self.insert_shell_arc(Arc::new(Mutex::new(buffer))).await
    }

    pub async fn insert_shell_arc(&self, shell: Arc<Mutex<ShellBuffer>>) -> ShellId {
        let id = ShellId::new();
        self.shells
            .lock()
            .await
            .insert(id.as_str().to_string(), shell);
        id
    }

    pub async fn get_shell(&self, id: &str) -> AppResult<Arc<Mutex<ShellBuffer>>> {
        self.shells
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::SessionNotFound { id: id.to_string() })
    }

    pub async fn remove_shell(&self, id: &str) -> AppResult<ShellBuffer> {
        let shell = self
            .shells
            .lock()
            .await
            .remove(id)
            .ok_or_else(|| AppError::SessionNotFound { id: id.to_string() })?;

        let mut shell = shell.lock().await;
        Ok(ShellBuffer {
            stdout: std::mem::take(&mut shell.stdout),
            stderr: std::mem::take(&mut shell.stderr),
            closed: shell.closed,
            max_buffer_bytes: shell.max_buffer_bytes,
            overflowed: shell.overflowed,
            session: shell.session.take(),
            reader_task: shell.reader_task.take(),
            write_half: shell.write_half.take(),
        })
    }

    pub async fn insert_forward(&self, task: ForwardTask) -> ForwardId {
        let id = ForwardId::new();
        self.forwards
            .lock()
            .await
            .insert(id.as_str().to_string(), task);
        id
    }

    pub async fn remove_forward(&self, id: &str) -> AppResult<()> {
        let task = self.take_forward(id).await?;
        task.abort();
        Ok(())
    }

    pub async fn take_forward(&self, id: &str) -> AppResult<ForwardTask> {
        let task = self
            .forwards
            .lock()
            .await
            .remove(id)
            .ok_or_else(|| AppError::SessionNotFound { id: id.to_string() })?;
        Ok(task)
    }
}

#[cfg(test)]
mod tests {
    use crate::error::AppError;

    use super::*;

    #[tokio::test]
    async fn insert_shell_returns_unique_id_and_remove_returns_buffer() {
        let registry = SessionRegistry::default();

        let first = registry
            .insert_shell(ShellBuffer {
                stdout: b"hello".to_vec(),
                stderr: b"warning".to_vec(),
                closed: false,
                ..ShellBuffer::default()
            })
            .await;
        let second = registry.insert_shell(ShellBuffer::default()).await;

        assert_ne!(first, second);
        assert!(!first.as_str().is_empty());

        let buffer = registry.remove_shell(first.as_str()).await.unwrap();
        assert_eq!(buffer.stdout, b"hello");
        assert_eq!(buffer.stderr, b"warning");
        assert!(!buffer.closed);
    }

    #[tokio::test]
    async fn remove_shell_returns_session_not_found_for_unknown_id() {
        let registry = SessionRegistry::default();

        let error = registry.remove_shell("missing").await.unwrap_err();

        assert!(matches!(error, AppError::SessionNotFound { id } if id == "missing"));
    }

    #[tokio::test]
    async fn insert_shell_arc_registers_prebuilt_shell_without_rewrapping() {
        let registry = SessionRegistry::default();
        let shell = Arc::new(Mutex::new(ShellBuffer {
            stdout: b"ready".to_vec(),
            ..ShellBuffer::default()
        }));

        let id = registry.insert_shell_arc(shell.clone()).await;

        let stored = registry.get_shell(id.as_str()).await.unwrap();
        assert!(Arc::ptr_eq(&stored, &shell));
    }

    #[tokio::test]
    async fn insert_forward_returns_unique_id_and_remove_aborts_task() {
        let registry = SessionRegistry::default();
        let first_task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let first_abort_handle = first_task.abort_handle();
        let second_task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let second_abort_handle = second_task.abort_handle();

        let first = registry.insert_forward(ForwardTask::new(first_task)).await;
        let second = registry.insert_forward(ForwardTask::new(second_task)).await;

        assert_ne!(first, second);
        assert!(!first.as_str().is_empty());

        registry.remove_forward(first.as_str()).await.unwrap();
        tokio::task::yield_now().await;

        assert!(first_abort_handle.is_finished());
        assert!(!second_abort_handle.is_finished());
        second_abort_handle.abort();
    }

    #[tokio::test]
    async fn remove_forward_returns_session_not_found_for_unknown_id() {
        let registry = SessionRegistry::default();

        let error = registry.remove_forward("missing").await.unwrap_err();

        assert!(matches!(error, AppError::SessionNotFound { id } if id == "missing"));
    }

    #[tokio::test]
    async fn remote_forward_task_records_cancel_metadata() {
        let registry = SessionRegistry::default();
        let task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let abort_handle = task.abort_handle();

        let id = registry
            .insert_forward(ForwardTask::new_remote_cancel(
                task,
                RemoteForwardCancel {
                    bind_host: "127.0.0.1".to_string(),
                    bind_port: 2222,
                },
            ))
            .await;

        let forward = registry.take_forward(id.as_str()).await.unwrap();
        let cancel = forward.remote_cancel().unwrap();

        assert_eq!(cancel.bind_host, "127.0.0.1");
        assert_eq!(cancel.bind_port, 2222);

        forward.abort();
        tokio::task::yield_now().await;
        assert!(abort_handle.is_finished());
    }

    #[tokio::test]
    async fn local_forward_task_has_no_cancel_metadata() {
        let registry = SessionRegistry::default();
        let task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });

        let id = registry.insert_forward(ForwardTask::new(task)).await;
        let forward = registry.take_forward(id.as_str()).await.unwrap();

        assert!(forward.remote_cancel().is_none());
        forward.abort();
    }
}
