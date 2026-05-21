use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::error::{AppError, AppResult};
use crate::sessions::{ForwardTask, RemoteForwardCancel, SessionRegistry};
use crate::settings::HostKeyPolicy;
use crate::ssh_client::{
    RemoteForwardTarget, connect_authenticated, connect_authenticated_for_remote_forward,
};
use crate::ssh_config::HostEntry;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardHandle {
    pub id: String,
    pub bind_host: String,
    pub bind_port: u16,
}

#[derive(Clone, Debug)]
pub struct ForwardingService {
    host_key_policy: HostKeyPolicy,
    registry: SessionRegistry,
}

impl ForwardingService {
    pub fn new() -> Self {
        Self::with_host_key_policy(HostKeyPolicy::Strict)
    }

    pub fn with_host_key_policy(policy: HostKeyPolicy) -> Self {
        Self::with_registry(policy, SessionRegistry::default())
    }

    pub fn with_registry(host_key_policy: HostKeyPolicy, registry: SessionRegistry) -> Self {
        Self {
            host_key_policy,
            registry,
        }
    }

    pub async fn forward_local(
        &self,
        host: HostEntry,
        bind_host: String,
        bind_port: u16,
        remote_host: String,
        remote_port: u16,
    ) -> AppResult<ForwardHandle> {
        let listener = bind_listener(&bind_host, bind_port).await?;
        let actual_port = listener.local_addr().map_err(forward_io_error)?.port();
        let session = Arc::new(connect_authenticated(host, self.host_key_policy.clone()).await?);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, peer_addr)) = accepted else {
                            break;
                        };
                        let session = session.clone();
                        let remote_host = remote_host.clone();
                        spawn_tracked_forward_task(&mut connections, async move {
                            let originator = peer_addr.ip().to_string();
                            let Ok(channel) = session
                                .channel_open_direct_tcpip(
                                    remote_host,
                                    u32::from(remote_port),
                                    originator,
                                    u32::from(peer_addr.port()),
                                )
                                .await
                            else {
                                return;
                            };
                            bridge_tcp_to_channel(socket, channel).await;
                        });
                    }
                    Some(_) = connections.join_next() => {}
                }
            }
        });
        let id = self.registry.insert_forward(ForwardTask::new(task)).await;
        Ok(ForwardHandle {
            id: id.as_str().to_string(),
            bind_host,
            bind_port: actual_port,
        })
    }

    pub async fn forward_remote(
        &self,
        host: HostEntry,
        bind_host: String,
        bind_port: u16,
        local_host: String,
        local_port: u16,
    ) -> AppResult<ForwardHandle> {
        let remote_forward = connect_authenticated_for_remote_forward(
            host,
            self.host_key_policy.clone(),
            RemoteForwardTarget::new(local_host, local_port),
        )
        .await?;
        let session = remote_forward.session;
        let actual_port = session
            .tcpip_forward(bind_host.clone(), u32::from(bind_port))
            .await
            .map_err(|error| AppError::ForwardFailed {
                message: error.to_string(),
            })?;
        let task = tokio::spawn(
            remote_forward
                .bridge_tasks
                .run(remote_forward.bridge_task_requests),
        );
        let bind_port = reported_remote_bind_port(bind_port, actual_port);
        let id = self
            .registry
            .insert_forward(ForwardTask::new_remote(
                task,
                session,
                RemoteForwardCancel {
                    bind_host: bind_host.clone(),
                    bind_port,
                },
            ))
            .await;
        Ok(ForwardHandle {
            id: id.as_str().to_string(),
            bind_host,
            bind_port,
        })
    }

    pub async fn forward_dynamic(
        &self,
        host: HostEntry,
        bind_host: String,
        bind_port: u16,
    ) -> AppResult<ForwardHandle> {
        let listener = bind_listener(&bind_host, bind_port).await?;
        let actual_port = listener.local_addr().map_err(forward_io_error)?.port();
        let session = Arc::new(connect_authenticated(host, self.host_key_policy.clone()).await?);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, peer_addr)) = accepted else {
                            break;
                        };
                        let session = session.clone();
                        spawn_tracked_forward_task(&mut connections, async move {
                            let Ok((mut socket, target)) = accept_socks5_connect(socket).await else {
                                return;
                            };
                            let originator = peer_addr.ip().to_string();
                            let channel = match session
                                .channel_open_direct_tcpip(
                                    target.host,
                                    u32::from(target.port),
                                    originator,
                                    u32::from(peer_addr.port()),
                                )
                                .await
                            {
                                Ok(channel) => channel,
                                Err(_) => {
                                    let _ = write_socks5_reply(&mut socket, 0x01).await;
                                    return;
                                }
                            };
                            if write_socks5_reply(&mut socket, 0x00).await.is_err() {
                                return;
                            }
                            bridge_tcp_to_channel(socket, channel).await;
                        });
                    }
                    Some(_) = connections.join_next() => {}
                }
            }
        });
        let id = self.registry.insert_forward(ForwardTask::new(task)).await;
        Ok(ForwardHandle {
            id: id.as_str().to_string(),
            bind_host,
            bind_port: actual_port,
        })
    }

    pub async fn close_forward(&self, forward_id: &str) -> AppResult<bool> {
        self.registry
            .take_forward(forward_id)
            .await?
            .close()
            .await?;
        Ok(true)
    }
}

impl Default for ForwardingService {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Eq, PartialEq)]
struct SocksTarget {
    host: String,
    port: u16,
}

async fn bind_listener(bind_host: &str, bind_port: u16) -> AppResult<TcpListener> {
    TcpListener::bind((bind_host, bind_port))
        .await
        .map_err(forward_io_error)
}

async fn accept_socks5_connect(mut socket: TcpStream) -> AppResult<(TcpStream, SocksTarget)> {
    let mut greeting = [0_u8; 2];
    socket
        .read_exact(&mut greeting)
        .await
        .map_err(forward_io_error)?;
    if greeting[0] != 0x05 {
        return Err(AppError::ForwardFailed {
            message: "unsupported SOCKS version".to_string(),
        });
    }
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    socket
        .read_exact(&mut methods)
        .await
        .map_err(forward_io_error)?;
    if !methods.contains(&0x00) {
        socket
            .write_all(&[0x05, 0xff])
            .await
            .map_err(forward_io_error)?;
        return Err(AppError::ForwardFailed {
            message: "SOCKS client did not offer no-auth method".to_string(),
        });
    }
    socket
        .write_all(&[0x05, 0x00])
        .await
        .map_err(forward_io_error)?;

    let mut head = [0_u8; 4];
    socket
        .read_exact(&mut head)
        .await
        .map_err(forward_io_error)?;
    let address_len = match head[3] {
        0x01 => 4,
        0x03 => {
            let mut len = [0_u8; 1];
            socket
                .read_exact(&mut len)
                .await
                .map_err(forward_io_error)?;
            usize::from(len[0])
        }
        0x04 => 16,
        _ => {
            let _ = write_socks5_reply(&mut socket, 0x08).await;
            return Err(AppError::ForwardFailed {
                message: "unsupported SOCKS address type".to_string(),
            });
        }
    };
    let mut request = head.to_vec();
    if head[3] == 0x03 {
        request.push(u8::try_from(address_len).unwrap_or(0));
    }
    let mut rest = vec![0_u8; address_len + 2];
    socket
        .read_exact(&mut rest)
        .await
        .map_err(forward_io_error)?;
    request.extend(rest);
    let target = parse_socks5_connect(&request)?;
    Ok((socket, target))
}

fn parse_socks5_connect(request: &[u8]) -> AppResult<SocksTarget> {
    if request.len() < 7 || request[0] != 0x05 || request[1] != 0x01 || request[2] != 0x00 {
        return Err(AppError::ForwardFailed {
            message: "invalid SOCKS5 CONNECT request".to_string(),
        });
    }

    let (host, port_offset) = match request[3] {
        0x01 if request.len() >= 10 => (
            Ipv4Addr::new(request[4], request[5], request[6], request[7]).to_string(),
            8,
        ),
        0x03 if request.len() >= 7 => {
            let len = usize::from(request[4]);
            if request.len() < 5 + len + 2 {
                return Err(AppError::ForwardFailed {
                    message: "truncated SOCKS5 domain request".to_string(),
                });
            }
            let host = std::str::from_utf8(&request[5..5 + len])
                .map_err(|error| AppError::ForwardFailed {
                    message: format!("invalid SOCKS5 domain: {error}"),
                })?
                .to_string();
            (host, 5 + len)
        }
        0x04 if request.len() >= 22 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&request[4..20]);
            (Ipv6Addr::from(octets).to_string(), 20)
        }
        _ => {
            return Err(AppError::ForwardFailed {
                message: "unsupported SOCKS5 address type".to_string(),
            });
        }
    };
    let port = u16::from_be_bytes([request[port_offset], request[port_offset + 1]]);
    Ok(SocksTarget { host, port })
}

fn socks5_reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

async fn write_socks5_reply(socket: &mut TcpStream, code: u8) -> AppResult<()> {
    socket
        .write_all(&socks5_reply(code))
        .await
        .map_err(forward_io_error)
}

fn reported_remote_bind_port(requested_port: u16, server_port: u32) -> u16 {
    if requested_port == 0 {
        u16::try_from(server_port).unwrap_or(requested_port)
    } else {
        requested_port
    }
}

async fn bridge_tcp_to_channel(mut socket: TcpStream, channel: russh::Channel<russh::client::Msg>) {
    let mut stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
}

fn spawn_tracked_forward_task<F>(tasks: &mut JoinSet<()>, future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    tasks.spawn(future);
}

fn forward_io_error(error: std::io::Error) -> AppError {
    AppError::ForwardFailed {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn socks5_connect_parser_accepts_domain_name_target() {
        let request = [
            0x05, 0x01, 0x00, 0x03, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
            b'o', b'm', 0x01, 0xbb,
        ];

        let target = super::parse_socks5_connect(&request).unwrap();

        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
    }

    #[test]
    fn socks5_connect_parser_accepts_ipv4_target() {
        let request = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90];

        let target = super::parse_socks5_connect(&request).unwrap();

        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8080);
    }

    #[test]
    fn socks5_connect_parser_rejects_non_connect_command() {
        let request = [0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90];

        assert!(super::parse_socks5_connect(&request).is_err());
    }

    #[tokio::test]
    async fn socks5_connect_accept_does_not_send_success_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            super::accept_socks5_connect(socket).await.unwrap()
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90,
            ])
            .await
            .unwrap();

        let mut method_selection = [0_u8; 2];
        client.read_exact(&mut method_selection).await.unwrap();
        let (_, target) = server.await.unwrap();
        let mut unexpected_reply = [0_u8; 10];

        assert_eq!(method_selection, [0x05, 0x00]);
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8080);
        let extra_read = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            client.read_exact(&mut unexpected_reply),
        )
        .await;
        assert!(!matches!(extra_read, Ok(Ok(_))));
    }

    #[test]
    fn reported_remote_bind_port_preserves_requested_nonzero_port() {
        assert_eq!(super::reported_remote_bind_port(2222, 0), 2222);
    }

    #[test]
    fn reported_remote_bind_port_uses_server_allocated_zero_port() {
        assert_eq!(super::reported_remote_bind_port(0, 40222), 40222);
    }

    #[tokio::test]
    async fn tracked_forward_connection_tasks_are_aborted_when_parent_exits() {
        use std::{sync::Arc, time::Duration};
        use tokio::sync::Notify;

        let started = Arc::new(Notify::new());
        let child_was_aborted = Arc::new(Notify::new());
        let task_started = started.clone();
        let task_child_was_aborted = child_was_aborted.clone();
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            super::spawn_tracked_forward_task(&mut tasks, {
                let started = task_started.clone();
                let child_was_aborted = task_child_was_aborted.clone();
                async move {
                    started.notify_one();
                    struct AbortNotifier(Arc<Notify>);
                    impl Drop for AbortNotifier {
                        fn drop(&mut self) {
                            self.0.notify_one();
                        }
                    }
                    let _notifier = AbortNotifier(child_was_aborted);
                    std::future::pending::<()>().await;
                }
            });
            std::future::pending::<()>().await;
        });

        started.notified().await;
        task.abort();

        tokio::time::timeout(Duration::from_secs(1), child_was_aborted.notified())
            .await
            .expect("tracked child task should be aborted with parent");
    }
}
