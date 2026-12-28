//! Owned ECS IPv4 transport. Only host-attested task leases select network policy.
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use locallycloud_compute::youki::{original_tcp_destination, YoukiRuntime};
use locallycloud_ec2::{Ec2Handler, InstanceRuntime, PrivateTargetOwner, TaskNetworkLease};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::ecs_guest::TaskEndpointTransport;
use crate::ecs_runtime::TaskConnector;

const MAX_CONNECTIONS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const NON_PRIVATE_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);
const POLICY_REFRESH_INTERVAL: Duration = Duration::from_millis(250);

pub struct NetworkEndpoints {
    workers: Vec<JoinHandle<()>>,
}

struct NetworkContext {
    ec2: Arc<Ec2Handler>,
    account: String,
    region: String,
    source: Arc<TaskNetworkLease>,
    tasks: TaskConnector,
    instances: Arc<dyn InstanceRuntime>,
    private_api: locallycloud_ec2::private_api::PrivateApiTransport,
    task_endpoint: TaskEndpointTransport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Destination {
    Private {
        owner: PrivateTargetOwner,
        endpoint: std::net::SocketAddr,
    },
    Public(SocketAddrV4),
}

impl NetworkContext {
    fn destination(&self, destination: SocketAddrV4) -> Option<Destination> {
        if !self.source.is_active() {
            return None;
        }
        if let Some(target) = self.ec2.private_connection_target(
            &self.account,
            &self.region,
            &self.source,
            *destination.ip(),
            destination.port(),
        ) {
            return Some(Destination::Private {
                owner: target.owner,
                endpoint: target.endpoint,
            });
        }
        if Ec2Handler::public_task_endpoint(*destination.ip()).is_some() {
            return None;
        }
        self.ec2
            .public_tcp_access(
                &self.account,
                &self.region,
                &self.source.eni_id,
                *destination.ip(),
                destination.port(),
            )
            .then_some(Destination::Public(destination))
    }

    async fn connect(
        &self,
        address: SocketAddrV4,
        destination: &Destination,
    ) -> io::Result<TcpStream> {
        match destination {
            Destination::Private {
                owner: PrivateTargetOwner::Task(id),
                ..
            } => self.tasks.connect(id, *address.ip(), address.port()).await,
            Destination::Private {
                owner: PrivateTargetOwner::Instance(id),
                ..
            } => self
                .instances
                .connect_instance(id, address.port())
                .await
                .map_err(io::Error::other),
            Destination::Private {
                owner: PrivateTargetOwner::HostSocket,
                endpoint,
            } => TcpStream::connect(endpoint).await,
            Destination::Public(address) => TcpStream::connect(address).await,
        }
    }

    async fn forward(&self, guest: TcpStream, address: SocketAddrV4) {
        if !self.source.is_active() {
            return;
        }
        let endpoint = self.ec2.interface_endpoint_access(
            &self.account,
            &self.region,
            &self.source,
            *address.ip(),
            address.port(),
        );
        if endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.service == "execute-api")
        {
            let _ = timeout(
                NON_PRIVATE_CONNECTION_LIFETIME,
                self.private_api.serve(guest, address),
            )
            .await;
            return;
        }
        let service = endpoint
            .and_then(|endpoint| endpoint.discovery_service())
            .or_else(|| {
                Ec2Handler::public_task_endpoint(*address.ip())?;
                self.task_endpoint.service(address)
            });
        if let Some(service) = service {
            let _ = timeout(
                NON_PRIVATE_CONNECTION_LIFETIME,
                self.task_endpoint.serve(guest, address, service),
            )
            .await;
            return;
        }
        let Some(destination) = self.destination(address) else {
            return;
        };
        let Ok(Ok(backend)) = timeout(CONNECT_TIMEOUT, self.connect(address, &destination)).await
        else {
            return;
        };
        if self.destination(address).as_ref() != Some(&destination) {
            return;
        }
        forward_connected(guest, backend, &destination, || {
            self.destination(address).as_ref() == Some(&destination)
        })
        .await;
    }
}

async fn forward_connected(
    mut guest: impl AsyncRead + AsyncWrite + Unpin,
    mut backend: impl AsyncRead + AsyncWrite + Unpin,
    destination: &Destination,
    permitted: impl Fn() -> bool,
) {
    let transfer = async {
        let copy = tokio::io::copy_bidirectional(&mut guest, &mut backend);
        tokio::pin!(copy);
        let mut policy_tick = tokio::time::interval(POLICY_REFRESH_INTERVAL);
        loop {
            tokio::select! {
                _ = &mut copy => break,
                _ = policy_tick.tick() => {
                    if !permitted() {
                        break;
                    }
                }
            }
        }
    };
    match destination {
        Destination::Private { .. } => transfer.await,
        Destination::Public(_) => {
            let _ = timeout(NON_PRIVATE_CONNECTION_LIFETIME, transfer).await;
        }
    }
}

impl NetworkEndpoints {
    pub async fn start(
        runtime: Arc<YoukiRuntime>,
        task_id: &str,
        ec2: Arc<Ec2Handler>,
        source: Arc<TaskNetworkLease>,
        scope: (String, String, String),
        connectors: (TaskConnector, Arc<dyn InstanceRuntime>),
        transports: (
            locallycloud_ec2::private_api::PrivateApiTransport,
            TaskEndpointTransport,
        ),
    ) -> Result<Self, String> {
        let (tasks, instances) = connectors;
        let upstream = tokio::task::spawn_blocking(locallycloud_ec2::guest_dns::system_resolver)
            .await
            .map_err(|error| format!("Task DNS resolver worker failed: {error}"))?
            .map_err(|error| format!("Task DNS resolver is unavailable: {error}"))?;
        let (udp, tcp) = runtime
            .bind_isolated_dns(task_id)
            .await
            .map_err(|error| format!("Task DNS setup failed: {error}"))?;
        let listener = runtime
            .bind_isolated_vpc_egress(task_id)
            .await
            .map_err(|error| format!("Task VPC TCP setup failed: {error}"))?;
        let (account, region, hostname) = scope;
        let mut workers = locallycloud_ec2::guest_dns::serve_ecs_endpoint(
            udp,
            tcp,
            Some(upstream),
            hostname,
            locallycloud_ec2::guest_dns::VpcDnsScope {
                ec2: ec2.clone(),
                account: account.clone(),
                region: region.clone(),
                eni: source.eni_id.clone(),
            },
            source.clone(),
        )
        .into_iter()
        .collect::<Vec<_>>();
        let context = Arc::new(NetworkContext {
            ec2,
            account,
            region,
            source,
            tasks,
            instances,
            private_api: transports.0,
            task_endpoint: transports.1,
        });
        workers.push(tokio::spawn(serve_tcp(listener, context)));
        Ok(Self { workers })
    }

    pub async fn shutdown(&mut self) {
        for worker in &self.workers {
            worker.abort();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.await;
        }
    }
}

impl Drop for NetworkEndpoints {
    fn drop(&mut self) {
        for worker in &self.workers {
            worker.abort();
        }
    }
}

async fn serve_tcp(listener: TcpListener, context: Arc<NetworkContext>) {
    // JoinSet owns accepted sockets: aborting the task also cancels every connection.
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((guest, _)) = accepted else { break };
                if connections.len() >= MAX_CONNECTIONS {
                    continue;
                }
                let Ok(destination) = original_tcp_destination(&guest) else { continue };
                let context = context.clone();
                connections.spawn(async move { context.forward(guest, destination).await });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn idle_private_connection_survives_and_closes_on_revocation() {
        let (mut client, guest) = tokio::io::duplex(64);
        let (backend, mut service) = tokio::io::duplex(64);
        let permitted = Arc::new(AtomicBool::new(true));
        let policy = permitted.clone();
        let relay = tokio::spawn(async move {
            let destination = Destination::Private {
                owner: PrivateTargetOwner::HostSocket,
                endpoint: ([127, 0, 0, 1], 0).into(),
            };
            forward_connected(guest, backend, &destination, || {
                policy.load(Ordering::Relaxed)
            })
            .await;
        });
        client.write_all(b"first").await.unwrap();
        let mut first = [0; 5];
        service.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");

        tokio::time::advance(NON_PRIVATE_CONNECTION_LIFETIME * 2).await;
        service.write_all(b"next").await.unwrap();
        let mut next = [0; 4];
        client.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"next");

        permitted.store(false, Ordering::Relaxed);
        tokio::time::advance(POLICY_REFRESH_INTERVAL).await;
        relay.await.unwrap();
        assert_eq!(client.read(&mut next).await.unwrap(), 0);
    }
}
