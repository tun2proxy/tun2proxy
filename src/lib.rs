#[cfg(all(target_os = "linux", feature = "unshare"))]
extern crate bincode_next as bincode;

#[cfg(feature = "udpgw")]
use crate::udpgw::UdpGwClient;
use crate::{
    crew::{Crew, Sessions},
    directions::{IncomingDataEvent, IncomingDirection, OutgoingDirection},
    http::HttpManager,
    no_proxy::NoProxyManager,
    session_info::{IpProtocol, SessionInfo},
    traffic_status::{report_traffic, traffic_status_update},
    udp_relay::{DnsAnswers, Encapsulation, UdpRelay},
    udp_socket::BatchSocket,
    virtual_dns::VirtualDns,
};
pub use clap::ValueEnum;
use ipstack::{IpStackStream, IpStackTcpStream, IpStackUdpStream};
use proxy_handler::{ProxyHandler, ProxyHandlerManager};
use socks::SocksProxyManager;
pub use socks5_impl::UserKey;
#[cfg(feature = "udpgw")]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Mutex, mpsc::Receiver},
};
pub use tokio_util::sync::CancellationToken;
use tproxy_config::is_private_ip;
pub use tun::DEFAULT_MTU;
#[cfg(feature = "udpgw")]
use udpgw::{UDPGW_KEEPALIVE_TIME, UDPGW_MAX_CONNECTIONS, UdpGwClientStream, UdpGwResponse};

pub use log::LevelFilter;
pub use socks5_impl::{ProxyParameters, ProxyType};
pub use {
    args::{ArgDns, Args},
    error::{BoxError, Error, Result},
    traffic_status::{TrafficStatus, tun2proxy_set_traffic_status_callback},
};

#[cfg(all(target_os = "linux", feature = "vsock"))]
pub use args::ArgVsock;

pub use general_api::general_run_async;

pub const FORCE_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

mod android;
mod args;
mod buffer;
mod crew;
#[cfg(target_os = "linux")]
mod dhcp;
mod directions;
mod dns;
mod dump_logger;
mod error;
mod general_api;
mod http;
mod no_proxy;
mod proxy_handler;
#[cfg(test)]
mod random;
mod relay;
mod session_info;
pub mod socket_transfer;
mod socks;
#[cfg(target_os = "linux")]
mod tap;
mod threads;
mod traffic_status;
mod udp_relay;
mod udp_socket;
#[cfg(feature = "udpgw")]
pub mod udpgw;
#[cfg(all(target_os = "linux", feature = "unshare"))]
#[doc(hidden)]
pub mod unshare;
mod virtual_dns;
#[doc(hidden)]
pub mod win_svc;

const DNS_PORT: u16 = 53;

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

#[derive(Hash, Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(
    all(target_os = "linux", feature = "unshare"),
    derive(bincode::Encode, bincode::Decode, serde::Serialize, serde::Deserialize)
)]
pub enum SocketDomain {
    IpV4,
    IpV6,
}

impl From<IpAddr> for SocketDomain {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(_) => Self::IpV4,
            IpAddr::V6(_) => Self::IpV6,
        }
    }
}

struct SocketQueue {
    tcp_v4: Mutex<Receiver<TcpSocket>>,
    tcp_v6: Option<Mutex<Receiver<TcpSocket>>>,
    udp_v4: Mutex<Receiver<UdpSocket>>,
    udp_v6: Option<Mutex<Receiver<UdpSocket>>>,
}

struct SessionCountGuard(Arc<std::sync::atomic::AtomicUsize>);

impl SessionCountGuard {
    /// Counts one more session, unless there are `max` already. The threads for several queues do that at the same time.
    fn new(count: Arc<std::sync::atomic::AtomicUsize>, max: usize) -> Option<Self> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut current = count.load(Relaxed);
        while current < max {
            match count.compare_exchange_weak(current, current + 1, Relaxed, Relaxed) {
                Ok(_) => {
                    log::trace!("Session count {}", current + 1);
                    return Some(Self(count));
                }
                Err(actual) => current = actual,
            }
        }
        None
    }
}

impl Drop for SessionCountGuard {
    fn drop(&mut self) {
        let current = self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed).saturating_sub(1);
        log::trace!("Session count {current}");
    }
}

impl SocketQueue {
    async fn recv_tcp(&self, domain: SocketDomain) -> Result<TcpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.tcp_v4,
            SocketDomain::IpV6 => self.tcp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
    async fn recv_udp(&self, domain: SocketDomain) -> Result<UdpSocket, std::io::Error> {
        let receiver = match domain {
            SocketDomain::IpV4 => &self.udp_v4,
            SocketDomain::IpV6 => self.udp_v6.as_ref().ok_or_else(|| std::io::Error::from(ErrorKind::Unsupported))?,
        };
        receiver.lock().await.recv().await.ok_or(ErrorKind::Other.into())
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
const SOCKET_REQUEST_INITIAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
#[cfg(all(target_os = "linux", feature = "unshare"))]
const SOCKET_REQUEST_MAX_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn is_recoverable_socket_request_error(err: &crate::Error) -> bool {
    match err {
        crate::Error::Io(err) => matches!(
            err.kind(),
            std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionRefused
        ),
        crate::Error::NixErrno(err) => matches!(
            *err,
            nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN | nix::errno::Errno::ENOBUFS | nix::errno::Errno::ENOMEM
        ),
        _ => false,
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn next_socket_request_retry_delay(delay: std::time::Duration) -> std::time::Duration {
    delay.saturating_mul(2).min(SOCKET_REQUEST_MAX_RETRY_DELAY)
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
async fn wait_for_socket_request_retry<T>(tx: &tokio::sync::mpsc::Sender<T>, delay: std::time::Duration) -> bool {
    tokio::select! {
        _ = tx.closed() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
fn create_socket_queue(socket: Arc<Mutex<tokio::net::UnixDatagram>>, ipv6_enabled: bool) -> SocketQueue {
    use crate::socket_transfer::request_sockets;
    use tokio::sync::mpsc::channel;

    macro_rules! create_receiver {
        ($domain:ident) => {{
            const SOCKETS_PER_REQUEST: usize = 64;

            let socket = socket.clone();
            let (tx, rx) = channel(SOCKETS_PER_REQUEST);
            tokio::spawn(async move {
                let mut retry_delay = SOCKET_REQUEST_INITIAL_RETRY_DELAY;
                loop {
                    let sockets = match request_sockets(socket.lock().await, SocketDomain::$domain, SOCKETS_PER_REQUEST as u32).await {
                        Ok(sockets) => sockets,
                        Err(err) if is_recoverable_socket_request_error(&err) => {
                            log::warn!(
                                "Recoverable socket allocation request failure for {:?}: {err}; retrying in {retry_delay:?}",
                                SocketDomain::$domain
                            );
                            if !wait_for_socket_request_retry(&tx, retry_delay).await {
                                return;
                            }
                            retry_delay = next_socket_request_retry_delay(retry_delay);
                            continue;
                        }
                        Err(err) => {
                            log::error!(
                                "Permanent socket allocation request failure for {:?}; stopping queue: {err}",
                                SocketDomain::$domain
                            );
                            return;
                        }
                    };
                    if sockets.is_empty() {
                        log::warn!(
                            "Socket allocation returned no sockets for {:?}; retrying in {retry_delay:?}",
                            SocketDomain::$domain
                        );
                        if !wait_for_socket_request_retry(&tx, retry_delay).await {
                            return;
                        }
                        retry_delay = next_socket_request_retry_delay(retry_delay);
                        continue;
                    }
                    retry_delay = SOCKET_REQUEST_INITIAL_RETRY_DELAY;
                    for socket in sockets {
                        if tx.send(socket).await.is_err() {
                            return;
                        }
                    }
                }
            });
            Mutex::new(rx)
        }};
    }

    SocketQueue {
        tcp_v4: create_receiver!(IpV4),
        tcp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
        udp_v4: create_receiver!(IpV4),
        udp_v6: ipv6_enabled.then(|| create_receiver!(IpV6)),
    }
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
#[cfg(test)]
mod socket_request_retry_tests {
    use super::*;

    #[test]
    fn socket_request_errors_are_classified_for_retry() {
        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert!(is_recoverable_socket_request_error(&std::io::Error::from(kind).into()));
        }
        for kind in [
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert!(!is_recoverable_socket_request_error(&std::io::Error::from(kind).into()));
        }
        assert!(!is_recoverable_socket_request_error(&crate::Error::from(
            "invalid socket-transfer response"
        )));
    }

    #[test]
    fn socket_request_retry_delay_grows_and_is_capped() {
        let next = next_socket_request_retry_delay(SOCKET_REQUEST_INITIAL_RETRY_DELAY);
        assert_eq!(next, std::time::Duration::from_millis(200));

        let capped = (0..10).fold(SOCKET_REQUEST_INITIAL_RETRY_DELAY, |delay, _| {
            next_socket_request_retry_delay(delay)
        });
        assert_eq!(capped, SOCKET_REQUEST_MAX_RETRY_DELAY);
    }
}

#[cfg(all(target_os = "linux", feature = "vsock"))]
pub(crate) fn proxy_over_vsock(args: &Args) -> bool {
    args.proxy_vsock.is_some()
}

#[cfg(not(all(target_os = "linux", feature = "vsock")))]
pub(crate) fn proxy_over_vsock(_args: &Args) -> bool {
    false
}

#[derive(Clone, Default)]
struct ProxyConnector {
    socket_queue: Option<Arc<SocketQueue>>,
    #[cfg(all(target_os = "linux", feature = "vsock"))]
    vsock: Option<tokio_vsock::VsockAddr>,
}

#[cfg(all(target_os = "linux", feature = "vsock"))]
type ProxyStream = tokio_util::either::Either<TcpStream, tokio_vsock::VsockStream>;

#[cfg(not(all(target_os = "linux", feature = "vsock")))]
type ProxyStream = TcpStream;

#[cfg(all(target_os = "linux", feature = "vsock"))]
async fn connect_to_proxy(connector: &ProxyConnector, peer: SocketAddr) -> std::io::Result<ProxyStream> {
    use tokio_util::either::Either;
    match connector.vsock {
        Some(addr) => tokio_vsock::VsockStream::connect(addr).await.map(Either::Right),
        None => create_tcp_stream(connector, peer).await.map(Either::Left),
    }
}

#[cfg(not(all(target_os = "linux", feature = "vsock")))]
async fn connect_to_proxy(connector: &ProxyConnector, peer: SocketAddr) -> std::io::Result<ProxyStream> {
    create_tcp_stream(connector, peer).await
}

/// Lets the connection to the proxy end with a reset once it is dropped.
fn break_off(server: &ProxyStream) {
    // For vsock, there is only the normal end.
    #[cfg(all(target_os = "linux", feature = "vsock"))]
    let tokio_util::either::Either::Left(server) = server else {
        return;
    };
    _ = server.set_zero_linger();
}

/// Connects to the proxy over TCP.
///
/// The sizes of the socket's buffers are up to the kernel. It adapts them to the connection, but not any more once they
/// have been set.
async fn create_tcp_stream(connector: &ProxyConnector, peer: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = match &connector.socket_queue {
        None => TcpStream::connect(peer).await,
        Some(queue) => queue.recv_tcp(peer.ip().into()).await?.connect(peer).await,
    }?;
    // The client has decided already whether small segments should wait for the ACK of the previous ones.
    if let Err(err) = stream.set_nodelay(true) {
        log::debug!("cannot send small segments to {peer} at once: {err}");
    }
    Ok(stream)
}

/// A socket for datagrams to `peer`. One from the queue may have been open for a long time.
async fn create_udp_socket(connector: &ProxyConnector, peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    match (&connector.socket_queue, peer) {
        (None, SocketAddr::V4(_)) => std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        (None, SocketAddr::V6(_)) => std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        (Some(queue), _) => queue.recv_udp(peer.ip().into()).await?.into_std(),
    }
}

/// Run the proxy server
/// # Arguments
/// * `device` - The network device to use
/// * `mtu` - The MTU of the network device
/// * `args` - The arguments to use
/// * `shutdown_token` - The token to exit the server
/// # Returns
/// * The number of sessions while exiting
pub async fn run<D>(device: D, mtu: u16, args: Args, shutdown_token: CancellationToken) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let serve = |service: Arc<Service>, config, _| async move {
        let ip_stack = service.new_ip_stack(config, device)?;
        service.serve(ip_stack, None).await
    };
    run_service(mtu, false, args, shutdown_token, serve).await
}

/// The same as [`run`] for all queues of a device. As long as their number does not change, the kernel puts all packets
/// of a connection into the same one. So each queue has a stack of its own, which only knows the connections in it, and
/// threads for this stack and its sessions. Only large datagrams can come to another queue, because they are cut into
/// fragments. So the stacks help each other with these.
///
/// `vnet_hdr` tells whether each packet from and to the device has a virtual network header, which allows large packets.
pub(crate) async fn run_with_queues(
    queues: Vec<tun::Device>,
    mtu: u16,
    vnet_hdr: bool,
    args: Args,
    shutdown_token: CancellationToken,
) -> crate::Result<usize> {
    let serve_all = |service: Arc<Service>, mut config: ipstack::IpStackConfig, stop_token| {
        config.multi_queue(queues.len() > 1);
        let serve = move |queue, crew: Arc<Crew>| {
            let (service, config) = (service.clone(), config.clone());
            async move {
                // From now on, the runtime of this queue tells when there are packets.
                let device = tun::AsyncDevice::new(queue)?;
                #[cfg(target_os = "linux")]
                if service.args.tap {
                    let ip_stack = service.new_ip_stack(config, device)?;
                    return service.serve(ip_stack, Some(crew)).await;
                }
                let (writer, reader) = device.split()?;
                // All threads can write to the queue at the same time.
                let writers = vec![writer; crew.size()];
                let ip_stack = ipstack::IpStack::with_writers(config, reader, writers);
                service.serve(ip_stack, Some(crew)).await
            }
        };
        threads::run_each(queues, serve, stop_token)
    };
    run_service(mtu, vnet_hdr, args, shutdown_token, serve_all).await
}

/// Prepares what all sessions need, lets `serve` do the work, and cleans up. Returns the number of sessions that are left, or
/// how many there were if one more was too many and that is fatal.
///
/// `serve` gets a token that says when it is time to stop. It can also use that itself, to stop a part of its work when another
/// one has ended.
async fn run_service<F, S>(mtu: u16, vnet_hdr: bool, args: Args, shutdown_token: CancellationToken, serve: F) -> crate::Result<usize>
where
    F: FnOnce(Arc<Service>, ipstack::IpStackConfig, CancellationToken) -> S,
    S: Future<Output = crate::Result<()>>,
{
    log::info!("{} {} starting...", env!("CARGO_PKG_NAME"), version_info!());

    let ipstack_config = ipstack_config(mtu, vnet_hdr, &args)?;
    let stop_token = shutdown_token.child_token();
    let service = Arc::new(Service::new(mtu, args, stop_token.clone()).await?);
    let mut reporter = tokio::task::JoinSet::new();
    reporter.spawn(report_traffic());

    let mut serve = std::pin::pin!(serve(service.clone(), ipstack_config, stop_token));
    let result = tokio::select! {
        biased;
        () = shutdown_token.cancelled() => {
            log::info!("Shutdown received");
            serve.await
        }
        result = &mut serve => result,
    };

    shutdown_token.cancel();
    // From now on, the callback for the traffic is not called any more.
    reporter.shutdown().await;

    result?;
    if service.is_full.load(std::sync::atomic::Ordering::Relaxed) {
        // None of them is left by now, but whoever has started this has to know why it ends.
        return Ok(service.args.max_sessions);
    }
    Ok(service.session_count.load(std::sync::atomic::Ordering::Relaxed))
}

fn ipstack_config(mtu: u16, vnet_hdr: bool, args: &Args) -> crate::Result<ipstack::IpStackConfig> {
    let mut ipstack_config = ipstack::IpStackConfig::default();
    ipstack_config.mtu(mtu)?;
    ipstack_config.vnet_hdr(vnet_hdr);
    let mut tcp_cfg = ipstack::TcpConfig::default();
    tcp_cfg.timeout = std::time::Duration::from_secs(args.tcp_timeout);
    if let Some(mss) = args.tcp_mss {
        tcp_cfg.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(mss)]);
    }
    if let Some(window) = args.tcp_window {
        let window = window.clamp(args::MIN_TCP_WINDOW, args::MAX_TCP_WINDOW);
        tcp_cfg.max_unacked_bytes = window;
        tcp_cfg.read_buffer_size = window as usize;
    }
    ipstack_config.with_tcp_config(tcp_cfg);
    ipstack_config.udp_timeout(std::time::Duration::from_secs(args.udp_timeout));
    Ok(ipstack_config)
}

/// What all sessions share, whatever queue of the device they use.
struct Service {
    args: Args,
    mtu: u16,
    mgr: Arc<dyn ProxyHandlerManager>,
    virtual_dns: Option<Arc<Mutex<VirtualDns>>>,
    virtual_dns_forwards: Arc<tokio::sync::Semaphore>,
    connector: ProxyConnector,
    #[cfg(feature = "udpgw")]
    udpgw_client: Option<Arc<UdpGwClient>>,
    session_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Whether everything ends because there was no room for another session.
    is_full: std::sync::atomic::AtomicBool,
    stop_token: CancellationToken,
}

impl Service {
    /// The tasks that this starts belong to the runtime of the caller.
    async fn new(mtu: u16, args: Args, stop_token: CancellationToken) -> crate::Result<Self> {
        let server_addr = if proxy_over_vsock(&args) {
            Some(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)))
        } else if let Some(addr) = args.proxy.addr.as_ref() {
            let addr = addr.resolve_using_tokio().await?.next();
            if let Some(addr) = addr {
                log::info!("Proxy {} server: {addr}", args.proxy.proxy_type);
            }
            addr
        } else {
            None
        };

        #[cfg(all(target_os = "linux", feature = "vsock"))]
        if let Some(vsock) = args.proxy_vsock {
            if args.proxy.proxy_type == ProxyType::None {
                return Err("a proxy reached over vsock needs a proxy protocol, not none".into());
            }
            #[cfg(feature = "udpgw")]
            if args.udpgw_server.is_some() {
                return Err("a proxy reached over vsock cannot be used with a UDP gateway".into());
            }
            #[cfg(feature = "unshare")]
            if args.unshare || args.socket_transfer_fd.is_some() {
                return Err("a proxy reached over vsock cannot be used with --unshare".into());
            }
            if args.dns == ArgDns::Direct {
                log::warn!("DNS over UDP does not reach a proxy over vsock, use --dns virtual or --dns over-tcp");
            }
            log::info!(
                "Proxy {} server reached over vsock at {}:{}",
                args.proxy.proxy_type,
                vsock.cid,
                vsock.port
            );
        }

        let key = args.proxy.credentials.clone();
        let virtual_dns = if args.dns == ArgDns::Virtual {
            Some(Arc::new(Mutex::new(VirtualDns::new(args.virtual_dns_pool))))
        } else {
            None
        };

        #[cfg(all(target_os = "linux", feature = "unshare"))]
        let socket_queue = match args.socket_transfer_fd {
            None => None,
            Some(fd) => {
                use crate::socket_transfer::{reconstruct_socket, reconstruct_transfer_socket};

                let fd = reconstruct_socket(fd)?;
                let socket = reconstruct_transfer_socket(fd)?;
                let socket = Arc::new(Mutex::new(socket));
                // The option is about the programs behind the tunnel. The way to the proxy is a matter of its address.
                let needs_ipv6 = server_addr.is_some_and(|addr| addr.is_ipv6());
                Some(Arc::new(create_socket_queue(socket, args.ipv6_enabled || needs_ipv6)))
            }
        };

        #[cfg(not(all(target_os = "linux", feature = "unshare")))]
        let socket_queue = None;

        let connector = ProxyConnector {
            socket_queue,
            #[cfg(all(target_os = "linux", feature = "vsock"))]
            vsock: args.proxy_vsock.map(|vsock| tokio_vsock::VsockAddr::new(vsock.cid, vsock.port)),
        };

        use socks5_impl::protocol::Version::{V4, V5};
        let server_addr = || server_addr.ok_or("The proxy has no address");
        let mgr: Arc<dyn ProxyHandlerManager> = match args.proxy.proxy_type {
            ProxyType::Socks5 => Arc::new(SocksProxyManager::new(server_addr()?, V5, key).pipelined(args.socks5_pipeline)),
            ProxyType::Socks4 => Arc::new(SocksProxyManager::new(server_addr()?, V4, key)),
            ProxyType::Http => Arc::new(HttpManager::new(server_addr()?, key)),
            ProxyType::None => Arc::new(NoProxyManager::new()),
            ProxyType::Mixed => return Err("Proxies of the type `mixed` are not supported".into()),
        };

        #[cfg(feature = "udpgw")]
        let udpgw_client = args.udpgw_server.map(|addr| {
            log::info!("UDP Gateway enabled, server: {addr}");
            let client = Arc::new(UdpGwClient::new(
                // The tunnel takes larger datagrams than its MTU, in fragments.
                u16::MAX,
                args.udpgw_connections.unwrap_or(UDPGW_MAX_CONNECTIONS),
                args.udpgw_keepalive.map(Duration::from_secs).unwrap_or(UDPGW_KEEPALIVE_TIME),
                args.udp_timeout,
                addr,
            ));
            let client_keepalive = client.clone();
            let stop_token = stop_token.clone();
            tokio::spawn(async move {
                if let Err(err) = client_keepalive.heartbeat_task(stop_token).await {
                    log::error!("UDP Gateway heartbeat task error: {err}");
                }
            });
            client
        });

        Ok(Self {
            mtu,
            mgr,
            virtual_dns,
            virtual_dns_forwards: Arc::new(tokio::sync::Semaphore::new(VIRTUAL_DNS_MAX_FORWARDS)),
            connector,
            #[cfg(feature = "udpgw")]
            udpgw_client,
            session_count: Default::default(),
            is_full: Default::default(),
            stop_token,
            args,
        })
    }

    /// Creates the stack for a device that is not divided into queues. That of a TAP device has Ethernet frames, which the stack does
    /// not know.
    fn new_ip_stack<D>(&self, config: ipstack::IpStackConfig, device: D) -> crate::Result<ipstack::IpStack>
    where
        D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        #[cfg(target_os = "linux")]
        if self.args.tap {
            let gateway = general_api::tap_gateway(&self.args, self.mtu)?;
            return Ok(ipstack::IpStack::new(config, tap::TapDevice::new(device, self.mtu, gateway)));
        }
        Ok(ipstack::IpStack::new(config, device))
    }

    /// Handles all sessions of a stack, until it is time to shut down or something is wrong with the stack or its device.
    /// If this runs in a `crew`, it gets to know when the sessions have something to do.
    async fn serve(&self, mut ip_stack: ipstack::IpStack, crew: Option<Arc<Crew>>) -> crate::Result<()> {
        let Self {
            args,
            mgr,
            virtual_dns,
            connector,
            session_count: task_count,
            ..
        } = self;
        let max_sessions = args.max_sessions;
        let ipv6_enabled = args.ipv6_enabled;
        let tcp_timeout = Duration::from_secs(args.tcp_timeout);
        let udp_timeout = Duration::from_secs(args.udp_timeout);
        #[cfg(target_os = "linux")]
        let joins_datagrams = !args.no_offload;
        #[cfg(not(target_os = "linux"))]
        let joins_datagrams = true;
        let mut sessions = Sessions::new(crew);

        let result: std::io::Result<()> = 'run: loop {
            let ip_stack_stream = tokio::select! {
                _ = self.stop_token.cancelled() => break 'run Ok(()),
                _ = sessions.tasks.join_next(), if !sessions.tasks.is_empty() => {
                    continue;
                }
                ip_stack_stream = ip_stack.accept() => {
                    match ip_stack_stream {
                        Ok(stream) => stream,
                        Err(err) => break 'run Err(err.into()),
                    }
                }
            };
            match ip_stack_stream {
                IpStackStream::Tcp(tcp) => {
                    let Some(session_count) = SessionCountGuard::new(task_count.clone(), max_sessions) else {
                        if args.exit_on_fatal_error {
                            log::info!("Too many sessions that over {max_sessions}, exiting...");
                            self.is_full.store(true, std::sync::atomic::Ordering::Relaxed);
                            break 'run Ok(());
                        }
                        log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                        continue;
                    };
                    let info = SessionInfo::new(tcp.local_addr(), tcp.peer_addr(), IpProtocol::Tcp);
                    let domain_name = if let Some(virtual_dns) = virtual_dns {
                        let mut virtual_dns = virtual_dns.lock().await;
                        virtual_dns.touch_ip(&tcp.peer_addr().ip());
                        virtual_dns.resolve_ip(&tcp.peer_addr().ip()).cloned()
                    } else {
                        None
                    };
                    let proxy_handler = match mgr.new_proxy_handler(info, domain_name, false).await {
                        Ok(proxy_handler) => proxy_handler,
                        Err(err) => {
                            log::error!("{info} error \"{err}\"");
                            continue;
                        }
                    };
                    let connector = connector.clone();
                    sessions.spawn(async move {
                        let _session_count = session_count;
                        if let Err(err) = handle_tcp_session(tcp, proxy_handler, connector, tcp_timeout).await {
                            log::error!("{info} error \"{err}\"");
                        }
                    });
                }
                IpStackStream::Udp(udp) => {
                    let Some(session_count) = SessionCountGuard::new(task_count.clone(), max_sessions) else {
                        if args.exit_on_fatal_error {
                            log::info!("Too many sessions that over {max_sessions}, exiting...");
                            self.is_full.store(true, std::sync::atomic::Ordering::Relaxed);
                            break 'run Ok(());
                        }
                        log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                        continue;
                    };
                    let mut info = SessionInfo::new(udp.local_addr(), udp.peer_addr(), IpProtocol::Udp);
                    if info.dst.port() == DNS_PORT {
                        if is_private_ip(info.dst.ip()) {
                            info.dst.set_ip(args.dns_addr); // !!! Here we change the destination address to remote DNS server!!!
                        }
                        if args.dns == ArgDns::OverTcp {
                            info.protocol = IpProtocol::Tcp;
                            let proxy_handler = match mgr.new_proxy_handler(info, None, false).await {
                                Ok(proxy_handler) => proxy_handler,
                                Err(err) => {
                                    log::error!("{info} error \"{err}\"");
                                    continue;
                                }
                            };
                            let connector = connector.clone();
                            sessions.spawn(async move {
                                let _session_count = session_count;
                                if let Err(err) =
                                    handle_dns_over_tcp_session(udp, proxy_handler, connector, ipv6_enabled, udp_timeout).await
                                {
                                    log::error!("{info} error \"{err}\"");
                                }
                            });
                            continue;
                        }
                        if args.dns == ArgDns::Virtual {
                            let mut upstream_info = info;
                            if args.virtual_dns_pool.contains(&upstream_info.dst.ip()) {
                                upstream_info.dst.set_ip(args.dns_addr);
                            }
                            upstream_info.protocol = IpProtocol::Tcp;
                            let mgr = mgr.clone();
                            let connector = connector.clone();
                            let virtual_dns = virtual_dns.clone();
                            let forwards = self.virtual_dns_forwards.clone();
                            let mtu = self.mtu;
                            sessions.spawn(async move {
                                let _session_count = session_count;
                                if let Some(virtual_dns) = virtual_dns
                                    && let Err(err) =
                                        handle_virtual_dns_session(udp, virtual_dns, mgr, upstream_info, connector, forwards, mtu).await
                                {
                                    log::error!("{info} error \"{err}\"");
                                }
                            });
                            continue;
                        }
                        assert_eq!(args.dns, ArgDns::Direct);
                    }
                    let domain_name = if let Some(virtual_dns) = virtual_dns {
                        let mut virtual_dns = virtual_dns.lock().await;
                        virtual_dns.touch_ip(&udp.peer_addr().ip());
                        virtual_dns.resolve_ip(&udp.peer_addr().ip()).cloned()
                    } else {
                        None
                    };
                    #[cfg(feature = "udpgw")]
                    if let Some(udpgw) = self.udpgw_client.clone() {
                        let tcp_src = match udp.peer_addr() {
                            SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                            SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
                        };
                        let tcpinfo = SessionInfo::new(tcp_src, udpgw.get_udpgw_server_addr(), IpProtocol::Tcp);
                        let proxy_handler = match mgr.new_proxy_handler(tcpinfo, None, false).await {
                            Ok(proxy_handler) => proxy_handler,
                            Err(err) => {
                                log::error!("{info} error \"{err}\"");
                                continue;
                            }
                        };
                        let connector = connector.clone();
                        sessions.spawn(async move {
                            let _session_count = session_count;
                            let dst = info.dst; // real UDP destination address
                            let dst_addr = match domain_name {
                                Some(ref d) => socks5_impl::Address::from((d.clone(), dst.port())),
                                None => dst.into(),
                            };
                            if let Err(e) = handle_udp_gateway_session(udp, udpgw, &dst_addr, proxy_handler, connector, ipv6_enabled).await
                            {
                                log::info!("Ending {info} with \"{e}\"");
                            }
                        });
                        continue;
                    }
                    match mgr.new_proxy_handler(info, domain_name, true).await {
                        Ok(proxy_handler) => {
                            let connector = connector.clone();
                            let ty = args.proxy.proxy_type;
                            sessions.spawn(async move {
                                let _session_count = session_count;
                                let session = handle_udp_associate_session(
                                    udp,
                                    ty,
                                    proxy_handler,
                                    connector,
                                    ipv6_enabled,
                                    joins_datagrams,
                                    udp_timeout,
                                );
                                if let Err(err) = session.await {
                                    log::info!("Ending {info} with \"{err}\"");
                                }
                            });
                        }
                        Err(e) => {
                            log::error!("Failed to create UDP connection: {e}");
                        }
                    }
                }
                IpStackStream::UnknownTransport(u) => {
                    let len = u.payload().len();
                    log::info!("#0 unhandled transport - Ip Protocol {:?}, length {}", u.ip_protocol(), len);
                    continue;
                }
                IpStackStream::UnknownNetwork(pkt) => {
                    log::info!("#0 unknown transport - {} bytes", pkt.len());
                    continue;
                }
            }
        };

        sessions.tasks.shutdown().await;
        Ok(result?)
    }
}

#[cfg(all(test, target_os = "linux", feature = "unshare"))]
mod socket_queue_tests {
    use super::create_socket_queue;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn ipv4_only_mode_does_not_start_ipv6_queues() {
        let (local, _peer) = tokio::net::UnixDatagram::pair().unwrap();
        let queue = create_socket_queue(Arc::new(Mutex::new(local)), false);

        assert!(queue.tcp_v6.is_none());
        assert!(queue.udp_v6.is_none());
    }
}

const VIRTUAL_DNS_FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const VIRTUAL_DNS_MAX_FORWARDS: usize = 64;

const IPV6_AND_UDP_HEADER_LEN: usize = 48;

type ForwardedQuery = (
    Vec<u8>,
    Result<crate::Result<Vec<u8>>, tokio::time::error::Elapsed>,
    tokio::sync::OwnedSemaphorePermit,
);

async fn handle_virtual_dns_session(
    mut udp: IpStackUdpStream,
    dns: Arc<Mutex<VirtualDns>>,
    mgr: Arc<dyn ProxyHandlerManager>,
    upstream_info: SessionInfo,
    connector: ProxyConnector,
    forward_permits: Arc<tokio::sync::Semaphore>,
    mtu: u16,
) -> crate::Result<()> {
    let mut buf = [0_u8; 4096];
    let mut forwards = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            len = udp.read(&mut buf) => {
                let len = match len {
                    Err(e) => {
                        // indicate UDP read fails not an error.
                        log::debug!("Virtual DNS session error: {e}");
                        break;
                    }
                    Ok(len) => len,
                };
                if len == 0 {
                    break;
                }
                let query = buf[..len].to_vec();
                match VirtualDns::answers_query(&query) {
                    Err(err) => log::debug!("Virtual DNS ignored a malformed query: {err}"),
                    Ok(true) => {
                        if let Err(err) = answer_virtually(&mut udp, &dns, &query).await {
                            log::debug!("Virtual DNS could not answer a query: {err}");
                        }
                    }
                    Ok(false) => match forward_permits.clone().try_acquire_owned() {
                        Err(_) => {
                            log::debug!("Virtual DNS has too many queries to forward, answering SERVFAIL");
                            if let Err(err) = answer_with_server_failure(&mut udp, &query).await {
                                log::debug!("Virtual DNS could not answer a query: {err}");
                            }
                        }
                        Ok(permit) => {
                            let mgr = mgr.clone();
                            let connector = connector.clone();
                            forwards.spawn(async move {
                                let forwarded = query_dns_over_tcp(&query, &mgr, upstream_info, &connector, mtu);
                                let result = tokio::time::timeout(VIRTUAL_DNS_FORWARD_TIMEOUT, forwarded).await;
                                (query, result, permit)
                            });
                        }
                    },
                }
            }
            Some(joined) = forwards.join_next() => {
                if let Err(err) = reply_to_forwarded_query(&mut udp, joined, upstream_info).await {
                    log::debug!("Virtual DNS could not answer a forwarded query: {err}");
                }
            }
        }
    }
    while let Some(joined) = forwards.join_next().await {
        if let Err(err) = reply_to_forwarded_query(&mut udp, joined, upstream_info).await {
            log::debug!("Virtual DNS could not answer a forwarded query: {err}");
            break;
        }
    }
    Ok(())
}

async fn reply_to_forwarded_query(
    udp: &mut IpStackUdpStream,
    joined: Result<ForwardedQuery, tokio::task::JoinError>,
    upstream_info: SessionInfo,
) -> crate::Result<()> {
    let (query, result, _permit) = joined.map_err(std::io::Error::other)?;
    match result {
        Ok(Ok(response)) => {
            udp.write_all(&response).await?;
            log::debug!("Virtual DNS forwarded a query to {}", upstream_info.dst);
            return Ok(());
        }
        Ok(Err(err)) => log::debug!("Virtual DNS could not forward a query to {}: {err}", upstream_info.dst),
        Err(_) => log::debug!("Virtual DNS timed out forwarding a query to {}", upstream_info.dst),
    }
    answer_with_server_failure(udp, &query).await
}

async fn answer_with_server_failure(udp: &mut IpStackUdpStream, query: &[u8]) -> crate::Result<()> {
    let failure = dns::build_server_failure(dns::parse_data_to_dns_message(query, false)?);
    udp.write_all(&failure.to_vec()?).await?;
    Ok(())
}

async fn answer_virtually(udp: &mut IpStackUdpStream, dns: &Mutex<VirtualDns>, query: &[u8]) -> crate::Result<()> {
    let (msg, qname, ip) = dns.lock().await.generate_query(query)?;
    udp.write_all(&msg).await?;
    log::debug!("Virtual DNS query: {qname} -> {ip}");
    Ok(())
}

async fn query_dns_over_tcp(
    query: &[u8],
    mgr: &Arc<dyn ProxyHandlerManager>,
    info: SessionInfo,
    connector: &ProxyConnector,
    mtu: u16,
) -> crate::Result<Vec<u8>> {
    let asked = dns::parse_data_to_dns_message(query, false)?;
    let question = asked.queries.first().ok_or("DNS message without a query")?;
    if matches!(
        question.query_type(),
        hickory_proto::rr::RecordType::AXFR | hickory_proto::rr::RecordType::IXFR
    ) {
        return Err("zone transfers are not forwarded".into());
    }
    let limit = usize::from(mtu).saturating_sub(if info.src.is_ipv4() { 28 } else { IPV6_AND_UDP_HEADER_LEN });
    let proxy_handler = mgr.new_proxy_handler(info, None, false).await?;
    let server_addr = proxy_handler.lock().await.get_server_addr();
    let mut server = connect_to_proxy(connector, server_addr).await?;
    handle_proxy_session(&mut server, proxy_handler).await?;

    let len = u16::try_from(query.len())?;
    let mut request = Vec::with_capacity(std::mem::size_of::<u16>() + query.len());
    request.extend_from_slice(&len.to_be_bytes());
    request.extend_from_slice(query);
    server.write_all(&request).await?;
    traffic_status_update(request.len(), 0);

    let mut response_len = [0_u8; 2];
    server.read_exact(&mut response_len).await?;
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(response_len))];
    server.read_exact(&mut response).await?;
    traffic_status_update(0, response_len.len() + response.len());
    let mut message = dns::parse_data_to_dns_message(&response, false)?;
    dns::remove_address_entries(&mut message);
    Ok(dns::serialize_for_datagram(&message, limit)?)
}

async fn handle_tcp_session(
    mut tcp_stack: IpStackTcpStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    connector: ProxyConnector,
    timeout: Duration,
) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    let mut server = connect_to_proxy(&connector, server_addr).await?;

    log::info!("Beginning {session_info}");

    if let Err(e) = handle_proxy_session_within(timeout, &mut server, proxy_handler.clone()).await {
        tcp_stack.shutdown().await?;
        return Err(e);
    }

    // Bytes the destination sent before the client said anything can arrive in
    // the same read as the proxy's handshake reply. They are still buffered in
    // the handler and must reach the client before anything read later.
    let early = take_early_server_data(&proxy_handler).await?;
    // The handshake is over, but the connection can last for a long time.
    drop(proxy_handler);
    if !early.is_empty()
        && let Err(err) = tcp_stack.write_all(&early).await
    {
        // The client is gone, but what it has sent before still has to arrive.
        log::debug!("{session_info} has lost its client: {err}");
    }

    let res = relay::relay(&mut tcp_stack, &mut server).await;
    log::info!("Ending {session_info} with {res:?}");

    // Without a normal end on one side, the other one must not take what it has got for complete.
    let (upload, download) = res;
    if upload.is_err() {
        break_off(&server);
    }
    if download.is_err() {
        tcp_stack.abort();
    }

    Ok(())
}

#[cfg(feature = "udpgw")]
async fn handle_udp_gateway_session(
    mut udp_stack: IpStackUdpStream,
    udpgw_client: Arc<UdpGwClient>,
    udp_dst: &socks5_impl::Address,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    connector: ProxyConnector,
    ipv6_enabled: bool,
) -> crate::Result<()> {
    let proxy_server_addr = { proxy_handler.lock().await.get_server_addr() };
    let udp_mtu = udpgw_client.get_udp_mtu();
    let udp_timeout = udpgw_client.get_udp_timeout();

    let mut stream = loop {
        match udpgw_client.pop_server_connection_from_queue().await {
            Some(mut stream) => {
                if stream.is_closed() {
                    continue;
                } else {
                    stream.rotate_serial_number();
                    break stream;
                }
            }
            None => {
                let mut tcp_server_stream = create_tcp_stream(&connector, proxy_server_addr).await?;
                let timeout = Duration::from_secs(udp_timeout);
                if let Err(e) = handle_proxy_session_within(timeout, &mut tcp_server_stream, proxy_handler).await {
                    return Err(format!("udpgw connection error: {e}").into());
                }
                break UdpGwClientStream::new(tcp_server_stream);
            }
        }
    };

    let tcp_local_addr = stream.local_addr();
    let sn = stream.serial_number();

    log::info!("[UdpGw] Beginning stream {} {} -> {}", sn, tcp_local_addr, udp_dst);

    let Some(mut reader) = stream.get_reader() else {
        return Err("get reader failed".into());
    };

    let Some(mut writer) = stream.get_writer() else {
        return Err("get writer failed".into());
    };

    let mut tmp_buf = vec![0; udp_mtu.into()];
    // Partial inbound frame kept outside any future: makes the recv branch
    // cancellation-safe under tokio::select! (see recv_udpgw_packet_csafe).
    let mut recv_acc: Vec<u8> = Vec::with_capacity(4096);
    // The connection may only go back to the pool when the flow ends without
    // leaving a partially read frame behind (see recv_udpgw_packet_csafe).
    let mut reusable = false;

    loop {
        tokio::select! {
            len = udp_stack.read(&mut tmp_buf) => {
                let read_len = match len {
                    Ok(0) => {
                        log::info!("[UdpGw] Ending stream {} {} <> {}", sn, tcp_local_addr, udp_dst);
                        reusable = true;
                        break;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        log::info!("[UdpGw] Ending stream {} {} <> {} with udp stack \"{}\"", sn, tcp_local_addr, udp_dst, e);
                        reusable = true;
                        break;
                    }
                };
                traffic_status_update(read_len, 0);
                let sn = stream.serial_number();
                if let Err(e) = UdpGwClient::send_udpgw_packet(ipv6_enabled, &tmp_buf[0..read_len], udp_dst, sn, &mut writer).await {
                    log::info!("[UdpGw] Ending stream {} {} <> {} with send_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                    break;
                }
                log::debug!("[UdpGw] stream {} {} -> {} send len {}", sn, tcp_local_addr, udp_dst, read_len);
                stream.update_activity();
            }
            // Cancellation-safe reader (plain read() + caller-owned buffer):
            // a select! cancellation mid-frame must never lose socket bytes.
            // The per-read timeout is refreshed on every loop iteration, i.e.
            // whenever the application sends a datagram, so active flows keep
            // the stream alive while idle ones are still closed after udp_timeout.
            ret = UdpGwClient::recv_udpgw_packet_csafe(udp_mtu, udp_timeout, &mut reader, &mut recv_acc) => {
                if let Ok((len, _)) = ret {
                    traffic_status_update(0, len);
                }
                match ret {
                    Err(e) => {
                        log::warn!("[UdpGw] Ending stream {} {} <> {} with recv_udpgw_packet {}", sn, tcp_local_addr, udp_dst, e);
                        stream.close();
                        break;
                    }
                    Ok((_, packet)) => match packet {
                        //should not received keepalive
                        UdpGwResponse::KeepAlive => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with recv keepalive", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        //server udp may be timeout,can continue to receive udp data?
                        UdpGwResponse::Error => {
                            log::info!("[UdpGw] Ending stream {} {} <> {} with recv udp error", sn, tcp_local_addr, udp_dst);
                            stream.update_activity();
                            continue;
                        }
                        UdpGwResponse::TcpClose => {
                            log::error!("[UdpGw] Ending stream {} {} <> {} with tcp closed", sn, tcp_local_addr, udp_dst);
                            stream.close();
                            break;
                        }
                        UdpGwResponse::Data(data) => {
                            let conn_id = data.header.conn_id;
                            if conn_id != sn {
                                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} <- {udp_dst} ignoring late packet for retired conn_id {conn_id}");
                                stream.update_activity();
                                continue;
                            }
                            use socks5_impl::StreamOperation;
                            let len = data.len();
                            let f = data.header.flags;
                            log::debug!("[UdpGw] stream {sn} {} <- {} receive {f} len {len}", tcp_local_addr, udp_dst);
                            if let Err(e) = udp_stack.write_all(&data.data).await {
                                log::error!("[UdpGw] Ending stream {} {} <> {} with send_udp_packet {}", sn, tcp_local_addr, udp_dst, e);
                                reusable = true;
                                break;
                            }
                        }
                    }
                }
                stream.update_activity();
            }
        }
    }

    // A connection may only return to the pool when no partial inbound frame is
    // buffered: `recv_acc` can still hold bytes read from the socket before the
    // recv branch was cancelled, and the next reader would start mid-stream.
    if reusable && recv_acc.is_empty() {
        match UdpGwClient::send_udpgw_close_packet(sn, &mut writer).await {
            Ok(len) => {
                traffic_status_update(len, 0);
                stream.update_activity();
                udpgw_client.store_server_connection_full(stream, reader, writer).await;
            }
            Err(e) => {
                log::debug!("[UdpGw] stream {sn} {tcp_local_addr} -> {udp_dst} send close packet failed: {e}");
                stream.close();
            }
        }
    } else {
        stream.close();
    }
    Ok(())
}

async fn handle_udp_associate_session(
    udp_stack: IpStackUdpStream,
    proxy_type: ProxyType,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    connector: ProxyConnector,
    ipv6_enabled: bool,
    joins_datagrams: bool,
    timeout: Duration,
) -> crate::Result<()> {
    use socks5_impl::{Address, StreamOperation, protocol::UdpHeader};

    #[cfg(all(target_os = "linux", feature = "vsock"))]
    if connector.vsock.is_some() {
        return Err("UDP associate is not supported with a proxy reached over vsock".into());
    }

    let (session_info, server_addr, domain_name, udp_addr) = {
        let handler = proxy_handler.lock().await;
        (
            handler.get_session_info(),
            handler.get_server_addr(),
            handler.get_domain_name(),
            handler.get_udp_associate(),
        )
    };

    log::info!("Beginning {session_info}");

    // `_server` is meaningful here, it must be alive all the time
    // to ensure that UDP transmission will not be interrupted accidentally.
    let (_server, udp_addr) = match udp_addr {
        Some(udp_addr) => (None, udp_addr),
        None => {
            let mut server = connect_to_proxy(&connector, server_addr).await?;
            let udp_addr = handle_proxy_session_within(timeout, &mut server, proxy_handler).await?;
            (Some(server), udp_addr.ok_or("udp associate failed")?)
        }
    };

    let udp_server = BatchSocket::connect(create_udp_socket(&connector, udp_addr).await?, udp_addr, joins_datagrams)?;
    let encapsulation = if let ProxyType::Socks4 | ProxyType::Socks5 = proxy_type {
        let port = session_info.dst.port();
        let destination = match domain_name {
            Some(domain_name) => Address::DomainAddress(domain_name.into(), port),
            None => session_info.dst.into(),
        };
        let mut header = Vec::new();
        UdpHeader::new(0, destination).write_to_stream(&mut header)?;
        let dns = (port == DNS_PORT).then_some(DnsAnswers { ipv6_enabled });
        Encapsulation::Socks5 { header, dns }
    } else {
        Encapsulation::None
    };
    UdpRelay::new(udp_stack, udp_server, encapsulation).run().await?;

    log::info!("Ending {session_info}");

    Ok(())
}

async fn handle_dns_over_tcp_session(
    mut udp_stack: IpStackUdpStream,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
    connector: ProxyConnector,
    ipv6_enabled: bool,
    timeout: Duration,
) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    let mut server = connect_to_proxy(&connector, server_addr).await?;

    log::info!("Beginning {session_info}");

    let _ = handle_proxy_session_within(timeout, &mut server, proxy_handler).await?;

    let mut buf1 = [0_u8; 4096];
    let mut buf2 = [0_u8; 4096];
    let mut response_buffer = Vec::new();
    loop {
        tokio::select! {
            len = udp_stack.read(&mut buf1) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                let buf1 = &buf1[..len];

                _ = dns::parse_data_to_dns_message(buf1, false)?;

                // Insert the DNS message length in front of the payload
                let len = u16::try_from(buf1.len())?;
                let mut buf = Vec::with_capacity(std::mem::size_of::<u16>() + usize::from(len));
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(buf1);

                server.write_all(&buf).await?;

                traffic_status_update(buf.len(), 0);
            }
            len = server.read(&mut buf2) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                traffic_status_update(0, len);

                for packet in decode_dns_tcp_responses(&mut response_buffer, &buf2[..len], ipv6_enabled)? {
                    udp_stack.write_all(&packet).await?;
                }
            }
        }
    }

    log::info!("Ending {session_info}");

    Ok(())
}

fn decode_dns_tcp_responses(buffer: &mut Vec<u8>, received: &[u8], ipv6_enabled: bool) -> crate::Result<Vec<Vec<u8>>> {
    buffer.extend_from_slice(received);

    let mut consumed = 0;
    let mut responses = Vec::new();
    while buffer.len() - consumed >= 2 {
        let message_len = u16::from_be_bytes([buffer[consumed], buffer[consumed + 1]]) as usize;
        let frame_end = consumed + 2 + message_len;
        if buffer.len() < frame_end {
            break;
        }

        let mut message = dns::parse_data_to_dns_message(&buffer[consumed + 2..frame_end], false)?;
        let name = dns::extract_domain_from_dns_message(&message)?;
        let ip = dns::extract_ipaddr_from_dns_message(&message);
        log::trace!("DNS over TCP query result: {name} -> {ip:?}");

        if !ipv6_enabled {
            dns::remove_ipv6_entries(&mut message);
        }
        responses.push(message.to_vec()?);
        consumed = frame_end;
    }

    if consumed > 0 {
        buffer.drain(..consumed);
    }
    Ok(responses)
}

/// Returns server data that arrived together with the proxy handshake reply.
///
/// `handle_proxy_session` stops as soon as the handler reports the connection
/// established. Any bytes that followed the reply in the same read are left in
/// the handler's server-side input buffer, because the handler only moves that
/// buffer to its client-bound output once the handler processes its pending data.
async fn take_early_server_data(proxy_handler: &Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<Vec<u8>> {
    let mut handler = proxy_handler.lock().await;
    handler.process_pending().await?;
    let data = handler.peek_data(OutgoingDirection::ToClient).buffer.to_vec();
    handler.consume_data(OutgoingDirection::ToClient, data.len());
    Ok(data)
}

/// Gives the proxy only so much time. One that accepts connections, but never answers, would use up all sessions otherwise.
async fn handle_proxy_session_within<S>(
    timeout: Duration,
    server: &mut S,
    proxy_handler: Arc<Mutex<dyn ProxyHandler>>,
) -> crate::Result<Option<SocketAddr>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(timeout, handle_proxy_session(server, proxy_handler)).await {
        Ok(result) => result,
        Err(_) => Err(format!("the proxy has not answered within {timeout:?}").into()),
    }
}

/// This function is used to handle the business logic of tun2proxy and SOCKS5 server.
/// When handling UDP proxy, the return value UDP associate IP address is the result of this business logic.
/// However, when handling TCP business logic, the return value Ok(None) is meaningless, just indicating that the operation was successful.
async fn handle_proxy_session<S>(server: &mut S, proxy_handler: Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<Option<SocketAddr>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut launched = false;
    let mut proxy_handler = proxy_handler.lock().await;
    let dir = OutgoingDirection::ToServer;
    let (mut tx, mut rx) = (0, 0);
    // Not in the future, because that would need the memory for as long as the session lasts.
    let mut buf = vec![0_u8; 4096];

    loop {
        if proxy_handler.connection_established() {
            break;
        }

        if !launched {
            let data = proxy_handler.peek_data(dir).buffer;
            let len = data.len();
            if len == 0 {
                return Err("proxy_handler launched went wrong".into());
            }
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;

            launched = true;
        }

        let len = server.read(&mut buf).await?;
        if len == 0 {
            return Err("server closed accidentially".into());
        }
        rx += len;
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: &buf[..len],
        };
        proxy_handler.push_data(event).await?;

        let data = proxy_handler.peek_data(dir).buffer;
        let len = data.len();
        if len > 0 {
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
            tx += len;
        }
    }
    traffic_status_update(tx, rx);
    Ok(proxy_handler.get_udp_associate())
}

#[cfg(test)]
mod dns_tcp_response_tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    };
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    fn response_frame(name: &str, record_type: RecordType) -> Vec<u8> {
        let name = Name::from_str(name).unwrap();
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), record_type));
        let answer = match record_type {
            RecordType::A => Record::from_rdata(name, 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
            RecordType::AAAA => Record::from_rdata(name, 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
            _ => panic!("test response must use A or AAAA"),
        };
        message.add_answer(answer);
        let message = message.to_vec().unwrap();
        let mut frame = Vec::with_capacity(message.len() + 2);
        frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
        frame.extend_from_slice(&message);
        frame
    }

    #[test]
    fn dns_tcp_responses_survive_split_prefix_and_body() {
        let frame = response_frame("example.org.", RecordType::A);
        let mut pending = Vec::new();

        assert!(decode_dns_tcp_responses(&mut pending, &frame[..1], true).unwrap().is_empty());
        assert_eq!(pending, frame[..1]);
        assert!(decode_dns_tcp_responses(&mut pending, &frame[1..5], true).unwrap().is_empty());
        assert_eq!(pending, frame[..5]);

        let responses = decode_dns_tcp_responses(&mut pending, &frame[5..], true).unwrap();
        assert_eq!(responses.len(), 1);
        assert!(pending.is_empty());
        let response = dns::parse_data_to_dns_message(&responses[0], false).unwrap();
        assert_eq!(
            dns::extract_ipaddr_from_dns_message(&response).unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn dns_tcp_decoder_handles_coalesced_frames_and_ipv6_filtering() {
        let a_frame = response_frame("a.example.", RecordType::A);
        let aaaa_frame = response_frame("aaaa.example.", RecordType::AAAA);
        let mut coalesced = a_frame;
        coalesced.extend_from_slice(&aaaa_frame);
        let mut pending = Vec::new();

        let responses = decode_dns_tcp_responses(&mut pending, &coalesced, false).unwrap();
        assert_eq!(responses.len(), 2);
        assert!(pending.is_empty());
        let a_response = dns::parse_data_to_dns_message(&responses[0], false).unwrap();
        assert_eq!(a_response.answers.len(), 1);
        let aaaa_response = dns::parse_data_to_dns_message(&responses[1], false).unwrap();
        assert!(aaaa_response.answers.is_empty());
    }

    /// However the connection cuts them, the same answers come out, and what is left is the start of the next one.
    #[test]
    fn dns_tcp_responses_do_not_depend_on_how_they_arrive() {
        random::for_many_inputs(|numbers| {
            let frames: Vec<_> = (0..numbers.up_to(4))
                .map(|index| response_frame(&format!("host{index}.example."), numbers.pick(&[RecordType::A, RecordType::AAAA])))
                .collect();
            let next = response_frame("next.example.", RecordType::A);
            let start = &next[..numbers.up_to(next.len() - 1)];
            let mut pending = Vec::new();
            let mut responses = Vec::new();
            for piece in numbers.pieces(&[&frames.concat(), start].concat()) {
                responses.append(&mut decode_dns_tcp_responses(&mut pending, piece, true).unwrap());
            }
            assert_eq!(pending, start);
            assert_eq!(responses, frames.iter().map(|frame| &frame[2..]).collect::<Vec<_>>());
        });
    }

    #[test]
    fn dns_tcp_responses_can_be_damaged() {
        random::for_many_inputs(|numbers| {
            let mut data = response_frame("example.org.", RecordType::AAAA).repeat(3);
            numbers.damage(&mut data);
            let mut pending = Vec::new();
            for piece in numbers.pieces(&data) {
                let Ok(responses) = decode_dns_tcp_responses(&mut pending, piece, false) else {
                    break;
                };
                for response in responses {
                    let message = dns::parse_data_to_dns_message(&response, false).unwrap();
                    assert!(message.answers.iter().all(|answer| !matches!(answer.data, RData::AAAA(_))));
                }
                assert!(pending.len() < 2 || pending.len() < 2 + usize::from(u16::from_be_bytes([pending[0], pending[1]])));
            }
        });
    }

    #[test]
    fn session_count_guard_releases_count_on_early_exit() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let result: Result<(), ()> = {
            let _guard = SessionCountGuard::new(count.clone(), 1).unwrap();
            assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert!(SessionCountGuard::new(count.clone(), 1).is_none());
            Err(())
        };

        assert!(result.is_err());
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(SessionCountGuard::new(count, 0).is_none());
    }
}

#[cfg(test)]
mod early_server_data_tests {
    use super::*;
    use socks5_impl::protocol::Version::V5;

    fn session() -> SessionInfo {
        SessionInfo::new(
            "10.0.0.2:40000".parse().unwrap(),
            "203.0.113.9:22".parse().unwrap(),
            IpProtocol::Tcp,
        )
    }

    /// Drains what the handler wants to send to the proxy, as the session loop does.
    async fn drain_to_server(handler: &Arc<Mutex<dyn ProxyHandler>>) {
        let mut handler = handler.lock().await;
        let len = handler.peek_data(OutgoingDirection::ToServer).buffer.len();
        handler.consume_data(OutgoingDirection::ToServer, len);
    }

    async fn from_server(handler: &Arc<Mutex<dyn ProxyHandler>>, bytes: &[u8]) {
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: bytes,
        };
        handler.lock().await.push_data(event).await.unwrap();
    }

    /// A server that speaks first (SSH, SMTP, FTP) can have its first bytes
    /// arrive in the same read as the SOCKS5 reply. They must reach the client.
    #[tokio::test]
    async fn socks5_data_read_with_the_reply_is_kept() {
        let manager = SocksProxyManager::new("127.0.0.1:1080".parse().unwrap(), V5, None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();

        drain_to_server(&handler).await; // greeting
        from_server(&handler, &[5, 0]).await; // NO AUTH chosen
        drain_to_server(&handler).await; // CONNECT request

        let mut reply_and_banner = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        reply_and_banner.extend_from_slice(b"SSH-2.0-test\r\n");
        from_server(&handler, &reply_and_banner).await;
        assert!(handler.lock().await.connection_established());

        assert_eq!(take_early_server_data(&handler).await.unwrap(), b"SSH-2.0-test\r\n");
        assert!(take_early_server_data(&handler).await.unwrap().is_empty(), "drained once");
    }

    /// The same for an HTTP CONNECT proxy, whose 200 response can be followed
    /// by the destination's first bytes in one read.
    #[tokio::test]
    async fn http_connect_data_read_with_the_response_is_kept() {
        let manager = HttpManager::new("127.0.0.1:8080".parse().unwrap(), None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();

        drain_to_server(&handler).await; // CONNECT request
        from_server(&handler, b"HTTP/1.1 200 Connection established\r\n\r\n220 smtp.test ESMTP\r\n").await;
        assert!(handler.lock().await.connection_established());

        assert_eq!(take_early_server_data(&handler).await.unwrap(), b"220 smtp.test ESMTP\r\n");
    }

    /// With nothing after the reply, there is nothing to deliver.
    #[tokio::test]
    async fn a_bare_reply_leaves_nothing_behind() {
        let manager = SocksProxyManager::new("127.0.0.1:1080".parse().unwrap(), V5, None);
        let handler = manager.new_proxy_handler(session(), None, false).await.unwrap();
        drain_to_server(&handler).await;
        from_server(&handler, &[5, 0]).await;
        drain_to_server(&handler).await;
        from_server(&handler, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        assert!(handler.lock().await.connection_established());
        assert!(take_early_server_data(&handler).await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::{
        io::ReadBuf,
        net::TcpListener,
        sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
        task::JoinHandle,
        time::Instant,
    };

    const TCP: u8 = 6;
    const UDP: u8 = 17;
    /// Flags of TCP.
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;

    /// A device whose packets come from the test and go there.
    struct TestDevice {
        to_stack: UnboundedReceiver<Vec<u8>>,
        from_stack: UnboundedSender<Vec<u8>>,
    }

    impl AsyncRead for TestDevice {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            if let Some(packet) = ready!(self.to_stack.poll_recv(cx)) {
                buf.put_slice(&packet);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TestDevice {
        fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            let _ = self.from_stack.send(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn checksum(data: &[u8]) -> [u8; 2] {
        let sum: u32 = data.chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]]))).sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        (!((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes()
    }

    /// The first packet of a connection from `src` to port 443 of `dst`, or a datagram without data.
    fn first_packet(protocol: u8, src: &str, dst: &str) -> Vec<u8> {
        if protocol == TCP {
            segment(src, dst, [0, 0], SYN, &[])
        } else {
            packet(protocol, src, dst, &[0, 8, 0, 0], 6)
        }
    }

    /// A later packet of this connection. `numbers` are its sequence number and what it acknowledges.
    fn segment(src: &str, dst: &str, numbers: [u32; 2], flags: u8, data: &[u8]) -> Vec<u8> {
        let numbers = numbers.map(u32::to_be_bytes).concat();
        let content = [&numbers[..], &[5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0], data].concat();
        packet(TCP, src, dst, &content, 16)
    }

    /// `content` is what follows the ports. It has to have an even length.
    fn packet(protocol: u8, src: &str, dst: &str, content: &[u8], checksum_at: usize) -> Vec<u8> {
        let mut segment = [&[0x9c, 0x40, 1, 187], content].concat();
        let len = segment.len() as u8;
        let octets = |address: &str| match address.parse().unwrap() {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        let addresses = [octets(src), octets(dst)].concat();
        let sum = checksum(&[&addresses[..], &[0, protocol, 0, len], &segment].concat());
        segment[checksum_at..checksum_at + 2].copy_from_slice(&sum);
        if addresses.len() > 8 {
            return [&[0x60, 0, 0, 0, 0, len, protocol, 64], &addresses[..], &segment].concat();
        }
        let mut header = [&[0x45, 0, 0, 20 + len, 0, 0, 0x40, 0, 64, protocol, 0, 0], &addresses[..]].concat();
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum);
        [header, segment].concat()
    }

    /// tun2proxy, with the test in the place of its device and of its proxy.
    struct Tunnel {
        to_stack: UnboundedSender<Vec<u8>>,
        from_stack: UnboundedReceiver<Vec<u8>>,
        proxy: TcpListener,
        shutdown_token: CancellationToken,
        task: JoinHandle<crate::Result<usize>>,
    }

    impl Tunnel {
        async fn start(proxy_type: &str) -> Self {
            Self::start_with(proxy_type, Args::default()).await
        }

        async fn start_with(proxy_type: &str, mut args: Args) -> Self {
            let proxy = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let url = format!("{proxy_type}://{}", proxy.local_addr().unwrap());
            args.proxy(ProxyParameters::try_from(url.as_str()).unwrap());
            let ((to_stack, from_test), (to_test, from_stack)) = (unbounded_channel(), unbounded_channel());
            let device = TestDevice {
                to_stack: from_test,
                from_stack: to_test,
            };
            let shutdown_token = CancellationToken::new();
            let task = tokio::spawn(run(device, 1500, args, shutdown_token.clone()));
            Self {
                to_stack,
                from_stack,
                proxy,
                shutdown_token,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown_token.cancel();
            assert_eq!(self.task.await.unwrap().unwrap(), 0, "sessions are left");
        }
    }

    /// Then the program ends with an error, so that a service manager starts it again.
    #[tokio::test]
    async fn too_many_sessions_are_the_reason_for_the_end() {
        for protocol in [TCP, UDP] {
            let args = Args {
                max_sessions: 2,
                exit_on_fatal_error: true,
                ..Args::default()
            };
            let tunnel = Tunnel::start_with("socks5", args).await;
            for source in ["10.0.0.2", "10.0.0.3", "10.0.0.4"] {
                tunnel.to_stack.send(first_packet(protocol, source, "192.0.2.1")).unwrap();
            }
            assert_eq!(tunnel.task.await.unwrap().unwrap(), 2);
        }
    }

    /// A caller of the library can ask for it. That is no reason to panic.
    #[tokio::test]
    async fn a_proxy_that_cannot_be_used_is_an_error() {
        for proxy in [
            ProxyParameters::new(ProxyType::Mixed, Some("127.0.0.1:1080".parse().unwrap()), None),
            ProxyParameters::new(ProxyType::Socks5, None, None),
        ] {
            let ((_to_stack, from_test), (to_test, _from_stack)) = (unbounded_channel(), unbounded_channel());
            let device = TestDevice {
                to_stack: from_test,
                from_stack: to_test,
            };
            let args = Args { proxy, ..Args::default() };
            assert!(run(device, 1500, args, CancellationToken::new()).await.is_err());
        }
    }

    /// SOCKS4 has no IPv6. That only concerns those who try to use it.
    #[tokio::test]
    async fn a_connection_that_the_proxy_does_not_support_ends_alone() {
        let mut tunnel = Tunnel::start("socks4").await;
        tunnel.to_stack.send(first_packet(TCP, "fd00::2", "2001:db8::1")).unwrap();
        // Behind the IPv6 header, and the flags of TCP.
        while tunnel.from_stack.recv().await.expect("the tunnel has ended")[40 + 13] & 4 == 0 {}

        tunnel.to_stack.send(first_packet(TCP, "10.0.0.2", "192.0.2.1")).unwrap();
        let (mut proxy, _) = tunnel.proxy.accept().await.unwrap();
        let mut request = [0; 8];
        proxy.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [4, 1, 1, 187, 192, 0, 2, 1]);
        tunnel.stop().await;
    }

    /// There is no way to ask such a proxy for them. SOCKS4 was asked for a connection to their destination instead.
    #[tokio::test(start_paused = true)]
    async fn a_proxy_without_datagrams_does_not_hear_of_any() {
        for proxy_type in ["socks4", "http"] {
            let tunnel = Tunnel::start(proxy_type).await;
            tunnel.to_stack.send(first_packet(UDP, "10.0.0.2", "192.0.2.1")).unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(1), tunnel.proxy.accept()).await;
            assert!(connection.is_err(), "{proxy_type}");
            tunnel.stop().await;
        }
    }

    /// The client has sent something and is gone before the proxy has answered. And right with its answer, the proxy sends data for the
    /// client. This cannot arrive any more, but what the client has sent does.
    #[tokio::test(start_paused = true)]
    async fn a_client_can_be_gone_before_the_proxy_has_answered() {
        let mut tunnel = Tunnel::start("socks4").await;
        let (src, dst) = ("10.0.0.2", "192.0.2.1");
        tunnel.to_stack.send(first_packet(TCP, src, dst)).unwrap();
        let (mut proxy, _) = tunnel.proxy.accept().await.unwrap();
        proxy.read_exact(&mut [0; 9]).await.unwrap();
        let answer = tunnel.from_stack.recv().await.unwrap();
        let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
        tunnel.to_stack.send(segment(src, dst, [1, ack], ACK, b"question")).unwrap();
        tunnel.to_stack.send(segment(src, dst, [9, ack], RST, b"")).unwrap();
        // The clock only moves when nothing else is left to do.
        tokio::time::sleep(Duration::from_millis(1)).await;

        proxy.write_all(b"\0\x5a\0\0\0\0\0\0welcome").await.unwrap();
        let mut received = Vec::new();
        let error = proxy.read_to_end(&mut received).await.unwrap_err();
        assert_eq!(
            (&received[..], error.kind()),
            (&b"question"[..], std::io::ErrorKind::ConnectionReset)
        );
        tunnel.stop().await;
    }

    /// It has accepted the connection, but that is all. Without a limit, the session would be there for as long as the proxy is.
    #[tokio::test(start_paused = true)]
    async fn a_proxy_that_does_not_answer_is_given_up() {
        for (proxy_type, protocol, seconds) in [("socks5", TCP, 600), ("socks4", TCP, 600), ("http", TCP, 600), ("socks5", UDP, 10)] {
            let tunnel = Tunnel::start(proxy_type).await;
            let start = Instant::now();
            tunnel.to_stack.send(first_packet(protocol, "10.0.0.2", "192.0.2.1")).unwrap();
            let (mut proxy, _) = tunnel.proxy.accept().await.unwrap();
            let mut request = Vec::new();
            proxy.read_to_end(&mut request).await.unwrap();
            assert!(!request.is_empty());
            assert_eq!(start.elapsed().as_secs(), seconds, "with {proxy_type} and protocol {protocol}");
            tunnel.stop().await;
        }
    }
}
