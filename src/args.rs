use crate::Result;
use socks5_impl::{ProxyParameters, ProxyType};
use std::net::IpAddr;
use std::str::FromStr;
use tproxy_config::IpCidr;

/// The limits for `tcp_window`. A connection needs a few packets on the way, and so much memory is never needed.
pub(crate) const MIN_TCP_WINDOW: u32 = 16 * 1024;
pub(crate) const MAX_TCP_WINDOW: u32 = 256 * 1024 * 1024;

#[macro_export]
macro_rules! version_info {
    () => {
        concat!(env!("CARGO_PKG_VERSION"), " (", env!("GIT_HASH"), " ", env!("BUILD_TIME"), ")")
    };
}

fn about_info() -> &'static str {
    concat!("Tunnel interface to proxy.\nVersion: ", version_info!())
}

#[derive(Debug, Clone, clap::Parser, serde::Serialize, serde::Deserialize)]
#[command(author, version = version_info!(), about = about_info(), long_about = None)]
pub struct Args {
    /// Proxy URL in the form proto://[username[:password]@]host:port,
    /// where proto is one of socks4, socks5, http.
    /// Username and password are encoded in percent encoding. For example:
    /// socks5://myname:pass%40word@127.0.0.1:1080
    #[arg(short, long, value_parser = parse_proxy, value_name = "URL")]
    pub proxy: ProxyParameters,

    /// Name of the tun interface, such as tun0, utun4, etc.
    /// If this option is not provided, the OS will generate a random one.
    #[arg(short, long, value_name = "name", value_parser = validate_tun)]
    #[cfg_attr(unix, arg(conflicts_with = "tun_fd"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<String>,

    /// IPv4 address of the TUN adapter (requires --tun-gateway).
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[arg(long, value_name = "IP", requires = "tun_gateway")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_ip: Option<std::net::Ipv4Addr>,

    /// IPv4 gateway of the TUN adapter (requires --tun-ip).
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[arg(long, value_name = "IP", requires = "tun_ip")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_gateway: Option<std::net::Ipv4Addr>,

    /// IPv4 netmask for --tun-ip (default: 255.255.255.0).
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[arg(long, value_name = "MASK", requires = "tun_ip")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_netmask: Option<std::net::Ipv4Addr>,

    /// Use a TAP device (layer 2) instead of a TUN device (layer 3).
    /// tun2proxy then acts as the gateway of an Ethernet segment, to which
    /// e.g. virtual machines can be connected by means of a bridge.
    /// A device passed by --tun-fd must have been opened with IFF_NO_PI and
    /// without IFF_VNET_HDR, as TAP devices have no offloads and a single queue.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    #[serde(default)]
    pub tap: bool,

    /// Run a DHCP server on the TAP device, which assigns IPv4 addresses to
    /// the connected hosts and makes them use tun2proxy as their gateway and
    /// DNS server (requires --tap).
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "tap")]
    #[serde(default)]
    pub dhcp: bool,

    /// File descriptor of the tun/tap interface.
    /// On Linux, the descriptor must have been opened with IFF_NO_PI.
    /// tun2proxy does not inspect or change that kernel setting for a raw FD.
    #[cfg(unix)]
    #[arg(long, value_name = "fd", conflicts_with = "tun")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_fd: Option<i32>,

    /// Close the received file descriptor on drop (requires --tun-fd).
    #[cfg(unix)]
    #[arg(long, value_name = "BOOL", conflicts_with = "tun", requires = "tun_fd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_fd_on_drop: Option<bool>,

    /// Create a tun interface in a newly created unprivileged namespace
    /// while maintaining proxy connectivity via the global network namespace.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long)]
    pub unshare: bool,

    /// Create a pidfile of `unshare` process when using `--unshare`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "path")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unshare_pidfile: Option<String>,

    /// File descriptor for UNIX datagram socket meant to transfer
    /// network sockets from global namespace to the new one.
    /// See `unshare(1)`, `namespaces(7)`, `sendmsg(2)`, `unix(7)`.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "fd", hide(true))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_transfer_fd: Option<i32>,

    /// Address of the proxy, looked up in the global namespace for the new one.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(long, value_name = "IP:PORT", hide(true))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_addr: Option<std::net::SocketAddr>,

    /// Specify a command to run with root-like capabilities in the new namespace
    /// when using `--unshare`.
    /// This could be useful to start additional daemons, e.g. `openvpn` instance.
    #[cfg(all(target_os = "linux", feature = "unshare"))]
    #[arg(requires = "unshare")]
    pub admin_command: Vec<std::ffi::OsString>,

    /// Connect to the proxy over vsock, at CID:PORT, instead of the address in --proxy,
    /// which still gives the protocol and credentials. For a virtual machine whose only
    /// link to its host is vsock.
    #[cfg(all(target_os = "linux", feature = "vsock"))]
    #[arg(long, value_name = "CID:PORT")]
    #[cfg_attr(feature = "udpgw", arg(conflicts_with = "udpgw_server"))]
    #[cfg_attr(feature = "unshare", arg(conflicts_with = "unshare"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_vsock: Option<ArgVsock>,

    /// IPv6 enabled
    #[arg(short = '6', long)]
    pub ipv6_enabled: bool,

    /// Routing and system setup, which decides whether to setup the routing and system configuration.
    /// This option requires root-like privileges on every platform.
    /// It is very important on Linux, see `capabilities(7)`.
    #[arg(short, long)]
    pub setup: bool,

    /// DNS handling strategy
    #[arg(short, long, value_name = "strategy", value_enum, default_value = "direct")]
    pub dns: ArgDns,

    /// DNS resolver address
    #[arg(long, value_name = "IP", default_value = "8.8.8.8")]
    pub dns_addr: IpAddr,

    /// IP address pool to be used by virtual DNS in CIDR notation.
    #[arg(long, value_name = "CIDR", default_value = "198.18.0.0/15")]
    pub virtual_dns_pool: IpCidr,

    /// IPs used in routing setup which should bypass the tunnel,
    /// in the form of IP or IP/CIDR. Multiple IPs can be specified,
    /// e.g. --bypass 3.4.5.0/24 --bypass 5.6.7.8
    #[arg(short, long, value_name = "IP/CIDR")]
    pub bypass: Vec<IpCidr>,

    /// MTU of the TUN device. Userspace TCP stack uses (MTU - 40) as the
    /// effective MSS for synthesized segments going to the kernel side, so
    /// lower this when the kernel forwards the traffic onwards through a
    /// link with a smaller MTU (e.g. a WireGuard tunnel at 1420) to avoid
    /// having the bigger segments silently dropped.
    #[arg(long, value_name = "bytes", default_value_t = tun::DEFAULT_MTU)]
    pub mtu: u16,

    /// TCP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "600")]
    pub tcp_timeout: u64,

    /// The largest TCP segments that the clients may send, which is the MSS that is
    /// announced to them [default: what fits into the MTU]. Less than that only helps if
    /// the packets of a client pass a link with a smaller MTU before they get here.
    #[arg(long, value_name = "bytes")]
    pub tcp_mss: Option<u16>,

    /// About how much data of a TCP connection can wait in the tunnel for the proxy, and
    /// how much can be on the way to the client [default: 262144]. With more, transfers are
    /// faster. But then small requests wait longer while others use the whole tunnel, and
    /// connections with one side that is slower than the other need more memory. With less,
    /// it is the other way round.
    #[arg(long, value_name = "bytes", value_parser = clap::value_parser!(u32).range(i64::from(MIN_TCP_WINDOW)..=i64::from(MAX_TCP_WINDOW)))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_window: Option<u32>,

    /// Send the greeting, the credentials and the request to a SOCKS5 proxy at once, instead of waiting for its answer to
    /// each of them. That saves one round trip for each connection, or two with credentials, which matters if the proxy
    /// is far away. Some proxies cannot deal with it. The proxy must want the credentials if there are any in its URL.
    #[arg(long)]
    #[serde(default)]
    pub socks5_pipeline: bool,

    /// Exchange only packets that fit into the MTU with the kernel, both for the tunnel
    /// and for datagrams to the proxy. By default, large ones with the data of many
    /// segments or datagrams are exchanged as well, which makes transfers several times
    /// as fast. That needs a kernel which supports it, and a --tun-fd has to be opened
    /// with IFF_VNET_HDR. With such a --tun-fd, this option only stops the large packets
    /// that come from the tunnel.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    #[serde(default)]
    pub no_offload: bool,

    /// How many queues the tun interface has. The packets of each are read one after the
    /// other, so with more of them, several CPUs can do that at the same time [default: half
    /// of the CPUs, at most 4]. An interface that exists already has only one, unless it was
    /// made for several, for example with `ip tuntap add name tun0 mode tun multi_queue user
    /// NAME`. A --tun-fd is always one.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "number")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queues: Option<usize>,

    /// UDP timeout in seconds
    #[arg(long, value_name = "seconds", default_value = "10")]
    pub udp_timeout: u64,

    /// Daemonize for unix family or run as Windows service
    #[cfg(feature = "daemonize")]
    #[arg(long)]
    pub daemonize: bool,

    /// Exit immediately when fatal error occurs, useful for running as a service
    #[arg(long)]
    pub exit_on_fatal_error: bool,

    /// Maximum number of sessions to be handled concurrently
    #[arg(long, value_name = "number", default_value = "200")]
    pub max_sessions: usize,

    /// UDP gateway server address, forwards UDP packets via specified TCP server
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "IP:PORT")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_server: Option<std::net::SocketAddr>,

    /// Max connections for the UDP gateway, default value is 5
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "number", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_connections: Option<usize>,

    /// Keepalive interval in seconds for the UDP gateway, default value is 30
    #[cfg(feature = "udpgw")]
    #[arg(long, value_name = "seconds", requires = "udpgw_server")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udpgw_keepalive: Option<u64>,

    /// Verbosity level, possible values [off, error, warn, info, debug, trace]
    #[arg(short, long, value_name = "level", default_value = "info")]
    pub verbosity: log::LevelFilter,
}

fn parse_proxy(url: &str) -> Result<ProxyParameters> {
    let proxy = ProxyParameters::try_from(url).map_err(|err| err.to_string())?;
    if proxy.proxy_type == ProxyType::Mixed {
        // The crate has this type for servers that understand several protocols. A client has to choose one of them.
        return Err("`mixed` is no protocol. Use one that the proxy understands instead: socks4, socks5 or http".into());
    }
    Ok(proxy)
}

fn validate_tun(p: &str) -> Result<String> {
    #[cfg(target_os = "macos")]
    if p.len() <= 4 || &p[..4] != "utun" {
        return Err(crate::Error::from("Invalid tun interface name, please use utunX"));
    }
    Ok(p.to_string())
}

impl Default for Args {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        let setup = false;
        #[cfg(not(target_os = "linux"))]
        let setup = true;
        Args {
            proxy: ProxyParameters::default(),
            tun: None,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            tun_ip: None,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            tun_gateway: None,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            tun_netmask: None,
            #[cfg(target_os = "linux")]
            tap: false,
            #[cfg(target_os = "linux")]
            dhcp: false,
            #[cfg(unix)]
            tun_fd: None,
            #[cfg(unix)]
            close_fd_on_drop: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare: false,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            unshare_pidfile: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            socket_transfer_fd: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            proxy_addr: None,
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            admin_command: Vec::new(),
            #[cfg(all(target_os = "linux", feature = "vsock"))]
            proxy_vsock: None,
            ipv6_enabled: false,
            setup,
            dns: ArgDns::default(),
            dns_addr: "8.8.8.8".parse().unwrap(),
            bypass: vec![],
            mtu: tun::DEFAULT_MTU,
            tcp_timeout: 600,
            tcp_mss: None,
            tcp_window: None,
            socks5_pipeline: false,
            #[cfg(target_os = "linux")]
            no_offload: false,
            #[cfg(target_os = "linux")]
            queues: None,
            udp_timeout: 10,
            verbosity: log::LevelFilter::Info,
            virtual_dns_pool: IpCidr::from_str("198.18.0.0/15").unwrap(),
            #[cfg(feature = "daemonize")]
            daemonize: false,
            exit_on_fatal_error: false,
            max_sessions: 200,
            #[cfg(feature = "udpgw")]
            udpgw_server: None,
            #[cfg(feature = "udpgw")]
            udpgw_connections: None,
            #[cfg(feature = "udpgw")]
            udpgw_keepalive: None,
        }
    }
}

impl Args {
    #[allow(clippy::let_and_return)]
    pub fn parse_args() -> Self {
        let args = <Self as ::clap::Parser>::parse();
        #[cfg(target_os = "linux")]
        if !args.setup && args.tun.is_none() && args.tun_fd.is_none() {
            eprintln!("Missing required argument, '--tun' or '--tun-fd' must be present when '--setup' is not used.");
            std::process::exit(-1);
        }
        args
    }

    pub fn proxy(&mut self, proxy: ProxyParameters) -> &mut Self {
        self.proxy = proxy;
        self
    }

    pub fn dns(&mut self, dns: ArgDns) -> &mut Self {
        self.dns = dns;
        self
    }

    #[cfg(all(target_os = "linux", feature = "vsock"))]
    pub fn proxy_vsock(&mut self, proxy_vsock: ArgVsock) -> &mut Self {
        self.proxy_vsock = Some(proxy_vsock);
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_server(&mut self, udpgw: std::net::SocketAddr) -> &mut Self {
        self.udpgw_server = Some(udpgw);
        self
    }

    #[cfg(feature = "udpgw")]
    pub fn udpgw_connections(&mut self, udpgw_connections: usize) -> &mut Self {
        self.udpgw_connections = Some(udpgw_connections);
        self
    }

    #[cfg(unix)]
    pub fn tun_fd(&mut self, tun_fd: Option<i32>) -> &mut Self {
        self.tun_fd = tun_fd;
        self
    }

    #[cfg(unix)]
    pub fn close_fd_on_drop(&mut self, close_fd_on_drop: bool) -> &mut Self {
        self.close_fd_on_drop = Some(close_fd_on_drop);
        self
    }

    pub fn verbosity(&mut self, verbosity: log::LevelFilter) -> &mut Self {
        self.verbosity = verbosity;
        self
    }

    pub fn tun(&mut self, tun: String) -> &mut Self {
        self.tun = Some(tun);
        self
    }

    #[cfg(target_os = "linux")]
    pub fn no_offload(&mut self, no_offload: bool) -> &mut Self {
        self.no_offload = no_offload;
        self
    }

    #[cfg(target_os = "linux")]
    pub fn queues(&mut self, queues: usize) -> &mut Self {
        self.queues = Some(queues);
        self
    }

    pub fn tcp_window(&mut self, tcp_window: u32) -> &mut Self {
        self.tcp_window = Some(tcp_window);
        self
    }

    pub fn socks5_pipeline(&mut self, socks5_pipeline: bool) -> &mut Self {
        self.socks5_pipeline = socks5_pipeline;
        self
    }

    pub fn dns_addr(&mut self, dns_addr: IpAddr) -> &mut Self {
        self.dns_addr = dns_addr;
        self
    }

    pub fn bypass(&mut self, bypass: IpCidr) -> &mut Self {
        self.bypass.push(bypass);
        self
    }

    pub fn ipv6_enabled(&mut self, ipv6_enabled: bool) -> &mut Self {
        self.ipv6_enabled = ipv6_enabled;
        self
    }

    pub fn setup(&mut self, setup: bool) -> &mut Self {
        self.setup = setup;
        self
    }
}

/// A vsock address: the context ID of a virtual machine or its host, and a port
#[cfg(all(target_os = "linux", feature = "vsock"))]
#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArgVsock {
    pub cid: u32,
    pub port: u32,
}

#[cfg(all(target_os = "linux", feature = "vsock"))]
impl FromStr for ArgVsock {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self> {
        let invalid = || crate::Error::from(format!("Invalid vsock address \"{s}\", expected CID:PORT"));
        let (cid, port) = s.split_once(':').ok_or_else(invalid)?;
        Ok(ArgVsock {
            cid: cid.parse().map_err(|_| invalid())?,
            port: port.parse().map_err(|_| invalid())?,
        })
    }
}

/// DNS query handling strategy
/// - Virtual: Use a virtual DNS server to handle DNS queries, also known as Fake-IP mode
/// - OverTcp: Use TCP to send DNS queries to the DNS server
/// - Direct: Do not handle DNS by relying on DNS server bypassing
#[repr(C)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum ArgDns {
    Virtual = 0,
    OverTcp,
    #[default]
    Direct,
}

#[cfg(target_os = "android")]
impl TryFrom<jni::sys::jint> for ArgDns {
    type Error = crate::Error;
    fn try_from(value: jni::sys::jint) -> Result<Self> {
        match value {
            0 => Ok(ArgDns::Virtual),
            1 => Ok(ArgDns::OverTcp),
            2 => Ok(ArgDns::Direct),
            _ => Err(crate::Error::from("Invalid DNS strategy")),
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "vsock"))]
mod vsock_tests {
    use super::{ArgVsock, Args};
    use clap::Parser;
    use std::str::FromStr;

    const PROXY: [&str; 5] = ["tun2proxy-bin", "--proxy", "http://127.0.0.1:3128", "--tun", "tun0"];

    #[test]
    fn parses_a_context_id_and_a_port() {
        assert_eq!(ArgVsock::from_str("2:3128").unwrap(), ArgVsock { cid: 2, port: 3128 });
    }

    #[test]
    fn refuses_an_address_that_is_not_two_numbers() {
        for invalid in ["2", "2:", ":3128", "host:3128", "2:3128:1", "-1:3128", "2:4294967296"] {
            assert!(ArgVsock::from_str(invalid).is_err(), "{invalid} was accepted");
        }
    }

    #[test]
    fn reads_the_vsock_address_of_the_proxy() {
        let args = Args::try_parse_from(PROXY.iter().copied().chain(["--proxy-vsock", "2:3128"])).unwrap();
        assert_eq!(args.proxy_vsock, Some(ArgVsock { cid: 2, port: 3128 }));
    }

    #[cfg(feature = "udpgw")]
    #[test]
    fn refuses_a_udp_gateway_with_a_proxy_over_vsock() {
        let arguments = PROXY
            .iter()
            .copied()
            .chain(["--proxy-vsock", "2:3128", "--udpgw-server", "127.0.0.1:7300"]);
        assert!(Args::try_parse_from(arguments).is_err());
    }

    #[cfg(feature = "unshare")]
    #[test]
    fn refuses_unshare_with_a_proxy_over_vsock() {
        let arguments = PROXY.iter().copied().chain(["--proxy-vsock", "2:3128", "--unshare"]);
        assert!(Args::try_parse_from(arguments).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proxies_that_tun2proxy_can_talk_to_are_accepted() {
        for (url, expected) in [
            ("socks4://127.0.0.1:1080", Some(ProxyType::Socks4)),
            ("socks5://127.0.0.1:1080", Some(ProxyType::Socks5)),
            ("http://127.0.0.1:8080", Some(ProxyType::Http)),
            ("none", Some(ProxyType::None)),
            ("mixed://127.0.0.1:1080", None),
        ] {
            let args = <Args as clap::Parser>::try_parse_from(["tun2proxy", "--proxy", url]);
            assert_eq!(args.ok().map(|args| args.proxy.proxy_type), expected, "{url}");
        }
    }
}
