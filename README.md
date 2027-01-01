[![tun2proxy](https://socialify.git.ci/tun2proxy/tun2proxy/image?logo=https%3A%2F%2Favatars.githubusercontent.com%2Fu%2F166490253%3Fs%3D400%26u%3D85d62eec8975a6e9ffa92c7414a5460abd0661ef%26v%3D4&description=1&name=1&forks=1&stargazers=1&theme=Light)](https://github.com/tun2proxy/tun2proxy)

# tun2proxy

A tunnel interface for HTTP and SOCKS proxies on Linux, Android, macOS, iOS and Windows.

[![Crates.io](https://img.shields.io/crates/v/tun2proxy.svg)](https://crates.io/crates/tun2proxy)
[![tun2proxy](https://docs.rs/tun2proxy/badge.svg)](https://docs.rs/tun2proxy)
[![Documentation](https://img.shields.io/badge/docs-release-brightgreen.svg?style=flat)](https://docs.rs/tun2proxy)
[![Download](https://img.shields.io/crates/d/tun2proxy.svg)](https://crates.io/crates/tun2proxy)
[![License](https://img.shields.io/crates/l/tun2proxy.svg?style=flat)](https://github.com/tun2proxy/tun2proxy/blob/master/LICENSE)

> Additional information can be found in the [wiki](https://github.com/tun2proxy/tun2proxy/wiki)

## Features

- HTTP proxy support (unauthenticated, basic and digest auth)
- SOCKS4 and SOCKS5 support (unauthenticated, username/password auth)
- SOCKS4a and SOCKS5h support (through the virtual DNS feature)
- Minimal configuration setup for routing all traffic
- IPv4 and IPv6 support
- GFW evasion mechanism for certain use cases (see [issue #35](https://github.com/tun2proxy/tun2proxy/issues/35))
- SOCKS5 UDP support
- Native support for proxying DNS over TCP
- Connection to the proxy over vsock, for a virtual machine without a network interface (Linux)
- UdpGW (UDP gateway) support for UDP over TCP, see the [wiki](https://github.com/tun2proxy/tun2proxy/wiki/UDP-gateway-feature) for more information
- Session info embedding for per-app routing on Android (see below)
- TAP device (layer 2) support on Linux with an optional DHCP server, e.g. for virtual machines (see [below](#tap-devices))

## Session Info for Per-App Routing (Android)

To enable per-app traffic routing on Android 10+, you can embed session information (protocol, source IP, source port) in the SOCKS5 username field. This allows your proxy server to call `getConnectionOwnerUid()` to identify which app initiated the connection.

To enable this feature, append `+info` to your username:

```bash
# Without session info (normal mode)
tun2proxy --proxy "socks5://user:pass@127.0.0.1:1080"

# With session info
tun2proxy --proxy "socks5://user+info:pass@127.0.0.1:1080"
```

The proxy server will receive the username in the format:

```
original_username|protocol|src_ip|src_port
```

`|` is a literal field delimiter in this format. The client does not escape `|` characters in
`original_username`, so when using `+info`, the original username must not contain `|` (including
a `|` introduced via percent-encoding in the proxy URL), otherwise the value becomes ambiguous for
server-side parsers.

For example, `user+info` becomes `user|tcp|10.0.0.5|54321`.

Servers should parse this as exactly four `|`-separated fields and reject usernames that do not
meet that requirement.

## Build

Clone the repository and `cd` into the project folder. Then run the following:

```
cargo build --release
```

At the moment, this takes patched versions of [ipstack](https://github.com/blechschmidt/ipstack) and
[tun](https://github.com/blechschmidt/rust-tun) from GitHub, see `[patch.crates-io]` in [Cargo.toml](Cargo.toml).

A static build for musl should have the feature `mimalloc`. The allocator of musl itself returns memory to the kernel all the
time, and uploads over UDP only reach a third of the speed with it. The feature needs a C compiler for this target, for example the
package `musl-tools` of Debian and Ubuntu:

```
cargo build --release --features mimalloc --target x86_64-unknown-linux-musl
```

### Tests

`cargo test` runs the unit tests. On Linux, it also tests `--unshare` with the program itself. Each of these tests makes new namespaces
first, so they need no rights and change nothing outside. If your system does not allow that, they are skipped. Other integration tests
run tun2proxy with proxies in containers, see [tests/run-tests.sh](tests/run-tests.sh).

### Building Framework for Apple Devices

To build an XCFramework for macOS and iOS, run the following:

```
./build-apple.sh
```

## Installation

### Install from binary

Download the binary from [releases](https://github.com/tun2proxy/tun2proxy/releases) and put it in your `PATH`.

<details>
  <summary>Authenticity Verification</summary>

Since v0.2.23 [build provenance attestations](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds#verifying-artifact-attestations-with-the-github-cli)
are supported. These allow you to ensure that the builds have been generated from the code on GitHub through the GitHub
CI/CD pipeline. To verify the authenticity of the build files, you can use the [GitHub CLI](https://cli.github.com/):

```shell
gh attestation verify <*.zip file> --owner tun2proxy
```

</details>

### Install from source

If you have [rust](https://rustup.rs/) toolchain installed, this should work:

```shell
cargo install tun2proxy
```

> Note: In Windows, you need to copy [wintun](https://www.wintun.net/) DLL to the same directory as the binary.
> It's `%USERPROFILE%\.cargo\bin` by default.

## Setup

## Automated Setup

Using `--setup`, you can have tun2proxy configure your system to automatically route all traffic through the
specified proxy. This requires running the tool as root and will roughly perform the steps outlined in the section
describing the manual setup, except that a bind mount is used to overlay the `/etc/resolv.conf` file.

You would then run the tool as follows:

```bash
sudo ./target/release/tun2proxy-bin --setup --proxy "socks5://1.2.3.4:1080"
```

Apart from SOCKS5, SOCKS4 and HTTP are supported.

Note that if your proxy is a non-global IP address (e.g. because the proxy is provided by some tunneling tool running
locally), you will additionally need to provide the public IP address of the server through which the traffic is
actually tunneled. In such a case, the tool will tell you to specify the address through `--bypass <IP/CIDR>` if you
wish to make use of the automated setup feature.

### Avoiding TUN subnet conflicts

If the default TUN subnet overlaps a LAN, its connected route may take precedence over a broader
`--bypass` route. On Windows, Linux and macOS, choose an unused subnet and pass both the adapter
address and gateway. For example, add these options to the command above:

```text
--tun-ip 192.168.254.33 --tun-gateway 192.168.254.1 --tun-netmask 255.255.255.0
```

The addresses must be distinct hosts in the same subnet. The mask defaults to 255.255.255.0.
These settings apply to the adapter and automatic route setup. The virtual DNS pool is configured separately.

## Manual Setup

A standard setup, which would route all traffic from your system through the tunnel interface, could look as follows:

```shell
# The proxy type can be either SOCKS4, SOCKS5 or HTTP.
PROXY_TYPE=SOCKS5
PROXY_IP=1.2.3.4
PROXY_PORT=1080
BYPASS_IP=123.45.67.89

# Create a tunnel interface named tun0 which you can bind to,
# so we don't need to run tun2proxy as root.
# With more than two CPUs, add multi_queue at the end of the first command, so that several of them can read its packets.
sudo ip tuntap add name tun0 mode tun user "$USER"
sudo ip link set tun0 up

# To prevent a routing loop, we add a route to the proxy server that behaves
# like the default route.
sudo ip route add "$BYPASS_IP" $(ip route | grep '^default' | cut -d ' ' -f 2-)

# Route all your traffic through tun0 without interfering with the default route.
sudo ip route add 128.0.0.0/1 dev tun0
sudo ip route add 0.0.0.0/1 dev tun0

# If you wish to also route IPv6 traffic through the proxy, these two commands will do.
sudo ip route add ::/1 dev tun0
sudo ip route add 8000::/1 dev tun0

# Make sure that DNS queries are routed through the tunnel.
sudo sh -c "echo nameserver 198.18.0.1 > /etc/resolv.conf"

./target/release/tun2proxy-bin --tun tun0 --proxy "$PROXY_TYPE://$PROXY_IP:$PROXY_PORT"
```

This tool implements a virtual DNS feature that is used by switch `--dns virtual`. When a DNS packet to port 53 is detected, an IP
address from `198.18.0.0/15` is chosen and mapped to the query name. Connections destined for an IP address from that
range will supply the proxy with the mapped query name instead of the IP address. Queries for records without addresses,
such as SRV, TXT or MX, are sent over TCP through the proxy to the DNS server, as with `--dns over-tcp`, and records with
addresses are removed from the answers. An answer too large for one packet is sent without its records and with the
truncation flag set. The client can then ask again over TCP, which works only if the proxy can reach its DNS server.
If forwarding fails, if 64 queries are already being forwarded, or if the query asks for a
zone transfer, the client gets a SERVFAIL answer. Since many proxies do not support UDP,
this enables an out-of-the-box experience in most cases, without relying on third-party resolvers or applications.
Depending on your use case, you may want to disable this feature using `--dns direct`.
In that case, you might need an additional tool like [dnsproxy](https://github.com/AdguardTeam/dnsproxy) that is
configured to listen on a local UDP port and communicates with a third-party upstream DNS server via TCP.

When you terminate this program and want to eliminate the impact caused by the above several commands,
you can execute the following command. The routes will be automatically deleted with the tunnel device.

```shell
sudo ip link del tun0
```

## TAP Devices

On Linux, tun2proxy can use a TAP device (layer 2) instead of a TUN device (layer 3) by means of `--tap`. It then acts as
the gateway of an Ethernet segment, to which you can connect virtual machines or containers through a bridge. With
`--dhcp`, it also runs a DHCP server, so that they do not have to be configured manually:

```shell
# Create a TAP device for tun2proxy and connect it to a bridge.
sudo ip tuntap add name tap0 mode tap
sudo ip link add name br0 type bridge
sudo ip link set tap0 master br0 up
sudo ip link set br0 up

./target/release/tun2proxy-bin --tun tap0 --tap --dhcp --dns virtual --proxy "$PROXY_TYPE://$PROXY_IP:$PROXY_PORT"
```

Then connect the virtual machines to the bridge `br0`. In the case of QEMU, each of them needs another TAP device and
another MAC address, because QEMU uses the same one for all virtual machines by default:

```shell
sudo ip tuntap add name vm0 mode tap
sudo ip link set vm0 master br0 up
qemu-system-x86_64 -netdev tap,id=net0,ifname=vm0,script=no,downscript=no \
	-device virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01 # ...
```

If the virtual machines do not get an address, the firewall of the machine that runs tun2proxy may be dropping their
packets. Older versions of Docker, for example, apply their firewall rules to all bridges. In this case, allow the
traffic on the bridge:

```shell
sudo iptables -I FORWARD -i br0 -o br0 -j ACCEPT
```

By default, tun2proxy is the gateway `10.0.0.1` of the subnet `10.0.0.0/24`. The DHCP server assigns all other addresses
except for `10.0.0.33`, which is reserved for the machine that runs tun2proxy. If you want to reach the virtual machines
from there, assign it to the bridge. Use `--tun-ip`, `--tun-gateway` and `--tun-netmask` to choose another subnet.

- Do not use `--dhcp` if there already is a DHCP server on the segment, e.g. because the bridge contains a physical
  interface.
- Hosts that do not use DHCP need a static address, with tun2proxy as their gateway and DNS server. The DHCP server does
  not know these addresses, but it only assigns the first 4096 addresses of the subnet. To avoid conflicts, choose a
  larger subnet, e.g. by means of `--tun-netmask 255.255.0.0`, and take static addresses from its end.
- IPv6 is not configured automatically. Hosts need a static address and a default route without a gateway, such as
  `ip -6 route add default dev eth0`.

`--tap` also works in combination with `--setup`, which routes the traffic of the machine itself through the TAP device.

## CLI

```
Tunnel interface to proxy.

Usage: tun2proxy-bin [OPTIONS] --proxy <URL> [ADMIN_COMMAND]...

Arguments:
  [ADMIN_COMMAND]...  Specify a command to run with root-like capabilities in the new namespace when using `--unshare`. This could be
                      useful to start additional daemons, e.g. `openvpn` instance

Options:
  -p, --proxy <URL>                        Proxy URL in the form proto://[username[:password]@]host:port, where proto is one of
                                           socks4, socks5, http. Username and password are encoded in percent encoding. For example:
                                           socks5://myname:pass%40word@127.0.0.1:1080
  -t, --tun <name>                         Name of the tun interface, such as tun0, utun4, etc. If this option is not provided, the
                                           OS will generate a random one
      --tun-ip <IP>                        IPv4 address of the TUN adapter (requires --tun-gateway)
      --tun-gateway <IP>                   IPv4 gateway of the TUN adapter (requires --tun-ip)
      --tun-netmask <MASK>                 IPv4 netmask for --tun-ip (default: 255.255.255.0)
      --tap                                Use a TAP device (layer 2) instead of a TUN device (layer 3). tun2proxy then acts as the
                                           gateway of an Ethernet segment, to which e.g. virtual machines can be connected by means
                                           of a bridge. A device passed by --tun-fd must have been opened with IFF_NO_PI and
                                           without IFF_VNET_HDR, as TAP devices have no offloads and a single queue
      --dhcp                               Run a DHCP server on the TAP device, which assigns IPv4 addresses to the connected hosts
                                           and makes them use tun2proxy as their gateway and DNS server (requires --tap)
      --tun-fd <fd>                        File descriptor of the tun/tap interface. On Linux, the descriptor must have been opened
                                           with IFF_NO_PI. tun2proxy does not inspect or change that kernel setting for a raw FD
      --close-fd-on-drop <BOOL>            Close the received file descriptor on drop (requires --tun-fd) [possible values: true,
                                           false]
      --unshare                            Create a tun interface in a newly created unprivileged namespace while maintaining proxy
                                           connectivity via the global network namespace
      --unshare-pidfile <path>             Create a pidfile of `unshare` process when using `--unshare`
      --proxy-vsock <CID:PORT>             Connect to the proxy over vsock, at CID:PORT, instead of the address in --proxy, which
                                           still gives the protocol and credentials. For a virtual machine whose only link to its
                                           host is vsock
  -6, --ipv6-enabled                       IPv6 enabled
  -s, --setup                              Routing and system setup, which decides whether to setup the routing and system
                                           configuration. This option requires root-like privileges on every platform.
                                           It is very important on Linux, see `capabilities(7)`
  -d, --dns <strategy>                     DNS handling strategy [default: direct] [possible values: virtual, over-tcp, direct]
      --dns-addr <IP>                      DNS resolver address [default: 8.8.8.8]
      --virtual-dns-pool <CIDR>            IP address pool to be used by virtual DNS in CIDR notation [default: 198.18.0.0/15]
  -b, --bypass <IP/CIDR>                   IPs used in routing setup which should bypass the tunnel, in the form of IP or IP/CIDR.
                                           Multiple IPs can be specified, e.g. --bypass 3.4.5.0/24 --bypass 5.6.7.8
      --tcp-timeout <seconds>              TCP timeout in seconds [default: 600]
      --tcp-mss <bytes>                    The largest TCP segments that the clients may send, which is the MSS that is announced to
                                           them [default: what fits into the MTU]. Less than that only helps if the packets of a
                                           client pass a link with a smaller MTU before they get here
      --tcp-window <bytes>                 About how much data of a TCP connection can wait in the tunnel for the proxy, and how much can
                                           be on the way to the client [default: 262144]. With more, transfers are faster. But then small
                                           requests wait longer while others use the whole tunnel, and connections with one side that is
                                           slower than the other need more memory. With less, it is the other way round
      --socks5-pipeline                    Send the greeting, the credentials and the request to a SOCKS5 proxy at once, instead of
                                           waiting for its answer to each of them. That saves one round trip for each connection, or
                                           two with credentials, which matters if the proxy is far away. Some proxies cannot deal
                                           with it. The proxy must want the credentials if there are any in its URL
      --no-offload                         Exchange only packets that fit into the MTU with the kernel, both for the tunnel and for
                                           datagrams to the proxy. By default, large ones with the data of many segments or
                                           datagrams are exchanged as well, which makes transfers several times as fast. That needs
                                           a kernel which supports it, and a --tun-fd has to be opened with IFF_VNET_HDR. With such
                                           a --tun-fd, this option only stops the large packets that come from the tunnel
      --queues <number>                    How many queues the tun interface has. The packets of each are read one after the other, so
                                           with more of them, several CPUs can do that at the same time [default: half of the CPUs, at
                                           most 4]. An interface that exists already has only one, unless it was made for several, for
                                           example with `ip tuntap add name tun0 mode tun multi_queue user NAME`. A --tun-fd is always
                                           one
      --udp-timeout <seconds>              UDP timeout in seconds [default: 10]
  -v, --verbosity <level>                  Verbosity level [default: info] [possible values: off, error, warn, info, debug, trace]
      --daemonize                          Daemonize for unix family or run as Windows service
      --exit-on-fatal-error                Exit immediately when fatal error occurs, useful for running as a service
      --max-sessions <number>              Maximum number of sessions to be handled concurrently [default: 200]
      --udpgw-server <IP:PORT>             UDP gateway server address, forwards UDP packets via specified TCP server
      --udpgw-connections <number>         Max connections for the UDP gateway, default value is 5
      --udpgw-keepalive <seconds>          Keepalive interval in seconds for the UDP gateway, default value is 30
  -h, --help                               Print help
  -V, --version                            Print version
```

Currently, tun2proxy supports HTTP, SOCKS4/SOCKS4a and SOCKS5. A proxy is supplied to the `--proxy` argument in the
URL format. For example, an HTTP proxy at `1.2.3.4:3128` with a username of `john.doe` and a password of `secret` is
supplied as `--proxy http://john.doe:secret@1.2.3.4:3128`. This works analogously to curl's `--proxy` argument.

## Container Support

### Docker

Tun2proxy can serve as a proxy for other Docker containers. To make use of that feature, first build the image:

```bash
docker buildx build -t tun2proxy .
```

This will build an image containing a statically linked `tun2proxy` binary (based on `musl`) without OS.

Alternatively, you can build images based on Ubuntu or Alpine as follows:

```bash
docker buildx build -t tun2proxy --target tun2proxy-ubuntu .
docker buildx build -t tun2proxy --target tun2proxy-alpine .
```

Next, start a container from the tun2proxy image:

```bash
docker run -d \
	-v /dev/net/tun:/dev/net/tun \
	--sysctl net.ipv6.conf.default.disable_ipv6=0 \
	--cap-add NET_ADMIN \
	--name tun2proxy \
	tun2proxy --proxy proto://[username[:password]@]host:port
```

You can then provide the running container's network to another worker container by sharing the network namespace (like kubernetes sidecar):

```bash
docker run -it \
	--network "container:tun2proxy" \
	ubuntu:latest
```

### Docker Compose

Create a `docker-compose.yaml` file with the following content:

```yaml
services:
  tun2proxy:
    volumes:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv6.conf.default.disable_ipv6=0
    cap_add:
      - NET_ADMIN
    container_name: tun2proxy
    image: ghcr.io/tun2proxy/tun2proxy-ubuntu:latest
    command: --proxy proto://[username[:password]@]host:port
  alpine:
    stdin_open: true
    tty: true
    network_mode: container:tun2proxy
    image: alpine:latest
    command: apk add curl && curl ifconfig.icu && sleep 10
```

Then run the compose file

```bash
docker compose up -d tun2proxy
docker compose up alpine
```

## Configuration Tips

### DNS

When DNS resolution is performed by a service on your machine or through a server in your local network, DNS resolution
will not be performed through the tunnel interface, since the routes to localhost or your local network are more
specific than `0.0.0.0/1` and `128.0.0.0/1`.
In this case, it may be advisable to update your `/etc/resolv.conf` file to use a nameserver address that is routed
through the tunnel interface. When virtual DNS is working correctly, you will see log messages like
`DNS query: example.org` for hostnames which your machine is connecting to after having resolved them through DNS.

Note that software like the `NetworkManager` may change the `/etc/resolv.conf` file automatically at any time, which
will result in DNS leaks. A hacky solution to prevent this consists in making the file immutable as follows:
`sudo chattr +i "$(realpath /etc/resolv.conf)"`.

### Proxy over vsock

A virtual machine without a network interface can still reach a proxy on its host over vsock. On Linux,
`--proxy-vsock CID:PORT` makes tun2proxy connect to the proxy at that vsock address instead of the address in `--proxy`.
`--proxy` still gives the protocol and credentials. For example, to reach an HTTP proxy that the host serves on vsock
port 3128 (CID 2 is always the host):

```
tun2proxy-bin --tun tun0 --proxy http://127.0.0.1:3128 --proxy-vsock 2:3128 --dns virtual
```

Only TCP reaches the proxy over vsock. tun2proxy thus refuses `--proxy-vsock` together with `--udpgw-server` or
`--unshare`, and a SOCKS5 proxy cannot carry UDP. Use `--dns virtual` or `--dns over-tcp`, so that DNS queries reach
the proxy over TCP.

### IPv6

Some proxy servers might not support IPv6. When using virtual DNS, this is not a problem as DNS names are resolved by
the proxy server. When DNS names are resolved to IPv6 addresses locally, this becomes a problem as the proxy will be
asked to open connections to IPv6 destinations. In such a case, you can disable IPv6 on your machine. This can be done
either through `sysctl -w net.ipv6.conf.all.disable_ipv6=1` and `sysctl -w net.ipv6.conf.default.disable_ipv6=1`
or through `ip -6 route del default`, which causes the `libc` resolver (and other software) to not issue DNS AAAA
requests for IPv6 addresses.

## Contributors ✨

Thanks goes to these wonderful people:

<a href="https://github.com/tun2proxy/tun2proxy/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=tun2proxy/tun2proxy" />
</a>
