//! Adapter that lets the IP stack, which only handles IP packets, work on a TAP device, which carries Ethernet frames.

use etherparse::{EtherType, Ethernet2Header, IpSlice};
use hashlink::LruCache;
use std::{
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop,
};

type MacAddr = [u8; 6];

/// Bounds the memory that hosts can take up by sending packets from made-up addresses.
const MAX_NEIGHBORS: usize = 4096;

/// Wraps a TAP device such that IP packets can be read from and written to it as if it were a TUN device.
pub(crate) struct TapDevice<D> {
    device: D,
    gateway: Gateway,
    rx_frame: Vec<u8>,
    tx_frame: Vec<u8>,
}

impl<D> TapDevice<D> {
    pub(crate) fn new(device: D, mtu: u16, gateway: Gateway) -> Self {
        Self {
            device,
            gateway,
            rx_frame: vec![0; Ethernet2Header::LEN + usize::from(mtu)],
            tx_frame: Vec::new(),
        }
    }
}

impl<D: AsyncRead + Unpin> AsyncRead for TapDevice<D> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Frames that are not for the IP stack do not end this loop, so do not let many of them in a row block the task.
            let budget = ready!(coop::poll_proceed(cx));
            let mut frame = ReadBuf::new(&mut this.rx_frame);
            ready!(Pin::new(&mut this.device).poll_read(cx, &mut frame))?;
            budget.made_progress();
            if frame.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            if let Some(packet) = this.gateway.receive(frame.filled()) {
                buf.put_slice(&packet[..packet.len().min(buf.remaining())]);
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for TapDevice<D> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, packet: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Some(header) = this.gateway.header_for(packet) {
            this.tx_frame.clear();
            this.tx_frame.extend_from_slice(&header.to_bytes());
            this.tx_frame.extend_from_slice(packet);
            ready!(Pin::new(&mut this.device).poll_write(cx, &this.tx_frame))?;
        }
        Poll::Ready(Ok(packet.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().device).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().device).poll_shutdown(cx)
    }
}

/// The router that tun2proxy represents on the Ethernet segment of the TAP device.
pub(crate) struct Gateway {
    mac: MacAddr,
    /// MAC addresses of the hosts that have sent packets, by their IP address. As the IP stack only ever replies to packets,
    /// there is no need to look up the MAC address of any other host.
    neighbors: LruCache<IpAddr, MacAddr>,
}

impl Gateway {
    pub(crate) fn new(ip: Ipv4Addr) -> Self {
        // Derive a locally administered address from the IP address, such that the ARP caches of other hosts remain valid when
        // tun2proxy is restarted.
        let [a, b, c, d] = ip.octets();
        let mac = [0x02, 0x00, a, b, c, d];
        log::info!("TAP gateway {ip} has MAC address {}", format_mac(&mac));
        Self {
            mac,
            neighbors: LruCache::new(MAX_NEIGHBORS),
        }
    }

    /// Returns the packet in a frame from the TAP device if it is for the IP stack.
    fn receive<'a>(&mut self, frame: &'a [u8]) -> Option<&'a [u8]> {
        let (ethernet, payload) = Ethernet2Header::from_slice(frame).ok()?;
        // A bridge also passes on frames for other hosts if it does not know which port they are connected to. Broadcast and
        // multicast packets are meant for the hosts on the segment as well, so do not forward them.
        if ethernet.destination != self.mac || !matches!(ethernet.ether_type, EtherType::IPV4 | EtherType::IPV6) {
            return None;
        }
        let ip = IpSlice::from_slice(payload).ok()?;
        self.neighbors.insert(ip.source_addr(), ethernet.source);
        Some(payload)
    }

    /// Returns the Ethernet header for a packet from the IP stack.
    fn header_for(&mut self, packet: &[u8]) -> Option<Ethernet2Header> {
        let ip = IpSlice::from_slice(packet).ok()?;
        let destination = ip.destination_addr();
        let Some(mac) = self.neighbors.get(&destination) else {
            log::debug!("Dropping a packet to {destination}, whose MAC address is unknown");
            return None;
        };
        Some(Ethernet2Header {
            source: self.mac,
            destination: *mac,
            ether_type: if destination.is_ipv4() { EtherType::IPV4 } else { EtherType::IPV6 },
        })
    }
}

fn format_mac(mac: &MacAddr) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, PacketHeaders, TransportHeader};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const GATEWAY_MAC: MacAddr = [2, 0, 10, 0, 0, 1];
    const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const HOST_MAC: MacAddr = [2, 0, 0, 0, 0, 0xaa];
    const OTHER_MAC: MacAddr = [2, 0, 0, 0, 0, 0xbb];
    const BROADCAST_MAC: MacAddr = [0xff; 6];

    fn gateway() -> Gateway {
        Gateway::new(GATEWAY)
    }

    /// Returns a UDP packet between two addresses of the same family in a frame from the host.
    fn udp_frame(destination: MacAddr, source_ip: &str, destination_ip: &str) -> Vec<u8> {
        let ethernet = PacketBuilder::ethernet2(HOST_MAC, destination);
        let ip = match (source_ip.parse().unwrap(), destination_ip.parse().unwrap()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => ethernet.ipv4(source.octets(), destination.octets(), 64),
            (IpAddr::V6(source), IpAddr::V6(destination)) => ethernet.ipv6(source.octets(), destination.octets(), 64),
            _ => panic!("address families differ"),
        };
        let mut frame = Vec::new();
        ip.udp(1000, 2000).write(&mut frame, b"payload").unwrap();
        frame
    }

    #[test]
    fn packets_are_exchanged_with_the_host_they_came_from() {
        for (host, remote, ether_type) in [
            ("10.0.0.2", "192.0.2.1", EtherType::IPV4),
            ("fd00::2", "2001:db8::1", EtherType::IPV6),
        ] {
            let mut gateway = gateway();
            let answer = udp_frame(HOST_MAC, remote, host).split_off(Ethernet2Header::LEN);
            assert_eq!(gateway.header_for(&answer), None, "the host is not known yet");

            let frame = udp_frame(GATEWAY_MAC, host, remote);
            assert_eq!(gateway.receive(&frame), Some(&frame[Ethernet2Header::LEN..]));
            let header = Ethernet2Header {
                source: GATEWAY_MAC,
                destination: HOST_MAC,
                ether_type,
            };
            assert_eq!(gateway.header_for(&answer), Some(header));
        }
    }

    #[test]
    fn frames_for_others_are_ignored() {
        let mut gateway = gateway();
        for frame in [
            udp_frame(OTHER_MAC, "10.0.0.2", "10.0.0.3"),
            udp_frame(BROADCAST_MAC, "10.0.0.2", "10.0.0.255"),
            udp_frame(BROADCAST_MAC, "0.0.0.0", "255.255.255.255"),
            udp_frame([1, 0, 0x5e, 0, 0, 0xfb], "10.0.0.2", "224.0.0.251"),
            udp_frame([0x33, 0x33, 0, 0, 0, 0xfb], "fd00::2", "ff02::fb"),
        ] {
            assert_eq!(gateway.receive(&frame), None);
        }
        let mut vlan = udp_frame(GATEWAY_MAC, "10.0.0.2", "192.0.2.1");
        vlan[12..14].copy_from_slice(&EtherType::VLAN_TAGGED_FRAME.0.to_be_bytes());
        assert_eq!(gateway.receive(&vlan), None);
    }

    #[test]
    fn truncated_frames_are_ignored() {
        for frame in [
            udp_frame(GATEWAY_MAC, "10.0.0.2", "192.0.2.1"),
            udp_frame(GATEWAY_MAC, "fd00::2", "2001:db8::1"),
        ] {
            assert!(gateway().receive(&frame).is_some());
            for len in 0..frame.len() {
                assert_eq!(gateway().receive(&frame[..len]), None);
            }
        }
    }

    #[tokio::test]
    async fn ip_stack_accepts_connections_from_a_tap_device() {
        let (device, mut peer) = tokio::io::duplex(4096);
        let device = TapDevice::new(device, 1500, gateway());
        let mut config = ipstack::IpStackConfig::default();
        config.mtu(1500).unwrap();
        let mut ip_stack = ipstack::IpStack::new(config, device);
        let mut buf = [0; 1514];

        // Ethernet pads short frames, which must not be taken for data.
        let mut syn = Vec::new();
        PacketBuilder::ethernet2(HOST_MAC, GATEWAY_MAC)
            .ipv4(HOST.octets(), [192, 0, 2, 1], 64)
            .tcp(1000, 80, 1, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        syn.resize(60, 0);
        peer.write_all(&syn).await.unwrap();
        let ipstack::IpStackStream::Tcp(_tcp) = ip_stack.accept().await.unwrap() else {
            panic!("expected a TCP connection");
        };

        let len = peer.read(&mut buf).await.unwrap();
        let headers = PacketHeaders::from_ethernet_slice(&buf[..len]).unwrap();
        let ethernet = headers.link.unwrap().ethernet2().unwrap();
        assert_eq!((ethernet.source, ethernet.destination), (GATEWAY_MAC, HOST_MAC));
        let Some(TransportHeader::Tcp(tcp)) = headers.transport else {
            panic!("expected a TCP packet");
        };
        assert!(tcp.syn && tcp.ack);
        assert_eq!(tcp.acknowledgment_number, 2);
    }
}
