//! Adapter that lets the IP stack, which only handles IP packets, work on a TAP device, which carries Ethernet frames.

use etherparse::{ArpEthIpv4Packet, ArpOperation, ArpPacketSlice, EtherType, Ethernet2Header, IpSlice, PacketBuilder};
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
    /// The answer to the last frame, until the device has accepted it.
    reply: Option<Vec<u8>>,
}

impl<D> TapDevice<D> {
    pub(crate) fn new(device: D, mtu: u16, gateway: Gateway) -> Self {
        Self {
            device,
            gateway,
            rx_frame: vec![0; Ethernet2Header::LEN + usize::from(mtu)],
            tx_frame: Vec::new(),
            reply: None,
        }
    }
}

impl<D: AsyncWrite + Unpin> TapDevice<D> {
    fn poll_send_reply(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(reply) = &self.reply {
            // This need not be fatal, as the other side asks again if it does not get a reply.
            if let Err(err) = ready!(Pin::new(&mut self.device).poll_write(cx, reply)) {
                log::debug!("Failed to send a reply on the TAP device: {err}");
            }
            self.reply = None;
        }
        Poll::Ready(())
    }
}

impl<D: AsyncRead + AsyncWrite + Unpin> AsyncRead for TapDevice<D> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Frames that are not for the IP stack do not end this loop, so do not let many of them in a row block the task.
            let budget = ready!(coop::poll_proceed(cx));
            ready!(this.poll_send_reply(cx));
            let mut frame = ReadBuf::new(&mut this.rx_frame);
            ready!(Pin::new(&mut this.device).poll_read(cx, &mut frame))?;
            budget.made_progress();
            if frame.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            match this.gateway.receive(frame.filled()) {
                Some(Received::Packet(packet)) => {
                    buf.put_slice(&packet[..packet.len().min(buf.remaining())]);
                    return Poll::Ready(Ok(()));
                }
                Some(Received::Reply(reply)) => this.reply = Some(reply),
                None => {}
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

/// What to do with a frame from the TAP device.
#[derive(Debug, PartialEq, Eq)]
enum Received<'a> {
    /// Pass this IP packet to the IP stack.
    Packet(&'a [u8]),
    /// Send this frame back.
    Reply(Vec<u8>),
}

/// The router that tun2proxy represents on the Ethernet segment of the TAP device.
pub(crate) struct Gateway {
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
    mac: MacAddr,
    /// MAC addresses of the hosts that have sent packets, by their IP address. As the IP stack only ever replies to packets,
    /// there is no need to look up the MAC address of any other host.
    neighbors: LruCache<IpAddr, MacAddr>,
}

impl Gateway {
    pub(crate) fn new(ip: Ipv4Addr, netmask: Ipv4Addr) -> Self {
        // Derive a locally administered address from the IP address, such that the ARP caches of other hosts remain valid when
        // tun2proxy is restarted.
        let [a, b, c, d] = ip.octets();
        let mac = [0x02, 0x00, a, b, c, d];
        log::info!("TAP gateway {ip} has MAC address {}", format_mac(&mac));
        Self {
            ip,
            netmask,
            mac,
            neighbors: LruCache::new(MAX_NEIGHBORS),
        }
    }

    fn receive<'a>(&mut self, frame: &'a [u8]) -> Option<Received<'a>> {
        let (ethernet, payload) = Ethernet2Header::from_slice(frame).ok()?;
        let is_multicast = ethernet.destination[0] & 1 != 0; // or broadcast
        // A bridge also passes on frames for other hosts if it does not know which port they are connected to.
        if ethernet.destination != self.mac && !is_multicast {
            return None;
        }
        if ethernet.ether_type == EtherType::ARP {
            return self.answer_arp(payload).map(Received::Reply);
        }
        if !matches!(ethernet.ether_type, EtherType::IPV4 | EtherType::IPV6) {
            return None;
        }
        let ip = IpSlice::from_slice(payload).ok()?;
        // Broadcast and multicast packets are meant for the hosts on the segment, so do not forward them.
        if is_multicast {
            return None;
        }
        self.neighbors.insert(ip.source_addr(), ethernet.source);
        Some(Received::Packet(payload))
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

    /// Answers a request for the MAC address of an IPv4 address. Apart from the gateway address, this claims the addresses outside
    /// of the subnet, as routes via the TAP device need not specify the gateway.
    fn answer_arp(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let request = ArpPacketSlice::from_slice(packet).ok()?.to_packet().try_eth_ipv4().ok()?;
        let (sender, target) = (request.sender_ipv4_addr(), request.target_ipv4_addr());
        let is_on_link = target.is_link_local() || (target & self.netmask) == (self.ip & self.netmask);
        // Hosts check and announce their own address this way (RFC 5227). They would take a reply for an address conflict.
        let is_probe_or_announcement = sender.is_unspecified() || sender == target;
        let is_claimed = target == self.ip || !(is_on_link || is_probe_or_announcement);
        if request.operation != ArpOperation::REQUEST || !is_claimed {
            return None;
        }
        let reply = ArpEthIpv4Packet {
            operation: ArpOperation::REPLY,
            sender_mac: self.mac,
            sender_ipv4: request.target_ipv4,
            target_mac: request.sender_mac,
            target_ipv4: request.sender_ipv4,
        };
        let mut frame = Vec::new();
        let builder = PacketBuilder::ethernet2(self.mac, request.sender_mac).arp(reply.into());
        builder.write(&mut frame).ok()?;
        Some(frame)
    }
}

fn format_mac(mac: &MacAddr) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketHeaders, TransportHeader};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const GATEWAY_MAC: MacAddr = [2, 0, 10, 0, 0, 1];
    const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const HOST_MAC: MacAddr = [2, 0, 0, 0, 0, 0xaa];
    const OTHER_MAC: MacAddr = [2, 0, 0, 0, 0, 0xbb];
    const BROADCAST_MAC: MacAddr = [0xff; 6];

    fn gateway() -> Gateway {
        Gateway::new(GATEWAY, NETMASK)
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

    fn arp_request(sender: &str, target: &str) -> Vec<u8> {
        let request = ArpEthIpv4Packet {
            operation: ArpOperation::REQUEST,
            sender_mac: HOST_MAC,
            sender_ipv4: sender.parse::<Ipv4Addr>().unwrap().octets(),
            target_mac: [0; 6],
            target_ipv4: target.parse::<Ipv4Addr>().unwrap().octets(),
        };
        let mut frame = Vec::new();
        let builder = PacketBuilder::ethernet2(HOST_MAC, BROADCAST_MAC).arp(request.into());
        builder.write(&mut frame).unwrap();
        frame
    }

    fn reply(received: Option<Received>) -> Option<Vec<u8>> {
        received.map(|received| match received {
            Received::Reply(reply) => reply,
            Received::Packet(packet) => panic!("passed to the IP stack: {packet:?}"),
        })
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
            assert_eq!(gateway.receive(&frame), Some(Received::Packet(&frame[Ethernet2Header::LEN..])));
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
            arp_request("10.0.0.2", "10.0.0.1"),
        ] {
            assert!(gateway().receive(&frame).is_some());
            for len in 0..frame.len() {
                assert_eq!(gateway().receive(&frame[..len]), None);
            }
        }
    }

    #[test]
    fn arp_requests_are_answered_for_the_gateway_and_other_subnets() {
        for (sender, target, is_claimed) in [
            ("10.0.0.2", "10.0.0.1", true),
            ("0.0.0.0", "10.0.0.1", true),
            ("10.0.0.2", "192.0.2.1", true),
            ("192.168.1.2", "10.0.1.1", true),
            ("10.0.0.2", "10.0.0.3", false),
            ("0.0.0.0", "10.0.0.3", false),
            ("0.0.0.0", "192.168.1.2", false),
            ("192.168.1.2", "192.168.1.2", false),
            ("169.254.1.1", "169.254.1.2", false),
        ] {
            let reply = reply(gateway().receive(&arp_request(sender, target)));
            assert_eq!(reply.is_some(), is_claimed, "{sender} asks for {target}");
            let Some(reply) = reply else { continue };
            let (ethernet, arp) = Ethernet2Header::from_slice(&reply).unwrap();
            assert_eq!((ethernet.source, ethernet.destination), (GATEWAY_MAC, HOST_MAC));
            let arp = ArpPacketSlice::from_slice(arp).unwrap().to_packet().try_eth_ipv4().unwrap();
            assert_eq!(arp.operation, ArpOperation::REPLY);
            assert_eq!((arp.sender_mac, arp.target_mac), (GATEWAY_MAC, HOST_MAC));
            assert_eq!(arp.sender_ipv4_addr().to_string(), target);
            assert_eq!(arp.target_ipv4_addr().to_string(), sender);
        }
    }

    #[test]
    fn arp_replies_are_not_answered() {
        let mut frame = arp_request("10.0.0.2", "10.0.0.1");
        frame[Ethernet2Header::LEN + 7] = 2; // operation
        assert_eq!(gateway().receive(&frame), None);
    }

    #[tokio::test]
    async fn ip_stack_accepts_connections_from_a_tap_device() {
        let (device, mut peer) = tokio::io::duplex(4096);
        let device = TapDevice::new(device, 1500, gateway());
        let mut config = ipstack::IpStackConfig::default();
        config.mtu(1500).unwrap();
        let mut ip_stack = ipstack::IpStack::new(config, device);
        let mut buf = [0; 1514];

        peer.write_all(&arp_request("10.0.0.2", "10.0.0.1")).await.unwrap();
        let len = peer.read(&mut buf).await.unwrap();
        assert_eq!(Ethernet2Header::from_slice(&buf[..len]).unwrap().0.ether_type, EtherType::ARP);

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
