//! A minimal DHCP server (RFC 2131) that configures the hosts connected to a TAP device.

use crate::tap::{MacAddr, format_mac};
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    net::Ipv4Addr,
    time::{Duration, Instant},
};

pub(crate) const SERVER_PORT: u16 = 67;
pub(crate) const CLIENT_PORT: u16 = 68;

const LEASE_TIME: Duration = Duration::from_secs(3600);
/// How long an offered address is reserved for the client.
const OFFER_TIME: Duration = Duration::from_secs(60);
/// Bounds the memory that clients can make the server use by making up identifiers.
const MAX_LEASES: usize = 4096;

/// Length of the fields in front of the magic cookie and the options.
const HEADER_LEN: usize = 236;
/// Some clients ignore messages that are shorter than a BOOTP message.
const MIN_MESSAGE_LEN: usize = 300;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
/// Type and length of an Ethernet address.
const ETHERNET: [u8; 2] = [1, 6];
const BROADCAST_FLAG: u8 = 0x80;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const DECLINE: u8 = 4;
const ACK: u8 = 5;
const NAK: u8 = 6;
const RELEASE: u8 = 7;
const INFORM: u8 = 8;

/// Option codes (RFC 2132).
mod option {
    pub(super) const PAD: u8 = 0;
    pub(super) const SUBNET_MASK: u8 = 1;
    pub(super) const ROUTER: u8 = 3;
    pub(super) const DNS_SERVER: u8 = 6;
    pub(super) const INTERFACE_MTU: u8 = 26;
    pub(super) const REQUESTED_IP: u8 = 50;
    pub(super) const LEASE_TIME: u8 = 51;
    pub(super) const MESSAGE_TYPE: u8 = 53;
    pub(super) const SERVER_ID: u8 = 54;
    pub(super) const CLIENT_ID: u8 = 61;
    pub(super) const END: u8 = 255;
}

/// A message from a client.
struct Request<'a> {
    message_type: u8,
    transaction_id: &'a [u8],
    broadcast: bool,
    /// The address that the client already uses, or the unspecified address.
    client_ip: Ipv4Addr,
    mac: MacAddr,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    client_id: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    fn parse(message: &'a [u8]) -> Option<Self> {
        let (header, options) = message.split_at_checked(HEADER_LEN)?;
        let relay = parse_ip(&header[24..28])?;
        // The addresses to lease are of no use to clients behind a relay, which are in another subnet.
        if header[0] != BOOTREQUEST || header[1..3] != ETHERNET || !relay.is_unspecified() {
            return None;
        }
        let mut request = Self {
            message_type: 0,
            transaction_id: &header[4..8],
            broadcast: header[10] & BROADCAST_FLAG != 0,
            client_ip: parse_ip(&header[12..16])?,
            mac: header[28..34].try_into().ok()?,
            requested_ip: None,
            server_id: None,
            client_id: None,
        };
        let mut options = options.strip_prefix(&MAGIC_COOKIE)?;
        while let [code, rest @ ..] = options {
            if *code == option::END {
                break;
            }
            if *code == option::PAD {
                options = rest;
                continue;
            }
            let (len, rest) = rest.split_first()?;
            let (value, rest) = rest.split_at_checked(usize::from(*len))?;
            match *code {
                option::MESSAGE_TYPE => request.message_type = *value.first()?,
                option::REQUESTED_IP => request.requested_ip = parse_ip(value),
                option::SERVER_ID => request.server_id = parse_ip(value),
                option::CLIENT_ID if !value.is_empty() => request.client_id = Some(value),
                _ => {}
            }
            options = rest;
        }
        Some(request)
    }

    fn client(&self) -> &[u8] {
        self.client_id.unwrap_or(&self.mac)
    }
}

fn parse_ip(bytes: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(bytes).ok().map(Ipv4Addr::from)
}

/// A message to a client, along with the addresses to send it to.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) message: Vec<u8>,
    pub(crate) ip: Ipv4Addr,
    pub(crate) mac: MacAddr,
}

struct Lease {
    client: Vec<u8>,
    expiry: Instant,
}

pub(crate) struct DhcpServer {
    /// Also the DNS server for the clients, as with `--setup`.
    gateway: Ipv4Addr,
    netmask: Ipv4Addr,
    mtu: u16,
    /// The addresses to lease in ascending order.
    pool: Vec<Ipv4Addr>,
    leases: HashMap<Ipv4Addr, Lease>,
}

impl DhcpServer {
    /// Creates a server that leases the addresses in the subnet of the gateway except for `tap_ip`, which belongs to the TAP
    /// device itself.
    pub(crate) fn new(gateway: Ipv4Addr, tap_ip: Ipv4Addr, netmask: Ipv4Addr, mtu: u16) -> Self {
        let network = u32::from(gateway & netmask);
        let broadcast = u32::from(gateway | !netmask);
        let hosts = (network..broadcast).skip(1).map(Ipv4Addr::from);
        Self {
            gateway,
            netmask,
            mtu,
            pool: hosts.filter(|ip| ![gateway, tap_ip].contains(ip)).take(MAX_LEASES).collect(),
            leases: HashMap::new(),
        }
    }

    /// Handles a message from a client and returns the reply, if there is one.
    pub(crate) fn answer(&mut self, message: &[u8], now: Instant) -> Option<Reply> {
        let request = Request::parse(message)?;
        let client = request.client();
        match request.message_type {
            DISCOVER => {
                let Some(ip) = self.choose_address(&request, now) else {
                    log::warn!("DHCP: no address left for {}", format_mac(&request.mac));
                    return None;
                };
                // Do not shorten the lease of a client that asks for an address again.
                let expiry = self.leases.get(&ip).map_or(now, |lease| lease.expiry);
                self.lease(ip, client, expiry.max(now + OFFER_TIME));
                Some(self.reply(&request, OFFER, Some(ip)))
            }
            REQUEST if request.server_id.is_some_and(|id| id != self.gateway) => {
                // The client has accepted the offer of another server.
                self.leases.retain(|_, lease| lease.client != client);
                None
            }
            REQUEST => {
                let ip = request.requested_ip.unwrap_or(request.client_ip);
                // The client may have got the address before tun2proxy was restarted, so do not insist on an existing lease.
                if !self.is_available(ip, client, now) {
                    log::debug!("DHCP: refusing {ip} to {}", format_mac(&request.mac));
                    return Some(self.reply(&request, NAK, None));
                }
                self.lease(ip, client, now + LEASE_TIME);
                log::info!("DHCP: leasing {ip} to {}", format_mac(&request.mac));
                Some(self.reply(&request, ACK, Some(ip)))
            }
            DECLINE => {
                let ip = request.requested_ip?;
                let lease = self.leases.get_mut(&ip).filter(|lease| lease.client == client)?;
                log::warn!("DHCP: {ip} is already in use according to {}", format_mac(&request.mac));
                // Do not offer the address for a while. No client has an empty identifier.
                lease.client.clear();
                lease.expiry = now + LEASE_TIME;
                None
            }
            RELEASE => {
                let lease = self.leases.get_mut(&request.client_ip).filter(|lease| lease.client == client)?;
                lease.expiry = now;
                None
            }
            INFORM => Some(self.reply(&request, ACK, None)),
            _ => None,
        }
    }

    fn choose_address(&self, request: &Request, now: Instant) -> Option<Ipv4Addr> {
        let client = request.client();
        let previous = self.leases.iter().find(|(_, lease)| lease.client == client).map(|(ip, _)| *ip);
        // Start the search at an address that depends on the client. As leases are lost when tun2proxy is restarted, this keeps
        // new clients from getting the address of a client that has not renewed its lease yet, unless the pool is nearly used up.
        let mut hasher = DefaultHasher::new();
        client.hash(&mut hasher);
        let start = (hasher.finish() as usize).checked_rem(self.pool.len())?;
        let pool = self.pool[start..].iter().chain(&self.pool[..start]).copied();
        let mut candidates = previous.into_iter().chain(request.requested_ip).chain(pool);
        candidates.find(|ip| self.is_available(*ip, client, now))
    }

    fn is_available(&self, ip: Ipv4Addr, client: &[u8], now: Instant) -> bool {
        let is_free = |lease: &Lease| lease.client == client || lease.expiry <= now;
        self.pool.binary_search(&ip).is_ok() && self.leases.get(&ip).is_none_or(is_free)
    }

    /// Assigns an address to a client in place of the one it had before.
    fn lease(&mut self, ip: Ipv4Addr, client: &[u8], expiry: Instant) {
        self.leases.retain(|_, lease| lease.client != client);
        let client = client.to_vec();
        self.leases.insert(ip, Lease { client, expiry });
    }

    /// Builds a reply that assigns `ip` to the client if it is present.
    fn reply(&self, request: &Request, message_type: u8, ip: Option<Ipv4Addr>) -> Reply {
        let mut message = vec![0; HEADER_LEN];
        message[0] = BOOTREPLY;
        message[1..3].copy_from_slice(&ETHERNET);
        message[4..8].copy_from_slice(request.transaction_id);
        message[10] = if request.broadcast { BROADCAST_FLAG } else { 0 };
        if message_type == ACK {
            message[12..16].copy_from_slice(&request.client_ip.octets());
        }
        if let Some(ip) = ip {
            message[16..20].copy_from_slice(&ip.octets());
        }
        message[28..34].copy_from_slice(&request.mac);
        message.extend_from_slice(&MAGIC_COOKIE);

        let mut add_option = |code: u8, value: &[u8]| {
            message.extend_from_slice(&[code, value.len() as u8]);
            message.extend_from_slice(value);
        };
        add_option(option::MESSAGE_TYPE, &[message_type]);
        add_option(option::SERVER_ID, &self.gateway.octets());
        if let Some(client_id) = request.client_id {
            add_option(option::CLIENT_ID, client_id); // RFC 6842
        }
        if ip.is_some() {
            add_option(option::LEASE_TIME, &(LEASE_TIME.as_secs() as u32).to_be_bytes());
        }
        if message_type != NAK {
            add_option(option::SUBNET_MASK, &self.netmask.octets());
            add_option(option::ROUTER, &self.gateway.octets());
            add_option(option::DNS_SERVER, &self.gateway.octets());
            add_option(option::INTERFACE_MTU, &self.mtu.to_be_bytes());
        }
        message.push(option::END);
        message.resize(message.len().max(MIN_MESSAGE_LEN), 0);

        // RFC 2131, section 4.1
        let destination = if message_type == NAK {
            None
        } else if !request.client_ip.is_unspecified() {
            Some(request.client_ip)
        } else {
            ip.filter(|_| !request.broadcast)
        };
        Reply {
            message,
            ip: destination.unwrap_or(Ipv4Addr::BROADCAST),
            mac: destination.map_or([0xff; 6], |_| request.mac),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const TAP_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);
    const UNSPECIFIED: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
    const MAC: MacAddr = [2, 0, 0, 0, 0, 1];
    const OTHER_MAC: MacAddr = [2, 0, 0, 0, 0, 2];

    /// Returns a server that has the addresses from 10.0.0.2 to 10.0.0.5 to lease.
    fn server() -> DhcpServer {
        DhcpServer::new(GATEWAY, TAP_IP, Ipv4Addr::new(255, 255, 255, 248), 1400)
    }

    fn message(mac: MacAddr, message_type: u8, client_ip: Ipv4Addr, options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut message = vec![0; HEADER_LEN];
        message[0] = BOOTREQUEST;
        message[1..3].copy_from_slice(&ETHERNET);
        message[4..8].copy_from_slice(b"abcd");
        message[12..16].copy_from_slice(&client_ip.octets());
        message[28..34].copy_from_slice(&mac);
        message.extend_from_slice(&MAGIC_COOKIE);
        message.extend_from_slice(&[option::MESSAGE_TYPE, 1, message_type]);
        for (code, value) in options {
            message.extend_from_slice(&[*code, value.len() as u8]);
            message.extend_from_slice(value);
        }
        message.extend_from_slice(&[option::PAD, option::END]);
        message
    }

    fn options(reply: &Reply) -> HashMap<u8, Vec<u8>> {
        let mut options = HashMap::new();
        let mut rest = reply.message[HEADER_LEN..].strip_prefix(&MAGIC_COOKIE).unwrap();
        while rest[0] != option::END {
            let (value, next) = rest[2..].split_at(rest[1].into());
            options.insert(rest[0], value.to_vec());
            rest = next;
        }
        options
    }

    fn message_type(reply: &Reply) -> u8 {
        options(reply)[&option::MESSAGE_TYPE][0]
    }

    fn assigned_ip(reply: &Reply) -> Ipv4Addr {
        parse_ip(&reply.message[16..20]).unwrap()
    }

    /// Returns the address that the server offers.
    fn discover(server: &mut DhcpServer, mac: MacAddr, now: Instant) -> Option<Ipv4Addr> {
        let offer = server.answer(&message(mac, DISCOVER, UNSPECIFIED, &[]), now)?;
        assert_eq!(message_type(&offer), OFFER);
        Some(assigned_ip(&offer))
    }

    /// Returns whether the server lets the client have the address.
    fn request(server: &mut DhcpServer, mac: MacAddr, ip: Ipv4Addr, now: Instant) -> bool {
        let options = [(option::REQUESTED_IP, &ip.octets()[..])];
        let reply = server.answer(&message(mac, REQUEST, UNSPECIFIED, &options), now).unwrap();
        let expected = if message_type(&reply) == ACK { ip } else { UNSPECIFIED };
        assert_eq!(assigned_ip(&reply), expected);
        message_type(&reply) == ACK
    }

    #[test]
    fn client_obtains_and_renews_a_lease() {
        let (mut server, now) = (server(), Instant::now());
        let offer = server.answer(&message(MAC, DISCOVER, UNSPECIFIED, &[]), now).unwrap();
        let ip = assigned_ip(&offer);

        let selection = [(option::REQUESTED_IP, &ip.octets()[..]), (option::SERVER_ID, &GATEWAY.octets())];
        let ack = server.answer(&message(MAC, REQUEST, UNSPECIFIED, &selection), now).unwrap();
        let renewal = server.answer(&message(MAC, REQUEST, ip, &[]), now + LEASE_TIME / 2).unwrap();

        for (reply, expected_type, client_ip) in [(offer, OFFER, UNSPECIFIED), (ack, ACK, UNSPECIFIED), (renewal, ACK, ip)] {
            assert!(reply.message.len() >= MIN_MESSAGE_LEN);
            assert_eq!(reply.message[..8], [2, 1, 6, 0, b'a', b'b', b'c', b'd']);
            assert_eq!(reply.message[12..16], client_ip.octets());
            assert_eq!(reply.message[28..34], MAC);
            assert_eq!(assigned_ip(&reply), ip);
            let expected_options = HashMap::from([
                (option::MESSAGE_TYPE, vec![expected_type]),
                (option::SERVER_ID, vec![10, 0, 0, 1]),
                (option::LEASE_TIME, vec![0, 0, 0x0e, 0x10]),
                (option::SUBNET_MASK, vec![255, 255, 255, 248]),
                (option::ROUTER, vec![10, 0, 0, 1]),
                (option::DNS_SERVER, vec![10, 0, 0, 1]),
                (option::INTERFACE_MTU, vec![0x05, 0x78]),
            ]);
            assert_eq!(options(&reply), expected_options);
        }
        // The renewal has extended the lease.
        assert!(!request(&mut server, OTHER_MAC, ip, now + LEASE_TIME));
        assert!(request(&mut server, OTHER_MAC, ip, now + LEASE_TIME / 2 + LEASE_TIME));
    }

    #[test]
    fn clients_get_distinct_addresses_until_none_is_left() {
        let (mut server, now) = (server(), Instant::now());
        let mut ips: Vec<_> = (0..4).map(|i| discover(&mut server, [2, 0, 0, 0, 1, i], now).unwrap()).collect();
        ips.sort();
        assert_eq!(ips, [2, 3, 4, 5].map(|host| Ipv4Addr::new(10, 0, 0, host)));
        assert_eq!(discover(&mut server, MAC, now), None);
        assert!(
            discover(&mut server, MAC, now + OFFER_TIME).is_some(),
            "no client has accepted its offer"
        );
    }

    #[test]
    fn addresses_at_the_end_of_large_subnets_are_not_leased() {
        let server = DhcpServer::new(GATEWAY, TAP_IP, Ipv4Addr::new(255, 0, 0, 0), 1500);
        assert_eq!(server.pool.len(), MAX_LEASES);
        assert_eq!(server.pool.last(), Some(&Ipv4Addr::new(10, 0, 16, 2)));
    }

    #[test]
    fn client_keeps_its_address() {
        let now = Instant::now();
        let ip = discover(&mut server(), MAC, now).unwrap();
        // Each of these servers is a new one, as if tun2proxy had been restarted.
        assert_eq!(discover(&mut server(), MAC, now), Some(ip));
        assert!(request(&mut server(), MAC, ip, now));
        let is_offered_to_others = |i| discover(&mut server(), [2, 0, 0, 0, 1, i], now) == Some(ip);
        assert!(
            !(0..32).all(is_offered_to_others),
            "other clients should rather get an address that is not in use"
        );

        // The client would not get this address if the server did not remember it.
        let mut server = server();
        let other_ip = server.pool.iter().copied().find(|other| *other != ip).unwrap();
        assert!(request(&mut server, MAC, other_ip, now));
        assert_eq!(discover(&mut server, MAC, now), Some(other_ip));
        assert_eq!(discover(&mut server, MAC, now + 2 * LEASE_TIME), Some(other_ip));
    }

    #[test]
    fn client_has_only_one_address() {
        let (mut server, now) = (server(), Instant::now());
        for host in 2..=5 {
            assert!(request(&mut server, MAC, Ipv4Addr::new(10, 0, 0, host), now));
        }
        assert_eq!(server.leases.len(), 1);
    }

    #[test]
    fn asking_for_an_address_again_does_not_shorten_the_lease() {
        let (mut server, now) = (server(), Instant::now());
        let ip = discover(&mut server, MAC, now).unwrap();
        assert!(request(&mut server, MAC, ip, now));
        assert_eq!(discover(&mut server, MAC, now), Some(ip));
        assert!(!request(&mut server, OTHER_MAC, ip, now + OFFER_TIME));
    }

    #[test]
    fn requested_address_is_offered_if_available() {
        let (mut server, now) = (server(), Instant::now());
        for host in 2..=5 {
            let ip = Ipv4Addr::new(10, 0, 0, host);
            let discover = message(
                [2, 0, 0, 0, 1, host],
                DISCOVER,
                UNSPECIFIED,
                &[(option::REQUESTED_IP, &ip.octets())],
            );
            assert_eq!(assigned_ip(&server.answer(&discover, now).unwrap()), ip);
        }
        let discover = message(MAC, DISCOVER, UNSPECIFIED, &[(option::REQUESTED_IP, &GATEWAY.octets())]);
        let offer = server.answer(&discover, now + OFFER_TIME).unwrap();
        assert_ne!(assigned_ip(&offer), GATEWAY);
    }

    #[test]
    fn unavailable_addresses_are_refused() {
        let (mut server, now) = (server(), Instant::now());
        let leased = discover(&mut server, MAC, now).unwrap();
        let [network, broadcast, elsewhere] = [[10, 0, 0, 0], [10, 0, 0, 7], [192, 0, 2, 1]].map(Ipv4Addr::from);
        for ip in [leased, GATEWAY, TAP_IP, network, broadcast, elsewhere, UNSPECIFIED] {
            assert!(!request(&mut server, OTHER_MAC, ip, now), "{ip}");
        }
    }

    #[test]
    fn offer_is_withdrawn_when_the_client_accepts_another_one() {
        let (mut server, now) = (server(), Instant::now());
        let ip = discover(&mut server, MAC, now).unwrap();
        let options = [(option::REQUESTED_IP, &[192, 0, 2, 2][..]), (option::SERVER_ID, &[192, 0, 2, 1])];
        assert!(server.answer(&message(MAC, REQUEST, UNSPECIFIED, &options), now).is_none());
        assert!(request(&mut server, OTHER_MAC, ip, now));
    }

    #[test]
    fn declined_address_is_not_offered_for_a_while() {
        let (mut server, now) = (server(), Instant::now());
        let ip = discover(&mut server, MAC, now).unwrap();
        let decline = |mac| message(mac, DECLINE, UNSPECIFIED, &[(option::REQUESTED_IP, &ip.octets())]);
        assert!(server.answer(&decline(OTHER_MAC), now).is_none());
        assert_eq!(
            discover(&mut server, MAC, now),
            Some(ip),
            "only the client itself can decline the address"
        );

        assert!(server.answer(&decline(MAC), now).is_none());
        assert_ne!(discover(&mut server, MAC, now), Some(ip));
        assert!(!request(&mut server, MAC, ip, now + OFFER_TIME));
        assert!(request(&mut server, MAC, ip, now + LEASE_TIME));
    }

    #[test]
    fn released_address_is_available_to_others() {
        let (mut server, now) = (server(), Instant::now());
        let ip = discover(&mut server, MAC, now).unwrap();
        assert!(request(&mut server, MAC, ip, now));
        assert!(server.answer(&message(OTHER_MAC, RELEASE, ip, &[]), now).is_none());
        assert!(
            !request(&mut server, OTHER_MAC, ip, now),
            "only the client itself can release the address"
        );

        assert!(server.answer(&message(MAC, RELEASE, ip, &[]), now).is_none());
        assert!(request(&mut server, OTHER_MAC, ip, now));
    }

    #[test]
    fn configured_client_gets_information_without_a_lease() {
        let mut server = server();
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let ack = server.answer(&message(MAC, INFORM, ip, &[]), Instant::now()).unwrap();
        assert_eq!((message_type(&ack), assigned_ip(&ack)), (ACK, UNSPECIFIED));
        assert_eq!((ack.ip, ack.mac), (ip, MAC));
        assert_eq!(options(&ack)[&option::DNS_SERVER], GATEWAY.octets());
        assert!(!options(&ack).contains_key(&option::LEASE_TIME));
        assert!(server.leases.is_empty());
    }

    #[test]
    fn replies_are_sent_to_an_address_that_the_client_listens_on() {
        const BROADCAST: (Ipv4Addr, MacAddr) = (Ipv4Addr::BROADCAST, [0xff; 6]);
        let (mut server, now) = (server(), Instant::now());
        let ip = discover(&mut server, MAC, now).unwrap();
        for (message_type, client_ip, options, unicast, broadcast) in [
            (DISCOVER, UNSPECIFIED, &[][..], (ip, MAC), BROADCAST),
            (
                REQUEST,
                UNSPECIFIED,
                &[(option::REQUESTED_IP, &ip.octets()[..])],
                (ip, MAC),
                BROADCAST,
            ),
            (REQUEST, ip, &[], (ip, MAC), (ip, MAC)),
            (REQUEST, GATEWAY, &[], BROADCAST, BROADCAST), // is refused
        ] {
            let mut message = message(MAC, message_type, client_ip, options);
            let reply = server.answer(&message, now).unwrap();
            assert_eq!((reply.ip, reply.mac), unicast);
            assert_eq!(reply.message[10], 0);
            message[10] = BROADCAST_FLAG;
            let reply = server.answer(&message, now).unwrap();
            assert_eq!((reply.ip, reply.mac), broadcast);
            assert_eq!(reply.message[10], BROADCAST_FLAG);
        }
    }

    #[test]
    fn client_identifier_takes_precedence_over_the_mac_address() {
        let (mut server, now) = (server(), Instant::now());
        let mut discover = |mac, id: &[u8]| {
            let options = [(option::CLIENT_ID, id)];
            let offer = server.answer(&message(mac, DISCOVER, UNSPECIFIED, &options), now).unwrap();
            assert_eq!(self::options(&offer)[&option::CLIENT_ID], id);
            assert_eq!(offer.mac, mac);
            assigned_ip(&offer)
        };
        let ip = discover(MAC, b"first");
        assert_eq!(discover(OTHER_MAC, b"first"), ip);
        assert_ne!(discover(MAC, b"second"), ip);
    }

    #[test]
    fn empty_client_identifier_is_ignored() {
        let message = message(MAC, DISCOVER, UNSPECIFIED, &[(option::CLIENT_ID, &[])]);
        assert_eq!(Request::parse(&message).unwrap().client(), MAC);
    }

    #[test]
    fn invalid_messages_are_ignored() {
        let mut server = server();
        let mut is_answered = |message: &[u8]| server.answer(message, Instant::now()).is_some();
        let valid = message(MAC, DISCOVER, UNSPECIFIED, &[]);
        assert!(is_answered(&valid));
        for len in 0..valid.len() - 2 {
            assert!(!is_answered(&valid[..len]), "{len} bytes");
        }
        // Not a request, not from an Ethernet device, from a relay, no DHCP message and an unknown message type
        for (offset, value) in [(0, BOOTREPLY), (1, 6), (2, 16), (24, 10), (HEADER_LEN, 0), (HEADER_LEN + 6, 99)] {
            let mut message = valid.clone();
            message[offset] = value;
            assert!(!is_answered(&message), "{value} at {offset}");
        }
    }
}
