use crate::error::Result;
use hashlink::LruCache;
use hickory_proto::{
    op::{MessageType, OpCode},
    rr::RecordType,
};
use std::{
    collections::HashMap,
    convert::TryInto,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use tproxy_config::IpCidr;

const MAPPING_TIMEOUT: u64 = 60; // Mapping timeout in seconds

/// So many names keep their addresses, even if their mappings have timed out. That takes about 4 MB.
const MAX_IDLE_MAPPINGS: usize = 16 * 1024;

struct NameCacheEntry {
    name: String,
    expiry: Instant,
}

/// A virtual DNS server which allocates IP addresses to clients.
/// The IP addresses are in the range of private IP addresses.
/// The DNS server is implemented as a LRU cache.
pub struct VirtualDns {
    trailing_dot: bool,
    lru_cache: LruCache<IpAddr, NameCacheEntry>,
    name_to_ip: HashMap<String, IpAddr>,
    network_addr: IpAddr,
    broadcast_addr: IpAddr,
    next_addr: IpAddr,
}

impl VirtualDns {
    pub fn new(ip_pool: IpCidr) -> Self {
        Self {
            trailing_dot: false,
            next_addr: ip_pool.first_address(),
            name_to_ip: HashMap::default(),
            network_addr: ip_pool.first_address(),
            broadcast_addr: ip_pool.last_address(),
            lru_cache: LruCache::new_unbounded(),
        }
    }

    pub fn answers_query(data: &[u8]) -> Result<bool> {
        let message = crate::dns::parse_data_to_dns_message(data, false)?;
        if message.metadata.op_code != OpCode::Query || message.metadata.message_type != MessageType::Query {
            return Ok(true);
        }
        let query = message.queries.first().ok_or("DNS message without a query")?;
        Ok(matches!(
            query.query_type(),
            RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB | RecordType::PTR
        ))
    }

    /// Returns the DNS response to send back to the client.
    pub fn generate_query(&mut self, data: &[u8]) -> Result<(Vec<u8>, String, IpAddr)> {
        use crate::dns;
        let mut message = dns::parse_data_to_dns_message(data, false)?;
        let qname = dns::extract_domain_from_dns_message(&message)?;
        let query_type = message.queries[0].query_type();
        let ip = self.find_or_allocate_ip(qname.clone())?;
        if matches!((query_type, ip.is_ipv4()), (RecordType::A, true) | (RecordType::AAAA, false)) {
            message = dns::build_dns_response(message, &qname, ip, 5)?;
        } else {
            message.metadata.message_type = MessageType::Response;
        }
        Ok((message.to_vec()?, qname, ip))
    }

    fn increment_ip(addr: IpAddr) -> Result<IpAddr> {
        let mut ip_bytes = match addr as IpAddr {
            IpAddr::V4(ip) => Vec::<u8>::from(ip.octets()),
            IpAddr::V6(ip) => Vec::<u8>::from(ip.octets()),
        };

        // Traverse bytes from right to left and stop when we can add one.
        for j in 0..ip_bytes.len() {
            let i = ip_bytes.len() - 1 - j;
            if ip_bytes[i] != 255 {
                // We can add 1 without carry and are done.
                ip_bytes[i] += 1;
                break;
            } else {
                // Zero this byte and carry over to the next one.
                ip_bytes[i] = 0;
            }
        }

        let addr = if addr.is_ipv4() {
            let bytes: [u8; 4] = ip_bytes.as_slice().try_into()?;
            IpAddr::V4(Ipv4Addr::from(bytes))
        } else {
            let bytes: [u8; 16] = ip_bytes.as_slice().try_into()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        Ok(addr)
    }

    // This is to be called whenever we receive or send a packet on the socket
    // which connects the tun interface to the client, so existing IP address to name
    // mappings to not expire as long as the connection is active.
    pub fn touch_ip(&mut self, addr: &IpAddr) {
        _ = self.lru_cache.get_mut(addr).map(|entry| {
            entry.expiry = Instant::now() + Duration::from_secs(MAPPING_TIMEOUT);
        });
    }

    pub fn resolve_ip(&mut self, addr: &IpAddr) -> Option<&String> {
        self.lru_cache.get(addr).map(|entry| &entry.name)
    }

    fn find_or_allocate_ip(&mut self, name: String) -> Result<IpAddr> {
        // This function is a search and creation function.
        // Thus, it is sufficient to canonicalize the name here.
        let insert_name = if name.ends_with('.') && !self.trailing_dot {
            String::from(name.trim_end_matches('.'))
        } else {
            name
        };

        // Return the IP if it is stored inside our LRU cache.
        if let Some(ip) = self.name_to_ip.get(&insert_name) {
            let ip = *ip;
            self.touch_ip(&ip);
            return Ok(ip);
        }

        // An application can use an address for much longer than the answer was valid, and must never get to another name that way.
        // So names are only forgotten if there are many of them, and even then, their addresses are the last ones to be used again.
        while self.lru_cache.len() >= MAX_IDLE_MAPPINGS && self.forget_expired().is_some() {}
        let ip = self.find_unused_ip()?.or_else(|| self.forget_expired());
        let ip = ip.ok_or("Virtual IP space for DNS exhausted")?;

        let expiry = Instant::now() + Duration::from_secs(MAPPING_TIMEOUT);
        self.name_to_ip.insert(insert_name.clone(), ip);
        self.lru_cache.insert(ip, NameCacheEntry { name: insert_name, expiry });
        Ok(ip)
    }

    /// Forgets the name that nobody has used for the longest time, if its mapping has timed out. Returns its address.
    fn forget_expired(&mut self) -> Option<IpAddr> {
        let (_, oldest) = self.lru_cache.iter().next()?;
        if Instant::now() <= oldest.expiry {
            return None;
        }
        let (ip, oldest) = self.lru_cache.remove_lru()?;
        self.name_to_ip.remove(&oldest.name);
        Some(ip)
    }

    /// The next address that does not belong to a name, if there is one. They take turns.
    fn find_unused_ip(&mut self) -> Result<Option<IpAddr>> {
        let started_at = self.next_addr;
        loop {
            let ip = self.next_addr;
            self.next_addr = Self::increment_ip(ip)?;
            if [ip, self.next_addr].contains(&self.broadcast_addr) {
                // Wrap around.
                self.next_addr = self.network_addr;
            }
            if !self.lru_cache.contains_key(&ip) {
                return Ok(Some(ip));
            }
            if self.next_addr == started_at {
                return Ok(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Message, Query},
        rr::Name,
    };
    use std::str::FromStr;

    fn query_wire(name: &str, query_type: RecordType) -> Vec<u8> {
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(Name::from_str(name).unwrap(), query_type));
        message.to_vec().unwrap()
    }

    fn dns(pool: &str) -> VirtualDns {
        VirtualDns::new(IpCidr::from_str(pool).unwrap())
    }

    #[test]
    fn answers_queries_for_addresses_only() {
        for query_type in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::PTR,
        ] {
            assert!(VirtualDns::answers_query(&query_wire("example.org.", query_type)).unwrap());
        }
        for query_type in [RecordType::SRV, RecordType::TXT, RecordType::MX, RecordType::ANY] {
            assert!(!VirtualDns::answers_query(&query_wire("example.org.", query_type)).unwrap());
        }
        let mut update = Message::new(0, MessageType::Query, OpCode::Update);
        update.add_query(Query::query(Name::from_str("example.org.").unwrap(), RecordType::SOA));
        assert!(VirtualDns::answers_query(&update.to_vec().unwrap()).unwrap());
    }

    #[test]
    fn virtual_dns_answers_only_the_address_family_of_its_pool() {
        let mut ipv4_dns = dns("198.18.0.0/15");
        let (a_response, _, ipv4) = ipv4_dns.generate_query(&query_wire("example.org.", RecordType::A)).unwrap();
        assert!(ipv4.is_ipv4());
        let a_response = Message::from_vec(&a_response).unwrap();
        assert_eq!(a_response.answers.len(), 1);
        assert!(matches!(a_response.answers[0].data, hickory_proto::rr::RData::A(_)));

        let (aaaa_response, _, _) = ipv4_dns.generate_query(&query_wire("example.org.", RecordType::AAAA)).unwrap();
        let aaaa_response = Message::from_vec(&aaaa_response).unwrap();
        assert_eq!(aaaa_response.metadata.message_type, MessageType::Response);
        assert!(aaaa_response.answers.is_empty());

        let mut ipv6_dns = dns("2001:db8::/120");
        let (aaaa_response, _, ipv6) = ipv6_dns.generate_query(&query_wire("example.org.", RecordType::AAAA)).unwrap();
        assert!(ipv6.is_ipv6());
        let aaaa_response = Message::from_vec(&aaaa_response).unwrap();
        assert_eq!(aaaa_response.answers.len(), 1);
        assert!(matches!(aaaa_response.answers[0].data, hickory_proto::rr::RData::AAAA(_)));

        let (a_response, _, _) = ipv6_dns.generate_query(&query_wire("example.org.", RecordType::A)).unwrap();
        let a_response = Message::from_vec(&a_response).unwrap();
        assert!(a_response.answers.is_empty());
    }

    /// As if nobody had used the address for so long that its mapping has timed out.
    fn expire(dns: &mut VirtualDns, ip: IpAddr) {
        dns.lru_cache.peek_mut(&ip).unwrap().expiry = Instant::now() - Duration::from_secs(1);
    }

    /// An application may keep the address of a name for hours.
    #[test]
    fn an_address_does_not_change_its_name() {
        let mut dns = dns("198.18.0.0/15");
        let first = dns.find_or_allocate_ip("first.example".to_string()).unwrap();
        for i in 0..1000 {
            expire(&mut dns, first);
            let other = dns.find_or_allocate_ip(format!("{i}.example.")).unwrap();
            assert_ne!(other, first);
            assert_eq!(dns.resolve_ip(&other).unwrap(), &format!("{i}.example"));
        }
        assert_eq!(dns.resolve_ip(&first).unwrap(), "first.example");
        assert_eq!(dns.find_or_allocate_ip("first.example".to_string()).unwrap(), first);
    }

    /// If all addresses are in use, the one that has not been used for the longest time changes its name, but only if its mapping
    /// has timed out.
    #[test]
    fn addresses_are_used_again_when_there_are_no_others() {
        for (pool, size) in [
            ("198.18.0.0/29", 7),
            ("2001:db8::/126", 3),
            ("198.18.0.0/31", 1),
            ("198.18.0.0/32", 1),
        ] {
            let mut dns = dns(pool);
            let names: Vec<_> = (0..size).map(|i| format!("{i}.example")).collect();
            let ips: Vec<_> = names.iter().map(|name| dns.find_or_allocate_ip(name.clone()).unwrap()).collect();
            assert!(dns.find_or_allocate_ip("new.example".to_string()).is_err());

            ips.iter().for_each(|ip| expire(&mut dns, *ip));
            dns.touch_ip(&ips[0]);
            let new = dns.find_or_allocate_ip("new.example".to_string()).ok();
            assert_eq!(new, ips.get(1).copied());
            if let Some(new) = new {
                assert_eq!(dns.resolve_ip(&new).unwrap(), "new.example");
            }
            assert_eq!(dns.find_or_allocate_ip(names[0].clone()).unwrap(), ips[0]);
            assert_eq!(dns.lru_cache.len(), dns.name_to_ip.len());
        }
    }

    /// The memory for names has a limit. But a name that is forgotten does not leave its address to the next one.
    #[test]
    fn names_are_forgotten_if_there_are_many() {
        let mut dns = dns("2001:db8::/64");
        let first = dns.find_or_allocate_ip("first.example".to_string()).unwrap();
        expire(&mut dns, first);
        for i in 1..=MAX_IDLE_MAPPINGS {
            let ip = dns.find_or_allocate_ip(format!("{i}.example")).unwrap();
            assert_ne!(ip, first);
            assert_eq!(dns.lru_cache.contains_key(&first), i < MAX_IDLE_MAPPINGS);
        }
        // Those that are in use stay, however many they are.
        dns.find_or_allocate_ip("last.example".to_string()).unwrap();
        assert_eq!(dns.lru_cache.len(), MAX_IDLE_MAPPINGS + 1);
        assert_eq!(dns.name_to_ip.len(), MAX_IDLE_MAPPINGS + 1);
    }
}
