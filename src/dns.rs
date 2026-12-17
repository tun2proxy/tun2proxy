use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        Name, RData, Record,
        rdata::{A, AAAA},
    },
};
use std::io::{Error, ErrorKind::InvalidData, ErrorKind::UnexpectedEof};
use std::{net::IpAddr, str::FromStr};

pub fn build_dns_response(mut request: Message, domain: &str, ip: IpAddr, ttl: u32) -> std::io::Result<Message> {
    let name = Name::from_str(domain).map_err(|e| Error::new(InvalidData, e))?;
    let record = match ip {
        IpAddr::V4(ip) => Record::from_rdata(name.clone(), ttl, RData::A(A(ip))),
        IpAddr::V6(ip) => Record::from_rdata(name, ttl, RData::AAAA(AAAA(ip))),
    };

    // We must indicate that this message is a response. Otherwise, implementations may not
    // recognize it.
    request.metadata.message_type = MessageType::Response;

    request.add_answer(record);
    Ok(request)
}

pub fn build_server_failure(mut request: Message) -> Message {
    request.metadata.message_type = MessageType::Response;
    request.metadata.response_code = ResponseCode::ServFail;
    request
}

pub fn serialize_for_datagram(message: &Message, limit: usize) -> std::io::Result<Vec<u8>> {
    let data = message.to_vec().map_err(|e| Error::new(InvalidData, e))?;
    if data.len() <= limit {
        return Ok(data);
    }
    message.truncate().to_vec().map_err(|e| Error::new(InvalidData, e))
}

pub fn remove_ipv6_entries(message: &mut Message) {
    message.answers.retain(|answer| !matches!(&answer.data, RData::AAAA(_)));
}

pub fn remove_address_entries(message: &mut Message) {
    let carries_no_address = |record: &Record| !matches!(&record.data, RData::A(_) | RData::AAAA(_) | RData::HTTPS(_) | RData::SVCB(_));
    message.answers.retain(carries_no_address);
    message.authorities.retain(carries_no_address);
    message.additionals.retain(carries_no_address);
}

pub fn extract_ipaddr_from_dns_message(message: &Message) -> std::io::Result<IpAddr> {
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(Error::new(InvalidData, format!("{:?}", message.metadata.response_code)));
    }
    let mut cname = None;
    for answer in &message.answers {
        match &answer.data {
            RData::A(addr) => {
                return Ok(IpAddr::V4((*addr).into()));
            }
            RData::AAAA(addr) => {
                return Ok(IpAddr::V6((*addr).into()));
            }
            RData::CNAME(name) => {
                cname = Some(name.to_utf8());
            }
            _ => {}
        }
    }
    if let Some(cname) = cname {
        return Err(Error::new(InvalidData, cname));
    }
    Err(Error::new(InvalidData, format!("{:?}", message.answers)))
}

pub fn extract_domain_from_dns_message(message: &Message) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind::InvalidData};
    let query = message.queries.first().ok_or(Error::new(InvalidData, "DnsRequest no query body"))?;
    let name = query.name().to_string();
    Ok(name)
}

pub fn parse_data_to_dns_message(data: &[u8], used_by_tcp: bool) -> std::io::Result<Message> {
    if used_by_tcp {
        if data.len() < 2 {
            return Err(Error::new(UnexpectedEof, "invalid dns data"));
        }
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        let data = data.get(2..len + 2).ok_or(Error::new(UnexpectedEof, "invalid dns data"))?;
        return parse_data_to_dns_message(data, false);
    }
    let message = Message::from_vec(data).map_err(|e| Error::new(InvalidData, e))?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{OpCode, Query},
        rr::{
            RecordType,
            rdata::{SRV, TXT},
        },
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn builds_a_server_failure_for_the_same_query() {
        let mut request = Message::new(7, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(Name::from_str("_imaps._tcp.example.org.").unwrap(), RecordType::SRV));

        let failure = build_server_failure(request);

        assert_eq!(failure.metadata.id, 7);
        assert_eq!(failure.metadata.message_type, MessageType::Response);
        assert_eq!(failure.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(failure.queries[0].query_type(), RecordType::SRV);
        assert!(failure.answers.is_empty());
    }

    #[test]
    fn serializes_a_message_that_fits_unchanged() {
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(Name::from_str("example.org.").unwrap(), RecordType::TXT));

        let data = serialize_for_datagram(&message, 512).unwrap();

        assert_eq!(data, message.to_vec().unwrap());
    }

    #[test]
    fn truncates_a_message_larger_than_the_limit() {
        let name = Name::from_str("example.org.").unwrap();
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::TXT));
        for _ in 0..20 {
            message.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::TXT(TXT::try_new(std::iter::once("x".repeat(100).into_bytes())).unwrap()),
            ));
        }

        let data = serialize_for_datagram(&message, 512).unwrap();

        assert!(data.len() <= 512);
        let truncated = Message::from_vec(&data).unwrap();
        assert_eq!(truncated.metadata.id, 9);
        assert!(truncated.metadata.truncation);
        assert_eq!(truncated.queries.len(), 1);
        assert!(truncated.answers.is_empty());
    }

    #[test]
    fn removes_address_entries_from_every_section() {
        let name = Name::from_str("_imaps._tcp.example.org.").unwrap();
        let target = Name::from_str("imap.example.org.").unwrap();
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::SRV));
        message.add_answer(Record::from_rdata(name, 60, RData::SRV(SRV::new(5, 0, 993, target.clone()))));
        message.add_answer(Record::from_rdata(target.clone(), 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
        message.add_additional(Record::from_rdata(target.clone(), 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
        message.add_additional(Record::from_rdata(target.clone(), 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))));
        message
            .authorities
            .push(Record::from_rdata(target, 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))));

        remove_address_entries(&mut message);

        assert_eq!(message.answers.len(), 1);
        assert!(matches!(message.answers[0].data, RData::SRV(_)));
        assert!(message.authorities.is_empty());
        assert!(message.additionals.is_empty());
    }
}
