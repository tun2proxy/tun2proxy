//! Passes datagrams on between a flow in the tunnel and the proxy.
//!
//! What has arrived at the same time is passed on at the same time, because most of the work is the same for one
//! datagram and for many.

use crate::{buffer::Buffer, dns, traffic_status::traffic_status_update, udp_socket::BatchSocket};
use ipstack::IpStackUdpStream;
use std::{
    borrow::Cow,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::AsyncWrite;
use tokio_util::bytes::Bytes;

/// How many datagrams of the client are taken at once. This is as many as one system call can send.
const MAX_DATAGRAMS: usize = 64;

/// What the relay needs of a flow in the tunnel.
pub(crate) trait DatagramClient {
    /// Adds the datagrams that have arrived to `datagrams`, but at most `limit`. Returns how many. That is 0 at the end.
    fn poll_recv_many(&mut self, cx: &mut Context<'_>, datagrams: &mut Vec<Bytes>, limit: usize) -> Poll<io::Result<usize>>;

    /// Adds a datagram to those that the next flush sends. It is lost if there is no room for it.
    fn add(&mut self, datagram: &[u8]) -> io::Result<()>;

    /// Sends these datagrams, and waits until there is room for as many as one system call receives.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// The largest datagram that `add` takes.
    fn max_datagram_len(&self) -> usize;
}

impl DatagramClient for IpStackUdpStream {
    fn poll_recv_many(&mut self, cx: &mut Context<'_>, datagrams: &mut Vec<Bytes>, limit: usize) -> Poll<io::Result<usize>> {
        IpStackUdpStream::poll_recv_many(self, cx, datagrams, limit)
    }

    fn add(&mut self, datagram: &[u8]) -> io::Result<()> {
        self.feed(datagram).map(|_| ())
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(self), cx)
    }

    fn max_datagram_len(&self) -> usize {
        IpStackUdpStream::max_datagram_len(self)
    }
}

/// What the way to the destination needs.
#[derive(Debug)]
pub(crate) enum Encapsulation {
    None,
    Socks5 {
        /// The start of each datagram to the proxy, with the address of the destination (RFC 1928 §7).
        header: Vec<u8>,
        /// The flow goes to a DNS server, whose answers may have to be adapted.
        dns: Option<DnsAnswers>,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DnsAnswers {
    /// Otherwise, the addresses of IPv6 are removed from them.
    pub(crate) ipv6_enabled: bool,
}

/// A flow, and the way to its destination.
#[derive(Debug)]
pub(crate) struct UdpRelay<C> {
    client: C,
    server: BatchSocket,
    encapsulation: Encapsulation,
    /// What the client has sent.
    datagrams: Vec<Bytes>,
    /// How many of these have been passed on.
    sent: usize,
    /// The directions take turns in going first, because a busy one can use up all the time that the task has.
    is_download_first: bool,
}

impl<C: DatagramClient> UdpRelay<C> {
    pub(crate) fn new(client: C, server: BatchSocket, encapsulation: Encapsulation) -> Self {
        Self {
            client,
            server,
            encapsulation,
            datagrams: Vec::new(),
            sent: 0,
            is_download_first: false,
        }
    }

    /// Goes on until nothing has been sent for a while, which is an error of the client, or until something else is
    /// wrong. That a datagram is lost is not.
    pub(crate) async fn run(mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            let is_download_first = self.is_download_first;
            self.is_download_first = !is_download_first;
            for is_download in [is_download_first, !is_download_first] {
                let result = if is_download {
                    self.poll_download(cx)
                } else {
                    self.poll_upload(cx)
                };
                if result.is_ready() {
                    return result;
                }
            }
            Poll::Pending
        })
        .await
    }

    fn poll_upload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let header = match &self.encapsulation {
            Encapsulation::None => &[],
            Encapsulation::Socks5 { header, .. } => &header[..],
        };
        loop {
            let waiting = &self.datagrams[self.sent..];
            if waiting.is_empty() {
                self.datagrams.clear();
                self.sent = 0;
                if ready!(self.client.poll_recv_many(cx, &mut self.datagrams, MAX_DATAGRAMS))? == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let count = match ready!(self.server.poll_send(cx, header, waiting)) {
                Ok(count) => count,
                Err(err) if is_loss(&err) => {
                    log::debug!("lost a datagram with {} bytes to the proxy: {err}", waiting[0].len());
                    1
                }
                Err(err) => return Poll::Ready(Err(err)),
            };
            traffic_status_update(waiting[..count].iter().map(Bytes::len).sum(), 0);
            self.sent += count;
        }
    }

    fn poll_download(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // Until the device has room for them, datagrams can wait in the socket. Here they would be lost.
            ready!(self.client.poll_flush(cx))?;
            let mut buffer = Buffer::new();
            match ready!(self.server.poll_recv(cx, &mut buffer)) {
                Ok(received) => {
                    traffic_status_update(0, received.len);
                    for datagram in received.datagrams(&buffer) {
                        self.answer(datagram)?;
                    }
                }
                // For example, a router has reported that an earlier datagram was too large.
                Err(err) if is_loss(&err) => log::debug!("lost a datagram: {err}"),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    /// Adds a datagram of the proxy to those for the client.
    fn answer(&mut self, datagram: &[u8]) -> io::Result<()> {
        let max_len = self.client.max_datagram_len();
        let answer = match &self.encapsulation {
            Encapsulation::None => Ok(Cow::Borrowed(datagram)),
            Encapsulation::Socks5 { dns, .. } => match (without_socks5_header(datagram), dns) {
                (None, _) => Err("the proxy has sent something else".into()),
                (Some(data), None) => Ok(Cow::Borrowed(data)),
                (Some(data), Some(dns)) => adapt_dns_answer(data, *dns, max_len),
            },
        };
        match answer {
            Ok(answer) if answer.len() <= max_len => self.client.add(&answer),
            Ok(answer) => {
                log::debug!(
                    "dropped a datagram with {} bytes, because only {max_len} fit into a packet",
                    answer.len()
                );
                Ok(())
            }
            Err(err) => {
                log::debug!("dropped a datagram with {} bytes: {err}", datagram.len());
                Ok(())
            }
        }
    }
}

/// Whether an error only means that the network had no room for a datagram, or that it was too large for it.
fn is_loss(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        let error = err.raw_os_error().map(Errno::from_raw);
        matches!(error, Some(Errno::EMSGSIZE | Errno::ENOBUFS | Errno::ENOMEM))
    }
    #[cfg(windows)]
    {
        const WSAEMSGSIZE: i32 = 10040;
        const WSAENOBUFS: i32 = 10055;
        matches!(err.raw_os_error(), Some(WSAEMSGSIZE | WSAENOBUFS))
    }
}

/// The data of a datagram from a SOCKS5 proxy. `None` means that it does not have the header, or that it is only a part of
/// one, which has to be dropped by whoever does not join them (RFC 1928 §7).
fn without_socks5_header(datagram: &[u8]) -> Option<&[u8]> {
    const PORT_LEN: usize = 2;
    let (&[_, _, fragment, address_type], rest) = datagram.split_first_chunk()?;
    let address_len = match address_type {
        1 => 4,
        3 => 1 + usize::from(*rest.first()?),
        4 => 16,
        _ => return None,
    };
    rest.get(address_len + PORT_LEN..).filter(|_| fragment == 0)
}

/// Removes what the client should not get from an answer of a DNS server. If the answer is larger than `max_len`, it
/// tells the client to ask again with TCP. Most answers stay as they are.
fn adapt_dns_answer(answer: &[u8], dns: DnsAnswers, max_len: usize) -> crate::Result<Cow<'_, [u8]>> {
    if dns.ipv6_enabled && answer.len() <= max_len {
        return Ok(Cow::Borrowed(answer));
    }
    let mut message = dns::parse_data_to_dns_message(answer, false)?;
    let count = message.answers.len();
    if !dns.ipv6_enabled {
        dns::remove_ipv6_entries(&mut message);
    }
    if message.answers.len() == count && answer.len() <= max_len {
        return Ok(Cow::Borrowed(answer));
    }
    Ok(Cow::Owned(dns::serialize_for_datagram(&message, max_len)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::{Numbers, for_many_inputs};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA, NULL, TXT},
        },
    };
    use socks5_impl::{Address, StreamOperation, protocol::UdpHeader};
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::{net::UdpSocket, sync::mpsc};

    const HEADER: &[u8] = &[0, 0, 0, 1, 192, 0, 2, 1, 0, 80];
    const MAX_LEN: usize = 1472;

    /// Stands in for the flow in the tunnel. What the client sends comes from `incoming`.
    struct TestClient {
        incoming: mpsc::UnboundedReceiver<io::Result<&'static [u8]>>,
        state: Arc<Mutex<State>>,
    }

    #[derive(Default)]
    struct State {
        is_busy: bool,
        /// What is on the way to the client.
        added: Vec<Vec<u8>>,
        /// What the client has got.
        received: Vec<Vec<u8>>,
    }

    impl DatagramClient for TestClient {
        fn poll_recv_many(&mut self, cx: &mut Context<'_>, datagrams: &mut Vec<Bytes>, limit: usize) -> Poll<io::Result<usize>> {
            let mut results = Vec::new();
            ready!(self.incoming.poll_recv_many(cx, &mut results, limit));
            let count = results.len();
            for result in results {
                datagrams.push(Bytes::from_static(result?));
            }
            Poll::Ready(Ok(count))
        }

        fn add(&mut self, datagram: &[u8]) -> io::Result<()> {
            assert!(datagram.len() <= MAX_LEN);
            self.state.lock().unwrap().added.push(datagram.to_vec());
            Ok(())
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let state = &mut *self.state.lock().unwrap();
            if state.is_busy {
                return Poll::Pending;
            }
            state.received.append(&mut state.added);
            Poll::Ready(Ok(()))
        }

        fn max_datagram_len(&self) -> usize {
            MAX_LEN
        }
    }

    /// A flow, what its client can do, and the socket of the proxy.
    struct Setup {
        relay: Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
        sender: mpsc::UnboundedSender<io::Result<&'static [u8]>>,
        state: Arc<Mutex<State>>,
        proxy: UdpSocket,
    }

    /// The one of the relay, and the one of the proxy.
    async fn sockets() -> (BatchSocket, UdpSocket) {
        let localhost = (Ipv4Addr::LOCALHOST, 0);
        let (socket, proxy) = (
            std::net::UdpSocket::bind(localhost).unwrap(),
            UdpSocket::bind(localhost).await.unwrap(),
        );
        proxy.connect(socket.local_addr().unwrap()).await.unwrap();
        (BatchSocket::connect(socket, proxy.local_addr().unwrap(), true).unwrap(), proxy)
    }

    impl Setup {
        async fn new(encapsulation: Encapsulation) -> Self {
            let (server, proxy) = sockets().await;
            let (sender, incoming) = mpsc::unbounded_channel();
            let state = Arc::<Mutex<State>>::default();
            let client = TestClient {
                incoming,
                state: state.clone(),
            };
            Self {
                relay: Box::pin(UdpRelay::new(client, server, encapsulation).run()),
                sender,
                state,
                proxy,
            }
        }

        async fn socks5(dns: Option<DnsAnswers>) -> Self {
            let header = HEADER.to_vec();
            Self::new(Encapsulation::Socks5 { header, dns }).await
        }

        /// Lets the relay run until the proxy has got a datagram.
        async fn receive_at_proxy(&mut self) -> Vec<u8> {
            let mut buffer = vec![0; 65536];
            tokio::select! {
                result = &mut self.relay => panic!("the relay has ended: {result:?}"),
                len = self.proxy.recv(&mut buffer) => buffer[..len.unwrap()].to_vec(),
            }
        }

        /// Lets the relay pass on all that the proxy has sent, and returns what the client got.
        async fn receive_at_client(&mut self) -> Vec<Vec<u8>> {
            // On the loopback device, a datagram is in the other socket as soon as it is sent.
            for _ in 0..3 {
                tokio::select! {
                    biased;
                    result = &mut self.relay => panic!("the relay has ended: {result:?}"),
                    () = tokio::task::yield_now() => {}
                }
            }
            std::mem::take(&mut self.state.lock().unwrap().received)
        }
    }

    /// Each datagram gets the header on the way to the proxy, and loses it on the way back, whatever kind of address is in
    /// it. What the proxy should not send does not disturb the flow.
    #[tokio::test]
    async fn datagrams_have_a_header_at_the_proxy() {
        let mut setup = Setup::socks5(None).await;
        for datagram in [&b"first"[..], b"", b"third"] {
            setup.sender.send(Ok(datagram)).unwrap();
        }
        for datagram in [&b"first"[..], b"", b"third"] {
            assert_eq!(setup.receive_at_proxy().await, [HEADER, datagram].concat());
        }

        let name = b"\0\0\0\x03\x0bexample.org\x01\xbbname";
        let ipv6 = [&[0, 0, 0, 4][..], &[7; 16], &[1, 187], b"IPv6"].concat();
        let fragment = [&[0, 0, 1][..], &HEADER[3..], b"fragment"].concat();
        let too_large = [HEADER, &[7; MAX_LEN + 1]].concat();
        let largest = [HEADER, &[7; MAX_LEN]].concat();
        let answers = [
            &[HEADER, b"IPv4"].concat(),
            &name[..],
            &fragment,
            b"",
            b"junk",
            &HEADER[..9],
            &[0, 0, 0, 2, 1, 1, 1, 1, 1, 1, 1],
            &ipv6,
            HEADER,
            &too_large,
            &largest,
        ];
        for answer in answers {
            setup.proxy.send(answer).await.unwrap();
        }
        let received = setup.receive_at_client().await;
        assert_eq!(received, [&b"IPv4"[..], b"name", b"IPv6", b"", &[7; MAX_LEN]]);

        // What the proxy has got already does not come again.
        setup.sender.send(Ok(b"last")).unwrap();
        assert_eq!(setup.receive_at_proxy().await, [HEADER, b"last"].concat());
    }

    /// Without a proxy, everything stays as it is.
    #[tokio::test]
    async fn datagrams_have_no_header_without_a_proxy() {
        let mut setup = Setup::new(Encapsulation::None).await;
        setup.sender.send(Ok(b"question")).unwrap();
        assert_eq!(setup.receive_at_proxy().await, b"question");
        for answer in [&b"answer"[..], b""] {
            setup.proxy.send(answer).await.unwrap();
        }
        assert_eq!(setup.receive_at_client().await, [&b"answer"[..], b""]);
    }

    /// While the device is busy, the kernel keeps the datagrams. What the client sends goes on.
    #[tokio::test]
    async fn answers_wait_for_the_device() {
        let mut setup = Setup::new(Encapsulation::None).await;
        setup.state.lock().unwrap().is_busy = true;
        setup.proxy.send(b"answer").await.unwrap();
        assert!(setup.receive_at_client().await.is_empty());
        assert!(setup.state.lock().unwrap().added.is_empty(), "it should wait in the socket");
        setup.sender.send(Ok(b"question")).unwrap();
        assert_eq!(setup.receive_at_proxy().await, b"question");
        setup.state.lock().unwrap().is_busy = false;
        assert_eq!(setup.receive_at_client().await, [b"answer"]);
    }

    /// The flow ends when the client says so, or when the proxy does not take datagrams any more.
    #[tokio::test]
    async fn the_flow_ends_with_either_side() {
        let setup = Setup::socks5(None).await;
        drop(setup.sender);
        setup.relay.await.unwrap();

        let setup = Setup::socks5(None).await;
        setup.sender.send(Err(io::ErrorKind::TimedOut.into())).unwrap();
        assert_eq!(setup.relay.await.unwrap_err().kind(), io::ErrorKind::TimedOut);

        // Only a system that reports it can tell. It does so with the next datagram.
        if cfg!(unix) {
            let mut setup = Setup::socks5(None).await;
            drop(setup.proxy);
            let result = loop {
                setup.sender.send(Ok(b"question")).unwrap();
                tokio::select! {
                    result = &mut setup.relay => break result,
                    () = tokio::time::sleep(Duration::from_millis(1)) => {}
                }
            };
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        }
    }

    /// The kernel does not take a datagram that is too large together with the header, but the next one is as good as ever.
    #[tokio::test]
    async fn only_the_datagram_that_is_too_large_gets_lost() {
        let mut setup = Setup::socks5(None).await;
        for datagram in [&[7; 65_500][..], b"question"] {
            setup.sender.send(Ok(datagram)).unwrap();
        }
        assert_eq!(setup.receive_at_proxy().await, [HEADER, b"question"].concat());
    }

    /// After an error, the relay needs a new registration for its socket. If it already waits for an answer then, it still gets
    /// to know when that arrives.
    #[tokio::test]
    async fn answers_arrive_after_an_error() {
        let Setup {
            relay,
            sender,
            state,
            proxy,
        } = Setup::socks5(None).await;
        // In a task of its own, it only goes on when something wakes it up.
        let relay = tokio::spawn(relay);
        // The directions take turns in going first.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            sender.send(Ok(&[7; 65_500])).unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            proxy.send(&[HEADER, b"answer"].concat()).await.unwrap();
            let answer = async {
                while state.lock().unwrap().received.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), answer)
                .await
                .expect("the answer does not arrive");
            assert_eq!(std::mem::take(&mut state.lock().unwrap().received), [b"answer"]);
        }
        relay.abort();
    }

    /// A client that sends without a pause does not keep the answers from arriving. The runtime only gives a task a limited
    /// time before others have to go on, and one direction alone could use up all of it.
    #[tokio::test]
    async fn no_direction_has_to_wait_for_the_other() {
        struct Endless(Arc<Mutex<usize>>);

        impl DatagramClient for Endless {
            fn poll_recv_many(&mut self, cx: &mut Context<'_>, datagrams: &mut Vec<Bytes>, _limit: usize) -> Poll<io::Result<usize>> {
                ready!(std::pin::pin!(tokio::task::coop::consume_budget()).poll(cx));
                datagrams.push(Bytes::from_static(b"question"));
                Poll::Ready(Ok(1))
            }

            fn add(&mut self, _datagram: &[u8]) -> io::Result<()> {
                *self.0.lock().unwrap() += 1;
                Ok(())
            }

            fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn max_datagram_len(&self) -> usize {
                MAX_LEN
            }
        }

        let answers = Arc::<Mutex<usize>>::default();
        let (server, proxy) = sockets().await;
        proxy.send(b"answer").await.unwrap();
        let mut relay = std::pin::pin!(UdpRelay::new(Endless(answers.clone()), server, Encapsulation::None).run());
        for _ in 0..3 {
            let result = std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx))).await;
            assert!(result.is_pending());
            // With this, the time starts anew.
            tokio::task::yield_now().await;
        }
        assert_eq!(*answers.lock().unwrap(), 1);
    }

    fn dns_answer(records: impl IntoIterator<Item = RData>) -> Vec<u8> {
        let name = Name::from_ascii("example.org.").unwrap();
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::ANY));
        for data in records {
            message.add_answer(Record::from_rdata(name.clone(), 60, data));
        }
        message.to_vec().unwrap()
    }

    /// Answers of a DNS server only change if the client could not use them as they are.
    #[tokio::test]
    async fn dns_answers_suit_the_client() {
        let ipv4 = RData::A(A(Ipv4Addr::new(192, 0, 2, 1)));
        let ipv6 = RData::AAAA(AAAA(Ipv6Addr::LOCALHOST));
        let (only_ipv4, both) = (dns_answer([ipv4.clone()]), dns_answer([ipv4.clone(), ipv6]));
        // In a form that the library does not write itself, namely with the name of the record in full.
        let unusual = [&only_ipv4[..12 + 17], &only_ipv4[12..12 + 13], &only_ipv4[12 + 17 + 2..]].concat();
        assert_eq!(dns::parse_data_to_dns_message(&unusual, false).unwrap().answers.len(), 1);
        let large = dns_answer((0..20).map(|_| RData::TXT(TXT::try_from("x".repeat(200)).unwrap())));
        for ipv6_enabled in [false, true] {
            let mut setup = Setup::socks5(Some(DnsAnswers { ipv6_enabled })).await;
            for answer in [&only_ipv4, &both, &unusual, &large] {
                setup.proxy.send(&[HEADER, answer].concat()).await.unwrap();
            }
            setup.proxy.send(&[HEADER, b"junk"].concat()).await.unwrap();
            let received = setup.receive_at_client().await;
            assert_eq!(received[0], only_ipv4);
            assert_eq!(received[1], if ipv6_enabled { &both[..] } else { &only_ipv4 });
            assert_eq!(received[2], unusual);
            let shortened = dns::parse_data_to_dns_message(&received[3], false).unwrap();
            assert!(shortened.metadata.truncation && shortened.answers.is_empty());
            // Only who has to look into an answer notices that it is none.
            assert_eq!(received.len(), if ipv6_enabled { 5 } else { 4 });
        }
    }

    fn any_address(numbers: &mut Numbers) -> Address {
        let port = numbers.up_to(65535) as u16;
        match numbers.up_to(2) {
            0 => SocketAddr::from((<[u8; 4]>::try_from(numbers.bytes(4)).unwrap(), port)).into(),
            1 => SocketAddr::from((<[u8; 16]>::try_from(numbers.bytes(16)).unwrap(), port)).into(),
            _ => Address::DomainAddress("x".repeat(numbers.up_to(255)).into(), port),
        }
    }

    /// The header comes off exactly where another implementation sees its end, whatever has happened to it.
    #[test]
    fn any_header_of_a_proxy_comes_off() {
        for_many_inputs(|numbers| {
            let (address, len) = (any_address(numbers), numbers.pick(&[0, 1, 40, 1500]));
            let data = numbers.bytes(len);
            let mut datagram = Vec::new();
            UdpHeader::new(0, address).write_to_stream(&mut datagram).unwrap();
            let header_len = datagram.len();
            datagram.extend_from_slice(&data);
            assert_eq!(without_socks5_header(&datagram), Some(&data[..]));
            assert_eq!(without_socks5_header(&datagram[..numbers.up_to(header_len - 1)]), None);

            numbers.damage(&mut datagram);
            let mut rest = &datagram[..];
            let is_domain = datagram.get(3) == Some(&3);
            match UdpHeader::retrieve_from_stream(&mut rest) {
                Ok(header) => assert_eq!(without_socks5_header(&datagram), (header.frag == 0).then_some(rest)),
                // It is stricter with bytes that do not matter here.
                Err(_) if is_domain || !datagram.starts_with(&[0, 0]) => _ = without_socks5_header(&datagram),
                Err(_) => assert_eq!(without_socks5_header(&datagram), None),
            }
        });
    }

    /// Whatever a server answers, the client gets nothing that is too large, or that it has to do without.
    #[test]
    fn any_dns_answer_suits_the_client() {
        for_many_inputs(|numbers| {
            let mut records = Vec::new();
            for _ in 0..numbers.pick(&[0, 1, 3, 40]) {
                let len = numbers.up_to(255);
                records.push(match numbers.up_to(3) {
                    0 => RData::A(A(Ipv4Addr::LOCALHOST)),
                    1 => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    2 => RData::TXT(TXT::try_from("x".repeat(len)).unwrap()),
                    _ => RData::Unknown {
                        code: RecordType::Unknown(65280),
                        rdata: NULL::with(numbers.bytes(len + 1)),
                    },
                });
            }
            let mut answer = dns_answer(records);
            let is_whole = !numbers.one_in(2);
            if !is_whole {
                numbers.damage(&mut answer);
            }
            let ipv6_enabled = numbers.one_in(2);
            let max_len = numbers.pick(&[508, 1232, 1472, 65507]);
            let adapted = match adapt_dns_answer(&answer, DnsAnswers { ipv6_enabled }, max_len) {
                Ok(adapted) => adapted,
                Err(err) => {
                    assert!(!is_whole, "{err}");
                    return;
                }
            };
            if let Cow::Borrowed(same) = adapted {
                assert_eq!(same, answer);
            }
            let Ok(original) = dns::parse_data_to_dns_message(&answer, false) else {
                assert!(ipv6_enabled && adapted == answer);
                return;
            };
            let message = dns::parse_data_to_dns_message(&adapted, false).unwrap();
            assert_eq!(message.metadata.id, original.metadata.id);
            assert_eq!(message.queries, original.queries);
            let is_wanted = |record: &&Record| ipv6_enabled || !matches!(record.data, RData::AAAA(_));
            let is_shortened = message.metadata.truncation && message.answers.is_empty();
            assert!(is_shortened || message.answers.iter().eq(original.answers.iter().filter(is_wanted)));
            if is_whole {
                assert!(adapted.len() <= max_len && (!is_shortened || answer.len() > max_len));
            }
        });
    }
}
