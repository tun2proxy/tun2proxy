use crate::{
    directions::{IncomingDataEvent, IncomingDirection, OutgoingDataEvent, OutgoingDirection},
    error::{Error, Result},
    proxy_handler::{ProxyHandler, ProxyHandlerManager},
    session_info::SessionInfo,
};
use socks5_impl::{
    Address, StreamOperation, UserKey,
    protocol::{self, AuthMethod, Command, Version, handshake, password_method},
};
use std::{collections::VecDeque, net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;

#[derive(Eq, PartialEq, Debug)]
enum SocksState {
    ClientHello,
    ServerHello,
    SendAuthData,
    ReceiveAuthResponse,
    SendRequest,
    ReceiveResponse,
    Established,
}

struct SocksProxyImpl {
    server_addr: SocketAddr,
    info: SessionInfo,
    domain_name: Option<String>,
    state: SocksState,
    client_inbuf: VecDeque<u8>,
    server_inbuf: VecDeque<u8>,
    client_outbuf: VecDeque<u8>,
    server_outbuf: VecDeque<u8>,
    version: Version,
    credentials: Option<UserKey>,
    command: Command,
    udp_associate: Option<SocketAddr>,
    /// Whether everything for the SOCKS5 server goes out at once, without waiting for its answers in between.
    is_pipelined: bool,
}

impl SocksProxyImpl {
    fn new(
        server_addr: SocketAddr,
        info: SessionInfo,
        domain_name: Option<String>,
        credentials: Option<UserKey>,
        version: Version,
        command: Command,
        is_pipelined: bool,
    ) -> Result<Self> {
        let mut result = Self {
            server_addr,
            info,
            domain_name,
            state: SocksState::ClientHello,
            client_inbuf: VecDeque::default(),
            server_inbuf: VecDeque::default(),
            client_outbuf: VecDeque::default(),
            server_outbuf: VecDeque::default(),
            version,
            credentials,
            command,
            udp_associate: None,
            is_pipelined,
        };
        result.send_client_hello()?;
        Ok(result)
    }

    fn send_client_hello_socks4(&mut self) -> Result<(), Error> {
        let credentials = &self.credentials;
        self.server_outbuf.extend(&[self.version as u8, Command::Connect.into()]);
        self.server_outbuf.extend(self.info.dst.port().to_be_bytes());
        let mut ip_vec = Vec::<u8>::new();
        let mut name_vec = Vec::<u8>::new();
        match &self.info.dst {
            SocketAddr::V4(addr) => {
                if let Some(host) = &self.domain_name {
                    ip_vec.extend(&[0, 0, 0, host.len() as u8]);
                    name_vec.extend(host.as_bytes());
                    name_vec.push(0);
                } else {
                    ip_vec.extend(addr.ip().octets().as_ref());
                }
            }
            SocketAddr::V6(addr) => {
                return Err(format!("SOCKS4 does not support IPv6: {addr}").into());
            }
        }
        self.server_outbuf.extend(ip_vec);
        if let Some(credentials) = credentials {
            self.server_outbuf.extend(credentials.username.as_bytes());
            if !credentials.password.is_empty() {
                self.server_outbuf.push_back(b':');
                self.server_outbuf.extend(credentials.password.as_bytes());
            }
        }
        self.server_outbuf.push_back(0);
        self.server_outbuf.extend(name_vec);
        Ok(())
    }

    fn send_client_hello_socks5(&mut self) -> Result<(), Error> {
        if self.is_pipelined {
            return self.send_all_socks5();
        }
        let credentials = &self.credentials;
        let mut methods = vec![AuthMethod::NoAuth, AuthMethod::from(4_u8), AuthMethod::from(100_u8)];
        if credentials.is_some() {
            methods.push(AuthMethod::UserPass);
        }
        handshake::Request::new(methods).write_to_stream(&mut self.server_outbuf)?;
        Ok(())
    }

    /// What follows the greeting depends on the method that the server chooses. So there is only one to choose from.
    fn send_all_socks5(&mut self) -> Result<(), Error> {
        handshake::Request::new(vec![self.pipelined_method()]).write_to_stream(&mut self.server_outbuf)?;
        if self.credentials.is_some() {
            self.send_auth_data()?;
        }
        self.send_request_socks5()?;
        Ok(())
    }

    fn pipelined_method(&self) -> AuthMethod {
        if self.credentials.is_some() {
            AuthMethod::UserPass
        } else {
            AuthMethod::NoAuth
        }
    }

    fn send_client_hello(&mut self) -> Result<(), Error> {
        match self.version {
            Version::V4 => {
                self.send_client_hello_socks4()?;
            }
            Version::V5 => {
                self.send_client_hello_socks5()?;
            }
        }
        self.state = SocksState::ServerHello;
        Ok(())
    }

    fn receive_server_hello_socks4(&mut self) -> std::io::Result<()> {
        if self.server_inbuf.len() < 8 {
            return Ok(());
        }

        if self.server_inbuf[1] != 0x5a {
            return Err(crate::Error::from("SOCKS4 server replied with an unexpected reply code.").into());
        }

        self.server_inbuf.drain(0..8);

        self.state = SocksState::Established;
        Ok(())
    }

    fn receive_server_hello_socks5(&mut self) -> std::io::Result<()> {
        let response = handshake::Response::retrieve_from_stream(&mut self.server_inbuf.clone());
        if let Err(e) = response {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                log::trace!("receive_server_hello_socks5 needs more data \"{e}\"...");
                return Ok(());
            } else {
                return Err(e);
            }
        }
        let respones = response?;
        self.server_inbuf.drain(0..respones.len());
        let auth_method = respones.method;

        if auth_method != AuthMethod::NoAuth && self.credentials.is_none()
            || (auth_method != AuthMethod::NoAuth && auth_method != AuthMethod::UserPass) && self.credentials.is_some()
        {
            return Err(crate::Error::from("SOCKS5 server requires an unsupported authentication method.").into());
        }
        if self.is_pipelined && auth_method != self.pipelined_method() {
            return Err(crate::Error::from("SOCKS5 server chose an authentication method that it was not offered.").into());
        }

        self.state = match (auth_method == AuthMethod::UserPass, self.is_pipelined) {
            (true, false) => SocksState::SendAuthData,
            (true, true) => SocksState::ReceiveAuthResponse,
            (false, false) => SocksState::SendRequest,
            (false, true) => SocksState::ReceiveResponse,
        };
        self.state_change()
    }

    fn receive_server_hello(&mut self) -> std::io::Result<()> {
        match self.version {
            Version::V4 => self.receive_server_hello_socks4(),
            Version::V5 => self.receive_server_hello_socks5(),
        }
    }

    fn send_auth_data(&mut self) -> std::io::Result<()> {
        let tmp = UserKey::default();
        let credentials = self.credentials.as_ref().unwrap_or(&tmp);

        const SESSION_INFO_MARKER: &str = "+info";
        let username = if credentials.username.ends_with(SESSION_INFO_MARKER) {
            let base_username = &credentials.username[..credentials.username.len() - SESSION_INFO_MARKER.len()];
            let proto = match self.command {
                Command::Connect => "tcp",
                Command::UdpAssociate => "udp",
                _ => "unknown",
            };
            format!("{}|{}|{}|{}", base_username, proto, self.info.src.ip(), self.info.src.port())
        } else {
            credentials.username.clone()
        };

        let request = password_method::Request::new(&username, &credentials.password);
        request.write_to_stream(&mut self.server_outbuf)?;
        self.state = SocksState::ReceiveAuthResponse;
        Ok(())
    }

    fn receive_auth_data(&mut self) -> std::io::Result<()> {
        use password_method::Response;
        let response = Response::retrieve_from_stream(&mut self.server_inbuf.clone());
        if let Err(e) = response {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                log::trace!("receive_auth_data needs more data \"{e}\"...");
                return Ok(());
            } else {
                return Err(e);
            }
        }
        let response = response?;
        self.server_inbuf.drain(0..response.len());
        if response.status != password_method::Status::Succeeded {
            return Err(crate::Error::from(format!("SOCKS authentication failed: {:?}", response.status)).into());
        }
        self.state = if self.is_pipelined {
            SocksState::ReceiveResponse
        } else {
            SocksState::SendRequest
        };
        self.state_change()
    }

    fn send_request_socks5(&mut self) -> std::io::Result<()> {
        let addr = if self.command == Command::UdpAssociate {
            Address::unspecified_v4()
        } else if let Some(domain_name) = &self.domain_name {
            Address::DomainAddress(domain_name.clone().into(), self.info.dst.port())
        } else {
            self.info.dst.into()
        };
        protocol::Request::new(self.command, addr).write_to_stream(&mut self.server_outbuf)?;
        self.state = SocksState::ReceiveResponse;
        Ok(())
    }

    fn receive_connection_status(&mut self) -> std::io::Result<()> {
        let response = protocol::Response::retrieve_from_stream(&mut self.server_inbuf.clone());
        if let Err(e) = response {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                log::trace!("receive_connection_status needs more data \"{e}\"...");
                return Ok(());
            } else {
                return Err(e);
            }
        }
        let response = response?;
        self.server_inbuf.drain(0..response.len());
        if response.reply != protocol::Reply::Succeeded {
            let what = if self.command == Command::UdpAssociate {
                "UDP ASSOCIATE"
            } else {
                "connection"
            };
            return Err(crate::Error::from(format!("SOCKS {what} failed: {}", response.reply)).into());
        }
        if self.command == Command::UdpAssociate {
            let mut relay = SocketAddr::try_from(&response.address)?;
            if relay.ip().is_unspecified() {
                // The server does not say on which of its addresses it takes the datagrams. So use the one that we know.
                relay.set_ip(self.server_addr.ip());
            }
            self.udp_associate = Some(relay);
        }

        self.state = SocksState::Established;
        Ok(())
    }

    fn relay_traffic(&mut self) -> Result<(), Error> {
        self.client_outbuf.extend(self.server_inbuf.iter());
        self.server_outbuf.extend(self.client_inbuf.iter());
        self.server_inbuf.clear();
        self.client_inbuf.clear();
        Ok(())
    }

    fn state_change(&mut self) -> std::io::Result<()> {
        match self.state {
            SocksState::ServerHello => self.receive_server_hello()?,

            SocksState::SendAuthData => self.send_auth_data()?,

            SocksState::ReceiveAuthResponse => self.receive_auth_data()?,

            SocksState::SendRequest => self.send_request_socks5()?,

            SocksState::ReceiveResponse => self.receive_connection_status()?,

            SocksState::Established => self.relay_traffic()?,

            _ => {}
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ProxyHandler for SocksProxyImpl {
    fn get_server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    fn get_session_info(&self) -> SessionInfo {
        self.info
    }

    fn get_domain_name(&self) -> Option<String> {
        self.domain_name.clone()
    }

    async fn push_data(&mut self, event: IncomingDataEvent<'_>) -> std::io::Result<()> {
        let IncomingDataEvent { direction, buffer } = event;
        match direction {
            IncomingDirection::FromServer => {
                self.server_inbuf.extend(buffer.iter());
            }
            IncomingDirection::FromClient => {
                self.client_inbuf.extend(buffer.iter());
            }
        }

        self.process_pending().await
    }

    async fn process_pending(&mut self) -> std::io::Result<()> {
        self.state_change()
    }

    fn consume_data(&mut self, dir: OutgoingDirection, size: usize) {
        let buffer = match dir {
            OutgoingDirection::ToServer => &mut self.server_outbuf,
            OutgoingDirection::ToClient => &mut self.client_outbuf,
        };
        buffer.drain(0..size);
    }

    fn peek_data(&mut self, dir: OutgoingDirection) -> OutgoingDataEvent<'_> {
        let buffer = match dir {
            OutgoingDirection::ToServer => &mut self.server_outbuf,
            OutgoingDirection::ToClient => &mut self.client_outbuf,
        };
        OutgoingDataEvent {
            direction: dir,
            buffer: buffer.make_contiguous(),
        }
    }

    fn connection_established(&self) -> bool {
        self.state == SocksState::Established
    }

    fn data_len(&self, dir: OutgoingDirection) -> usize {
        match dir {
            OutgoingDirection::ToServer => self.server_outbuf.len(),
            OutgoingDirection::ToClient => self.client_outbuf.len(),
        }
    }

    fn reset_connection(&self) -> bool {
        false
    }

    fn get_udp_associate(&self) -> Option<SocketAddr> {
        self.udp_associate
    }
}

pub(crate) struct SocksProxyManager {
    server: SocketAddr,
    credentials: Option<UserKey>,
    version: Version,
    is_pipelined: bool,
}

#[async_trait::async_trait]
impl ProxyHandlerManager for SocksProxyManager {
    async fn new_proxy_handler(
        &self,
        info: SessionInfo,
        domain_name: Option<String>,
        udp_associate: bool,
    ) -> std::io::Result<Arc<Mutex<dyn ProxyHandler>>> {
        use socks5_impl::protocol::Command::{Connect, UdpAssociate};
        if udp_associate && self.version == Version::V4 {
            return Err(Error::from("Protocol not supported by SOCKS4 proxy").into());
        }
        let command = if udp_associate { UdpAssociate } else { Connect };
        let credentials = self.credentials.clone();
        Ok(Arc::new(Mutex::new(SocksProxyImpl::new(
            self.server,
            info,
            domain_name,
            credentials,
            self.version,
            command,
            self.is_pipelined,
        )?)))
    }
}

impl SocksProxyManager {
    pub(crate) fn new(server: SocketAddr, version: Version, credentials: Option<UserKey>) -> Self {
        Self {
            server,
            credentials,
            version,
            is_pipelined: false,
        }
    }

    /// Sends the greeting, the credentials and the request to a SOCKS5 server at once, which saves the time for one or
    /// two answers on the way. Not every server can deal with that.
    pub(crate) fn pipelined(mut self, is_pipelined: bool) -> Self {
        self.is_pipelined = is_pipelined;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::{for_many_inputs, for_many_inputs_async};
    use crate::session_info::IpProtocol;

    fn socks5_handler() -> SocksProxyImpl {
        handler(Some(UserKey::new("user", "password")), Command::Connect, false)
    }

    fn handler(credentials: Option<UserKey>, command: Command, is_pipelined: bool) -> SocksProxyImpl {
        let src = "127.0.0.1:12345".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        SocksProxyImpl::new(
            "127.0.0.1:1080".parse().unwrap(),
            SessionInfo::new(src, dst, IpProtocol::Tcp),
            None,
            credentials,
            Version::V5,
            command,
            is_pipelined,
        )
        .unwrap()
    }

    /// What the handler has for the server.
    fn take_output(handler: &mut SocksProxyImpl) -> Vec<u8> {
        handler.server_outbuf.drain(..).collect()
    }

    async fn push_server_data(handler: &mut SocksProxyImpl, data: &[u8]) {
        handler
            .push_data(IncomingDataEvent {
                direction: IncomingDirection::FromServer,
                buffer: data,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn socks5_authentication_and_connect_reply_accept_fragmented_frames() {
        let mut handler = socks5_handler();

        push_server_data(&mut handler, &[0x05]).await;
        assert_eq!(handler.state, SocksState::ServerHello);
        push_server_data(&mut handler, &[0x02]).await;
        assert_eq!(handler.state, SocksState::ReceiveAuthResponse);

        push_server_data(&mut handler, &[0x01]).await;
        assert_eq!(handler.state, SocksState::ReceiveAuthResponse);
        push_server_data(&mut handler, &[0x00]).await;
        assert_eq!(handler.state, SocksState::ReceiveResponse);

        let connect_reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb];
        push_server_data(&mut handler, &connect_reply[..6]).await;
        assert_eq!(handler.state, SocksState::ReceiveResponse);
        push_server_data(&mut handler, &connect_reply[6..9]).await;
        assert_eq!(handler.state, SocksState::ReceiveResponse);
        push_server_data(&mut handler, &connect_reply[9..]).await;
        assert!(handler.connection_established());
    }

    const GREETING_WITH_PASSWORD: &[u8] = &[5, 1, 2];
    const CREDENTIALS: &[u8] = b"\x01\x04user\x08password";
    const CONNECT: &[u8] = &[5, 1, 0, 1, 192, 0, 2, 1, 1, 187];
    const ASSOCIATE: &[u8] = &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    const SUCCESS: &[u8] = &[5, 0, 0, 1, 127, 0, 0, 1, 4, 57];

    /// Nothing has to wait for an answer. These may come together, and what follows them already belongs to the destination.
    #[tokio::test]
    async fn a_pipelined_handshake_takes_one_round_trip() {
        let password = || Some(UserKey::new("user", "password"));
        for (credentials, command, output, answers) in [
            (
                password(),
                Command::Connect,
                [GREETING_WITH_PASSWORD, CREDENTIALS, CONNECT].concat(),
                [&[5, 2], &[1, 0][..], SUCCESS].concat(),
            ),
            (None, Command::Connect, [&[5, 1, 0], CONNECT].concat(), [&[5, 0], SUCCESS].concat()),
            (
                None,
                Command::UdpAssociate,
                [&[5, 1, 0], ASSOCIATE].concat(),
                [&[5, 0], SUCCESS].concat(),
            ),
        ] {
            for step in [1, 3, answers.len() + 6] {
                let mut handler = handler(credentials.clone(), command, true);
                assert_eq!(take_output(&mut handler), output);
                for part in [&answers[..], b"banner"].concat().chunks(step) {
                    push_server_data(&mut handler, part).await;
                    assert!(take_output(&mut handler).is_empty());
                }
                assert!(handler.connection_established());
                handler.process_pending().await.unwrap();
                assert_eq!(handler.client_outbuf, b"banner");
                let address = (command == Command::UdpAssociate).then(|| "127.0.0.1:1081".parse().unwrap());
                assert_eq!(handler.get_udp_associate(), address);
            }
        }
    }

    /// A server that does not accept what it gets says so, and nothing goes on then.
    #[tokio::test]
    async fn a_pipelined_handshake_can_fail() {
        for (has_credentials, answer) in [
            (true, &[5, 0][..]),
            (true, &[5, 255]),
            (true, &[5, 2, 1, 1]),
            (false, &[5, 2]),
            (false, &[5, 255]),
            (false, &[5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0]),
        ] {
            let credentials = has_credentials.then(|| UserKey::new("user", "password"));
            let mut handler = handler(credentials, Command::Connect, true);
            let event = IncomingDataEvent {
                direction: IncomingDirection::FromServer,
                buffer: answer,
            };
            assert!(handler.push_data(event).await.is_err(), "{answer:?}");
            assert!(!handler.connection_established());
        }
    }

    /// Without the option, the server gets to choose, and then hears what belongs to its choice.
    #[tokio::test]
    async fn a_normal_handshake_waits_for_each_answer() {
        let mut handler = socks5_handler();
        assert_eq!(take_output(&mut handler), [5, 4, 0, 4, 100, 2]);
        push_server_data(&mut handler, &[5, 2]).await;
        assert_eq!(take_output(&mut handler), CREDENTIALS);
        push_server_data(&mut handler, &[1, 0]).await;
        assert_eq!(take_output(&mut handler), CONNECT);
        push_server_data(&mut handler, SUCCESS).await;
        assert!(handler.connection_established());
    }

    /// A server that listens on all of its addresses may give none for its datagrams. This one is where we have found it.
    #[tokio::test]
    async fn a_relay_without_an_address_is_on_the_server() {
        for (relay, expected) in [
            ("0.0.0.0:7000", "127.0.0.1:7000"),
            ("[::]:7000", "127.0.0.1:7000"),
            ("192.0.2.7:7000", "192.0.2.7:7000"),
        ] {
            let mut handler = handler(None, Command::UdpAssociate, false);
            push_server_data(&mut handler, &[5, 0]).await;
            let mut answer = vec![5, 0, 0];
            Address::from(relay.parse::<SocketAddr>().unwrap())
                .write_to_stream(&mut answer)
                .unwrap();
            push_server_data(&mut handler, &answer).await;
            assert_eq!(handler.get_udp_associate(), Some(expected.parse().unwrap()), "{relay}");
        }
    }

    /// However the answers of the server arrive, everything behind them reaches the client.
    #[test]
    fn a_handshake_does_not_depend_on_how_it_arrives() {
        for_many_inputs_async(async |numbers| {
            let (has_credentials, is_pipelined) = (numbers.one_in(2), numbers.one_in(2));
            let credentials = has_credentials.then(|| UserKey::new("user", "password"));
            let command = numbers.pick(&[Command::Connect, Command::UdpAssociate]);
            let port = numbers.up_to(65535) as u16;
            let bound = numbers.pick(&[
                SocketAddr::from(([192, 0, 2, 7], port)).into(),
                SocketAddr::from(([7; 16], port)).into(),
                Address::DomainAddress("192.0.2.7".into(), port),
            ]);
            let mut address = Vec::new();
            bound.write_to_stream(&mut address).unwrap();
            let banner_len = numbers.up_to(100);
            let banner = numbers.bytes(banner_len);
            let mut answers = if has_credentials {
                vec![vec![5, 2], vec![1, 0]]
            } else {
                vec![vec![5, 0]]
            };
            answers.push([&[5, 0, 0], &address[..], &banner].concat());
            // Without pipelining, a server does not answer anything before it is asked for it.
            if is_pipelined {
                answers = vec![answers.concat()];
            }

            let mut handler = handler(credentials, command, is_pipelined);
            for answer in answers {
                for piece in numbers.pieces(&answer) {
                    push_server_data(&mut handler, piece).await;
                }
            }
            assert!(handler.connection_established());
            handler.process_pending().await.unwrap();
            assert_eq!(handler.client_outbuf, banner);
            let address = SocketAddr::try_from(&bound).unwrap();
            assert_eq!(handler.get_udp_associate(), (command == Command::UdpAssociate).then_some(address));
        });
    }

    /// A server can answer anything. Then either the connection fails, or the handler waits for more, or it was still an answer.
    #[test]
    fn the_answers_of_a_server_can_be_damaged() {
        for_many_inputs_async(async |numbers| {
            let credentials = numbers.one_in(2).then(|| UserKey::new("user", "password"));
            let command = numbers.pick(&[Command::Connect, Command::UdpAssociate]);
            let login: &[u8] = if credentials.is_some() { &[5, 2, 1, 0] } else { &[5, 0] };
            let mut answers = [login, SUCCESS].concat();
            numbers.damage(&mut answers);
            let mut handler = handler(credentials, command, numbers.one_in(2));
            let mut has_failed = false;
            for piece in numbers.pieces(&answers) {
                let event = IncomingDataEvent {
                    direction: IncomingDirection::FromServer,
                    buffer: piece,
                };
                has_failed = handler.push_data(event).await.is_err();
                if has_failed {
                    break;
                }
            }
            assert!(!(has_failed && handler.connection_established()));
            // Nothing that belongs to the handshake may be taken for data of the destination.
            assert!(handler.connection_established() || handler.client_outbuf.is_empty());
        });
    }

    /// Whatever a client asks for goes to the server in full, in one form that every server can read.
    #[test]
    fn any_request_arrives_at_the_server() {
        for_many_inputs(|numbers| {
            let name_len = 1 + numbers.up_to(254);
            let name = numbers.one_in(2).then(|| "x".repeat(name_len));
            let (user_len, password_len) = (1 + numbers.up_to(254), 1 + numbers.up_to(254));
            let (user, password) = ("u".repeat(user_len), "p".repeat(password_len));
            let dst = SocketAddr::from((<[u8; 16]>::try_from(numbers.bytes(16)).unwrap(), numbers.up_to(65535) as u16));
            let mut handler = SocksProxyImpl::new(
                "127.0.0.1:1080".parse().unwrap(),
                SessionInfo::new("[::1]:12345".parse().unwrap(), dst, IpProtocol::Tcp),
                name.clone(),
                Some(UserKey::new(&user, &password)),
                Version::V5,
                Command::Connect,
                true,
            )
            .unwrap();
            let output = take_output(&mut handler);
            let mut output = &output[..];
            let greeting = handshake::Request::retrieve_from_stream(&mut output).unwrap();
            assert!(greeting.evaluate_method(AuthMethod::UserPass) && greeting.len() == 3);
            let login = password_method::Request::retrieve_from_stream(&mut output).unwrap();
            assert_eq!((login.user_key.username, login.user_key.password), (user, password));
            let request = protocol::Request::retrieve_from_stream(&mut output).unwrap();
            let address = name.map_or(Address::from(dst), |name| Address::DomainAddress(name.into(), dst.port()));
            assert_eq!((request.command, request.address), (Command::Connect, address));
            assert!(output.is_empty());
        });
    }
}
