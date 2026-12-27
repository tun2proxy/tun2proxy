//! A UDP socket that handles several datagrams with one system call, if the system can do that.
//!
//! Most of what a datagram costs is its way through the network stack of the kernel. Linux lets datagrams of the same
//! size go this way together, both when they are sent (since version 4.18) and received (5.0).

use crate::buffer::Buffer;
use std::{
    io,
    net::SocketAddr,
    task::{Context, Poll, ready},
};
use tokio::net::UdpSocket;
use tokio_util::bytes::Bytes;

/// How many datagrams one system call sends at most. Linux does not take more.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_DATAGRAMS: usize = 64;

/// How many bytes these can have together, as if they were one datagram.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_LEN: usize = 65_507;

/// Exchanges datagrams with one other socket.
#[derive(Debug)]
pub(crate) struct BatchSocket {
    socket: UdpSocket,
    /// The largest datagrams that can be sent together. Those that do not fit into the MTU of the way have to be cut into
    /// several packets, and the kernel only does that for single ones.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    max_joined_len: usize,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    control: Vec<u8>,
    /// For a datagram together with its header.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    joined: Vec<u8>,
}

/// One or several datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Received {
    /// Of all together.
    pub(crate) len: usize,
    /// Of each of them, except for the last one, which can be smaller.
    datagram_len: usize,
}

impl Received {
    /// The datagrams that are in `buffer`.
    pub(crate) fn datagrams<'a>(&self, buffer: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let empty = (self.len == 0).then_some(&buffer[..0]);
        buffer[..self.len].chunks(self.datagram_len.max(1)).chain(empty)
    }
}

impl BatchSocket {
    /// Connects `socket` to `peer`, so that it only gets datagrams from there. Without `can_join`, it handles them one by
    /// one, as it does on other systems than Linux and Android anyway.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), expect(unused_variables))]
    pub(crate) fn connect(socket: std::net::UdpSocket, peer: SocketAddr, can_join: bool) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        socket.connect(peer)?;
        discard_all(&socket)?;
        let socket = UdpSocket::from_std(socket)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if can_join && let Err(err) = nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::UdpGroSegment, &true) {
            log::trace!("this system does not receive several datagrams at once: {err}");
        }
        Ok(Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            max_joined_len: if can_join && can_send_joined(&socket) { usize::MAX } else { 0 },
            #[cfg(any(target_os = "linux", target_os = "android"))]
            control: nix::cmsg_space!(i32),
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            joined: Vec::new(),
            socket,
        })
    }
}

/// Before the socket was connected, everybody could send something to it, and that is still there. The peer cannot have
/// sent anything of use yet, because it has not got anything.
fn discard_all(socket: &std::net::UdpSocket) -> io::Result<()> {
    let mut buffer = Buffer::new();
    loop {
        match socket.recv(&mut buffer) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) if err.kind() != io::ErrorKind::Interrupted => return Err(err),
            _ => {}
        }
    }
}

/// An older kernel would take what is meant to be several datagrams for a single one.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn can_send_joined(socket: &UdpSocket) -> bool {
    static CAN_SEND_JOINED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAN_SEND_JOINED.get_or_init(|| nix::sys::socket::getsockopt(socket, nix::sys::socket::sockopt::UdpGsoSegment).is_ok())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl BatchSocket {
    /// Sends the first of `datagrams`, and as many of those after it as can go together with it. Each gets `header` in
    /// front. Returns how many that were. After an error, none of them was sent.
    pub(crate) fn poll_send(&mut self, cx: &mut Context<'_>, header: &[u8], datagrams: &[Bytes]) -> Poll<io::Result<usize>> {
        use nix::errno::Errno;
        let errno = |err: &io::Error| err.raw_os_error().map(Errno::from_raw);
        loop {
            ready!(self.socket.poll_send_ready(cx))?;
            let count = self.count_joined(header, datagrams);
            let mut has_failed = false;
            let result = self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                let send = || send(&self.socket, header, &datagrams[..count]);
                let mut result = send();
                if let Err(err) = &result
                    && err.kind() != io::ErrorKind::WouldBlock
                {
                    has_failed = true;
                    // This can also be what the network has reported for an earlier datagram. Then it only comes once.
                    if errno(err) == Some(Errno::EMSGSIZE) {
                        result = send();
                    }
                }
                result
            });
            if has_failed {
                self.register_again(cx)?;
            }
            let Err(err) = result else {
                return Poll::Ready(Ok(count));
            };
            match errno(&err) {
                // They are too large to be joined, or the network device cannot do it. One by one, the kernel takes them.
                Some(Errno::EINVAL | Errno::EMSGSIZE | Errno::EIO) if count > 1 => {
                    log::debug!("{count} datagrams with {} bytes cannot be sent at once: {err}", datagrams[0].len());
                    self.max_joined_len = header.len() + datagrams[0].len() - 1;
                }
                _ if err.kind() == io::ErrorKind::WouldBlock => {}
                _ => return Poll::Ready(Err(err)),
            }
        }
    }

    /// If the network has reported an error, tokio takes the socket for closed. From then on, it would always say that
    /// there is room for a datagram, and whoever waits for that would keep a CPU busy. Only a new registration makes it
    /// forget that.
    fn register_again(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        use std::os::fd::AsFd;
        let socket = self.socket.as_fd().try_clone_to_owned()?;
        self.socket = UdpSocket::from_std(socket.into())?;
        // Whoever waits for the old registration, for example the other direction, has to wait for this one.
        cx.waker().wake_by_ref();
        Ok(())
    }

    /// How many datagrams can go together: all but the last one need to have the same size.
    fn count_joined(&self, header: &[u8], datagrams: &[Bytes]) -> usize {
        let len = header.len() + datagrams[0].len();
        if len > self.max_joined_len || len == 0 {
            return 1;
        }
        let same = datagrams.iter().take_while(|datagram| header.len() + datagram.len() == len);
        let max_count = MAX_DATAGRAMS.min(MAX_LEN / len).max(1);
        let count = same.take(max_count).count();
        match datagrams.get(count) {
            Some(last) if count < max_count && last.len() < datagrams[0].len() && header.len() + last.len() > 0 => count + 1,
            _ => count,
        }
    }

    /// Receives one datagram, or several if they have come from the network together.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>, buffer: &mut Buffer) -> Poll<io::Result<Received>> {
        loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            let receive = || receive(&self.socket, &mut self.control, buffer);
            match self.socket.try_io(tokio::io::Interest::READABLE, receive) {
                Ok(received) => return Poll::Ready(Ok(received)),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => {
                    self.register_again(cx)?;
                    return Poll::Ready(Err(err));
                }
            }
        }
    }
}

/// Sends datagrams of the same size, each with `header` in front. The last one can be smaller.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send(socket: &UdpSocket, header: &[u8], datagrams: &[Bytes]) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    use std::{io::IoSlice, os::fd::AsRawFd};

    let mut bufs = [[IoSlice::new(header); 2]; MAX_DATAGRAMS];
    for ([_, buf], datagram) in bufs.iter_mut().zip(datagrams) {
        *buf = IoSlice::new(datagram);
    }
    let bufs = bufs[..datagrams.len()].as_flattened();
    let datagram_len = u16::try_from(header.len() + datagrams[0].len()).map_err(|_| io::Error::from(nix::errno::Errno::EMSGSIZE))?;
    let control = [ControlMessage::UdpGsoSegments(&datagram_len)];
    let control = if datagrams.len() > 1 { &control[..] } else { &[] };
    sendmsg::<()>(socket.as_raw_fd(), bufs, control, MsgFlags::empty(), None)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn receive(socket: &UdpSocket, control: &mut [u8], buffer: &mut Buffer) -> io::Result<Received> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    use std::{io::IoSliceMut, os::fd::AsRawFd};

    let mut bufs = [IoSliceMut::new(buffer)];
    let message = recvmsg::<()>(socket.as_raw_fd(), &mut bufs, Some(control), MsgFlags::empty())?;
    let datagram_len = message.cmsgs()?.find_map(|control| match control {
        ControlMessageOwned::UdpGroSegments(len) => usize::try_from(len).ok(),
        _ => None,
    });
    Ok(Received {
        len: message.bytes,
        datagram_len: datagram_len.unwrap_or(message.bytes),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl BatchSocket {
    /// Sends the first of `datagrams` with `header` in front, and returns 1.
    pub(crate) fn poll_send(&mut self, cx: &mut Context<'_>, header: &[u8], datagrams: &[Bytes]) -> Poll<io::Result<usize>> {
        let datagram = if header.is_empty() {
            &datagrams[0]
        } else {
            self.joined.clear();
            self.joined.extend_from_slice(header);
            self.joined.extend_from_slice(&datagrams[0]);
            &self.joined[..]
        };
        ready!(self.socket.poll_send(cx, datagram))?;
        Poll::Ready(Ok(1))
    }

    /// Receives one datagram.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>, buffer: &mut Buffer) -> Poll<io::Result<Received>> {
        let mut data = tokio::io::ReadBuf::new(buffer);
        ready!(self.socket.poll_recv(cx, &mut data))?;
        let len = data.filled().len();
        Poll::Ready(Ok(Received { len, datagram_len: len }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two connected sockets. The first one is what is tested.
    async fn sockets() -> (BatchSocket, UdpSocket) {
        sockets_at(std::net::Ipv4Addr::LOCALHOST.into()).await
    }

    async fn sockets_at(address: std::net::IpAddr) -> (BatchSocket, UdpSocket) {
        let (socket, other) = (
            std::net::UdpSocket::bind((address, 0)).unwrap(),
            UdpSocket::bind((address, 0)).await.unwrap(),
        );
        other.connect(socket.local_addr().unwrap()).await.unwrap();
        let peer = other.local_addr().unwrap();
        (BatchSocket::connect(socket, peer, true).unwrap(), other)
    }

    fn datagrams(lens: impl IntoIterator<Item = usize>) -> Vec<Bytes> {
        lens.into_iter().enumerate().map(|(n, len)| vec![n as u8; len].into()).collect()
    }

    /// Sends all, and returns how many went together each time.
    async fn send_all(socket: &mut BatchSocket, header: &[u8], datagrams: &[Bytes]) -> Vec<usize> {
        let (mut counts, mut sent) = (Vec::new(), 0);
        while sent < datagrams.len() {
            let count = std::future::poll_fn(|cx| socket.poll_send(cx, header, &datagrams[sent..]))
                .await
                .unwrap();
            counts.push(count);
            sent += count;
        }
        counts
    }

    async fn receive_all(socket: &UdpSocket, count: usize) -> Vec<Vec<u8>> {
        let mut received = Vec::new();
        let mut buffer = vec![0; 65536];
        for _ in 0..count {
            let len = socket.recv(&mut buffer).await.unwrap();
            received.push(buffer[..len].to_vec());
        }
        received
    }

    /// Whatever goes together, the other side gets each datagram as it was, with the header, and in the same order.
    #[tokio::test]
    async fn every_datagram_arrives_on_its_own() {
        for header in [&b""[..], b"header"] {
            // Runs of the same size with and without a smaller end, a larger one, and empty ones.
            let lens = [100, 100, 100, 50, 100, 200, 200, 7, 0, 0, 5, 1000, 0, 300, 300];
            let datagrams = datagrams(lens);
            let (mut socket, other) = sockets().await;
            let counts = send_all(&mut socket, header, &datagrams).await;
            let expected: Vec<_> = datagrams.iter().map(|datagram| [header, &datagram[..]].concat()).collect();
            assert_eq!(receive_all(&other, datagrams.len()).await, expected);
            if cfg!(any(target_os = "linux", target_os = "android")) {
                // Without a header, there is nothing that could show where an empty one is.
                let with_header: [usize; 7] = [4, 1, 3, 2, 1, 2, 2];
                let without: [usize; 9] = [4, 1, 3, 1, 1, 1, 1, 1, 2];
                assert_eq!(counts, if header.is_empty() { &without[..] } else { &with_header });
            }
        }
    }

    /// The kernel limits both the number and the size of what goes together.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn many_datagrams_go_together_as_far_as_the_kernel_allows() {
        for (len, count, counts) in [(10, 100, vec![64, 36]), (1400, 50, vec![46, 4]), (30_000, 3, vec![2, 1])] {
            let datagrams = datagrams(std::iter::repeat_n(len, count));
            let (mut socket, other) = sockets().await;
            let (sent, received) = tokio::join!(send_all(&mut socket, b"0123456789", &datagrams), receive_all(&other, count));
            assert_eq!(sent, counts);
            assert!(
                received
                    .iter()
                    .zip(&datagrams)
                    .all(|(received, datagram)| received[10..] == datagram[..])
            );
        }
    }

    /// The kernel cuts a datagram that does not fit into the MTU of the way, but not one of several.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn datagrams_go_alone_if_the_kernel_does_not_take_several() {
        use nix::libc::{IPPROTO_IPV6, IPV6_MTU, c_int, setsockopt, socklen_t};
        use std::os::fd::AsRawFd;

        let (mut socket, other) = sockets_at(std::net::Ipv6Addr::LOCALHOST.into()).await;
        let (mtu, fd): (c_int, _) = (1280, socket.socket.as_raw_fd());
        let len = std::mem::size_of_val(&mtu) as socklen_t;
        // SAFETY: the option is an integer, which lives longer than the call.
        let result = unsafe { setsockopt(fd, IPPROTO_IPV6, IPV6_MTU, (&raw const mtu).cast(), len) };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());

        let datagrams = datagrams([1300, 1300, 1300, 1000, 1000, 1000]);
        assert_eq!(send_all(&mut socket, b"12345", &datagrams).await, [1, 1, 1, 3]);
        let received = receive_all(&other, 6).await;
        assert!(
            received
                .iter()
                .zip(&datagrams)
                .all(|(received, datagram)| received[5..] == datagram[..])
        );
    }

    /// Several datagrams that arrive together are told apart again, and so are empty ones.
    #[tokio::test]
    async fn datagrams_are_received_together() {
        let (mut socket, other) = sockets().await;
        let mut sender = BatchSocket::connect(other.into_std().unwrap(), socket.socket.local_addr().unwrap(), true).unwrap();
        let datagrams = datagrams([100, 100, 100, 50, 0, 1]);
        send_all(&mut sender, b"", &datagrams).await;
        let (mut received, mut calls) = (Vec::new(), 0);
        while received.len() < datagrams.len() {
            let mut buffer = Buffer::new();
            let result = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await.unwrap();
            received.extend(result.datagrams(&buffer).map(|datagram| datagram.to_vec()));
            calls += 1;
        }
        assert_eq!(received, datagrams);
        assert_eq!(
            calls,
            if cfg!(any(target_os = "linux", target_os = "android")) {
                3
            } else {
                6
            }
        );
    }

    /// If nobody wants them to go together, the socket sends each one alone, and the kernel takes apart what arrives.
    #[tokio::test]
    async fn datagrams_go_alone_without_offloads() {
        let bind = || std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (socket, other) = (bind(), bind());
        let (address, peer) = (socket.local_addr().unwrap(), other.local_addr().unwrap());
        let mut socket = BatchSocket::connect(socket, peer, false).unwrap();
        let mut other = BatchSocket::connect(other, address, true).unwrap();
        let datagrams = datagrams([100, 100, 50]);
        assert_eq!(send_all(&mut socket, b"", &datagrams).await, [1, 1, 1]);
        assert_eq!(receive_all(&other.socket, 3).await, datagrams);
        send_all(&mut other, b"", &datagrams).await;
        for datagram in &datagrams {
            let mut buffer = Buffer::new();
            let received = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await.unwrap();
            assert_eq!(received.datagrams(&buffer).collect::<Vec<_>>(), [&datagram[..]]);
        }
    }

    /// Until the socket is connected, everybody can send something to it. With `--unshare`, that is a long time.
    #[tokio::test]
    async fn only_the_peer_is_heard() {
        let bind = || std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (socket, peer, stranger) = (bind(), bind(), bind());
        let address = socket.local_addr().unwrap();
        for len in [3, 0, 2000] {
            stranger.send_to(&vec![1; len], address).unwrap();
        }
        let mut socket = BatchSocket::connect(socket, peer.local_addr().unwrap(), true).unwrap();
        stranger.send_to(b"once more", address).unwrap();
        peer.send_to(b"answer", address).unwrap();
        let mut buffer = Buffer::new();
        let received = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await.unwrap();
        assert_eq!(buffer[..received.len], *b"answer");
    }

    /// If there is nobody at the other end, the system reports it with the next call. After that, the socket is as good
    /// as before, also for tokio.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn errors_are_reported_once() {
        use tokio::io::Interest;
        for is_sending in [true, false] {
            let (mut socket, other) = sockets().await;
            let (address, peer) = (socket.socket.local_addr().unwrap(), other.local_addr().unwrap());
            drop(other);
            let datagrams = datagrams([1, 1]);
            let is_closed = async |socket: &BatchSocket| socket.socket.ready(Interest::WRITABLE).await.unwrap().is_write_closed();
            assert_eq!(send_all(&mut socket, b"", &datagrams).await, [2]);
            while !is_closed(&socket).await {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }

            // Only a datagram wakes somebody who wants to receive one, but the error comes first.
            let other = UdpSocket::bind(peer).await.unwrap();
            other.send_to(b"answer", address).await.unwrap();
            let mut buffer = Buffer::new();
            let error = if is_sending {
                std::future::poll_fn(|cx| socket.poll_send(cx, b"", &datagrams)).await.unwrap_err()
            } else {
                std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await.unwrap_err()
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            assert!(!is_closed(&socket).await);
            let received = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await.unwrap();
            assert_eq!(buffer[..received.len], *b"answer");
            assert_eq!(send_all(&mut socket, b"", &datagrams).await, [2]);
            assert_eq!(receive_all(&other, 2).await, datagrams);
        }
    }
}
