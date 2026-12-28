//! Passes data on between a connection in the tunnel and the one to the proxy.
//!
//! What limits a transfer is how much each system call and each packet carries. So both directions move about 64 KB at
//! once if there is so much. What the client sends goes to the proxy from the packets in which it has arrived, and what
//! the proxy sends is read right into packets for the client. So nothing is copied in between, and connections without
//! traffic, which are most of them, need no memory for it.

use crate::traffic_status::traffic_status_update;
use ipstack::IpStackTcpStream;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWrite},
    net::TcpStream,
};

/// How many pieces of the client's data one system call takes at most. Where the kernel does not deliver large packets,
/// each piece is what fits into the MTU, so with 1500 bytes this is more than ipstack hands over at once.
const MAX_PIECES: usize = 64;

/// What the relay needs of the connection in the tunnel.
pub(crate) trait Client: AsyncWrite + Unpin {
    /// Fills `bufs` with the data that has arrived, and returns how many of them. That is 0 at the end of the data, but also after
    /// a reset, which `error` tells.
    fn poll_fill_bufs<'a>(&'a mut self, cx: &mut Context<'_>, bufs: &mut [IoSlice<'a>]) -> Poll<io::Result<usize>>;

    /// Why the connection was broken off, if there is less data than the client wanted to send.
    fn error(&self) -> Option<io::Error>;

    /// Marks the first `len` bytes of this data as passed on.
    fn consume(&mut self, len: usize);

    /// Reads what `server` has sent right into packets, and returns how much that was. That is 0 at the end of its data.
    fn poll_write_from<S: Server>(&mut self, cx: &mut Context<'_>, server: &mut S) -> Poll<io::Result<usize>>;
}

impl Client for IpStackTcpStream {
    fn poll_fill_bufs<'a>(&'a mut self, cx: &mut Context<'_>, bufs: &mut [IoSlice<'a>]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_fill_buf_vectored(cx, bufs)
    }

    fn error(&self) -> Option<io::Error> {
        IpStackTcpStream::error(self)
    }

    fn consume(&mut self, len: usize) {
        AsyncBufRead::consume(Pin::new(self), len);
    }

    fn poll_write_from<S: Server>(&mut self, cx: &mut Context<'_>, server: &mut S) -> Poll<io::Result<usize>> {
        IpStackTcpStream::poll_write_from(Pin::new(self), cx, Pin::new(server))
    }
}

/// What the relay needs of the connection to the proxy.
pub(crate) trait Server: AsyncRead + AsyncWrite + Unpin {
    /// Sends as much of `bufs` as there is room for, and returns how much that was.
    fn poll_send(&mut self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_write_vectored(cx, bufs)
    }
}

impl Server for TcpStream {
    /// If the connection is closed, `poll_write_vectored` raises SIGPIPE, and `poll_write` does not. Programs in Rust
    /// ignore this signal, but it would end one in another language that uses the library. Apple's systems do not have
    /// this flag, but there, mio has turned off the signal for the socket.
    #[cfg(all(unix, not(target_vendor = "apple")))]
    fn poll_send(&mut self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        use nix::sys::socket::{MsgFlags, sendmsg};
        use std::os::fd::AsRawFd;

        let send = || Ok(sendmsg::<()>(self.as_raw_fd(), bufs, &[], MsgFlags::MSG_NOSIGNAL, None)?);
        loop {
            ready!(self.poll_write_ready(cx))?;
            match self.try_io(tokio::io::Interest::WRITABLE, send) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }
}

/// The proxy can also be one that is reached over vsock, where writing never raises SIGPIPE.
#[cfg(all(target_os = "linux", feature = "vsock"))]
impl Server for tokio_util::either::Either<TcpStream, tokio_vsock::VsockStream> {
    fn poll_send(&mut self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        match self {
            Self::Left(tcp) => tcp.poll_send(cx, bufs),
            Self::Right(vsock) => Pin::new(vsock).poll_write_vectored(cx, bufs),
        }
    }
}

/// How far one direction has got.
#[derive(Debug)]
enum Progress {
    /// So many bytes have been passed on.
    Copying(u64),
    /// Nothing more will come, so the receiver gets to know that.
    Closing(u64),
    Done(io::Result<u64>),
}

impl Progress {
    fn is_copying(&self) -> bool {
        matches!(self, Self::Copying(_))
    }

    fn add(&mut self, len: usize) {
        if let Self::Copying(total) = self {
            *total += len as u64;
        }
    }

    /// Goes on from `Copying` after its end or an error. The receiver must not take an error for a normal end, so it does not get one.
    fn finish_copy(&mut self, result: io::Result<()>) {
        if let Self::Copying(total) = *self {
            *self = match result {
                Ok(()) => Self::Closing(total),
                Err(err) => Self::Done(Err(err)),
            };
        }
    }

    /// Goes on from `Closing`. An error while closing changes nothing for the data, so it does not count.
    fn finish_close(&mut self, name: &str, result: io::Result<()>) {
        if let Err(err) = result {
            log::trace!("{name} shutdown error {err}");
        }
        if let Self::Closing(total) = *self {
            *self = Self::Done(Ok(total));
        }
    }

    fn take_result(&mut self) -> Poll<io::Result<u64>> {
        match self {
            Self::Done(result) => Poll::Ready(std::mem::replace(result, Ok(0))),
            _ => Poll::Pending,
        }
    }
}

struct Relay<'a, C, S> {
    client: &'a mut C,
    server: &'a mut S,
    /// From the client to the server.
    upload: Progress,
    download: Progress,
    /// The directions take turns in going first, or a busy one could use up all the time that the task has.
    is_download_first: bool,
}

/// Passes data on in both directions until both have ended, and returns how many bytes that were: first those from
/// the client to the server, then the others.
///
/// If one side has nothing more to send, the other one gets to know that, but can still send. After an error, it is up to the
/// caller to break the connection to the receiver off.
pub(crate) async fn relay<C, S>(client: &mut C, server: &mut S) -> (io::Result<u64>, io::Result<u64>)
where
    C: Client,
    S: Server,
{
    let mut relay = Relay {
        client,
        server,
        upload: Progress::Copying(0),
        download: Progress::Copying(0),
        is_download_first: false,
    };
    std::future::poll_fn(|cx| relay.poll(cx)).await
}

impl<C, S> Relay<'_, C, S>
where
    C: Client,
    S: Server,
{
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<(io::Result<u64>, io::Result<u64>)> {
        if self.is_download_first {
            self.poll_download(cx);
        }
        let was_copying = self.upload.is_copying();
        self.poll_upload(cx);
        // From the end of the upload on, it is up to the download to notice that the client is gone.
        let has_ended = was_copying && !self.upload.is_copying();
        if !self.is_download_first || has_ended {
            self.poll_download(cx);
        }
        self.is_download_first = !self.is_download_first;
        if !matches!((&self.upload, &self.download), (Progress::Done(_), Progress::Done(_))) {
            return Poll::Pending;
        }
        Poll::Ready((ready!(self.upload.take_result()), ready!(self.download.take_result())))
    }

    fn poll_upload(&mut self, cx: &mut Context<'_>) {
        if self.upload.is_copying()
            && let Poll::Ready(result) = self.poll_copy_upload(cx)
        {
            self.upload.finish_copy(result);
        }
        if let Progress::Closing(_) = self.upload
            && let Poll::Ready(result) = Pin::new(&mut *self.server).poll_shutdown(cx)
        {
            self.upload.finish_close("server", result);
        }
    }

    fn poll_download(&mut self, cx: &mut Context<'_>) {
        if self.download.is_copying()
            && let Poll::Ready(result) = self.poll_copy_download(cx)
        {
            // Without the server, nobody takes the rest, and the client may wait for an answer that will never come. But what a client
            // has sent before it was gone still has to arrive. Nothing can follow that, so this direction then ends by itself.
            if result.is_err() && !self.is_client_gone(cx) {
                self.upload.finish_copy(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            self.download.finish_copy(result);
        }
        if let Progress::Closing(_) = self.download
            && let Poll::Ready(result) = Pin::new(&mut *self.client).poll_shutdown(cx)
        {
            self.download.finish_close("client", result);
        }
    }

    fn poll_copy_upload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut bufs = [IoSlice::new(&[]); MAX_PIECES];
            let count = ready!(self.client.poll_fill_bufs(cx, &mut bufs))?;
            if count == 0 {
                return Poll::Ready(self.client.error().map_or(Ok(()), Err));
            }
            let len = ready!(self.server.poll_send(cx, &bufs[..count]))?;
            if len == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.client.consume(len);
            self.upload.add(len);
            traffic_status_update(len, 0);
        }
    }

    /// Whether the connection to the client has ended. A write fails then, even without data. If this happens later, the client wakes
    /// the task.
    fn is_client_gone(&mut self, cx: &mut Context<'_>) -> bool {
        matches!(Pin::new(&mut *self.client).poll_write(cx, &[]), Poll::Ready(Err(_)))
    }

    /// The kernel reports only once that the connection broke. If the upload got that, there is just an end for the download, which looks
    /// normal. `BrokenPipe` means that the server has sent its normal end before.
    fn check_end_of_server(&self) -> io::Result<()> {
        match &self.upload {
            Progress::Done(Err(err)) if err.kind() != io::ErrorKind::BrokenPipe => Err(err.kind().into()),
            _ => Ok(()),
        }
    }

    fn poll_copy_download(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // A client that has nothing more to send may only wait for the rest of the answer. But it can also be gone, and the
            // server may have no reason to send anything or to close the connection.
            if !self.upload.is_copying() && self.is_client_gone(cx) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let len = ready!(self.client.poll_write_from(cx, self.server))?;
            if len == 0 {
                return Poll::Ready(self.check_end_of_server());
            }
            self.download.add(len);
            traffic_status_update(0, len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::Waker,
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};

    const PACKET_LEN: usize = 1460;

    impl Server for DuplexStream {}

    /// Stands in for a connection in the tunnel. Its data arrives in packets.
    struct TestClient {
        stream: DuplexStream,
        packets: VecDeque<Vec<u8>>,
        /// What it has taken and still has to send.
        unsent: Vec<u8>,
        /// The most data that has been passed on at once.
        max_len: usize,
        /// Its end has been read, so a reset changes nothing for its data.
        is_complete: bool,
        reset: Reset,
    }

    /// Ends the connection as if the client had sent an RST.
    #[derive(Clone, Default)]
    struct Reset(Arc<Mutex<(bool, Option<Waker>)>>);

    impl Reset {
        /// `wakes_writer` says that nobody reads any more, who would notice it otherwise.
        fn arrive(&self, wakes_writer: bool) {
            let mut state = self.0.lock().unwrap();
            state.0 = true;
            assert_eq!(state.1.is_some(), wakes_writer);
        }

        fn has_arrived(&self) -> bool {
            self.0.lock().unwrap().0
        }
    }

    /// The connection, and what the client uses to send and receive.
    fn client(capacity: usize) -> (TestClient, DuplexStream) {
        let (stream, other_end) = duplex(capacity);
        let client = TestClient {
            stream,
            packets: VecDeque::new(),
            unsent: Vec::new(),
            max_len: 0,
            is_complete: false,
            reset: Reset::default(),
        };
        (client, other_end)
    }

    impl TestClient {
        fn poll_send_rest(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while !self.unsent.is_empty() {
                let len = ready!(Pin::new(&mut self.stream).poll_write(cx, &self.unsent))?;
                self.unsent.drain(..len);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl Client for TestClient {
        fn poll_fill_bufs<'a>(&'a mut self, cx: &mut Context<'_>, bufs: &mut [IoSlice<'a>]) -> Poll<io::Result<usize>> {
            while self.packets.len() < bufs.len() {
                let mut packet = [0; PACKET_LEN];
                let mut data = ReadBuf::new(&mut packet);
                match Pin::new(&mut self.stream).poll_read(cx, &mut data) {
                    Poll::Ready(result) => result?,
                    Poll::Pending if self.packets.is_empty() && !self.reset.has_arrived() => return Poll::Pending,
                    Poll::Pending => break,
                }
                if data.filled().is_empty() {
                    self.is_complete = true;
                    break;
                }
                self.packets.push_back(data.filled().to_vec());
            }
            let count = self.packets.len().min(bufs.len());
            for (buf, packet) in bufs.iter_mut().zip(&self.packets) {
                *buf = IoSlice::new(packet);
            }
            Poll::Ready(Ok(count))
        }

        fn error(&self) -> Option<io::Error> {
            (self.reset.has_arrived() && !self.is_complete).then(|| io::ErrorKind::ConnectionReset.into())
        }

        fn consume(&mut self, mut len: usize) {
            self.max_len = self.max_len.max(len);
            while len > 0 {
                let packet = &mut self.packets[0];
                if len < packet.len() {
                    packet.drain(..len);
                    return;
                }
                len -= packet.len();
                self.packets.pop_front();
            }
        }

        fn poll_write_from<S: Server>(&mut self, cx: &mut Context<'_>, server: &mut S) -> Poll<io::Result<usize>> {
            if self.reset.has_arrived() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            ready!(self.poll_send_rest(cx))?;
            let mut packets = [0; 44 * PACKET_LEN];
            let mut data = ReadBuf::new(&mut packets);
            ready!(Pin::new(server).poll_read(cx, &mut data))?;
            self.unsent = data.filled().to_vec();
            Poll::Ready(Ok(self.unsent.len()))
        }
    }

    impl AsyncWrite for TestClient {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            assert!(buf.is_empty(), "this would be a copy");
            self.reset.0.lock().unwrap().1 = Some(cx.waker().clone());
            if self.reset.has_arrived() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(0))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.poll_send_rest(cx))?;
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    fn some_data(len: usize, factor: usize) -> Vec<u8> {
        (0..len).map(|i| (i * factor % 251) as u8).collect()
    }

    /// Sends `data`, and returns what comes from the other side until its end.
    async fn exchange(stream: DuplexStream, data: &[u8]) -> Vec<u8> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut received = Vec::new();
        let send = async {
            writer.write_all(data).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let (_, result) = tokio::join!(send, reader.read_to_end(&mut received));
        result.unwrap();
        received
    }

    /// Both directions at the same time, each with more data than fits into all buffers on the way. What a receiver
    /// has no room for goes on where it has stopped.
    #[tokio::test]
    async fn data_arrives_unchanged_in_both_directions() {
        for capacity in [1000, 200_000] {
            let ((mut client, other_client), (mut server, other_server)) = (client(capacity), duplex(capacity));
            let (up, down) = (some_data(700_000, 7), some_data(900_000, 11));
            let (result, received_down, received_up) = tokio::join!(
                relay(&mut client, &mut server),
                exchange(other_client, &up),
                exchange(other_server, &down),
            );
            assert!(received_up == up && received_down == down);
            assert!(matches!(result, (Ok(700_000), Ok(900_000))), "{result:?}");
            assert_eq!(
                client.max_len > PACKET_LEN,
                capacity > PACKET_LEN,
                "several packets have to be passed on at once"
            );
        }
    }

    /// Lets a relay do what it can right now.
    async fn poll_once<F: Future>(mut relay: Pin<&mut F>) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx))).await
    }

    /// Whoever has nothing more to send can still get an answer.
    #[tokio::test]
    async fn one_direction_ends_before_the_other() {
        let ((mut client, mut other_client), (mut server, mut other_server)) = (client(1000), duplex(1000));
        let (result, ()) = tokio::join!(relay(&mut client, &mut server), async {
            let mut received = String::new();
            other_client.write_all(b"question").await.unwrap();
            other_client.shutdown().await.unwrap();
            other_server.read_to_string(&mut received).await.unwrap();
            assert_eq!(received, "question");
            other_server.write_all(b"the answer").await.unwrap();
            other_server.shutdown().await.unwrap();
            received.clear();
            other_client.read_to_string(&mut received).await.unwrap();
            assert_eq!(received, "the answer");
        });
        assert!(matches!(result, (Ok(8), Ok(10))), "{result:?}");
    }

    /// The server may never send anything again, and keep the connection. But without the client, that is no reason to
    /// wait for it.
    #[tokio::test]
    async fn nobody_waits_for_the_server_without_a_client() {
        // The client may only have nothing more to send first. And whatever happened before must not matter, because the
        // directions take turns in going first.
        for (earlier_polls, is_half_closed, polls) in [(0, true, 1), (0, true, 2), (1, true, 1), (0, false, 1), (0, false, 2)] {
            let ((mut client, mut other_client), (mut server, mut other_server)) = (client(1000), duplex(1000));
            let reset = client.reset.clone();
            let mut relay = std::pin::pin!(relay(&mut client, &mut server));
            for _ in 0..earlier_polls {
                assert!(poll_once(relay.as_mut()).await.is_pending());
            }
            if is_half_closed {
                other_client.shutdown().await.unwrap();
            }
            for _ in 0..polls {
                assert!(poll_once(relay.as_mut()).await.is_pending());
            }
            reset.arrive(is_half_closed);
            let Poll::Ready((upload, download)) = poll_once(relay).await else {
                panic!("the relay should end");
            };
            assert_eq!(download.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            // The server only gets a normal end if there was one.
            let mut byte = [0; 1];
            let end = poll_once(std::pin::pin!(other_server.read(&mut byte))).await;
            if is_half_closed {
                assert_eq!(upload.unwrap(), 0);
                assert!(matches!(end, Poll::Ready(Ok(0))), "{end:?}");
            } else {
                assert!(upload.is_err());
                assert!(end.is_pending(), "{end:?}");
            }
        }
    }

    /// Often, the last data of a client and its reset arrive together. The server gets this data first, even if it has no room for
    /// all of it at once. It does not matter which direction goes first.
    #[tokio::test(start_paused = true)]
    async fn what_a_client_has_sent_before_its_reset_arrives() {
        let data = some_data(5000, 7);
        for (earlier_polls, is_complete) in [(0, false), (0, true), (1, false), (1, true)] {
            let ((mut client, mut other_client), (mut server, mut other_server)) = (client(10_000), duplex(1000));
            let reset = client.reset.clone();
            let mut relay = std::pin::pin!(relay(&mut client, &mut server));
            for _ in 0..earlier_polls {
                assert!(poll_once(relay.as_mut()).await.is_pending());
            }
            other_client.write_all(&data).await.unwrap();
            if is_complete {
                other_client.shutdown().await.unwrap();
            }
            reset.arrive(false);
            let mut received = vec![0; data.len()];
            let receive = tokio::time::timeout(Duration::from_secs(1), other_server.read_exact(&mut received));
            let ((upload, download), result) = tokio::join!(relay, receive);
            result.expect("not everything arrives").unwrap();
            assert!(received == data);
            assert_eq!(download.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(upload.is_ok(), is_complete, "{upload:?}");
            let end = poll_once(std::pin::pin!(other_server.read(&mut [0; 1]))).await;
            assert_eq!(end.is_ready(), is_complete, "{end:?}");
        }
    }

    /// The client gets everything that the server has sent before, but no normal end. And if it has nothing to send, that is no
    /// reason to wait for it, because it may wait for the server.
    #[tokio::test(start_paused = true)]
    async fn a_reset_of_the_server_ends_both_directions() {
        /// It sends `data`, and is gone then.
        struct Broken<'a>(&'a [u8]);

        impl Server for Broken<'_> {}

        impl AsyncRead for Broken<'_> {
            fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                if self.0.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                let (now, later) = self.0.split_at(self.0.len().min(buf.remaining()));
                buf.put_slice(now);
                self.0 = later;
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Broken<'_> {
            fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let data = some_data(100_000, 7);
        for is_half_closed in [false, true] {
            let (mut client, mut other_client) = client(200_000);
            other_client.write_all(b"question").await.unwrap();
            if is_half_closed {
                other_client.shutdown().await.unwrap();
            }
            let mut server = Broken(&data);
            // The clock only moves when nothing else can happen any more, so this is no limit for a slow computer.
            let relay = tokio::time::timeout(Duration::from_secs(1), relay(&mut client, &mut server));
            let (upload, download) = relay.await.expect("the relay should end");
            assert_eq!(download.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
            match upload {
                Ok(len) => assert!(is_half_closed && len == 8),
                Err(err) => assert!(!is_half_closed && err.kind() == io::ErrorKind::ConnectionAborted),
            }
            let mut received = vec![0; data.len()];
            other_client.read_exact(&mut received).await.unwrap();
            assert!(received == data);
            let mut byte = [0; 1];
            assert!(poll_once(std::pin::pin!(other_client.read(&mut byte))).await.is_pending());
        }
    }

    /// An error ends one direction. What is on the way in the other one still arrives. If the server has sent its end before, that is
    /// the end of the data. But if the connection broke, there is only an end because nothing can arrive any more.
    #[tokio::test]
    async fn an_error_does_not_end_the_other_direction() {
        /// A connection that only takes `room` more bytes.
        struct Limited {
            stream: DuplexStream,
            room: usize,
            error: io::ErrorKind,
        }

        impl Server for Limited {}

        impl AsyncRead for Limited {
            fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for Limited {
            fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                if self.room == 0 {
                    return Poll::Ready(Err(self.error.into()));
                }
                let len = buf.len().min(self.room);
                self.room -= len;
                Poll::Ready(Ok(len))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
            }
        }

        let data = some_data(100_000, 7);
        for error in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::TimedOut,
            io::ErrorKind::HostUnreachable,
        ] {
            let ((mut client, mut other_client), (stream, mut other_server)) = (client(1000), duplex(1000));
            let mut server = Limited { stream, room: 5, error };
            let send = async {
                other_server.write_all(&data).await.unwrap();
                other_server.shutdown().await.unwrap();
            };
            let receive = async {
                other_client.write_all(b"question").await.unwrap();
                let mut received = vec![0; data.len()];
                other_client.read_exact(&mut received).await.unwrap();
                received
            };
            let ((upload, download), (), received) = tokio::join!(relay(&mut client, &mut server), send, receive);
            assert!(received == data);
            assert_eq!(upload.unwrap_err().kind(), error);
            let mut byte = [0; 1];
            let end = poll_once(std::pin::pin!(other_client.read(&mut byte))).await;
            if error == io::ErrorKind::BrokenPipe {
                assert_eq!(download.unwrap(), 100_000);
                assert!(matches!(end, Poll::Ready(Ok(0))), "{end:?}");
            } else {
                assert_eq!(download.unwrap_err().kind(), error);
                assert!(end.is_pending(), "{end:?}");
            }
        }
    }

    /// The signal would end a program that uses the library, unless it is in Rust, or ignores the signal for another reason.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_closed_connection_is_an_error_but_raises_no_signal() {
        use nix::libc::{SIG_BLOCK, SIGPIPE, pthread_sigmask, sigaddset, sigemptyset, sigset_t, sigtimedwait, timespec};
        use std::ptr::null_mut;

        // This test runs in Rust as well. But while a signal is blocked, it waits for the thread instead of being ignored.
        let mut signals: sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            assert_eq!(sigemptyset(&mut signals), 0);
            assert_eq!(sigaddset(&mut signals, SIGPIPE), 0);
            assert_eq!(pthread_sigmask(SIG_BLOCK, &signals, null_mut()), 0);
        }
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (server, other_server) = tokio::join!(TcpStream::connect(address), listener.accept());
        let mut server = server.unwrap();
        drop(other_server);
        server.shutdown().await.unwrap();

        let (mut client, mut other_client) = client(1000);
        other_client.write_all(b"question").await.unwrap();
        let (upload, download) = relay(&mut client, &mut server).await;
        assert_eq!((upload.unwrap_err().kind(), download.unwrap()), (io::ErrorKind::BrokenPipe, 0));
        let no_time = timespec { tv_sec: 0, tv_nsec: 0 };
        assert_eq!(unsafe { sigtimedwait(&signals, null_mut(), &no_time) }, -1);
    }

    /// Whoever takes nothing without a reason would keep the relay busy for ever.
    #[tokio::test]
    async fn a_write_that_takes_nothing_ends_the_direction() {
        /// A side with room for nothing, that has nothing to send either.
        struct Full;

        impl Server for Full {}

        impl AsyncRead for Full {
            fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Full {
            fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(0))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut client, mut other_client) = client(1000);
        other_client.write_all(b"question").await.unwrap();
        let (upload, download) = relay(&mut client, &mut Full).await;
        assert_eq!(upload.unwrap_err().kind(), io::ErrorKind::WriteZero);
        assert_eq!(download.unwrap_err().kind(), io::ErrorKind::WriteZero);
    }

    /// If both sides send without a pause, both directions go on. The runtime only gives a task a limited time before others
    /// have to go on, and one direction alone could use up all of it.
    #[tokio::test]
    async fn no_direction_has_to_wait_for_the_other() {
        /// A side that always has something to send, and room for everything.
        struct Endless(Arc<AtomicUsize>);

        impl Server for Endless {}

        impl Client for Endless {
            fn poll_fill_bufs<'a>(&'a mut self, cx: &mut Context<'_>, bufs: &mut [IoSlice<'a>]) -> Poll<io::Result<usize>> {
                ready!(std::pin::pin!(tokio::task::coop::consume_budget()).poll(cx));
                bufs[0] = IoSlice::new(&[7; PACKET_LEN]);
                Poll::Ready(Ok(1))
            }

            fn error(&self) -> Option<io::Error> {
                None
            }

            fn consume(&mut self, _len: usize) {}

            fn poll_write_from<S: Server>(&mut self, cx: &mut Context<'_>, server: &mut S) -> Poll<io::Result<usize>> {
                let mut packet = [0; PACKET_LEN];
                let mut data = ReadBuf::new(&mut packet);
                ready!(Pin::new(server).poll_read(cx, &mut data))?;
                self.0.fetch_add(data.filled().len(), Ordering::Relaxed);
                Poll::Ready(Ok(data.filled().len()))
            }
        }

        impl AsyncRead for Endless {
            fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                ready!(std::pin::pin!(tokio::task::coop::consume_budget()).poll(cx));
                buf.put_slice(&[7; PACKET_LEN]);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Endless {
            fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
                self.0.fetch_add(buf.len(), Ordering::Relaxed);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let received = [(); 2].map(|()| Arc::<AtomicUsize>::default());
        let [mut client, mut server] = received.clone().map(Endless);
        let mut relay = std::pin::pin!(relay(&mut client, &mut server));
        for _ in 0..2 {
            assert!(poll_once(relay.as_mut()).await.is_pending());
            // With this, the time starts anew.
            tokio::task::yield_now().await;
        }
        let received = received.map(|len| len.load(Ordering::Relaxed));
        assert!(received.iter().all(|&len| len > 0), "{received:?}");
    }
}
