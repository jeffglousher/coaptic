//! Host UDP and monotonic timer adapters for Coaptic's native async App APIs.
//!
//! The OS readiness reactor uses host allocation. Packet storage stays bounded:
//! the Engine owns its pools and the caller supplies receive scratch.
//! The same transport works with Engine I/O and App request/progress/wait APIs.

use async_io::Async;
use coaptic::{Endpoint, storage::AsyncDatagramIo};
use std::{io, net::UdpSocket};

/// Shared monotonic epoch for App timestamps and absolute async timers.
#[derive(Clone, Copy)]
pub struct Clock(std::time::Instant);

impl Default for Clock {
    fn default() -> Self {
        Self(std::time::Instant::now())
    }
}

impl Clock {
    /// Milliseconds since this epoch; refuse conversion overflow.
    pub fn now_ms(self) -> io::Result<u64> {
        u64::try_from(self.0.elapsed().as_millis()).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}

impl coaptic::platform::AsyncTimer for Clock {
    async fn wait_until(&mut self, deadline_ms: u64) {
        if let Some(deadline) = self
            .0
            .checked_add(std::time::Duration::from_millis(deadline_ms))
        {
            async_io::Timer::at(deadline).await;
        } else {
            core::future::pending::<()>().await;
        }
    }
}

/// Readiness-driven UDP and its receive strategy.
///
/// With caller-supplied scratch ([`Udp::new`]), scratch needs one byte more
/// than the largest Engine RX slot. Received bytes are copied once into that
/// slot; there is no packet queue or growing buffer. Oversized datagrams are
/// consumed with [`io::ErrorKind::InvalidData`] before copying any prefix.
/// On Windows and Linux, `Udp::direct` receives directly into the Engine RX
/// slot using kernel truncation detection without separate scratch.
pub struct Udp<S> {
    socket: Async<UdpSocket>,
    scratch: S,
}

impl<S> Udp<S> {
    /// Bound local endpoint, including a port selected by the OS.
    pub fn local_endpoint(&self) -> io::Result<Endpoint> {
        self.socket.get_ref().local_addr().map(Endpoint::from)
    }

    /// Inspect or configure the adopted socket without transferring ownership.
    ///
    /// Keep it nonblocking and leave receives to this adapter. A blocking receive
    /// would stall the executor; receiving here could consume an App's datagram.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        self.socket.get_ref()
    }

    /// Deregister from the reactor and recover the socket and caller scratch.
    ///
    /// The socket remains nonblocking. To use blocking I/O afterwards, explicitly
    /// call `set_nonblocking(false)` on the returned socket. If deregistration
    /// fails, both the socket and scratch are dropped and the error is returned.
    pub fn into_parts(self) -> io::Result<(UdpSocket, S)> {
        Ok((self.socket.into_inner()?, self.scratch))
    }
}

impl<S: AsMut<[u8]>> Udp<S> {
    /// Take ownership of an existing socket and register it with the host reactor.
    ///
    /// This sets nonblocking mode but never rebinds the socket; its local address
    /// and other socket options are retained. Empty scratch is refused. On error
    /// both arguments are dropped, including the socket. A clone of the socket
    /// shares its OS state: do not change it back to blocking mode or receive
    /// through that clone while this adapter is active.
    pub fn new(socket: UdpSocket, mut scratch: S) -> io::Result<Self> {
        if scratch.as_mut().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            socket: Async::new(socket)?,
            scratch,
        })
    }
}

impl<S> coaptic::storage::DatagramTransport for Udp<S> {
    type Error = io::Error;
}

impl<S: AsMut<[u8]>> AsyncDatagramIo for Udp<S> {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        let required = buf
            .len()
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let scratch = self
            .scratch
            .as_mut()
            .get_mut(..required)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let received = self
            .socket
            .read_with(|socket| socket.recv_from(scratch))
            .await;
        #[cfg(windows)]
        let received = received.map_err(datagram_error);
        let (len, peer) = received?;
        if len > buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf[..len].copy_from_slice(&scratch[..len]);
        Ok((len, Endpoint::from(peer)))
    }

    async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .write_with(|socket| socket.send_to(bytes, std::net::SocketAddr::from(dest)))
            .await
    }
}

#[cfg(windows)]
fn datagram_error(error: io::Error) -> io::Error {
    const WSAEMSGSIZE: i32 = 10040;
    // Winsock consumes datagrams larger than the receive buffer.
    if error.raw_os_error() == Some(WSAEMSGSIZE) {
        return io::ErrorKind::InvalidData.into();
    }
    error
}

/// Receive directly into the caller's datagram slot using kernel truncation detection.
#[cfg(any(windows, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Direct;

#[cfg(any(windows, target_os = "linux"))]
impl Udp<Direct> {
    /// Take ownership of an existing socket and register it without receive scratch.
    ///
    /// This sets nonblocking mode without rebinding the socket, retaining its
    /// local address and socket options. Oversized datagrams are consumed and
    /// return [`io::ErrorKind::InvalidData`]. On that error the destination may
    /// contain a prefix and the caller must discard it. A cancelled pending
    /// receive consumes nothing. On error the socket is dropped.
    pub fn direct(socket: UdpSocket) -> io::Result<Self> {
        Ok(Self {
            socket: Async::new(socket)?,
            scratch: Direct,
        })
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl AsyncDatagramIo for Udp<Direct> {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        #[cfg(windows)]
        {
            let (len, peer) = self
                .socket
                .read_with(|socket| socket.recv_from(buf))
                .await
                .map_err(datagram_error)?;
            Ok((len, Endpoint::from(peer)))
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::net::{RecvFlags, recvfrom};
            let capacity = buf.len();
            self.socket
                .read_with(|socket| {
                    let (_, len, address) =
                        recvfrom(socket, &mut *buf, RecvFlags::TRUNC | RecvFlags::DONTWAIT)?;
                    if len > capacity {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let address = address.ok_or(io::ErrorKind::InvalidData)?;
                    let peer = std::net::SocketAddr::try_from(address).map_err(io::Error::from)?;
                    Ok((len, Endpoint::from(peer)))
                })
                .await
        }
    }

    async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .write_with(|socket| socket.send_to(bytes, std::net::SocketAddr::from(dest)))
            .await
    }
}

#[cfg(test)]
mod app_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use coaptic::storage::{
        DatagramIoError, Engine, EngineBuilder, Memory, MemoryProfile, profiles,
    };
    use core::{future::Future, pin::pin, task::Poll};
    use std::time::Duration;

    type TestEngine = Engine<Memory<profiles::Constrained>>;
    const RX_BYTES: usize = profiles::Constrained::RX_DATAGRAM_BYTES;

    fn engine() -> TestEngine {
        EngineBuilder::new()
            .profile::<profiles::Constrained>()
            .block_wise(false)
            .build(Memory::<profiles::Constrained>::new())
            .unwrap()
    }

    fn socket() -> Udp<[u8; RX_BYTES + 1]> {
        Udp::new(UdpSocket::bind("127.0.0.1:0").unwrap(), [0; RX_BYTES + 1]).unwrap()
    }

    #[test]
    fn adopted_socket_keeps_address_options_and_queued_packet_then_returns_ownership() {
        async_io::block_on(deadline(async {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_ttl(37).unwrap();
            let address = socket.local_addr().unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.send_to(b"before adoption", address).unwrap();
            let mut scratch = [0; 65];
            let scratch_pointer = scratch.as_ptr();
            let mut receiver = Udp::new(socket, &mut scratch[..]).unwrap();
            assert_eq!(receiver.local_endpoint().unwrap(), Endpoint::from(address));
            assert_eq!(receiver.socket().ttl().unwrap(), 37);
            let mut output = [0; 64];
            let (length, source) = receiver.recv(&mut output).await.unwrap();
            assert_eq!(&output[..length], b"before adoption");
            assert_eq!(source, Endpoint::from(sender.local_addr().unwrap()));

            let (socket, scratch) = receiver.into_parts().unwrap();
            assert_eq!(socket.local_addr().unwrap(), address);
            assert_eq!(socket.ttl().unwrap(), 37);
            assert_eq!(scratch.as_ptr(), scratch_pointer);
            assert_eq!(scratch.len(), 65);
            assert_eq!(
                socket.recv_from(&mut output).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            socket
                .send_to(b"returned", sender.local_addr().unwrap())
                .unwrap();
            sender
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let (length, source) = sender.recv_from(&mut output).unwrap();
            assert_eq!(&output[..length], b"returned");
            assert_eq!(source, address);
        }));
    }

    async fn deadline<T>(operation: impl Future<Output = T>) -> T {
        let mut operation = pin!(operation);
        let mut timer = pin!(async_io::Timer::after(Duration::from_secs(5)));
        core::future::poll_fn(|cx| {
            if let Poll::Ready(result) = operation.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            assert!(
                timer.as_mut().poll(cx).is_pending(),
                "UDP readiness deadline"
            );
            Poll::Pending
        })
        .await
    }

    #[test]
    fn real_udp_pending_receive_wakes_and_preserves_engine_ownership() {
        async_io::block_on(deadline(async {
            let mut sender = socket();
            let mut receiver = socket();
            let destination = receiver.local_endpoint().unwrap();
            let source = sender.local_endpoint().unwrap();
            let mut tx_engine = engine();
            let mut rx_engine = engine();
            let tx = tx_engine.acquire_tx().unwrap();
            tx_engine.write_tx(tx, b"async wire", destination).unwrap();
            let rx = {
                let mut receive = pin!(rx_engine.recv_from_async(&mut receiver));
                core::future::poll_fn(|cx| {
                    assert!(receive.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                let mut send = pin!(async {
                    async_io::Timer::after(Duration::from_millis(10)).await;
                    assert_eq!(tx_engine.send_tx_async(&mut sender, tx).await.unwrap(), 10);
                });
                let mut received = None;
                let mut sent = false;
                core::future::poll_fn(|cx| {
                    if received.is_none()
                        && let Poll::Ready(result) = receive.as_mut().poll(cx)
                    {
                        received = Some(result.unwrap());
                    }
                    if !sent && send.as_mut().poll(cx).is_ready() {
                        sent = true;
                    }
                    match (received, sent) {
                        (Some(id), true) => Poll::Ready(id),
                        _ => Poll::Pending,
                    }
                })
                .await
            };
            assert_eq!(rx_engine.rx_endpoint(rx), Some(source));
            assert_eq!(rx_engine.access_rx(rx).unwrap().as_bytes(), b"async wire");
            assert_eq!(tx_engine.tx_occupied(), 1);
            assert_eq!(tx_engine.metrics().tx_ok, 1);
            assert_eq!(rx_engine.metrics().rx_accepted, 1);
            tx_engine.release_tx(tx).unwrap();
            rx_engine.release_rx(rx).unwrap();
        }));
    }

    #[test]
    fn cancelled_receive_and_oversize_refusal_recover_on_same_socket() {
        async_io::block_on(deadline(async {
            let mut sender = socket();
            let mut receiver = socket();
            let destination = receiver.local_endpoint().unwrap();
            let mut engine = engine();
            {
                let mut receive = pin!(engine.recv_from_async(&mut receiver));
                core::future::poll_fn(|cx| {
                    assert!(receive.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(engine.rx_occupied(), 0);
            for size in [RX_BYTES + 1, RX_BYTES + 8] {
                sender
                    .send(destination, &[0; RX_BYTES + 8][..size])
                    .await
                    .unwrap();
                let result = engine.recv_from_async(&mut receiver).await;
                assert!(
                    matches!(&result, Err(DatagramIoError::Io(error))
                        if error.kind() == io::ErrorKind::InvalidData),
                    "{result:?}"
                );
                assert_eq!(engine.rx_occupied(), 0);
            }
            sender.send(destination, &[42; RX_BYTES]).await.unwrap();
            let rx = engine.recv_from_async(&mut receiver).await.unwrap();
            assert_eq!(engine.access_rx(rx).unwrap().as_bytes(), &[42; RX_BYTES]);
            engine.release_rx(rx).unwrap();
            assert_eq!(engine.rx_occupied(), 0);
        }));
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn direct_receive_discards_truncation_and_recovers_after_cancellation() {
        assert_eq!(core::mem::size_of::<Direct>(), 0);
        async_io::block_on(deadline(async {
            for host in ["127.0.0.1:0", "[::1]:0"] {
                let raw = UdpSocket::bind(host).unwrap();
                let address = raw.local_addr().unwrap();
                let mut receiver = Udp::direct(raw).unwrap();
                assert_eq!(receiver.local_endpoint().unwrap(), Endpoint::from(address));
                let sender = UdpSocket::bind(host).unwrap();
                let peer = Endpoint::from(sender.local_addr().unwrap());
                let mut bytes = [0; 4];
                {
                    let mut receive = pin!(receiver.recv(&mut bytes));
                    core::future::poll_fn(|cx| {
                        assert!(receive.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    // Queue a datagram while the receive future is pending, then
                    // cancel before polling again. Dropping must not consume it.
                    sender.send_to(b"kept", address).unwrap();
                }
                assert_eq!(receiver.recv(&mut bytes).await.unwrap(), (4, peer));
                assert_eq!(&bytes, b"kept");
                for payload in [&[0x40, 1, 0, 1, 0xff][..], b"full", b"x", b""] {
                    sender.send_to(payload, address).unwrap();
                }
                assert_eq!(
                    receiver.recv(&mut bytes).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(receiver.recv(&mut bytes).await.unwrap(), (4, peer));
                assert_eq!(&bytes, b"full");
                assert_eq!(
                    receiver.recv(&mut []).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(receiver.recv(&mut []).await.unwrap(), (0, peer));
                receiver.send(peer, b"reply").await.unwrap();
                sender
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut received = [0; 5];
                assert_eq!(sender.recv_from(&mut received).unwrap(), (5, address));
                assert_eq!(&received, b"reply");
                let (recovered, Direct) = receiver.into_parts().unwrap();
                assert_eq!(recovered.local_addr().unwrap(), address);
            }
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_connected_receive_reports_socket_error_and_recovers() {
        async_io::block_on(deadline(async {
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = peer.local_addr().unwrap();
            let mut receiver = Udp::direct(UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
            receiver.socket().connect(address).unwrap();
            let local = receiver.socket().local_addr().unwrap();
            drop(peer);

            let mut bytes = [0; 8];
            receiver.socket().send(b"first").unwrap();
            assert_eq!(
                receiver.recv(&mut bytes).await.unwrap_err().kind(),
                io::ErrorKind::ConnectionRefused
            );
            let peer = UdpSocket::bind(address).unwrap();
            peer.send_to(b"next", local).unwrap();
            assert_eq!(
                receiver.recv(&mut bytes).await.unwrap(),
                (4, address.into())
            );
            assert_eq!(&bytes[..4], b"next");
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_receive_preserves_both_a_queued_packet_and_a_pending_error() {
        async_io::block_on(deadline(async {
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = peer.local_addr().unwrap();
            let mut receiver = Udp::direct(UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
            receiver.socket().connect(address).unwrap();
            let local = receiver.socket().local_addr().unwrap();
            drop(peer);

            receiver.socket().send(b"first").unwrap();
            receiver.socket.readable().await.unwrap();
            let peer = UdpSocket::bind(address).unwrap();
            peer.send_to(b"queued", local).unwrap();
            receiver.socket.readable().await.unwrap();

            let mut bytes = [0; 8];
            let mut packets = 0;
            for _ in 0..2 {
                match receiver.recv(&mut bytes).await {
                    Ok((len, source)) => {
                        assert_eq!(source, Endpoint::from(address));
                        assert_eq!(&bytes[..len], b"queued");
                        packets += 1;
                    }
                    Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused),
                }
            }
            assert_eq!(packets, 1);
        }));
    }
}
