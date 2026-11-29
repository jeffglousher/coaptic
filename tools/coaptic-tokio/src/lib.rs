//! Tokio adapters for Coaptic's standard-future async App APIs.
//!
//! The caller owns and drives the Tokio runtime, enabling its I/O and time
//! drivers. This crate creates no runtime, thread, task, or packet queue.
//! Tokio's reactor and executor allocate independently of Coaptic's bounded
//! pools. The portable adapter reuses caller-supplied receive scratch.

use coaptic::{Endpoint, storage::AsyncDatagramIo};
use std::{io, time::Duration};
use tokio::net::UdpSocket;

/// A monotonic epoch shared by App timestamps and absolute Tokio timers.
///
/// Copy this clock for timers belonging to the same App. Poll timers on the
/// caller's runtime with its time driver enabled. Tokio's clock also respects
/// the runtime's paused-time support when that optional feature is used.
#[derive(Clone, Copy)]
pub struct Clock(tokio::time::Instant);

impl Default for Clock {
    fn default() -> Self {
        Self(tokio::time::Instant::now())
    }
}

impl Clock {
    /// Milliseconds since this epoch, refusing integer conversion overflow.
    pub fn now_ms(self) -> io::Result<u64> {
        u64::try_from(self.0.elapsed().as_millis()).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}

impl coaptic::platform::AsyncTimer for Clock {
    async fn wait_until(&mut self, deadline_ms: u64) {
        if let Some(deadline) = self.0.checked_add(Duration::from_millis(deadline_ms)) {
            tokio::time::sleep_until(deadline).await;
        } else {
            // An unrepresentable absolute deadline cannot expire early.
            core::future::pending::<()>().await;
        }
    }
}

/// Caller-owned Tokio UDP socket and its receive strategy.
pub struct Udp<S> {
    socket: UdpSocket,
    scratch: S,
}

impl<S: AsMut<[u8]>> Udp<S> {
    /// Adopt an existing Tokio socket without rebinding or changing options.
    ///
    /// Scratch must hold one byte more than the largest supplied receive buffer.
    /// Accepted bytes are copied once. Oversized datagrams return InvalidData
    /// before copying any prefix. Keep the originating runtime alive and driven.
    /// Empty scratch is refused.
    /// On error both arguments are dropped. Do not receive through another
    /// handle to the same socket while this adapter owns App I/O.
    pub fn new(socket: UdpSocket, mut scratch: S) -> io::Result<Self> {
        if scratch.as_mut().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self { socket, scratch })
    }

    /// Register an existing standard socket with the currently entered runtime.
    ///
    /// This sets nonblocking mode, retaining its address and other options.
    /// The caller must enter a Tokio runtime with I/O enabled; no current runtime
    /// returns an error. As with Tokio's `UdpSocket::from_std`, a runtime without
    /// an I/O driver can panic. Prefer [`Self::new`] when registration is already
    /// owned by the caller. On any error the socket and scratch are dropped.
    pub fn from_std(socket: std::net::UdpSocket, scratch: S) -> io::Result<Self> {
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        socket.set_nonblocking(true)?;
        Self::new(UdpSocket::from_std(socket)?, scratch)
    }
}

impl<S> Udp<S> {
    /// Bound local endpoint, including a port selected by the OS.
    pub fn local_endpoint(&self) -> io::Result<Endpoint> {
        self.socket.local_addr().map(Endpoint::from)
    }

    /// Inspect or configure the adopted socket, leaving receives to the adapter.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Return both owners without rebinding or deregistering the Tokio socket.
    ///
    /// The caller can use Tokio's `into_std` to deregister afterward. That socket
    /// remains nonblocking until the caller explicitly changes its mode.
    #[must_use]
    pub fn into_parts(self) -> (UdpSocket, S) {
        (self.socket, self.scratch)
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
        // Tokio's receive future is cancellation-safe: Pending consumes no
        // datagram. The scratch borrow cannot outlive this future.
        let received = self.socket.recv_from(scratch).await;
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
            .send_to(bytes, std::net::SocketAddr::from(dest))
            .await
    }
}

#[cfg(windows)]
fn datagram_error(error: io::Error) -> io::Error {
    const WSAEMSGSIZE: i32 = 10040;
    if error.raw_os_error() == Some(WSAEMSGSIZE) {
        return io::ErrorKind::InvalidData.into();
    }
    error
}

/// Receive directly into the caller's datagram slot using kernel truncation detection.
#[cfg(any(windows, target_os = "linux"))]
pub struct Direct;

#[cfg(any(windows, target_os = "linux"))]
impl Udp<Direct> {
    /// Adopt a socket without receive scratch. Oversized datagrams are consumed
    /// and return InvalidData. On that error the destination may contain a prefix
    /// and the caller must discard it. A cancelled pending receive consumes nothing.
    pub fn direct(socket: UdpSocket) -> Self {
        Self {
            socket,
            scratch: Direct,
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl AsyncDatagramIo for Udp<Direct> {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        #[cfg(windows)]
        {
            let (n, peer) = self.socket.recv_from(buf).await.map_err(datagram_error)?;
            Ok((n, peer.into()))
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::net::{RecvFlags, recvfrom};
            use tokio::io::Interest;
            let capacity = buf.len();
            loop {
                // A connected UDP error can wake epoll without readable data.
                // Clear only the readiness that led to a WouldBlock result.
                let ready = self
                    .socket
                    .ready(Interest::READABLE | Interest::ERROR)
                    .await?;
                let interest = if ready.is_error() {
                    Interest::ERROR
                } else {
                    Interest::READABLE
                };
                // As in Tokio's recv_from, yield before consuming the packet
                // and charge the task only when the receive makes progress.
                let budget = std::future::poll_fn(tokio::task::coop::poll_proceed).await;
                let result = self.socket.try_io(interest, || {
                    let (_, len, address) = recvfrom(
                        &self.socket,
                        &mut *buf,
                        RecvFlags::TRUNC | RecvFlags::DONTWAIT,
                    )?;
                    if len > capacity {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let address = address.ok_or(io::ErrorKind::InvalidData)?;
                    let peer = std::net::SocketAddr::try_from(address).map_err(io::Error::from)?;
                    Ok((len, peer.into()))
                });
                if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                    budget.made_progress();
                    return result;
                }
            }
        }
    }

    async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .send_to(bytes, std::net::SocketAddr::from(dest))
            .await
    }
}

#[cfg(test)]
mod tests;
