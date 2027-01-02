//! Synchronous host UDP, monotonic clock and OS readiness wait for Coaptic.
//!
//! Pairs [`coaptic::App::poll`] and [`coaptic::App::next_poll_at`] with
//! nonblocking [`std::net::UdpSocket`] I/O and safe OS readiness waiting
//! (`poll(2)` on Unix, `WSAPoll` on Windows). Starts no background threads,
//! requires no async executor or reactor, and keeps packet storage bounded to
//! the Engine's pools plus optional caller-supplied receive scratch.

#![forbid(unsafe_code)]

use coaptic::Endpoint;
use coaptic::storage::{DatagramIo, DatagramTransport};
use std::{
    io,
    net::UdpSocket,
    time::{Duration, Instant},
};

/// Shared monotonic epoch for synchronous `App::poll` timestamps and deadlines.
#[derive(Clone, Copy, Debug)]
pub struct Clock(Instant);

impl Default for Clock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock {
    /// Capture the current instant as the monotonic epoch.
    #[must_use]
    pub fn now() -> Self {
        Self::default()
    }

    /// Underlying monotonic origin.
    #[must_use]
    pub const fn origin(self) -> Instant {
        self.0
    }

    /// Milliseconds elapsed since this epoch; refuses `u64` overflow.
    pub fn now_ms(self) -> io::Result<u64> {
        u64::try_from(self.0.elapsed().as_millis()).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}

/// Nonblocking host UDP transport for synchronous [`DatagramIo`].
///
/// With caller-supplied scratch ([`Udp::new`]), scratch needs one byte more
/// than the largest Engine RX slot. Received bytes are copied once into that
/// slot; oversized datagrams are consumed with [`io::ErrorKind::InvalidData`]
/// without writing any prefix into the destination.
///
/// On Windows and Linux, [`Udp::direct`] receives directly into the Engine RX
/// slot using kernel truncation detection (`WSAEMSGSIZE` / `MSG_TRUNC`) with no
/// separate scratch buffer.
pub struct Udp<S> {
    socket: UdpSocket,
    scratch: S,
}

impl<S> Udp<S> {
    /// Bound local endpoint, including an OS-assigned port.
    pub fn local_endpoint(&self) -> io::Result<Endpoint> {
        self.socket.local_addr().map(Endpoint::from)
    }

    /// Access the adopted socket for inspection or socket-option updates.
    ///
    /// Keep it nonblocking and leave receives to this adapter so `App::poll`
    /// never blocks timers or loses packets to a cloned handle.
    #[must_use]
    pub const fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Recover ownership of the socket and caller scratch.
    ///
    /// The socket remains nonblocking; call `set_nonblocking(false)` explicitly
    /// if blocking I/O is wanted afterwards.
    #[must_use]
    pub fn into_parts(self) -> (UdpSocket, S) {
        (self.socket, self.scratch)
    }

    /// Wait until this socket becomes readable or `deadline_ms` is reached.
    ///
    /// Returns `Ok(true)` if the socket reported readiness/error or the wait
    /// was interrupted (`EINTR`), or `Ok(false)` when `deadline_ms` elapsed.
    #[cfg(any(unix, windows))]
    pub fn wait_until(&self, clock: Clock, deadline_ms: Option<u64>) -> io::Result<bool> {
        wait_readable([&self.socket], clock, deadline_ms)
    }
}

impl<S: AsMut<[u8]>> Udp<S> {
    /// Adopt an existing socket with reusable caller-owned receive scratch.
    ///
    /// Sets nonblocking mode without rebinding or altering other socket options.
    /// Empty scratch is refused. On error both arguments are dropped.
    pub fn new(socket: UdpSocket, mut scratch: S) -> io::Result<Self> {
        if scratch.as_mut().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        socket.set_nonblocking(true)?;
        Ok(Self { socket, scratch })
    }
}

impl<S> DatagramTransport for Udp<S> {
    type Error = io::Error;
}

impl<S: AsMut<[u8]>> DatagramIo for Udp<S> {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Endpoint)>> {
        let required = buf
            .len()
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let scratch = self
            .scratch
            .as_mut()
            .get_mut(..required)
            .ok_or(io::ErrorKind::InvalidInput)?;
        match self.socket.recv_from(scratch) {
            Ok((n, _)) if n > buf.len() => Err(io::ErrorKind::InvalidData.into()),
            Ok((n, from)) => {
                buf[..n].copy_from_slice(&scratch[..n]);
                Ok(Some((n, Endpoint::from(from))))
            }
            Err(e) if is_idle_io(&e) => Ok(None),
            Err(e) => {
                #[cfg(windows)]
                {
                    Err(datagram_error(e))
                }
                #[cfg(not(windows))]
                {
                    Err(e)
                }
            }
        }
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send_to(bytes, std::net::SocketAddr::from(dest))
    }
}

/// Receive directly into the caller's datagram slot using kernel truncation detection.
#[cfg(any(windows, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Direct;

#[cfg(any(windows, target_os = "linux"))]
impl Udp<Direct> {
    /// Adopt an existing socket without receive scratch.
    ///
    /// Sets nonblocking mode without rebinding or altering other socket options.
    /// Oversized datagrams are consumed (`WSAEMSGSIZE` on Windows, `MSG_TRUNC`
    /// on Linux) and return [`io::ErrorKind::InvalidData`]. On that error the
    /// destination buffer may hold a prefix that the caller must discard
    /// (`Engine::recv_from` releases the RX slot).
    pub fn direct(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            scratch: Direct,
        })
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl DatagramIo for Udp<Direct> {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Endpoint)>> {
        #[cfg(windows)]
        {
            match self.socket.recv_from(buf) {
                Ok((n, from)) => Ok(Some((n, Endpoint::from(from)))),
                Err(e) if is_idle_io(&e) => Ok(None),
                Err(e) => Err(datagram_error(e)),
            }
        }
        #[cfg(target_os = "linux")]
        {
            use rustix::net::{RecvFlags, recvfrom};
            let capacity = buf.len();
            match recvfrom(&self.socket, buf, RecvFlags::TRUNC | RecvFlags::DONTWAIT) {
                Ok((_, len, address)) => {
                    if len > capacity {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let address = address.ok_or(io::ErrorKind::InvalidData)?;
                    let peer = std::net::SocketAddr::try_from(address).map_err(io::Error::from)?;
                    Ok(Some((len, Endpoint::from(peer))))
                }
                Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
                Err(error) => {
                    let io_err = io::Error::from(error);
                    if is_idle_io(&io_err) {
                        Ok(None)
                    } else {
                        Err(io_err)
                    }
                }
            }
        }
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send_to(bytes, std::net::SocketAddr::from(dest))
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

fn is_idle_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(any(unix, windows))]
fn poll_timeout(origin: Instant, due_ms: u64) -> rustix::event::Timespec {
    let remaining = Duration::from_millis(due_ms)
        .saturating_sub(origin.elapsed())
        .min(Duration::from_millis(i32::MAX as u64));
    rustix::event::Timespec {
        tv_sec: remaining.as_secs() as i64,
        tv_nsec: remaining.subsec_nanos() as _,
    }
}

/// Wait until any socket in `sockets` becomes readable or `deadline_ms` arrives.
///
/// `deadline_ms` is an absolute millisecond deadline on `clock` (matching
/// [`coaptic::App::next_poll_at`]). Pass `None` to wait indefinitely for socket
/// activity.
///
/// Returns `Ok(true)` if at least one socket became ready (or reported an OS
/// socket event) or if the wait was interrupted by `EINTR`; returns `Ok(false)`
/// once `deadline_ms` has been reached without socket readiness.
///
/// Passing zero sockets with `deadline_ms = None` returns `InvalidInput` rather
/// than blocking indefinitely with no wake source.
#[cfg(any(unix, windows))]
pub fn wait_readable<const N: usize>(
    sockets: [&UdpSocket; N],
    clock: Clock,
    deadline_ms: Option<u64>,
) -> io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let origin = clock.origin();
    if N == 0 {
        let Some(due) = deadline_ms else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let remaining = Duration::from_millis(due).saturating_sub(origin.elapsed());
        if !remaining.is_zero() {
            std::thread::sleep(remaining);
        }
        return Ok(false);
    }

    let mut fds = sockets.map(|socket| PollFd::new(socket, PollFlags::RDNORM));
    loop {
        let remaining = deadline_ms.map(|due| poll_timeout(origin, due));
        if remaining == Some(Timespec::default()) {
            return Ok(false);
        }
        match poll(&mut fds, remaining.as_ref()) {
            // Winsock can return early before our monotonic deadline, and
            // deadlines beyond i32::MAX ms clamp per call and re-arm here.
            Ok(0) if deadline_ms.is_some() => continue,
            // App owns receive/error handling; EINTR returns so caller re-checks clock.
            Ok(_) | Err(rustix::io::Errno::INTR) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod app_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use coaptic::storage::{DatagramIoError, EngineBuilder, Memory, profiles};

    #[test]
    fn clock_starts_nondecreasing_and_deadlines_are_bounded() {
        let clock = Clock::now();
        let t0 = clock.now_ms().unwrap();
        let t1 = clock.now_ms().unwrap();
        assert!(t1 >= t0);
        assert_eq!(
            poll_timeout(clock.origin(), 0),
            rustix::event::Timespec::default()
        );
        assert_eq!(
            Duration::try_from(poll_timeout(clock.origin(), u64::MAX)).unwrap(),
            Duration::from_millis(i32::MAX as u64),
        );
    }

    #[test]
    fn empty_scratch_is_refused() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            Udp::new(socket, [0u8; 0]).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn adopted_socket_keeps_address_options_and_queued_packet_then_returns_ownership() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_ttl(37).unwrap();
        let address = socket.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"before adoption", address).unwrap();
        let mut scratch = [0; 65];
        let scratch_ptr = scratch.as_ptr();
        let mut receiver = Udp::new(socket, &mut scratch[..]).unwrap();
        assert_eq!(receiver.local_endpoint().unwrap(), Endpoint::from(address));
        assert_eq!(receiver.socket().ttl().unwrap(), 37);
        let clock = Clock::now();
        assert!(receiver.wait_until(clock, Some(2000)).unwrap());
        let mut output = [0; 64];
        let (len, source) = receiver.recv(&mut output).unwrap().unwrap();
        assert_eq!(&output[..len], b"before adoption");
        assert_eq!(source, Endpoint::from(sender.local_addr().unwrap()));
        assert_eq!(receiver.recv(&mut output).unwrap(), None);

        let (socket, scratch) = receiver.into_parts();
        assert_eq!(socket.local_addr().unwrap(), address);
        assert_eq!(socket.ttl().unwrap(), 37);
        assert_eq!(scratch.as_ptr(), scratch_ptr);
        assert_eq!(scratch.len(), 65);
        assert_eq!(
            socket.recv_from(&mut output).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn guarded_udp_exact_capacity_oversize_and_recovery_ipv4_ipv6() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(address).unwrap();
            let socket = UdpSocket::bind(address).unwrap();
            let dest = socket.local_addr().unwrap();
            let mut receiver = Udp::new(socket, [0; 2049]).unwrap();
            let clock = Clock::now();
            for capacity in [0, 64, 1472, 2048] {
                let mut output = vec![0xA5; capacity];
                for extra in [0, 1, 100] {
                    let payload = vec![0x39; capacity + extra];
                    sender.send_to(&payload, dest).unwrap();
                    let due = clock.now_ms().unwrap() + 2000;
                    assert!(receiver.wait_until(clock, Some(due)).unwrap());
                    output.fill(0xA5);
                    let got = receiver.recv(&mut output);
                    if extra == 0 {
                        assert_eq!(
                            got.unwrap(),
                            Some((capacity, Endpoint::from(sender.local_addr().unwrap())))
                        );
                        assert_eq!(output, payload);
                    } else {
                        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::InvalidData);
                        assert!(output.iter().all(|&b| b == 0xA5));
                    }
                    sender.send_to(b"", dest).unwrap();
                    let due = clock.now_ms().unwrap() + 2000;
                    assert!(receiver.wait_until(clock, Some(due)).unwrap());
                    assert_eq!(receiver.recv(&mut output).unwrap().unwrap().0, 0);
                }
            }
            assert_eq!(receiver.recv(&mut [0; 8]).unwrap(), None);
        }
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn direct_udp_exact_capacity_truncation_and_recovery_ipv4_ipv6() {
        assert_eq!(core::mem::size_of::<Direct>(), 0);
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(address).unwrap();
            let socket = UdpSocket::bind(address).unwrap();
            let dest = socket.local_addr().unwrap();
            let mut receiver = Udp::direct(socket).unwrap();
            assert_eq!(receiver.local_endpoint().unwrap(), Endpoint::from(dest));
            let clock = Clock::now();
            for capacity in [0, 64, 1472, 2048] {
                let mut output = vec![0xA5; capacity];
                for extra in [0, 1, 100] {
                    let payload = vec![0x39; capacity + extra];
                    sender.send_to(&payload, dest).unwrap();
                    let due = clock.now_ms().unwrap() + 2000;
                    assert!(receiver.wait_until(clock, Some(due)).unwrap());
                    let got = receiver.recv(&mut output);
                    if extra == 0 {
                        assert_eq!(
                            got.unwrap(),
                            Some((capacity, Endpoint::from(sender.local_addr().unwrap())))
                        );
                        assert_eq!(output, payload);
                    } else {
                        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::InvalidData);
                    }
                    sender.send_to(b"", dest).unwrap();
                    let due = clock.now_ms().unwrap() + 2000;
                    assert!(receiver.wait_until(clock, Some(due)).unwrap());
                    assert_eq!(receiver.recv(&mut output).unwrap().unwrap().0, 0);
                }
            }
            assert_eq!(receiver.recv(&mut [0; 2048]).unwrap(), None);
            let mut engine = EngineBuilder::new()
                .profile::<profiles::Constrained>()
                .block_wise(false)
                .build(Memory::<profiles::Constrained>::new())
                .unwrap();
            sender.send_to(&[0x41; 1400], dest).unwrap();
            let due = clock.now_ms().unwrap() + 2000;
            assert!(receiver.wait_until(clock, Some(due)).unwrap());
            assert!(matches!(
                engine.recv_from(&mut receiver),
                Err(DatagramIoError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
            ));
            assert_eq!(engine.rx_occupied(), 0);
            let (socket, Direct) = receiver.into_parts();
            assert_eq!(socket.local_addr().unwrap(), dest);
        }
    }

    #[test]
    fn wait_readable_respects_deadlines_multi_socket_and_empty_set() {
        let clock = Clock::now();
        assert_eq!(
            wait_readable([], clock, None).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let due = clock.now_ms().unwrap() + 15;
        assert!(!wait_readable([], clock, Some(due)).unwrap());
        assert!(clock.now_ms().unwrap() >= due);

        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();

        // Idle socket sleeps at least until deadline and reports timeout (false).
        let due = clock.now_ms().unwrap() + 20;
        assert!(!wait_readable([&a], clock, Some(due)).unwrap());
        assert!(clock.origin().elapsed() >= Duration::from_millis(due));

        // Past/immediate deadline returns false without blocking.
        assert!(!wait_readable([&a], clock, Some(0)).unwrap());

        // Sending to the second socket wakes a multi-socket wait immediately.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"wake-b", b.local_addr().unwrap()).unwrap();
        let due = clock.now_ms().unwrap() + 2000;
        assert!(wait_readable([&a, &b], clock, Some(due)).unwrap());
        let mut buf = [0; 16];
        let (n, _) = b.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"wake-b");
    }
}
