# Synchronous host UDP and OS readiness wait for Coaptic

This unpublished adapter pairs Coaptic's synchronous `App::poll` / `DatagramIo`
API with nonblocking host UDP sockets, a monotonic millisecond `Clock`, and safe
OS readiness waiting (`rustix::event::poll` — `WSAPoll` on Windows, `poll(2)` on
Unix). It starts no background threads, creates no async executor or reactor,
and uses `#![forbid(unsafe_code)]`.

Run the complete App client/server example and test suite:

```sh
cargo run --manifest-path tools/coaptic-sync-host/Cargo.toml --example app_loopback
cargo test --manifest-path tools/coaptic-sync-host/Cargo.toml
cargo clippy --manifest-path tools/coaptic-sync-host/Cargo.toml --all-targets -- -D warnings
```

## Bring an existing socket

Create and configure a `std::net::UdpSocket`, then move it into `Udp::new(socket, scratch)`
(portable guarded receive) or `Udp::direct(socket)` (Windows and Linux, zero
receive scratch). Both constructors enable nonblocking mode without rebinding or
altering other socket options:

```rust
use coaptic_sync_host::{Clock, Udp};
use std::net::UdpSocket;

let socket = UdpSocket::bind("127.0.0.1:0")?;
socket.set_ttl(32)?;
let transport = Udp::new(socket, [0; 1153])?;
let clock = Clock::default();
let _endpoint = transport.local_endpoint()?;
// Move `transport` into AppBuilder::bind(transport), then drive:
//   let now = clock.now_ms()?;
//   app.poll(now)?;
//   let due = app.next_poll_at(now);
//   app.transport().wait_until(clock, due)?;
# Ok::<(), std::io::Error>(())
```

- **Portable guarded receive (`Udp::new`):** caller supplies `RX_DATAGRAM_BYTES + 1`
  reusable scratch bytes (e.g., `1153` for `SmallDevice`/`Constrained`, `1473`
  for `Default`). Oversized datagrams are consumed and return `InvalidData`
  without writing any prefix into the Engine RX slot.
- **Direct receive (`Udp::direct`, Windows and Linux):** receives directly into
  the Engine RX slot with zero scratch bytes (`WSAEMSGSIZE` on Windows,
  `MSG_TRUNC | MSG_DONTWAIT` on Linux). Oversized datagrams are consumed and
  return `InvalidData`; the destination buffer may hold a prefix that the caller
  must discard (which `Engine` and `App` already do).
- **Readiness wait (`Udp::wait_until` / `wait_readable`):** sleeps in the OS
  until at least one socket becomes readable or `App::next_poll_at(now)` is
  reached. Re-arms across early Winsock timeouts and large `i32::MAX`-bounded
  deadlines, and returns early on `EINTR` so the caller can re-check its clock
  and shutdown policy.

OS kernel socket buffers remain host-managed outside Coaptic's bounded pools.
The tests exercise real localhost UDP adoption, exact-capacity/oversize recovery
on IPv4 and IPv6, OS readiness deadlines, unprotected and OSCORE `SmallDevice`
App exchanges (single datagram, 2,000-byte classic Block2 and Q-Block1/Q-Block2,
Observe notifications and non-Observe repair Reset isolation). Loopback tests
verify adapter integration, not independent peer qualification or hardware timing.
