# Coaptic

**Bounded, OSCORE-by-default CoAP in Rust — `no_std`, no heap required, sync and native async, from microcontrollers to cloud hosts.**

**Pre-release:** depend on Git below; APIs may change before 1.0.

| Area | What Coaptic provides |
|---|---|
| **Protocol** | CoAP over UDP (RFC 7252), Observe (RFC 7641), Block1/Block2 (RFC 7959), Q-Block1/Q-Block2 (RFC 9177), Extended Tokens (RFC 8974), `/.well-known/core` discovery |
| **Security** | OSCORE (RFC 8613) required by default; optional EDHOC (RFC 9528) session setup (`edhoc` feature); explicit `.allow_unprotected()` opt-in |
| **Memory** | Startup-bounded pools — fixed arrays (`no_std`) or single-allocation host pools (`alloc` feature) with explicit refusal and recovery |
| **Execution** | Executor-neutral core (`App::poll` sync or `wait_async`/`progress_async` native async) with explicit host/embedded adapters |

## Quick start

Run a protected client and server locally:

```sh
git clone https://github.com/jeffglousher/coaptic.git
cd coaptic
cargo run --locked --example oscore_pair --features std
```

With startup-allocated host pools instead of fixed arrays:

```sh
cargo run --locked --example oscore_pair --features std,alloc -- --alloc
```

## Minimal application

```toml
[dependencies]
coaptic = { git = "https://github.com/jeffglousher/coaptic" }
```

Enable `std` for host sockets and `alloc` for startup-allocated pools. Neither changes security policy.

```rust
use coaptic::{App, Request, Response, get, resources::SmallDevice};

fn temperature(_: Request<'_>) -> Response<'static> {
    Response::content(b"21.5")
}

// Supply your transport, OSCORE context and cryptographic RNG.
let mut app = App::with_resources(SmallDevice::new())
    .oscore(context)
    .route("temperature", get(temperature))
    .bind_with_entropy(io, secure_random)?;

app.poll(now_ms)?; // Drive with one monotonic millisecond clock.
```

Start with `SmallDevice` (or `Device`, `Gateway`, `Service`) and size capacities explicitly. Use `SmallDevice::new().allocated(heap_limit)` for startup heap allocation. See [examples/support/fixed_service.rs](examples/support/fixed_service.rs) for a complete device-independent service.

## Transports and waiting

`App::bind(transport)` attaches a transport you own — it never binds a port or spawns a runtime.

| Mode | Adapter | Receive strategy | Notes |
|---|---|---|---|
| **Sync host** | [tools/coaptic-sync-host](tools/coaptic-sync-host/README.md) or `coaptic::storage::UdpSocketIo` (`std`) | `Udp::new(socket, scratch)` (portable) or `Udp::direct(socket)` (Linux & Windows, zero scratch) | Zero-thread sync `App::poll` + safe OS `wait_readable` (`WSAPoll` / `poll(2)`) until socket activity or `App::next_poll_at(now_ms)` |
| **Tokio** | [tools/coaptic-tokio](tools/coaptic-tokio/README.md) | `Udp::new(socket, scratch)`, `Udp::from_std`, or `Udp::direct(socket)` (Linux & Windows) | Uses the caller's I/O + time runtime; preferred for Tokio apps |
| **Standalone async** | [tools/coaptic-async-host](tools/coaptic-async-host/README.md) | `Udp::new(socket, scratch)` or `Udp::direct(socket)` (Linux & Windows) | Uses `async-io`; drive `wait_async` + `progress_async` with its `Clock` |
| **Embedded / custom** | [tools/coaptic-embassy](tools/coaptic-embassy/README.md) or custom `DatagramIo` / `AsyncDatagramIo` | Platform-owned | Physical board/radio integration stays in firmware |

Direct adapters detect oversized datagrams in the kernel (`MSG_TRUNC` on Linux, `WSAEMSGSIZE` on Windows) with no scratch buffer; `Engine` and `App` discard any partial prefix on `InvalidData`. Guarded `::new(socket, scratch)` adapters need `RX_DATAGRAM_BYTES + 1` scratch bytes and leave the destination untouched on oversize.

Inspect an attached transport with `app.transport()` / `app.transport_mut()`. Host adapters expose `socket()` and `into_parts()`. See [architecture/ASYNC-RUNTIMES.md](architecture/ASYNC-RUNTIMES.md) for runtime policy and status.

## Commissioning and security

Provision devices with the interactive Rust commissioning tool (YubiKey PIV or explicit touchless dev credentials):

```sh
cargo run --manifest-path tools/coaptic-enroll/Cargo.toml
```

See [tools/coaptic-enroll/README.md](tools/coaptic-enroll/README.md) for hardware setup and [SECURITY.md](SECURITY.md) for key persistence, replay checkpoints and recovery. Use `.allow_unprotected()` only when explicitly opting out of OSCORE; authentication failure never falls back to unprotected operation.

## Where to go next

- **API & examples:** [examples/](examples) and `cargo doc --all-features --open` (try `cargo run --example application_options`)
- **Current status & priorities:** [PLAN.md](PLAN.md)
- **Contributing & checks:** [DEVELOPMENT.md](DEVELOPMENT.md) and [AGENTS.md](AGENTS.md)
- **Protocol scope:** [architecture/IETF-RFC-PLAN.md](architecture/IETF-RFC-PLAN.md)
- **Independent benchmarks, peers & ESP32-S3/Linux fixtures:** [coaptic-validation](https://github.com/jeffglousher/coaptic-validation)

**Out of scope:** DTLS, TCP/TLS/WebSockets, proxies, Resource Directory, multicast and ACE.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Vendored EDHOC code: [BSD-3-Clause](src/provisioning/lakers/LICENSE-BSD).
