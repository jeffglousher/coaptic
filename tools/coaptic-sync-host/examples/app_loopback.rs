//! One synchronous App client and server on real localhost UDP sockets.

use coaptic::{App, Request, Response, get, resources::SmallDevice};
use coaptic_sync_host::{Clock, Udp, wait_readable};
use std::net::UdpSocket;

fn hello(_: Request<'_>) -> Response<'static> {
    Response::content(b"hello from sync App")
}

#[cfg(any(windows, target_os = "linux"))]
fn make_udp() -> Udp<coaptic_sync_host::Direct> {
    Udp::direct(UdpSocket::bind("127.0.0.1:0").expect("bind localhost"))
        .expect("configure nonblocking UDP")
}

#[cfg(not(any(windows, target_os = "linux")))]
fn make_udp() -> Udp<[u8; 1153]> {
    Udp::new(
        UdpSocket::bind("127.0.0.1:0").expect("bind localhost"),
        [0; 1153],
    )
    .expect("configure nonblocking UDP")
}

fn main() -> std::io::Result<()> {
    let clock = Clock::now();
    let transport = make_udp();
    let endpoint = transport.local_endpoint()?;
    let mut server = App::with_resources(SmallDevice::new())
        .randomness(|bytes| getrandom::fill(bytes).is_ok())
        .allow_unprotected()
        .route("hello", get(hello))
        .bind(transport)
        .expect("bind server App");
    let mut client = App::with_resources(SmallDevice::new())
        .randomness(|bytes| getrandom::fill(bytes).is_ok())
        .allow_unprotected()
        .bind(make_udp())
        .expect("bind client App");

    println!(
        "SmallDevice/Constrained: routes=4 calls=1 deferred=0 security_requests=4 associations=1, unprotected, blockwise=false"
    );
    println!(
        "server={} client={} bytes (sync App + UDP adapter; no async reactor or background threads)",
        core::mem::size_of_val(&server),
        core::mem::size_of_val(&client),
    );

    let now = clock.now_ms()?;
    let call = client
        .get("hello")
        .to(endpoint)
        .send(now)
        .expect("send request");
    let limit = now + 5000;
    loop {
        let now = clock.now_ms()?;
        assert!(now < limit, "loopback deadline");
        server.poll(now).expect("poll server");
        client.poll(now).expect("poll client");
        if let Some(reply) = client.take_response(call) {
            let reply = reply.expect("response");
            assert_eq!(reply.payload(), b"hello from sync App");
            println!("{}", String::from_utf8_lossy(reply.payload()));
            return Ok(());
        }
        let due = match (server.next_poll_at(now), client.next_poll_at(now)) {
            (Some(a), Some(b)) => a.min(b).min(limit),
            (Some(a), None) | (None, Some(a)) => a.min(limit),
            (None, None) => limit,
        };
        wait_readable(
            [server.transport().socket(), client.transport().socket()],
            clock,
            Some(due),
        )?;
    }
}
