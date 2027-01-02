use super::{Clock, Udp, wait_readable};
use coaptic::message::{BlockValue, Message, MessageId, Opt, Token, Type, decode};
use coaptic::oscore::{DeriveParams, SecurityContext};
use coaptic::storage::{DatagramIo, MemoryProfile, profiles};
use coaptic::{App, Code, Endpoint, Request, Response, get, resources::SmallDevice};
use std::net::UdpSocket;

const RX_BYTES: usize = profiles::Constrained::RX_DATAGRAM_BYTES;
const BODY: [u8; 2000] = [b'x'; 2000];
const SECRET: [u8; 16] = [0x11; 16];
const SALT: [u8; 8] = [0x22; 8];

fn content(_: Request<'_>) -> Response<'static> {
    Response::content(&BODY).etag(b"v1")
}

fn upload(request: Request<'_>) -> Response<'static> {
    assert_eq!(request.body().unwrap_or(request.payload()), BODY);
    Response::changed()
}

fn observe(_: Request<'_>) -> Response<'static> {
    Response::content(b"initial").observe(0)
}

fn observe_large(_: Request<'_>) -> Response<'static> {
    Response::content(&BODY).etag(b"v1").observe(0)
}

fn guarded_udp() -> Udp<[u8; RX_BYTES + 1]> {
    Udp::new(UdpSocket::bind("127.0.0.1:0").unwrap(), [0; RX_BYTES + 1]).unwrap()
}

#[cfg(any(windows, target_os = "linux"))]
fn direct_udp() -> Udp<super::Direct> {
    Udp::direct(UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap()
}

fn drive_pair<T1, T2>(
    clock: Clock,
    server: &mut App<
        profiles::Constrained,
        T1,
        4,
        true,
        coaptic::app::AppStore<profiles::Constrained, true>,
        0,
        1,
        4,
        1,
    >,
    client: &mut App<
        profiles::Constrained,
        T2,
        4,
        true,
        coaptic::app::AppStore<profiles::Constrained, true>,
        0,
        1,
        4,
        1,
    >,
    server_sock: impl Fn(&T1) -> &UdpSocket,
    client_sock: impl Fn(&T2) -> &UdpSocket,
    mut done: impl FnMut(
        &mut App<
            profiles::Constrained,
            T1,
            4,
            true,
            coaptic::app::AppStore<profiles::Constrained, true>,
            0,
            1,
            4,
            1,
        >,
        &mut App<
            profiles::Constrained,
            T2,
            4,
            true,
            coaptic::app::AppStore<profiles::Constrained, true>,
            0,
            1,
            4,
            1,
        >,
        u64,
    ) -> bool,
) where
    T1: DatagramIo<Error = std::io::Error>,
    T2: DatagramIo<Error = std::io::Error>,
{
    let limit = clock.now_ms().unwrap() + 5000;
    loop {
        let now = clock.now_ms().unwrap();
        assert!(now < limit, "sync App loopback deadline");
        server.poll(now).unwrap();
        client.poll(now).unwrap();
        if done(server, client, now) {
            return;
        }
        let next = match (server.next_poll_at(now), client.next_poll_at(now)) {
            (Some(a), Some(b)) => a.min(b).min(limit),
            (Some(a), None) | (None, Some(a)) => a.min(limit),
            (None, None) => limit,
        };
        wait_readable(
            [
                server_sock(server.transport()),
                client_sock(client.transport()),
            ],
            clock,
            Some(next),
        )
        .unwrap();
    }
}

fn run_unprotected_blockwise<T: DatagramIo<Error = std::io::Error>>(
    make_udp: impl Fn() -> T,
    sock: impl Fn(&T) -> &UdpSocket,
    endpoint_of: impl Fn(&T) -> Endpoint,
) {
    for q in [false, true] {
        let clock = Clock::now();
        let transport = make_udp();
        let endpoint = endpoint_of(&transport);
        let mut server = App::with_resources(SmallDevice::new().block_wise::<true>())
            .deterministic_for_tests()
            .allow_unprotected()
            .route("body", get(content).post(upload))
            .bind(transport)
            .unwrap();
        let mut client = App::with_resources(SmallDevice::new().block_wise::<true>())
            .deterministic_for_tests()
            .allow_unprotected()
            .bind(make_udp())
            .unwrap();

        let now = clock.now_ms().unwrap();
        let req = client.get("body").to(endpoint);
        let req = if q { req.q_block2() } else { req };
        let call = req.send(now).unwrap();
        drive_pair(clock, &mut server, &mut client, &sock, &sock, |_, c, _| {
            if let Some(reply) = c.take_response(call) {
                let reply = reply.unwrap();
                assert_eq!(reply.code(), Code::CONTENT);
                assert_eq!(reply.body().unwrap_or(reply.payload()), BODY);
                return true;
            }
            false
        });

        let now = clock.now_ms().unwrap();
        let req = client.post("body").to(endpoint).payload(&BODY);
        let req = if q {
            req.request_tag(coaptic::storage::BodyTag::new(b"q").unwrap())
                .q_block1()
        } else {
            req
        };
        let call = req.send(now).unwrap();
        drive_pair(clock, &mut server, &mut client, &sock, &sock, |_, c, _| {
            if let Some(reply) = c.take_response(call) {
                assert_eq!(reply.unwrap().code(), Code::CHANGED);
                return true;
            }
            false
        });
    }
}

#[test]
fn guarded_sync_app_classic_and_q_blockwise_over_real_udp() {
    run_unprotected_blockwise(guarded_udp, |u| u.socket(), |u| u.local_endpoint().unwrap());
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn direct_sync_app_classic_and_q_blockwise_over_real_udp() {
    run_unprotected_blockwise(direct_udp, |u| u.socket(), |u| u.local_endpoint().unwrap());
}

#[test]
fn oscore_sync_app_block2_and_observe_over_real_udp() {
    let clock = Clock::now();
    let server_ctx = SecurityContext::derive(DeriveParams {
        master_secret: &SECRET,
        master_salt: &SALT,
        sender_id: b"srv",
        recipient_id: b"cli",
        id_context: &[],
    })
    .unwrap();
    let client_ctx = SecurityContext::derive(DeriveParams {
        master_secret: &SECRET,
        master_salt: &SALT,
        sender_id: b"cli",
        recipient_id: b"srv",
        id_context: &[],
    })
    .unwrap();

    #[cfg(any(windows, target_os = "linux"))]
    let (server_io, client_io) = (direct_udp(), direct_udp());
    #[cfg(not(any(windows, target_os = "linux")))]
    let (server_io, client_io) = (guarded_udp(), guarded_udp());

    let endpoint = server_io.local_endpoint().unwrap();
    let mut server = App::with_resources(SmallDevice::new().block_wise::<true>())
        .deterministic_for_tests()
        .oscore(server_ctx)
        .route("body", get(content))
        .route("obs", get(observe))
        .bind(server_io)
        .unwrap();
    let mut client = App::with_resources(SmallDevice::new().block_wise::<true>())
        .deterministic_for_tests()
        .oscore(client_ctx)
        .bind(client_io)
        .unwrap();

    let mut checkpoints = 0usize;
    // Protected 2,000-byte Block2 download with replay-checkpoint callback.
    let call = client
        .get("body")
        .to(endpoint)
        .send(clock.now_ms().unwrap())
        .unwrap();
    let limit = clock.now_ms().unwrap() + 5000;
    loop {
        let now = clock.now_ms().unwrap();
        assert!(now < limit, "protected sync Block2 deadline");
        server
            .poll_with_oscore_checkpoint(now, |_| {
                checkpoints += 1;
                true
            })
            .unwrap();
        client.poll(now).unwrap();
        if let Some(reply) = client.take_response(call) {
            let reply = reply.unwrap();
            assert_eq!(reply.code(), Code::CONTENT);
            assert_eq!(reply.body().unwrap_or(reply.payload()), BODY);
            break;
        }
        let next = match (server.next_poll_at(now), client.next_poll_at(now)) {
            (Some(a), Some(b)) => a.min(b).min(limit),
            (Some(a), None) | (None, Some(a)) => a.min(limit),
            (None, None) => limit,
        };
        wait_readable(
            [server.transport().socket(), client.transport().socket()],
            clock,
            Some(next),
        )
        .unwrap();
    }
    assert!(
        checkpoints > 0,
        "server must deliver OSCORE replay checkpoints"
    );

    // Protected Observe registration + notification (continuing replay checkpoints).
    let obs_call = client
        .get("obs")
        .observe()
        .to(endpoint)
        .send(clock.now_ms().unwrap())
        .unwrap();
    let mut got_initial = false;
    let mut notified = false;
    let limit = clock.now_ms().unwrap() + 5000;
    loop {
        let now = clock.now_ms().unwrap();
        assert!(now < limit, "protected sync Observe deadline");
        server
            .poll_with_oscore_checkpoint(now, |_| {
                checkpoints += 1;
                true
            })
            .unwrap();
        client.poll(now).unwrap();
        if let Some(reply) = client.take_response(obs_call) {
            let reply = reply.unwrap();
            assert_eq!(reply.code(), Code::CONTENT);
            if !got_initial {
                assert_eq!(reply.payload(), b"initial");
                got_initial = true;
            } else {
                assert_eq!(reply.payload(), b"changed");
                break;
            }
        }
        if got_initial && !notified {
            let count = server
                .notify(now, &["obs"], Response::content(b"changed"))
                .unwrap();
            assert_eq!(count, 1);
            notified = true;
        }
        let next = match (server.next_poll_at(now), client.next_poll_at(now)) {
            (Some(a), Some(b)) => a.min(b).min(limit),
            (Some(a), None) | (None, Some(a)) => a.min(limit),
            (None, None) => limit,
        };
        wait_readable(
            [server.transport().socket(), client.transport().socket()],
            clock,
            Some(next),
        )
        .unwrap();
    }
    assert!(
        checkpoints >= 2,
        "server must continue delivering OSCORE replay checkpoints"
    );
}

#[test]
fn real_udp_non_observe_qblock2_repair_reset_preserves_live_observe() {
    let clock = Clock::now();
    #[cfg(any(windows, target_os = "linux"))]
    let server_io = direct_udp();
    #[cfg(not(any(windows, target_os = "linux")))]
    let server_io = guarded_udp();

    let server_ep = server_io.local_endpoint().unwrap();
    let mut server = App::with_resources(SmallDevice::new().block_wise::<true>())
        .deterministic_for_tests()
        .allow_unprotected()
        .route("obs", get(observe_large))
        .bind(server_io)
        .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();

    let send_wire = |msg: &Message<'_>| {
        let mut wire = [0u8; 256];
        let n = coaptic::message::encode(msg, &mut wire).unwrap();
        client
            .send_to(&wire[..n], std::net::SocketAddr::from(server_ep))
            .unwrap();
    };
    #[cfg(any(windows, target_os = "linux"))]
    type ServerIo = Udp<super::Direct>;
    #[cfg(not(any(windows, target_os = "linux")))]
    type ServerIo = Udp<[u8; RX_BYTES + 1]>;
    type ServerApp = App<
        profiles::Constrained,
        ServerIo,
        4,
        true,
        coaptic::app::AppStore<profiles::Constrained, true>,
        0,
        1,
        4,
        1,
    >;
    let recv_wire = |server: &mut ServerApp| -> Vec<u8> {
        let limit = clock.now_ms().unwrap() + 5000;
        let mut buf = [0u8; 1280];
        loop {
            let now = clock.now_ms().unwrap();
            assert!(now < limit, "real UDP Observe loopback deadline");
            server.poll(now).unwrap();
            match client.recv_from(&mut buf) {
                Ok((n, _)) => return buf[..n].to_vec(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("unexpected recv error: {e}"),
            }
            let due = server.next_poll_at(now).unwrap_or(limit).min(limit);
            wait_readable([server.transport().socket(), &client], clock, Some(due)).unwrap();
        }
    };

    // 1. Register Observe + Q-Block2 (SZX=1 => 32-byte blocks).
    let obs_token = Token::new(b"obs1").unwrap();
    let q0 = BlockValue::new(0, true, 1).unwrap().encode();
    let opts = [
        Opt::observe_register(),
        Opt::uri_path("obs"),
        Opt::q_block2(&q0),
    ];
    send_wire(
        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(100))
            .with_token(obs_token)
            .with_options(&opts),
    );
    // Receive the first MAX_PAYLOADS=10 notification blocks.
    for expected in 0..10u32 {
        let raw = recv_wire(&mut server);
        let msg = decode(&raw).unwrap();
        assert_eq!(msg.token(), obs_token);
        assert!(msg.observe().is_some());
        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), expected);
    }

    // 2. Request a separate non-Observe Q-Block2 repair for block 1 on a fresh token.
    let repair_token = Token::new(b"rep1").unwrap();
    let q1 = BlockValue::new(1, false, 1).unwrap().encode();
    let rep_opts = [Opt::uri_path("obs"), Opt::q_block2(&q1)];
    send_wire(
        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(101))
            .with_token(repair_token)
            .with_options(&rep_opts),
    );
    let raw = recv_wire(&mut server);
    let rep_msg = decode(&raw).unwrap();
    assert_eq!(rep_msg.token(), repair_token);
    assert!(rep_msg.observe().is_none());
    assert_eq!(rep_msg.q_block2().next().unwrap().unwrap().num(), 1);

    // 3. Send an Empty Reset for the non-Observe repair response from the original port.
    send_wire(&Message::new(
        Type::Reset,
        Code::EMPTY,
        rep_msg.message_id(),
    ));
    let now = clock.now_ms().unwrap();
    let due = now + 2000;
    wait_readable([server.transport().socket()], clock, Some(due)).unwrap();
    server.poll(clock.now_ms().unwrap()).unwrap();

    // 4. Trigger next state change after the NON pacing hold and verify delivery.
    let notify_at = clock.now_ms().unwrap() + 4000;
    let sent = server
        .notify(
            notify_at,
            &["obs"],
            Response::content(b"next-state").etag(b"v2"),
        )
        .unwrap();
    assert_eq!(
        sent, 1,
        "Observe registration must survive non-Observe repair Reset"
    );
    let raw = recv_wire(&mut server);
    let next = decode(&raw).unwrap();
    assert_eq!(next.token(), obs_token);
    assert!(next.observe().is_some());
    assert_eq!(next.payload(), b"next-state");
}

#[test]
fn oversized_udp_on_sync_app_recovers_cleanly_for_subsequent_requests() {
    let clock = Clock::now();
    #[cfg(any(windows, target_os = "linux"))]
    let server_io = direct_udp();
    #[cfg(not(any(windows, target_os = "linux")))]
    let server_io = guarded_udp();

    let server_ep = server_io.local_endpoint().unwrap();
    let mut server = App::with_resources(SmallDevice::new())
        .deterministic_for_tests()
        .allow_unprotected()
        .route("ok", get(|_| Response::content(b"healthy")))
        .bind(server_io)
        .unwrap();

    let raw_sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw_sender
        .send_to(
            &[0x41; RX_BYTES + 64],
            std::net::SocketAddr::from(server_ep),
        )
        .unwrap();
    let due = clock.now_ms().unwrap() + 2000;
    assert!(server.transport().wait_until(clock, Some(due)).unwrap());
    let err = server.poll(clock.now_ms().unwrap()).unwrap_err();
    assert!(matches!(
        err,
        coaptic::app::Error::Io(coaptic::storage::DatagramIoError::Io(ref e))
            if e.kind() == std::io::ErrorKind::InvalidData
    ));
    assert_eq!(server.engine_mut().rx_occupied(), 0);
    assert_eq!(server.metrics().rx_error, 1);

    let mut client = App::with_resources(SmallDevice::new())
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(guarded_udp())
        .unwrap();
    let call = client
        .get("ok")
        .to(server_ep)
        .send(clock.now_ms().unwrap())
        .unwrap();
    let limit = clock.now_ms().unwrap() + 5000;
    loop {
        let now = clock.now_ms().unwrap();
        assert!(now < limit, "oversize recovery deadline");
        server.poll(now).unwrap();
        client.poll(now).unwrap();
        if let Some(reply) = client.take_response(call) {
            assert_eq!(reply.unwrap().payload(), b"healthy");
            return;
        }
        let next = match (server.next_poll_at(now), client.next_poll_at(now)) {
            (Some(a), Some(b)) => a.min(b).min(limit),
            (Some(a), None) | (None, Some(a)) => a.min(limit),
            (None, None) => limit,
        };
        wait_readable(
            [server.transport().socket(), client.transport().socket()],
            clock,
            Some(next),
        )
        .unwrap();
    }
}
