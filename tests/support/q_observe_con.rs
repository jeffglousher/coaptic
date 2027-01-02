use super::*;
use core::{
    future::Future,
    task::{Context, Poll, Waker},
};

fn register(protected: bool) -> (Server, Peer) {
    let (mut s, p) = register_with(protected, response(b"initial").etag(b"v0"));
    assert!(s.transport_mut().take().is_some());
    assert!(s.transport_mut().take().is_none());
    (s, p)
}

fn register_with(protected: bool, value: Response<'static>) -> (Server, Peer) {
    let mut s = fixed();
    let mut p = Peer::new(&mut s, protected);
    let q = BlockValue::new(0, true, 1).unwrap().encode();
    let opts = [
        Opt::observe_register(),
        Opt::uri_path("obs"),
        Opt::q_block2(&q),
    ];
    s.transport_mut().incoming = Some(
        p.encode(
            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(700))
                .with_token(key().token())
                .with_options(&opts),
        ),
    );
    s.poll_with(0, |_, _| value).unwrap();
    (s, p)
}

fn chunk(s: &mut Server, p: &Peer, num: u32, terminal: bool) -> (MessageId, Option<u32>) {
    let wire = s.transport_mut().take().expect("next CON chunk");
    let opened = p.open(wire);
    let packet = decode(&opened.bytes[..opened.len]).unwrap();
    assert_eq!(packet.ty(), Type::Confirmable);
    assert_eq!(
        packet.code(),
        if terminal {
            Code::INTERNAL_SERVER_ERROR
        } else {
            Code::CONTENT
        }
    );
    let q = packet.q_block2().next().unwrap().unwrap();
    assert_eq!((q.num(), q.szx(), q.more()), (num, 1, num < 21));
    let start = num as usize * 32;
    assert_eq!(
        packet.payload(),
        &LARGE[start..(start + 32).min(LARGE.len())]
    );
    assert_eq!(packet.etag().next(), Some(b"v1".as_slice()));
    assert_eq!(packet.observe().is_none(), terminal);
    assert!(
        s.transport_mut().take().is_none(),
        "NSTART allows one chunk only"
    );
    (packet.message_id(), packet.observe().map(Result::unwrap))
}

#[test]
fn con_q_observe_crosses_windows_exact_acks_terminal_and_next_epoch() {
    for protected in [false, cfg!(feature = "oscore")] {
        for terminal in [false, true] {
            let (mut s, p) = register(protected);
            let value = if terminal {
                Response::new(Code::INTERNAL_SERVER_ERROR)
                    .payload_borrowed(&LARGE)
                    .etag(b"v1")
            } else {
                large()
            };
            assert_eq!(s.notify_confirmable(5000, &["obs"], value).unwrap(), 1);
            assert_eq!(s.engine_mut().lookup_observe(key()).is_none(), terminal);
            let (mut mid, epoch) = chunk(&mut s, &p, 0, terminal);
            let first = mid;
            s.transport_mut().incoming =
                Some(control(mid.wrapping_add(1000), Type::Acknowledgement));
            s.poll(5001).unwrap();
            assert!(s.transport_mut().take().is_none());
            let mut foreign = control(mid, Type::Acknowledgement);
            foreign.peer = Endpoint::v4([192, 0, 2, 99], 5683);
            s.transport_mut().incoming = Some(foreign);
            s.poll(5002).unwrap();
            assert!(s.transport_mut().take().is_none());
            for num in 1..22 {
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(5010 + u64::from(num)).unwrap();
                let (next, sequence) = chunk(&mut s, &p, num, terminal);
                assert_ne!(next, mid);
                assert_eq!(sequence, epoch);
                mid = next;
                if num == 1 {
                    s.transport_mut().incoming = Some(control(first, Type::Acknowledgement));
                    s.poll(5012).unwrap();
                    assert!(
                        s.transport_mut().take().is_none(),
                        "stale ACK cannot skip a chunk"
                    );
                }
            }
            s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
            s.poll(5100).unwrap();
            assert!(s.transport_mut().take().is_none());
            assert!(
                body(&mut s).is_some(),
                "completed snapshot remains recoverable"
            );
            if !terminal {
                assert_eq!(s.notify_confirmable(5200, &["obs"], large()).unwrap(), 1);
                let (_, next_epoch) = chunk(&mut s, &p, 0, false);
                if !protected {
                    assert_ne!(next_epoch, epoch);
                }
            }
        }
    }
}

thread_local! { static BLOCK_SEND: Cell<bool> = const { Cell::new(false) }; }
thread_local! { static SEND_BUDGET: Cell<Option<usize>> = const { Cell::new(None) }; }
impl coaptic::storage::AsyncDatagramIo for Io {
    async fn recv(&mut self, out: &mut [u8]) -> Result<(usize, Endpoint), Self::Error> {
        match DatagramIo::recv(self, out)? {
            Some(frame) => Ok(frame),
            None => core::future::pending().await,
        }
    }
    async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        let exhausted = SEND_BUDGET.with(|budget| match budget.get() {
            Some(0) => true,
            Some(remaining) => {
                budget.set(Some(remaining - 1));
                false
            }
            None => false,
        });
        if BLOCK_SEND.with(Cell::get) || exhausted {
            core::future::pending::<()>().await;
        }
        DatagramIo::send(self, peer, bytes)
    }
}
pub(super) struct Timer;

#[test]
fn interrupted_non_q_update_keeps_reset_for_the_last_accepted_packet() {
    check_interrupted_update(true);
}

#[test]
fn interrupted_non_q_update_keeps_pacing_and_advances_the_next_serial() {
    check_interrupted_update(false);
}

fn check_interrupted_update(reset: bool) {
    for protected in [false, cfg!(feature = "oscore")] {
        for cancel in [false, true] {
            let (mut s, p) = register(protected);
            if cancel {
                let mut elapsed = 0;
                let mut clock = || {
                    elapsed += 1;
                    Ok::<u64, ()>(5000 + elapsed)
                };
                let mut timer = Timer;
                SEND_BUDGET.with(|budget| budget.set(Some(2)));
                {
                    let mut send = core::pin::pin!(s.notify_async(
                        5000,
                        &["obs"],
                        large(),
                        &mut clock,
                        &mut timer,
                        6000,
                    ));
                    assert!(
                        send.as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                SEND_BUDGET.with(|budget| budget.set(None));
            } else {
                s.transport_mut().refuse_after = Some(2);
                assert!(s.notify(5000, &["obs"], large()).is_err());
                s.transport_mut().refuse_after = None;
            }
            let [(_, seq), (mid, second)] = [0, 1].map(|num| {
                let frame = p.open(s.transport_mut().take().unwrap());
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(packet.ty(), Type::NonConfirmable);
                assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), num);
                (packet.message_id(), packet.observe().unwrap().unwrap())
            });
            assert_eq!(seq, second);
            assert!(s.transport_mut().take().is_none());
            assert!(body(&mut s).is_none());
            assert_eq!(s.engine_mut().tx_occupied(), 0);
            if reset {
                let id = s.engine().lookup_observe(key()).unwrap();
                let row = s.engine().observe_interest(id).unwrap();
                assert_eq!(
                    row.notify_hold().and_then(|hold| hold.message_id()),
                    Some(mid)
                );
                s.transport_mut().incoming = Some(control(mid, Type::Reset));
                without_allocating(|| s.poll(5010).unwrap());
                assert!(s.engine().lookup_observe(key()).is_none());
                assert!(s.transport_mut().take().is_none());
            } else {
                let next = response(b"new").etag(b"v2");
                let due = if cancel { 8004 } else { 8000 };
                assert_eq!(s.notify(due - 1, &["obs"], next).unwrap(), 0);
                assert!(s.transport_mut().take().is_none());
                assert_eq!(s.notify(due, &["obs"], next).unwrap(), 1);
                content(&mut s, &p, b"new", seq + 1, Type::NonConfirmable);
            }
        }
    }
}

#[test]
fn cancelled_q_first_content_binds_only_after_a_packet_commits() {
    for protected in [false, cfg!(feature = "oscore")] {
        for accepted in [0, 1] {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let q = BlockValue::new(0, true, 1).unwrap().encode();
            let options = [
                Opt::etag(b"v0"),
                Opt::observe_register(),
                Opt::uri_path("obs"),
                Opt::q_block2(&q),
            ];
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(950))
                        .with_token(key().token())
                        .with_options(&options),
                ),
            );
            s.poll_with(0, |_, _| Response::new(Code::VALID).etag(b"v0"))
                .unwrap();
            assert!(s.transport_mut().take().is_some());
            let mut clock = || Ok::<u64, ()>(5000);
            let mut timer = Timer;
            SEND_BUDGET.with(|budget| budget.set(Some(accepted)));
            {
                let mut notify = core::pin::pin!(s.notify_async(
                    5000,
                    &["obs"],
                    large(),
                    &mut clock,
                    &mut timer,
                    6000
                ));
                assert!(
                    notify
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            SEND_BUDGET.with(|budget| budget.set(None));
            if accepted == 1 {
                let frame = p.open(s.transport_mut().take().expect("first packet escaped"));
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(packet.code(), Code::CONTENT);
                assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), 0);
            }
            assert!(s.transport_mut().take().is_none());
            assert!(body(&mut s).is_none(), "cancelled temporary body released");
            let id = s.engine().lookup_observe(key()).unwrap();
            assert_eq!(
                s.engine().observe_interest(id).unwrap().content_format(),
                (accepted == 1).then_some(ContentFormat::TEXT_PLAIN)
            );
            s.notify(
                if accepted == 1 { 8000 } else { 6000 },
                &["obs"],
                response(b"different")
                    .content_format(ContentFormat::CBOR)
                    .etag(b"v2"),
            )
            .unwrap();
            let frame = p.open(s.transport_mut().take().unwrap());
            let packet = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(
                packet.code(),
                if accepted == 1 {
                    Code::NOT_ACCEPTABLE
                } else {
                    Code::CONTENT
                }
            );
        }
    }
}

impl coaptic::platform::AsyncTimer for Timer {
    async fn wait_until(&mut self, _: u64) {
        core::future::pending::<()>().await;
    }
}

#[cfg(feature = "oscore")]
fn protected_admission<S: AppStorage<Token = coaptic::message::Token>>(mut server: Server<S>) {
    let mut peer = Peer::new(&mut server, true);
    let held = core::array::from_fn::<_, 3, _>(|_| server.engine_mut().acquire_tx().unwrap());
    let options = [Opt::uri_path("obs")];
    let message = Message::new(Type::Confirmable, Code::GET, MessageId::new(801))
        .with_token(Token::new(b"pressure").unwrap())
        .with_options(&options);
    server.transport_mut().incoming = Some(peer.encode(&message));
    let mut effects = 0;
    assert!(
        server
            .poll_with_oscore_checkpoint_and_dispatch(
                0,
                |_| false,
                |_, _| {
                    effects += 1;
                    response(b"effect")
                }
            )
            .is_err()
    );
    assert!(server.transport_mut().take().is_none());
    assert_eq!(server.metrics().admission_refusal_sent, 0);
    let mut checkpoints = 0;
    server
        .poll_with_oscore_checkpoint_and_dispatch(
            1,
            |_| {
                checkpoints += 1;
                true
            },
            |_, _| {
                effects += 1;
                response(b"effect")
            },
        )
        .unwrap();
    assert!(checkpoints >= 2);
    let opened = peer.open(server.transport_mut().take().unwrap());
    assert_eq!(
        decode(&opened.bytes[..opened.len]).unwrap().code(),
        Code::SERVICE_UNAVAILABLE
    );
    assert_eq!(effects, 0);
    assert_eq!(server.metrics().admission_refusal_sent, 1);
    assert_eq!(server.engine_mut().tx_occupied(), 3);
    assert_eq!(server.engine_mut().rx_occupied(), 0);
    let unauthenticated = Message::new(Type::Confirmable, Code::GET, MessageId::new(803))
        .with_token(Token::new(b"pressure").unwrap())
        .with_options(&options);
    let mut tampered = peer.encode(&unauthenticated);
    tampered.bytes[tampered.len - 1] ^= 1;
    server.transport_mut().incoming = Some(tampered);
    server.poll_with_oscore_checkpoint(2, |_| true).unwrap();
    assert!(server.transport_mut().take().is_none());
    assert_eq!(server.metrics().admission_refusal_sent, 1);
    for slot in held {
        server.engine_mut().release_tx(slot).unwrap();
    }
    let fresh = Message::new(Type::Confirmable, Code::GET, MessageId::new(802))
        .with_token(Token::new(b"pressure").unwrap())
        .with_options(&options);
    server.transport_mut().incoming = Some(peer.encode(&fresh));
    server
        .poll_with_oscore_checkpoint_and_dispatch(
            3,
            |_| true,
            |_, _| {
                effects += 1;
                response(b"effect")
            },
        )
        .unwrap();
    assert_eq!(effects, 1);
    let opened = peer.open(server.transport_mut().take().unwrap());
    assert_eq!(
        decode(&opened.bytes[..opened.len]).unwrap().payload(),
        b"effect"
    );
}

#[cfg(feature = "oscore")]
#[test]
fn admission_protected_refusal_obeys_checkpoint_and_authentication() {
    protected_admission(fixed());
}

#[cfg(all(feature = "alloc", feature = "oscore"))]
#[test]
fn admission_allocated_protected_refusal_has_same_contract() {
    let resources = Resources::<Buffers>::new()
        .routes::<1>()
        .block_wise::<true>()
        .deferred::<2>();
    let server = App::with_resources(resources.allocated(usize::MAX))
        .allow_unprotected()
        .deterministic_for_tests()
        .route("obs", coaptic::get(handler).observe(source))
        .bind(Io::default())
        .unwrap();
    protected_admission(server);
}

#[test]
fn admission_async_cancelled_refusal_releases_control_slot() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let held = core::array::from_fn::<_, 3, _>(|_| server.engine_mut().acquire_tx().unwrap());
        let options = [Opt::uri_path("obs")];
        let message = Message::new(Type::Confirmable, Code::GET, MessageId::new(900))
            .with_token(Token::new(b"pressure").unwrap())
            .with_options(&options);
        let frame = peer.encode(&message);
        let rx = server.engine_mut().acquire_rx().unwrap();
        server
            .engine_mut()
            .write_rx(rx, &frame.bytes[..frame.len], frame.peer)
            .unwrap();
        let mut clock = || Ok::<u64, ()>(0);
        let mut timer = Timer;
        BLOCK_SEND.with(|value| value.set(true));
        {
            let mut work = core::pin::pin!(server.progress_async(0, &mut clock, &mut timer, 1000));
            assert!(
                work.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        BLOCK_SEND.with(|value| value.set(false));
        assert_eq!(server.engine_mut().tx_occupied(), 3);
        assert_eq!(server.engine_mut().rx_occupied(), 0);
        assert!(server.transport_mut().take().is_none());
        assert_eq!(server.metrics().admission_refusal_sent, 0);
        assert_eq!(server.metrics().admission_refusal_unsent, 1);
        for slot in held {
            server.engine_mut().release_tx(slot).unwrap();
        }
    }
}

#[test]
fn non_q_observe_reset_matches_every_block_of_the_timed_set() {
    for protected in [false, cfg!(feature = "oscore")] {
        for changed in [false, true] {
            for target in 10..20 {
                let (mut s, p) = if changed {
                    register(protected)
                } else {
                    register_with(protected, large())
                };
                let now = if changed { 5000 } else { 0 };
                if changed {
                    assert_eq!(s.notify(now, &["obs"], large()).unwrap(), 1);
                }
                assert_eq!(s.transport_mut().len, 10);
                while s.transport_mut().take().is_some() {}
                without_allocating(|| s.poll(now + 2000).unwrap());
                let mut selected = None;
                for num in 10..20 {
                    let frame = p.open(s.transport_mut().take().unwrap());
                    let reply = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(reply.q_block2().next().unwrap().unwrap().num(), num);
                    assert!(reply.observe().is_some());
                    if num == target {
                        selected = Some(reply.message_id());
                    }
                }
                let mid = selected.unwrap();
                let mut foreign = control(mid, Type::Reset);
                foreign.peer = Endpoint::v4([192, 0, 2, 99], 5683);
                let mut other_port = control(mid, Type::Reset);
                other_port.peer = Endpoint::v4([192, 0, 2, 2], 5684);
                for (offset, frame) in [
                    (2001, foreign),
                    (2002, control(mid, Type::Acknowledgement)),
                    (2003, control(mid.wrapping_add(1000), Type::Reset)),
                    (2004, other_port),
                ] {
                    s.transport_mut().incoming = Some(frame);
                    without_allocating(|| s.poll(now + offset).unwrap());
                    assert!(s.engine_mut().lookup_observe(key()).is_some());
                    assert_eq!(s.next_timeout(), Some(now + 4000));
                }
                s.transport_mut().incoming = Some(control(mid, Type::Reset));
                without_allocating(|| s.poll(now + 2050).unwrap());
                assert!(
                    s.engine_mut().lookup_observe(key()).is_none(),
                    "block {target}, changed={changed}, protected={protected}"
                );
                assert!(body(&mut s).is_none());
                s.signal(&["obs"]);
                without_allocating(|| s.poll(now + 4100).unwrap());
                assert!(s.transport_mut().take().is_none());
            }
        }
    }
}

#[test]
fn non_q_observe_reset_of_first_packet_after_four_sets() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let q = BlockValue::new(0, true, 0).unwrap().encode();
        let opts = [
            Opt::observe_register(),
            Opt::uri_path("obs"),
            Opt::q_block2(&q),
        ];
        s.transport_mut().incoming = Some(
            p.encode(
                &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(600))
                    .with_token(key().token())
                    .with_options(&opts),
            ),
        );
        s.poll_with(0, |_, _| large()).unwrap();
        let mut first = None;
        for set in 0..4 {
            if set != 0 {
                s.poll(set * 2000).unwrap();
            }
            for index in 0..10 {
                let frame = p.open(s.transport_mut().take().unwrap());
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(
                    u64::from(packet.q_block2().next().unwrap().unwrap().num()),
                    set * 10 + index
                );
                first.get_or_insert(packet.message_id());
            }
        }
        s.transport_mut().incoming = Some(control(first.unwrap(), Type::Reset));
        without_allocating(|| s.poll(6050).unwrap());
        assert!(s.engine_mut().lookup_observe(key()).is_none());
        assert!(body(&mut s).is_none());
        s.poll(8000).unwrap();
        assert!(s.transport_mut().take().is_none());
    }
}

#[test]
fn non_q_observe_reset_retires_interrupted_deferred_completion() {
    for protected in [false, cfg!(feature = "oscore")] {
        for rejected in 0..2 {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let q = BlockValue::new(0, true, 1).unwrap().encode();
            let opts = [
                Opt::observe_register(),
                Opt::uri_path("obs"),
                Opt::q_block2(&q),
            ];
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(600))
                        .with_token(key().token())
                        .with_options(&opts),
                ),
            );
            let mut handle = None;
            s.poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
            let handle = handle.unwrap();
            let mut clock = || Ok::<u64, ()>(1);
            let mut timer = Timer;
            SEND_BUDGET.with(|budget| budget.set(Some(2)));
            {
                let mut completion = core::pin::pin!(s.complete_async(
                    handle,
                    large(),
                    1,
                    &mut clock,
                    &mut timer,
                    1000
                ));
                assert!(
                    completion
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            SEND_BUDGET.with(|budget| budget.set(None));
            let mids = [0, 1].map(|num| {
                let frame = p.open(s.transport_mut().take().unwrap());
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), num);
                packet.message_id()
            });
            assert!(s.transport_mut().take().is_none());
            assert!(body(&mut s).is_some());
            s.transport_mut().incoming = Some(control(mids[1].wrapping_add(1), Type::Reset));
            s.poll(2).unwrap();
            assert!(s.engine_mut().lookup_observe(key()).is_some());
            s.transport_mut().incoming = Some(control(mids[rejected], Type::Reset));
            without_allocating(|| s.poll(3).unwrap());
            assert!(s.engine_mut().lookup_observe(key()).is_none());
            assert!(body(&mut s).is_none());
            assert!(!s.cancel_deferred(handle));
        }
    }
}

fn drive_step(s: &mut Server, now_ms: u64, async_mode: bool) {
    if async_mode {
        if let Some(frame) = s.transport_mut().incoming.take() {
            let rx = s.engine_mut().acquire_rx().unwrap();
            s.engine_mut()
                .write_rx(rx, &frame.bytes[..frame.len], frame.peer)
                .unwrap();
        }
        let mut clock = || Ok::<u64, ()>(now_ms);
        let mut timer = Timer;
        let mut progress =
            core::pin::pin!(s.progress_async(now_ms, &mut clock, &mut timer, now_ms + 1000));
        match progress
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(())) => {}
            other => panic!("unexpected progress_async poll: {other:?}"),
        }
    } else {
        s.poll(now_ms).unwrap();
    }
}

fn drive_retained_request(s: &mut Server, now_ms: u64, async_mode: bool) {
    if async_mode {
        let frame = s.transport_mut().incoming.take().expect("incoming request");
        let rx = s.engine_mut().acquire_rx().unwrap();
        s.engine_mut()
            .write_rx(rx, &frame.bytes[..frame.len], frame.peer)
            .unwrap();
        let mut clock = || Ok::<u64, ()>(now_ms);
        let mut timer = Timer;
        let mut progress = core::pin::pin!(s.progress_with_async(
            now_ms,
            &mut clock,
            &mut timer,
            now_ms + 1000,
            |_, _| panic!("retained snapshot"),
        ));
        match progress
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(())) => {}
            other => panic!("unexpected progress_with_async poll: {other:?}"),
        }
    } else {
        s.poll_with(now_ms, |_, _| panic!("retained snapshot"))
            .unwrap();
    }
}

fn drive_notify_confirmable(
    s: &mut Server,
    now_ms: u64,
    value: Response<'static>,
    async_mode: bool,
) -> usize {
    if async_mode {
        let mut clock = || Ok::<u64, ()>(now_ms);
        let mut timer = Timer;
        let mut notify = core::pin::pin!(s.notify_confirmable_async(
            now_ms,
            &["obs"],
            value,
            &mut clock,
            &mut timer,
            now_ms + 1000,
        ));
        match notify
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(count)) => count,
            other => panic!("unexpected notify_confirmable_async poll: {other:?}"),
        }
    } else {
        s.notify_confirmable(now_ms, &["obs"], value).unwrap()
    }
}

fn drive_notify(s: &mut Server, now_ms: u64, value: Response<'static>, async_mode: bool) -> usize {
    if async_mode {
        let mut clock = || Ok::<u64, ()>(now_ms);
        let mut timer = Timer;
        let mut notify = core::pin::pin!(s.notify_async(
            now_ms,
            &["obs"],
            value,
            &mut clock,
            &mut timer,
            now_ms + 1000,
        ));
        match notify
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(count)) => count,
            other => panic!("unexpected notify_async poll: {other:?}"),
        }
    } else {
        s.notify(now_ms, &["obs"], value).unwrap()
    }
}

#[test]
fn non_q_observe_single_set_repair_reset_preserves_observe_and_next_change() {
    for protected in [false, cfg!(feature = "oscore")] {
        for async_mode in [false, true] {
            for request_ty in [Type::NonConfirmable, Type::Confirmable] {
                for reset_actual in [None, Some(0usize), Some(9usize)] {
                    let (mut s, mut p) = register(protected);
                    assert_eq!(drive_notify(&mut s, 5000, large(), async_mode), 1);
                    let mut obs_mids = [MessageId::new(0); 10];
                    for (index, slot) in obs_mids.iter_mut().enumerate() {
                        let opened = p.open(s.transport_mut().take().expect("notify block"));
                        let msg = decode(&opened.bytes[..opened.len]).unwrap();
                        assert_eq!(msg.token(), key().token());
                        assert!(msg.observe().is_some());
                        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), index as u32);
                        *slot = msg.message_id();
                    }
                    assert!(s.transport_mut().take().is_none());

                    let block1 = BlockValue::new(1, false, 1).unwrap().encode();
                    let repair_token = Token::new(b"repair1").unwrap();
                    let opts = [Opt::uri_path("obs"), Opt::q_block2(&block1)];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(request_ty, Code::GET, MessageId::new(711))
                                .with_token(repair_token)
                                .with_options(&opts),
                        ),
                    );
                    drive_retained_request(&mut s, 5010, async_mode);
                    if request_ty == Type::Confirmable {
                        let ack_wire = s.transport_mut().take().expect("empty ACK for CON repair");
                        let ack = decode(&ack_wire.bytes[..ack_wire.len]).unwrap();
                        assert!(ack.is_empty_ack());
                        assert_eq!(ack.message_id(), MessageId::new(711));
                    }
                    let repair_frame = p.open(s.transport_mut().take().expect("repair block 1"));
                    let repair_msg = decode(&repair_frame.bytes[..repair_frame.len]).unwrap();
                    assert_eq!(repair_msg.ty(), Type::NonConfirmable);
                    assert_eq!(repair_msg.token(), repair_token);
                    assert!(repair_msg.observe().is_none());
                    assert_eq!(repair_msg.q_block2().next().unwrap().unwrap().num(), 1);
                    let repair_mid = repair_msg.message_id();
                    assert!(s.transport_mut().take().is_none());

                    // Empty Reset for the separate non-Observe repair response from the original
                    // endpoint must preserve the live Observe registration and snapshot.
                    s.transport_mut().incoming = Some(control(repair_mid, Type::Reset));
                    drive_step(&mut s, 5020, async_mode);
                    assert!(
                        s.engine_mut().lookup_observe(key()).is_some(),
                        "protected={protected} async={async_mode} req={request_ty:?}"
                    );
                    assert!(body(&mut s).is_some());

                    if let Some(obs_index) = reset_actual {
                        // Control: Resetting an actual notification block still cancels Observe.
                        s.transport_mut().incoming =
                            Some(control(obs_mids[obs_index], Type::Reset));
                        drive_step(&mut s, 5030, async_mode);
                        assert!(
                            s.engine_mut().lookup_observe(key()).is_none(),
                            "actual notification Reset must end Observe (index={obs_index})"
                        );
                        assert!(body(&mut s).is_none());
                        assert_eq!(
                            drive_notify(
                                &mut s,
                                9000,
                                response(b"suppressed").etag(b"v2"),
                                async_mode
                            ),
                            0
                        );
                        assert!(s.transport_mut().take().is_none());
                    } else {
                        // Next resource change delivers normally after the repair Reset.
                        let next = response(b"after-repair-reset").etag(b"v2");
                        assert_eq!(drive_notify(&mut s, 9000, next, async_mode), 1);
                        let delivered = p.open(s.transport_mut().take().expect("next notify"));
                        let msg = decode(&delivered.bytes[..delivered.len]).unwrap();
                        assert_eq!(msg.token(), key().token());
                        assert!(msg.observe().is_some());
                        assert_eq!(msg.payload(), b"after-repair-reset");
                    }
                }
            }
        }
    }
}

#[test]
fn non_q_observe_repair_timer_reset_stops_only_repair_and_preserves_observe() {
    for protected in [false, cfg!(feature = "oscore")] {
        for async_mode in [false, true] {
            for interrupt in [false, true] {
                // Phase A: Reset after set 1 of a multi-set repair stops set 2 without cancelling Observe.
                {
                    let (mut s, mut p) = register(protected);
                    assert_eq!(drive_notify(&mut s, 5000, large(), async_mode), 1);
                    let mut first_obs_mid = None;
                    for _ in 0..10 {
                        let opened = p.open(s.transport_mut().take().expect("notify block"));
                        let msg = decode(&opened.bytes[..opened.len]).unwrap();
                        assert!(msg.observe().is_some());
                        first_obs_mid.get_or_insert(msg.message_id());
                    }
                    assert!(s.transport_mut().take().is_none());

                    let blocks =
                        [1, 11, 12].map(|n| BlockValue::new(n, false, 1).unwrap().encode());
                    let token = Token::new(b"repair").unwrap();
                    let opts = [
                        Opt::uri_path("obs"),
                        Opt::q_block2(&blocks[0]),
                        Opt::q_block2(&blocks[1]),
                        Opt::q_block2(&blocks[2]),
                    ];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(701))
                                .with_token(token)
                                .with_options(&opts),
                        ),
                    );
                    drive_retained_request(&mut s, 5010, async_mode);
                    let opened = p.open(s.transport_mut().take().expect("repair block 1"));
                    let msg = decode(&opened.bytes[..opened.len]).unwrap();
                    assert_eq!(msg.token(), token);
                    assert!(msg.observe().is_none());
                    assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), 1);
                    let rep1_mid = msg.message_id();
                    assert!(s.transport_mut().take().is_none());

                    // Controls: foreign IP, different port, unrelated MID and ACK do not stop repair.
                    let mut foreign_ip = control(rep1_mid, Type::Reset);
                    foreign_ip.peer = Endpoint::v4([192, 0, 2, 99], 5683);
                    let mut other_port = control(rep1_mid, Type::Reset);
                    other_port.peer = Endpoint::v4([192, 0, 2, 2], 5684);
                    for (t, frame) in [
                        (5011, foreign_ip),
                        (5012, other_port),
                        (5013, control(rep1_mid.wrapping_add(1000), Type::Reset)),
                        (5014, control(rep1_mid, Type::Acknowledgement)),
                    ] {
                        s.transport_mut().incoming = Some(frame);
                        drive_step(&mut s, t, async_mode);
                        assert!(s.engine_mut().lookup_observe(key()).is_some());
                    }

                    // Original endpoint Reset for repair block 1 stops set 2 (blocks 11, 12)
                    // while keeping Observe and the retained stream alive.
                    s.transport_mut().incoming = Some(control(rep1_mid, Type::Reset));
                    drive_step(&mut s, 5020, async_mode);
                    assert!(s.engine_mut().lookup_observe(key()).is_some());
                    assert!(body(&mut s).is_some());

                    // Advance past the cancelled repair timer: blocks 11/12 of `repair` must NOT send.
                    // The paused Observe stream (blocks 10..20 on original token with Observe) resumes.
                    drive_step(&mut s, 7020, async_mode);
                    for num in 10..20 {
                        let frame = p.open(s.transport_mut().take().expect("observe set 2"));
                        let next = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(next.token(), key().token());
                        assert!(next.observe().is_some());
                        assert_eq!(next.q_block2().next().unwrap().unwrap().num(), num);
                    }
                    assert!(s.transport_mut().take().is_none());

                    // Next resource change delivers cleanly.
                    assert_eq!(
                        drive_notify(&mut s, 12000, response(b"updated").etag(b"v2"), async_mode),
                        1
                    );
                    let frame = p.open(s.transport_mut().take().expect("updated notify"));
                    let updated = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(updated.token(), key().token());
                    assert!(updated.observe().is_some());
                    assert_eq!(updated.payload(), b"updated");

                    // Control: Reset for the actual notification ends Observe.
                    s.transport_mut().incoming = Some(control(updated.message_id(), Type::Reset));
                    drive_step(&mut s, 12010, async_mode);
                    assert!(s.engine_mut().lookup_observe(key()).is_none());
                    let _ = first_obs_mid;
                }

                // Phase A2: Three-set repair (blocks 1, 11, 21) where set 1 and set 2 send,
                // then Reset for set 1's MID stops set 3 while preserving Observe.
                if !interrupt {
                    let (mut s, mut p) = register(protected);
                    assert_eq!(drive_notify(&mut s, 5000, large(), async_mode), 1);
                    while s.transport_mut().take().is_some() {}
                    let blocks =
                        [1, 11, 21].map(|n| BlockValue::new(n, false, 1).unwrap().encode());
                    let token = Token::new(b"rep3").unwrap();
                    let opts = [
                        Opt::uri_path("obs"),
                        Opt::q_block2(&blocks[0]),
                        Opt::q_block2(&blocks[1]),
                        Opt::q_block2(&blocks[2]),
                    ];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(703))
                                .with_token(token)
                                .with_options(&opts),
                        ),
                    );
                    drive_retained_request(&mut s, 5010, async_mode);
                    let b1 = p.open(s.transport_mut().take().expect("repair block 1"));
                    let m1 = decode(&b1.bytes[..b1.len]).unwrap();
                    assert_eq!(m1.token(), token);
                    assert!(m1.observe().is_none());
                    assert_eq!(m1.q_block2().next().unwrap().unwrap().num(), 1);
                    let rep1_mid = m1.message_id();
                    assert!(s.transport_mut().take().is_none());

                    // Set 2 fires at 7010 (block 11), leaving set 3 (block 21) queued.
                    drive_step(&mut s, 7010, async_mode);
                    let b11 = p.open(s.transport_mut().take().expect("repair block 11"));
                    let m11 = decode(&b11.bytes[..b11.len]).unwrap();
                    assert_eq!(m11.token(), token);
                    assert!(m11.observe().is_none());
                    assert_eq!(m11.q_block2().next().unwrap().unwrap().num(), 11);
                    assert!(s.transport_mut().take().is_none());

                    // Reset for set 1's MID cancels pending set 3 without cancelling Observe.
                    s.transport_mut().incoming = Some(control(rep1_mid, Type::Reset));
                    without_allocating(|| drive_step(&mut s, 7020, async_mode));
                    assert!(s.engine_mut().lookup_observe(key()).is_some());
                    assert!(body(&mut s).is_some());

                    // At 9020, set 3 (block 21 on `rep3`) must NOT send; Observe set 2 resumes.
                    drive_step(&mut s, 9020, async_mode);
                    for num in 10..20 {
                        let frame = p.open(s.transport_mut().take().expect("observe set 2"));
                        let next = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(next.token(), key().token());
                        assert!(next.observe().is_some());
                        assert_eq!(next.q_block2().next().unwrap().unwrap().num(), num);
                    }
                    assert!(s.transport_mut().take().is_none());
                }

                // Phase B: Reset after set 2 of a multi-set repair (completed or async-interrupted)
                // preserves Observe, permits the next notification, and keeps actual notification Reset working.
                {
                    let (mut s, mut p) = register(protected);
                    assert_eq!(drive_notify(&mut s, 5000, large(), async_mode), 1);
                    let mut obs_mid = None;
                    for _ in 0..10 {
                        let opened = p.open(s.transport_mut().take().expect("notify block"));
                        let msg = decode(&opened.bytes[..opened.len]).unwrap();
                        obs_mid = Some(msg.message_id());
                    }
                    let obs_mid = obs_mid.unwrap();
                    let blocks =
                        [1, 11, 12].map(|n| BlockValue::new(n, false, 1).unwrap().encode());
                    let token = Token::new(b"repair").unwrap();
                    let opts = [
                        Opt::uri_path("obs"),
                        Opt::q_block2(&blocks[0]),
                        Opt::q_block2(&blocks[1]),
                        Opt::q_block2(&blocks[2]),
                    ];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(701))
                                .with_token(token)
                                .with_options(&opts),
                        ),
                    );
                    let take = |s: &mut Server, expected| {
                        let opened = p.open(s.transport_mut().take().expect("repair block"));
                        let msg = decode(&opened.bytes[..opened.len]).unwrap();
                        assert_eq!(msg.token(), token);
                        assert!(msg.observe().is_none());
                        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), expected);
                        msg.message_id()
                    };
                    drive_retained_request(&mut s, 5010, async_mode);
                    take(&mut s, 1);
                    drive_step(&mut s, 7009, async_mode);
                    assert!(s.transport_mut().take().is_none());
                    let mid = if interrupt {
                        let mut clock = || Ok::<u64, ()>(7010);
                        let mut timer = Timer;
                        SEND_BUDGET.with(|budget| budget.set(Some(1)));
                        {
                            let mut progress = core::pin::pin!(
                                s.progress_async(7010, &mut clock, &mut timer, 8000)
                            );
                            assert!(
                                progress
                                    .as_mut()
                                    .poll(&mut Context::from_waker(Waker::noop()))
                                    .is_pending()
                            );
                        }
                        SEND_BUDGET.with(|budget| budget.set(None));
                        take(&mut s, 11)
                    } else {
                        drive_step(&mut s, 7010, async_mode);
                        take(&mut s, 11);
                        take(&mut s, 12)
                    };
                    assert!(s.transport_mut().take().is_none());
                    s.transport_mut().incoming = Some(control(mid, Type::Reset));
                    drive_step(&mut s, 7011, async_mode);
                    assert!(
                        s.engine_mut().lookup_observe(key()).is_some(),
                        "protected={protected} async={async_mode} interrupted={interrupt}"
                    );
                    assert!(body(&mut s).is_some());
                    // Resetting an actual Observe notification MID still ends Observe.
                    s.transport_mut().incoming = Some(control(obs_mid, Type::Reset));
                    drive_step(&mut s, 7012, async_mode);
                    assert!(s.engine_mut().lookup_observe(key()).is_none());
                    assert!(body(&mut s).is_none());
                    drive_step(&mut s, 9010, async_mode);
                    assert!(s.transport_mut().take().is_none());
                }
            }
        }
    }
}

#[test]
fn con_q_observe_recovery_reset_stops_only_recovery_and_preserves_observe() {
    for protected in [false, cfg!(feature = "oscore")] {
        for async_mode in [false, true] {
            for reset_second in [false, true] {
                let (mut s, mut p) = register(protected);
                assert_eq!(
                    drive_notify_confirmable(&mut s, 5000, large(), async_mode),
                    1
                );
                for num in 0..22 {
                    let (mid, _) = chunk(&mut s, &p, num, false);
                    s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                    drive_step(&mut s, 5010 + u64::from(num), async_mode);
                }
                let first = BlockValue::new(1, false, 1).unwrap().encode();
                let third = BlockValue::new(3, false, 1).unwrap().encode();
                let req_token = if reset_second {
                    key().token()
                } else {
                    Token::new(b"crepair").unwrap()
                };
                let opts = [
                    Opt::uri_path("obs"),
                    Opt::q_block2(&first),
                    Opt::q_block2(&third),
                ];
                s.transport_mut().incoming = Some(
                    p.encode(
                        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(905))
                            .with_token(req_token)
                            .with_options(&opts),
                    ),
                );
                drive_retained_request(&mut s, 6000, async_mode);
                let wire = s.transport_mut().take().expect("CON recovery block 1");
                let frame = p.open(wire);
                let msg = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(msg.ty(), Type::Confirmable);
                assert_eq!(msg.token(), req_token);
                assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), 1);
                assert!(msg.observe().is_none());
                let repair_mid = if reset_second {
                    s.transport_mut().incoming =
                        Some(control(msg.message_id(), Type::Acknowledgement));
                    drive_step(&mut s, 6005, async_mode);
                    let wire3 = s.transport_mut().take().expect("CON recovery block 3");
                    let frame3 = p.open(wire3);
                    let msg3 = decode(&frame3.bytes[..frame3.len]).unwrap();
                    assert_eq!(msg3.ty(), Type::Confirmable);
                    assert_eq!(msg3.q_block2().next().unwrap().unwrap().num(), 3);
                    assert!(msg3.observe().is_none());
                    msg3.message_id()
                } else {
                    msg.message_id()
                };
                assert!(s.transport_mut().take().is_none());

                // Empty Reset for the CON recovery block stops recovery without cancelling
                // Observe or discarding the retained snapshot.
                s.transport_mut().incoming = Some(control(repair_mid, Type::Reset));
                drive_step(&mut s, 6010, async_mode);
                assert!(
                    s.transport_mut().take().is_none(),
                    "recovery must stop after Reset"
                );
                assert_eq!(s.engine_mut().tx_occupied(), 0);
                assert!(s.engine_mut().lookup_observe(key()).is_some());
                assert!(body(&mut s).is_some());

                // Next CON notification delivers normally.
                assert_eq!(
                    drive_notify_confirmable(&mut s, 10000, large(), async_mode),
                    1
                );
                let (notify_mid, _) = chunk(&mut s, &p, 0, false);

                // Control: Reset for an actual CON notification block still cancels Observe.
                s.transport_mut().incoming = Some(control(notify_mid, Type::Reset));
                drive_step(&mut s, 10010, async_mode);
                assert!(s.engine_mut().lookup_observe(key()).is_none());
                assert!(body(&mut s).is_none());
                assert_eq!(s.engine_mut().tx_occupied(), 0);
            }
        }
    }
}

#[test]
fn cancelled_non_q_observe_timer_preserves_committed_progress_and_reset() {
    for protected in [false, cfg!(feature = "oscore")] {
        for (reset, early) in [(false, false), (true, false), (false, true)] {
            let (mut s, mut p) = register(protected);
            s.notify(5000, &["obs"], large()).unwrap();
            assert_eq!(s.transport_mut().len, 10);
            while s.transport_mut().take().is_some() {}
            let mut clock = || Ok::<u64, ()>(7000);
            let mut timer = Timer;
            SEND_BUDGET.with(|budget| budget.set(Some(1)));
            {
                let mut progress =
                    core::pin::pin!(s.progress_async(7000, &mut clock, &mut timer, 8000));
                assert!(
                    progress
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            SEND_BUDGET.with(|budget| budget.set(None));
            let opened = p.open(s.transport_mut().take().expect("first block committed"));
            let packet = decode(&opened.bytes[..opened.len]).unwrap();
            assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), 10);
            assert!(packet.observe().is_some());
            assert_eq!(s.engine_mut().tx_occupied(), 0);
            assert!(s.transport_mut().take().is_none());
            if reset {
                s.transport_mut().incoming = Some(control(packet.message_id(), Type::Reset));
                s.poll(7001).unwrap();
                assert!(s.engine_mut().lookup_observe(key()).is_none());
                assert!(body(&mut s).is_none());
                s.poll(9000).unwrap();
                assert!(s.transport_mut().take().is_none());
            } else {
                let resume = if early { 7100 } else { 9000 };
                s.poll(resume - 1).unwrap();
                assert!(s.transport_mut().take().is_none());
                if early {
                    let q = BlockValue::new(10, true, 1).unwrap().encode();
                    let opts = [Opt::uri_path("obs"), Opt::q_block2(&q)];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(702))
                                .with_token(Token::new(b"next").unwrap())
                                .with_options(&opts),
                        ),
                    );
                }
                for (at, range) in [(resume, 11..20), (resume + 2000, 20..22)] {
                    s.poll(at).unwrap();
                    for num in range {
                        let frame = p.open(s.transport_mut().take().unwrap());
                        let later = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(later.token(), key().token());
                        assert_eq!(later.q_block2().next().unwrap().unwrap().num(), num);
                        assert_eq!(later.observe(), packet.observe());
                    }
                    assert!(s.transport_mut().take().is_none());
                }
            }
        }
    }
}

#[test]
fn con_q_observe_cancelled_continuation_retries_same_block_without_skipping() {
    for protected in [false, cfg!(feature = "oscore")] {
        let (mut s, p) = register(protected);
        s.notify_confirmable(5000, &["obs"], large()).unwrap();
        let (mid, epoch) = chunk(&mut s, &p, 0, false);
        let ack = control(mid, Type::Acknowledgement);
        let rx = s.engine_mut().acquire_rx().unwrap();
        s.engine_mut()
            .write_rx(rx, &ack.bytes[..ack.len], ack.peer)
            .unwrap();
        let mut clock = || Ok::<u64, ()>(5100);
        let mut timer = Timer;
        BLOCK_SEND.with(|b| b.set(true));
        {
            let mut progress =
                core::pin::pin!(s.progress_async(5100, &mut clock, &mut timer, 6000));
            assert!(
                progress
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        BLOCK_SEND.with(|b| b.set(false));
        assert!(s.transport_mut().take().is_none());
        assert_eq!(s.next_poll_at(5100), Some(5100));
        {
            let mut progress =
                core::pin::pin!(s.progress_async(5100, &mut clock, &mut timer, 6000));
            assert!(matches!(
                progress
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(chunk(&mut s, &p, 1, false).1, epoch);
    }
}

#[test]
fn admission_continue_and_refusal_replay_exact_ciphertext_without_packet_pin() {
    for protected in [false, cfg!(feature = "oscore")] {
        for refuse in [false, true] {
            let mut server = fixed();
            let mut peer = Peer::new(&mut server, protected);
            let block = BlockValue::new(0, true, 0).unwrap().encode();
            let options = [Opt::uri_path("obs"), Opt::block1(&block)];
            let message = Message::new(Type::Confirmable, Code::PUT, MessageId::new(910))
                .with_token(Token::new(b"upload").unwrap())
                .with_options(&options)
                .with_payload(&[1; 16]);
            let frame = peer.encode(&message);
            let held = if refuse {
                Some(core::array::from_fn::<_, 3, _>(|_| {
                    server.engine_mut().acquire_tx().unwrap()
                }))
            } else {
                None
            };
            server.transport_mut().incoming = Some(frame);
            server
                .poll_with(0, |_, _| {
                    panic!("no upload completion or overload side effects")
                })
                .unwrap();
            let first = server.transport_mut().take().unwrap();
            assert_eq!(
                server.engine_mut().tx_occupied(),
                if refuse { 3 } else { 0 }
            );
            // The peer lost the response, so it retries the exact original request.
            server.transport_mut().incoming = Some(frame);
            server
                .poll_with(1, |_, _| panic!("duplicate cannot dispatch"))
                .unwrap();
            let replay = server.transport_mut().take().unwrap();
            assert_eq!(&first.bytes[..first.len], &replay.bytes[..replay.len]);
            assert_eq!(
                server.engine_mut().tx_occupied(),
                if refuse { 3 } else { 0 }
            );
            let opened = peer.open(replay);
            assert_eq!(
                decode(&opened.bytes[..opened.len]).unwrap().code(),
                if refuse {
                    Code::SERVICE_UNAVAILABLE
                } else {
                    Code::CONTINUE
                }
            );
            if let Some(held) = held {
                for slot in held {
                    server.engine_mut().release_tx(slot).unwrap();
                }
            }
        }
    }
}

#[test]
fn con_q_observe_recovery_retains_bounded_selection_until_exact_ack() {
    for protected in [false, cfg!(feature = "oscore")] {
        for suffix in [false, true] {
            let (mut s, mut p) = register(protected);
            s.notify_confirmable(5000, &["obs"], large()).unwrap();
            for num in 0..22 {
                let (mid, _) = chunk(&mut s, &p, num, false);
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(5010 + u64::from(num)).unwrap();
            }
            let first = BlockValue::new(1, suffix, 1).unwrap().encode();
            let third = BlockValue::new(3, false, 1).unwrap().encode();
            let other_set = BlockValue::new(11, false, 1).unwrap().encode();
            let single = BlockValue::new(1, false, 1).unwrap().encode();
            let original = body(&mut s);
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(899))
                        .with_token(key().token())
                        .with_options(&[
                            Opt::uri_path("obs"),
                            Opt::q_block2(&single),
                            Opt::q_block2(&other_set),
                        ]),
                ),
            );
            s.poll_with(5900, |_, _| panic!("capacity refusal retains snapshot"))
                .unwrap();
            let refused = p.open(s.transport_mut().take().expect("bounded recovery refusal"));
            let refused = decode(&refused.bytes[..refused.len]).unwrap();
            assert_eq!(refused.code(), Code::SERVICE_UNAVAILABLE);
            assert_eq!(refused.max_age(), Some(Ok(1)));
            assert!(refused.observe().is_none());
            assert_eq!(body(&mut s), original);
            let mut options = coaptic::message::OptionsBuilder::<3>::new();
            options.push(Opt::uri_path("obs")).unwrap();
            options.push(Opt::q_block2(&first)).unwrap();
            if !suffix {
                options.push(Opt::q_block2(&third)).unwrap();
            }
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(900))
                        .with_token(key().token())
                        .with_options(options.as_slice()),
                ),
            );
            without_allocating(|| {
                s.poll_with(6000, |_, _| panic!("retained recovery snapshot"))
                    .unwrap()
            });
            let selected: &[u32] = if suffix {
                &[1, 2, 3, 4, 5, 6, 7, 8, 9]
            } else {
                &[1, 3]
            };
            for (index, &num) in selected.iter().enumerate() {
                let wire = s.transport_mut().take().expect("selected CON payload");
                let frame = p.open(wire);
                let message = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(message.ty(), Type::Confirmable);
                assert_eq!(message.q_block2().next().unwrap().unwrap().num(), num);
                assert!(
                    message.observe().is_none(),
                    "missing-block responses never carry Observe"
                );
                assert_eq!(
                    message.payload(),
                    &LARGE[num as usize * 32..(num as usize + 1) * 32]
                );
                assert!(s.transport_mut().take().is_none());
                let mid = message.message_id();
                s.transport_mut().incoming =
                    Some(control(mid.wrapping_add(500), Type::Acknowledgement));
                s.poll(6010 + index as u64 * 2).unwrap();
                assert!(s.transport_mut().take().is_none());
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(6011 + index as u64 * 2).unwrap();
            }
            assert!(
                s.transport_mut().take().is_none(),
                "selection must not advance to another set"
            );
            assert!(s.engine_mut().lookup_observe(key()).is_some());
            s.notify_confirmable(10000, &["obs"], large()).unwrap();
            chunk(&mut s, &p, 0, false);
        }
    }
}
