use super::*;
use crate::message::{Opt, Token, encode};
use crate::resources::Resources;
use crate::storage::profiles;
use core::{
    cell::Cell,
    future::pending,
    task::{Context, Waker},
};

struct Io<'a> {
    ready: &'a Cell<bool>,
    accepted: &'a Cell<usize>,
}
impl DatagramTransport for Io<'_> {
    type Error = ();
}
impl AsyncDatagramIo for Io<'_> {
    async fn recv(&mut self, _: &mut [u8]) -> Result<(usize, Endpoint), ()> {
        pending().await
    }
    async fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
        core::future::poll_fn(|_| {
            if self.ready.get() {
                self.accepted.set(self.accepted.get() + 1);
                Poll::Ready(Ok(bytes.len()))
            } else {
                Poll::Pending
            }
        })
        .await
    }
}
struct Timer;
impl AsyncTimer for Timer {
    async fn wait_until(&mut self, _: u64) {
        pending().await
    }
}
fn handler(_: Request<'_>) -> Response<'static> {
    Response::content(b"value")
}
fn snapshot() -> Response<'static> {
    Response::content(b"value")
}
const PEER: Endpoint = Endpoint::v4([192, 0, 2, 8], 5683);

#[test]
fn async_transaction_metadata_has_independent_small_device_ceilings() {
    type Memory = crate::storage::Memory<profiles::Constrained>;
    type Clock = fn() -> Result<u64, ()>;
    #[cfg(feature = "std")]
    std::println!(
        "async metadata bytes: transport={} packet={} rx={} body={} notify={} deferred_observe={}",
        core::mem::size_of::<ProtocolTransport<'_, Io<'_>, Clock, Timer>>(),
        core::mem::size_of::<PacketOwner<'_, Memory>>(),
        core::mem::size_of::<RxOwner<'_, Memory>>(),
        core::mem::size_of::<BodyOwner<'_, Memory>>(),
        core::mem::size_of::<NotifyOwner<'_, Memory>>(),
        core::mem::size_of::<DeferredObserveOwner<'_, Memory>>()
    );
    assert!(core::mem::size_of::<ProtocolTransport<'_, Io<'_>, Clock, Timer>>() <= 40);
    assert!(core::mem::size_of::<PacketOwner<'_, Memory>>() <= 16);
    assert!(core::mem::size_of::<RxOwner<'_, Memory>>() <= 24);
    assert!(core::mem::size_of::<BodyOwner<'_, Memory>>() <= 32);
    assert!(core::mem::size_of::<NotifyOwner<'_, Memory>>() <= 128);
    assert!(core::mem::size_of::<DeferredObserveOwner<'_, Memory>>() <= 24);
    #[cfg(feature = "std")]
    {
        let ready = Cell::new(false);
        let accepted = Cell::new(0);
        let mut app = App::with_resources(
            Resources::<profiles::Constrained>::new()
                .routes::<1>()
                .block_wise::<false>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("value", get(handler))
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
        let mut clock = || Ok::<_, ()>(0);
        let mut timer = Timer;
        let progress = app.progress_async(0, &mut clock, &mut timer, 100);
        std::println!(
            "Constrained routes1 blockwise=false progress_async future={} local_rx_scratch={} optional_local_rx_scratch={}; future size only, not peak stack or whole RAM",
            core::mem::size_of_val(&progress),
            core::mem::size_of::<<Memory as DatagramSlots>::RxScratch>(),
            core::mem::size_of::<Option<<Memory as DatagramSlots>::RxScratch>>()
        );
    }
}

#[test]
fn cancelled_notification_restores_due_and_releases_exact_tx() {
    let ready = Cell::new(false);
    let accepted = Cell::new(0);
    let mut app = App::with_resources(
        Resources::<profiles::Constrained>::new()
            .routes::<1>()
            .block_wise::<false>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("obs", get(handler).observe(snapshot))
    .bind(Io {
        ready: &ready,
        accepted: &accepted,
    })
    .unwrap();
    let resource = app.site.observe_resource(&["obs"]);
    let key = ObserveKey::new(Token::EMPTY, PEER);
    let id = app
        .engine
        .insert_observe(ObserveInterest::new(Token::EMPTY, PEER).with_resource(resource))
        .unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;
    {
        let mut send = pin!(app.notify_confirmable_async(
            10,
            &["obs"],
            Response::content(b"new"),
            &mut clock,
            &mut timer,
            100
        ));
        assert!(
            send.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(accepted.get(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(app.engine.lookup_observe(key), Some(id));
    assert!(app.engine.observe_interest(id).unwrap().is_pending());
    ready.set(true);
    let mut retry = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
    assert!(matches!(
        retry.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), 1);
}

#[test]
fn cancelled_deferred_observe_keeps_handle_without_unsent_hold() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::with_resources(
        Resources::<profiles::Constrained>::new()
            .routes::<1>()
            .block_wise::<false>()
            .deferred::<1>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("obs", get(handler).observe(snapshot))
    .bind(Io {
        ready: &ready,
        accepted: &accepted,
    })
    .unwrap();
    let observe = crate::message::encode_uint(0);
    let opts = [Opt::observe(&observe), Opt::uri_path("obs")];
    let request =
        Message::new(Type::Confirmable, Code::GET, MessageId::new(21)).with_options(&opts);
    let mut wire = [0; 64];
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;
    let mut handle = None;
    {
        let mut progress =
            pin!(
                app.progress_with_async(10, &mut clock, &mut timer, 100, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
            );
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let handle = handle.unwrap();
    ready.set(false);
    {
        let mut complete = pin!(app.complete_async(
            handle,
            Response::content(b"value"),
            10,
            &mut clock,
            &mut timer,
            100
        ));
        assert!(
            complete
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(app.engine.rx_occupied(), 0);
    let row = app.deferred.rows[0].as_ref().unwrap();
    assert_eq!(row.handle, handle);
    assert!(!row.completed);
    let interest = deferred_observe_owner(&app.engine, row).unwrap();
    assert!(interest.notify_hold().is_none());
    assert!(row.observe.unwrap().failed_mid.is_none());
    assert!(app.cancel_deferred(handle));
    assert!(app.engine.lookup_observe(interest.key()).is_none());
}

#[test]
fn cancelled_partial_deferred_q_keeps_immutable_snapshot() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::with_resources(
        Resources::<profiles::Constrained>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<1>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("q", get(handler))
    .bind(Io {
        ready: &ready,
        accepted: &accepted,
    })
    .unwrap();
    let q = BlockValue::new(0, true, 0).unwrap().encode();
    let opts = [Opt::uri_path("q"), Opt::q_block2(&q)];
    let request =
        Message::new(Type::Confirmable, Code::GET, MessageId::new(81)).with_options(&opts);
    let mut wire = [0; 64];
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;
    let mut handle = None;
    {
        let mut progress =
            pin!(
                app.progress_with_async(10, &mut clock, &mut timer, 100, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
            );
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let handle = handle.unwrap();
    let before = accepted.get();
    let mut clock = || {
        if accepted.get() > before {
            ready.set(false);
        }
        Ok::<_, ()>(10)
    };
    {
        let mut complete = pin!(app.complete_async(
            handle,
            Response::content(&[7; 64]).etag(b"v1"),
            10,
            &mut clock,
            &mut timer,
            100
        ));
        assert!(
            complete
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(accepted.get(), before + 1);
    let super::response::DeferredSnapshot(body, _) = app.deferred.rows[0]
        .as_ref()
        .unwrap()
        .snapshot
        .expect("retained snapshot");
    assert_eq!(app.engine.tx_body_payload(body).unwrap(), &[7; 64]);
    assert_eq!(app.engine.tx_occupied(), 0);
    ready.set(true);
    let mut clock = || Ok::<_, ()>(11);
    {
        let mut changed = pin!(app.complete_async(
            handle,
            Response::content(&[8; 64]).etag(b"v1"),
            11,
            &mut clock,
            &mut timer,
            100
        ));
        assert!(matches!(
            changed
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(Error::Block(BlockTransferError::IdentityMismatch)))
        ));
    }
    assert_eq!(accepted.get(), before + 1);
    assert!(app.cancel_deferred(handle));
    assert!(app.engine.tx_body_payload(body).is_none());
}

#[test]
fn cancelled_deferred_q_followup_keeps_snapshot_for_recovery() {
    struct RecordingIo<'a> {
        inner: Io<'a>,
        packet: &'a Cell<([u8; 128], usize)>,
    }
    impl DatagramTransport for RecordingIo<'_> {
        type Error = ();
    }
    impl AsyncDatagramIo for RecordingIo<'_> {
        async fn recv(&mut self, bytes: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.inner.recv(bytes).await
        }
        async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let mut packet = [0; 128];
            packet[..bytes.len()].copy_from_slice(bytes);
            self.packet.set((packet, bytes.len()));
            self.inner.send(peer, bytes).await
        }
    }

    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let calls = Cell::new(0);
    let packet = Cell::new(([0; 128], 0));
    let mut app = App::with_resources(
        Resources::<profiles::Constrained>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<1>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("q", get(handler))
    .bind(RecordingIo {
        inner: Io {
            ready: &ready,
            accepted: &accepted,
        },
        packet: &packet,
    })
    .unwrap();
    let q = BlockValue::new(0, false, 0).unwrap().encode();
    let opts = [Opt::uri_path("q"), Opt::q_block2(&q)];
    let request =
        Message::new(Type::Confirmable, Code::GET, MessageId::new(91)).with_options(&opts);
    let mut wire = [0; 64];
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;
    let mut handle = None;
    {
        let mut progress =
            pin!(
                app.progress_with_async(10, &mut clock, &mut timer, 100, |_, candidate| {
                    calls.set(calls.get() + 1);
                    handle = candidate;
                    Response::deferred()
                })
            );
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let handle = handle.unwrap();
    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-";
    {
        let mut complete = pin!(app.complete_async(
            handle,
            Response::content(payload).etag(b"v1"),
            10,
            &mut clock,
            &mut timer,
            100
        ));
        assert!(matches!(
            complete
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let row = app.deferred.rows[0].as_ref().unwrap();
    assert!(row.completed);
    let super::response::DeferredSnapshot(body, retained) =
        row.snapshot.expect("completed Q snapshot");
    assert_eq!(app.engine.tx_body_payload(body), Some(payload.as_slice()));
    let before = accepted.get();
    let q = BlockValue::new(2, false, 0).unwrap().encode();
    let opts = [Opt::uri_path("q"), Opt::q_block2(&q)];
    let request =
        Message::new(Type::NonConfirmable, Code::GET, MessageId::new(92)).with_options(&opts);
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    ready.set(false);
    {
        let mut progress =
            pin!(
                app.progress_with_async(10, &mut clock, &mut timer, 100, |_, _| {
                    calls.set(calls.get() + 1);
                    Response::content(b"must not replace the snapshot")
                })
            );
        assert!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(calls.get(), 1);
    assert_eq!(accepted.get(), before);
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    let row = app.deferred.rows[0].as_ref().unwrap();
    assert_eq!(row.handle, handle);
    assert!(row.completed);
    let super::response::DeferredSnapshot(retained_body, metadata) = row.snapshot.unwrap();
    assert_eq!(retained_body, body);
    assert!(metadata.same_header(&retained));
    assert_eq!(app.engine.tx_body_payload(body), Some(payload.as_slice()));
    let (pending_packet, pending_len) = packet.get();
    let pending = crate::message::decode(&pending_packet[..pending_len]).unwrap();
    assert_eq!(pending.code(), Code::CONTENT);
    assert_eq!(pending.payload(), &payload[32..48]);
    assert_eq!(pending.etag().next(), Some(&b"v1"[..]));
    assert_eq!(pending.size2(), Some(Ok(64)));
    assert_eq!(
        pending.q_block2().next(),
        Some(Ok(BlockValue::new(2, true, 0).unwrap()))
    );

    let request =
        Message::new(Type::NonConfirmable, Code::GET, MessageId::new(93)).with_options(&opts);
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    ready.set(true);
    {
        let mut progress =
            pin!(
                app.progress_with_async(10, &mut clock, &mut timer, 100, |_, _| {
                    calls.set(calls.get() + 1);
                    Response::content(b"must not replace the snapshot")
                })
            );
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(calls.get(), 1);
    assert_eq!(accepted.get(), before + 1);
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    let (retry_packet, retry_len) = packet.get();
    // A fresh NON exchange gets a fresh MID; every other wire byte is retained.
    assert_eq!(retry_len, pending_len);
    assert_eq!(&retry_packet[..2], &pending_packet[..2]);
    assert_eq!(&retry_packet[4..retry_len], &pending_packet[4..pending_len]);
    let row = app.deferred.rows[0].as_ref().unwrap();
    assert_eq!(row.handle, handle);
    assert!(row.completed);
    let super::response::DeferredSnapshot(retained_body, metadata) = row.snapshot.unwrap();
    assert_eq!(retained_body, body);
    assert!(metadata.same_header(&retained));
    assert_eq!(app.engine.tx_body_payload(body), Some(payload.as_slice()));
    let deadline = row.deadline_ms;
    assert!(!app.cancel_deferred(handle));
    app.deferred.expire(&mut app.engine, deadline);
    assert!(app.deferred.rows[0].is_none());
    assert!(app.engine.tx_body_payload(body).is_none());
}

#[test]
fn cancelled_deferred_non_q2_timer_releases_packet_and_keeps_snapshot() {
    check_cancelled_deferred_q2(false);
}

#[test]
fn cancelled_deferred_q2_stream_retries_from_last_accepted_set() {
    check_cancelled_deferred_q2(true);
}

fn once<F: core::future::Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn check_cancelled_deferred_q2(stream: bool) {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::with_resources(
        Resources::<profiles::Constrained>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<1>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .deferred_lifetime(9000)
    .route("q", get(handler))
    .bind(Io {
        ready: &ready,
        accepted: &accepted,
    })
    .unwrap();
    let first = BlockValue::new(9, false, 0).unwrap().encode();
    let second = BlockValue::new(10, false, 0).unwrap().encode();
    let last = BlockValue::new(20, false, 0).unwrap().encode();
    let options = [
        Opt::uri_path("q"),
        Opt::q_block2(&first),
        Opt::q_block2(&second),
        Opt::q_block2(&last),
    ];
    let whole = BlockValue::new(0, true, 0).unwrap().encode();
    let initial = [Opt::uri_path("q"), Opt::q_block2(&whole)];
    let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(41))
        .with_options(if stream { &initial } else { &options });
    let mut wire = [0; 64];
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    let mut timer = Timer;
    let mut handle = None;
    let now = Cell::new(0);
    let mut clock = || Ok::<_, ()>(now.get());
    assert!(matches!(
        once(
            app.progress_with_async(0, &mut clock, &mut timer, 100, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
        ),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), 0);
    now.set(17);
    assert!(matches!(
        once(app.complete_async(
            handle.unwrap(),
            Response::content(&[7; 336]).etag(b"v1"),
            10,
            &mut clock,
            &mut timer,
            100
        )),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), if stream { 10 } else { 1 });
    assert_eq!(app.next_timeout(), Some(2017));
    now.set(2031);
    assert!(matches!(
        once(app.progress_async(2020, &mut clock, &mut timer, 2100)),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), if stream { 20 } else { 2 });
    assert_eq!(app.next_timeout(), Some(4031));
    ready.set(false);
    now.set(4031);
    assert!(once(app.progress_async(4031, &mut clock, &mut timer, 4100)).is_pending());
    assert_eq!(app.engine.tx_occupied(), 0);
    if stream {
        assert_eq!(app.next_timeout(), Some(6031));
        ready.set(true);
        now.set(6031);
        assert!(matches!(
            once(app.progress_async(6031, &mut clock, &mut timer, 6100)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(accepted.get(), 21);
        assert_eq!(app.next_timeout(), Some(9000));
        return;
    }
    assert_eq!(app.next_timeout(), Some(9000));
    ready.set(true);
    now.set(4040);
    assert!(matches!(
        once(app.progress_async(4040, &mut clock, &mut timer, 4100)),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), 2);
    let repair = [Opt::uri_path("q"), Opt::q_block2(&last)];
    let request =
        Message::new(Type::NonConfirmable, Code::GET, MessageId::new(42)).with_options(&repair);
    let n = encode(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    assert!(matches!(
        once(
            app.progress_with_async(4040, &mut clock, &mut timer, 4100, |_, _| panic!(
                "no new GET"
            ))
        ),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), 3);
    assert_eq!(app.next_timeout(), Some(9000));
}

#[test]
fn cancelled_initial_q2_stream_keeps_only_accepted_progress() {
    static BODY: [u8; 176] = {
        let mut bytes = [0; 176];
        let mut i = 0;
        while i < bytes.len() {
            bytes[i] = i as u8;
            i += 1;
        }
        bytes
    };
    struct Checked<'a>(Io<'a>);
    impl DatagramTransport for Checked<'_> {
        type Error = ();
    }
    impl AsyncDatagramIo for Checked<'_> {
        async fn recv(&mut self, bytes: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.0.recv(bytes).await
        }
        async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let expected = self.0.accepted.get();
            let sent = self.0.send(peer, bytes).await?;
            let reply = crate::message::decode(bytes).unwrap();
            let block = reply.q_block2().next().unwrap().unwrap();
            assert_eq!(peer, PEER);
            assert_eq!(reply.ty(), Type::NonConfirmable);
            assert_eq!(reply.code(), Code::CONTENT);
            assert_eq!(reply.token(), Token::new(b"stream").unwrap());
            assert_eq!(block.num() as usize, expected);
            assert_eq!(block.szx(), 0);
            assert_eq!(block.more(), expected < 10);
            assert_eq!(reply.payload(), &BODY[expected * 16..(expected + 1) * 16]);
            assert_eq!(reply.size2(), Some(Ok(BODY.len() as u32)));
            assert_eq!(reply.etag().next(), Some(&b"v1"[..]));
            Ok(sent)
        }
    }
    for stop_after in [0, 3] {
        let ready = Cell::new(stop_after != 0);
        let accepted = Cell::new(0);
        let mut app = App::with_resources(
            Resources::<profiles::Constrained>::new()
                .routes::<1>()
                .block_wise::<true>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("q", get(|_| Response::content(&BODY).etag(b"v1")))
        .bind(Checked(Io {
            ready: &ready,
            accepted: &accepted,
        }))
        .unwrap();
        let q = BlockValue::new(0, true, 0).unwrap().encode();
        let options = [Opt::uri_path("q"), Opt::q_block2(&q)];
        let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(41))
            .with_token(Token::new(b"stream").unwrap())
            .with_options(&options);
        let mut wire = [0; 64];
        let n = encode(&request, &mut wire).unwrap();
        let rx = app.engine.acquire_rx().unwrap();
        app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
        let mut timer = Timer;
        let mut clock = || {
            ready.set(accepted.get() < stop_after);
            Ok::<_, ()>(10 + accepted.get() as u64)
        };
        assert!(once(app.progress_async(10, &mut clock, &mut timer, 100)).is_pending());
        assert_eq!(accepted.get(), stop_after);
        assert_eq!(app.engine.rx_occupied(), 0);
        assert_eq!(app.engine.tx_occupied(), 0);
        let slot = SlotId::from_index(0);
        if stop_after == 0 {
            assert!(app.engine.tx_body_transfer(slot).is_none());
            assert!(app.engine.tx_body_payload(slot).is_none());
            ready.set(true);
            assert!(matches!(
                once(app.progress_async(2010, &mut || Ok::<_, ()>(2010), &mut timer, 2110)),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(accepted.get(), 0);
            continue;
        }
        assert_eq!(
            app.engine.tx_body_transfer(slot).unwrap().window_mask(),
            0b111
        );
        assert_eq!(app.next_timeout(), Some(2013));
        ready.set(true);
        for (now, total) in [(2013, 10), (4013, 11)] {
            assert_eq!(app.next_timeout(), Some(now));
            assert!(matches!(
                once(app.progress_async(now, &mut || Ok::<_, ()>(now), &mut timer, now + 100)),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(accepted.get(), total);
        }
        assert!(app.engine.tx_body_transfer(slot).is_none());
        assert!(app.engine.tx_body_payload(slot).is_none());
    }
}

#[test]
fn cancelled_immediate_static_q_releases_snapshot_and_retries_exact_bytes() {
    static BODY: [u8; 64] = *b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-";
    fn static_body(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"static")
    }
    struct RecordingIo<'a> {
        inner: Io<'a>,
        second: &'a Cell<([u8; 128], usize)>,
        seen: &'a Cell<u8>,
    }
    impl DatagramTransport for RecordingIo<'_> {
        type Error = ();
    }
    impl AsyncDatagramIo for RecordingIo<'_> {
        async fn recv(&mut self, bytes: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.inner.recv(bytes).await
        }
        async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let reply = crate::message::decode(bytes).unwrap();
            let block = reply.q_block2().next().unwrap().unwrap();
            let num = block.num() as usize;
            assert!(num < 4);
            assert_eq!(reply.code(), Code::CONTENT);
            assert_eq!(reply.payload(), &BODY[num * 16..(num + 1) * 16]);
            assert_eq!(reply.etag().next(), Some(&b"static"[..]));
            assert_eq!(reply.size2(), Some(Ok(BODY.len() as u32)));
            assert_eq!(block.more(), num != 3);
            if num == 1 {
                let mut packet = [0; 128];
                packet[..bytes.len()].copy_from_slice(bytes);
                self.second.set((packet, bytes.len()));
            }
            let sent = self.inner.send(peer, bytes).await?;
            self.seen.set(self.seen.get() | (1 << num));
            Ok(sent)
        }
    }
    fn exercise<S: AppStorage<Token = Token>, const CALLS: usize>(
        mut app: App<profiles::Constrained, RecordingIo<'_>, 1, true, S, 0, CALLS>,
        ready: &Cell<bool>,
        accepted: &Cell<usize>,
        second: &Cell<([u8; 128], usize)>,
        seen: &Cell<u8>,
    ) {
        ready.set(true);
        accepted.set(0);
        second.set(([0; 128], 0));
        seen.set(0);
        let q = BlockValue::new(0, true, 0).unwrap().encode();
        let opts = [Opt::uri_path("q"), Opt::q_block2(&q)];
        let mut wire = [0; 64];
        let mut timer = Timer;
        for attempt in 0..2 {
            let request = Message::new(
                Type::NonConfirmable,
                Code::GET,
                MessageId::new(101 + attempt),
            )
            .with_token(Token::new(b"static").unwrap())
            .with_options(&opts);
            let n = encode(&request, &mut wire).unwrap();
            let rx = app.engine.acquire_rx().unwrap();
            app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
            let mut clock = || {
                if attempt == 0 && accepted.get() != 0 {
                    ready.set(false);
                }
                Ok::<_, ()>(10)
            };
            let (pending, pending_len) = second.get();
            {
                let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
                let result = progress
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()));
                if attempt == 0 {
                    assert!(result.is_pending());
                } else {
                    assert!(matches!(result, Poll::Ready(Ok(()))));
                }
            }
            assert_eq!(app.engine.rx_occupied(), 0);
            assert_eq!(app.engine.tx_occupied(), 0);
            for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
                let id = SlotId::from_index(index);
                assert!(app.engine.tx_body_payload(id).is_none());
                assert!(app.engine.tx_body_transfer(id).is_none());
            }
            if attempt == 0 {
                assert_eq!(accepted.get(), 1);
                assert_eq!(seen.get(), 1);
                assert_ne!(second.get().1, 0);
                ready.set(true);
            } else {
                assert_eq!(accepted.get(), 5);
                assert_eq!(seen.get(), 0b1111);
                let (retry, retry_len) = second.get();
                assert_eq!(retry_len, pending_len);
                // The fresh NON exchange gets new MIDs; payload/options stay exact.
                assert_eq!(&retry[..2], &pending[..2]);
                assert_eq!(&retry[4..retry_len], &pending[4..pending_len]);
            }
        }
    }

    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let second = Cell::new(([0; 128], 0));
    let seen = Cell::new(0);
    let builder = || {
        App::with_resources(
            Resources::<profiles::Constrained>::new()
                .routes::<1>()
                .block_wise::<true>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("q", get(static_body))
    };
    let io = || RecordingIo {
        inner: Io {
            ready: &ready,
            accepted: &accepted,
        },
        second: &second,
        seen: &seen,
    };
    exercise(
        builder().bind(io()).unwrap(),
        &ready,
        &accepted,
        &second,
        &seen,
    );
    #[cfg(feature = "alloc")]
    exercise(
        App::with_resources(
            Resources::<profiles::Constrained>::new()
                .routes::<1>()
                .block_wise::<true>()
                .allocated(usize::MAX),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("q", get(static_body))
        .bind(io())
        .unwrap(),
        &ready,
        &accepted,
        &second,
        &seen,
    );
}

#[test]
fn qblock1_missing_report_clock_failure_preserves_a_client_call_with_the_same_token() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut timer = Timer;
    let mut cx = Context::from_waker(Waker::noop());
    let call = {
        let mut send = pin!(app.get("remote").non().to(PEER).send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        match send.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(call)) => call,
            other => panic!("initial send: {other:?}"),
        }
    };
    // The remote peer independently chose the same token for an upload.
    let block = crate::message::BlockValue::new(0, true, 0)
        .unwrap()
        .encode();
    let size = crate::message::encode_uint(32);
    let opts = [
        Opt::uri_path("upload"),
        Opt::q_block1(&block),
        Opt::size1(&size),
        Opt::request_tag(b"body"),
    ];
    let put = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(901))
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(&[1; 16]);
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.encode_rx(rx, &put).unwrap();
    app.engine.set_rx_endpoint(rx, PEER).unwrap();
    let upload = app.engine.apply_q_block1_rx(rx).unwrap().id();
    app.engine.release_rx(rx).unwrap();
    let due = app
        .engine
        .note_q_receive(upload, 0)
        .unwrap()
        .q_receive()
        .unwrap()
        .next_timeout_ms();
    let mut samples = [Ok(due), Err(())].into_iter();
    let mut clock = || samples.next().unwrap();
    {
        let mut retry = pin!(app.progress_async(due, &mut clock, &mut timer, due + 1000));
        assert!(matches!(
            retry.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(
                AsyncIoError::ClockAfterSend(())
            ))))
        ));
    }
    assert_eq!(accepted.get(), 2);
    assert!(app.engine.rx_body_transfer(upload).is_none());
    assert!(app.take_response(call).is_none());
    let reply = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(902))
        .with_token(call.token())
        .with_payload(b"ok");
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.encode_rx(rx, &reply).unwrap();
    app.engine.set_rx_endpoint(rx, PEER).unwrap();
    let mut clock = || Ok::<_, ()>(due + 1);
    {
        let mut receive = pin!(app.progress_async(due + 1, &mut clock, &mut timer, due + 1000));
        assert!(matches!(
            receive.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"ok");
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn qblock1_async_reset_matches_only_an_accepted_missing_report() {
    struct ReportIo(Option<MessageId>);
    impl DatagramTransport for ReportIo {
        type Error = ();
    }
    impl AsyncDatagramIo for ReportIo {
        async fn recv(&mut self, _: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            pending().await
        }
        async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let report = crate::message::decode(bytes).unwrap();
            assert_eq!(peer, PEER);
            assert_eq!(report.code(), Code::REQUEST_ENTITY_INCOMPLETE);
            assert!(self.0.replace(report.message_id()).is_none());
            Ok(bytes.len())
        }
    }
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(ReportIo(None))
        .unwrap();
    let block = BlockValue::new(0, true, 0).unwrap().encode();
    let size = crate::message::encode_uint(32);
    let opts = [
        Opt::uri_path("upload"),
        Opt::q_block1(&block),
        Opt::size1(&size),
        Opt::request_tag(b"body"),
    ];
    let put = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(901))
        .with_options(&opts)
        .with_payload(&[1; 16]);
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.encode_rx(rx, &put).unwrap();
    app.engine.set_rx_endpoint(rx, PEER).unwrap();
    let upload = app.engine.apply_q_block1_rx(rx).unwrap().id();
    app.engine.release_rx(rx).unwrap();
    let before = app.engine.note_q_receive(upload, 0).unwrap();
    let due = before.q_receive().unwrap().next_timeout_ms();
    let mut timer = Timer;
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut clock = || Err(());
        let mut retry = pin!(app.progress_async(due, &mut clock, &mut timer, due + 1000));
        assert!(matches!(
            retry.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(
                AsyncIoError::ClockBeforeSend(())
            ))))
        ));
    }
    assert_eq!(app.engine.rx_body_transfer(upload), Some(before));
    assert!(app.transport().0.is_none());
    let mut clock = || Ok::<_, ()>(due + 20);
    {
        let mut retry = pin!(app.progress_async(due, &mut clock, &mut timer, due + 1000));
        assert!(matches!(retry.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    }
    let wait = app
        .engine
        .rx_body_transfer(upload)
        .unwrap()
        .q_receive()
        .unwrap();
    assert_eq!(
        wait,
        before.q_receive().unwrap().next_attempt(due + 20).unwrap()
    );
    let rst = Message::empty_rst(app.transport().0.unwrap());
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.encode_rx(rx, &rst).unwrap();
    app.engine.set_rx_endpoint(rx, PEER).unwrap();
    {
        let mut receive = pin!(app.progress_async(due + 20, &mut clock, &mut timer, due + 1000));
        assert!(matches!(
            receive.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    assert!(app.engine.rx_body_transfer(upload).is_none());
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn qblock2_async_accepted_repair_clock_failure_retires_download() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut timer = Timer;
    let mut cx = Context::from_waker(Waker::noop());
    let call = {
        let mut send = pin!(app.get("large").q_block2().non().to(PEER).send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        match send.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(call)) => call,
            other => panic!("initial send: {other:?}"),
        }
    };
    let block = BlockValue::new(0, true, 0).unwrap().encode();
    let size = crate::message::encode_uint(32);
    let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&block)];
    let response = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(303))
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(&[1; 16]);
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.encode_rx(rx, &response).unwrap();
    app.engine.set_rx_endpoint(rx, PEER).unwrap();
    {
        let mut clock = || Ok::<_, ()>(0);
        let mut receive = pin!(app.progress_async(0, &mut clock, &mut timer, 1000));
        assert!(matches!(
            receive.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(app.engine.rx_body_occupied_hint(), Some(1));
    let due = u64::from(crate::message::QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    let mut samples = [Ok(due), Err(())].into_iter();
    let mut clock = || samples.next().unwrap();
    {
        let mut retry = pin!(app.progress_async(due, &mut clock, &mut timer, due + 1000));
        assert!(matches!(
            retry.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(
                AsyncIoError::ClockAfterSend(())
            ))))
        ));
    }
    assert_eq!(accepted.get(), 2);
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        CallFailure::ContinuationFailed
    );
    assert_eq!(app.engine.rx_body_occupied_hint(), Some(0));
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn accepted_retry_with_failed_clock_retires_call_without_automatic_resend() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut timer = Timer;
    let call = {
        let mut send = pin!(app.get("remote").to(PEER).send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        match send.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(call)) => call,
            other => panic!("initial send: {other:?}"),
        }
    };
    let mut samples = [Ok(3000), Err(())].into_iter();
    let mut clock = || samples.next().unwrap();
    let mut timer = Timer;
    {
        let mut retry = pin!(app.progress_async(3000, &mut clock, &mut timer, 4000));
        assert!(matches!(
            retry.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(
                AsyncIoError::ClockAfterSend(())
            ))))
        ));
    }
    assert_eq!(accepted.get(), 2);
    assert_eq!(app.engine.tx_occupied(), 0);
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::ContinuationFailed))
    ));
    let mut clock = || Ok::<_, ()>(3001);
    let mut progress = pin!(app.progress_async(3001, &mut clock, &mut timer, 4000));
    assert!(matches!(
        progress
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(accepted.get(), 2);
}

#[test]
fn deadline_refusal_preserves_exact_retry_snapshot() {
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut timer = Timer;
    {
        let mut send = pin!(app.get("remote").to(PEER).send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        assert!(matches!(
            send.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(_))
        ));
    }
    let before = app.engine.peek_retransmit(3000).unwrap();
    let mut timer = Timer;
    let mut clock = || Ok::<_, ()>(3000);
    {
        let mut retry = pin!(app.progress_async(3000, &mut clock, &mut timer, 3000));
        assert!(matches!(
            retry.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(AsyncIoError::Deadline))))
        ));
    }
    assert_eq!(app.engine.peek_retransmit(3000), Some(before));
    assert_eq!(accepted.get(), 1);
}

#[cfg(feature = "oscore")]
#[test]
fn cancelled_protected_qblock1_reissue_flushes_consumed_report_before_next_ingress() {
    use crate::oscore::{DeriveParams, SecurityContext};
    use crate::storage::BodyTag;

    let context = |sender: &[u8], recipient: &[u8]| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[7; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .oscore(context(&[1], &[2]))
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut timer = Timer;
    let mut cx = Context::from_waker(Waker::noop());
    let other = {
        let mut send = pin!(
            app.get("other")
                .non()
                .to(Endpoint::v4([192, 0, 2, 9], 5683))
                .send_async(0, || Ok::<_, ()>(0), &mut timer)
        );
        match send.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(call)) => call,
            result => panic!("unrelated Call: {result:?}"),
        }
    };
    let tag = BodyTag::new(b"report").unwrap();
    let call = {
        let mut send = pin!(
            app.put("upload")
                .non()
                .q_block1()
                .request_tag(tag)
                .payload(&[7; 1500])
                .to(PEER)
                .send_async(0, || Ok::<_, ()>(0), &mut timer)
        );
        match send.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(call)) => call,
            result => panic!("initial Q-Block1 upload: {result:?}"),
        }
    };
    let key = BlockKey::new(call.token(), PEER).with_identity(tag);
    assert!(app.engine.lookup_tx_body(key).is_some());
    let request = app.oscore().unwrap().lookup(call.token()).unwrap();
    let format = ContentFormat::MISSING_BLOCKS.encode();
    let opts = [Opt::content_format(&format)];
    let report = Message::new(
        Type::NonConfirmable,
        Code::REQUEST_ENTITY_INCOMPLETE,
        MessageId::new(500),
    )
    .with_token(call.token())
    .with_options(&opts)
    .with_payload(&[0]);
    let mut wire = [0; 128];
    let len = context(&[2], &[1])
        .protect_response_with_piv(&report, request, &mut wire)
        .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..len], PEER).unwrap();

    ready.set(false);
    let sent = accepted.get();
    let next_piv = app.oscore().unwrap().sender_seq();
    let mut clock = || Ok::<_, ()>(1);
    {
        let mut progress = pin!(app.progress_with_oscore_checkpoint_async(
            1,
            &mut clock,
            &mut timer,
            100,
            |checkpoint| {
                assert_eq!(checkpoint.parts(), (0, 0));
                true
            }
        ));
        assert!(progress.as_mut().poll(&mut cx).is_pending());
    }
    // The reissue consumed a sender sequence before blocking on the transport.
    assert_eq!(app.oscore().unwrap().sender_seq(), next_piv + 1);
    assert_eq!(accepted.get(), sent);
    assert_eq!(app.oscore().unwrap().replay_checkpoint().parts(), (0, 1));
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::ContinuationFailed))
    ));
    assert!(app.engine.lookup_tx_body(key).is_none());
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);

    // A refused replay checkpoint must leave the next datagram queued.
    let ping = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(ping, &[0x40, 0, 0, 9], PEER).unwrap();
    ready.set(true);
    for persist in [false, true] {
        let mut commits = 0;
        {
            let mut progress = pin!(app.progress_with_oscore_checkpoint_async(
                1,
                &mut clock,
                &mut timer,
                100,
                |checkpoint| {
                    assert_eq!(checkpoint.parts(), (0, 1));
                    commits += 1;
                    persist
                }
            ));
            let result = progress.as_mut().poll(&mut cx);
            if persist {
                assert!(matches!(result, Poll::Ready(Ok(()))));
            } else {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(Error::OscoreCheckpointFailed))
                ));
            }
        }
        assert_eq!(commits, 1);
        assert_eq!(accepted.get(), sent + usize::from(persist));
        assert_eq!(app.engine.access_rx(ping).is_err(), persist);
    }
    assert!(app.cancel(other));
}

#[cfg(feature = "oscore")]
#[test]
fn shared_association_barrier_precedes_effects_and_rejects_restored_replay() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let make = |sender: &[u8], recipient: &[u8]| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[7; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let build = || {
        App::with_resources(crate::resources::SmallDevice::new().associations::<2>())
            .deterministic_for_tests()
            .require_associations()
            .require_oscore_checkpoint()
            .bind(Io {
                ready: &ready,
                accepted: &accepted,
            })
            .unwrap()
    };
    let mut app = build();
    let owner = app
        .install_association(PEER, [1; 32], 9, &mut Some(make(&[0], &[1])))
        .unwrap();
    let other = app
        .install_association(
            Endpoint::v4([192, 0, 2, 9], 5683),
            [2; 32],
            10,
            &mut Some(make(&[0], &[2])),
        )
        .unwrap();
    let mut sender = make(&[1], &[0]);
    let options = [Opt::uri_path("effect")];
    let request =
        Message::new(Type::Confirmable, Code::POST, MessageId::new(7)).with_options(&options);
    let mut wire = [0; 256];
    let n = sender.protect_request(&request, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    let mut initial = None;
    let mut consumed = None;
    let mut saw_other = false;
    let mut effects = 0;
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;
    {
        let mut progress = pin!(app.progress_with_association_checkpoint_async(
            10,
            &mut clock,
            &mut timer,
            100,
            |association, checkpoint| {
                if association == Some(owner) {
                    if initial.is_none() {
                        initial = Some(checkpoint);
                        true
                    } else {
                        consumed = Some(checkpoint);
                        false
                    }
                } else {
                    assert_eq!(association, Some(other));
                    saw_other = true;
                    true
                }
            },
            |_, _| {
                effects += 1;
                Response::changed()
            }
        ));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(Error::OscoreCheckpointFailed))
        ));
    }
    assert_eq!(effects, 0);
    assert_eq!(accepted.get(), 0);
    assert!(saw_other);
    assert_ne!(initial, consumed);
    assert_eq!(app.engine.rx_occupied(), 0);
    let mut restored = make(&[0], &[1]);
    restored.restore_replay(consumed.unwrap()).unwrap();
    restored.restore_sender_reservation(64).unwrap();
    restored
        .reserve_sender_sequences(64, |_| Ok::<_, ()>(()))
        .unwrap();
    let mut restarted = build();
    restarted
        .install_association(PEER, [1; 32], 9, &mut Some(restored))
        .unwrap();
    let rx = restarted.engine.acquire_rx().unwrap();
    restarted.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(restarted.progress_with_association_checkpoint_async(
            10,
            &mut clock,
            &mut timer,
            100,
            |association, _| {
                assert_eq!(association.unwrap().epoch(), 9);
                true
            },
            |_, _| panic!("restored replay must not repeat the effect")
        ));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(accepted.get(), 0);
}

#[test]
fn already_due_work_does_not_hide_later_send_deadline() {
    let ready = Cell::new(false);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    for (token, due_ms) in [(1, 10), (2, 50)] {
        app.engine
            .insert_observe(
                ObserveInterest::new(Token::new(&[token]).unwrap(), PEER)
                    .with_lifetime(Some(crate::storage::ObserveLifetime::MaxAge { due_ms })),
            )
            .unwrap();
    }
    assert_eq!(app.next_timeout(), Some(10));
    assert_eq!(app.next_timeout_after(Some(10)), Some(50));
    assert_eq!(app.async_send_deadline(10, 100), 50);
    assert_eq!(app.async_send_deadline(10, 30), 30);
}

#[test]
fn expired_non_hold_does_not_keep_idle_app_ready() {
    let ready = Cell::new(false);
    let accepted = Cell::new(0);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let mut row = ObserveInterest::new(Token::EMPTY, PEER);
    row.record_notify(0, MessageId::new(42), false);
    let until_ms = match row.notify_hold().unwrap() {
        crate::storage::ObserveNotifyHold::Non { until_ms, .. } => until_ms,
        _ => unreachable!(),
    };
    app.engine.insert_observe(row).unwrap();
    assert_eq!(app.next_timeout(), None);
    assert_eq!(app.next_timeout_after(Some(0)), Some(until_ms));
    assert_eq!(app.next_timeout_after(Some(until_ms)), None);
    assert_eq!(app.next_poll_at(until_ms), None);
}

#[test]
fn delayed_non_notification_commits_hold_and_max_age_at_acceptance() {
    let ready = Cell::new(false);
    let accepted = Cell::new(0);
    let now = Cell::new(10);
    let mut app = App::with_resources(crate::resources::SmallDevice::new())
        .deterministic_for_tests()
        .allow_unprotected()
        .route("obs", get(handler).observe(snapshot))
        .bind(Io {
            ready: &ready,
            accepted: &accepted,
        })
        .unwrap();
    let resource = app.site.observe_resource(&["obs"]);
    let id = app
        .engine
        .insert_observe(ObserveInterest::new(Token::EMPTY, PEER).with_resource(resource))
        .unwrap();
    let mut clock = || Ok::<_, ()>(now.get());
    let mut timer = Timer;
    {
        let mut notification = pin!(app.notify_async(
            10,
            &["obs"],
            Response::content(b"delayed").max_age(10),
            &mut clock,
            &mut timer,
            10_000
        ));
        assert!(
            notification
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        now.set(5000);
        ready.set(true);
        assert!(matches!(
            notification
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(1))
        ));
    }
    assert_eq!(accepted.get(), 1);
    let interest = app.engine.observe_interest(id).unwrap();
    assert!(matches!(
        interest.notify_hold(),
        Some(crate::storage::ObserveNotifyHold::Non { until_ms: 8000, .. })
    ));
    assert_eq!(interest.lifetime().unwrap().due_ms(), 15_000);
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn cancelled_client_con_ack_through_progress_retires_call_and_rejects_replay() {
    struct RecordingIo<'a> {
        inner: Io<'a>,
        last: &'a Cell<([u8; 64], usize)>,
    }
    impl DatagramTransport for RecordingIo<'_> {
        type Error = ();
    }
    impl AsyncDatagramIo for RecordingIo<'_> {
        async fn recv(&mut self, bytes: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.inner.recv(bytes).await
        }
        async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let mut wire = [0; 64];
            wire[..bytes.len()].copy_from_slice(bytes);
            self.last.set((wire, bytes.len()));
            self.inner.send(peer, bytes).await
        }
    }

    const OTHER_PEER: Endpoint = Endpoint::v4([192, 0, 2, 9], 5683);
    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let last = Cell::new(([0; 64], 0));
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordingIo {
            inner: Io {
                ready: &ready,
                accepted: &accepted,
            },
            last: &last,
        })
        .unwrap();
    let mut timer = Timer;
    // Keep an unrelated live Call without occupying the ACK's control slot.
    let other = {
        let mut send = pin!(app.get("other").to(OTHER_PEER).non().send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        match send.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(call)) => call,
            result => panic!("other call: {result:?}"),
        }
    };
    let call = {
        let mut send = pin!(app.get("remote").to(PEER).send_async(
            0,
            || Ok::<_, ()>(0),
            &mut timer
        ));
        match send.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(call)) => call,
            result => panic!("client call: {result:?}"),
        }
    };
    assert_eq!(accepted.get(), 2);
    assert_eq!(app.engine.tx_occupied(), 1);

    let mid = MessageId::new(70);
    let response = Message::new(Type::Confirmable, Code::CONTENT, mid)
        .with_token(call.token())
        .with_payload(b"reply");
    let mut wire = [0; 64];
    let n = encode(&response, &mut wire).unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    ready.set(false);
    let mut clock = || Ok::<_, ()>(10);
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let (pending, len) = last.get();
        let ack = crate::message::decode(&pending[..len]).unwrap();
        assert!(ack.is_empty_ack());
        assert_eq!(ack.message_id(), mid);
        assert_eq!(accepted.get(), 2);
    }

    assert!(app.engine.access_rx(rx).is_err());
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(accepted.get(), 2, "the pending ACK was never accepted");
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::ContinuationFailed))
    ));
    assert!(app.take_response(other).is_none());

    // An unaccepted ACK must not earn dedup admission or a cached ACK replay.
    let retry_rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(retry_rx, &wire[..n], PEER).unwrap();
    ready.set(true);
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let (sent, len) = last.get();
    let reset = crate::message::decode(&sent[..len]).unwrap();
    assert!(
        reset.is_empty_rst(),
        "cancelled response must not replay an ACK"
    );
    assert_eq!(reset.message_id(), mid);
    assert_eq!(accepted.get(), 3);
    assert!(app.engine.access_rx(retry_rx).is_err());
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    assert!(app.take_response(call).is_none());
    assert!(app.take_response(other).is_none());
    assert!(app.cancel(other), "the unrelated Call remains active");
    assert!(matches!(
        app.take_response(other),
        Some(Err(CallFailure::Cancelled))
    ));
}

#[test]
fn async_discovery_accept_etag_and_critical_non_reset() {
    struct Rec<'a> {
        inner: Io<'a>,
        last: &'a Cell<([u8; 256], usize)>,
    }
    impl DatagramTransport for Rec<'_> {
        type Error = ();
        fn fill_random(&mut self, bytes: &mut [u8]) -> bool {
            self.inner.fill_random(bytes)
        }
    }
    impl AsyncDatagramIo for Rec<'_> {
        async fn recv(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.inner.recv(buf).await
        }
        async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let mut copy = [0u8; 256];
            copy[..bytes.len()].copy_from_slice(bytes);
            self.last.set((copy, bytes.len()));
            self.inner.send(dest, bytes).await
        }
    }

    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let last = Cell::new(([0u8; 256], 0usize));
    let mut app = App::with_resources(crate::resources::SmallDevice::new())
        .deterministic_for_tests()
        .allow_unprotected()
        .route("sensors/temp", get(handler))
        .well_known_core()
        .bind(Rec {
            inner: Io {
                ready: &ready,
                accepted: &accepted,
            },
            last: &last,
        })
        .unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;

    let mut run_one = |wire: &[u8]| {
        let rx = app.engine.acquire_rx().unwrap();
        app.engine.write_rx(rx, wire, PEER).unwrap();
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    };

    // 1. Initial GET /.well-known/core -> 2.05 Content with ETag.
    let mut wire = [0u8; 128];
    let opts = [Opt::uri_path(".well-known"), Opt::uri_path("core")];
    let n = encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(1))
            .with_token(Token::from_checked(&[1]))
            .with_options(&opts),
        &mut wire,
    )
    .unwrap();
    run_one(&wire[..n]);
    let (buf, len) = last.get();
    let resp = crate::message::decode(&buf[..len]).unwrap();
    assert_eq!(resp.code(), Code::CONTENT);
    let etag: [u8; 4] = resp.etag().next().unwrap().try_into().unwrap();

    // 2. Mismatched Accept -> 4.06 Not Acceptable.
    let opts = [
        Opt::uri_path(".well-known"),
        Opt::uri_path("core"),
        Opt::new(crate::message::OptionNumber::ACCEPT, &[0]),
    ];
    let n = encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(2))
            .with_token(Token::from_checked(&[2]))
            .with_options(&opts),
        &mut wire,
    )
    .unwrap();
    run_one(&wire[..n]);
    let (buf, len) = last.get();
    let resp = crate::message::decode(&buf[..len]).unwrap();
    assert_eq!(resp.code(), Code::NOT_ACCEPTABLE);

    // 3. Matching ETag -> 2.03 Valid.
    let opts = [
        Opt::etag(&etag),
        Opt::uri_path(".well-known"),
        Opt::uri_path("core"),
    ];
    let n = encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(3))
            .with_token(Token::from_checked(&[3]))
            .with_options(&opts),
        &mut wire,
    )
    .unwrap();
    run_one(&wire[..n]);
    let (buf, len) = last.get();
    let resp = crate::message::decode(&buf[..len]).unwrap();
    assert_eq!(resp.code(), Code::VALID);
    assert_eq!(resp.etag().next(), Some(etag.as_slice()));

    // 4. NON request with malformed Accept (> 2 bytes) -> Empty Reset.
    let opts = [
        Opt::uri_path(".well-known"),
        Opt::uri_path("core"),
        Opt::new(crate::message::OptionNumber::ACCEPT, &[0, 0, 40]),
    ];
    let n = encode(
        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(4))
            .with_token(Token::from_checked(&[4]))
            .with_options(&opts),
        &mut wire,
    )
    .unwrap();
    run_one(&wire[..n]);
    let (buf, len) = last.get();
    let resp = crate::message::decode(&buf[..len]).unwrap();
    assert!(resp.is_empty_rst());
    assert_eq!(resp.message_id(), MessageId::new(4));
    assert_eq!(app.engine.rx_occupied(), 0);
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn async_client_rejects_request_only_and_repeated_block_critical_options() {
    struct Rec<'a> {
        inner: Io<'a>,
        last: &'a Cell<([u8; 256], usize)>,
    }
    impl DatagramTransport for Rec<'_> {
        type Error = ();
        fn fill_random(&mut self, bytes: &mut [u8]) -> bool {
            self.inner.fill_random(bytes)
        }
    }
    impl AsyncDatagramIo for Rec<'_> {
        async fn recv(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), ()> {
            self.inner.recv(buf).await
        }
        async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
            let mut copy = [0u8; 256];
            copy[..bytes.len()].copy_from_slice(bytes);
            self.last.set((copy, bytes.len()));
            self.inner.send(dest, bytes).await
        }
    }

    let ready = Cell::new(true);
    let accepted = Cell::new(0);
    let last = Cell::new(([0u8; 256], 0usize));
    let mut app = App::with_resources(crate::resources::SmallDevice::new())
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(Rec {
            inner: Io {
                ready: &ready,
                accepted: &accepted,
            },
            last: &last,
        })
        .unwrap();
    let mut clock = || Ok::<_, ()>(10);
    let mut timer = Timer;

    let call = {
        let mut req = pin!(
            app.get("value")
                .to(PEER)
                .send_async(10, &mut clock, &mut timer)
        );
        match req.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(call)) => call,
            _ => panic!("expected immediate async send"),
        }
    };

    // 1. CON response with request-only Uri-Path -> Empty Reset, Call remains active.
    let (req_buf, req_len) = last.get();
    let req_mid = crate::message::decode(&req_buf[..req_len])
        .unwrap()
        .message_id();
    let bad_opts = [Opt::uri_path("value")];
    let mut wire = [0u8; 128];
    let n = encode(
        &Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(901))
            .with_token(call.token())
            .with_options(&bad_opts)
            .with_payload(b"bad"),
        &mut wire,
    )
    .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let (sent, len) = last.get();
    let rst = crate::message::decode(&sent[..len]).unwrap();
    assert!(rst.is_empty_rst());
    assert_eq!(rst.message_id(), MessageId::new(901));
    assert!(app.take_response(call).is_none());

    // 2. CON response with repeated Block2 -> Empty Reset, Call remains active.
    let b0 = crate::message::BlockValue::from_size(0, false, 16)
        .unwrap()
        .encode();
    let b1 = crate::message::BlockValue::from_size(1, false, 16)
        .unwrap()
        .encode();
    let dup_b2 = [Opt::block2(&b0), Opt::block2(&b1)];
    let n = encode(
        &Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(902))
            .with_token(call.token())
            .with_options(&dup_b2)
            .with_payload(b"bad"),
        &mut wire,
    )
    .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let (sent, len) = last.get();
    let rst = crate::message::decode(&sent[..len]).unwrap();
    assert!(rst.is_empty_rst());
    assert_eq!(rst.message_id(), MessageId::new(902));
    assert!(app.take_response(call).is_none());

    // 3. NON response with mixed Block1 + Q-Block2 -> dropped silently.
    let before_sends = accepted.get();
    let mixed = [Opt::block1(&b0), Opt::q_block2(&b0)];
    let n = encode(
        &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(903))
            .with_token(call.token())
            .with_options(&mixed)
            .with_payload(b"bad"),
        &mut wire,
    )
    .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(accepted.get(), before_sends);
    assert!(app.take_response(call).is_none());

    // 4. Piggybacked ACK with request-only Uri-Path -> retires pending CON retry without delivery.
    let n = encode(
        &Message::new(Type::Acknowledgement, Code::CONTENT, req_mid)
            .with_token(call.token())
            .with_options(&bad_opts)
            .with_payload(b"bad"),
        &mut wire,
    )
    .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(app.engine.tx_occupied(), 0, "matching ACK stops RTO");
    assert!(app.take_response(call).is_none());

    // 5. Valid NON response still completes the Call cleanly.
    let n = encode(
        &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(904))
            .with_token(call.token())
            .with_payload(b"ok"),
        &mut wire,
    )
    .unwrap();
    let rx = app.engine.acquire_rx().unwrap();
    app.engine.write_rx(rx, &wire[..n], PEER).unwrap();
    {
        let mut progress = pin!(app.progress_async(10, &mut clock, &mut timer, 100));
        assert!(matches!(
            progress
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    }
    let resp = app.take_response(call).unwrap().unwrap();
    assert_eq!(resp.code(), Code::CONTENT);
    assert_eq!(resp.payload(), b"ok");
}
