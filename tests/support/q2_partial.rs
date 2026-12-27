use super::*;
use coaptic::CallFailure;

coaptic::memory_profile! {
    Single {
        rx_datagram: (4, 1280), tx_datagram: (4, 1280),
        rx_body: (1, 4096), tx_body: (1, 4096),
        dedup: 8, observe: 1,
    }
}
type Reader = App<Single, Io, 1, true>;

fn peer() -> Reader {
    App::with_resources(
        Resources::<Single>::new()
            .routes::<1>()
            .block_wise::<true>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route(
        "data",
        coaptic::get(|req| {
            let reply = Response::content(&BODY[..2819]).etag(b"one");
            match req.uri_query().next().unwrap().unwrap() {
                "zero" => reply.max_age(0),
                "short" => reply.max_age(1),
                "five" => reply.max_age(5),
                "long" => reply.max_age(180),
                "default" => reply,
                _ => unreachable!(),
            }
        }),
    )
    .bind(Io::default())
    .unwrap()
}

fn step(app: &mut Reader, now: u64, frame: Option<Frame>, asynchronous: bool) {
    app.transport_mut().incoming = frame;
    if asynchronous {
        if frame.is_some() {
            // A timer due at the same instant wins before ingress is buffered.
            let mut wake = ready(app.wait_async(now, &mut Timer, std::future::pending())).unwrap();
            if wake == coaptic::app::AppWake::Ready {
                ready(app.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10))
                    .unwrap();
                wake = ready(app.wait_async(now, &mut Timer, std::future::pending())).unwrap();
            }
            assert_eq!(wake, coaptic::app::AppWake::Ingress);
        }
        ready(app.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10)).unwrap();
    } else {
        app.poll(now).unwrap();
    }
}

fn check_expiry(protected: bool, asynchronous: bool, query: &str, end: u64) {
    let mut client = peer();
    let mut server = peer();
    #[cfg(feature = "oscore")]
    if protected {
        client.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
        server.set_oscore(&mut Some(context(&[2], &[1]))).unwrap();
    }
    without_allocating(|| {
        let start = |client: &mut Reader, server: &mut Reader, now| {
            let request = client.get("data").to(PEER).query(query).non().q_block2();
            let call = if asynchronous {
                ready(request.send_async(now, || Ok::<_, ()>(now), &mut Timer)).unwrap()
            } else {
                request.send(now).unwrap()
            };
            let frame = client.transport_mut().take().unwrap();
            assert_eq!(
                decode(&frame.bytes[..frame.len])
                    .unwrap()
                    .oscore()
                    .is_some(),
                protected
            );
            step(server, now + 1, Some(frame), asynchronous);
            assert_eq!(server.transport().len, 3);
            call
        };
        let call = start(&mut client, &mut server, 0);
        step(&mut client, 2, server.transport_mut().take(), asynchronous);
        let late = server.transport_mut().take();
        step(&mut client, 2, server.transport_mut().take(), asynchronous);
        for due in [4002, 12002, 28002, 60002] {
            if due >= end {
                break;
            }
            assert_eq!(client.next_timeout(), Some(due));
            step(&mut client, due, None, asynchronous);
            assert_eq!(client.transport().len, 1);
            client.transport_mut().take().unwrap();
        }
        assert_eq!(client.next_timeout(), Some(end));
        step(&mut client, end - 1, None, asynchronous);
        assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 1);
        step(&mut client, end, None, asynchronous);
        assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 0);
        assert_eq!(client.transport().len, 0);
        assert_eq!(
            client.take_response(call).unwrap().unwrap_err(),
            CallFailure::TimedOut
        );
        assert_eq!(client.next_timeout(), None);

        let next = start(&mut client, &mut server, end + 1);
        step(
            &mut client,
            end + 3,
            server.transport_mut().take(),
            asynchronous,
        );
        step(&mut client, end + 4, late, asynchronous);
        assert!(client.take_response(call).is_none());
        assert!(client.take_response(next).is_none());
        while let Some(frame) = server.transport_mut().take() {
            step(&mut client, end + 5, Some(frame), asynchronous);
        }
        assert_eq!(
            client.take_response(next).unwrap().unwrap().body(),
            Some(&BODY[..2819])
        );
        assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 0);
    });
}

#[test]
fn partial_reply_expires_before_repair_and_reuses_the_only_body() {
    for asynchronous in [false, true] {
        for (query, end) in [
            ("short", 1002),
            ("five", 5002),
            ("default", 60002),
            ("long", 124002),
        ] {
            check_expiry(false, asynchronous, query, end);
            #[cfg(feature = "oscore")]
            check_expiry(true, asynchronous, query, end);
        }
    }
}

#[test]
fn zero_age_and_a_competing_reply_on_the_expiry_poll_reuse_the_slot() {
    for asynchronous in [false, true] {
        for (query, end) in [("zero", 2), ("short", 1002)] {
            let mut client = peer();
            let mut server = peer();
            without_allocating(|| {
                let mut request = |client: &mut Reader, query: &str| {
                    let call = client
                        .get("data")
                        .to(PEER)
                        .query(query)
                        .non()
                        .q_block2()
                        .send(0)
                        .unwrap();
                    step(&mut server, 1, client.transport_mut().take(), asynchronous);
                    let frames =
                        std::array::from_fn::<_, 3, _>(|_| server.transport_mut().take().unwrap());
                    (call, frames)
                };
                let (first, old) = request(&mut client, query);
                let (rival, next) = request(&mut client, "five");
                step(&mut client, 2, Some(old[0]), asynchronous);
                assert_eq!(
                    client.storage_usage().rx_body.unwrap().occupied,
                    usize::from(end > 2)
                );
                step(&mut client, end, Some(next[0]), asynchronous);
                assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 1);
                step(&mut client, end, Some(old[1]), asynchronous);
                for frame in &next[1..] {
                    step(&mut client, end + 1, Some(*frame), asynchronous);
                }
                assert_eq!(
                    client.take_response(first).unwrap().unwrap_err(),
                    CallFailure::TimedOut
                );
                assert_eq!(
                    client.take_response(rival).unwrap().unwrap().body(),
                    Some(&BODY[..2819])
                );
                assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 0);
            });
        }
    }
}

fn encode_notification(
    token: coaptic::message::Token,
    age_secs: u32,
    mid: u16,
    seq: Option<u8>,
    version: u8,
    num: u32,
    encode: impl FnOnce(&coaptic::message::Message<'_>, &mut [u8]) -> usize,
) -> Option<Frame> {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, OptionsBuilder, Type, encode_uint,
    };
    let tag = [version];
    let serial = encode_uint(u32::from(seq.unwrap_or_default()));
    let age = encode_uint(age_secs);
    let size = encode_uint(48);
    let q = BlockValue::from_size(num, num != 2, 16).unwrap().encode();
    let mut options = OptionsBuilder::<5>::new();
    options.push(Opt::etag(&tag)).unwrap();
    if seq.is_some() {
        options.push(Opt::observe(&serial)).unwrap();
    }
    options.push(Opt::max_age(&age)).unwrap();
    options.push(Opt::size2(&size)).unwrap();
    options.push(Opt::q_block2(&q)).unwrap();
    let payload = [tag[0]; 16];
    let msg = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(mid))
        .with_token(token)
        .with_options(options.as_slice())
        .with_payload(&payload);
    let mut frame = Frame::default();
    frame.len = encode(&msg, &mut frame.bytes);
    Some(frame)
}

fn notification(
    call: coaptic::Call,
    age_secs: u32,
    mid: u16,
    seq: Option<u8>,
    num: u32,
) -> Option<Frame> {
    encode_notification(
        call.token(),
        age_secs,
        mid,
        seq,
        seq.unwrap_or(1),
        num,
        |msg, bytes| coaptic::message::encode(msg, bytes).unwrap(),
    )
}

#[test]
fn a_late_fragment_after_the_observe_ordering_window_cannot_revive_an_expired_body() {
    for asynchronous in [false, true] {
        let mut app = peer();
        without_allocating(|| {
            let call = app
                .get("data")
                .observe()
                .q_block2()
                .non()
                .to(PEER)
                .send(0)
                .unwrap();
            app.transport_mut().take().unwrap();
            let packet = |mid, seq, num| notification(call, 1, mid, Some(seq), num);
            step(&mut app, 2, packet(11, 1, 0), asynchronous);
            step(&mut app, 1002, None, asynchronous);
            step(&mut app, 130002, packet(12, 1, 1), asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            // A different representation can still reset the serial after 128 s.
            for num in 0..3 {
                step(
                    &mut app,
                    130003,
                    packet(20 + num as u16, 0, num),
                    asynchronous,
                );
            }
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(&[0; 48][..])
            );
            assert!(app.cancel(call));
        });
    }
}

#[cfg(feature = "oscore")]
#[test]
fn protected_expired_body_stays_retired_across_fresh_response_ivs() {
    for asynchronous in [false, true] {
        let mut app = peer();
        app.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
        let mut server = context(&[2], &[1]);
        without_allocating(|| {
            let call = app
                .get("data")
                .observe()
                .q_block2()
                .non()
                .to(PEER)
                .send(0)
                .unwrap();
            let req = app.transport_mut().take().unwrap();
            let (_, binding) = server
                .unprotect_request(&decode(&req.bytes[..req.len]).unwrap(), &mut [0; 1280])
                .unwrap();
            let mut packet = |mid, seq, num| {
                encode_notification(call.token(), 1, mid, Some(seq), seq, num, |msg, bytes| {
                    server
                        .protect_response_with_piv(msg, binding, bytes)
                        .unwrap()
                })
            };
            step(&mut app, 2, packet(11, 1, 0), asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 1);
            step(&mut app, 1002, None, asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            step(&mut app, 1003, packet(12, 1, 1), asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            assert!(app.take_response(call).is_none());
            for num in [2, 0, 1] {
                step(
                    &mut app,
                    1004,
                    packet(20 + num as u16, 2, num),
                    asynchronous,
                );
            }
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(&[2; 48][..])
            );
            assert!(app.cancel(call));
        });
    }
}

#[cfg(feature = "oscore")]
fn protected_replacement(asynchronous: bool, expire: bool, collect: bool) {
    let mut app = peer();
    app.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
    let mut server = context(&[2], &[1]);
    without_allocating(|| {
        let call = app
            .get("data")
            .observe()
            .q_block2()
            .non()
            .to(PEER)
            .send(0)
            .unwrap();
        let req = app.transport_mut().take().unwrap();
        let (_, binding) = server
            .unprotect_request(&decode(&req.bytes[..req.len]).unwrap(), &mut [0; 1280])
            .unwrap();
        let mut packet = |mid, seq, tag, num| {
            encode_notification(call.token(), 1, mid, Some(seq), tag, num, |msg, bytes| {
                server
                    .protect_response_with_piv(msg, binding, bytes)
                    .unwrap()
            })
        };
        step(&mut app, 2, packet(10, 1, 1, 0), asynchronous);
        if expire {
            step(&mut app, 1002, None, asynchronous);
            step(&mut app, 1003, packet(11, 1, 1, 1), asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        } else {
            step(&mut app, 3, packet(11, 1, 1, 1), asynchronous);
            step(&mut app, 4, packet(12, 1, 1, 2), asynchronous);
            if collect {
                assert_eq!(
                    app.take_response(call).unwrap().unwrap().body(),
                    Some(&[1; 48][..])
                );
            }
        }
        // Seal before the new notification, then deliver it afterwards.
        // The previous Partial IV must not displace the new assembly.
        let delayed = packet(13, 1, 1, 2);
        let tag = if expire { 1 } else { 2 };
        step(&mut app, 1100, packet(20, 2, tag, 0), asynchronous);
        assert_eq!(app.next_timeout(), Some(2100));
        step(&mut app, 1101, delayed, asynchronous);
        step(&mut app, 1102, packet(21, 2, tag, 1), asynchronous);
        assert!(app.take_response(call).is_none());
        step(&mut app, 1103, packet(22, 2, tag, 2), asynchronous);
        assert_eq!(
            app.take_response(call).unwrap().unwrap().body(),
            Some(&[tag; 48][..])
        );
        // A new authenticated notification can return to an earlier value.
        for num in 0..3 {
            step(
                &mut app,
                1200,
                packet(30 + num as u16, 3, 1, num),
                asynchronous,
            );
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap().body(),
            Some(&[1; 48][..])
        );
        assert!(app.cancel(call));
    });
}

#[cfg(feature = "oscore")]
#[test]
fn fresh_protected_block_zero_can_restart_an_expired_etag() {
    for asynchronous in [false, true] {
        protected_replacement(asynchronous, true, false);
    }
}

#[cfg(feature = "oscore")]
#[test]
fn fresh_protected_notification_supersedes_an_uncollected_body() {
    for asynchronous in [false, true] {
        protected_replacement(asynchronous, false, false);
    }
}

#[cfg(feature = "oscore")]
#[test]
fn protected_delivery_orders_delayed_packets_and_reannounced_etags_by_iv() {
    for asynchronous in [false, true] {
        protected_replacement(asynchronous, false, true);
    }
}

#[test]
fn expired_notification_drops_late_fragments_and_keeps_the_observation() {
    for (asynchronous, age_secs) in [(false, 1), (true, 1), (false, 180), (true, 180)] {
        let mut app = peer();
        without_allocating(|| {
            let call = app
                .get("data")
                .observe()
                .q_block2()
                .non()
                .to(PEER)
                .send(0)
                .unwrap();
            app.transport_mut().take().unwrap();
            let packet = |mid, seq, num| notification(call, age_secs, mid, seq, num);
            step(&mut app, 2, packet(11, Some(1), 0), asynchronous);
            step(&mut app, 300, packet(12, Some(1), 2), asynchronous);
            let end = if age_secs == 1 {
                1002
            } else {
                for due in [4300, 12300, 28300, 60300] {
                    assert_eq!(app.next_timeout(), Some(due));
                    step(&mut app, due, None, asynchronous);
                    app.transport_mut().take().unwrap();
                }
                124300
            };
            assert_eq!(app.next_timeout(), Some(end));
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 1);
            if age_secs == 1 {
                step(&mut app, end, packet(13, Some(1), 1), asynchronous);
            } else {
                // Give-up runs after ingress, unlike Max-Age expiry.
                step(&mut app, end, None, asynchronous);
                step(&mut app, end + 1, packet(13, Some(1), 1), asynchronous);
            }
            step(&mut app, end + 2, packet(14, None, 1), asynchronous);
            step(&mut app, end + 3300, None, asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            assert_eq!(app.transport().len, 0);
            assert!(app.take_response(call).is_none());
            for num in [2, 0, 1] {
                step(
                    &mut app,
                    end + 3400,
                    packet(20 + num as u16, Some(2), num),
                    asynchronous,
                );
            }
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(&[2; 48][..])
            );
            assert!(app.cancel(call));
        });
    }
}

fn competing_notifications(asynchronous: bool, expired: bool) {
    let mut app = peer();
    without_allocating(|| {
        let call = app
            .get("data")
            .observe()
            .q_block2()
            .non()
            .to(PEER)
            .send(0)
            .unwrap();
        app.transport_mut().take().unwrap();
        let packet = |mid, seq, num| notification(call, 1, mid, seq, num);
        step(&mut app, 2, packet(11, Some(1), 0), asynchronous);
        step(&mut app, 3, packet(12, Some(1), 2), asynchronous);
        if expired {
            step(&mut app, 1002, None, asynchronous);
        }
        let now = if expired { 1003 } else { 900 };
        step(&mut app, now, packet(13, Some(2), 2), asynchronous);
        assert_eq!(
            app.storage_usage().rx_body.unwrap().occupied,
            1,
            "new ETag must own the slot"
        );
        assert_eq!(app.next_timeout(), Some(now + 1000));
        // Late notification and repair responses for the previous body.
        step(&mut app, now + 1, packet(14, Some(1), 1), asynchronous);
        step(&mut app, now + 2, packet(15, None, 1), asynchronous);
        assert_eq!(
            app.storage_usage().rx_body.unwrap().occupied,
            1,
            "old repair displaced the new body"
        );
        step(&mut app, now + 3, packet(16, Some(2), 0), asynchronous);
        step(&mut app, now + 4, packet(17, Some(2), 1), asynchronous);
        let reply = app.take_response(call).unwrap().unwrap();
        assert_eq!(reply.received_at_ms(), Some(now));
        assert_eq!(reply.body(), Some(&[2; 48][..]));
        assert!(app.cancel(call));
    });
}

#[test]
fn newer_notification_replaces_an_incomplete_body_in_one_slot() {
    for asynchronous in [false, true] {
        competing_notifications(asynchronous, false);
    }
}

#[test]
fn newer_observe_serial_replaces_partial_timing_even_if_the_etag_is_unchanged() {
    for asynchronous in [false, true] {
        for first in [0, 2] {
            let mut app = peer();
            without_allocating(|| {
                let call = app
                    .get("data")
                    .observe()
                    .q_block2()
                    .non()
                    .to(PEER)
                    .send(0)
                    .unwrap();
                app.transport_mut().take().unwrap();
                let packet = |mid, seq, num, age| {
                    encode_notification(call.token(), age, mid, Some(seq), 7, num, |msg, bytes| {
                        coaptic::message::encode(msg, bytes).unwrap()
                    })
                };
                step(&mut app, 2, packet(10, 1, 0, 1), asynchronous);
                step(&mut app, 400, packet(11, 1, 0, 1), asynchronous);
                assert_eq!(app.next_timeout(), Some(1002));

                // A new serial announces unchanged bytes. Neither a delayed
                // old block nor the previous expiry may end this notification.
                step(&mut app, 900, packet(20, 2, first, 2), asynchronous);
                step(&mut app, 901, packet(12, 1, 1, 1), asynchronous);
                assert_eq!(app.next_timeout(), Some(2900));
                step(&mut app, 1010, packet(21, 2, 2 - first, 2), asynchronous);
                assert!(app.take_response(call).is_none());
                step(&mut app, 1011, packet(22, 2, 1, 2), asynchronous);
                let reply = app.take_response(call).unwrap().unwrap();
                assert_eq!(reply.received_at_ms(), Some(900));
                assert_eq!(reply.observe_seq(), Some(2));
                assert_eq!(reply.body(), Some(&[7; 48][..]));
                assert!(app.cancel(call));
            });
        }
    }
}

#[test]
fn late_repair_cannot_displace_a_notification_started_after_expiry() {
    for asynchronous in [false, true] {
        competing_notifications(asynchronous, true);
    }
}

#[test]
fn late_repairs_cannot_replace_or_reopen_a_completed_notification() {
    for asynchronous in [false, true] {
        let mut app = peer();
        without_allocating(|| {
            let call = app
                .get("data")
                .observe()
                .q_block2()
                .non()
                .to(PEER)
                .send(0)
                .unwrap();
            app.transport_mut().take().unwrap();
            let packet = |mid, seq, num| notification(call, 1, mid, seq, num);
            step(&mut app, 2, packet(11, Some(1), 0), asynchronous);
            step(&mut app, 1002, None, asynchronous);
            for num in 0..3 {
                step(
                    &mut app,
                    1003,
                    packet(20 + num as u16, Some(2), num),
                    asynchronous,
                );
            }
            step(&mut app, 1004, packet(23, None, 1), asynchronous);
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(&[2; 48][..])
            );
            step(&mut app, 1005, packet(24, None, 2), asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            assert!(app.take_response(call).is_none());
            assert!(app.cancel(call));
        });
    }
}

fn pending_notification_repair(
    app: &mut Reader,
    asynchronous: bool,
    missing: u32,
) -> (coaptic::Call, coaptic::message::Token) {
    let call = app
        .get("data")
        .observe()
        .q_block2()
        .non()
        .to(PEER)
        .send(0)
        .unwrap();
    app.transport_mut().take().unwrap();
    step(
        app,
        2,
        notification(call, 5, 11, Some(1), 1 - missing),
        asynchronous,
    );
    step(app, 3, notification(call, 5, 12, Some(1), 2), asynchronous);
    step(app, 4003, None, asynchronous);
    let request = app.transport_mut().take().unwrap();
    let repair = decode(&request.bytes[..request.len]).unwrap();
    assert_ne!(repair.token(), call.token());
    assert_eq!(repair.q_block2().next().unwrap().unwrap().num(), missing);
    (call, repair.token())
}

fn repair_response(token: coaptic::message::Token, mid: u16, num: u32) -> Option<Frame> {
    encode_notification(token, 5, mid, None, 1, num, |msg, bytes| {
        coaptic::message::encode(msg, bytes).unwrap()
    })
}

fn refresh_with_pending_repair(asynchronous: bool, expire: bool, observe: bool, missing: u32) {
    let mut app = peer();
    without_allocating(|| {
        let (call, repair) = pending_notification_repair(&mut app, asynchronous, missing);
        let now = if expire {
            step(&mut app, 5002, None, asynchronous);
            12_000
        } else {
            4004
        };
        let renewed = app
            .get("data")
            .reregister_call(call)
            .q_block2()
            .non()
            .to(PEER)
            .send(now)
            .unwrap();
        let request = app.transport_mut().take().unwrap();
        let registration = decode(&request.bytes[..request.len]).unwrap();
        assert_eq!(registration.token(), call.token());
        assert_eq!(renewed, call);
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);

        // The old missing-block response has no Observe option. It arrives
        // before any fragment answering the same-token re-registration.
        let late = repair_response(repair, 13, missing);
        step(&mut app, now + 1, late, asynchronous);
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        assert!(app.take_response(call).is_none());

        // A server declining Observe may answer with the unchanged ETag.
        let serial = observe.then_some(2);
        for num in [2, 0, 1] {
            let frame = notification(call, 5, 20 + num as u16, serial, num);
            step(&mut app, now + 2, frame, asynchronous);
        }
        let reply = app.take_response(call).unwrap().unwrap();
        assert_eq!(reply.observe_seq(), serial.map(u32::from));
        assert_eq!(reply.received_at_ms(), Some(now + 2));
        assert_eq!(reply.body(), Some(&[serial.unwrap_or(1); 48][..]));
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        assert_eq!(app.cancel(call), observe);
    });
}

#[test]
fn a_delayed_repair_cannot_start_the_reply_to_a_refreshed_observation() {
    for asynchronous in [false, true] {
        for expire in [false, true] {
            for observe in [false, true] {
                for missing in [0, 1] {
                    refresh_with_pending_repair(asynchronous, expire, observe, missing);
                }
            }
        }
    }
}

#[test]
fn a_repair_token_cannot_deliver_a_whole_or_terminal_observe_reply() {
    use coaptic::message::{Message, MessageId, Type, encode};
    use coaptic::storage::ExchangeKey;

    for asynchronous in [false, true] {
        for code in [Code::CONTENT, Code::NOT_FOUND] {
            let mut app = peer();
            without_allocating(|| {
                let (call, repair) = pending_notification_repair(&mut app, asynchronous, 1);
                let packet = |token, mid, code| {
                    let msg = Message::new(Type::NonConfirmable, code, MessageId::new(mid))
                        .with_token(token)
                        .with_payload(b"other");
                    let mut frame = Frame::default();
                    frame.len = encode(&msg, &mut frame.bytes).unwrap();
                    Some(frame)
                };
                step(&mut app, 4004, packet(repair, 13, code), asynchronous);
                assert!(app.take_response(call).is_none());
                assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 1);
                let key = ExchangeKey::new(repair, PEER);
                assert!(app.engine().lookup_exchange(key).is_some());
                step(&mut app, 4005, repair_response(repair, 14, 1), asynchronous);
                let reply = app.take_response(call).unwrap().unwrap();
                assert_eq!(reply.observe_seq(), Some(1));
                assert_eq!(reply.body(), Some(&[1; 48][..]));
                assert!(app.engine().lookup_exchange(key).is_none());
                step(
                    &mut app,
                    4006,
                    packet(call.token(), 15, Code::NOT_FOUND),
                    asynchronous,
                );
                assert_eq!(
                    app.take_response(call).unwrap().unwrap().code(),
                    Code::NOT_FOUND
                );
                assert!(!app.cancel(call));
            });
        }
    }
}

fn delayed_repair_after_whole_update(asynchronous: bool, expire: bool, collect: bool) {
    use coaptic::message::{Message, MessageId, Opt, Type, encode_uint};

    let mut app = peer();
    without_allocating(|| {
        let (call, repair) = pending_notification_repair(&mut app, asynchronous, 1);
        let packet = |mid, seq, num| notification(call, 5, mid, seq, num);
        let now = if expire {
            step(&mut app, 5002, None, asynchronous);
            assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
            5003
        } else {
            4004
        };

        // A shorter representation needs no Q-Block2 option. Its arrival
        // must still retire the missing-block request for the previous one.
        let serial = encode_uint(2);
        let options = [Opt::etag(&[2]), Opt::observe(&serial)];
        let msg = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(13))
            .with_token(call.token())
            .with_options(&options)
            .with_payload(b"ok");
        let mut frame = Frame::default();
        frame.len = coaptic::message::encode(&msg, &mut frame.bytes).unwrap();
        step(&mut app, now, Some(frame), asynchronous);
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        if collect {
            assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"ok");
        }
        step(
            &mut app,
            now + 1,
            repair_response(repair, 14, 1),
            asynchronous,
        );
        step(&mut app, now + 1, packet(15, None, 1), asynchronous);
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        if !collect {
            assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"ok");
        }
        assert!(app.take_response(call).is_none());
        for num in 0..3 {
            step(
                &mut app,
                now + 2,
                packet(20 + num as u16, Some(3), num),
                asynchronous,
            );
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap().body(),
            Some(&[3; 48][..])
        );
        assert!(app.cancel(call));
    });
}

#[test]
fn a_whole_notification_keeps_late_repairs_from_reopening_the_body() {
    for asynchronous in [false, true] {
        for expire in [false, true] {
            for collect in [false, true] {
                delayed_repair_after_whole_update(asynchronous, expire, collect);
            }
        }
    }
}

fn switch_to_classic(asynchronous: bool, expire: bool) {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, OptionsBuilder, Type, encode_uint,
    };

    let mut app = peer();
    without_allocating(|| {
        let (call, repair) = pending_notification_repair(&mut app, asynchronous, 1);
        let now = if expire { 5002 } else { 4004 };
        let classic = |token, num| {
            let mut opts = OptionsBuilder::<4>::new();
            let serial = encode_uint(2);
            let size = encode_uint(32);
            let value = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
            opts.push(Opt::etag(&[2])).unwrap();
            if num == 0 {
                opts.push(Opt::observe(&serial)).unwrap();
            }
            opts.push(Opt::block2(&value)).unwrap();
            opts.push(Opt::size2(&size)).unwrap();
            let msg = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(20 + num as u16),
            )
            .with_token(token)
            .with_options(opts.as_slice())
            .with_payload(&[2; 16]);
            let mut frame = Frame::default();
            frame.len = coaptic::message::encode(&msg, &mut frame.bytes).unwrap();
            Some(frame)
        };
        step(&mut app, now, classic(call.token(), 0), asynchronous);
        let request = app.transport_mut().take().expect("classic continuation");
        let follow = decode(&request.bytes[..request.len]).unwrap();
        assert_ne!(follow.token(), call.token());
        assert_eq!(follow.block2().unwrap().unwrap().num(), 1);
        // Neither the retired repair nor a message on the registration
        // token can supersede the newer notification's separate exchange.
        assert_ne!(follow.token(), repair);
        step(
            &mut app,
            now + 1,
            repair_response(repair, 13, 1),
            asynchronous,
        );
        step(
            &mut app,
            now + 1,
            notification(call, 5, 14, None, 1),
            asynchronous,
        );
        step(&mut app, now + 2, classic(follow.token(), 1), asynchronous);
        let reply = app.take_response(call).expect("classic reply").unwrap();
        assert_eq!(reply.observe_seq(), Some(2));
        assert_eq!(reply.body(), Some(&[2; 32][..]));
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        assert!(app.cancel(call));
    });
}

#[test]
fn classic_notification_replaces_active_q_block2_in_one_slot() {
    for asynchronous in [false, true] {
        switch_to_classic(asynchronous, false);
    }
}

#[test]
fn classic_notification_keeps_its_exchange_after_q_block2_expiry() {
    for asynchronous in [false, true] {
        switch_to_classic(asynchronous, true);
    }
}

fn check_late_repair(asynchronous: bool, deadline: u64) {
    let mut app = peer();
    without_allocating(|| {
        let call = app
            .get("data")
            .observe()
            .q_block2()
            .non()
            .to(PEER)
            .deadline(deadline)
            .send(0)
            .unwrap();
        app.transport_mut().take().unwrap();
        for num in 0..3 {
            let initial = notification(call, 600, 10 + num as u16, Some(0), num);
            step(&mut app, 2, initial, asynchronous);
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap().observe_seq(),
            Some(0)
        );

        // The registration request's exchange lifetime has elapsed.
        // The new partial has five seconds of its own to repair block 1.
        for num in [0, 2] {
            let update = notification(call, 5, 20 + num as u16, Some(1), num);
            step(&mut app, 300_000, update, asynchronous);
        }
        step(&mut app, 304_000, None, asynchronous);
        let frame = app.transport_mut().take().unwrap();
        let request = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(request.q_block2().next().unwrap().unwrap().num(), 1);
        assert_eq!(app.next_timeout(), Some(deadline.min(305_000)));
        let repair = repair_response(request.token(), 23, 1);
        step(&mut app, 304_001, repair, asynchronous);
        let result = app.take_response(call).unwrap();
        if deadline == 304_001 {
            assert_eq!(result.unwrap_err(), CallFailure::DeadlineExceeded);
        } else {
            let reply = result.unwrap();
            assert_eq!(reply.body(), Some(&[1; 48][..]));
            assert_eq!(reply.observe_seq(), Some(1));
            assert!(app.cancel(call));
        }
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
    });
}

#[test]
fn notification_repair_outlives_the_registration_request() {
    for asynchronous in [false, true] {
        check_late_repair(asynchronous, 310_000);
        check_late_repair(asynchronous, 304_001);
    }
}

fn large_update(call: coaptic::Call, num: u32) -> Option<Frame> {
    window_block(call.token(), num, true, 1)
}

fn window_block(
    token: coaptic::message::Token,
    num: u32,
    observed: bool,
    max_age: u32,
) -> Option<Frame> {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, OptionsBuilder, Type, encode, encode_uint,
    };
    let serial = encode_uint(2);
    let age = encode_uint(max_age);
    let size = encode_uint(176);
    let q = BlockValue::from_size(num, num < 10, 16).unwrap().encode();
    let mut opts = OptionsBuilder::<5>::new();
    opts.push(Opt::etag(&[2])).unwrap();
    if observed {
        opts.push(Opt::observe(&serial)).unwrap();
    }
    opts.push(Opt::max_age(&age)).unwrap();
    opts.push(Opt::size2(&size)).unwrap();
    opts.push(Opt::q_block2(&q)).unwrap();
    let msg = Message::new(
        Type::NonConfirmable,
        Code::CONTENT,
        MessageId::new(20 + num as u16),
    )
    .with_token(token)
    .with_options(opts.as_slice())
    .with_payload(&[2; 16]);
    let mut frame = Frame::default();
    frame.len = encode(&msg, &mut frame.bytes).unwrap();
    Some(frame)
}

#[test]
fn original_and_repaired_blocks_finish_one_window_then_continue_on_the_observation() {
    use coaptic::storage::ExchangeKey;
    for asynchronous in [false, true] {
        for repair_last in [false, true] {
            let mut app = peer();
            without_allocating(|| {
                let call = app
                    .get("data")
                    .observe()
                    .q_block2()
                    .non()
                    .to(PEER)
                    .send(0)
                    .unwrap();
                app.transport_mut().take().unwrap();
                let original = |num| window_block(call.token(), num, true, 30);
                for num in [0, 2, 3, 5, 6, 7, 8, 9] {
                    step(&mut app, 2, original(num), asynchronous);
                }
                step(&mut app, 4002, None, asynchronous);
                let frame = app.transport_mut().take().unwrap();
                let missing = decode(&frame.bytes[..frame.len]).unwrap();
                assert!(missing.q_block2().map(|b| b.unwrap().num()).eq([1, 4]));
                assert_ne!(missing.token(), call.token());
                let repair = ExchangeKey::new(missing.token(), PEER);
                let owner = ExchangeKey::new(call.token(), PEER);
                assert!(app.engine().lookup_exchange(owner).is_none());
                assert!(app.engine().lookup_exchange(repair).is_some());

                // Bytes from a different ETag on the repair Token cannot
                // displace the notification or consume its repair exchange.
                step(
                    &mut app,
                    4003,
                    repair_response(missing.token(), 40, 1),
                    asynchronous,
                );
                let mut replies = [original(1), window_block(missing.token(), 4, false, 30)];
                if !repair_last {
                    replies.reverse();
                }
                step(&mut app, 4004, replies[0], asynchronous);
                assert!(app.engine().lookup_exchange(repair).is_some());
                step(&mut app, 4005, replies[1], asynchronous);
                assert!(app.engine().lookup_exchange(repair).is_none());
                let frame = app.transport_mut().take().expect("Continue");
                let next = decode(&frame.bytes[..frame.len]).unwrap();
                let block = next.q_block2().next().unwrap().unwrap();
                assert_eq!(
                    (next.token(), block.num(), block.more()),
                    (call.token(), 10, true)
                );
                step(&mut app, 4006, original(10), asynchronous);
                let reply = app.take_response(call).unwrap().unwrap();
                assert_eq!(reply.observe_seq(), Some(2));
                assert_eq!(reply.body(), Some(&[2; 176][..]));
                assert!(app.engine().lookup_exchange(owner).is_none());
                assert!(app.cancel(call));
            });
        }
    }
}

fn check_non_continue(asynchronous: bool, now: u64, lose: bool) {
    use coaptic::message::{Message, Opt, Type, encode, encode_uint};
    let mut app = peer();
    without_allocating(|| {
        let call = app
            .get("data")
            .observe()
            .q_block2()
            .to(PEER)
            .send(0)
            .unwrap();
        let request = app.transport_mut().take().unwrap();
        let registration = decode(&request.bytes[..request.len]).unwrap();
        assert_eq!(registration.ty(), Type::Confirmable);
        let first = encode_uint(1);
        let age = encode_uint(600);
        let options = [Opt::observe(&first), Opt::max_age(&age)];
        let ack = Message::new(
            Type::Acknowledgement,
            Code::CONTENT,
            registration.message_id(),
        )
        .with_token(call.token())
        .with_options(&options)
        .with_payload(b"v1");
        let mut frame = Frame::default();
        frame.len = encode(&ack, &mut frame.bytes).unwrap();
        step(&mut app, 1, Some(frame), asynchronous);
        assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"v1");
        assert_eq!(app.engine_mut().tx_occupied(), 0);

        for num in 0..10 {
            step(&mut app, now, large_update(call, num), asynchronous);
        }
        let request = app.transport_mut().take().expect("Continue");
        let pull = decode(&request.bytes[..request.len]).unwrap();
        let block = pull.q_block2().next().unwrap().unwrap();
        assert_eq!((block.num(), block.more()), (10, true));
        assert_eq!(app.next_timeout(), Some(now + 1000));
        if lose {
            step(&mut app, now + 1000, None, asynchronous);
            assert!(app.take_response(call).is_none());
        } else {
            step(&mut app, now + 1, large_update(call, 10), asynchronous);
            let reply = app.take_response(call).unwrap().unwrap();
            assert_eq!(reply.body(), Some(&[2; 176][..]));
        }
        assert_eq!(app.storage_usage().rx_body.unwrap().occupied, 0);
        step(&mut app, now + 3500, None, asynchronous);
        assert_eq!(app.transport().len, 0, "stale Continue retried");
        assert_eq!(pull.ty(), Type::NonConfirmable);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        for num in 0..3 {
            let next = notification(call, 5, 40 + num as u16, Some(3), num);
            step(&mut app, now + 3501, next, asynchronous);
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap().body(),
            Some(&[3; 48][..])
        );
        assert!(app.cancel(call));
    });
}

#[test]
fn expired_non_notification_stops_continue_after_confirmable_registration() {
    for asynchronous in [false, true] {
        check_non_continue(asynchronous, 2, true);
        check_non_continue(asynchronous, 300_000, true);
        check_non_continue(asynchronous, 300_000, false);
    }
}
