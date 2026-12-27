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

#[test]
fn expired_notification_drops_late_fragments_and_keeps_the_observation() {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, OptionsBuilder, Type, encode, encode_uint,
    };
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
            let packet = |mid, seq: Option<u8>, num| {
                let tag = [seq.unwrap_or(1)];
                let serial = encode_uint(u32::from(tag[0]));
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
                    .with_token(call.token())
                    .with_options(options.as_slice())
                    .with_payload(&payload);
                let mut frame = Frame::default();
                frame.len = encode(&msg, &mut frame.bytes).unwrap();
                Some(frame)
            };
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
