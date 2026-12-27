//! A paced repair can be outstanding while the application still owns
//! the original completion handle. Exercise both deadlines and cancellation.
use super::*;
use coaptic::app::{AppWake, DeferredReply, Error};
use coaptic::error::BlockTransferError;
use std::future::{Future, pending};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

impl coaptic::storage::AsyncDatagramIo for Io {
    async fn recv(&mut self, bytes: &mut [u8]) -> Result<(usize, Endpoint), Self::Error> {
        match DatagramIo::recv(self, bytes)? {
            Some(frame) => Ok(frame),
            None => pending().await,
        }
    }

    async fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        // Suspend at the same boundary where the synchronous transport fails.
        if self.fail_at == Some(self.sends + 1) {
            pending::<()>().await;
        }
        DatagramIo::send(self, dest, bytes)
    }
}

struct Timer;
impl coaptic::platform::AsyncTimer for Timer {
    async fn wait_until(&mut self, _: u64) {
        pending().await
    }
}

fn once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

#[derive(Clone, Copy)]
enum Finish {
    Cancel,
    Expire,
    Retry,
}

fn step(server: &mut Server, asynchronous: bool, now: u64, admit: bool) -> Option<DeferredReply> {
    let mut handle = None;
    let dispatch = |_: coaptic::Request<'_>, candidate: Option<DeferredReply>| {
        assert!(admit, "retained repair redispatched at {now}");
        handle = Some(candidate.unwrap());
        Response::deferred()
    };
    if asynchronous {
        if server.transport().incoming.is_some() {
            assert!(matches!(
                once(server.wait_async(now, &mut Timer, pending())),
                Poll::Ready(Ok(AppWake::Ingress))
            ));
        }
        assert!(matches!(
            once(server.progress_with_async(
                now,
                &mut || Ok::<_, ()>(now),
                &mut Timer,
                now + 10,
                dispatch
            )),
            Poll::Ready(Ok(()))
        ));
    } else {
        server.poll_with(now, dispatch).unwrap();
    }
    handle
}

fn reply() -> Response<'static> {
    Response::content(&BODY)
        .etag(b"snapshot")
        .content_format(ContentFormat::OCTET_STREAM)
}

fn interrupt(server: &mut Server, handle: DeferredReply, asynchronous: bool) {
    server.transport_mut().fail_at = Some(4);
    if asynchronous {
        assert!(
            once(server.complete_async(handle, reply(), 1, &mut || Ok::<_, ()>(1), &mut Timer, 50))
                .is_pending()
        );
    } else {
        assert!(matches!(
            server.complete(handle, reply(), 1),
            Err(Error::Io(_))
        ));
    }
    server.transport_mut().fail_at = None;
    assert_eq!(server.storage_usage().tx_datagram.occupied, 0);
    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
}

fn retry(server: &mut Server, handle: DeferredReply, asynchronous: bool, now: u64, busy: bool) {
    if asynchronous {
        let result = once(server.complete_async(
            handle,
            reply(),
            now,
            &mut || Ok::<_, ()>(now),
            &mut Timer,
            now + 10,
        ));
        if busy {
            assert!(matches!(
                result,
                Poll::Ready(Err(Error::Block(BlockTransferError::Saturated)))
            ));
        } else {
            assert!(matches!(result, Poll::Ready(Ok(()))));
        }
    } else if busy {
        assert!(matches!(
            server.complete(handle, reply(), now),
            Err(Error::Block(BlockTransferError::Saturated))
        ));
    } else {
        server.complete(handle, reply(), now).unwrap();
    }
}

fn expect_set(server: &mut Server, peer: &Peer, token: Token, start: u32, end: u32) {
    for frame in &server.transport().output[..server.transport().len] {
        assert_eq!(decode(&frame.bytes[..frame.len]).unwrap().token(), token);
    }
    packets(server, peer, start, end, 5);
}

fn check(method: Code, protected: bool, asynchronous: bool, finish: Finish) {
    let lifetime = if matches!(finish, Finish::Expire) {
        2100
    } else {
        12000
    };
    let mut server = fixed_for(lifetime);
    let mut peer = Peer::new(&mut server, protected);
    let owner = Token::new(b"owner").unwrap();
    let repair = Token::new(b"repair").unwrap();
    let other = Token::new(b"other").unwrap();
    let request = |peer: &mut Peer, mid, token, blocks: &[BlockValue]| {
        peer.selection(
            Message::non(method, MessageId::new(mid), token),
            "series",
            blocks,
            false,
            None,
            if method == Code::FETCH { b"query" } else { b"" },
        )
    };
    let whole = [BlockValue::new(0, true, 5).unwrap()];
    let missing = [3, 11, 20].map(|n| BlockValue::new(n, false, 5).unwrap());
    without_allocating(|| {
        server.transport_mut().incoming = Some(request(&mut peer, 1, owner, &whole));
        let handle = step(&mut server, asynchronous, 0, true).unwrap();
        interrupt(&mut server, handle, asynchronous);
        expect_set(&mut server, &peer, owner, 0, 3);

        server.transport_mut().incoming = Some(request(&mut peer, 2, repair, &missing));
        step(&mut server, asynchronous, 100, false);
        expect_set(&mut server, &peer, repair, 3, 4);
        assert_eq!(server.next_timeout(), Some(2100));
        retry(&mut server, handle, asynchronous, 101, true);
        assert_eq!(server.transport().len, 0);
        server.transport_mut().incoming = Some(request(&mut peer, 3, other, &missing));
        step(&mut server, asynchronous, 110, false);
        let frame = peer.open(server.transport_mut().take().unwrap());
        let refusal = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(refusal.code(), Code::SERVICE_UNAVAILABLE);
        assert_eq!(refusal.token(), other);
        assert!(refusal.q_block2().next().is_none());
        assert_eq!(server.next_timeout(), Some(2100));
        step(&mut server, asynchronous, 2099, false);
        assert_eq!(server.transport().len, 0);

        if matches!(finish, Finish::Cancel) {
            assert!(server.cancel_deferred(handle));
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(server.next_timeout(), None);
        }
        step(&mut server, asynchronous, 2100, false);
        let retired = if matches!(finish, Finish::Retry) {
            expect_set(&mut server, &peer, repair, 11, 12);
            retry(&mut server, handle, asynchronous, 2101, true);
            // The refused completion did not send and cannot restart pacing.
            assert_eq!(server.next_timeout(), Some(4100));
            step(&mut server, asynchronous, 4099, false);
            assert_eq!(server.transport().len, 0);
            step(&mut server, asynchronous, 4100, false);
            expect_set(&mut server, &peer, repair, 20, 21);
            assert_eq!(server.next_timeout(), Some(lifetime));
            retry(&mut server, handle, asynchronous, 4102, false);
            expect_set(&mut server, &peer, owner, 0, 10);
            for (due, start, end) in [(6102, 10, 20), (8102, 20, 22)] {
                assert_eq!(server.next_timeout(), Some(due));
                step(&mut server, asynchronous, due, false);
                expect_set(&mut server, &peer, owner, start, end);
            }
            step(&mut server, asynchronous, lifetime, false);
            lifetime
        } else {
            2100
        };
        assert_eq!(server.transport().len, 0);
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
        assert!(!server.cancel_deferred(handle));
        assert!(matches!(
            server.complete(handle, reply(), retired),
            Err(Error::DeferredUnknown)
        ));
        assert_eq!(server.next_timeout(), None);
        server.transport_mut().incoming = Some(request(&mut peer, 4, owner, &whole));
        let fresh = step(&mut server, asynchronous, retired + 1, true).unwrap();
        assert_ne!(fresh, handle);
        retry(&mut server, fresh, asynchronous, retired + 2, false);
        expect_set(&mut server, &peer, owner, 0, 10);
        assert_eq!(server.next_timeout(), Some(retired + 2002));
        step(&mut server, asynchronous, retired + 1 + lifetime, false);
        assert_eq!(server.transport().len, 0);
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
    });
}

fn exercise(finish: Finish) {
    for method in [Code::GET, Code::FETCH] {
        for asynchronous in [false, true] {
            check(method, false, asynchronous, finish);
            #[cfg(feature = "oscore")]
            check(method, true, asynchronous, finish);
        }
    }
}

#[test]
fn cancel_before_paced_repair_releases_pending_read() {
    exercise(Finish::Cancel);
}

#[test]
fn expiry_at_repair_deadline_releases_pending_read() {
    exercise(Finish::Expire);
}

#[test]
fn pending_read_retries_only_after_paced_repair_finishes() {
    exercise(Finish::Retry);
}
