//! NON Q-Block1 progression by Continue or bounded pacing, with or without 2.xx.
use coaptic::app::AppStorage;
use coaptic::message::decode;
use coaptic::resources::Resources;
use coaptic::storage::{BodyTag, DatagramIo};
use coaptic::{App, Code, Endpoint, Request, Response, put};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[path = "support/q2_partial.rs"]
mod q2_partial;

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
    static LENGTH: Cell<usize> = const { Cell::new(32768) };
    static STATUS: Cell<Code> = const { Cell::new(Code::CHANGED) };
    static MASK: Cell<u8> = const { Cell::new(8) };
    static EFFECTS: Cell<usize> = const { Cell::new(0) };
    static DISPATCHES: Cell<usize> = const { Cell::new(0) };
}
struct TrackingAllocator;
// Test instrumentation counts only this thread and delegates to the system allocator.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| {
            if let Some(n) = count.get() {
                count.set(Some(n + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| {
            if let Some(n) = count.get() {
                count.set(Some(n + 1));
            }
        });
        unsafe { System.realloc(pointer, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;
fn without_allocating<R>(work: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            ALLOCATIONS.with(|c| c.set(None));
        }
    }
    ALLOCATIONS.with(|c| c.set(Some(0)));
    let guard = Guard;
    let result = work();
    let allocations = ALLOCATIONS.with(|c| c.get().unwrap());
    drop(guard);
    assert_eq!(
        allocations, 0,
        "poll/request work must not allocate or grow"
    );
    result
}

coaptic::memory_profile! {
    Buffers {
        rx_datagram: (4, 1280), tx_datagram: (4, 1280),
        rx_body: (2, 32768), tx_body: (2, 32768),
        dedup: 8, observe: 1,
    }
}
const PEER: Endpoint = Endpoint::v4([192, 0, 2, 2], 5683);
static BODY: [u8; 32768] = [0x5a; 32768];
#[derive(Clone, Copy)]
struct Frame {
    bytes: [u8; 1280],
    len: usize,
    peer: Endpoint,
}
impl Default for Frame {
    fn default() -> Self {
        Self {
            bytes: [0; 1280],
            len: 0,
            peer: PEER,
        }
    }
}
#[derive(Default)]
struct Io {
    incoming: Option<Frame>,
    output: [Frame; 16],
    len: usize,
    refuse: bool,
    fail_after: Option<usize>,
    entropy: bool,
    pause_send: bool,
}
impl Io {
    fn take(&mut self) -> Option<Frame> {
        if self.len == 0 {
            return None;
        }
        let frame = self.output[0];
        self.output.copy_within(1..self.len, 0);
        self.len -= 1;
        Some(frame)
    }
}
impl coaptic::storage::DatagramTransport for Io {
    type Error = &'static str;
    fn fill_random(&mut self, out: &mut [u8]) -> bool {
        if !self.entropy {
            return false;
        }
        out.fill(0);
        true
    }
}

impl DatagramIo for Io {
    fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some(frame) = self.incoming.take() else {
            return Ok(None);
        };
        out[..frame.len].copy_from_slice(&frame.bytes[..frame.len]);
        Ok(Some((frame.len, frame.peer)))
    }
    fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if self.refuse || self.fail_after == Some(self.len) {
            return Err("send refused");
        }
        assert!(self.len < self.output.len());
        let frame = &mut self.output[self.len];
        frame.bytes[..bytes.len()].copy_from_slice(bytes);
        frame.len = bytes.len();
        frame.peer = peer;
        self.len += 1;
        Ok(bytes.len())
    }
}

impl coaptic::storage::AsyncDatagramIo for Io {
    async fn recv(&mut self, out: &mut [u8]) -> Result<(usize, Endpoint), Self::Error> {
        match DatagramIo::recv(self, out)? {
            Some(frame) => Ok(frame),
            None => std::future::pending().await,
        }
    }

    async fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if self.pause_send {
            std::future::pending::<()>().await;
        }
        DatagramIo::send(self, peer, bytes)
    }
}

fn upload(request: Request<'_>) -> Response<'static> {
    DISPATCHES.with(|v| v.set(v.get() + 1));
    assert_eq!(request.body(), Some(&BODY[..LENGTH.with(Cell::get)]));
    assert_eq!(
        request.no_response(),
        Some(Ok(coaptic::message::NoResponse::new(MASK.with(Cell::get))))
    );
    let code = STATUS.with(Cell::get);
    if code == Code::CHANGED {
        EFFECTS.with(|v| v.set(v.get() + 1));
    }
    Response::new(code)
}
type Peer<S> = App<Buffers, Io, 1, true, S>;
fn fixed() -> App<Buffers, Io, 1, true> {
    fixed_with_put(upload)
}

fn fixed_with_put(handler: fn(Request<'_>) -> Response<'static>) -> App<Buffers, Io, 1, true> {
    App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("upload", put(handler))
    .bind(Io::default())
    .unwrap()
}
#[cfg(feature = "oscore")]
fn context(sender: &[u8], recipient: &[u8]) -> coaptic::oscore::SecurityContext {
    coaptic::oscore::SecurityContext::derive(coaptic::oscore::DeriveParams {
        master_secret: &[0x24; 16],
        master_salt: &[],
        sender_id: sender,
        recipient_id: recipient,
        id_context: &[],
    })
    .unwrap()
}

fn protect<
    C: AppStorage<Token = coaptic::message::Token>,
    S: AppStorage<Token = coaptic::message::Token>,
>(
    client: &mut Peer<C>,
    server: &mut Peer<S>,
    protected: bool,
) {
    #[cfg(feature = "oscore")]
    if protected {
        client.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
        server.set_oscore(&mut Some(context(&[2], &[1]))).unwrap();
    }
    #[cfg(not(feature = "oscore"))]
    let _ = (client, server, protected);
}
fn deliver<
    C: AppStorage<Token = coaptic::message::Token>,
    S: AppStorage<Token = coaptic::message::Token>,
>(
    client: &mut Peer<C>,
    server: &mut Peer<S>,
    now: u64,
    protected: bool,
    mask: u8,
    first: usize,
) -> usize {
    let mut n = 0;
    while let Some(frame) = client.transport_mut().take() {
        let p = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(p.ty(), coaptic::message::Type::NonConfirmable);
        if !protected {
            assert_eq!(
                p.no_response(),
                Some(Ok(coaptic::message::NoResponse::new(mask)))
            );
            assert_eq!(p.q_block1().unwrap().unwrap().num(), (first + n) as u32);
            assert_eq!(
                p.payload(),
                &BODY[(first + n) * 1024..((first + n + 1) * 1024).min(LENGTH.with(Cell::get))]
            );
        }
        server.transport_mut().incoming = Some(frame);
        server.poll(now).unwrap();
        n += 1;
    }
    n
}
fn campaign<
    C: AppStorage<Token = coaptic::message::Token>,
    S: AppStorage<Token = coaptic::message::Token>,
>(
    mut client: Peer<C>,
    mut server: Peer<S>,
    protected: bool,
) {
    protect(&mut client, &mut server, protected);
    without_allocating(|| {
        let mut start = 0;
        for mask in [2, 18, 0x83, 0x93] {
            MASK.with(|v| v.set(mask));
            LENGTH.with(|v| v.set(BODY.len()));
            for status in [
                Code::CHANGED,
                Code::PRECONDITION_FAILED,
                Code::SERVICE_UNAVAILABLE,
                Code::CHANGED,
            ] {
                STATUS.with(|v| v.set(status));
                EFFECTS.with(|v| v.set(0));
                DISPATCHES.with(|v| v.set(0));
                let call = client
                    .put("upload")
                    .to(PEER)
                    .non()
                    .payload(&BODY)
                    .q_block1()
                    .request_tag(BodyTag::new(b"paced").unwrap())
                    .no_response(coaptic::message::NoResponse::new(mask))
                    .deadline(start + 20000)
                    .send(start)
                    .unwrap();
                assert_eq!(
                    deliver(&mut client, &mut server, start, protected, mask, 0),
                    10
                );
                assert!(server.transport_mut().take().is_none());
                client.poll(start + 1999).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                client.poll(start + 2000).unwrap();
                assert_eq!(
                    deliver(&mut client, &mut server, start + 2000, protected, mask, 10),
                    10
                );
                // A large jump gives only one payload set, not accumulated credit.
                client.poll(start + 10000).unwrap();
                assert_eq!(
                    deliver(&mut client, &mut server, start + 10000, protected, mask, 20),
                    10
                );
                client.poll(start + 10000).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                client.poll(start + 11999).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                client.poll(start + 12000).unwrap();
                assert_eq!(
                    deliver(&mut client, &mut server, start + 12000, protected, mask, 30),
                    2
                );
                assert_eq!(DISPATCHES.with(Cell::get), 1);
                assert_eq!(
                    EFFECTS.with(Cell::get),
                    usize::from(status == Code::CHANGED)
                );
                let suppressed = status == Code::CHANGED
                    || (mask & coaptic::message::NoResponse::SUPPRESS_5 != 0
                        && status == Code::SERVICE_UNAVAILABLE);
                if suppressed {
                    assert!(server.transport_mut().take().is_none());
                    assert!(client.take_response(call).is_none());
                    client.poll(start + 20000).unwrap();
                    assert_eq!(
                        client.take_response(call).unwrap().unwrap_err(),
                        coaptic::CallFailure::DeadlineExceeded
                    );
                } else {
                    client.transport_mut().incoming = server.transport_mut().take();
                    client.poll(start + 12001).unwrap();
                    assert_eq!(client.take_response(call).unwrap().unwrap().code(), status);
                }
                assert_eq!(client.engine_mut().tx_occupied(), 0);
                #[cfg(feature = "oscore")]
                if protected {
                    assert!(client.oscore().unwrap().lookup(call.token()).is_none());
                }
                if status == Code::SERVICE_UNAVAILABLE && !suppressed {
                    assert!(matches!(
                        client.put("upload").to(PEER).send(start + 13000),
                        Err(coaptic::app::Error::Backoff { .. })
                    ));
                    start += 73000;
                } else {
                    start += 30000;
                }
            }
        }
    });
}
#[test]
fn non_q_pacing_fixed_multiset_unknown_errors_and_fresh_recovery() {
    campaign(fixed(), fixed(), false)
}
#[cfg(feature = "oscore")]
#[test]
fn non_q_pacing_protected_multiset_unknown_errors_and_fresh_recovery() {
    campaign(fixed(), fixed(), true)
}
#[cfg(feature = "alloc")]
#[test]
fn non_q_pacing_allocated_both_peers_exact_budget() {
    let resources = || {
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
    };
    let bytes = resources()
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    for protected in [false, cfg!(feature = "oscore")] {
        let make = || {
            App::with_resources(resources().allocated(bytes))
                .allow_unprotected()
                .deterministic_for_tests()
                .route("upload", put(upload))
                .bind(Io::default())
                .unwrap()
        };
        campaign(make(), make(), protected);
    }
}

fn response_to(frame: Frame, protected: bool, code: Code, qnum: Option<u32>) -> Frame {
    response_with_q(
        frame,
        protected,
        code,
        qnum.map(|num| coaptic::message::BlockValue::new(num, true, 6).unwrap()),
    )
}
fn response_with_q(
    frame: Frame,
    protected: bool,
    code: Code,
    q: Option<coaptic::message::BlockValue>,
) -> Frame {
    use coaptic::message::{Message, MessageId, Opt, OptionsBuilder, Type, encode};
    let outer = decode(&frame.bytes[..frame.len]).unwrap();
    let mut opts = OptionsBuilder::<1>::new();
    let q = q.map(|value| value.encode());
    if let Some(q) = q.as_ref() {
        opts.push(Opt::q_block1(q)).unwrap();
    }
    let response = Message::new(Type::NonConfirmable, code, MessageId::new(500))
        .with_token(outer.token())
        .with_options(opts.as_slice());
    let mut reply = Frame::default();
    if protected {
        #[cfg(feature = "oscore")]
        {
            let mut ctx = context(&[2], &[1]);
            let mut inner = [0; 1280];
            let (_, binding) = ctx.unprotect_request(&outer, &mut inner).unwrap();
            reply.len = ctx
                .protect_response(&response, binding, &mut reply.bytes)
                .unwrap();
        }
    } else {
        reply.len = encode(&response, &mut reply.bytes).unwrap();
    }
    reply
}

#[test]
fn non_q_duplicate_continue_preserves_the_next_window_and_completes_once() {
    exercise_duplicate_continue(false);
    #[cfg(feature = "oscore")]
    exercise_duplicate_continue(true);
}

fn exercise_duplicate_continue(protected: bool) {
    let mut client = fixed();
    let mut server = fixed();
    protect(&mut client, &mut server, protected);
    let mask = coaptic::message::NoResponse::SUPPRESS_5;
    MASK.with(|v| v.set(mask));
    LENGTH.with(|v| v.set(BODY.len()));
    STATUS.with(|v| v.set(Code::CHANGED));
    DISPATCHES.with(|v| v.set(0));
    EFFECTS.with(|v| v.set(0));
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY)
            .q_block1()
            .request_tag(BodyTag::new(b"window").unwrap())
            .no_response(coaptic::message::NoResponse::new(mask))
            .send(0)
            .unwrap();
        assert_eq!(deliver(&mut client, &mut server, 0, protected, mask, 0), 10);
        let first = server.transport_mut().take().unwrap();
        client.transport_mut().incoming = Some(first);
        client.poll(1).unwrap();
        let middle = client.transport().output[0];
        assert_eq!(
            deliver(&mut client, &mut server, 1, protected, mask, 10),
            10
        );

        // The first Continue is duplicated while the next is in flight.
        client.transport_mut().incoming = Some(first);
        client.poll(2).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        assert!(client.take_response(call).is_none());
        if !protected {
            // A future NUM also cannot displace the genuine Continue for 19.
            client.transport_mut().incoming =
                Some(response_to(middle, false, Code::CONTINUE, Some(29)));
            client.poll(3).unwrap();
            assert_eq!(client.transport_mut().len, 0);
            assert!(client.take_response(call).is_none());
        }
        for (now, start, count) in [(4, 20, 10), (5, 30, 2)] {
            client.transport_mut().incoming = server.transport_mut().take();
            client.poll(now).unwrap();
            assert_eq!(
                deliver(&mut client, &mut server, now, protected, mask, start),
                count
            );
        }
        client.transport_mut().incoming = server.transport_mut().take();
        client.poll(6).unwrap();
        assert_eq!(
            client.take_response(call).unwrap().unwrap().code(),
            Code::CHANGED
        );
        assert_eq!(DISPATCHES.with(Cell::get), 1);
        assert_eq!(EFFECTS.with(Cell::get), 1);
    });
}

#[test]
fn non_q_lost_continue_advances_after_timeout_without_acknowledging_a_set() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut client = fixed();
        let mut server = fixed();
        protect(&mut client, &mut server, protected);
        let mask = coaptic::message::NoResponse::SUPPRESS_5;
        MASK.with(|v| v.set(mask));
        LENGTH.with(|v| v.set(BODY.len()));
        STATUS.with(|v| v.set(Code::CHANGED));
        DISPATCHES.with(|v| v.set(0));
        EFFECTS.with(|v| v.set(0));
        without_allocating(|| {
            let call = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY)
                .q_block1()
                .request_tag(BodyTag::new(b"loss").unwrap())
                .no_response(coaptic::message::NoResponse::new(mask))
                .send(0)
                .unwrap();
            for (now, start, count) in [(0, 0, 10), (2000, 10, 10), (4000, 20, 10)] {
                assert_eq!(
                    deliver(&mut client, &mut server, now, protected, mask, start),
                    count
                );
                let _lost = server.transport_mut().take().expect("Continue");
                client.poll(now + 1999).unwrap();
                assert_eq!(client.transport().len, 0);
                client.poll(now + 2000).unwrap();
                assert!(client.take_response(call).is_none());
            }
            assert_eq!(
                deliver(&mut client, &mut server, 6000, protected, mask, 30),
                2
            );
            client.transport_mut().incoming = server.transport_mut().take();
            client.poll(6001).unwrap();
            assert_eq!(
                client.take_response(call).unwrap().unwrap().code(),
                Code::CHANGED
            );
            assert_eq!(EFFECTS.with(Cell::get), 1);
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            client.poll(9000).unwrap();
            assert_eq!(client.transport().len, 0);
        });
    }
}

fn invalid_continues() -> [Option<coaptic::message::BlockValue>; 5] {
    use coaptic::message::BlockValue;
    [
        Some(BlockValue::new(19, true, 6).unwrap()),
        Some(BlockValue::new(8, true, 6).unwrap()),
        None,
        Some(BlockValue::new(9, true, 5).unwrap()),
        Some(BlockValue::new(9, false, 6).unwrap()),
    ]
}

#[test]
fn non_q_invalid_continue_cannot_credit_or_retire_a_set_with_success_enabled() {
    for protected in [false, cfg!(feature = "oscore")] {
        for q in invalid_continues() {
            let mut client = fixed();
            let mut server = fixed();
            protect(&mut client, &mut server, protected);
            without_allocating(|| {
                let call = client
                    .put("upload")
                    .to(PEER)
                    .non()
                    .payload(&BODY)
                    .q_block1()
                    .request_tag(BodyTag::new(b"window").unwrap())
                    .send(0)
                    .unwrap();
                let mut last = Frame::default();
                for _ in 0..10 {
                    last = client.transport_mut().take().unwrap();
                }
                client.transport_mut().incoming =
                    Some(response_with_q(last, protected, Code::CONTINUE, q));
                client.poll(1000).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                assert!(client.take_response(call).is_none());
                client.poll(1999).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                assert!(client.cancel(call));
            });
        }
    }
}

#[test]
fn non_q_pacing_optional_continue_rearms_and_stale_continue_cannot_advance() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut client = fixed();
        let mut server = fixed();
        protect(&mut client, &mut server, protected);
        without_allocating(|| {
            let call = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY)
                .q_block1()
                .request_tag(BodyTag::new(b"continue").unwrap())
                .no_response(coaptic::message::NoResponse::new(2))
                .deadline(10000)
                .send(0)
                .unwrap();
            let mut last = Frame::default();
            for _ in 0..10 {
                last = client.transport_mut().take().unwrap();
            }
            let response = response_to(last, protected, Code::CONTINUE, Some(9));
            client.transport_mut().incoming = Some(response);
            client.poll(1000).unwrap();
            assert_eq!(client.transport_mut().len, 10);
            for _ in 0..10 {
                client.transport_mut().take();
            }
            client.transport_mut().incoming = Some(response);
            let _ = client.poll(1001);
            assert_eq!(client.transport_mut().len, 0);
            client.poll(2000).unwrap();
            assert_eq!(client.transport_mut().len, 0);
            client.poll(2999).unwrap();
            assert_eq!(client.transport_mut().len, 0);
            client.poll(3000).unwrap();
            assert_eq!(client.transport_mut().len, 10);
            let mut final_request = Frame::default();
            for _ in 0..10 {
                final_request = client.transport_mut().take().unwrap();
            }
            // No-Response is optional: an actual returned success is observable.
            client.transport_mut().incoming =
                Some(response_to(final_request, protected, Code::CHANGED, None));
            client.poll(3001).unwrap();
            assert_eq!(
                client.take_response(call).unwrap().unwrap().code(),
                Code::CHANGED
            );
            client.poll(6000).unwrap();
            assert_eq!(client.transport_mut().len, 0);
        });
    }
}
#[test]
fn q1_delayed_reset_precedes_an_overdue_retry() {
    exercise_report_reset(false, 12001, true);
}

#[test]
fn q1_refused_retry_preserves_the_last_accepted_report() {
    exercise_report_reset(true, 12001, true);
}

#[test]
fn q1_expired_report_mid_cannot_release_the_partial_body() {
    exercise_report_reset(
        false,
        4000 + u64::from(coaptic::message::Transmission::NON_LIFETIME_MS),
        false,
    );
}

fn exercise_report_reset(refuse_retry: bool, reset_at: u64, released: bool) {
    use coaptic::message::{Message, encode};
    let mut client = fixed();
    let mut server = fixed();
    without_allocating(|| {
        let tag = BodyTag::new(b"lost").unwrap();
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..3072])
            .q_block1()
            .request_tag(tag)
            .send(0)
            .unwrap();
        let key = coaptic::storage::BlockKey::new(call.token(), PEER).with_identity(tag);
        server.transport_mut().incoming = client.transport_mut().take();
        server.poll(0).unwrap();
        server.poll(4000).unwrap();
        let frame = server.transport_mut().take().unwrap();
        let report = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(report.code(), Code::REQUEST_ENTITY_INCOMPLETE);
        if refuse_retry {
            server.transport_mut().refuse = true;
            assert!(server.poll(12000).is_err());
            server.transport_mut().refuse = false;
        }
        assert!(server.engine().lookup_rx_body(key).is_some());
        let mut rst = Frame::default();
        rst.len = encode(&Message::empty_rst(report.message_id()), &mut rst.bytes).unwrap();
        server.transport_mut().incoming = Some(rst);
        server.poll(reset_at).unwrap();
        assert_eq!(server.engine().lookup_rx_body(key).is_none(), released);
        if released {
            assert_eq!(server.transport_mut().len, 0);
        } else {
            let next = server.transport_mut().take().unwrap();
            assert_ne!(
                decode(&next.bytes[..next.len]).unwrap().message_id(),
                report.message_id()
            );
        }
    });
}

#[test]
fn non_q_pacing_missing_report_reissue_delays_next_set_and_recovers() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut client = fixed();
        let mut server = fixed();
        protect(&mut client, &mut server, protected);
        MASK.with(|v| v.set(18));
        LENGTH.with(|v| v.set(11264));
        STATUS.with(|v| v.set(Code::CHANGED));
        EFFECTS.with(|v| v.set(0));
        DISPATCHES.with(|v| v.set(0));
        without_allocating(|| {
            let call = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY[..11264])
                .q_block1()
                .request_tag(BodyTag::new(b"missing").unwrap())
                .no_response(coaptic::message::NoResponse::new(18))
                .deadline(20000)
                .send(0)
                .unwrap();
            let lost = client.transport_mut().take().unwrap();
            for now in 1..10 {
                server.transport_mut().incoming = client.transport_mut().take();
                server.poll(now).unwrap();
            }
            server.poll(4009).unwrap();
            let report = server.transport_mut().take().unwrap();
            let mut wrong = report;
            wrong.peer = Endpoint::v4([192, 0, 2, 99], 5683);
            client.transport_mut().incoming = Some(wrong);
            let _ = client.poll(1000);
            if !protected {
                let reset = client.transport_mut().take().expect("unbound report");
                assert_eq!(reset.peer, wrong.peer);
                let reply = decode(&reset.bytes[..reset.len]).unwrap();
                assert!(reply.is_empty_rst());
                assert_eq!(
                    reply.message_id(),
                    decode(&wrong.bytes[..wrong.len]).unwrap().message_id()
                );
            }
            assert_eq!(client.transport_mut().len, 0);
            client.transport_mut().incoming = Some(report);
            client.poll(4009).unwrap();
            let reissued = client.transport_mut().take().unwrap();
            assert_eq!(client.transport_mut().len, 0);
            let outer = decode(&reissued.bytes[..reissued.len]).unwrap();
            if !protected {
                let old = decode(&lost.bytes[..lost.len]).unwrap();
                assert_eq!(outer.q_block1(), old.q_block1());
                assert_eq!(outer.size1(), old.size1());
                assert_eq!(outer.payload(), old.payload());
                assert_eq!(outer.no_response(), old.no_response());
            }
            #[cfg(feature = "oscore")]
            if protected {
                let mut ctx = context(&[2], &[1]);
                let mut scratch = [0; 1280];
                let (inner, _) = ctx.unprotect_request(&outer, &mut scratch).unwrap();
                assert_eq!(inner.q_block1().unwrap().unwrap().num(), 0);
                assert_eq!(
                    inner.no_response(),
                    Some(Ok(coaptic::message::NoResponse::new(18)))
                );
                assert_eq!(inner.payload(), &BODY[..1024]);
                assert_eq!(inner.size1(), Some(Ok(11264)));
            }
            server.transport_mut().incoming = Some(reissued);
            server.poll(4010).unwrap();
            assert!(server.transport_mut().take().is_none());
            // A network duplicate is not another repair request. It must
            // neither send the block again nor move the next window deadline.
            client.transport_mut().incoming = Some(report);
            client.poll(5000).unwrap();
            assert_eq!(client.transport().len, 0);
            client.poll(6008).unwrap();
            assert_eq!(client.transport_mut().len, 0);
            client.poll(6009).unwrap();
            assert_eq!(
                deliver(&mut client, &mut server, 6010, protected, 18, 10),
                1
            );
            assert_eq!(EFFECTS.with(Cell::get), 1);
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            assert!(client.take_response(call).is_none());
            assert!(client.cancel(call));
            assert_eq!(
                client.take_response(call).unwrap().unwrap_err(),
                coaptic::CallFailure::Cancelled
            );
            client.transport_mut().incoming = Some(report);
            let _ = client.poll(7000);
            if !protected {
                let reset = client.transport_mut().take().expect("forgotten report");
                assert_eq!(reset.peer, report.peer);
                let reply = decode(&reset.bytes[..reset.len]).unwrap();
                assert!(reply.is_empty_rst());
                assert_eq!(
                    reply.message_id(),
                    decode(&report.bytes[..report.len]).unwrap().message_id()
                );
            }
            assert_eq!(client.transport_mut().len, 0);
            let fresh = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY[..11264])
                .q_block1()
                .request_tag(BodyTag::new(b"fresh").unwrap())
                .no_response(coaptic::message::NoResponse::new(18))
                .send(8000)
                .unwrap();
            assert_eq!(client.transport_mut().len, 10);
            assert!(client.cancel(fresh));
        });
    }
}

thread_local! {
    static RNG_OK: Cell<bool> = const { Cell::new(true) };
    static RNG_TOKEN: Cell<u64> = const { Cell::new(0) };
    static JITTER: Cell<u32> = const { Cell::new(1000) };
}
fn entropy(out: &mut [u8]) -> bool {
    if !RNG_OK.with(Cell::get) {
        return false;
    }
    out.fill(0);
    if out.len() == 4 {
        out.copy_from_slice(&JITTER.with(Cell::get).to_be_bytes());
    }
    if out.len() == 8 {
        let token = RNG_TOKEN.with(|v| {
            v.set(v.get() + 1);
            v.get()
        });
        out.copy_from_slice(&token.to_be_bytes());
    }
    true
}
fn randomized() -> App<Buffers, Io, 1, true> {
    RNG_OK.with(|v| v.set(true));
    RNG_TOKEN.with(|v| v.set(0));
    JITTER.with(|v| v.set(1000));
    App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>(),
    )
    .allow_unprotected()
    .randomness(entropy)
    .route("upload", put(upload))
    .bind(Io::default())
    .unwrap()
}
fn begin<S: AppStorage<Token = coaptic::message::Token>>(
    client: &mut Peer<S>,
    now: u64,
) -> coaptic::Call {
    client
        .put("upload")
        .to(PEER)
        .non()
        .payload(&BODY)
        .q_block1()
        .request_tag(BodyTag::new(b"bounds").unwrap())
        .no_response(coaptic::message::NoResponse::new(2))
        .deadline(now + 10000)
        .send(now)
        .unwrap()
}
fn drain<S: AppStorage<Token = coaptic::message::Token>>(client: &mut Peer<S>) {
    while client.transport_mut().take().is_some() {}
}

fn missing(frame: Frame, num: u8, mid: u16) -> Frame {
    missing_report(frame, &[num], mid)
}

fn missing_report(frame: Frame, payload: &[u8], mid: u16) -> Frame {
    use coaptic::message::{ContentFormat, Message, MessageId, Opt, Type, encode};
    let token = decode(&frame.bytes[..frame.len]).unwrap().token();
    let cf = ContentFormat::MISSING_BLOCKS.encode();
    let opts = [Opt::content_format(&cf)];
    let report = Message::new(
        Type::NonConfirmable,
        Code::REQUEST_ENTITY_INCOMPLETE,
        MessageId::new(mid),
    )
    .with_token(token)
    .with_options(&opts)
    .with_payload(payload);
    let mut reply = Frame {
        peer: frame.peer,
        ..Frame::default()
    };
    reply.len = encode(&report, &mut reply.bytes).unwrap();
    reply
}

#[test]
fn non_q2_silent_stream_retries_interrupted_window_without_replaying_accepted_blocks() {
    check_q2_repairs(Q2Case::Retry, false);
    check_q2_repairs(Q2Case::Retry, true);
}

#[test]
fn non_q2_get_sends_the_remaining_sets_when_continue_is_lost() {
    for asynchronous in [false, true] {
        for case in [
            Q2Case::Silent,
            Q2Case::SilentLong,
            Q2Case::FirstLost,
            Q2Case::SecondLost,
            Q2Case::OnTime,
        ] {
            check_q2_repairs(case, asynchronous);
        }
    }
}

#[test]
fn non_q2_repairs_wait_between_payload_sets_without_redispatch() {
    check_q2_repairs(Q2Case::Live, false);
    check_q2_repairs(Q2Case::Live, true);
}

#[test]
fn non_q2_completed_get_paces_a_new_selection_then_releases() {
    check_q2_repairs(Q2Case::Completed, false);
    check_q2_repairs(Q2Case::Completed, true);
}

#[test]
fn non_q2_continue_during_repair_preserves_both_tokens() {
    check_q2_repairs(Q2Case::Overlap, false);
    check_q2_repairs(Q2Case::Overlap, true);
}

#[test]
fn non_q2_long_key_preserves_repair_and_stream() {
    check_q2_repairs(Q2Case::Long, false);
    check_q2_repairs(Q2Case::Long, true);
}

#[test]
fn non_q2_interrupted_and_expired_repairs_release_only_their_owners() {
    for case in [
        Q2Case::Interrupted,
        Q2Case::TemporaryInterrupted,
        Q2Case::Expired,
    ] {
        check_q2_repairs(case, false);
        check_q2_repairs(case, true);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Q2Case {
    Retry,
    Silent,
    SilentLong,
    FirstLost,
    SecondLost,
    OnTime,
    Live,
    Completed,
    Long,
    Overlap,
    Interrupted,
    TemporaryInterrupted,
    Expired,
}

fn check_q2_repairs(case: Q2Case, asynchronous: bool) {
    let completed = matches!(case, Q2Case::Completed | Q2Case::TemporaryInterrupted);
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, OptionsBuilder, Token, Type, encode,
    };
    static DATA: [u8; 375] = {
        let mut data = [0; 375];
        let mut i = 0;
        while i < data.len() {
            data[i] = i as u8;
            i += 1;
        }
        data
    };
    fn read(_: Request<'_>) -> Response<'static> {
        DISPATCHES.with(|v| v.set(v.get() + 1));
        Response::content(&DATA[..LENGTH.with(Cell::get)])
            .etag(b"v1")
            .max_age(73)
            .location_path("record")
    }
    let query = "x".repeat(240);
    let request = |mid: u16, token: &[u8], num: u32, second: Option<u32>| -> Frame {
        let start = BlockValue::new(num, second.is_none(), 0).unwrap().encode();
        let end = second.map(|n| BlockValue::new(n, false, 0).unwrap().encode());
        let mut opts = OptionsBuilder::<5>::new();
        opts.push(Opt::uri_path("data")).unwrap();
        if matches!(case, Q2Case::Long | Q2Case::SilentLong) {
            opts.push(Opt::uri_query(&query)).unwrap();
            opts.push(Opt::uri_query(&query)).unwrap();
        }
        opts.push(Opt::q_block2(&start)).unwrap();
        if let Some(last) = end.as_ref() {
            opts.push(Opt::q_block2(last)).unwrap();
        }
        let msg = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
            .with_token(Token::new(token).unwrap())
            .with_options(opts.as_slice());
        let mut frame = Frame::default();
        frame.len = encode(&msg, &mut frame.bytes).unwrap();
        frame
    };
    fn take(server: &mut LossPeer, token: &[u8], num: u32) {
        let frame = server.transport_mut().take().unwrap();
        let msg = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(msg.ty(), Type::NonConfirmable);
        assert_eq!(msg.token(), Token::new(token).unwrap());
        assert_eq!(msg.code(), Code::CONTENT);
        assert_eq!(msg.etag().next(), Some(b"v1".as_slice()));
        let len = LENGTH.with(Cell::get);
        assert_eq!(msg.max_age(), Some(Ok(73)));
        assert_eq!(msg.location_path().next(), Some(Ok("record")));
        assert_eq!(msg.size2(), Some(Ok(len as u32)));
        let block = msg.q_block2().next().unwrap().unwrap();
        assert_eq!(
            (block.num(), block.more(), block.szx()),
            (num, (num as usize) < len / 16, 0)
        );
        let start = num as usize * 16;
        assert_eq!(msg.payload(), &DATA[start..(start + 16).min(len)]);
    }
    let mut server = App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("data", coaptic::get(read))
    .bind(Io::default())
    .unwrap();
    DISPATCHES.with(|n| n.set(0));
    LENGTH.with(|n| n.set(if completed { 183 } else { 375 }));
    let previous = Cell::new(0);
    let step = |server: &mut LossPeer, now| {
        if asynchronous {
            if server.transport().incoming.is_some() {
                // Register the receive after the preceding progress pass.
                // A wait started at an overdue timer returns Ready without
                // taking the packet. Exercise already retained feedback.
                assert_eq!(
                    ready(server.wait_async(previous.get(), &mut Timer, std::future::pending()))
                        .unwrap(),
                    coaptic::app::AppWake::Ingress
                );
            }
            ready(server.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10))
                .unwrap();
            previous.set(now);
        } else {
            server.poll(now).unwrap();
        }
    };
    without_allocating(|| {
        server.transport_mut().incoming = Some(request(1, b"base", 0, None));
        step(&mut server, 0);
        for n in 0..10 {
            take(&mut server, b"base", n);
        }
        if case == Q2Case::Retry {
            if asynchronous {
                use std::future::Future;
                use std::task::{Context, Waker};
                server.transport_mut().pause_send = true;
                {
                    let mut clock = || Ok::<_, ()>(2000);
                    let mut timer = Timer;
                    let mut pending =
                        std::pin::pin!(server.progress_async(2000, &mut clock, &mut timer, 2100));
                    assert!(
                        pending
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                server.transport_mut().pause_send = false;
            } else {
                server.transport_mut().fail_after = Some(3);
                assert!(matches!(server.poll(2000), Err(coaptic::app::Error::Io(_))));
                server.transport_mut().fail_after = None;
                for n in 10..13 {
                    take(&mut server, b"base", n);
                }
            }
            assert_eq!(server.engine_mut().tx_occupied(), 0);
            assert_eq!(server.next_timeout(), Some(4000));
            step(&mut server, 3999);
            assert_eq!(server.transport().len, 0);
            step(&mut server, 4000);
            for n in (if asynchronous { 10 } else { 13 })..20 {
                take(&mut server, b"base", n);
            }
            assert_eq!(server.next_timeout(), Some(6000));
            step(&mut server, 6000);
            for n in 20..24 {
                take(&mut server, b"base", n);
            }
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(server.next_timeout(), None);
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            return;
        }
        if matches!(
            case,
            Q2Case::Silent
                | Q2Case::SilentLong
                | Q2Case::FirstLost
                | Q2Case::SecondLost
                | Q2Case::OnTime
        ) {
            let mut now = 0;
            for (mid, start, automatic) in [
                (
                    2,
                    10,
                    matches!(
                        case,
                        Q2Case::Silent | Q2Case::SilentLong | Q2Case::FirstLost
                    ),
                ),
                (
                    3,
                    20,
                    matches!(
                        case,
                        Q2Case::Silent | Q2Case::SilentLong | Q2Case::SecondLost
                    ),
                ),
            ] {
                let due = now + 2000;
                assert_eq!(server.next_timeout(), Some(due));
                step(&mut server, due - 1);
                assert_eq!(server.transport().len, 0);
                if automatic {
                    // Even a very late poll opens just one window.
                    now = if start == 10 { due + 6000 } else { due };
                } else {
                    server.transport_mut().incoming = Some(request(mid, b"next", start, None));
                    now = due;
                }
                step(&mut server, now);
                for n in start..(start + 10).min(24) {
                    take(&mut server, b"base", n);
                }
                assert_eq!(server.transport().len, 0);
                assert_eq!(
                    server.storage_usage().tx_body.unwrap().occupied,
                    usize::from(start == 10)
                );
            }
            step(&mut server, now + 5000);
            assert_eq!(server.transport().len, 0);
            assert_eq!(server.next_timeout(), None);
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            return;
        }
        server.transport_mut().incoming = Some(request(2, b"next", 10, None));
        step(&mut server, 50);
        for n in 10..if completed { 12 } else { 20 } {
            take(&mut server, b"base", n);
        }
        assert_eq!(
            server.storage_usage().tx_body.unwrap().occupied,
            usize::from(!completed)
        );
        server.transport_mut().incoming = Some(request(3, b"single", 6, Some(9)));
        step(&mut server, 4050);
        take(&mut server, b"single", 6);
        take(&mut server, b"single", 9);
        server.transport_mut().incoming = Some(request(4, b"mixed", 8, Some(10)));
        step(&mut server, 8050);
        take(&mut server, b"mixed", 8);
        assert_eq!(
            server.transport().len,
            0,
            "NUM 10 must wait for the next payload set"
        );
        assert_eq!(server.next_timeout(), Some(10050));
        if case == Q2Case::Overlap {
            for (mid, token) in [(6, b"base".as_slice()), (7, b"mixed")] {
                server.transport_mut().incoming = Some(request(mid, token, 8, Some(10)));
                step(&mut server, 8400);
                assert_eq!(server.transport().len, 0);
                assert_eq!(server.next_timeout(), Some(10050));
            }
            server.transport_mut().incoming = Some(request(5, b"base", 20, None));
            step(&mut server, 8500);
            for n in 20..24 {
                take(&mut server, b"base", n);
            }
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
        }
        if case == Q2Case::Expired {
            step(&mut server, 247050);
            assert_eq!(server.transport().len, 0);
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(server.next_timeout(), None);
            return;
        }
        step(&mut server, 10049);
        assert_eq!(server.transport().len, 0);
        if matches!(case, Q2Case::Interrupted | Q2Case::TemporaryInterrupted) {
            if asynchronous {
                use std::future::Future;
                use std::task::{Context, Waker};
                server.transport_mut().pause_send = true;
                {
                    let mut clock = || Ok::<_, ()>(10050);
                    let mut timer = Timer;
                    let mut pending =
                        std::pin::pin!(server.progress_async(10050, &mut clock, &mut timer, 10100));
                    assert!(
                        pending
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                server.transport_mut().pause_send = false;
            } else {
                server.transport_mut().refuse = true;
                assert!(matches!(
                    server.poll(10050),
                    Err(coaptic::app::Error::Io(_))
                ));
                server.transport_mut().refuse = false;
            }
            assert_eq!(server.engine_mut().tx_occupied(), 0);
            assert_eq!(
                server.storage_usage().tx_body.unwrap().occupied,
                usize::from(!completed)
            );
            step(&mut server, 10100);
            assert_eq!(server.transport().len, 0);
            server.transport_mut().incoming = Some(request(8, b"retry", 8, Some(10)));
            step(&mut server, 12050);
            take(&mut server, b"retry", 8);
            step(&mut server, 14050);
            take(&mut server, b"retry", 10);
        } else {
            step(&mut server, 10050);
            take(&mut server, b"mixed", 10);
        }
        assert_eq!(server.transport().len, 0);
        if !completed && case != Q2Case::Overlap {
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
            server.transport_mut().incoming = Some(request(5, b"finish", 20, None));
            step(&mut server, 18050);
            for n in 20..24 {
                take(&mut server, b"base", n);
            }
        }
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
        assert_eq!(
            DISPATCHES.with(Cell::get),
            match case {
                Q2Case::TemporaryInterrupted => 4,
                Q2Case::Completed => 3,
                _ => 1,
            }
        );
    });
}

#[test]
fn non_q1_paces_repairs_across_payload_sets_before_resuming() {
    check_repair_sets(false);
}

#[test]
fn non_q1_paces_repairs_across_payload_sets_after_the_last_block() {
    check_repair_sets(true);
}

#[cfg(feature = "oscore")]
#[test]
fn non_q1_protected_report_paces_each_repair_set_once() {
    use coaptic::message::{ContentFormat, Message, MessageId, Opt, Type};
    let mut client = fixed();
    let mut peer = context(&[2], &[1]);
    client.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
    without_allocating(|| {
        let call = begin(&mut client, 0);
        drain(&mut client);
        client.poll(2000).unwrap();
        let last = client.transport().output[9];
        drain(&mut client);
        let mut scratch = [0; 1280];
        let packet = decode(&last.bytes[..last.len]).unwrap();
        let (inner, binding) = peer.unprotect_request(&packet, &mut scratch).unwrap();
        assert_eq!(inner.q_block1().unwrap().unwrap().num(), 19);
        let format = ContentFormat::MISSING_BLOCKS.encode();
        let options = [Opt::content_format(&format)];
        let report = Message::new(
            Type::NonConfirmable,
            Code::REQUEST_ENTITY_INCOMPLETE,
            MessageId::new(401),
        )
        .with_token(call.token())
        .with_options(&options)
        .with_payload(&[9, 10]);
        let mut frame = Frame::default();
        let seq = peer.sender_seq();
        frame.len = peer
            .protect_response_with_piv(&report, binding, &mut frame.bytes)
            .unwrap();
        client.transport_mut().incoming = Some(frame);
        for (at, expected) in [(2100, 9), (4100, 10)] {
            client.poll(at).unwrap();
            assert!(!client.oscore().unwrap().replay_fresh(seq));
            assert_eq!(client.transport().len, 1);
            let repair = client.transport_mut().take().unwrap();
            let packet = decode(&repair.bytes[..repair.len]).unwrap();
            let (inner, _) = peer.unprotect_request(&packet, &mut scratch).unwrap();
            assert_eq!(inner.q_block1().unwrap().unwrap().num(), expected);
            assert_eq!(inner.payload(), &BODY[..1024]);
            client.transport_mut().incoming = Some(frame);
            client.poll(at + 1).unwrap();
            assert_eq!(client.transport().len, 0);
            assert_eq!(client.next_timeout(), Some(at + 2000));
        }
        assert!(client.cancel(call));
        assert!(client.oscore().unwrap().lookup(call.token()).is_none());
    });
}

fn check_repair_sets(final_set: bool) {
    for distinct in [false, true] {
        for asynchronous in [false, true] {
            let mut client = fixed();
            without_allocating(|| {
                let request = client
                    .put("upload")
                    .to(PEER)
                    .non()
                    .payload(&BODY[..23 * 1024 + 1])
                    .request_tag(BodyTag::new(b"sets").unwrap())
                    .deadline(30000);
                let call = if distinct {
                    request.q_block1_distinct_tokens()
                } else {
                    request.q_block1()
                }
                .send(0)
                .unwrap();
                let step = |client: &mut LossPeer, now, packet: Option<Frame>| {
                    client.transport_mut().incoming = packet;
                    if asynchronous {
                        if packet.is_some() {
                            ready(client.wait_async(now, &mut Timer, std::future::pending()))
                                .unwrap();
                        }
                        ready(client.progress_async(
                            now,
                            &mut || Ok::<_, ()>(now),
                            &mut Timer,
                            now + 10,
                        ))
                        .unwrap();
                    } else {
                        client.poll(now).unwrap();
                    }
                };
                assert_eq!(client.transport().len, 10);
                drain(&mut client);
                step(&mut client, 2000, None);
                assert_eq!(client.transport().len, 10);
                let source = client.transport().output[9];
                drain(&mut client);
                let now = if final_set {
                    step(&mut client, 4000, None);
                    assert_eq!(client.transport().len, 4);
                    drain(&mut client);
                    4100
                } else {
                    2100
                };
                let report = if final_set {
                    missing_report(source, &[8, 9, 10, 12, 20, 23], 100)
                } else {
                    missing_report(source, &[8, 9, 10, 12], 100)
                };
                step(&mut client, now, Some(report));
                for (i, expected) in [
                    [8, 9].as_slice(),
                    if final_set { &[10, 11, 12] } else { &[10, 12] },
                    if final_set {
                        &[20, 23]
                    } else {
                        &[20, 21, 22, 23]
                    },
                ]
                .into_iter()
                .enumerate()
                {
                    let due = now + i as u64 * 2000;
                    if i != 0 {
                        assert_eq!(client.next_timeout(), Some(due));
                        step(&mut client, due - 1, None);
                        assert_eq!(client.transport().len, 0);
                        step(&mut client, due, None);
                    }
                    assert_eq!(client.transport().len, expected.len(), "set {i}");
                    for &num in expected {
                        let packet = client.transport_mut().take().unwrap();
                        let msg = decode(&packet.bytes[..packet.len]).unwrap();
                        let block = msg.q_block1().unwrap().unwrap();
                        assert_eq!((block.num(), block.more(), block.szx()), (num, num < 23, 6));
                        assert_eq!(msg.payload().len(), if num == 23 { 1 } else { 1024 });
                        assert_eq!(msg.token() != call.token(), distinct);
                    }
                    step(&mut client, due + 1, Some(report));
                    assert_eq!(client.transport().len, 0);
                    if i == 0 {
                        let followup = if final_set {
                            // A fresh report shares one queued NUM and adds one.
                            missing_report(source, &[11, 12], 101)
                        } else {
                            // Do not skip an outstanding repair on a racing Continue.
                            response_to(source, false, Code::CONTINUE, Some(19))
                        };
                        step(&mut client, due + 2, Some(followup));
                        assert_eq!(client.transport().len, 0);
                    }
                }
                assert_eq!(client.next_timeout(), Some(30000));
                assert!(client.cancel(call));
                assert_eq!(client.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn non_q1_queued_repair_refusal_and_cancel_release_the_upload() {
    use std::task::{Context, Waker};
    let mut client = fixed();
    without_allocating(|| {
        for case in 0..4 {
            let start = case * 12000;
            let call = begin(&mut client, start);
            drain(&mut client);
            client.poll(start + 2000).unwrap();
            let source = client.transport().output[9];
            drain(&mut client);
            client.transport_mut().incoming = Some(missing_report(
                source,
                &[9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
                105,
            ));
            client.poll(start + 2100).unwrap();
            assert_eq!(client.transport().len, 1);
            drain(&mut client);
            let due = start + 4100;
            assert_eq!(client.next_timeout(), Some(due));
            match case {
                0 => assert!(client.cancel(call)),
                1 => {
                    client.transport_mut().incoming = Some(missing(source, 19, 106));
                    client.poll(due - 2).unwrap();
                    assert_eq!(client.next_timeout(), Some(due));
                    assert_eq!(client.transport().len, 0);
                    // No room for a further set. This must not consume its
                    // MID, displace a prior repair or terminate the upload.
                    let retry = missing(source, 4, 107);
                    client.transport_mut().incoming = Some(retry);
                    client.poll(due - 1).unwrap();
                    assert!(client.take_response(call).is_none());
                    assert_eq!(client.next_timeout(), Some(due));
                    client.poll(due).unwrap();
                    assert_eq!(client.transport().len, 10);
                    for num in 10..20 {
                        let frame = client.transport_mut().take().unwrap();
                        let msg = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(msg.q_block1().unwrap().unwrap().num(), num);
                    }
                    client.transport_mut().incoming = Some(retry);
                    client.poll(due + 2000).unwrap();
                    assert_eq!(client.transport().len, 1);
                    let frame = client.transport_mut().take().unwrap();
                    let msg = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(msg.q_block1().unwrap().unwrap().num(), 4);
                    assert!(client.cancel(call));
                }
                2 => {
                    client.transport_mut().refuse = true;
                    assert!(client.poll(due).is_err());
                    client.transport_mut().refuse = false;
                }
                _ => {
                    client.transport_mut().pause_send = true;
                    {
                        let mut timer = Timer;
                        let mut clock = || Ok::<_, ()>(due);
                        let mut future = std::pin::pin!(client.progress_async(
                            due,
                            &mut clock,
                            &mut timer,
                            due + 10
                        ));
                        assert!(
                            future
                                .as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                                .is_pending()
                        );
                    }
                    client.transport_mut().pause_send = false;
                }
            }
            let failure = if case <= 1 {
                coaptic::CallFailure::Cancelled
            } else {
                coaptic::CallFailure::ContinuationFailed
            };
            assert_eq!(client.take_response(call).unwrap().unwrap_err(), failure);
            client.poll(due + 2001).unwrap();
            assert_eq!(client.transport().len, 0);
            assert_eq!(client.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(client.engine_mut().tx_occupied(), 0);
            assert_eq!(client.next_timeout(), None);
        }
    });
}

#[test]
fn distinct_q1_each_received_token_can_repair_and_complete_the_upload() {
    let mut data = [0; 2305];
    for (num, part) in data.chunks_mut(1024).enumerate() {
        part.fill(num as u8);
    }
    for build in [fixed, randomized] {
        let mut client = build();
        without_allocating(|| {
            for gap in 0..3 {
                for position in (0..3).filter(|&i| i != gap) {
                    let call = client
                        .put("upload")
                        .to(PEER)
                        .non()
                        .payload(&data)
                        .q_block1_distinct_tokens()
                        .request_tag(BodyTag::new(b"body").unwrap())
                        .send(0)
                        .unwrap();
                    assert_eq!(client.transport().len, 3);
                    let mut frames = [Frame::default(); 4];
                    for i in 0..4 {
                        if i == 3 {
                            let report = missing(frames[position], gap as u8, 90);
                            for now in [1, 2] {
                                client.transport_mut().incoming = Some(report);
                                client.poll(now).unwrap();
                                assert_eq!(client.transport().len, 1);
                            }
                        }
                        let frame = client.transport_mut().take().unwrap();
                        let packet = decode(&frame.bytes[..frame.len]).unwrap();
                        let num = if i == 3 { gap } else { i };
                        assert_eq!(packet.q_block1().unwrap().unwrap().num(), num as u32);
                        assert_eq!(packet.size1(), Some(Ok(data.len() as u32)));
                        assert_eq!(packet.request_tag().next(), Some(b"body".as_slice()));
                        assert_eq!(packet.payload(), data.chunks(1024).nth(num).unwrap());
                        if i == 0 {
                            assert_eq!(packet.token(), call.token());
                        }
                        for prior in &frames[..i] {
                            let old = decode(&prior.bytes[..prior.len]).unwrap();
                            assert_ne!(old.message_id(), packet.message_id());
                            assert_ne!(old.token(), packet.token());
                        }
                        frames[i] = frame;
                    }
                    client.transport_mut().incoming =
                        Some(response_to(frames[position], false, Code::CHANGED, None));
                    client.poll(3).unwrap();
                    let response = client.take_response(call).unwrap().unwrap();
                    assert_eq!(response.code(), Code::CHANGED);
                    assert_eq!(response.token(), Some(call.token()));
                    assert!(!client.cancel(call));
                    assert_eq!(client.transport().len, 0);
                }
            }
        });
    }
}
#[test]
fn distinct_q1_two_live_peers_isolate_tokens_and_report_ids() {
    let mut client = fixed();
    let other = Endpoint::v4([192, 0, 2, 3], 5683);
    let start = |client: &mut App<Buffers, Io, 1, true>, peer| {
        let call = client
            .put("upload")
            .to(peer)
            .non()
            .payload(&BODY[..2305])
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(b"x").unwrap())
            .send(0)
            .unwrap();
        let report = missing(client.transport().output[1], 0, 71);
        drain(client);
        (call, report)
    };
    without_allocating(|| {
        let (first, a) = start(&mut client, PEER);
        let (second, b) = start(&mut client, other);
        client.transport_mut().incoming = Some(Frame { peer: other, ..a });
        client.poll(1).unwrap();
        let reset = client.transport_mut().take().unwrap();
        assert_eq!(reset.peer, other);
        assert!(decode(&reset.bytes[..reset.len]).unwrap().is_empty_rst());
        for report in [a, b] {
            client.transport_mut().incoming = Some(report);
            client.poll(2).unwrap();
            let repair = client.transport_mut().take().unwrap();
            assert_eq!(repair.peer, report.peer);
            assert_eq!(
                decode(&repair.bytes[..repair.len])
                    .unwrap()
                    .q_block1()
                    .unwrap()
                    .unwrap()
                    .num(),
                0
            );
            assert_eq!(client.transport().len, 0);
        }
        assert!(client.cancel(first));
        assert!(client.cancel(second));
    });
}

#[test]
fn distinct_q1_qblock2_response_keeps_only_the_replying_payload_token() {
    use coaptic::message::{BlockValue, Message, MessageId, Opt, OptionNumber, Type, encode};
    let mut client = fixed();
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..2305])
            .q_block1_distinct_tokens()
            .q_block2()
            .request_tag(BodyTag::new(b"reply").unwrap())
            .send(0)
            .unwrap();
        let first = client.transport().output[0];
        let other = client.transport().output[1];
        let last = client.transport().output[2];
        drain(&mut client);
        let fragment = |request: Frame, mid, num, byte| {
            let q = BlockValue::new(num, num != 2, 0).unwrap().encode();
            let options = [
                Opt::etag(b"v1"),
                Opt::new(OptionNumber::SIZE2, &[48]),
                Opt::q_block2(&q),
            ];
            let payload = [byte; 16];
            let response = Message::new(Type::NonConfirmable, Code::CHANGED, MessageId::new(mid))
                .with_token(decode(&request.bytes[..request.len]).unwrap().token())
                .with_options(&options)
                .with_payload(&payload);
            let mut frame = Frame::default();
            frame.len = encode(&response, &mut frame.bytes).unwrap();
            frame
        };
        client.transport_mut().incoming = Some(fragment(last, 40, 0, 1));
        client.poll(1).unwrap();
        assert!(client.take_response(call).is_none());
        // The answering token still matches the download exchange. Delayed
        // upload feedback on it must leave that exchange intact.
        let due = client.next_timeout();
        for feedback in [
            response_to(last, false, Code::CONTINUE, Some(2)),
            missing(last, 1, 99),
        ] {
            client.transport_mut().incoming = Some(feedback);
            client.poll(2).unwrap();
            assert_eq!(client.next_timeout(), due);
            assert_eq!(client.transport().len, 0);
            assert!(client.take_response(call).is_none());
        }
        client.transport_mut().incoming = Some(fragment(other, 41, 1, 9));
        client.poll(2).unwrap();
        assert!(client.take_response(call).is_none());
        client.transport_mut().incoming = Some(fragment(first, 43, 1, 9));
        client.poll(2).unwrap();
        assert!(client.take_response(call).is_none());
        client.transport_mut().incoming = Some(fragment(last, 42, 2, 3));
        client.poll(3).unwrap();
        assert!(client.take_response(call).is_none());
        let due = 3 + u64::from(coaptic::message::QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
        client.poll(due).unwrap();
        let repair = client.transport_mut().take().expect("one missing fragment");
        let packet = decode(&repair.bytes[..repair.len]).unwrap();
        assert_eq!(
            packet.token(),
            decode(&last.bytes[..last.len]).unwrap().token()
        );
        let mut selectors = packet.q_block2();
        assert_eq!(selectors.next(), Some(BlockValue::new(1, false, 0)));
        assert!(selectors.next().is_none());
        client.transport_mut().incoming = Some(fragment(last, 44, 1, 2));
        client.poll(due + 1).unwrap();
        let response = client
            .take_response(call)
            .expect("whole Q-Block2 reply")
            .unwrap();
        assert_eq!(response.token(), Some(call.token()));
        let mut expected = [1; 48];
        expected[16..32].fill(2);
        expected[32..].fill(3);
        assert_eq!(response.body(), Some(expected.as_slice()));
    });
}

#[test]
fn q1_upload_reply_repair_does_not_dispatch_the_write_twice() {
    repair_write_result::<false>(false, true, None);
    repair_write_result::<false>(false, false, None);
}

#[test]
fn tagged_write_static_reply_survives_a_lost_block() {
    repair_write_result::<true>(false, true, None);
    repair_write_result::<true>(false, false, None);
}

#[test]
fn conditional_q1_upload_reply_repair_preserves_block_zero_precondition() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        repair_write_result::<false>(false, true, Some(order));
    }
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q1_upload_reply_repair_uses_the_authenticated_snapshot() {
    repair_write_result::<false>(true, false, None);
    repair_write_result::<false>(true, false, Some([0, 1, 2]));
}

fn repair_write_result<const STATIC: bool>(
    protected: bool,
    distinct: bool,
    conditional_order: Option<[usize; 3]>,
) {
    fn respond<const STATIC: bool>(request: Request<'_>) -> Response<'static> {
        DISPATCHES.with(|count| count.set(count.get() + 1));
        if request.body() != Some(&BODY[..2305]) {
            return Response::bad_request();
        }
        let response = Response::new(Code::CHANGED).etag(b"result");
        if STATIC {
            response.with_static(&BODY[..2501])
        } else {
            response.payload_borrowed(&BODY[..2501])
        }
    }

    let mut client = fixed();
    let mut server = fixed_with_put(respond::<STATIC>);
    protect(&mut client, &mut server, protected);
    DISPATCHES.with(|count| count.set(0));
    without_allocating(|| {
        let request = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..2305])
            .q_block2()
            .request_tag(BodyTag::new(b"reply").unwrap());
        let request = if conditional_order.is_some() {
            request.if_none_match()
        } else {
            request
        };
        let call = if distinct {
            request.q_block1_distinct_tokens()
        } else {
            request.q_block1()
        }
        .send(0)
        .unwrap();
        assert_eq!(client.transport().len, 3);
        for index in conditional_order.unwrap_or([0, 1, 2]) {
            server.transport_mut().incoming = Some(client.transport().output[index]);
            server.poll(1).unwrap();
        }
        drain(&mut client);
        assert_eq!(DISPATCHES.with(Cell::get), 1);
        assert_eq!(server.transport().len, 3);
        for num in 0..3 {
            let frame = server.transport_mut().take().unwrap();
            let packet = decode(&frame.bytes[..frame.len]).unwrap();
            if protected {
                assert!(packet.oscore().is_some());
            } else {
                assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), num);
            }
            if num != 1 {
                client.transport_mut().incoming = Some(frame);
                client.poll(2).unwrap();
            }
        }
        let due = 2 + u64::from(coaptic::message::QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
        client.poll(due).unwrap();
        let repair = client.transport_mut().take().unwrap();
        let packet = decode(&repair.bytes[..repair.len]).unwrap();
        if protected {
            assert!(packet.oscore().is_some());
        } else {
            assert_eq!(packet.code(), Code::PUT);
            assert!(packet.payload().is_empty());
            assert_eq!(packet.if_none_match(), conditional_order.is_some());
            assert_eq!(packet.q_block2().next().unwrap().unwrap().num(), 1);
        }
        server.transport_mut().incoming = Some(repair);
        server.poll(due + 1).unwrap();
        assert_eq!(DISPATCHES.with(Cell::get), 1, "repair repeated the PUT");
        client.transport_mut().incoming = server.transport_mut().take();
        client.poll(due + 2).unwrap();
        let response = client.take_response(call).unwrap().unwrap();
        assert_eq!(response.token(), Some(call.token()));
        assert_eq!(response.code(), Code::CHANGED);
        assert_eq!(response.body(), Some(&BODY[..2501]));
    });
}

#[test]
fn tagged_write_first_empty_put_can_select_only_block_zero() {
    for static_body in [false, true] {
        check_empty_write_reply(21, false, 1, static_body);
    }
}

#[test]
fn tagged_write_one_block_result_survives_a_lost_reply() {
    for static_body in [false, true] {
        check_empty_write_reply(13, true, 0, static_body);
    }
}

fn check_empty_write_reply(size: usize, whole: bool, missing: u32, static_body: bool) {
    use coaptic::message::{BlockValue, Message, MessageId, Opt, Token, Type, encode};
    let mut server = fixed();
    let mut calls = 0;
    for (mid, num, more) in [(21, 0, whole), (22, missing, false)] {
        let block = BlockValue::new(num, more, 0).unwrap().encode();
        let options = [
            Opt::uri_path("upload"),
            Opt::q_block2(&block),
            Opt::request_tag(b"new"),
        ];
        let token = Token::new(&[mid as u8]).unwrap();
        let message = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(mid))
            .with_token(token)
            .with_options(&options);
        let mut frame = Frame::default();
        frame.len = encode(&message, &mut frame.bytes).unwrap();
        server.transport_mut().incoming = Some(frame);
        server
            .poll_with(u64::from(mid), |request, _| {
                calls += 1;
                assert!(request.payload().is_empty());
                let response = Response::new(Code::CHANGED).etag(b"done");
                if static_body {
                    response.with_static(&BODY[..size])
                } else {
                    response.payload_borrowed(&BODY[..size])
                }
            })
            .unwrap();
        assert_eq!(calls, 1, "one write for both selections");
        let frame = server.transport_mut().take().unwrap();
        let msg = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(msg.code(), Code::CHANGED);
        assert_eq!(msg.token(), token);
        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
        let offset = num as usize * 16;
        assert_eq!(msg.payload(), &BODY[offset..size.min(offset + 16)]);
        assert!(server.transport_mut().take().is_none());
    }
}

#[test]
fn tagged_write_repair_after_first_or_partial_send_failure() {
    for sent in 0..3 {
        check_interrupted_write_reply(Some(sent));
    }
}

#[test]
fn tagged_write_repair_after_dropping_pending_send() {
    check_interrupted_write_reply(None);
}

fn check_interrupted_write_reply(fail_after: Option<usize>) {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, Token, Transmission, Type, encode,
    };
    use std::task::{Context, Waker};

    let request = |mid: u16, initial: bool| {
        let block = BlockValue::new(0, initial, 0).unwrap().encode();
        let options = [
            Opt::uri_path("upload"),
            Opt::q_block2(&block),
            Opt::request_tag(b"write"),
        ];
        let message = Message::new(Type::NonConfirmable, Code::POST, MessageId::new(mid))
            .with_token(Token::new(&mid.to_be_bytes()).unwrap())
            .with_options(&options)
            .with_payload(if initial { b"change" } else { b"" });
        let mut frame = Frame::default();
        frame.len = encode(&message, &mut frame.bytes).unwrap();
        frame
    };
    let mut server = fixed();
    let calls = Cell::new(0);
    let respond = |_: Request<'_>, _| {
        calls.set(calls.get() + 1);
        Response::new(Code::CHANGED)
            .etag(b"done")
            .with_static(&BODY[..35])
    };
    without_allocating(|| {
        server.transport_mut().incoming = Some(request(32, true));
        if let Some(sent) = fail_after {
            server.transport_mut().fail_after = Some(sent);
            assert!(matches!(
                server.poll_with(1, respond),
                Err(coaptic::app::Error::Io(_))
            ));
            assert_eq!(server.transport().len, sent);
            server.transport_mut().fail_after = None;
            drain(&mut server);
        } else {
            ready(server.wait_async(1, &mut Timer, std::future::pending())).unwrap();
            server.transport_mut().pause_send = true;
            {
                let mut timer = Timer;
                let mut clock = || Ok::<_, ()>(1);
                let mut future = std::pin::pin!(
                    server.progress_with_async(1, &mut clock, &mut timer, 20, respond)
                );
                assert!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            server.transport_mut().pause_send = false;
        }
        assert_eq!(calls.get(), 1);
        assert_eq!(server.engine_mut().tx_occupied(), 0);
        server.transport_mut().incoming = Some(request(33, false));
        server.poll_with(2, respond).unwrap();
        assert_eq!(calls.get(), 1, "repair repeated the POST");
        let frame = server.transport_mut().take().unwrap();
        let msg = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(msg.code(), Code::CHANGED);
        assert_eq!(msg.token(), Token::new(&33u16.to_be_bytes()).unwrap());
        assert_eq!(msg.payload(), &BODY[..16]);
        assert!(server.transport_mut().take().is_none());
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
        server
            .poll(2 + u64::from(Transmission::EXCHANGE_LIFETIME_MS))
            .unwrap();
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
    });
}

#[test]
fn tagged_write_q2_matches_ordered_tags_across_windows_and_expires() {
    use coaptic::message::{
        BlockValue, Message, MessageId, Opt, Token, Transmission, Type, encode,
    };
    static A: [u8; 183] = [1; 183];
    static B: [u8; 183] = [2; 183];
    fn respond(request: Request<'_>) -> Response<'static> {
        DISPATCHES.with(|count| count.set(count.get() + 1));
        match request.payload() {
            b"a" => Response::new(Code::CHANGED).etag(b"a").payload_borrowed(&A),
            b"b" => Response::new(Code::CHANGED).etag(b"b").payload_borrowed(&B),
            _ => Response::bad_request(),
        }
    }
    let mut server = App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("upload", coaptic::post(respond))
    .bind(Io::default())
    .unwrap();
    DISPATCHES.with(|count| count.set(0));

    let request = |mid, token: &[u8], tag: &[u8], num, more, payload: &[u8]| {
        let block = BlockValue::new(num, more, 0).unwrap().encode();
        let options = [
            Opt::uri_path("upload"),
            Opt::q_block2(&block),
            Opt::request_tag(b""),
            Opt::request_tag(tag),
        ];
        let msg = Message::new(Type::NonConfirmable, Code::POST, MessageId::new(mid))
            .with_token(Token::new(token).unwrap())
            .with_options(&options)
            .with_payload(payload);
        let mut frame = Frame::default();
        frame.len = encode(&msg, &mut frame.bytes).unwrap();
        frame
    };
    without_allocating(|| {
        for (mid, tag) in [(10, b"a"), (11, b"b")] {
            server.transport_mut().incoming = Some(request(mid, tag, tag, 0, true, tag));
            server.poll(1).unwrap();
            assert_eq!(server.transport().len, 10);
            drain(&mut server);
        }
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 2);
        server.transport_mut().incoming = Some(request(18, b"third", b"c", 0, true, b"a"));
        let outcome = server.poll(2);
        assert_eq!(
            DISPATCHES.with(Cell::get),
            2,
            "third write ran with no reply slot"
        );
        outcome.unwrap();
        let refused = server.transport_mut().take().unwrap();
        assert_eq!(
            decode(&refused.bytes[..refused.len]).unwrap().code(),
            Code::SERVICE_UNAVAILABLE
        );
        server.transport_mut().incoming = Some(request(19, b"all", b"a", 0, true, b""));
        server.poll(2).unwrap();
        assert_eq!(DISPATCHES.with(Cell::get), 2);
        assert_eq!(server.transport().len, 10);
        drain(&mut server);
        // The exact token never gives access to the other result.
        server.transport_mut().incoming = Some(request(12, b"a", b"b", 1, false, b""));
        server.poll(2).unwrap();
        let refused = server.transport_mut().take().unwrap();
        assert_eq!(
            decode(&refused.bytes[..refused.len]).unwrap().code(),
            Code::BAD_REQUEST
        );

        server.transport_mut().incoming = Some(request(13, b"pull", b"b", 10, true, b""));
        server.poll(3).unwrap();
        for (num, expected) in [(10, &B[160..176]), (11, &B[176..])] {
            let frame = server.transport_mut().take().unwrap();
            let msg = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(msg.token(), Token::new(b"b").unwrap());
            assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
            assert_eq!(msg.payload(), expected);
        }
        for (mid, tag, expected) in [(14, b"a", &A), (15, b"b", &B)] {
            server.transport_mut().incoming = Some(request(mid, b"fix", tag, 0, false, b""));
            server.poll(4).unwrap();
            let frame = server.transport_mut().take().unwrap();
            let msg = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(msg.token(), Token::new(b"fix").unwrap());
            assert_eq!(msg.payload(), &expected[..16]);
        }
        assert_eq!(DISPATCHES.with(Cell::get), 2);
        let expired = 4 + u64::from(Transmission::EXCHANGE_LIFETIME_MS);
        server.poll(expired).unwrap();
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
        server.transport_mut().incoming = Some(request(16, b"late", b"b", 1, false, b""));
        server.poll(expired + 1).unwrap();
        let refused = server.transport_mut().take().unwrap();
        assert_eq!(
            decode(&refused.bytes[..refused.len]).unwrap().code(),
            Code::BAD_REQUEST
        );
        assert_eq!(DISPATCHES.with(Cell::get), 2);
        server.transport_mut().incoming = Some(request(17, b"new", b"a", 0, true, b"a"));
        server.poll(expired + 2).unwrap();
        assert_eq!(server.transport().len, 10);
        assert_eq!(DISPATCHES.with(Cell::get), 3);
    });
}

#[test]
fn distinct_q1_paces_every_set_without_continue() {
    let mut client = fixed();
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY)
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(b"pace").unwrap())
            .send(0)
            .unwrap();
        let mut tokens = [None; 32];
        for (index, count) in [10, 10, 10, 2].into_iter().enumerate() {
            if index > 0 {
                let due = 2000 * index as u64;
                assert_eq!(client.next_timeout(), Some(due));
                client.poll(due).unwrap();
            }
            assert_eq!(client.transport().len, count);
            for offset in 0..count {
                let frame = client.transport_mut().take().unwrap();
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                let num = index * 10 + offset;
                assert_eq!(packet.q_block1().unwrap().unwrap().num(), num as u32);
                assert!(!tokens[..num].contains(&Some(packet.token())));
                tokens[num] = Some(packet.token());
            }
        }
        assert!(client.cancel(call));
    });
}

#[test]
fn distinct_q1_reordered_loss_and_repair_complete_between_apps() {
    let mut client = randomized();
    let mut server = fixed();
    LENGTH.with(|v| v.set(2305));
    MASK.with(|v| v.set(16));
    EFFECTS.with(|v| v.set(0));
    DISPATCHES.with(|v| v.set(0));
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..2305])
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(b"pair").unwrap())
            .no_response(coaptic::message::NoResponse::new(16))
            .send(0)
            .unwrap();
        for pos in [2, 0] {
            server.transport_mut().incoming = Some(client.transport().output[pos]);
            server.poll(1).unwrap();
        }
        drain(&mut client);
        server.poll(4001).unwrap();
        let report = server.transport_mut().take().unwrap();
        assert_eq!(
            decode(&report.bytes[..report.len]).unwrap().code(),
            Code::REQUEST_ENTITY_INCOMPLETE
        );
        client.transport_mut().incoming = Some(report);
        client.poll(4002).unwrap();
        assert_eq!(deliver(&mut client, &mut server, 4003, false, 16, 1), 1);
        assert_eq!(DISPATCHES.with(Cell::get), 1);
        assert_eq!(EFFECTS.with(Cell::get), 1);
        client.transport_mut().incoming = server.transport_mut().take();
        client.poll(4004).unwrap();
        let response = client.take_response(call).unwrap().unwrap();
        assert_eq!(response.code(), Code::CHANGED);
        assert_eq!(response.token(), Some(call.token()));
    });
}

#[test]
fn distinct_q1_multiset_loss_repairs_both_directions_once() {
    check_multiset_loss(Feedback::Distinct, false);
}

#[test]
fn shared_q1_delayed_continue_does_not_end_the_q2_reply() {
    check_multiset_loss(Feedback::DelayedContinue, false);
}

#[test]
fn shared_q1_duplicate_report_does_not_end_the_q2_reply() {
    check_multiset_loss(Feedback::DuplicateReport, false);
}

#[test]
fn shared_q1_ordinary_incomplete_ends_the_q2_reply() {
    check_multiset_loss(Feedback::OrdinaryError, false);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q1_late_continue_keeps_the_q2_reply_recoverable() {
    check_multiset_loss(Feedback::DelayedContinue, true);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q1_late_report_keeps_the_q2_reply_recoverable() {
    check_multiset_loss(Feedback::DuplicateReport, true);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q1_ordinary_incomplete_ends_the_q2_reply() {
    check_multiset_loss(Feedback::OrdinaryError, true);
}

#[derive(Clone, Copy)]
enum Feedback {
    Distinct,
    DelayedContinue,
    DuplicateReport,
    OrdinaryError,
}

type LossPeer = App<Buffers, Io, 1, true>;
type Step<'a> = &'a dyn Fn(&mut LossPeer, u64, Option<Frame>);

// The captured packets belong to older requests. They can be discarded
// before Call matching. Also send feedback on the current request, using
// the server's next response sequence and the normal OSCORE encoder.
#[cfg(feature = "oscore")]
fn current_feedback(server: &mut LossPeer, repair: Frame, feedback: Feedback) -> (Frame, u64) {
    use coaptic::message::{BlockValue, ContentFormat, Message, MessageId, Opt, Type};
    let outer = decode(&repair.bytes[..repair.len]).unwrap();
    let mut scratch = [0; 1280];
    let (inner, binding) = context(&[2], &[1])
        .unprotect_request(&outer, &mut scratch)
        .unwrap();
    assert_eq!(inner.q_block1().unwrap().unwrap().num(), 21);
    let q = BlockValue::new(19, true, 6).unwrap().encode();
    let cf = ContentFormat::MISSING_BLOCKS.encode();
    let continued = [Opt::q_block1(&q)];
    let missing = [Opt::content_format(&cf)];
    let incomplete = Code::REQUEST_ENTITY_INCOMPLETE;
    let (code, options, payload): (_, &[_], &[u8]) = match feedback {
        Feedback::DelayedContinue => (Code::CONTINUE, &continued, &[]),
        Feedback::DuplicateReport => (incomplete, &missing, &[21]),
        Feedback::OrdinaryError => (incomplete, &[], &[]),
        Feedback::Distinct => unreachable!(),
    };
    let response = Message::new(Type::NonConfirmable, code, MessageId::new(500))
        .with_token(outer.token())
        .with_options(options)
        .with_payload(payload);
    let mut frame = Frame::default();
    let ctx = server.oscore_mut().unwrap();
    let sequence = ctx.sender_seq();
    frame.len = ctx
        .protect_response_with_piv(&response, binding, &mut frame.bytes)
        .unwrap();
    (frame, sequence)
}

fn finish_upload(
    client: &mut LossPeer,
    server: &mut LossPeer,
    step: Step<'_>,
    protected: bool,
) -> (Frame, Frame, Frame) {
    // Lose the first Continue and use the next one for immediate credit.
    let mut delayed = None;
    for now in [1, 2001] {
        assert_eq!(client.transport().len, 10);
        while let Some(frame) = client.transport_mut().take() {
            step(server, now, Some(frame));
        }
        let ack = server.transport_mut().take().unwrap();
        if !protected {
            assert_eq!(
                decode(&ack.bytes[..ack.len]).unwrap().code(),
                Code::CONTINUE
            );
        }
        if now == 1 {
            delayed = Some(ack);
            step(client, 2000, None);
        } else {
            step(client, now + 1, Some(ack));
        }
    }
    // Lose block 21 and deliver the other blocks out of order.
    assert_eq!(client.transport().len, 4);
    for i in [3, 0, 2] {
        step(server, 2003, Some(client.transport().output[i]));
    }
    drain(client);
    assert_eq!(DISPATCHES.with(Cell::get), 0);
    step(server, 6003, None);
    let report = server.transport_mut().take().unwrap();
    step(client, 6004, Some(report));
    assert_eq!(client.transport().len, 1);
    let repair = client.transport_mut().take().unwrap();
    let packet = decode(&repair.bytes[..repair.len]).unwrap();
    if !protected {
        assert_eq!(packet.q_block1().unwrap().unwrap().num(), 21);
    }
    step(server, 6005, Some(repair));
    assert_eq!(DISPATCHES.with(Cell::get), 1);
    assert_eq!(server.transport().len, 10);
    // Lose a reply block before delivering late upload feedback.
    for i in 0..10 {
        let frame = server.transport_mut().take().unwrap();
        if i != 1 {
            step(client, 6006, Some(frame));
        }
    }
    (delayed.unwrap(), report, repair)
}

fn repair_multiset_reply(
    client: &mut LossPeer,
    server: &mut LossPeer,
    step: Step<'_>,
    token: coaptic::message::Token,
    protected: bool,
) {
    step(client, 10006, None);
    for (now, num, more, count) in [
        (10007, 1, false, 1),
        (10009, 10, true, 0),
        (14009, 10, false, 2),
    ] {
        assert_eq!(client.transport().len, 1);
        let pull = client.transport_mut().take().unwrap();
        let msg = decode(&pull.bytes[..pull.len]).unwrap();
        assert_eq!(msg.token(), token);
        #[cfg(feature = "oscore")]
        let mut scratch = [0; 1280];
        #[cfg(feature = "oscore")]
        let msg = if protected {
            context(&[2], &[1])
                .unprotect_request(&msg, &mut scratch)
                .unwrap()
                .0
        } else {
            msg
        };
        #[cfg(not(feature = "oscore"))]
        assert!(!protected);
        assert!(msg.payload().is_empty());
        let mut selectors = msg.q_block2();
        let block = selectors.next().unwrap().unwrap();
        assert_eq!((block.num(), block.more()), (num, more));
        if count == 2 {
            assert_eq!(selectors.next().unwrap().unwrap().num(), 11);
        }
        assert!(selectors.next().is_none());
        if more {
            // Lose the window pull too. Size2 proves both tail blocks are missing.
            step(client, 14008, None);
            continue;
        }
        step(server, now, Some(pull));
        assert_eq!(server.transport().len, count);
        while let Some(frame) = server.transport_mut().take() {
            step(client, now + 1, Some(frame));
        }
    }
}

fn check_multiset_loss(feedback: Feedback, protected: bool) {
    // The pattern restarts at a different offset in each 1 KiB block.
    static DATA: [u8; 23 * 1024 + 1] = {
        let mut data = [0; 23 * 1024 + 1];
        let mut i = 0;
        while i < data.len() {
            data[i] = (i % 251) as u8;
            i += 1;
        }
        data
    };
    const REPLY: usize = 11 * 1024 + 3;
    fn write(request: Request<'_>) -> Response<'static> {
        DISPATCHES.with(|n| n.set(n.get() + 1));
        assert_eq!(request.body(), Some(DATA.as_slice()));
        Response::new(Code::CHANGED)
            .etag(b"result")
            .with_static(&DATA[..REPLY])
    }
    for asynchronous in [false, true] {
        let mut client = fixed();
        let mut server = fixed_with_put(write);
        protect(&mut client, &mut server, protected);
        let step = |app: &mut LossPeer, now: u64, frame: Option<Frame>| {
            if protected && let Some(frame) = frame {
                assert!(
                    decode(&frame.bytes[..frame.len])
                        .unwrap()
                        .oscore()
                        .is_some()
                );
            }
            app.transport_mut().incoming = frame;
            if asynchronous {
                if frame.is_some() {
                    ready(app.wait_async(now, &mut Timer, std::future::pending())).unwrap();
                }
                ready(app.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10))
                    .unwrap();
            } else {
                app.poll(now).unwrap();
            }
        };
        DISPATCHES.with(|n| n.set(0));
        without_allocating(|| {
            let distinct = matches!(feedback, Feedback::Distinct);
            let request = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&DATA)
                .q_block2()
                .request_tag(BodyTag::new(b"sets").unwrap())
                .deadline(60000);
            let request = if distinct {
                request.q_block1_distinct_tokens()
            } else {
                request.q_block1()
            };
            let call = if asynchronous {
                ready(request.send_async(0, || Ok::<_, ()>(0), &mut Timer)).unwrap()
            } else {
                request.send(0).unwrap()
            };

            let (delayed, report, repair) =
                finish_upload(&mut client, &mut server, &step, protected);
            let token = decode(&repair.bytes[..repair.len]).unwrap().token();
            assert_eq!(token != call.token(), distinct);
            assert_eq!(client.next_timeout(), Some(10006));
            match feedback {
                Feedback::Distinct => {}
                Feedback::DelayedContinue => step(&mut client, 6007, Some(delayed)),
                Feedback::DuplicateReport => step(&mut client, 6007, Some(report)),
                Feedback::OrdinaryError if !protected => {
                    let error = response_to(repair, false, Code::REQUEST_ENTITY_INCOMPLETE, None);
                    step(&mut client, 6007, Some(error));
                }
                Feedback::OrdinaryError => {}
            }
            #[cfg(feature = "oscore")]
            if protected {
                let (fresh, seq) = current_feedback(&mut server, repair, feedback);
                assert!(client.oscore().unwrap().replay_fresh(seq));
                step(&mut client, 6008, Some(fresh));
                if matches!(feedback, Feedback::DuplicateReport) {
                    // The authenticated missing-block report reached App.
                    assert!(!client.oscore().unwrap().replay_fresh(seq));
                }
            }
            if matches!(feedback, Feedback::OrdinaryError) {
                let response = client.take_response(call).unwrap().unwrap();
                assert_eq!(response.code(), Code::REQUEST_ENTITY_INCOMPLETE);
                assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 0);
                assert_eq!(client.next_timeout(), None);
                return;
            }
            assert_eq!(client.transport().len, 0);
            assert_eq!(client.next_timeout(), Some(10006));
            assert!(client.take_response(call).is_none());
            repair_multiset_reply(&mut client, &mut server, &step, token, protected);
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            assert_eq!(
                client.take_response_with(call, |response| {
                    assert_eq!(response.code(), Code::CHANGED);
                    assert_eq!(response.token(), Some(call.token()));
                    assert_eq!(response.body(), Some(&DATA[..REPLY]));
                }),
                Ok(Some(Ok(())))
            );
            assert_eq!(client.storage_usage().rx_body.unwrap().occupied, 0);
            assert_eq!(client.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(server.storage_usage().rx_body.unwrap().occupied, 0);
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
        });
    }
}

#[test]
fn distinct_q1_refuses_incompatible_modes_before_send() {
    let mut client = fixed();
    let tag = BodyTag::new(b"tag").unwrap();
    assert_eq!(
        client
            .put("upload")
            .to(PEER)
            .payload(&BODY)
            .q_block1_distinct_tokens()
            .request_tag(tag)
            .send(0),
        Err(coaptic::app::Error::DistinctQBlock1Unsupported)
    );
    #[cfg(feature = "oscore")]
    {
        client.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
        assert_eq!(
            client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY)
                .q_block1_distinct_tokens()
                .request_tag(tag)
                .send(0),
            Err(coaptic::app::Error::DistinctQBlock1Unsupported)
        );
    }
    assert_eq!(client.transport().len, 0);
    let call = begin(&mut client, 1);
    assert_eq!(client.transport().len, 10);
    assert!(client.cancel(call));
}

#[test]
fn distinct_q1_completed_call_reserves_tokens_until_collection() {
    let mut client = randomized();
    let start = |client: &mut App<Buffers, Io, 1, true>, tag: &[u8]| {
        client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..2305])
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(tag).unwrap())
            .send(0)
            .unwrap()
    };
    without_allocating(|| {
        let old = start(&mut client, b"one");
        let first = client.transport().output[0];
        let earlier = client.transport().output[1];
        drain(&mut client);
        client.transport_mut().incoming = Some(response_to(first, false, Code::CHANGED, None));
        client.poll(1).unwrap();

        // Reoffer both continuation Tokens before the first reply is collected.
        RNG_TOKEN.with(|v| v.set(1));
        let new = start(&mut client, b"two");
        drain(&mut client);
        client.transport_mut().incoming = Some(response_to(earlier, false, Code::CHANGED, None));
        client.poll(2).unwrap();
        assert!(client.take_response(new).is_none());
        assert_eq!(
            client.take_response(old).unwrap().unwrap().code(),
            Code::CHANGED
        );
        assert!(client.cancel(new));
    });
}

#[test]
fn distinct_q1_async_cancel_forgets_every_token_before_same_tag_reuse() {
    let mut client = fixed();
    let start = |client: &mut App<Buffers, Io, 1, true>, now| {
        ready(
            client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY[..2305])
                .q_block1_distinct_tokens()
                .request_tag(BodyTag::new(b"same").unwrap())
                .send_async(now, || Ok::<_, ()>(now), &mut Timer),
        )
        .unwrap()
    };
    let deliver = |client: &mut App<Buffers, Io, 1, true>, frame, now| {
        client.transport_mut().incoming = Some(frame);
        ready(client.wait_async(now, &mut Timer, std::future::pending())).unwrap();
        ready(client.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10)).unwrap();
    };
    without_allocating(|| {
        for pos in 0..3 {
            let now = pos as u64 * 10;
            let old = start(&mut client, now);
            let old_frame = client.transport().output[pos];
            drain(&mut client);
            assert!(client.cancel(old));
            assert_eq!(
                client.take_response(old).unwrap().unwrap_err(),
                coaptic::CallFailure::Cancelled
            );
            let current = start(&mut client, now + 1);
            let valid = client.transport().output[2];
            drain(&mut client);
            let report = missing(old_frame, 1, 711);
            deliver(&mut client, report, now + 2);
            let rst = client.transport_mut().take().unwrap();
            let msg = decode(&rst.bytes[..rst.len]).unwrap();
            assert!(msg.is_empty_rst());
            assert_eq!(msg.message_id().get(), 711);
            assert_eq!(client.transport().len, 0);
            deliver(&mut client, missing(valid, 1, 711), now + 3);
            let repair = client.transport_mut().take().unwrap();
            let packet = decode(&repair.bytes[..repair.len]).unwrap();
            assert_eq!(packet.q_block1().unwrap().unwrap().num(), 1);
            assert_ne!(packet.token(), current.token());
            assert_ne!(
                packet.token(),
                decode(&valid.bytes[..valid.len]).unwrap().token()
            );
            deliver(
                &mut client,
                response_to(repair, false, Code::CHANGED, None),
                now + 4,
            );
            assert_eq!(
                client.take_response(current).unwrap().unwrap().code(),
                Code::CHANGED
            );
            assert_eq!(client.transport().len, 0);
        }
    });
}

#[test]
fn distinct_q1_dropping_pending_repair_retires_its_call() {
    use std::task::{Context, Waker};
    let mut client = fixed();
    let start = |client: &mut App<Buffers, Io, 1, true>| {
        client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..2305])
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(b"pending").unwrap())
            .send(0)
            .unwrap()
    };
    without_allocating(|| {
        let call = start(&mut client);
        let report = missing(client.transport().output[2], 0, 72);
        drain(&mut client);
        client.transport_mut().incoming = Some(report);
        ready(client.wait_async(1, &mut Timer, std::future::pending())).unwrap();
        client.transport_mut().pause_send = true;
        {
            let mut timer = Timer;
            let mut clock = || Ok::<_, ()>(1);
            let mut future = std::pin::pin!(client.progress_async(1, &mut clock, &mut timer, 20));
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert!(matches!(
            client.take_response(call),
            Some(Err(coaptic::CallFailure::ContinuationFailed))
        ));
        client.transport_mut().pause_send = false;
        let fresh = start(&mut client);
        assert_eq!(client.transport().len, 3);
        assert!(client.cancel(fresh));
    });
}

#[test]
fn distinct_q1_only_tokens_from_the_current_set_grant_credit() {
    let mut client = randomized();
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY)
            .q_block1_distinct_tokens()
            .request_tag(BodyTag::new(b"sets").unwrap())
            .send(0)
            .unwrap();
        let first = client.transport().output[0];
        let earlier = client.transport().output[4];
        drain(&mut client);
        client.transport_mut().incoming =
            Some(response_to(earlier, false, Code::CONTINUE, Some(9)));
        client.poll(1).unwrap();
        assert_eq!(client.transport().len, 10);
        let current = client.transport().output[7];
        drain(&mut client);
        client.transport_mut().incoming = Some(missing(current, 0, 12));
        client.poll(2).unwrap();
        let repair = client.transport_mut().take().unwrap();
        assert_eq!(
            decode(&repair.bytes[..repair.len])
                .unwrap()
                .q_block1()
                .unwrap()
                .unwrap()
                .num(),
            0
        );
        let due = client.next_timeout();
        for stale in [first, earlier, repair] {
            client.transport_mut().incoming =
                Some(response_to(stale, false, Code::CONTINUE, Some(19)));
            client.poll(3).unwrap();
            assert_eq!(client.transport().len, 0);
            assert_eq!(client.next_timeout(), due);
        }
        client.transport_mut().incoming =
            Some(response_to(current, false, Code::CONTINUE, Some(19)));
        client.poll(4).unwrap();
        assert_eq!(client.transport().len, 10);
        drain(&mut client);
        client.poll(client.next_timeout().unwrap()).unwrap();
        assert_eq!(client.transport().len, 2);
        drain(&mut client);
        client.transport_mut().incoming = Some(response_to(earlier, false, Code::CHANGED, None));
        client.poll(4000).unwrap();
        assert_eq!(
            client.take_response(call).unwrap().unwrap().code(),
            Code::CHANGED
        );
    });
}

#[test]
fn distinct_q1_preflights_the_upload_and_reserves_the_tail_before_repairs() {
    use coaptic::app::Error;
    use coaptic::error::BlockTransferError;
    use coaptic::message::{Opt, OptionNumber};
    let mut client = randomized();
    let controls = [Opt::new(OptionNumber::new(65000), &[7; 380])];
    let start = |client: &mut App<Buffers, Io, 1, true>, len| {
        client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY[..len])
            .q_block1_distinct_tokens()
            .custom_options(&controls)
            .request_tag(BodyTag::new(b"x").unwrap())
            .send(0)
    };
    without_allocating(|| {
        // A 400-byte canonical request leaves 12 nine-byte entries. The
        // first Token is in the Call. This option also limits SZX to 512.
        let overflow = Error::Block(BlockTransferError::Overflow);
        assert_eq!(start(&mut client, 14 * 512), Err(overflow));
        assert_eq!(client.transport().len, 0);
        let call = start(&mut client, 11 * 512).unwrap();
        assert_eq!(client.transport().len, 10);
        let first = client.transport().output[3];
        drain(&mut client);
        for mid in 1..=2 {
            client.transport_mut().incoming = Some(missing(first, 1, mid));
            client.poll(mid.into()).unwrap();
            assert_eq!(client.transport().len, 1);
            drain(&mut client);
        }
        client.transport_mut().incoming = Some(missing(first, 1, 3));
        assert_eq!(
            client.poll(3),
            Err(Error::Block(BlockTransferError::Overflow))
        );
        assert_eq!(client.transport().len, 0);
        assert_eq!(
            client.take_response(call).unwrap().unwrap_err(),
            coaptic::CallFailure::ContinuationFailed
        );
        let retry = start(&mut client, 13 * 512).unwrap();
        assert_eq!(client.transport().len, 10);
        assert!(client.cancel(retry));
    });
}

#[test]
fn non_q_pacing_keeps_one_randomized_interval_for_the_body() {
    let mut client = randomized();
    without_allocating(|| {
        let call = begin(&mut client, 0);
        drain(&mut client);
        JITTER.with(|v| v.set(0));
        client.poll(3000).unwrap();
        assert_eq!(client.transport().len, 10);
        drain(&mut client);
        client.poll(5999).unwrap();
        assert_eq!(client.transport().len, 0);
        client.poll(6000).unwrap();
        assert_eq!(client.transport().len, 10);
        assert!(client.cancel(call));
    });
}

struct Timer;
impl coaptic::platform::AsyncTimer for Timer {
    async fn wait_until(&mut self, _: u64) {
        std::future::pending().await
    }
}
fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("immediate transport"),
    }
}

#[test]
fn non_q_lost_continue_async_waits_from_acceptance_and_stops_on_cancel() {
    let mut client = fixed();
    without_allocating(|| {
        let call = ready(
            client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY)
                .q_block1()
                .request_tag(BodyTag::new(b"async").unwrap())
                .send_async(0, || Ok::<_, ()>(90), &mut Timer),
        )
        .unwrap();
        assert_eq!(client.transport().len, 10);
        drain(&mut client);
        assert_eq!(client.next_timeout(), Some(2090));
        for (now, expected) in [(2089, 0), (2090, 10)] {
            let mut clock = || Ok::<_, ()>(now + 10);
            ready(client.progress_async(now, &mut clock, &mut Timer, now + 100)).unwrap();
            assert_eq!(client.transport().len, expected);
        }
        assert_eq!(client.next_timeout(), Some(4100));
        drain(&mut client);
        assert!(client.cancel(call));
        ready(client.progress_async(4100, &mut || Ok::<_, ()>(4100), &mut Timer, 4200)).unwrap();
        assert_eq!(client.transport().len, 0);
    });
}

#[test]
fn non_q_async_reports_are_isolated_by_peer_and_survive_set_changes() {
    use coaptic::message::{ContentFormat, Message, MessageId, Opt, Type, encode};
    let mut client = fixed();
    let other = Endpoint::v4([192, 0, 2, 3], 5683);
    without_allocating(|| {
        let first = begin(&mut client, 0);
        drain(&mut client);
        let second = client
            .put("upload")
            .to(other)
            .non()
            .payload(&BODY)
            .q_block1()
            .request_tag(BodyTag::new(b"bounds").unwrap())
            .send(0)
            .unwrap();
        drain(&mut client);
        let report = |client: &mut App<Buffers, Io, 1, true>,
                      now,
                      call: coaptic::Call,
                      mid,
                      payload: &[u8],
                      sends| {
            let peer = call.peer();
            let cf = ContentFormat::MISSING_BLOCKS.encode();
            let options = [Opt::content_format(&cf)];
            let report = Message::new(
                Type::NonConfirmable,
                Code::REQUEST_ENTITY_INCOMPLETE,
                MessageId::new(mid),
            )
            .with_token(call.token())
            .with_options(&options)
            .with_payload(payload);
            let mut incoming = Frame {
                peer,
                ..Frame::default()
            };
            incoming.len = encode(&report, &mut incoming.bytes).unwrap();
            client.transport_mut().incoming = Some(incoming);
            assert_eq!(
                ready(client.wait_async(now, &mut Timer, std::future::pending())).unwrap(),
                coaptic::app::AppWake::Ingress
            );
            ready(client.progress_async(now, &mut || Ok::<_, ()>(now), &mut Timer, now + 10))
                .unwrap();
            assert_eq!(client.transport().len, sends);
            if let Some(frame) = client.transport_mut().take() {
                let block = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(frame.peer, peer);
                assert_eq!(block.token(), call.token());
                assert_eq!(block.q_block1().unwrap().unwrap().num(), 1);
            }
        };
        // Both peers independently choose MID 90. The malformed list must
        // not reserve 91 before a valid report arrives from the same peer.
        report(&mut client, 10, first, 90, &[1], 1);
        report(&mut client, 20, second, 90, &[1], 1);
        report(&mut client, 30, first, 91, &[1, 1], 0);
        report(&mut client, 40, first, 91, &[1], 1);
        report(&mut client, 50, second, 90, &[1], 0);
        report(&mut client, 60, first, 90, &[1], 0);
        for (due, owner) in [(2020, second), (2040, first)] {
            assert_eq!(client.next_timeout(), Some(due));
            ready(client.progress_async(due, &mut || Ok::<_, ()>(due), &mut Timer, due + 10))
                .unwrap();
            assert_eq!(client.transport().len, 10);
            let frame = client.transport_mut().take().unwrap();
            let packet = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(packet.token(), owner.token());
            assert_eq!(packet.q_block1().unwrap().unwrap().num(), 10);
            drain(&mut client);
        }
        // Replaying an old report after both windows advance is still silent.
        report(&mut client, 2050, first, 90, &[1], 0);
        assert!(client.cancel(second));
        assert_eq!(client.next_timeout(), Some(4040));
        assert!(client.cancel(first));
    });
}

#[test]
fn non_q_pacing_sampled_upper_boundary_and_entropy_refusal_recover() {
    let mut client = randomized();
    without_allocating(|| {
        let call = begin(&mut client, 0);
        drain(&mut client);
        client.poll(2000).unwrap();
        client.poll(2999).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        client.poll(3000).unwrap();
        assert_eq!(client.transport_mut().len, 10);
        drain(&mut client);
        RNG_OK.with(|v| v.set(false));
        assert!(matches!(
            client.poll(6000),
            Err(coaptic::app::Error::Identity(
                coaptic::app::IdentityError::RandomnessUnavailable
            ))
        ));
        assert_eq!(client.transport_mut().len, 0);
        assert_eq!(
            client.take_response(call).unwrap().unwrap_err(),
            coaptic::CallFailure::ContinuationFailed
        );
        assert_eq!(client.engine_mut().tx_occupied(), 0);
        RNG_OK.with(|v| v.set(true));
        let fresh = begin(&mut client, 7000);
        assert_eq!(client.transport_mut().len, 10);
        assert!(client.cancel(fresh));
    });
}
#[test]
fn non_q_pacing_partial_send_and_tx_refusal_retire_without_leaks() {
    for protected in [false, cfg!(feature = "oscore")] {
        for tx_full in [false, true] {
            let mut client = fixed();
            let mut server = fixed();
            protect(&mut client, &mut server, protected);
            without_allocating(|| {
                let call = begin(&mut client, 0);
                drain(&mut client);
                let mut held = [None; 4];
                if tx_full {
                    for slot in &mut held {
                        *slot = client.engine_mut().acquire_tx();
                        assert!(slot.is_some());
                    }
                } else {
                    client.transport_mut().fail_after = Some(3);
                }
                assert!(client.poll(2000).is_err());
                assert_eq!(client.transport_mut().len, if tx_full { 0 } else { 3 });
                assert_eq!(
                    client.take_response(call).unwrap().unwrap_err(),
                    coaptic::CallFailure::ContinuationFailed
                );
                assert_eq!(
                    client.engine_mut().tx_occupied(),
                    if tx_full { 4 } else { 0 }
                );
                for slot in held.into_iter().flatten() {
                    client.engine_mut().release_tx(slot).unwrap();
                }
                client.transport_mut().fail_after = None;
                drain(&mut client);
                client.poll(4000).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                let fresh = begin(&mut client, 5000);
                assert_eq!(client.transport_mut().len, 10);
                assert!(client.cancel(fresh));
                #[cfg(feature = "oscore")]
                if protected {
                    assert!(client.oscore().unwrap().lookup(call.token()).is_none());
                }
            });
        }
    }
}
#[test]
fn terminal_uploads_disarm_their_pace_before_collection() {
    for protected in [false, cfg!(feature = "oscore")] {
        for cancel in [true, false] {
            let mut client = fixed();
            #[cfg(feature = "oscore")]
            if protected {
                client.set_oscore(&mut Some(context(&[1], &[2]))).unwrap();
            }
            let call = begin(&mut client, 0);
            assert_eq!(client.next_timeout(), Some(2000));
            let mut last = client.transport_mut().take().unwrap();
            while let Some(next) = client.transport_mut().take() {
                last = next;
            }
            if cancel {
                assert!(client.cancel(call));
            } else {
                client.transport_mut().incoming =
                    Some(response_to(last, protected, Code::BAD_REQUEST, None));
                client.poll(1).unwrap();
            }
            assert_eq!(
                client.next_timeout(),
                None,
                "cancel={cancel} protected={protected}"
            );
            client.poll(2000).unwrap();
            assert_eq!(client.transport_mut().len, 0);
            let reply = client.take_response(call).unwrap();
            if cancel {
                assert_eq!(reply.unwrap_err(), coaptic::CallFailure::Cancelled);
            } else {
                assert_eq!(reply.unwrap().code(), Code::BAD_REQUEST);
            }
            let _ = begin(&mut client, 2001);
            assert_eq!(client.transport_mut().len, 10);
        }
    }
}

#[test]
fn non_q_pacing_capacity_cancel_and_deadline_precede_timed_output() {
    let mut client = fixed();
    without_allocating(|| {
        let first = begin(&mut client, 0);
        drain(&mut client);
        let second = client
            .put("upload")
            .to(Endpoint::v4([192, 0, 2, 3], 5683))
            .non()
            .payload(&BODY)
            .q_block1()
            .request_tag(BodyTag::new(b"second").unwrap())
            .no_response(coaptic::message::NoResponse::new(18))
            .deadline(2000)
            .send(0)
            .unwrap();
        drain(&mut client);
        for _ in 0..8 {
            assert!(matches!(
                client
                    .put("upload")
                    .to(Endpoint::v4([192, 0, 2, 4], 5683))
                    .non()
                    .payload(&BODY)
                    .q_block1()
                    .request_tag(BodyTag::new(b"third").unwrap())
                    .no_response(coaptic::message::NoResponse::new(2))
                    .send(1),
                Err(coaptic::app::Error::Block(
                    coaptic::error::BlockTransferError::Saturated
                ))
            ));
        }
        assert_eq!(client.transport_mut().len, 0);
        assert!(client.cancel(first));
        assert_eq!(
            client.take_response(first).unwrap().unwrap_err(),
            coaptic::CallFailure::Cancelled
        );
        client.poll(2000).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        assert_eq!(
            client.take_response(second).unwrap().unwrap_err(),
            coaptic::CallFailure::DeadlineExceeded
        );
        let fresh = begin(&mut client, 3000);
        assert_eq!(client.transport_mut().len, 10);
        assert!(client.cancel(fresh));
    });
}

#[test]
fn non_q_pacing_old_window_hole_recovers_after_later_sets_without_ack() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut client = fixed();
        let mut server = fixed();
        protect(&mut client, &mut server, protected);
        MASK.with(|v| v.set(2));
        LENGTH.with(|v| v.set(BODY.len()));
        STATUS.with(|v| v.set(Code::CHANGED));
        EFFECTS.with(|v| v.set(0));
        DISPATCHES.with(|v| v.set(0));
        without_allocating(|| {
            let call = client
                .put("upload")
                .to(PEER)
                .non()
                .payload(&BODY)
                .q_block1()
                .request_tag(BodyTag::new(b"old-hole").unwrap())
                .no_response(coaptic::message::NoResponse::new(2))
                .deadline(60000)
                .send(0)
                .unwrap();
            let _lost = client.transport_mut().take().unwrap();
            for now in [0, 2000, 4000, 6000] {
                if now != 0 {
                    client.poll(now).unwrap();
                }
                while let Some(frame) = client.transport_mut().take() {
                    server.transport_mut().incoming = Some(frame);
                    server.poll(now).unwrap();
                    // Lose every early report as later sets continue without receipt credit.
                    while server.transport_mut().take().is_some() {}
                }
            }
            assert_eq!(DISPATCHES.with(Cell::get), 0);
            for (now, first, count) in [
                (20000, 0, 1),
                (24001, 10, 10),
                (28002, 20, 10),
                (32003, 30, 2),
            ] {
                server.poll(now).unwrap();
                let report = server.transport_mut().take().expect("retained missing set");
                client.transport_mut().incoming = Some(report);
                client.poll(now).unwrap();
                assert_eq!(client.transport_mut().len, count);
                assert_eq!(
                    deliver(&mut client, &mut server, now + 1, protected, 2, first),
                    count
                );
                assert!(server.transport_mut().take().is_none());
                if first != 30 {
                    assert_eq!(DISPATCHES.with(Cell::get), 0);
                }
                assert!(client.take_response(call).is_none());
            }
            assert_eq!(DISPATCHES.with(Cell::get), 1);
            assert_eq!(EFFECTS.with(Cell::get), 1);
            assert!(client.take_response(call).is_none());
            assert!(client.cancel(call));
        });
    }
}

#[test]
fn non_q_pacing_two_due_calls_get_one_set_each_without_starvation() {
    let mut client = fixed();
    without_allocating(|| {
        let first = begin(&mut client, 0);
        drain(&mut client);
        let second = client
            .put("upload")
            .to(Endpoint::v4([192, 0, 2, 3], 5683))
            .non()
            .payload(&BODY)
            .q_block1()
            .request_tag(BodyTag::new(b"second").unwrap())
            .no_response(coaptic::message::NoResponse::new(18))
            .deadline(20000)
            .send(0)
            .unwrap();
        drain(&mut client);
        client.poll(2000).unwrap();
        assert_eq!(client.transport_mut().len, 10);
        let frame = client.transport_mut().take().unwrap();
        let token = decode(&frame.bytes[..frame.len]).unwrap().token();
        assert_eq!(token, first.token());
        drain(&mut client);
        client.poll(2000).unwrap();
        assert_eq!(client.transport_mut().len, 10);
        let frame = client.transport_mut().take().unwrap();
        assert_eq!(
            decode(&frame.bytes[..frame.len]).unwrap().token(),
            second.token()
        );
        drain(&mut client);
        client.poll(2000).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        assert!(client.cancel(first));
        assert!(client.cancel(second));
    });
}
#[test]
fn non_q_pacing_clock_saturation_never_grants_same_tick_send_credit() {
    let mut client = fixed();
    without_allocating(|| {
        let call = client
            .put("upload")
            .to(PEER)
            .non()
            .payload(&BODY)
            .q_block1()
            .request_tag(BodyTag::new(b"late").unwrap())
            .no_response(coaptic::message::NoResponse::new(2))
            .send(u64::MAX - 1000)
            .unwrap();
        drain(&mut client);
        client.poll(u64::MAX - 1).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        client.poll(u64::MAX).unwrap();
        assert_eq!(client.transport_mut().len, 0);
        assert_eq!(
            client.take_response(call).unwrap().unwrap_err(),
            coaptic::CallFailure::TimedOut
        );
        for _ in 0..4 {
            client.poll(u64::MAX).unwrap();
            assert_eq!(client.transport_mut().len, 0);
        }
    });
}

#[test]
fn non_q_pacing_invalid_continue_cannot_retire_or_credit_current_set() {
    for protected in [false, cfg!(feature = "oscore")] {
        for q in invalid_continues() {
            let mut client = fixed();
            let mut server = fixed();
            protect(&mut client, &mut server, protected);
            without_allocating(|| {
                let call = begin(&mut client, 0);
                let mut last = Frame::default();
                for _ in 0..10 {
                    last = client.transport_mut().take().unwrap();
                }
                client.transport_mut().incoming =
                    Some(response_with_q(last, protected, Code::CONTINUE, q));
                client.poll(1000).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                assert!(client.take_response(call).is_none());
                client.poll(1999).unwrap();
                assert_eq!(client.transport_mut().len, 0);
                client.poll(2000).unwrap();
                assert_eq!(client.transport_mut().len, 10);
                for _ in 0..10 {
                    last = client.transport_mut().take().unwrap();
                }
                client.transport_mut().incoming =
                    Some(response_to(last, protected, Code::CONTINUE, Some(19)));
                client.poll(2001).unwrap();
                assert_eq!(client.transport_mut().len, 10);
                assert!(client.take_response(call).is_none());
                assert!(client.cancel(call));
            });
        }
    }
}
