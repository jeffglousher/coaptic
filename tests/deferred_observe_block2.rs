//! Deferred Observe retains a bounded large initial snapshot without redispatch.
use coaptic::app::{AppAssembled, AppStorage, AppWake};
use coaptic::message::ContentFormat;
use coaptic::message::decode;
use coaptic::message::{BlockValue, Message, MessageId, Opt, Token, Type, encode};
use coaptic::resources::Resources;
use coaptic::storage::{DatagramIo, MemoryLayout};
use coaptic::{App, Code, Endpoint, Response};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };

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
        rx_datagram: (4, 256), tx_datagram: (4, 256),
        rx_body: (2, 1024), tx_body: (2, 1024),
        dedup: 16, observe: 1,
    }
}
coaptic::memory_profile! {
    WidePackets {
        rx_datagram: (4, 256), tx_datagram: (4, 1280),
        rx_body: (1, 1024), tx_body: (1, 1024),
        dedup: 16, observe: 1,
    }
}
const PEER: Endpoint = Endpoint::v4([192, 0, 2, 2], 5683);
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
    fail_send: bool,
    refuse_after: Option<usize>,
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
        if self.refuse_after == Some(self.len) {
            return Err("not accepted");
        }
        assert!(self.len < self.output.len());
        let frame = &mut self.output[self.len];
        frame.bytes[..bytes.len()].copy_from_slice(bytes);
        frame.len = bytes.len();
        frame.peer = peer;
        self.len += 1;
        if self.fail_send {
            return Err("ambiguous send");
        }
        Ok(bytes.len())
    }
}

type Server<S = coaptic::storage::Memory<Buffers, coaptic::storage::WithBodies<Buffers>>> =
    App<Buffers, Io, 1, true, S, 2>;
fn fixed() -> Server {
    fixed_lifetime(247_000)
}
fn fixed_lifetime(lifetime: u64) -> Server {
    App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>(),
    )
    .allow_unprotected()
    .deferred_lifetime(lifetime)
    .deterministic_for_tests()
    .route("obs", coaptic::get(handler).observe(source))
    .bind(Io::default())
    .unwrap()
}

struct Peer {
    #[cfg(feature = "oscore")]
    context: Option<coaptic::oscore::SecurityContext>,
    #[cfg(feature = "oscore")]
    observe: Option<coaptic::oscore::RequestRef>,
}
impl Peer {
    fn new<P, S, const BLOCK_WISE: bool, const DEFERRED: usize>(
        server: &mut App<P, Io, 1, BLOCK_WISE, S, DEFERRED>,
        protected: bool,
    ) -> Self
    where
        P: MemoryLayout<BLOCK_WISE, Token = Token> + AppAssembled<BLOCK_WISE>,
        S: AppStorage<Token = Token>,
    {
        #[cfg(feature = "oscore")]
        {
            let make = |sender, recipient| {
                coaptic::oscore::SecurityContext::derive(coaptic::oscore::DeriveParams {
                    master_secret: &[0x42; 16],
                    master_salt: &[],
                    sender_id: sender,
                    recipient_id: recipient,
                    id_context: &[],
                })
                .unwrap()
            };
            if protected {
                server.set_oscore(&mut Some(make(&[2], &[1]))).unwrap();
            }
            Self {
                context: protected.then(|| make(&[1], &[2])),
                observe: None,
            }
        }
        #[cfg(not(feature = "oscore"))]
        {
            let _ = server;
            assert!(!protected);
            Self {}
        }
    }
    fn encode(&mut self, message: &Message<'_>) -> Frame {
        let mut frame = Frame::default();
        #[cfg(feature = "oscore")]
        if let Some(context) = self.context.as_mut() {
            frame.len = context.protect_request(message, &mut frame.bytes).unwrap();
            if message.options().iter().any(|o| {
                o.number() == coaptic::message::OptionNumber::OBSERVE && o.value().is_empty()
            }) {
                self.observe = context.lookup(message.token());
            }
            return frame;
        }
        frame.len = encode(message, &mut frame.bytes).unwrap();
        frame
    }
    fn open(&self, frame: Frame) -> Frame {
        #[cfg(feature = "oscore")]
        if let Some(context) = self.context.as_ref() {
            let protected = decode(&frame.bytes[..frame.len]).unwrap();
            assert!(protected.oscore().is_some());
            let mut opened = Frame::default();
            let request = if protected.observe().is_some() {
                self.observe.unwrap()
            } else {
                context.lookup(protected.token()).unwrap()
            };
            let parsed = context
                .unprotect_response(&protected, request, &mut opened.bytes)
                .unwrap();
            // The parsed inner datagram occupies exactly this bounded prefix.
            let mut opts = coaptic::message::OptionsBuilder::<24>::new();
            for opt in parsed.options() {
                opts.push(Opt::new(opt.number(), opt.value())).unwrap();
            }
            let message = Message::new(parsed.ty(), parsed.code(), parsed.message_id())
                .with_token(parsed.token())
                .with_options(opts.as_slice())
                .with_payload(parsed.payload());
            let mut canonical = Frame::default();
            canonical.len = encode(&message, &mut canonical.bytes).unwrap();
            return canonical;
        }
        frame
    }
}

fn handler(_: coaptic::Request<'_>) -> Response<'static> {
    response(b"sync")
}
fn source() -> Response<'static> {
    response(b"updated")
}
fn response(body: &'static [u8]) -> Response<'static> {
    Response::content(body).content_format(ContentFormat::TEXT_PLAIN)
}
fn request(peer: &mut Peer, mid: u16, ty: Type, observe: u32) -> Frame {
    let value = coaptic::message::encode_uint(observe);
    let options = [Opt::observe(&value), Opt::uri_path("obs")];
    peer.encode(
        &Message::new(ty, Code::GET, MessageId::new(mid))
            .with_token(Token::new(b"owner").unwrap())
            .with_options(&options),
    )
}
fn control(mid: MessageId, ty: Type) -> Frame {
    let mut frame = Frame::default();
    frame.len = encode(&Message::new(ty, Code::EMPTY, mid), &mut frame.bytes).unwrap();
    frame
}
fn begin<S: AppStorage<Token = coaptic::message::Token>>(
    server: &mut Server<S>,
    peer: &mut Peer,
    ty: Type,
    mid: u16,
    now: u64,
) -> coaptic::app::DeferredReply {
    server.transport_mut().incoming = Some(request(peer, mid, ty, 0));
    let mut handle = None;
    without_allocating(|| {
        server
            .poll_with(now, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap()
    });
    if ty == Type::Confirmable {
        let frame = server.transport_mut().take().unwrap();
        let p = decode(&frame.bytes[..frame.len]).unwrap();
        assert!(p.is_empty_ack());
        assert_eq!(p.message_id(), MessageId::new(mid));
    }
    assert!(server.transport_mut().take().is_none());
    handle.expect("bounded Observe handle")
}
fn content<S: AppStorage<Token = coaptic::message::Token>>(
    server: &mut Server<S>,
    peer: &Peer,
    body: &[u8],
    seq: u32,
    ty: Type,
) -> MessageId {
    let frame = peer.open(server.transport_mut().take().expect("response"));
    let p = decode(&frame.bytes[..frame.len]).unwrap();
    assert_eq!(p.code(), Code::CONTENT);
    assert_eq!(p.ty(), ty);
    assert_eq!(p.token(), Token::new(b"owner").unwrap());
    assert_eq!(p.payload(), body);
    #[cfg(feature = "oscore")]
    let seq = if peer.context.is_some() { 0 } else { seq };
    assert_eq!(p.observe(), Some(Ok(seq)));
    assert_eq!(p.content_format(), Some(Ok(ContentFormat::TEXT_PLAIN)));
    p.message_id()
}

static LARGE: [u8; 700] = [b'x'; 700];
fn large() -> Response<'static> {
    response(&LARGE).etag(b"v1").max_age(17)
}

#[test]
fn q_observe_retains_epoch_snapshot_and_last_block_for_recovery() {
    check_q_observe_stream(false);
}

#[test]
fn q_observe_missing_continue_advances_registration_and_update() {
    check_q_observe_stream(true);
}

fn check_q_observe_stream(lose_continue: bool) {
    for protected in [false, cfg!(feature = "oscore")] {
        for deferred in [false, true] {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let encode_request = |p: &mut Peer, mid, num, more, observe| {
                let q = BlockValue::new(num, more, 1).unwrap().encode();
                let mut options = coaptic::message::OptionsBuilder::<3>::new();
                if observe {
                    options.push(Opt::observe_register()).unwrap();
                }
                options.push(Opt::uri_path("obs")).unwrap();
                options.push(Opt::q_block2(&q)).unwrap();
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                        .with_token(key().token())
                        .with_options(options.as_slice()),
                )
            };
            s.transport_mut().incoming = Some(encode_request(&mut p, 200, 0, true, true));
            let mut handle = None;
            without_allocating(|| {
                s.poll_with(0, |_, candidate| {
                    if deferred {
                        handle = candidate;
                        Response::deferred()
                    } else {
                        large()
                    }
                })
                .unwrap()
            });
            if deferred {
                without_allocating(|| s.complete(handle.unwrap(), large(), 1).unwrap());
            }
            let take_set = |s: &mut Server, p: &Peer, first: u32, count: u32, observed: bool| {
                let mut sequence = None;
                for num in first..first + count {
                    let opened = p.open(s.transport_mut().take().expect("Q payload"));
                    let message = decode(&opened.bytes[..opened.len]).unwrap();
                    let block = message.q_block2().next().unwrap().unwrap();
                    assert_eq!(message.token(), key().token());
                    assert_eq!(block.num(), num);
                    assert_eq!(block.szx(), 1);
                    assert_eq!(message.size2(), Some(Ok(LARGE.len() as u32)));
                    assert_eq!(message.etag().next(), Some(b"v1".as_slice()));
                    assert_eq!(message.observe().is_some(), observed);
                    if observed {
                        let current = message.observe().unwrap().unwrap();
                        assert!(sequence.is_none_or(|previous| previous == current));
                        sequence = Some(current);
                    }
                    let offset = num as usize * 32;
                    assert_eq!(
                        message.payload(),
                        &LARGE[offset..(offset + 32).min(LARGE.len())]
                    );
                }
                assert!(s.transport_mut().take().is_none());
                sequence
            };
            let epoch = take_set(&mut s, &p, 0, 10, true);
            let mut clock = u64::from(deferred);
            for (num, count) in [(10, 10), (20, 2)] {
                if lose_continue {
                    clock += 2000;
                    without_allocating(|| s.poll(clock - 1).unwrap());
                    assert!(s.transport_mut().take().is_none());
                    assert_eq!(s.next_timeout(), Some(clock));
                } else {
                    clock += 1;
                    s.transport_mut().incoming =
                        Some(encode_request(&mut p, 200 + num as u16, num, true, false));
                }
                without_allocating(|| {
                    s.poll_with(clock, |_, _| panic!("snapshot must not redispatch"))
                        .unwrap()
                });
                assert_eq!(take_set(&mut s, &p, num, count, true), epoch);
            }
            // Final transmission is not proof of delivery: recovery still
            // selects the same body, but carries no Observe option.
            s.transport_mut().incoming = Some(encode_request(&mut p, 230, 21, false, false));
            without_allocating(|| {
                s.poll_with(clock + 1, |_, _| panic!("recovery must not redispatch"))
                    .unwrap()
            });
            take_set(&mut s, &p, 21, 1, false);
            assert!(body(&mut s).is_some());
            assert!(s.engine_mut().lookup_observe(key()).is_some());
            let update = clock + 5000;
            without_allocating(|| s.poll(update - 1).unwrap());
            assert!(s.transport_mut().take().is_none());
            without_allocating(|| s.notify(update, &["obs"], large()).unwrap());
            let next = take_set(&mut s, &p, 0, 10, true);
            if !protected {
                assert_ne!(next, epoch);
            }
            if lose_continue {
                // A late poll sends one set. Reset of the latest packet
                // must retire its timer before the final set can be sent.
                without_allocating(|| s.poll(update + 4500).unwrap());
                assert_eq!(s.transport_mut().len, 10);
                let last = s.transport_mut().output[9];
                let mid = decode(&last.bytes[..last.len]).unwrap().message_id();
                assert_eq!(take_set(&mut s, &p, 10, 10, true), next);
                s.transport_mut().incoming = Some(control(mid, Type::Reset));
                without_allocating(|| s.poll(update + 4501).unwrap());
                assert!(s.engine_mut().lookup_observe(key()).is_none());
                assert!(body(&mut s).is_none());
                without_allocating(|| s.poll(update + 6500).unwrap());
                assert!(s.transport_mut().take().is_none());
            }
        }
    }
}

#[test]
fn q_observe_builder_negotiates_constrained_packets_and_delivers_updates() {
    for protected in [false, cfg!(feature = "oscore")] {
        for deferred in [false, true] {
            let mut server = fixed();
            let mut client = fixed();
            #[allow(unused_mut, unused_variables)]
            let mut peer = Peer::new(&mut server, protected);
            #[cfg(feature = "oscore")]
            if protected {
                client.set_oscore(&mut peer.context).unwrap();
            }
            let call = without_allocating(|| {
                client
                    .get("obs")
                    .to(PEER)
                    .observe()
                    .q_block2()
                    .send(0)
                    .unwrap()
            });
            let mut clock = 1;
            let mut delivered = 0;
            for _ in 0..80 {
                while let Some(frame) = client.transport_mut().take() {
                    server.transport_mut().incoming = Some(frame);
                    let mut handle = None;
                    without_allocating(|| {
                        server
                            .poll_with(clock, |_, candidate| {
                                if deferred {
                                    handle = candidate;
                                    Response::deferred()
                                } else {
                                    large()
                                }
                            })
                            .unwrap()
                    });
                    clock += 1;
                    if let Some(handle) = handle {
                        without_allocating(|| server.complete(handle, large(), clock).unwrap());
                        clock += 1;
                    }
                }
                while let Some(frame) = server.transport_mut().take() {
                    client.transport_mut().incoming = Some(frame);
                    without_allocating(|| client.poll(clock).unwrap());
                    clock += 1;
                }
                if let Some(reply) = client.take_response(call) {
                    let reply = reply.unwrap();
                    assert_eq!(reply.body(), Some(LARGE.as_slice()));
                    assert!(reply.observe_seq().is_some());
                    delivered += 1;
                    if delivered == 2 {
                        break;
                    }
                    clock += 5000;
                    without_allocating(|| server.notify(clock, &["obs"], large()).unwrap());
                }
            }
            assert_eq!(delivered, 2, "protected={protected}, deferred={deferred}");
        }
    }
}

#[test]
fn q_observe_initial_non_reset_retires_snapshot_and_relation() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let q = BlockValue::new(0, true, 1).unwrap().encode();
        let options = [
            Opt::observe_register(),
            Opt::uri_path("obs"),
            Opt::q_block2(&q),
        ];
        server.transport_mut().incoming = Some(
            peer.encode(
                &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(400))
                    .with_token(key().token())
                    .with_options(&options),
            ),
        );
        server.poll_with(0, |_, _| large()).unwrap();
        let mut last = None;
        while let Some(frame) = server.transport_mut().take() {
            last = Some(decode(&frame.bytes[..frame.len]).unwrap().message_id());
        }
        let last = last.expect("initial Q notification");
        server.transport_mut().incoming = Some(control(
            MessageId::new(last.get().wrapping_add(100)),
            Type::Reset,
        ));
        server.poll(1).unwrap();
        assert!(server.engine_mut().lookup_observe(key()).is_some());
        server.transport_mut().incoming = Some(control(last, Type::Reset));
        server.poll(2).unwrap();
        assert!(server.engine_mut().lookup_observe(key()).is_none());
        assert!(body(&mut server).is_none());
    }
}

#[test]
fn q_observe_first_block_preference_registers_and_continues_without_redispatch() {
    for deferred in [false, true] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        for (mid, num, more, registering, expected_count, observed) in [
            (500, 0, false, true, 1, true),
            (501, 1, true, false, 9, false),
            (502, 10, true, false, 10, true),
            (503, 20, true, false, 2, true),
        ] {
            let q = BlockValue::new(num, more, 1).unwrap().encode();
            let mut options = coaptic::message::OptionsBuilder::<3>::new();
            if registering {
                options.push(Opt::observe_register()).unwrap();
            }
            options.push(Opt::uri_path("obs")).unwrap();
            options.push(Opt::q_block2(&q)).unwrap();
            server.transport_mut().incoming = Some(
                peer.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                        .with_token(key().token())
                        .with_options(options.as_slice()),
                ),
            );
            let mut handle = None;
            server
                .poll_with(u64::from(mid), |_, candidate| {
                    assert!(registering, "retained selection must not redispatch");
                    if deferred {
                        handle = candidate;
                        Response::deferred()
                    } else {
                        large()
                    }
                })
                .unwrap();
            if let Some(handle) = handle {
                server.complete(handle, large(), u64::from(mid)).unwrap();
            }
            let mut count = 0;
            while let Some(frame) = server.transport_mut().take() {
                let message = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(
                    message.q_block2().next().unwrap().unwrap().num(),
                    num + count
                );
                assert_eq!(message.observe().is_some(), observed);
                count += 1;
            }
            assert_eq!(count, expected_count);
            assert!(server.engine_mut().lookup_observe(key()).is_some());
        }
    }
}

#[test]
fn q_observe_failed_deferred_send_keeps_cancel_and_reset_authority() {
    for reset in [false, true] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        let q = BlockValue::new(0, true, 1).unwrap().encode();
        let options = [
            Opt::observe_register(),
            Opt::uri_path("obs"),
            Opt::q_block2(&q),
        ];
        server.transport_mut().incoming = Some(
            peer.encode(
                &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(600))
                    .with_token(key().token())
                    .with_options(&options),
            ),
        );
        let mut handle = None;
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        let handle = handle.unwrap();
        server.transport_mut().fail_send = true;
        assert!(server.complete(handle, large(), 1).is_err());
        server.transport_mut().fail_send = false;
        let attempted = server.transport_mut().take().unwrap();
        let mid = decode(&attempted.bytes[..attempted.len])
            .unwrap()
            .message_id();
        assert!(body(&mut server).is_some());
        if reset {
            server.transport_mut().incoming = Some(control(mid, Type::Reset));
            server.poll(2).unwrap();
        } else {
            assert!(server.cancel_deferred(handle));
        }
        assert!(server.engine_mut().lookup_observe(key()).is_none());
        assert!(body(&mut server).is_none());
    }
}

fn key() -> coaptic::storage::ObserveKey {
    coaptic::storage::ObserveKey::new(Token::new(b"owner").unwrap(), PEER)
}
fn body<S: AppStorage<Token = coaptic::message::Token>>(
    s: &mut Server<S>,
) -> Option<coaptic::storage::SlotId> {
    s.engine_mut().lookup_tx_body(
        coaptic::storage::BlockKey::new(key().token(), PEER)
            .with_identity(coaptic::storage::BodyTag::new(b"v1").unwrap()),
    )
}
fn follow(peer: &mut Peer, mid: u16, block: BlockValue, path: &str) -> Frame {
    let value = block.encode();
    peer.encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
            .with_token(Token::new(b"owner").unwrap())
            .with_options(&[Opt::uri_path(path), Opt::block2(&value)]),
    )
}
fn first<S: AppStorage<Token = coaptic::message::Token>>(
    s: &mut Server<S>,
    p: &Peer,
) -> (MessageId, BlockValue) {
    let f = p.open(s.transport_mut().take().expect("first block"));
    let m = decode(&f.bytes[..f.len]).unwrap();
    assert_eq!(m.code(), Code::CONTENT);
    assert!(m.observe().is_some());
    let block = m.block2().unwrap().unwrap();
    assert_eq!(block.num(), 0);
    assert!(block.more());
    assert_eq!(m.payload(), &LARGE[..usize::from(block.size())]);
    assert_eq!(m.etag().next(), Some(&b"v1"[..]));
    assert_eq!(m.content_format(), Some(Ok(ContentFormat::TEXT_PLAIN)));
    assert_eq!(m.max_age(), Some(Ok(17)));
    (m.message_id(), block)
}
fn finish<S: AppStorage<Token = coaptic::message::Token>>(
    s: &mut Server<S>,
    p: &mut Peer,
    szx: u8,
    start: u64,
) {
    let size = 1usize << (szx + 4);
    let count = LARGE.len().div_ceil(size);
    let observing = s.engine_mut().lookup_observe(key()).is_some();
    for num in 1..count {
        s.transport_mut().incoming = Some(follow(
            p,
            100 + num as u16,
            BlockValue::new(num as u32, false, szx).unwrap(),
            "obs",
        ));
        without_allocating(|| {
            s.poll_with(start + num as u64, |_, _| {
                panic!("retained snapshot must not redispatch")
            })
        })
        .unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        assert_eq!(m.code(), Code::CONTENT);
        assert!(m.observe().is_none());
        let b = m.block2().unwrap().unwrap();
        assert_eq!(b.num(), num as u32);
        assert_eq!(b.szx(), szx);
        let end = ((num + 1) * size).min(LARGE.len());
        assert_eq!(m.payload(), &LARGE[num * size..end]);
        assert_eq!(b.more(), end < LARGE.len());
        assert_eq!(m.etag().next(), Some(&b"v1"[..]));
        assert_eq!(m.content_format(), Some(Ok(ContentFormat::TEXT_PLAIN)));
        assert_eq!(m.max_age(), Some(Ok(17)));
        assert_eq!(
            s.engine_mut().lookup_observe(key()).is_some(),
            observing,
            "ordinary follow-up preserves observation"
        );
    }
    assert!(body(s).is_none());
}
fn cycle<S: AppStorage<Token = coaptic::message::Token>>(mut s: Server<S>, protected: bool) {
    let mut p = Peer::new(&mut s, protected);
    let h = begin(&mut s, &mut p, Type::Confirmable, 1, 0);
    without_allocating(|| s.complete(h, large(), 1)).unwrap();
    let (mid, b) = first(&mut s, &p);
    assert!(s.complete(h, large(), 2).is_err());
    s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
    s.poll(2).unwrap();
    s.signal(&["obs"]);
    s.poll(3).unwrap();
    assert!(s.transport_mut().take().is_none());
    finish(&mut s, &mut p, b.szx(), 10);
    s.poll(5000).unwrap();
    content(&mut s, &p, b"updated", 1, Type::NonConfirmable);
}
#[test]
fn deferred_observe_block2_fixed_complete_snapshot_then_notification() {
    cycle(fixed(), false);
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_observe_block2_protected_complete_snapshot_then_notification() {
    cycle(fixed(), true);
}
#[cfg(feature = "alloc")]
#[test]
fn deferred_observe_block2_allocated_exact_budget_matches_fixed() {
    let resources = || {
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>()
    };
    let budget = resources()
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    for protected in [false, cfg!(feature = "oscore")] {
        let s = App::with_resources(resources().allocated(budget))
            .allow_unprotected()
            .deterministic_for_tests()
            .route("obs", coaptic::get(handler).observe(source))
            .bind(Io::default())
            .unwrap();
        cycle(s, protected);
    }
}
#[test]
fn deferred_observe_block2_missing_etag_and_full_pool_refuse_then_recover() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::Confirmable, 2, 0);
        assert!(without_allocating(|| s.complete(h, response(&LARGE), 1)).is_err());
        assert!(s.transport_mut().take().is_none());
        assert!(body(&mut s).is_none());
        assert!(s.engine_mut().lookup_observe(key()).is_none());
        let a = s.engine_mut().acquire_tx_body().unwrap();
        let b = s.engine_mut().acquire_tx_body().unwrap();
        assert!(without_allocating(|| s.complete(h, large(), 2)).is_err());
        assert!(s.transport_mut().take().is_none());
        assert_eq!(s.engine_mut().tx_occupied(), 0);
        s.engine_mut().release_tx_body(a).unwrap();
        s.engine_mut().release_tx_body(b).unwrap();
        s.complete(h, large(), 3).unwrap();
        first(&mut s, &p);
    }
}
#[test]
fn deferred_observe_block2_failed_send_preserves_snapshot_and_latest_reset_owner() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::Confirmable, 3, 0);
        s.transport_mut().fail_send = true;
        assert!(s.complete(h, large(), 1).is_err());
        let (old, _) = first(&mut s, &p);
        s.transport_mut().fail_send = false;
        let id = body(&mut s).unwrap();
        for (index, r) in [
            response(b"changed").etag(b"v1"),
            response(&LARGE).etag(b"v2"),
            large().max_age(99),
            large().content_format(ContentFormat::CBOR),
            Response::bad_request(),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(without_allocating(|| s.complete(h, r, index as u64 + 2)).is_err());
            assert!(s.transport_mut().take().is_none());
            assert_eq!(s.engine_mut().tx_body_payload(id), Some(&LARGE[..]));
        }
        #[cfg(feature = "oscore")]
        let before = s.oscore().map(|c| c.sender_seq());
        s.complete(h, large(), 8).unwrap();
        let (current, b) = first(&mut s, &p);
        assert_ne!(old, current);
        #[cfg(feature = "oscore")]
        if protected {
            assert!(s.oscore().unwrap().sender_seq() > before.unwrap());
        }
        s.transport_mut().incoming = Some(control(old, Type::Reset));
        s.poll(9).unwrap();
        assert!(s.engine_mut().lookup_observe(key()).is_some());
        assert_eq!(body(&mut s), Some(id));
        s.transport_mut().incoming = Some(control(current, Type::Acknowledgement));
        s.poll(10).unwrap();
        finish(&mut s, &mut p, b.szx(), 20);
    }
}
#[test]
fn deferred_observe_block2_wrong_selection_and_range_preserve_snapshot() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::Confirmable, 4, 0);
        s.complete(h, large(), 1).unwrap();
        let (mid, b) = first(&mut s, &p);
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(2).unwrap();
        let id = body(&mut s).unwrap();
        for (i, (path, num)) in [("other", 1), ("obs", 999)].into_iter().enumerate() {
            s.transport_mut().incoming = Some(follow(
                &mut p,
                20 + i as u16,
                BlockValue::new(num, false, b.szx()).unwrap(),
                path,
            ));
            s.poll_with(3 + i as u64, |_, _| panic!("must refuse without dispatch"))
                .unwrap();
            let f = p.open(s.transport_mut().take().unwrap());
            assert_eq!(decode(&f.bytes[..f.len]).unwrap().code(), Code::BAD_REQUEST);
            assert_eq!(body(&mut s), Some(id));
            assert_eq!(s.engine_mut().tx_body_payload(id), Some(&LARGE[..]));
            assert!(s.engine_mut().lookup_observe(key()).is_some());
        }
        let block = BlockValue::new(1, false, b.szx()).unwrap().encode();
        let options = [
            Opt::if_match(b"changed"),
            Opt::uri_path("obs"),
            Opt::block2(&block),
        ];
        s.transport_mut().incoming = Some(
            p.encode(
                &Message::new(Type::Confirmable, Code::GET, MessageId::new(22))
                    .with_token(key().token())
                    .with_options(&options),
            ),
        );
        s.poll_with(5, |_, _| {
            panic!("changed conditional selection must not redispatch")
        })
        .unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        assert_eq!(decode(&f.bytes[..f.len]).unwrap().code(), Code::BAD_REQUEST);
        static FOREIGN: [u8; 700] = [b'z'; 700];
        // A new token alone is required for a Block2 Observe continuation
        // (RFC 7959 §3.4). A different peer or query selects its own body.
        for (i, (token, endpoint, different_query)) in [
            (key().token(), Endpoint::v4([192, 0, 2, 3], 5683), false),
            (Token::new(b"foreign").unwrap(), PEER, true),
            (Token::new(b"next").unwrap(), PEER, false),
        ]
        .into_iter()
        .enumerate()
        {
            let mut options = coaptic::message::OptionsBuilder::<3>::new();
            options.push(Opt::uri_path("obs")).unwrap();
            if different_query {
                options.push(Opt::uri_query("view=other")).unwrap();
            }
            options.push(Opt::block2(&block)).unwrap();
            let mut request = p.encode(
                &Message::new(Type::Confirmable, Code::GET, MessageId::new(23 + i as u16))
                    .with_token(token)
                    .with_options(options.as_slice()),
            );
            request.peer = endpoint;
            s.transport_mut().incoming = Some(request);
            let mut dispatched = 0;
            without_allocating(|| {
                s.poll_with(6 + i as u64, |_, _| {
                    dispatched += 1;
                    response(&FOREIGN).etag(b"foreign")
                })
            })
            .unwrap();
            let independent = endpoint != PEER || different_query;
            assert_eq!(dispatched, usize::from(independent));
            let f = p.open(s.transport_mut().take().unwrap());
            let parsed = decode(&f.bytes[..f.len]).unwrap();
            assert_eq!(parsed.code(), Code::CONTENT);
            assert_eq!(parsed.token(), token);
            if independent {
                assert!(parsed.payload().iter().all(|byte| *byte == b'z'));
            } else {
                let bytes = 1usize << (b.szx() + 4);
                assert_eq!(
                    parsed.payload(),
                    &LARGE[bytes..(2 * bytes).min(LARGE.len())]
                );
                assert_eq!(parsed.etag().next(), Some(&b"v1"[..]));
                assert!(parsed.observe().is_none());
            }
            assert!(!parsed.payload().is_empty());
            assert_eq!(body(&mut s), Some(id));
            assert_eq!(s.engine_mut().tx_body_payload(id), Some(&LARGE[..]));
        }
        finish(&mut s, &mut p, b.szx(), 10);
    }
}

#[test]
fn ambiguous_observe_block2_refuses_without_redispatch_then_recovers() {
    static NEWER: [u8; 700] = [b'y'; 700];
    let mut server = App::with_resources(
        Resources::<Buffers>::new()
            .observe_entries::<2>()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .route("obs", coaptic::get(handler).observe(source))
    .bind(Io::default())
    .unwrap();
    let mut peer = Peer::new(&mut server, false);
    let first = Token::new(b"first").unwrap();
    let second = Token::new(b"second").unwrap();
    let first_key = coaptic::storage::ObserveKey::new(first, PEER);
    let second_key = coaptic::storage::ObserveKey::new(second, PEER);
    let mut szx = None;
    for (now, token, data, tag) in [(0, first, &LARGE, b"v1"), (4, second, &NEWER, b"v2")] {
        let mid = MessageId::new(10 + now as u16);
        server.transport_mut().incoming = Some(
            peer.encode(
                &Message::con(Code::GET, mid, token)
                    .with_options(&[Opt::observe_register(), Opt::uri_path("obs")]),
            ),
        );
        let mut handle = None;
        server
            .poll_with(now, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        let ack = server.transport_mut().take().unwrap();
        let ack = decode(&ack.bytes[..ack.len]).unwrap();
        assert!(ack.is_empty_ack());
        assert_eq!(ack.message_id(), mid);
        server
            .complete(handle.unwrap(), response(data).etag(tag), now + 1)
            .unwrap();
        let frame = server.transport_mut().take().unwrap();
        let reply = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(reply.token(), token);
        assert_eq!(reply.etag().next(), Some(tag.as_slice()));
        assert!(reply.observe().is_some());
        let block = reply.block2().unwrap().unwrap();
        assert!(block.more());
        assert_eq!(block.num(), 0);
        assert_eq!(*szx.get_or_insert(block.szx()), block.szx());
        server.transport_mut().incoming = Some(control(reply.message_id(), Type::Acknowledgement));
        server.poll(now + 2).unwrap();
        assert!(server.transport_mut().take().is_none());
    }

    let block = BlockValue::new(1, false, szx.unwrap()).unwrap();
    let selector = block.encode();
    let bytes = usize::from(block.size());
    let followup = [Opt::uri_path("obs"), Opt::block2(&selector)];
    for (mid, token, expected) in [
        (20, Token::new(b"ambig").unwrap(), None),
        (21, second, Some((&NEWER[bytes..2 * bytes], &b"v2"[..]))),
    ] {
        server.transport_mut().incoming =
            Some(peer.encode(
                &Message::con(Code::GET, MessageId::new(mid), token).with_options(&followup),
            ));
        without_allocating(|| {
            server.poll_with(u64::from(mid), |_, _| {
                panic!("a retained Observe selection must not redispatch")
            })
        })
        .unwrap();
        let frame = server.transport_mut().take().unwrap();
        let reply = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.token(), token);
        assert!(reply.observe().is_none());
        if let Some((data, tag)) = expected {
            assert_eq!(reply.code(), Code::CONTENT);
            assert_eq!(reply.payload(), data);
            assert_eq!(reply.etag().next(), Some(tag));
        } else {
            assert_eq!(reply.code(), Code::BAD_REQUEST);
            assert!(reply.block2().is_none());
        }
        assert!(server.engine_mut().lookup_observe(first_key).is_some());
        assert!(server.engine_mut().lookup_observe(second_key).is_some());
    }

    server.transport_mut().incoming = Some(
        peer.encode(
            &Message::con(Code::GET, MessageId::new(22), second)
                .with_options(&[Opt::observe_deregister(), Opt::uri_path("obs")]),
        ),
    );
    server.poll(22).unwrap();
    let _ = server.transport_mut().take().unwrap();
    assert!(server.engine_mut().lookup_observe(second_key).is_none());
    let token = Token::new(b"next").unwrap();
    server.transport_mut().incoming = Some(
        peer.encode(&Message::con(Code::GET, MessageId::new(23), token).with_options(&followup)),
    );
    without_allocating(|| server.poll_with(23, |_, _| panic!("must use the surviving snapshot")))
        .unwrap();
    let frame = server.transport_mut().take().unwrap();
    let reply = decode(&frame.bytes[..frame.len]).unwrap();
    assert_eq!(reply.code(), Code::CONTENT);
    assert_eq!(reply.token(), token);
    assert_eq!(reply.etag().next(), Some(&b"v1"[..]));
    assert_eq!(reply.payload(), &LARGE[bytes..2 * bytes]);
    assert!(server.engine_mut().lookup_observe(first_key).is_some());
}

#[test]
fn deferred_observe_block2_completed_expiry_unblocks_live_relation() {
    let mut s = fixed_lifetime(100);
    let mut p = Peer::new(&mut s, false);
    let h = begin(&mut s, &mut p, Type::Confirmable, 5, 0);
    s.complete(h, large(), 1).unwrap();
    let (mid, _) = first(&mut s, &p);
    s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
    s.poll(2).unwrap();
    s.signal(&["obs"]);
    s.poll(99).unwrap();
    assert!(s.transport_mut().take().is_none());
    assert!(body(&mut s).is_some());
    s.poll(100).unwrap();
    assert!(body(&mut s).is_none());
    assert!(s.engine_mut().lookup_observe(key()).is_some());
    content(&mut s, &p, b"updated", 1, Type::NonConfirmable);
}
#[test]
fn deferred_observe_block2_replacement_owns_reused_snapshot_and_deadline() {
    let mut s = fixed_lifetime(100);
    let mut p = Peer::new(&mut s, false);
    let h = begin(&mut s, &mut p, Type::Confirmable, 6, 0);
    s.complete(h, large(), 1).unwrap();
    let (mid, _) = first(&mut s, &p);
    s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
    s.poll(2).unwrap();
    let oldbody = body(&mut s).unwrap();
    let held = s.engine_mut().acquire_tx_body().unwrap();
    let next = begin(&mut s, &mut p, Type::Confirmable, 7, 50);
    s.complete(next, large(), 51).unwrap();
    let (newmid, b) = first(&mut s, &p);
    assert_eq!(body(&mut s), Some(oldbody));
    s.transport_mut().incoming = Some(control(newmid, Type::Acknowledgement));
    s.poll(52).unwrap();
    s.poll(100).unwrap();
    assert!(s.transport_mut().take().is_none());
    assert!(body(&mut s).is_some());
    assert!(s.engine_mut().lookup_observe(key()).is_some());
    finish(&mut s, &mut p, b.szx(), 110);
    s.engine_mut().release_tx_body(held).unwrap();
}

#[test]
fn deferred_observe_block2_initial_reset_timeout_and_pending_expiry_reclaim() {
    for protected in [false, cfg!(feature = "oscore")] {
        for mode in 0..3 {
            let mut s = fixed_lifetime(if mode == 2 { 100 } else { 247000 });
            let mut p = Peer::new(&mut s, protected);
            let h = begin(&mut s, &mut p, Type::Confirmable, 30, 0);
            s.transport_mut().fail_send = mode == 2;
            let sent = s.complete(h, large(), 1);
            assert_eq!(sent.is_err(), mode == 2);
            let (mid, _) = first(&mut s, &p);
            s.transport_mut().fail_send = false;
            if mode == 0 {
                let mut foreign = control(mid, Type::Reset);
                foreign.peer = Endpoint::v4([192, 0, 2, 3], 5683);
                s.transport_mut().incoming = Some(foreign);
                s.poll(2).unwrap();
                assert!(body(&mut s).is_some());
                s.transport_mut().incoming = Some(control(mid, Type::Reset));
                s.poll(3).unwrap();
            } else if mode == 1 {
                for now in [3001, 9001, 21001, 45001, 93001] {
                    s.poll(now).unwrap();
                    while s.transport_mut().take().is_some() {}
                }
            } else {
                s.poll(100).unwrap();
            }
            assert!(body(&mut s).is_none());
            assert!(s.engine_mut().lookup_observe(key()).is_none());
            assert!(s.complete(h, large(), 100001).is_err());
            let fresh = begin(&mut s, &mut p, Type::Confirmable, 31, 100002);
            s.complete(fresh, large(), 100003).unwrap();
            first(&mut s, &p);
        }
    }
}
#[test]
fn deferred_observe_block2_pending_cancel_and_pinned_retry_preserve_ownership() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::Confirmable, 40, 0);
        s.transport_mut().fail_send = true;
        assert!(s.complete(h, large(), 1).is_err());
        first(&mut s, &p);
        s.transport_mut().fail_send = false;
        assert!(s.cancel_deferred(h));
        assert!(body(&mut s).is_none());
        assert!(s.engine_mut().lookup_observe(key()).is_none());
        let next = begin(&mut s, &mut p, Type::Confirmable, 41, 2);
        s.transport_mut().fail_send = true;
        assert!(s.complete(next, large(), 3).is_err());
        first(&mut s, &p);
        s.transport_mut().fail_send = false;
        let id = body(&mut s).unwrap();
        let access = s.engine_mut().access_tx_body_mut(id).unwrap();
        core::mem::forget(access);
        assert!(s.complete(next, large(), 4).is_err());
        assert!(!s.cancel_deferred(next));
        assert!(s.transport_mut().take().is_none());
        assert_eq!(body(&mut s), Some(id));
        assert!(s.engine_mut().lookup_observe(key()).is_some());
        assert_eq!(s.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn deferred_observe_block2_non_and_full_observe_table_have_bounded_completion() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::NonConfirmable, 50, 0);
        s.complete(h, large(), 1).unwrap();
        let (_, b) = first(&mut s, &p);
        finish(&mut s, &mut p, b.szx(), 10);
        s.signal(&["obs"]);
        s.poll(5000).unwrap();
        content(&mut s, &p, b"updated", 1, Type::NonConfirmable);
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let other = coaptic::storage::ObserveKey::new(Token::new(b"other").unwrap(), PEER);
        s.engine_mut()
            .insert_observe(coaptic::storage::ObserveInterest::new(other.token(), PEER))
            .unwrap();
        let h = begin(&mut s, &mut p, Type::Confirmable, 51, 0);
        s.complete(h, large(), 1).unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        assert_eq!(m.code(), Code::CONTENT);
        assert!(m.observe().is_none());
        let b = m.block2().unwrap().unwrap();
        assert_eq!(m.payload(), &LARGE[..usize::from(b.size())]);
        s.transport_mut().incoming = Some(control(m.message_id(), Type::Acknowledgement));
        s.poll(2).unwrap();
        finish(&mut s, &mut p, b.szx(), 10);
        assert!(s.engine_mut().lookup_observe(other).is_some());
        assert!(s.engine_mut().lookup_observe(key()).is_none());
    }
}
#[test]
fn deferred_observe_block2_exact_con_retry_and_smaller_followup_preserve_body() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = begin(&mut s, &mut p, Type::Confirmable, 60, 0);
        s.complete(h, large(), 1).unwrap();
        let wire = s.transport_mut().take().unwrap();
        let opened = p.open(wire);
        let parsed = decode(&opened.bytes[..opened.len]).unwrap();
        let mid = parsed.message_id();
        let block = parsed.block2().unwrap().unwrap();
        s.signal(&["obs"]);
        s.poll(3001).unwrap();
        let retry = s.transport_mut().take().unwrap();
        assert_eq!(&retry.bytes[..retry.len], &wire.bytes[..wire.len]);
        assert!(s.transport_mut().take().is_none());
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(3002).unwrap();
        finish(&mut s, &mut p, block.szx() - 1, 3010);
        s.poll(5000).unwrap();
        content(&mut s, &p, b"updated", 1, Type::NonConfirmable);
    }
}
#[test]
fn nonzero_initial_observe_registers_whole_resource_direct_and_deferred() {
    for protected in [false, cfg!(feature = "oscore")] {
        for deferred in [false, true] {
            for q_mode in [false, true] {
                for more in [false, true] {
                    let mut s = fixed();
                    let mut p = Peer::new(&mut s, protected);
                    let selected = BlockValue::new(1, more, 1).unwrap().encode();
                    let options = [
                        Opt::observe_register(),
                        Opt::uri_path("obs"),
                        if q_mode {
                            Opt::q_block2(&selected)
                        } else {
                            Opt::block2(&selected)
                        },
                    ];
                    s.transport_mut().incoming = Some(
                        p.encode(
                            &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(70))
                                .with_token(key().token())
                                .with_options(&options),
                        ),
                    );
                    let mut handle = None;
                    without_allocating(|| {
                        s.poll_with(0, |_, candidate| {
                            if deferred {
                                handle = candidate;
                                Response::deferred()
                            } else {
                                large()
                            }
                        })
                        .unwrap()
                    });
                    if deferred {
                        without_allocating(|| s.complete(handle.unwrap(), large(), 1).unwrap());
                    }
                    let count = if q_mode && more { 9 } else { 1 };
                    let mut pending = None;
                    for offset in 0..count {
                        let frame = p.open(s.transport_mut().take().unwrap());
                        let message = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(message.code(), Code::CONTENT);
                        assert!(message.observe().is_some());
                        if message.ty() == Type::Confirmable {
                            pending = Some(message.message_id());
                        }
                        let block = if q_mode {
                            message.q_block2().next().unwrap().unwrap()
                        } else {
                            message.block2().unwrap().unwrap()
                        };
                        let num = if q_mode { 1 + offset } else { 0 };
                        assert_eq!((block.num(), block.szx()), (num, 1));
                        assert_eq!(
                            message.payload(),
                            &LARGE[num as usize * 32..(num as usize + 1) * 32]
                        );
                    }
                    assert!(s.transport_mut().take().is_none());
                    assert!(s.engine_mut().lookup_observe(key()).is_some());
                    if let Some(mid) = pending {
                        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                        s.poll(2).unwrap();
                    }
                    if !q_mode && deferred {
                        finish(&mut s, &mut p, 1, 10);
                    }
                    s.notify(5000, &["obs"], large()).unwrap();
                    let frame = p.open(s.transport_mut().take().unwrap_or_else(|| panic!("next epoch: protected={protected}, deferred={deferred}, q={q_mode}, more={more}")));
                    let message = decode(&frame.bytes[..frame.len]).unwrap();
                    let block = if q_mode {
                        message.q_block2().next().unwrap().unwrap()
                    } else {
                        message.block2().unwrap().unwrap()
                    };
                    assert_eq!((block.num(), block.szx()), (0, 1));
                    assert!(message.observe().is_some());
                }
            }
        }
    }
}
#[test]
fn deferred_observe_block2_unregistered_staged_body_cancel_replace_and_pin() {
    for protected in [false, cfg!(feature = "oscore")] {
        for mode in 0..3 {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let other = coaptic::storage::ObserveKey::new(Token::new(b"other").unwrap(), PEER);
            s.engine_mut()
                .insert_observe(coaptic::storage::ObserveInterest::new(other.token(), PEER))
                .unwrap();
            let h = begin(&mut s, &mut p, Type::Confirmable, 80, 0);
            s.transport_mut().fail_send = true;
            assert!(s.complete(h, large(), 1).is_err());
            s.transport_mut().fail_send = false;
            let f = p.open(s.transport_mut().take().unwrap());
            assert!(decode(&f.bytes[..f.len]).unwrap().observe().is_none());
            let id = body(&mut s).unwrap();
            if mode == 0 {
                assert!(s.cancel_deferred(h));
                assert!(body(&mut s).is_none());
            } else if mode == 1 {
                let fresh = begin(&mut s, &mut p, Type::Confirmable, 81, 2);
                assert!(body(&mut s).is_none());
                s.complete(fresh, large(), 3).unwrap();
                assert!(body(&mut s).is_some());
            } else {
                let access = s.engine_mut().access_tx_body_mut(id).unwrap();
                core::mem::forget(access);
                assert!(!s.cancel_deferred(h));
                s.transport_mut().incoming = Some(request(&mut p, 82, Type::Confirmable, 0));
                assert!(
                    s.poll_with(2, |_, _| panic!("pinned ownership refuses before dispatch"))
                        .is_err()
                );
                assert!(s.transport_mut().take().is_none());
                assert_eq!(body(&mut s), Some(id));
                assert!(s.complete(h, large(), 3).is_err());
            }
            assert!(s.engine_mut().lookup_observe(other).is_some());
            assert!(s.engine_mut().lookup_observe(key()).is_none());
        }
    }
}

fn preferred_request(p: &mut Peer, mid: u16, szx: u8) -> Frame {
    let block = BlockValue::new(0, false, szx).unwrap().encode();
    p.encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
            .with_token(key().token())
            .with_options(&[
                Opt::new(coaptic::message::OptionNumber::OBSERVE, &[]),
                Opt::uri_path("obs"),
                Opt::block2(&block),
            ]),
    )
}

fn preferred_begin<S: AppStorage<Token = coaptic::message::Token>>(
    s: &mut Server<S>,
    p: &mut Peer,
    mid: u16,
    szx: u8,
    now: u64,
) -> coaptic::app::DeferredReply {
    s.transport_mut().incoming = Some(preferred_request(p, mid, szx));
    let mut handle = None;
    without_allocating(|| {
        s.poll_with(now, |_, h| {
            handle = h;
            Response::deferred()
        })
    })
    .unwrap();
    let f = s.transport_mut().take().unwrap();
    assert!(decode(&f.bytes[..f.len]).unwrap().is_empty_ack());
    handle.expect("NUM0 Block2 Observe admits bounded work")
}
fn preferred_cycle<S: AppStorage<Token = coaptic::message::Token>>(
    mut s: Server<S>,
    protected: bool,
) {
    let mut p = Peer::new(&mut s, protected);
    let h = preferred_begin(&mut s, &mut p, 90, 1, 0);
    without_allocating(|| s.complete(h, large(), 1)).unwrap();
    let (mid, b) = first(&mut s, &p);
    assert_eq!(b.szx(), 1);
    s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
    s.poll(2).unwrap();
    finish(&mut s, &mut p, 1, 10);
    without_allocating(|| s.notify(100, &["obs"], large())).unwrap();
    let (_, b) = first(&mut s, &p);
    assert_eq!(b.szx(), 1);
    // Later blocks retain the complete original representation.
    finish_notification(&mut s, &mut p, 1, 110);
}
#[test]
fn deferred_observe_requested_block2_preserves_preference() {
    preferred_cycle(fixed(), false);
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_observe_requested_block2_protected_preserves_preference() {
    preferred_cycle(fixed(), true);
}
#[cfg(feature = "alloc")]
#[test]
fn deferred_observe_requested_block2_allocated_preserves_preference() {
    let resources = Resources::<Buffers>::new()
        .routes::<1>()
        .block_wise::<true>()
        .deferred::<2>();
    let bytes = resources
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    let resources = Resources::<Buffers>::new()
        .routes::<1>()
        .block_wise::<true>()
        .deferred::<2>();
    let s = App::with_resources(resources.allocated(bytes))
        .allow_unprotected()
        .deterministic_for_tests()
        .route("obs", coaptic::get(handler).observe(source))
        .bind(Io::default())
        .unwrap();
    preferred_cycle(s, false);
}
#[test]
fn observe_requested_block2_tiny_initial_retains_later_limit() {
    for protected in [false, cfg!(feature = "oscore")] {
        for deferred in [false, true] {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let mid = if deferred {
                let h = preferred_begin(&mut s, &mut p, 10, 0, 0);
                s.complete(h, response(b"tiny"), 1).unwrap();
                let f = p.open(s.transport_mut().take().unwrap());
                let m = decode(&f.bytes[..f.len]).unwrap();
                assert_eq!(m.payload(), b"tiny");
                assert_eq!(m.block2().unwrap().unwrap().szx(), 0);
                m.message_id()
            } else {
                s.transport_mut().incoming = Some(preferred_request(&mut p, 10, 0));
                s.poll(0).unwrap();
                let f = p.open(s.transport_mut().take().unwrap());
                let m = decode(&f.bytes[..f.len]).unwrap();
                assert_eq!(m.payload(), b"sync");
                assert_eq!(m.block2().unwrap().unwrap().szx(), 0);
                m.message_id()
            };
            if deferred {
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(2).unwrap();
            }
            s.notify(3, &["obs"], large()).unwrap();
            let (_, b) = first(&mut s, &p);
            assert_eq!(b.szx(), 0);
            finish_notification(&mut s, &mut p, 0, 10);
        }
    }
}
#[test]
fn observe_requested_block2_separate_initial_respects_limit() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        s.transport_mut().incoming = Some(preferred_request(&mut p, 10, 0));
        s.poll_with(0, |_, _| response(&LARGE[..100]).etag(b"v1").separate())
            .unwrap();
        let ack = s.transport_mut().take().unwrap();
        assert!(decode(&ack.bytes[..ack.len]).unwrap().is_empty_ack());
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        assert_eq!(m.ty(), Type::Confirmable);
        assert!(m.observe().is_some());
        assert_eq!(m.payload(), &LARGE[..16]);
        assert_eq!(m.block2().unwrap().unwrap().szx(), 0);
    }
}

fn finish_notification<S: AppStorage<Token = coaptic::message::Token>>(
    s: &mut Server<S>,
    p: &mut Peer,
    szx: u8,
    start: u64,
) {
    let size = 1usize << (szx + 4);
    let count = LARGE.len().div_ceil(size);
    let observing = s.engine_mut().lookup_observe(key()).is_some();
    for num in 1..count {
        s.transport_mut().incoming = Some(follow(
            p,
            (start + 200 + num as u64) as u16,
            BlockValue::new(num as u32, false, szx).unwrap(),
            "obs",
        ));
        without_allocating(|| s.poll_with(start + num as u64, |_, _| large())).unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        assert_eq!(m.code(), Code::CONTENT);
        assert!(m.observe().is_none());
        let b = m.block2().unwrap().unwrap();
        assert_eq!(b.num(), num as u32);
        assert_eq!(b.szx(), szx);
        let end = ((num + 1) * size).min(LARGE.len());
        assert_eq!(m.payload(), &LARGE[num * size..end]);
        assert_eq!(b.more(), end < LARGE.len());
        assert_eq!(m.etag().next(), Some(&b"v1"[..]));
        assert_eq!(m.content_format(), Some(Ok(ContentFormat::TEXT_PLAIN)));
        assert_eq!(m.max_age(), Some(Ok(17)));
        assert_eq!(
            s.engine_mut().lookup_observe(key()).is_some(),
            observing,
            "ordinary follow-up preserves observation"
        );
    }
    assert!(body(s).is_none());
}

#[test]
fn observe_requested_block2_actual_encoding_shrinks_without_losing_limit() {
    for protected in [false, cfg!(feature = "oscore")] {
        for separate in [false, true] {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            s.transport_mut().incoming = Some(preferred_request(&mut p, 30, 6));
            s.poll_with(0, |_, _| {
                if separate {
                    large().separate()
                } else {
                    large()
                }
            })
            .unwrap();
            if separate {
                s.transport_mut().take().unwrap();
            }
            let (mid, b) = first(&mut s, &p);
            assert!(b.szx() < 6);
            if separate {
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(1).unwrap();
            }
            finish_notification(&mut s, &mut p, b.szx(), 10);
            s.notify(100, &["obs"], large()).unwrap();
            let (_, b) = first(&mut s, &p);
            assert!(b.szx() < 6);
            finish_notification(&mut s, &mut p, b.szx(), 110);
        }
    }
}
#[test]
fn deferred_observe_requested_block2_refusal_retry_keeps_immutable_snapshot() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        let h = preferred_begin(&mut s, &mut p, 30, 0, 0);
        assert!(s.complete(h, response(&LARGE), 1).is_err());
        assert!(s.transport_mut().take().is_none());
        assert!(s.engine_mut().lookup_observe(key()).is_none());
        let a = s.engine_mut().acquire_tx_body().unwrap();
        let b = s.engine_mut().acquire_tx_body().unwrap();
        assert!(s.complete(h, large(), 2).is_err());
        assert!(s.transport_mut().take().is_none());
        s.engine_mut().release_tx_body(a).unwrap();
        s.engine_mut().release_tx_body(b).unwrap();
        s.transport_mut().fail_send = true;
        assert!(s.complete(h, large(), 3).is_err());
        let (old, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 0);
        s.transport_mut().fail_send = false;
        for (i, response) in [
            large().etag(b"wrong"),
            large().max_age(99),
            response(b"changed").etag(b"v1"),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(s.complete(h, response, 4 + i as u64).is_err());
            assert!(s.transport_mut().take().is_none());
        }
        s.complete(h, large(), 8).unwrap();
        let (mid, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 0);
        assert_ne!(mid, old);
        s.transport_mut().incoming = Some(control(old, Type::Reset));
        s.poll(9).unwrap();
        assert!(s.engine_mut().lookup_observe(key()).is_some());
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(10).unwrap();
        finish(&mut s, &mut p, 0, 20);
        s.notify(100, &["obs"], large()).unwrap();
        let (_, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 0);
    }
}
#[test]
fn observe_requested_block2_source_updates_and_exact_retry_preserve_cap() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = App::with_resources(
            Resources::<Buffers>::new()
                .routes::<1>()
                .block_wise::<true>()
                .deferred::<2>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("obs", coaptic::get(handler).observe(large))
        .bind(Io::default())
        .unwrap();
        let mut p = Peer::new(&mut s, protected);
        let h = preferred_begin(&mut s, &mut p, 30, 0, 0);
        s.complete(h, response(b"tiny"), 1).unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        s.transport_mut().incoming = Some(control(m.message_id(), Type::Acknowledgement));
        s.poll(2).unwrap();
        s.notify_confirmable(3, &["obs"], response(b"prior"))
            .unwrap();
        let wire = s.transport_mut().take().unwrap();
        let opened = p.open(wire);
        let mid = decode(&opened.bytes[..opened.len]).unwrap().message_id();
        s.signal(&["obs"]);
        s.poll(3004).unwrap();
        let (replacement_mid, block) = first(&mut s, &p);
        assert_ne!(replacement_mid, mid);
        assert_eq!(block.szx(), 0);
        assert!(s.transport_mut().take().is_none());
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(3005).unwrap();
        assert!(
            s.engine()
                .lookup_pending_con(replacement_mid, PEER)
                .is_some()
        );
        s.transport_mut().incoming = Some(control(replacement_mid, Type::Acknowledgement));
        s.poll(3006).unwrap();
        finish_notification(&mut s, &mut p, 0, 3010);
    }
}
#[test]
fn observe_requested_block2_replacement_updates_only_current_owner_limit() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed_lifetime(100);
        let mut p = Peer::new(&mut s, protected);
        let h = preferred_begin(&mut s, &mut p, 20, 0, 0);
        s.complete(h, large(), 1).unwrap();
        let (mid, _) = first(&mut s, &p);
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(2).unwrap();
        let fresh = preferred_begin(&mut s, &mut p, 21, 2, 50);
        assert!(s.complete(h, large(), 51).is_err());
        s.complete(fresh, large(), 52).unwrap();
        let (mid, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 2);
        s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
        s.poll(53).unwrap();
        s.poll(101).unwrap();
        assert!(body(&mut s).is_some());
        finish(&mut s, &mut p, 2, 110);
        s.notify(130, &["obs"], large()).unwrap();
        let (_, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 2);
        finish_notification(&mut s, &mut p, 2, 131);
        let h = begin(&mut s, &mut p, Type::Confirmable, 80, 5000);
        s.complete(h, response(b"tiny"), 5001).unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        s.transport_mut().incoming = Some(control(m.message_id(), Type::Acknowledgement));
        s.poll(5002).unwrap();
        s.notify(5003, &["obs"], response(&LARGE[..100])).unwrap();
        let f = p.open(s.transport_mut().take().unwrap());
        let m = decode(&f.bytes[..f.len]).unwrap();
        assert_eq!(m.payload(), &LARGE[..100]);
        assert!(
            m.block2().is_none(),
            "renewal without preference clears prior maximum"
        );
    }
}

#[test]
fn deferred_observe_requested_block2_invalid_selectors_refuse_then_recover() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, protected);
        for (i, value) in [&[0x07][..], &[0, 0, 0, 0][..]].into_iter().enumerate() {
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::Confirmable, Code::GET, MessageId::new(200 + i as u16))
                        .with_token(key().token())
                        .with_options(&[
                            Opt::new(coaptic::message::OptionNumber::OBSERVE, &[]),
                            Opt::uri_path("obs"),
                            Opt::new(coaptic::message::OptionNumber::BLOCK2, value),
                        ]),
                ),
            );
            s.poll_with(i as u64, |_, h| {
                assert!(h.is_none(), "invalid selector index {i}");
                Response::deferred()
            })
            .unwrap();
            let f = p.open(s.transport_mut().take().unwrap());
            let m = decode(&f.bytes[..f.len]).unwrap();
            assert!(!m.code().is_success());
            assert!(m.observe().is_none());
            assert!(s.engine_mut().lookup_observe(key()).is_none());
            assert!(body(&mut s).is_none());
        }
        let h = preferred_begin(&mut s, &mut p, 220, 0, 10);
        s.complete(h, large(), 11).unwrap();
        let (_, b) = first(&mut s, &p);
        assert_eq!(b.szx(), 0);
    }
}

#[test]
fn separate_response_honors_the_requested_range_even_when_the_whole_body_fits() {
    const BODY: &[u8] = b"0123456789abcdefsecond block";
    for protected in [false, cfg!(feature = "oscore")] {
        for asynchronous in [false, true] {
            let mut server = fixed();
            let mut peer = Peer::new(&mut server, protected);
            for (index, (num, body)) in [(0, BODY), (1, BODY), (2, BODY), (1, &[][..])]
                .into_iter()
                .enumerate()
            {
                let mid = MessageId::new(10 + index as u16);
                let request = follow(
                    &mut peer,
                    mid.get(),
                    BlockValue::new(num, false, 0).unwrap(),
                    "obs",
                );
                server.transport_mut().incoming = Some(request);
                let now = index as u64 * 5000;
                let handler = |_: coaptic::Request<'_>, _| response(body).etag(b"v1").separate();
                if asynchronous {
                    let mut timer = q_observe_con::Timer;
                    without_allocating(|| {
                        let mut pass = core::pin::pin!(async {
                            server
                                .wait_async(now, &mut timer, core::future::pending())
                                .await
                                .unwrap();
                            server
                                .progress_with_async(
                                    now,
                                    &mut || Ok::<_, ()>(now),
                                    &mut timer,
                                    now + 1000,
                                    handler,
                                )
                                .await
                                .unwrap();
                        });
                        assert!(
                            pass.as_mut()
                                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                                .is_ready()
                        );
                    });
                } else {
                    without_allocating(|| server.poll_with(now, handler)).unwrap();
                }
                let ack = server.transport_mut().take().unwrap();
                assert_eq!(&ack.bytes[..ack.len], &[0x60, 0, 0, mid.get() as u8]);
                let wire = server.transport_mut().take().unwrap();
                let inner = peer.open(wire);
                let packet = decode(&inner.bytes[..inner.len]).unwrap();
                assert_eq!(packet.ty(), Type::Confirmable);
                assert_eq!(packet.token(), key().token());
                if num < 2 && !body.is_empty() {
                    assert_eq!(packet.code(), Code::CONTENT);
                    assert_eq!(
                        packet.block2(),
                        Some(Ok(BlockValue::new(num, num == 0, 0).unwrap()))
                    );
                    assert_eq!(packet.etag().next(), Some(&b"v1"[..]));
                    assert_eq!(
                        packet.payload(),
                        if num == 0 { &BODY[..16] } else { &BODY[16..] }
                    );
                } else {
                    assert_eq!(packet.code(), Code::BAD_REQUEST);
                    assert!(packet.block2().is_none());
                }
                server.transport_mut().incoming = Some(request);
                server
                    .poll_with(now + 1, |_, _| panic!("duplicate redispatched"))
                    .unwrap();
                let replay = server.transport_mut().take().unwrap();
                assert_eq!(&replay.bytes[..replay.len], &ack.bytes[..ack.len]);
                if asynchronous {
                    async_retransmit(&mut server, now + 1);
                } else {
                    server.poll(now + 3500).unwrap();
                }
                let retry = server.transport_mut().take().unwrap();
                assert_eq!(&retry.bytes[..retry.len], &wire.bytes[..wire.len]);
                server.transport_mut().incoming =
                    Some(control(packet.message_id(), Type::Acknowledgement));
                server.poll(now + 3501).unwrap();
                assert_eq!(server.engine_mut().tx_occupied(), 0);
                assert!(server.transport_mut().take().is_none());
            }
        }
    }
}

fn async_retransmit(server: &mut Server, now: u64) {
    struct DueTimer(u64);
    impl coaptic::platform::AsyncTimer for DueTimer {
        async fn wait_until(&mut self, due: u64) {
            assert_eq!(due, self.0);
        }
    }

    let due = server
        .next_poll_at(now)
        .expect("CON retransmission deadline");
    assert!(due > now);
    without_allocating(|| {
        let mut pass = core::pin::pin!(async {
            assert_eq!(
                server
                    .wait_async(now, &mut DueTimer(due), core::future::pending())
                    .await
                    .unwrap(),
                AppWake::Deadline
            );
            server
                .progress_with_async(
                    due,
                    &mut || Ok::<_, ()>(due),
                    &mut q_observe_con::Timer,
                    due + 1000,
                    |_, _| panic!("retransmission dispatched"),
                )
                .await
                .unwrap();
        });
        assert!(
            pass.as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        );
    });
}

#[test]
fn ordinary_separate_block2_without_body_storage_preserves_small_response() {
    let mut s = App::with_resources(Resources::<Buffers>::new().routes::<1>())
        .allow_unprotected()
        .deterministic_for_tests()
        .route("obs", coaptic::get(handler))
        .bind(Io::default())
        .unwrap();
    let block = BlockValue::new(0, false, 0).unwrap().encode();
    let mut incoming = Frame::default();
    incoming.len = encode(
        &Message::new(Type::Confirmable, Code::GET, MessageId::new(10))
            .with_token(key().token())
            .with_options(&[Opt::uri_path("obs"), Opt::block2(&block)]),
        &mut incoming.bytes,
    )
    .unwrap();
    s.transport_mut().incoming = Some(incoming);
    without_allocating(|| s.poll_with(0, |_, _| response(b"ordinary").separate())).unwrap();
    let ack = s.transport_mut().take().unwrap();
    assert!(decode(&ack.bytes[..ack.len]).unwrap().is_empty_ack());
    let f = s.transport_mut().take().unwrap();
    let m = decode(&f.bytes[..f.len]).unwrap();
    assert_eq!(m.ty(), Type::Confirmable);
    assert_eq!(m.code(), Code::CONTENT);
    assert_eq!(m.payload(), b"ordinary");
    assert!(m.observe().is_none());
    assert!(m.block2().is_none());
    assert!(s.transport_mut().take().is_none());
}

#[test]
fn ordinary_separate_block2_does_not_require_a_body_slot_for_a_small_datagram() {
    const SMALL: &[u8] = b"0123456789abcdefsecond block";
    const WIDE: &[u8] = &{
        let mut bytes = [b'x'; 1040];
        bytes[1039] = b'z';
        bytes
    };
    for protected in [false, cfg!(feature = "oscore")] {
        let mut absent = App::with_resources(Resources::<Buffers>::new().routes::<1>())
            .allow_unprotected()
            .deterministic_for_tests()
            .route("obs", coaptic::get(handler))
            .bind(Io::default())
            .unwrap();
        let peer = Peer::new(&mut absent, protected);
        assert_separate_ranges(&mut absent, peer, SMALL);

        let mut full = fixed();
        let peer = Peer::new(&mut full, protected);
        let held =
            core::array::from_fn::<_, 2, _>(|_| full.engine_mut().acquire_tx_body().unwrap());
        assert_separate_ranges(&mut full, peer, SMALL);
        for slot in held {
            full.engine_mut().release_tx_body(slot).unwrap();
        }

        let mut undersized = App::with_resources(
            Resources::<WidePackets>::new()
                .routes::<1>()
                .block_wise::<true>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .route("obs", coaptic::get(handler))
        .bind(Io::default())
        .unwrap();
        let peer = Peer::new(&mut undersized, protected);
        assert_separate_ranges(&mut undersized, peer, WIDE);
    }
}

fn assert_separate_ranges<P, S, const BLOCK_WISE: bool, const DEFERRED: usize>(
    server: &mut App<P, Io, 1, BLOCK_WISE, S, DEFERRED>,
    mut peer: Peer,
    body: &'static [u8],
) where
    P: MemoryLayout<BLOCK_WISE, Token = Token> + AppAssembled<BLOCK_WISE>,
    S: AppStorage<Token = Token>,
{
    for (index, offset) in [0, body.len().div_ceil(16).saturating_sub(1) * 16]
        .into_iter()
        .enumerate()
    {
        let num = (offset / 16) as u32;
        let end = (offset + 16).min(body.len());
        let requested = BlockValue::new(num, false, 0).unwrap();
        server.transport_mut().incoming =
            Some(follow(&mut peer, 40 + index as u16, requested, "obs"));
        let now = index as u64 * 10;
        without_allocating(|| server.poll_with(now, |_, _| response(body).separate())).unwrap();
        let ack = server.transport_mut().take().unwrap();
        assert!(decode(&ack.bytes[..ack.len]).unwrap().is_empty_ack());
        let frame = peer.open(server.transport_mut().take().unwrap());
        let reply = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(reply.ty(), Type::Confirmable);
        assert_eq!(reply.code(), Code::CONTENT);
        assert_eq!(
            reply.block2(),
            Some(BlockValue::new(num, end < body.len(), 0))
        );
        assert_eq!(reply.payload(), &body[offset..end]);
        server.transport_mut().incoming = Some(control(reply.message_id(), Type::Acknowledgement));
        server.poll(now + 1).unwrap();
        assert!(server.transport_mut().take().is_none());
    }
}

#[test]
fn udp_classic_blocks_reject_bert_before_dispatch_and_replay_the_refusal() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        for (index, (upload, num)) in [(false, 0), (false, 1), (true, 0), (true, 1)]
            .into_iter()
            .enumerate()
        {
            let mid = MessageId::new(50 + index as u16);
            let selector = BlockValue::bert(num, false).unwrap().encode();
            let (method, block) = if upload {
                (Code::PUT, Opt::block1(&selector))
            } else {
                (Code::GET, Opt::block2(&selector))
            };
            let request = peer.encode(
                &Message::new(Type::Confirmable, method, mid)
                    .with_token(key().token())
                    .with_options(&[Opt::uri_path("obs"), block]),
            );
            let now = index as u64 * 10;
            server.transport_mut().incoming = Some(request);
            server
                .poll_with(now, |_, _| panic!("UDP BERT reached the handler"))
                .unwrap();
            let wire = server.transport_mut().take().unwrap();
            let frame = peer.open(wire);
            let reply = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(reply.ty(), Type::Acknowledgement);
            assert_eq!(reply.message_id(), mid);
            assert_eq!(reply.code(), Code::BAD_REQUEST);
            assert!(reply.block1().is_none());
            assert!(reply.block2().is_none());
            server.transport_mut().incoming = Some(request);
            server
                .poll_with(now + 1, |_, _| {
                    panic!("duplicate UDP BERT reached the handler")
                })
                .unwrap();
            let replay = server.transport_mut().take().unwrap();
            assert_eq!(&replay.bytes[..replay.len], &wire.bytes[..wire.len]);
            assert!(server.transport_mut().take().is_none());
        }
    }
}

#[test]
fn deferred_separate_range_survives_body_refusal_and_reuses_the_snapshot() {
    const BODY: &[u8] = b"0123456789abcdefsecond block";
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let request = |peer: &mut Peer, mid, num| {
            let block = BlockValue::new(num, false, 0).unwrap().encode();
            peer.encode(
                &Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
                    .with_token(key().token())
                    .with_options(&[Opt::uri_path("obs"), Opt::block2(&block)]),
            )
        };
        server.transport_mut().incoming = Some(request(&mut peer, 20, 0));
        let mut handle = None;
        server
            .poll_with(0, |_, pending| {
                handle = pending;
                Response::deferred()
            })
            .unwrap();
        let handle = handle.unwrap();
        let ack = server.transport_mut().take().unwrap();
        assert_eq!(&ack.bytes[..ack.len], &[0x60, 0, 0, 20]);
        let first = server.engine_mut().acquire_tx_body().unwrap();
        let other = server.engine_mut().acquire_tx_body().unwrap();
        assert!(matches!(
            server.complete(handle, response(BODY), 1),
            Err(coaptic::app::Error::Block(
                coaptic::error::BlockTransferError::Saturated
            ))
        ));
        assert!(server.transport_mut().take().is_none());
        server.engine_mut().release_tx_body(first).unwrap();
        server.complete(handle, response(BODY), 2).unwrap();
        let frame = peer.open(server.transport_mut().take().unwrap());
        let packet = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(
            packet.block2(),
            Some(Ok(BlockValue::new(0, true, 0).unwrap()))
        );
        assert_eq!(packet.payload(), &BODY[..16]);
        server.transport_mut().incoming = Some(control(packet.message_id(), Type::Acknowledgement));
        server.poll(3).unwrap();
        server.transport_mut().incoming = Some(request(&mut peer, 21, 1));
        server
            .poll_with(4, |_, _| panic!("retained block redispatched"))
            .unwrap();
        let frame = peer.open(server.transport_mut().take().unwrap());
        let packet = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(
            packet.block2(),
            Some(Ok(BlockValue::new(1, false, 0).unwrap()))
        );
        assert_eq!(packet.payload(), &BODY[16..]);
        let reclaimed = server
            .engine_mut()
            .acquire_tx_body()
            .expect("final block released its snapshot");
        server.engine_mut().release_tx_body(reclaimed).unwrap();
        server.engine_mut().release_tx_body(other).unwrap();
    }
}

#[test]
fn deferred_classic_tail_and_gap_keep_the_snapshot_until_a_final_followup_or_expiry() {
    const BODY: &[u8] = b"0123456789abcdefsecond block";
    const LIFETIME: u64 = 20;
    for protected in [false, cfg!(feature = "oscore")] {
        for initial_num in [1, 2] {
            for expire in [false, true] {
                let mut server = fixed_lifetime(LIFETIME);
                let mut peer = Peer::new(&mut server, protected);
                let mut request = |mid, num| {
                    follow(
                        &mut peer,
                        mid,
                        BlockValue::new(num, false, 0).unwrap(),
                        "obs",
                    )
                };
                server.transport_mut().incoming = Some(request(20, initial_num));
                let mut handle = None;
                server
                    .poll_with(0, |_, pending| {
                        handle = pending;
                        Response::deferred()
                    })
                    .unwrap();
                let handle = handle.unwrap();
                let ack = server.transport_mut().take().unwrap();
                assert!(decode(&ack.bytes[..ack.len]).unwrap().is_empty_ack());
                let reply = || response(BODY).etag(b"v1");
                server.complete(handle, reply(), 1).unwrap();
                let frame = peer.open(server.transport_mut().take().unwrap());
                let packet = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(packet.ty(), Type::Confirmable);
                if initial_num == 1 {
                    assert_eq!(packet.code(), Code::CONTENT);
                    assert_eq!(packet.block2(), Some(BlockValue::new(1, false, 0)));
                    assert_eq!(packet.payload(), &BODY[16..]);
                } else {
                    assert_eq!(packet.code(), Code::BAD_REQUEST);
                    assert!(packet.block2().is_none());
                }
                assert!(matches!(
                    server.complete(handle, reply(), 2),
                    Err(coaptic::app::Error::DeferredUnknown)
                ));
                let snapshot = body(&mut server).expect("completed reply owns its snapshot");
                server.transport_mut().incoming =
                    Some(control(packet.message_id(), Type::Acknowledgement));
                server.poll(2).unwrap();

                for (mid, num) in [(21, 3), (22, 0)] {
                    let request = follow(
                        &mut peer,
                        mid,
                        BlockValue::new(num, false, 0).unwrap(),
                        "obs",
                    );
                    server.transport_mut().incoming = Some(request);
                    server
                        .poll_with(u64::from(mid - 18), |_, _| panic!("follow-up redispatched"))
                        .unwrap();
                    let wire = server.transport_mut().take().unwrap();
                    let frame = peer.open(wire);
                    let packet = decode(&frame.bytes[..frame.len]).unwrap();
                    if num == 0 {
                        assert_eq!(packet.code(), Code::CONTENT);
                        assert_eq!(packet.block2(), Some(BlockValue::new(0, true, 0)));
                        assert_eq!(packet.payload(), &BODY[..16]);
                    } else {
                        assert_eq!(packet.code(), Code::BAD_REQUEST);
                        assert!(packet.block2().is_none());
                        server.transport_mut().incoming = Some(request);
                        server
                            .poll_with(3, |_, _| panic!("duplicate range miss redispatched"))
                            .unwrap();
                        let replay = server.transport_mut().take().unwrap();
                        assert_eq!(&replay.bytes[..replay.len], &wire.bytes[..wire.len]);
                    }
                    assert_eq!(body(&mut server), Some(snapshot));
                }
                if expire {
                    server.poll(LIFETIME).unwrap();
                } else {
                    server.transport_mut().incoming = Some(follow(
                        &mut peer,
                        23,
                        BlockValue::new(1, false, 0).unwrap(),
                        "obs",
                    ));
                    server
                        .poll_with(5, |_, _| panic!("final follow-up redispatched"))
                        .unwrap();
                    let frame = peer.open(server.transport_mut().take().unwrap());
                    let packet = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(packet.code(), Code::CONTENT);
                    assert_eq!(packet.block2(), Some(BlockValue::new(1, false, 0)));
                    assert_eq!(packet.payload(), &BODY[16..]);
                }
                assert!(body(&mut server).is_none());
                assert!(server.transport_mut().take().is_none());
            }
        }
    }
}

#[test]
fn deferred_error_only_no_response_keeps_observe_and_suppresses_terminal() {
    for protected in [false, cfg!(feature = "oscore")] {
        for initial_error in [false, true] {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let observe = coaptic::message::encode_uint(0);
            let mask = coaptic::message::NoResponse::new(24).encode();
            let options = [
                Opt::observe(&observe),
                Opt::uri_path("obs"),
                Opt::no_response(&mask),
            ];
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::Confirmable, Code::GET, MessageId::new(1))
                        .with_token(Token::new(b"owner").unwrap())
                        .with_options(&options),
                ),
            );
            let mut handle = None;
            s.poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
            assert!(s.transport_mut().take().is_some());
            let h = handle.expect("deferred Observe registration");
            if initial_error {
                s.complete(h, Response::new(Code::INTERNAL_SERVER_ERROR), 1)
                    .unwrap();
                assert!(s.transport_mut().take().is_none());
            } else {
                s.complete(h, response(b"initial"), 1).unwrap();
                let mid = content(&mut s, &p, b"initial", 0, Type::Confirmable);
                s.transport_mut().incoming = Some(control(mid, Type::Acknowledgement));
                s.poll(2).unwrap();
                assert_eq!(
                    s.notify_confirmable(3, &["obs"], Response::new(Code::INTERNAL_SERVER_ERROR))
                        .unwrap(),
                    0
                );
                assert!(s.transport_mut().take().is_none());
            }
            assert!(s.engine().lookup_observe(key()).is_none());
            assert_eq!(s.engine_mut().tx_occupied(), 0);
        }
    }
}

#[path = "support/q_observe_con.rs"]
mod q_observe_con;

#[test]
fn initial_valid_observe_retains_classic_and_q_notification_preferences() {
    for protected in [false, cfg!(feature = "oscore")] {
        for deferred in [false, true] {
            for q_mode in [false, true] {
                let mut s = fixed();
                let mut p = Peer::new(&mut s, protected);
                let selected = BlockValue::new(1, false, 1).unwrap().encode();
                let options = [
                    Opt::etag(b"v1"),
                    Opt::observe_register(),
                    Opt::uri_path("obs"),
                    if q_mode {
                        Opt::q_block2(&selected)
                    } else {
                        Opt::block2(&selected)
                    },
                ];
                s.transport_mut().incoming = Some(
                    p.encode(
                        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(450))
                            .with_token(key().token())
                            .with_options(&options),
                    ),
                );
                let valid = || Response::new(Code::VALID).etag(b"v1");
                let mut handle = None;
                s.poll_with(0, |_, candidate| {
                    if deferred {
                        handle = candidate;
                        Response::deferred()
                    } else {
                        valid()
                    }
                })
                .unwrap();
                if deferred {
                    s.complete(handle.unwrap(), valid(), 1).unwrap();
                }
                let frame = p.open(s.transport_mut().take().expect("Valid notification"));
                let message = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(message.code(), Code::VALID);
                assert!(message.observe().is_some());
                assert!(message.payload().is_empty());
                assert!(message.block2().is_none());
                assert!(message.q_block2().next().is_none());
                if message.ty() == Type::Confirmable {
                    s.transport_mut().incoming =
                        Some(control(message.message_id(), Type::Acknowledgement));
                    s.poll(2).unwrap();
                }
                s.notify(5000, &["obs"], large()).unwrap();
                let frame = p.open(s.transport_mut().take().expect("changed representation"));
                let message = decode(&frame.bytes[..frame.len]).unwrap();
                let block = if q_mode {
                    message.q_block2().next().unwrap().unwrap()
                } else {
                    message.block2().unwrap().unwrap()
                };
                assert_eq!((block.num(), block.szx()), (0, 1));
                assert_eq!(message.code(), Code::CONTENT);
                assert!(message.observe().is_some());
            }
        }
    }
}

#[test]
fn valid_without_format_preserves_known_absence_and_accept_constraints() {
    for protected in [false, cfg!(feature = "oscore")] {
        for case in 0..4 {
            let mut s = fixed();
            let mut p = Peer::new(&mut s, protected);
            let accept = ContentFormat::TEXT_PLAIN.encode();
            let options = [
                Opt::etag(b"v1"),
                Opt::observe_register(),
                Opt::uri_path("obs"),
                Opt::accept(&accept),
            ];
            s.transport_mut().incoming = Some(
                p.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(460))
                        .with_token(key().token())
                        .with_options(&options[..if case == 3 { 4 } else { 3 }]),
                ),
            );
            s.poll_with(0, |_, _| match case {
                1 => response(b"initial"),
                2 => Response::content(b"untyped"),
                _ => Response::new(Code::VALID).etag(b"v1"),
            })
            .unwrap();
            assert!(s.transport_mut().take().is_some());
            s.notify(5000, &["obs"], Response::new(Code::VALID).etag(b"v1"))
                .unwrap();
            let frame = p.open(s.transport_mut().take().unwrap());
            assert_eq!(
                decode(&frame.bytes[..frame.len]).unwrap().code(),
                Code::VALID
            );

            if case == 0 {
                s.notify(10000, &["obs"], response(b"first Content"))
                    .unwrap();
                let frame = p.open(s.transport_mut().take().unwrap());
                assert_eq!(
                    decode(&frame.bytes[..frame.len]).unwrap().code(),
                    Code::CONTENT
                );
            }
            let format = if case == 2 {
                ContentFormat::TEXT_PLAIN
            } else {
                ContentFormat::CBOR
            };
            s.notify(15000, &["obs"], response(b"changed").content_format(format))
                .unwrap();
            let frame = p.open(s.transport_mut().take().unwrap());
            let message = decode(&frame.bytes[..frame.len]).unwrap();
            assert_eq!(message.code(), Code::NOT_ACCEPTABLE);
            assert!(message.observe().is_none());
            assert!(s.engine().lookup_observe(key()).is_none());
        }
    }
}

#[test]
fn first_content_format_binds_on_ambiguous_send_but_not_admission_refusal() {
    for ambiguous in [false, true] {
        let mut s = fixed();
        let mut p = Peer::new(&mut s, false);
        s.transport_mut().incoming = Some(request(&mut p, 470, Type::NonConfirmable, 0));
        s.poll_with(0, |_, _| Response::new(Code::VALID).etag(b"v1"))
            .unwrap();
        assert!(s.transport_mut().take().is_some());
        let mut held = Vec::new();
        if ambiguous {
            s.transport_mut().fail_send = true;
        } else {
            while let Some(id) = s.engine_mut().acquire_tx() {
                held.push(id);
            }
        }
        assert!(s.notify(5000, &["obs"], response(b"first")).is_err());
        if ambiguous {
            assert!(s.transport_mut().take().is_some());
            s.transport_mut().fail_send = false;
        } else {
            assert!(s.transport_mut().take().is_none());
            for id in held {
                s.engine_mut().release_tx(id).unwrap();
            }
        }
        s.notify(
            10000,
            &["obs"],
            response(b"next").content_format(ContentFormat::CBOR),
        )
        .unwrap();
        let frame = s.transport_mut().take().unwrap();
        assert_eq!(
            decode(&frame.bytes[..frame.len]).unwrap().code(),
            if ambiguous {
                Code::NOT_ACCEPTABLE
            } else {
                Code::CONTENT
            }
        );
    }
}
