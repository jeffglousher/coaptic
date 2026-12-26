//! Deferred bounded Q-Block2 selector lists retain complete snapshots.
use coaptic::app::AppStorage;
use coaptic::message::ContentFormat;
use coaptic::message::decode;
use coaptic::message::{BlockValue, Message, MessageId, Opt, Token, Type, encode};
use coaptic::resources::Resources;
use coaptic::storage::DatagramIo;
use coaptic::{App, Code, Endpoint, Response};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
    static FAIL_RANDOM: Cell<bool> = const { Cell::new(false) };
}
fn random_for_refusal(bytes: &mut [u8]) -> bool {
    bytes.fill(0x42);
    !FAIL_RANDOM.with(Cell::get)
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
        rx_datagram: (4, 1472), tx_datagram: (4, 1472),
        rx_body: (2, 12288), tx_body: (2, 12288),
        dedup: 16, observe: 1,
    }
}
const PEER: Endpoint = Endpoint::v4([192, 0, 2, 2], 5683);
const BODY: [u8; 11264] = {
    let mut bytes = [0; 11264];
    let mut index = 0;
    while index < bytes.len() {
        bytes[index] = (index * 31 + index / 512) as u8;
        index += 1;
    }
    bytes
};
#[derive(Clone, Copy)]
struct Frame {
    bytes: [u8; 1472],
    len: usize,
    peer: Endpoint,
}
impl Default for Frame {
    fn default() -> Self {
        Self {
            bytes: [0; 1472],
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
    fail_at: Option<usize>,
    sends: usize,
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
        self.sends += 1;
        if self.fail_at == Some(self.sends) {
            return Err("injected send failure");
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

type Server<S = coaptic::storage::Memory<Buffers, coaptic::storage::WithBodies<Buffers>>> =
    App<Buffers, Io, 1, true, S, 2>;
fn fixed() -> Server {
    App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .deferred_lifetime(40)
    .bind(Io::default())
    .unwrap()
}

struct Peer {
    #[cfg(feature = "oscore")]
    context: Option<coaptic::oscore::SecurityContext>,
}
impl Peer {
    fn new<S: AppStorage<Token = coaptic::message::Token>>(
        server: &mut Server<S>,
        protected: bool,
    ) -> Self {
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
            }
        }
        #[cfg(not(feature = "oscore"))]
        {
            let _ = server;
            assert!(!protected);
            Self {}
        }
    }
    fn request(&mut self, mid: u16, num: u32, more: bool, szx: u8) -> Frame {
        self.custom(
            mid,
            Code::GET,
            "snapshot",
            &[BlockValue::new(num, more, szx).unwrap()],
            false,
            None,
            b"",
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn custom(
        &mut self,
        mid: u16,
        code: Code,
        path: &str,
        blocks: &[BlockValue],
        observe: bool,
        etag: Option<&[u8]>,
        body: &[u8],
    ) -> Frame {
        let mut options = coaptic::message::OptionsBuilder::<16>::new();
        if let Some(tag) = etag {
            options.push(Opt::etag(tag)).unwrap();
        }
        if observe {
            options
                .push(Opt::new(coaptic::message::OptionNumber::OBSERVE, &[]))
                .unwrap();
        }
        options.push(Opt::uri_path(path)).unwrap();
        let cf = ContentFormat::CBOR.encode();
        if code == Code::FETCH {
            options.push(Opt::content_format(&cf)).unwrap();
        }
        let values: [_; 11] = core::array::from_fn(|index| {
            blocks
                .get(index)
                .copied()
                .unwrap_or(BlockValue::new(0, false, 6).unwrap())
                .encode()
        });
        for value in &values[..blocks.len()] {
            options.push(Opt::q_block2(value)).unwrap();
        }
        let message = Message::new(Type::Confirmable, code, MessageId::new(mid))
            .with_token(Token::new(b"owner").unwrap())
            .with_options(options.as_slice())
            .with_payload(body);
        self.encode(&message)
    }
    fn encode(&mut self, message: &Message<'_>) -> Frame {
        let mut frame = Frame::default();
        #[cfg(feature = "oscore")]
        if let Some(context) = self.context.as_mut() {
            frame.len = context.protect_request(message, &mut frame.bytes).unwrap();
            return frame;
        }
        frame.len = encode(message, &mut frame.bytes).unwrap();
        frame
    }
    fn invalid_fetch(&mut self, mid: u16, tags: &[&[u8]], q: &[u8]) -> Frame {
        let mut options = coaptic::message::OptionsBuilder::<16>::new();
        for tag in tags {
            options.push(Opt::etag(tag)).unwrap();
        }
        options.push(Opt::uri_path("snapshot")).unwrap();
        let format = ContentFormat::CBOR.encode();
        options.push(Opt::content_format(&format)).unwrap();
        options
            .push(Opt::new(coaptic::message::OptionNumber::Q_BLOCK2, q))
            .unwrap();
        self.encode(
            &Message::new(Type::Confirmable, Code::FETCH, MessageId::new(mid))
                .with_token(Token::new(b"owner").unwrap())
                .with_options(options.as_slice())
                .with_payload(b"query"),
        )
    }
    fn open(&self, frame: Frame) -> Frame {
        #[cfg(feature = "oscore")]
        if let Some(context) = self.context.as_ref() {
            let protected = decode(&frame.bytes[..frame.len]).unwrap();
            assert!(protected.oscore().is_some());
            let mut opened = Frame::default();
            let request = context.lookup(protected.token()).unwrap();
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
fn packets<S: AppStorage<Token = coaptic::message::Token>>(
    server: &mut Server<S>,
    peer: &Peer,
    start: u32,
    end: u32,
    szx: u8,
) {
    for num in start..end {
        let frame = peer.open(server.transport_mut().take().expect("selected payload"));
        let p = decode(&frame.bytes[..frame.len]).unwrap();
        let q = p.q_block2().next().unwrap().unwrap();
        assert_eq!(p.ty(), Type::NonConfirmable);
        assert_eq!(p.code(), Code::CONTENT);
        assert_eq!(q.num(), num);
        assert_eq!(q.szx(), szx);
        let size = 1usize << (szx + 4);
        let offset = num as usize * size;
        let stop = (offset + size).min(BODY.len());
        assert_eq!(p.payload(), &BODY[offset..stop]);
        assert_eq!(q.more(), stop < BODY.len());
        assert_eq!(p.etag().next(), Some(&b"snapshot"[..]));
        assert_eq!(p.content_format(), Some(Ok(ContentFormat::OCTET_STREAM)));
        assert_eq!(p.size2(), Some(Ok(BODY.len() as u32)));
    }
    assert!(server.transport_mut().take().is_none());
}
fn ack<S: AppStorage<Token = coaptic::message::Token>>(server: &mut Server<S>, mid: u16) {
    let f = server.transport_mut().take().unwrap();
    let p = decode(&f.bytes[..f.len]).unwrap();
    assert_eq!(p.code(), Code::EMPTY);
    assert_eq!(p.ty(), Type::Acknowledgement);
    assert_eq!(p.message_id(), MessageId::new(mid));
}
fn campaign<S: AppStorage<Token = coaptic::message::Token>>(
    mut server: Server<S>,
    protected: bool,
) {
    let mut peer = Peer::new(&mut server, protected);
    without_allocating(|| {
        server.transport_mut().incoming = Some(peer.request(1, 0, true, 6));
        let mut handle = None;
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        assert!(
            handle.is_some(),
            "single Q selection must admit deferred work"
        );
        ack(&mut server, 1);
        let mut bytes = BODY;
        server
            .complete(
                handle.unwrap(),
                Response::new(Code::CONTENT)
                    .payload_borrowed(&bytes)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                1,
            )
            .unwrap();
        bytes.fill(0x33);
        packets(&mut server, &peer, 0, 10, 6);
        for (mid, num, more, szx, end) in [
            (2, 10, true, 6, 11),
            (3, 4, false, 6, 5),
            (4, 7, true, 6, 10),
            (5, 20, true, 5, 22),
        ] {
            server.transport_mut().incoming = Some(peer.request(mid, num, more, szx));
            server
                .poll_with(mid as u64 + 1, |_, _| {
                    panic!("snapshot followup cannot redispatch")
                })
                .unwrap();
            ack(&mut server, mid);
            packets(&mut server, &peer, num, end, szx);
        }
    });
}
#[test]
fn plain_q_large_selection_keeps_original_token_download() {
    static FULL: [u8; 12288] = [0xab; 12288];
    for (queries, width, bytes) in [
        (25, 1, BODY.as_slice()),
        (3, 200, BODY.as_slice()),
        (2, 242, BODY.as_slice()),
        (2, 242, FULL.as_slice()),
    ] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        let owner = Token::new(b"original").unwrap();
        let field = "q".repeat(width);
        let mut calls = 0;
        for (mid, start, count) in [(1u16, 0, 10), (2, 10, bytes.len() as u32 / 1024 - 10)] {
            let q = BlockValue::from_size(start, true, 1024).unwrap().encode();
            let mut opts = coaptic::message::OptionsBuilder::<32>::new();
            opts.push(Opt::uri_path("object")).unwrap();
            for _ in 0..queries {
                opts.push(Opt::uri_query(&field)).unwrap();
            }
            opts.push(Opt::q_block2(&q)).unwrap();
            let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(owner)
                .with_options(opts.as_slice());
            server.transport_mut().incoming = Some(peer.encode(&request));
            without_allocating(|| {
                server
                    .poll_with(u64::from(mid), |_, _| {
                        calls += 1;
                        Response::new(Code::CONTENT)
                            .payload_borrowed(bytes)
                            .etag(b"v1")
                            .location_path("retained")
                    })
                    .unwrap();
            });
            for num in start..start + count {
                let frame = server
                    .transport_mut()
                    .take()
                    .expect("original token response");
                let msg = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(msg.token(), owner);
                assert_eq!(msg.location_path().next(), Some(Ok("retained")));
                assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
                let offset = num as usize * 1024;
                assert_eq!(msg.payload(), &bytes[offset..offset + 1024]);
            }
            assert!(server.transport_mut().take().is_none());
        }
        if bytes.len() == FULL.len() {
            assert_eq!(calls, 1, "the location fits alongside the selection");
        }
    }
}

#[test]
fn plain_q_long_selections_keep_distinct_replies_in_occupied_slots() {
    check_plain_q_selection(2, 242);
    check_plain_q_selection(2, 245);
}

#[test]
fn plain_q_many_options_keep_distinct_replies() {
    check_plain_q_selection(14, 1);
    check_plain_q_selection(24, 1);
    check_plain_q_selection(25, 1);
}

#[test]
#[cfg(feature = "oscore")]
fn protected_q_option_capacity_refuses_before_dispatch_then_recovers() {
    let mut server = fixed();
    let mut peer = Peer::new(&mut server, true);
    without_allocating(|| {
        for (mid, count) in [(1u16, 15usize), (2, 24), (3, 25), (4, 14)] {
            let token = Token::new(&mid.to_be_bytes()).unwrap();
            let q = BlockValue::from_size(0, true, 64).unwrap().encode();
            let mut opts = coaptic::message::OptionsBuilder::<32>::new();
            opts.push(Opt::uri_path("object")).unwrap();
            for _ in 0..count {
                opts.push(Opt::uri_query("q")).unwrap();
            }
            opts.push(Opt::q_block2(&q)).unwrap();
            let message = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(token)
                .with_options(opts.as_slice());
            server.transport_mut().incoming = Some(peer.encode(&message));
            let mut calls = 0;
            server
                .poll_with(u64::from(mid), |_, _| {
                    calls += 1;
                    Response::content(b"ok")
                })
                .unwrap();
            if count + 2 > 16 {
                assert_eq!(calls, 0);
                assert!(server.transport_mut().take().is_none());
            } else {
                assert_eq!(calls, 1);
                let frame = peer.open(server.transport_mut().take().unwrap());
                let reply = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(reply.token(), token);
                assert_eq!(reply.payload(), b"ok");
            }
            peer.context.as_mut().unwrap().take(token).unwrap();
        }
    });
}

#[test]
fn plain_q_large_keys_keep_distinct_replies() {
    check_plain_q_selection(3, 200);
}

fn check_plain_q_selection(count: usize, width: usize) {
    // The fixed OSCORE profile admits 16 options including path and Q-Block2.
    for protected in [false, true] {
        if protected && (!cfg!(feature = "oscore") || count + 2 > 16) {
            continue;
        }
        long_q_selections(fixed(), protected, count, width);
        #[cfg(feature = "alloc")]
        {
            let resources = Resources::<Buffers>::new()
                .routes::<1>()
                .block_wise::<true>()
                .deferred::<2>();
            let server = App::with_resources(resources.allocated(usize::MAX))
                .allow_unprotected()
                .deterministic_for_tests()
                .bind(Io::default())
                .unwrap();
            long_q_selections(server, protected, count, width);
        }
    }
}

fn long_q_selections<S: AppStorage<Token = Token>>(
    mut server: Server<S>,
    protected: bool,
    count: usize,
    width: usize,
) {
    let mut peer = Peer::new(&mut server, protected);
    let prefix = "q".repeat(width);
    let fields = [prefix.clone(), format!("{}r", &prefix[..width - 1])];
    let owners = [
        Token::new(b"stream-A").unwrap(),
        Token::new(b"stream-B").unwrap(),
    ];
    let mut calls = 0;
    without_allocating(|| {
        // Fill both slots, repair one block, then reverse the order twice.
        for (mid, stream, start, more) in [
            (1u16, 0, 0, true),
            (2, 1, 0, true),
            (3, 1, 10, true),
            (4, 0, 4, false),
            (5, 0, 10, true),
            (6, 0, 20, true),
            (7, 1, 20, true),
        ] {
            let owner = owners[stream];
            let token = if start == 0 {
                owner
            } else {
                Token::new(&mid.to_be_bytes()).unwrap()
            };
            let block = BlockValue::from_size(start, more, 64).unwrap().encode();
            let mut options = coaptic::message::OptionsBuilder::<32>::new();
            options.push(Opt::uri_path("object")).unwrap();
            for _ in 1..count {
                options.push(Opt::uri_query(&prefix)).unwrap();
            }
            options.push(Opt::uri_query(&fields[stream])).unwrap();
            options.push(Opt::q_block2(&block)).unwrap();
            let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(token)
                .with_options(options.as_slice());
            server.transport_mut().incoming = Some(peer.encode(&request));
            let bytes = &BODY[stream..stream + 1344];
            let name = ["first", "second"][stream];
            let outcome = server.poll_with(u64::from(mid), |_, _| {
                calls += 1;
                let reply = if stream == 0 {
                    Response::content(bytes)
                } else {
                    Response::new(Code::CONTENT).payload_borrowed(bytes)
                };
                reply
                    .etag(name.as_bytes())
                    .location_path("source")
                    .location_path(name)
                    .location_query("a=1")
                    .location_query(name)
                    .echo(coaptic::message::Echo::new(b"challenge").unwrap())
            });
            assert!(outcome.is_ok(), "MID {mid}, calls {calls}, {outcome:?}");
            assert!(calls <= 2, "continuation re-entered the handler");
            let count = if more { (21 - start).min(10) } else { 1 };
            for num in start..start + count {
                let frame = peer.open(server.transport_mut().take().unwrap_or_else(|| {
                    panic!("missing block {num}, mid={mid}, protected={protected}, calls={calls}")
                }));
                let msg = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(msg.token(), if more { owner } else { token });
                assert!(msg.location_path().eq([Ok("source"), Ok(name)]));
                assert!(msg.location_query().eq([Ok("a=1"), Ok(name)]));
                assert_eq!(msg.echo(), Some(b"challenge".as_slice()));
                assert_eq!(msg.etag().next(), Some(name.as_bytes()));
                assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
                assert_eq!(msg.size2(), Some(Ok(1344)));
                let offset = num as usize * 64;
                assert_eq!(msg.payload(), &bytes[offset..offset + 64]);
            }
            #[cfg(feature = "oscore")]
            if token != owner
                && let Some(context) = &mut peer.context
            {
                // Retire only the completed request, keeping both stream owners.
                context.take(token).unwrap();
            }
            assert!(server.transport_mut().take().is_none());
        }
        assert_eq!(calls, 2);
    });
}

#[test]
fn plain_q_full_snapshot_survives_a_changed_handler() {
    static ORIGINAL: [u8; 12288] = [0x2b; 12288];
    let query = "q".repeat(242);
    for borrowed in [false, true] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        let owner = Token::new(b"original").unwrap();
        let mut calls = 0;
        without_allocating(|| {
            for (mid, start, count) in [(1u16, 0, 10), (2, 10, 2)] {
                let block = BlockValue::from_size(start, true, 1024).unwrap().encode();
                let options = [
                    Opt::uri_path("object"),
                    Opt::uri_query(&query),
                    Opt::uri_query(&query),
                    Opt::q_block2(&block),
                ];
                let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(owner)
                    .with_options(&options);
                server.transport_mut().incoming = Some(peer.encode(&request));
                server
                    .poll_with(u64::from(mid), |_, _| {
                        calls += 1;
                        if mid != 1 {
                            return Response::content(&BODY).etag(b"new");
                        }
                        let response = if borrowed {
                            Response::new(Code::CONTENT).payload_borrowed(&ORIGINAL)
                        } else {
                            Response::content(&ORIGINAL)
                        };
                        response
                            .etag(b"original")
                            .content_format(ContentFormat::OCTET_STREAM)
                            .max_age(75)
                            .location_path("parts")
                            .location_path("early")
                    })
                    .unwrap();
                for num in start..start + count {
                    let frame = server.transport_mut().take().unwrap();
                    let message = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(message.token(), owner);
                    assert!(message.location_path().eq([Ok("parts"), Ok("early")]));
                    assert_eq!(message.etag().next(), Some(b"original".as_slice()));
                    assert_eq!(
                        message.content_format(),
                        Some(Ok(ContentFormat::OCTET_STREAM))
                    );
                    assert_eq!(message.max_age(), Some(Ok(75)));
                    assert_eq!(message.q_block2().next().unwrap().unwrap().num(), num);
                    assert_eq!(message.payload(), &ORIGINAL[..1024]);
                }
                assert!(server.transport_mut().take().is_none());
            }
            assert_eq!(calls, 1);
        });
    }
}

#[test]
fn tagged_write_unstored_key_refuses_repairs_without_hiding_another_result() {
    static FULL: [u8; 12288] = [0x67; 12288];
    let field = "x".repeat(255);
    for borrowed in [false, true] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        let mut calls = 0;
        without_allocating(|| {
            // The first result leaves no spare bytes for its selection.
            // The other result has the same query but a different tag.
            for (mid, tag, write, expected) in [
                (1u16, b"a", true, Code::CHANGED),
                (2, b"a", false, Code::SERVICE_UNAVAILABLE),
                (3, b"b", true, Code::CHANGED),
                (4, b"b", false, Code::CHANGED),
                (5, b"a", false, Code::SERVICE_UNAVAILABLE),
            ] {
                let token = Token::new(&mid.to_be_bytes()).unwrap();
                let block = BlockValue::from_size(0, false, 1024).unwrap().encode();
                let options = [
                    Opt::uri_path("object"),
                    Opt::uri_query(&field),
                    Opt::uri_query(&field),
                    Opt::q_block2(&block),
                    Opt::request_tag(tag),
                ];
                let msg = Message::new(Type::NonConfirmable, Code::POST, MessageId::new(mid))
                    .with_token(token)
                    .with_options(&options)
                    .with_payload(if write { b"apply" } else { b"" });
                server.transport_mut().incoming = Some(peer.encode(&msg));
                let body = if tag == b"a" { &FULL[..] } else { &BODY[..] };
                server
                    .poll_with(u64::from(mid), |_, _| {
                        calls += 1;
                        let response = Response::new(Code::CHANGED).etag(tag);
                        if borrowed {
                            response.payload_borrowed(body)
                        } else {
                            response.with_static(body)
                        }
                    })
                    .unwrap();
                assert_eq!(calls, if mid < 3 { 1 } else { 2 }, "write count at {mid}");
                let frame = server.transport_mut().take().unwrap();
                let reply = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(reply.code(), expected);
                assert_eq!(reply.token(), token);
                if expected == Code::CHANGED {
                    assert_eq!(reply.payload(), &body[..1024]);
                    assert_eq!(reply.etag().next(), Some(&tag[..]));
                } else {
                    assert!(reply.q_block2().next().is_none());
                }
                assert!(server.transport_mut().take().is_none());
            }
        });
    }
}

#[test]
fn plain_q_unstored_key_does_not_hide_a_distinct_complete_owner() {
    static FULL: [u8; 12288] = [0x67; 12288];
    let common = "q".repeat(255);
    let distinct = format!("{}r", &common[1..]);
    let a = Token::new(b"full").unwrap();
    let b = Token::new(b"stored").unwrap();
    for reverse in [false, true] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, false);
        let (first, second) = if reverse { (b, a) } else { (a, b) };
        let mut calls = 0;
        without_allocating(|| {
            for (mid, owner, num, more, fresh) in [
                (1u16, first, 0, true, false),
                (2, second, 0, true, false),
                (3, b, 3, false, true),
                (4, a, 10, true, true),
                (5, b, 10, true, true),
                (6, a, 10, true, false),
            ] {
                let token = if fresh {
                    Token::new(&mid.to_be_bytes()).unwrap()
                } else {
                    owner
                };
                let block = BlockValue::from_size(num, more, 1024).unwrap().encode();
                let options = [
                    Opt::uri_path("object"),
                    Opt::uri_query(&common),
                    Opt::uri_query(if owner == a { &common } else { &distinct }),
                    Opt::q_block2(&block),
                ];
                let msg = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(token)
                    .with_options(&options);
                server.transport_mut().incoming = Some(peer.encode(&msg));
                let body = if owner == a { &FULL[..] } else { &BODY[..] };
                server
                    .poll_with(u64::from(mid), |_, _| {
                        calls += 1;
                        Response::content(body).etag(owner.as_bytes())
                    })
                    .unwrap();
                let count = if num == 0 {
                    10
                } else if mid == 6 {
                    2
                } else {
                    1
                };
                for index in num..num + count {
                    let frame = server.transport_mut().take().unwrap();
                    let reply = decode(&frame.bytes[..frame.len]).unwrap();
                    if mid == 4 {
                        assert_eq!(reply.code(), Code::SERVICE_UNAVAILABLE);
                        assert_eq!(reply.token(), token);
                        assert!(reply.q_block2().next().is_none());
                        continue;
                    }
                    assert_eq!(reply.code(), Code::CONTENT, "mid={mid}, reverse={reverse}");
                    assert_eq!(reply.token(), if more { owner } else { token });
                    assert_eq!(reply.etag().next(), Some(owner.as_bytes()));
                    assert_eq!(reply.q_block2().next().unwrap().unwrap().num(), index);
                    let start = index as usize * 1024;
                    assert_eq!(reply.payload(), &body[start..start + 1024]);
                }
                assert!(server.transport_mut().take().is_none());
            }
            assert_eq!(calls, 3, "only the unkeyed original needs redispatch");
        });
    }
}

#[test]
fn plain_q_original_token_rejects_a_changed_selection_before_redispatch() {
    original_token_selection(false);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q_original_token_rejects_a_changed_selection_before_redispatch() {
    original_token_selection(true);
}

fn original_token_selection(protected: bool) {
    static FULL: [u8; 12288] = [0x37; 12288];
    // First only the extra response options fail to fit, then the key itself.
    for width in [242, 255] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let owner = Token::new(b"origin").unwrap();
        let field = "x".repeat(width);
        let different = format!("{}y", &field[1..]);
        let mut calls = 0;
        without_allocating(|| {
            for (mid, num, count) in [(1u16, 0, 10), (2, 10, 1), (3, 0, 1), (4, 10, 2)] {
                let wrong = matches!(mid, 2 | 3);
                let q = BlockValue::from_size(num, true, 1024).unwrap().encode();
                let opts = [
                    Opt::uri_path("object"),
                    Opt::uri_query(&field),
                    Opt::uri_query(if wrong { &different } else { &field }),
                    Opt::q_block2(&q),
                ];
                let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(owner)
                    .with_options(&opts);
                server.transport_mut().incoming = Some(peer.encode(&request));
                server
                    .poll_with(u64::from(mid), |_, _| {
                        calls += 1;
                        Response::content(&FULL)
                            .etag(b"same")
                            .location_path("retained-location")
                    })
                    .unwrap();
                for index in num..num + count {
                    let frame = peer.open(server.transport_mut().take().unwrap());
                    let reply = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(reply.token(), owner);
                    if wrong {
                        assert_eq!(reply.code(), Code::BAD_REQUEST, "mid={mid}, width={width}");
                        assert!(reply.q_block2().next().is_none());
                        assert!(reply.payload().is_empty());
                    } else {
                        assert_eq!(reply.q_block2().next().unwrap().unwrap().num(), index);
                        assert_eq!(reply.payload(), &FULL[..1024]);
                    }
                }
                assert!(server.transport_mut().take().is_none());
            }
            assert_eq!(calls, 2);
        });
    }
}

#[test]
fn plain_q_unavailable_snapshot_refuses_changed_restart() {
    check_unavailable_reply(false, 0, Code::SERVICE_UNAVAILABLE);
}

#[test]
fn plain_q_unavailable_snapshot_preserves_separate_error() {
    check_unavailable_reply(false, 10, Code::NOT_FOUND);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q_unavailable_snapshot_preserves_errors_and_recovery() {
    check_unavailable_reply(true, 0, Code::SERVICE_UNAVAILABLE);
    check_unavailable_reply(true, 10, Code::SERVICE_UNAVAILABLE);
    check_unavailable_reply(true, 10, Code::NOT_FOUND);
}

fn check_unavailable_reply(protected: bool, num: u32, expected: Code) {
    static FULL: [u8; 12288] = [0x37; 12288];
    let mut server = fixed();
    let mut peer = Peer::new(&mut server, protected);
    let owner = Token::new(b"stream").unwrap();
    let field = "x".repeat(242);
    without_allocating(|| {
        for (mid, start, count) in [(1u16, 0, 10), (2, num, 1), (3, 10, 2)] {
            let block = BlockValue::from_size(start, true, 1024).unwrap().encode();
            let options = [
                Opt::uri_path("object"),
                Opt::uri_query(&field),
                Opt::uri_query(&field),
                Opt::q_block2(&block),
            ];
            let msg = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(owner)
                .with_options(&options);
            server.transport_mut().incoming = Some(peer.encode(&msg));
            server
                .poll_with(u64::from(mid), |_, _| {
                    if mid != 2 {
                        Response::content(&FULL)
                            .etag(b"old")
                            .location_path("retained-location")
                    } else if expected == Code::NOT_FOUND {
                        Response::not_found().separate()
                    } else {
                        Response::content(&BODY).etag(b"new")
                    }
                })
                .unwrap();
            for index in start..start + count {
                let frame = peer.open(server.transport_mut().take().unwrap());
                let reply = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(reply.token(), owner);
                if mid == 2 {
                    assert_eq!(reply.code(), expected);
                    assert!(reply.q_block2().next().is_none());
                    assert!(reply.payload().is_empty());
                } else {
                    assert_eq!(reply.code(), Code::CONTENT);
                    assert_eq!(reply.etag().next(), Some(&b"old"[..]));
                    assert_eq!(reply.q_block2().next().unwrap().unwrap().num(), index);
                    assert_eq!(reply.payload(), &FULL[..1024]);
                }
            }
            assert!(server.transport_mut().take().is_none());
        }
    });
}

#[test]
fn plain_q_full_body_still_counts_when_selecting_an_owner() {
    for (reverse, width) in [
        (false, 242),
        (true, 242),
        (false, 246),
        (true, 246),
        (false, 255),
        (true, 255),
    ] {
        full_q_owner(fixed(), reverse, width, false);
        #[cfg(feature = "alloc")]
        {
            use coaptic::storage::{AllocMemory, Capacities};
            let capacities = Capacities::from_profile::<Buffers>().with_block_wise::<Buffers>();
            let budget = AllocMemory::<Token>::required_heap_bytes_static_tx(capacities).unwrap();
            let memory = AllocMemory::try_new_static_tx(capacities, budget).unwrap();
            let server = App::profile::<Buffers>()
                .routes::<1>()
                .block_wise::<true>()
                .deferred::<2>()
                .allow_unprotected()
                .deterministic_for_tests()
                .bind_storage(Io::default(), memory)
                .unwrap();
            full_q_owner(server, reverse, width, true);
        }
    }
}

fn full_q_owner<S: AppStorage<Token = Token>>(
    mut server: Server<S>,
    reverse: bool,
    width: usize,
    static_only: bool,
) {
    static FULL: [u8; 12288] = [0x7c; 12288];
    let mut peer = Peer::new(&mut server, false);
    let a = Token::new(b"stream-A").unwrap();
    let b = Token::new(b"b").unwrap();
    let c = Token::new(b"continue").unwrap();
    let field = "x".repeat(width);
    let (first, second) = if reverse { (b, a) } else { (a, b) };
    let mut calls = 0;
    without_allocating(|| {
        for (mid, token, num) in [
            (1u16, first, 0),
            (2, second, 0),
            (3, c, 10),
            (4, b, 10),
            (5, c, 10),
            (6, a, 10),
            (7, a, 10),
        ] {
            let q = BlockValue::from_size(num, true, 1024).unwrap().encode();
            let opts = [
                Opt::uri_path("object"),
                Opt::uri_query(&field),
                Opt::uri_query(&field),
                Opt::q_block2(&q),
            ];
            let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(token)
                .with_options(&opts);
            server.transport_mut().incoming = Some(peer.encode(&request));
            let bytes = if token == a {
                FULL.as_slice()
            } else {
                BODY.as_slice()
            };
            server
                .poll_with(u64::from(mid), |_, _| {
                    calls += 1;
                    if mid == 6 {
                        return Response::content(&BODY).etag(b"changed");
                    }
                    let reply = Response::content(bytes).etag(token.as_bytes());
                    if static_only && token == b {
                        reply
                    } else {
                        reply.location_path("retained-location")
                    }
                })
                .unwrap();
            let count = if num == 0 {
                10
            } else if token == a && mid != 6 {
                2
            } else {
                1
            };
            for index in num..num + count {
                let frame = server.transport_mut().take().expect("response");
                let msg = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(
                    msg.token(),
                    token,
                    "MID {mid}, width {width}, reverse {reverse}"
                );
                if token == c || mid == 6 {
                    // If the full key itself could not be kept, storage is
                    // unavailable and we cannot assert an exact collision.
                    let code = if mid == 3 && width != 255 {
                        Code::BAD_REQUEST
                    } else {
                        Code::SERVICE_UNAVAILABLE
                    };
                    assert_eq!(msg.code(), code);
                    assert!(msg.q_block2().next().is_none());
                    assert!(msg.payload().is_empty());
                } else {
                    let offset = index as usize * 1024;
                    assert_eq!(msg.payload(), &bytes[offset..offset + 1024]);
                    let location = (!static_only || token == a).then_some(Ok("retained-location"));
                    assert_eq!(msg.location_path().next(), location);
                    assert_eq!(msg.etag().next(), Some(token.as_bytes()));
                }
            }
            assert!(server.transport_mut().take().is_none());
        }
        assert_eq!(
            calls,
            if static_only && width == 255 { 5 } else { 4 },
            "only exact owners lacking a complete snapshot need redispatch"
        );
        let one = server.engine_mut().acquire_tx_body().unwrap();
        let two = server.engine_mut().acquire_tx_body().unwrap();
        server.engine_mut().release_tx_body(one).unwrap();
        server.engine_mut().release_tx_body(two).unwrap();
    });
}

#[test]
fn plain_q_continue_keeps_immediate_response_options() {
    plain_q_followups(false);
}

#[test]
fn deferred_plain_q_admission_depends_on_encoded_bytes() {
    deferred_plain_q_admission(false);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_q_deferred_admission_keeps_request_tag_in_the_key() {
    deferred_plain_q_admission(true);
}

fn deferred_plain_q_admission(protected: bool) {
    let mut server = fixed();
    let mut peer = Peer::new(&mut server, protected);
    let long = "q".repeat(246);
    // Leave room for the path and Q-Block2 in the protected option table.
    let short_fields = if protected { 14 } else { 25 };
    without_allocating(|| {
        for (mid, count, field) in [
            (1u16, 3, &long[..200]),
            (2, 2, long.as_str()),
            (3, short_fields, "x"),
        ] {
            let mut opts = coaptic::message::OptionsBuilder::<32>::new();
            let q = BlockValue::from_size(0, true, 1024).unwrap().encode();
            opts.push(Opt::uri_path("object")).unwrap();
            for _ in 0..count {
                opts.push(Opt::uri_query(field)).unwrap();
            }
            opts.push(Opt::q_block2(&q)).unwrap();
            if mid == 2 {
                // The query alone fits. Request-Tag takes the full key over the limit.
                opts.push(Opt::request_tag(b"download")).unwrap();
            }
            let token = Token::new(&mid.to_be_bytes()).unwrap();
            let msg = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                .with_token(token)
                .with_options(opts.as_slice());
            server.transport_mut().incoming = Some(peer.encode(&msg));
            let mut handle = None;
            server
                .poll_with(u64::from(mid), |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            if mid != 3 {
                assert!(handle.is_none(), "mid={mid}");
                let frame = peer.open(server.transport_mut().take().unwrap());
                let msg = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(msg.code(), Code::SERVICE_UNAVAILABLE);
                assert_eq!(msg.token(), token);
            } else {
                assert!(server.transport_mut().take().is_none());
                server
                    .complete(
                        handle.expect("short options fit the deferred key"),
                        Response::content(&BODY)
                            .etag(b"snapshot")
                            .content_format(ContentFormat::OCTET_STREAM),
                        4,
                    )
                    .unwrap();
                packets(&mut server, &peer, 0, 10, 6);
            }
        }
    });
}

#[test]
fn plain_q_continue_keeps_deferred_snapshot_and_owner() {
    plain_q_followups(true);
}

fn plain_q_followups(deferred: bool) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let owner = Token::new(b"original").unwrap();
        let reply = || {
            Response::content(&BODY)
                .etag(b"v1")
                .location_path("part")
                .location_query("version=1")
                .echo(coaptic::message::Echo::new(b"challenge").unwrap())
        };
        without_allocating(|| {
            for (mid, start, more, count) in
                [(1u16, 0, true, 10), (2, 4, false, 1), (3, 10, true, 1)]
            {
                let token = if mid == 1 {
                    owner
                } else {
                    Token::new(&mid.to_be_bytes()).unwrap()
                };
                let q = BlockValue::from_size(start, more, 1024).unwrap().encode();
                let opts = [Opt::uri_path("object"), Opt::q_block2(&q)];
                let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(token)
                    .with_options(&opts);
                server.transport_mut().incoming = Some(peer.encode(&request));
                let mut handle = None;
                server
                    .poll_with(u64::from(mid), |_, candidate| {
                        assert_eq!(mid, 1, "retained window must avoid handler re-entry");
                        if deferred {
                            handle = candidate;
                            Response::deferred()
                        } else {
                            reply()
                        }
                    })
                    .unwrap();
                if deferred && mid == 1 {
                    server.complete(handle.unwrap(), reply(), 1).unwrap();
                }
                for num in start..start + count {
                    let frame = peer.open(server.transport_mut().take().expect("response"));
                    let msg = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(msg.token(), if more { owner } else { token });
                    assert!(msg.observe().is_none());
                    assert_eq!(msg.echo(), Some(b"challenge".as_slice()));
                    assert_eq!(msg.location_path().next(), Some(Ok("part")));
                    assert_eq!(msg.location_query().next(), Some(Ok("version=1")));
                    assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
                    let offset = num as usize * 1024;
                    assert_eq!(msg.payload(), &BODY[offset..offset + 1024]);
                }
                assert!(server.transport_mut().take().is_none());
            }
        });
    }
}

#[test]
fn deferred_qblock2_single_selection_preserves_full_snapshot() {
    campaign(fixed(), false);
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_qblock2_protected_single_selection_preserves_full_snapshot() {
    campaign(fixed(), true);
}
#[cfg(feature = "alloc")]
#[test]
fn deferred_qblock2_allocated_exact_budget_preserves_full_snapshot() {
    let resources = || {
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>()
    };
    let bytes = resources()
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    for protected in [false, cfg!(feature = "oscore")] {
        let app = App::with_resources(resources().allocated(bytes))
            .allow_unprotected()
            .deterministic_for_tests()
            .bind(Io::default())
            .unwrap();
        campaign(app, protected);
    }
}

#[test]
fn deferred_qblock2_failed_partial_send_retains_snapshot_and_recovers() {
    partial_send(false);
}
#[test]
fn deferred_qblock2_initial_partial_send_preserves_snapshot_and_recovers() {
    partial_send(true);
}
fn partial_send(initial_repeated: bool) {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            server.transport_mut().incoming = Some(if initial_repeated {
                peer.custom(
                    1,
                    Code::GET,
                    "snapshot",
                    &[
                        BlockValue::new(0, false, 6).unwrap(),
                        BlockValue::new(1, true, 6).unwrap(),
                    ],
                    false,
                    None,
                    b"",
                )
            } else {
                peer.request(1, 0, true, 6)
            });
            let mut handle = None;
            server
                .poll_with(0, |_, h| {
                    handle = h;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            let handle = handle.unwrap();
            server.transport_mut().fail_at = Some(server.transport_mut().sends + 2);
            assert!(matches!(
                server.complete(
                    handle,
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1
                ),
                Err(coaptic::app::Error::Io(_))
            ));
            packets(&mut server, &peer, 0, 1, 6);
            for response in [
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::TEXT_PLAIN),
                Response::new(Code::CHANGED)
                    .payload_borrowed(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM)
                    .location_path("changed"),
            ] {
                assert!(matches!(
                    server.complete(handle, response, 2),
                    Err(coaptic::app::Error::Block(
                        coaptic::error::BlockTransferError::IdentityMismatch
                    ))
                ));
                assert!(server.transport_mut().take().is_none());
            }
            for response in [
                Response::new(Code::VALID).etag(b"snapshot"),
                Response::new(Code::PRECONDITION_FAILED)
                    .payload_borrowed(&BODY)
                    .etag(b"snapshot"),
            ] {
                assert!(matches!(
                    server.complete(handle, response, 2),
                    Err(coaptic::app::Error::Block(
                        coaptic::error::BlockTransferError::IdentityMismatch
                    ))
                ));
                assert!(server.transport_mut().take().is_none());
            }
            assert!(matches!(
                server.complete(handle, Response::content(&BODY).etag(b"changed"), 2),
                Err(coaptic::app::Error::Block(
                    coaptic::error::BlockTransferError::IdentityMismatch
                ))
            ));
            assert!(matches!(
                server.complete(
                    handle,
                    Response::content(&[0x33; 11264]).etag(b"snapshot"),
                    2
                ),
                Err(coaptic::app::Error::Block(
                    coaptic::error::BlockTransferError::IdentityMismatch
                ))
            ));
            assert!(server.transport_mut().take().is_none());
            server.transport_mut().fail_at = None;
            server
                .complete(
                    handle,
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    3,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 10, 6);
            server.transport_mut().incoming = Some(peer.request(2, 10, true, 6));
            server
                .poll_with(4, |_, _| panic!("no repeated effect"))
                .unwrap();
            ack(&mut server, 2);
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}
#[test]
fn deferred_qblock2_expiry_and_full_pool_refusal_recover() {
    capacity_expiry(false);
}
#[test]
fn deferred_qblock2_initial_capacity_expiry_and_recovery() {
    capacity_expiry(true);
}
fn capacity_expiry(initial_repeated: bool) {
    let mut server = fixed();
    let mut peer = Peer::new(&mut server, false);
    without_allocating(|| {
        server.transport_mut().incoming = Some(if initial_repeated {
            peer.custom(
                1,
                Code::GET,
                "snapshot",
                &[
                    BlockValue::new(4, false, 6).unwrap(),
                    BlockValue::new(5, false, 6).unwrap(),
                ],
                false,
                None,
                b"",
            )
        } else {
            peer.request(1, 4, false, 6)
        });
        let mut handle = None;
        server
            .poll_with(0, |_, h| {
                handle = h;
                Response::deferred()
            })
            .unwrap();
        ack(&mut server, 1);
        let handle = handle.unwrap();
        let a = server.engine_mut().acquire_tx_body().unwrap();
        let b = server.engine_mut().acquire_tx_body().unwrap();
        for now in 1..17 {
            assert!(matches!(
                server.complete(
                    handle,
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    now
                ),
                Err(coaptic::app::Error::Block(
                    coaptic::error::BlockTransferError::Saturated
                ))
            ));
            assert!(server.transport_mut().take().is_none());
        }
        server.engine_mut().release_tx_body(a).unwrap();
        server.engine_mut().release_tx_body(b).unwrap();
        assert!(matches!(
            server.complete(handle, Response::content(&BODY), 17),
            Err(coaptic::app::Error::Block(
                coaptic::error::BlockTransferError::MissingIdentity
            ))
        ));
        server
            .complete(
                handle,
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                18,
            )
            .unwrap();
        packets(
            &mut server,
            &peer,
            4,
            if initial_repeated { 6 } else { 5 },
            6,
        );
        server.poll(40).unwrap();
        assert!(matches!(
            server.complete(handle, Response::content(&BODY).etag(b"snapshot"), 41),
            Err(coaptic::app::Error::DeferredUnknown)
        ));
        let a = server.engine_mut().acquire_tx_body().unwrap();
        let b = server.engine_mut().acquire_tx_body().unwrap();
        server.engine_mut().release_tx_body(a).unwrap();
        server.engine_mut().release_tx_body(b).unwrap();
        server.transport_mut().incoming = Some(peer.request(2, 10, true, 6));
        let mut fresh = None;
        server
            .poll_with(42, |_, h| {
                fresh = h;
                Response::deferred()
            })
            .unwrap();
        ack(&mut server, 2);
        server
            .complete(
                fresh.unwrap(),
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                43,
            )
            .unwrap();
        packets(&mut server, &peer, 10, 11, 6);
    });
}

fn reply_code<S: AppStorage<Token = coaptic::message::Token>>(
    server: &mut Server<S>,
    peer: &Peer,
    code: Code,
) {
    let frame = peer.open(server.transport_mut().take().unwrap());
    let parsed = decode(&frame.bytes[..frame.len]).unwrap();
    assert_eq!(parsed.code(), code, "reply MID {:?}", parsed.message_id());
    assert!(server.transport_mut().take().is_none());
}

#[test]
fn deferred_qblock2_unsupported_admission_and_selection_refuse_then_recover() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            let q = BlockValue::new(0, true, 6).unwrap();
            for (mid, repeated, observe) in [(1, true, false), (2, false, true)] {
                server.transport_mut().incoming = Some(peer.custom(
                    mid,
                    Code::GET,
                    "snapshot",
                    &core::array::from_fn::<_, 11, _>(|index| {
                        BlockValue::new(index as u32, false, 6).unwrap()
                    })[..if repeated { 11 } else { 1 }],
                    observe,
                    None,
                    b"",
                ));
                server
                    .poll_with(mid as u64, |_, candidate| {
                        assert!(candidate.is_none());
                        Response::deferred()
                    })
                    .unwrap();
                reply_code(&mut server, &peer, Code::SERVICE_UNAVAILABLE);
            }
            server.transport_mut().incoming = Some(peer.request(3, 0, true, 6));
            let mut handle = None;
            server
                .poll_with(3, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 3);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    4,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 10, 6);
            for (mid, path, blocks) in [
                (4, "other", [q, q]),
                (
                    5,
                    "snapshot",
                    [
                        BlockValue::new(0, false, 6).unwrap(),
                        BlockValue::new(11, false, 6).unwrap(),
                    ],
                ),
            ] {
                server.transport_mut().incoming = Some(peer.custom(
                    mid,
                    Code::GET,
                    path,
                    if mid == 4 { &blocks[..1] } else { &blocks },
                    false,
                    None,
                    b"",
                ));
                server
                    .poll_with(mid as u64 + 1, |_, _| {
                        panic!("owned snapshot cannot redispatch")
                    })
                    .unwrap();
                reply_code(&mut server, &peer, Code::BAD_REQUEST);
            }
            server.transport_mut().incoming = Some(peer.request(6, 11, false, 6));
            server
                .poll_with(8, |_, _| panic!("invalid range cannot redispatch"))
                .unwrap();
            reply_code(&mut server, &peer, Code::BAD_REQUEST);
            // GET cache validators do not alter the selected representation.
            server.transport_mut().incoming = Some(peer.custom(
                7,
                Code::GET,
                "snapshot",
                &[BlockValue::new(10, false, 6).unwrap()],
                false,
                Some(b"other"),
                b"",
            ));
            server
                .poll_with(9, |_, _| panic!("GET validator must preserve snapshot"))
                .unwrap();
            ack(&mut server, 7);
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}

#[test]
fn deferred_qblock2_fetch_validator_and_payload_bind_snapshot() {
    fetch_selection(false, false);
}
#[test]
fn deferred_qblock2_repeated_fetch_validator_and_payload_bind_snapshot() {
    fetch_selection(true, false);
}
#[test]
fn deferred_qblock2_initial_fetch_validator_and_payload_bind_snapshot() {
    fetch_selection(true, true);
}
fn fetch_selection(repeated: bool, initial_repeated: bool) {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            let q = BlockValue::new(0, false, 6).unwrap();
            let selections = [
                BlockValue::new(9, false, 6).unwrap(),
                BlockValue::new(10, false, 6).unwrap(),
            ];
            let selections = if repeated {
                &selections[..]
            } else {
                &selections[1..]
            };
            server.transport_mut().incoming = Some(peer.custom(
                1,
                Code::FETCH,
                "snapshot",
                &[q, BlockValue::new(1, false, 6).unwrap()][..if initial_repeated { 2 } else { 1 }],
                false,
                Some(b"selected"),
                b"query",
            ));
            let mut handle = None;
            server
                .poll_with(0, |request, candidate| {
                    assert_eq!(request.payload(), b"query");
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1,
                )
                .unwrap();
            packets(
                &mut server,
                &peer,
                0,
                if initial_repeated { 2 } else { 1 },
                6,
            );
            for (mid, tag, body) in [
                (2, Some(&b"changed"[..]), &b"query"[..]),
                (3, None, &b"query"[..]),
                (4, Some(&b"selected"[..]), &b"other"[..]),
            ] {
                server.transport_mut().incoming =
                    Some(peer.custom(mid, Code::FETCH, "snapshot", selections, false, tag, body));
                server
                    .poll_with(mid as u64, |_, _| {
                        panic!("mismatched FETCH cannot redispatch")
                    })
                    .unwrap();
                reply_code(&mut server, &peer, Code::BAD_REQUEST);
            }
            server.transport_mut().incoming = Some(peer.custom(
                5,
                Code::FETCH,
                "snapshot",
                selections,
                false,
                Some(b"selected"),
                b"query",
            ));
            server
                .poll_with(5, |_, _| panic!("matching FETCH cannot redispatch"))
                .unwrap();
            ack(&mut server, 5);
            packets(&mut server, &peer, if repeated { 9 } else { 10 }, 11, 6);
            for (mid, tags, q, expected) in [
                (
                    6,
                    &[&b"selected"[..], &b"selected"[..]][..],
                    &[0xa6][..],
                    Code::BAD_REQUEST,
                ),
                (7, &[&b""[..]][..], &[0xa6][..], Code::BAD_REQUEST),
                (8, &[&b"123456789"[..]][..], &[0xa6][..], Code::BAD_REQUEST),
                (9, &[&b"selected"[..]][..], &[0xa7][..], Code::BAD_OPTION),
            ] {
                server.transport_mut().incoming = Some(peer.invalid_fetch(mid, tags, q));
                server
                    .poll_with(u64::from(mid), |_, _| {
                        panic!("invalid selection cannot redispatch")
                    })
                    .unwrap();
                reply_code(&mut server, &peer, expected);
            }
            server.transport_mut().incoming = Some(peer.custom(
                10,
                Code::FETCH,
                "snapshot",
                selections,
                false,
                Some(b"selected"),
                b"query",
            ));
            server
                .poll_with(10, |_, _| panic!("recovered selection cannot redispatch"))
                .unwrap();
            ack(&mut server, 10);
            packets(&mut server, &peer, if repeated { 9 } else { 10 }, 11, 6);
        });
    }
}

#[test]
fn pending_tagged_post_refuses_repair_before_a_result_exists() {
    check_pending_write_repair(false);
}

#[test]
fn pending_tagged_post_repairs_its_partial_result_before_completion_retry() {
    check_pending_write_repair(true);
}

fn check_pending_write_repair(partial: bool) {
    for protected in [false, true]
        .into_iter()
        .filter(|v| !*v || cfg!(feature = "oscore"))
    {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let owner = Token::new(b"write").unwrap();
        let request = |peer: &mut Peer, mid, token, initial| {
            let block = BlockValue::new(0, initial, 0).unwrap().encode();
            let options = [
                Opt::uri_path("change"),
                Opt::q_block2(&block),
                Opt::request_tag(b"defer"),
            ];
            peer.encode(
                &Message::new(Type::NonConfirmable, Code::POST, MessageId::new(mid))
                    .with_token(token)
                    .with_options(&options)
                    .with_payload(if initial { b"apply" } else { b"" }),
            )
        };
        let response = || {
            Response::new(Code::CHANGED)
                .etag(b"done")
                .max_age(23)
                .payload_borrowed(&BODY[..45])
        };
        without_allocating(|| {
            server.transport_mut().incoming = Some(request(&mut peer, 1, owner, true));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            let handle = handle.unwrap();
            if partial {
                server.transport_mut().fail_at = Some(2);
                assert!(matches!(
                    server.complete(handle, response(), 1),
                    Err(coaptic::app::Error::Io(_))
                ));
                assert_eq!(server.transport().len, 1);
                server.transport_mut().take().unwrap();
                server.transport_mut().fail_at = None;
            }
            for (mid, token) in [(2, Token::new(b"repair").unwrap()), (3, owner)] {
                server.transport_mut().incoming = Some(request(&mut peer, mid, token, false));
                server
                    .poll_with(u64::from(mid), |_, _| panic!("repeated deferred POST"))
                    .unwrap();
                let frame = peer.open(server.transport_mut().take().unwrap());
                let reply = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(reply.token(), token);
                if partial {
                    assert_eq!(reply.code(), Code::CHANGED);
                    assert_eq!(reply.max_age(), Some(Ok(23)));
                    assert_eq!(reply.payload(), &BODY[..16]);
                } else {
                    assert_eq!(reply.code(), Code::SERVICE_UNAVAILABLE);
                    assert!(reply.q_block2().next().is_none());
                }
                assert!(server.transport_mut().take().is_none());
            }
            server.complete(handle, response(), 4).unwrap();
            assert_eq!(server.transport().len, 3);
            server.poll(41).unwrap();
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
        });
    }
}

#[test]
fn deferred_tagged_post_repairs_first_and_last_without_reapplying() {
    for protected in [false, true]
        .into_iter()
        .filter(|v| !*v || cfg!(feature = "oscore"))
    {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            let first = BlockValue::new(0, true, 0).unwrap().encode();
            let options = [
                Opt::uri_path("change"),
                Opt::q_block2(&first),
                Opt::request_tag(b"a"),
                Opt::request_tag(b"b"),
            ];
            server.transport_mut().incoming = Some(
                peer.encode(
                    &Message::new(Type::NonConfirmable, Code::POST, MessageId::new(1))
                        .with_token(Token::new(b"change").unwrap())
                        .with_options(&options)
                        .with_payload(b"apply"),
                ),
            );
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            server
                .complete(
                    handle.unwrap(),
                    Response::new(Code::CHANGED)
                        .etag(b"done")
                        .max_age(23)
                        .payload_borrowed(&BODY[..45]),
                    1,
                )
                .unwrap();
            assert_eq!(server.transport().len, 3);
            while server.transport_mut().take().is_some() {}

            let zero = BlockValue::new(0, false, 0).unwrap().encode();
            let two = BlockValue::new(2, false, 0).unwrap().encode();
            let repair = Token::new(b"repair").unwrap();
            for (mid, tag) in [(2, b"x"), (3, b"b")] {
                let options = [
                    Opt::uri_path("change"),
                    Opt::q_block2(&zero),
                    Opt::q_block2(&two),
                    Opt::request_tag(b"a"),
                    Opt::request_tag(tag),
                ];
                server.transport_mut().incoming = Some(
                    peer.encode(
                        &Message::new(Type::NonConfirmable, Code::POST, MessageId::new(mid))
                            .with_token(repair)
                            .with_options(&options),
                    ),
                );
                server
                    .poll_with(u64::from(mid), |_, _| panic!("repeated POST"))
                    .unwrap();
                if tag != b"b" {
                    let frame = peer.open(server.transport_mut().take().unwrap());
                    assert_eq!(
                        decode(&frame.bytes[..frame.len]).unwrap().code(),
                        Code::BAD_REQUEST
                    );
                } else {
                    for (num, bytes) in [(0, &BODY[..16]), (2, &BODY[32..45])] {
                        let frame = peer.open(server.transport_mut().take().unwrap());
                        let msg = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(msg.token(), repair);
                        assert_eq!(msg.code(), Code::CHANGED);
                        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
                        assert_eq!(msg.etag().next(), Some(b"done".as_slice()));
                        assert_eq!(msg.max_age(), Some(Ok(23)));
                        assert_eq!(msg.size2(), Some(Ok(45)));
                        assert_eq!(msg.payload(), bytes);
                    }
                }
                assert!(server.transport_mut().take().is_none());
            }
        });
    }
}

#[test]
fn deferred_qblock2_whole_body_preference_accepts_an_untagged_reply() {
    let modes: &[bool] = if cfg!(feature = "oscore") {
        &[false, true]
    } else {
        &[false]
    };
    let cases = [
        (Code::GET, Code::CONTENT, &b"small"[..]),
        (Code::POST, Code::CREATED, &b""[..]),
    ];
    for &protected in modes {
        for (method, code, payload) in cases {
            let mut server = fixed();
            let mut peer = Peer::new(&mut server, protected);
            let selector = BlockValue::new(0, true, 0).unwrap();
            without_allocating(|| {
                server.transport_mut().incoming =
                    Some(peer.custom(1, method, "snapshot", &[selector], false, None, b""));
                let mut handle = None;
                server
                    .poll_with(0, |_, candidate| {
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                ack(&mut server, 1);
                assert!(server.transport_mut().take().is_none());

                let handle = handle.unwrap();
                server
                    .complete(handle, Response::new(code).payload_borrowed(payload), 1)
                    .unwrap();
                let frame = peer.open(server.transport_mut().take().unwrap());
                let reply = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(reply.ty(), Type::Confirmable);
                assert_eq!(reply.token(), Token::new(b"owner").unwrap());
                assert_eq!(reply.code(), code);
                assert_eq!(reply.payload(), payload);
                assert!(reply.q_block2().next().is_none());
                assert!(reply.size2().is_none());
                assert!(server.transport_mut().take().is_none());
                assert!(matches!(
                    server.complete(handle, Response::new(code), 2),
                    Err(coaptic::app::Error::DeferredUnknown)
                ));
                let first = server.engine_mut().acquire_tx_body().unwrap();
                let second = server.engine_mut().acquire_tx_body().unwrap();
                server.engine_mut().release_tx_body(first).unwrap();
                server.engine_mut().release_tx_body(second).unwrap();
            });
        }
    }
}

#[test]
fn deferred_qblock2_whole_body_datagram_size_miss_requires_identity() {
    type Profile = coaptic::storage::profiles::WithTxDatagram<Buffers, 4, 96>;
    let mut server = App::with_resources(
        Resources::<Profile>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .bind(Io::default())
    .unwrap();
    let mut peer = Peer {
        #[cfg(feature = "oscore")]
        context: None,
    };

    without_allocating(|| {
        server.transport_mut().incoming = Some(peer.request(1, 0, true, 3));
        let mut handle = None;
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        let frame = server.transport_mut().take().unwrap();
        let ack = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(ack.ty(), Type::Acknowledgement);
        assert_eq!(ack.code(), Code::EMPTY);
        assert_eq!(ack.message_id(), MessageId::new(1));

        let handle = handle.unwrap();
        assert!(matches!(
            server.complete(handle, Response::content(&BODY[..128]), 1),
            Err(coaptic::app::Error::Block(
                coaptic::error::BlockTransferError::MissingIdentity
            ))
        ));
        assert!(server.transport_mut().take().is_none());
        let first = server.engine_mut().acquire_tx_body().unwrap();
        let second = server.engine_mut().acquire_tx_body().unwrap();
        server.engine_mut().release_tx_body(first).unwrap();
        server.engine_mut().release_tx_body(second).unwrap();

        server
            .complete(handle, Response::content(b"ready"), 2)
            .unwrap();
        let frame = server.transport_mut().take().unwrap();
        let reply = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(reply.ty(), Type::Confirmable);
        assert_eq!(reply.payload(), b"ready");
        assert!(reply.block2().is_none());
        assert!(reply.q_block2().next().is_none());
    });
}

#[test]
fn deferred_qblock2_small_snapshot_and_noncontent_codes_preserve_semantics() {
    for protected in [false, cfg!(feature = "oscore")] {
        for code in [Code::CONTENT, Code::VALID, Code::PRECONDITION_FAILED] {
            let mut server = fixed();
            let mut peer = Peer::new(&mut server, protected);
            without_allocating(|| {
                server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
                let mut handle = None;
                server
                    .poll_with(0, |_, candidate| {
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                ack(&mut server, 1);
                if code == Code::CONTENT {
                    assert!(matches!(
                        server.complete(handle.unwrap(), Response::content(b"small"), 1),
                        Err(coaptic::app::Error::Block(
                            coaptic::error::BlockTransferError::MissingIdentity
                        ))
                    ));
                    assert!(server.transport_mut().take().is_none());
                }
                let response = Response::new(code).etag(b"snapshot");
                let response = if code == Code::CONTENT {
                    response.payload_borrowed(b"small")
                } else {
                    response
                };
                server.complete(handle.unwrap(), response, 1).unwrap();
                let frame = peer.open(server.transport_mut().take().unwrap());
                let parsed = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(parsed.code(), code, "reply MID {:?}", parsed.message_id());
                if code == Code::CONTENT {
                    assert_eq!(parsed.payload(), b"small");
                    assert_eq!(
                        parsed.q_block2().next(),
                        Some(Ok(BlockValue::new(0, false, 6).unwrap()))
                    );
                    assert_eq!(parsed.size2(), Some(Ok(5)));
                } else {
                    assert!(parsed.q_block2().next().is_none());
                    assert!(parsed.payload().is_empty());
                }
                assert!(server.transport_mut().take().is_none());
            });
        }
    }
}

#[test]
fn deferred_qblock2_wrong_peer_and_followup_io_failure_preserve_owner() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 1, 6);
            // Another authenticated endpoint is a new request, never a selector
            // for the existing owner's retained representation.
            let mut other = peer.request(2, 10, false, 6);
            other.peer = Endpoint::v4([192, 0, 2, 3], 5683);
            server.transport_mut().incoming = Some(other);
            let mut calls = 0;
            server
                .poll_with(2, |_, _| {
                    calls += 1;
                    Response::new(Code::SERVICE_UNAVAILABLE)
                })
                .unwrap();
            assert_eq!(calls, 1);
            reply_code(&mut server, &peer, Code::SERVICE_UNAVAILABLE);
            server.transport_mut().incoming = Some(peer.request(3, 10, false, 6));
            server.transport_mut().fail_at = Some(server.transport_mut().sends + 2);
            assert!(matches!(
                server.poll_with(3, |_, _| panic!("owned followup cannot redispatch")),
                Err(coaptic::app::Error::Io(_))
            ));
            ack(&mut server, 3);
            assert!(server.transport_mut().take().is_none());
            server.transport_mut().fail_at = None;
            server.transport_mut().incoming = Some(peer.request(4, 10, false, 6));
            server
                .poll_with(4, |_, _| panic!("recovery cannot redispatch"))
                .unwrap();
            ack(&mut server, 4);
            packets(&mut server, &peer, 10, 11, 6);
            let one = server.engine_mut().acquire_tx_body().unwrap();
            assert!(server.engine_mut().acquire_tx_body().is_none());
            server.engine_mut().release_tx_body(one).unwrap();
        });
    }
}

#[test]
fn deferred_qblock2_cancel_reclaims_attempted_snapshot_and_fresh_work() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            server.transport_mut().incoming = Some(peer.request(1, 0, true, 6));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            let handle = handle.unwrap();
            server.transport_mut().fail_at = Some(server.transport_mut().sends + 2);
            assert!(matches!(
                server.complete(
                    handle,
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1
                ),
                Err(coaptic::app::Error::Io(_))
            ));
            packets(&mut server, &peer, 0, 1, 6);
            assert!(server.cancel_deferred(handle));
            assert!(!server.cancel_deferred(handle));
            let a = server.engine_mut().acquire_tx_body().unwrap();
            let b = server.engine_mut().acquire_tx_body().unwrap();
            server.engine_mut().release_tx_body(a).unwrap();
            server.engine_mut().release_tx_body(b).unwrap();
            assert!(matches!(
                server.complete(handle, Response::content(&BODY).etag(b"snapshot"), 2),
                Err(coaptic::app::Error::DeferredUnknown)
            ));
            server.transport_mut().fail_at = None;
            server.transport_mut().incoming = Some(peer.request(2, 10, false, 6));
            let mut fresh = None;
            server
                .poll_with(3, |_, candidate| {
                    fresh = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 2);
            server
                .complete(
                    fresh.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    4,
                )
                .unwrap();
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}

#[test]
fn deferred_qblock2_non_identity_refusal_releases_rx_then_recovers() {
    non_identity_refusal(false);
}
#[test]
fn deferred_qblock2_repeated_non_identity_refusal_releases_rx_then_recovers() {
    non_identity_refusal(true);
}
fn non_identity_refusal(repeated: bool) {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = App::with_resources(
            Resources::<Buffers>::new()
                .routes::<1>()
                .block_wise::<true>()
                .deferred::<2>(),
        )
        .allow_unprotected()
        .randomness(random_for_refusal)
        .bind(Io::default())
        .unwrap();
        let mut peer = Peer::new(&mut server, protected);
        let selections = [
            BlockValue::new(9, false, 6).unwrap(),
            BlockValue::new(10, false, 6).unwrap(),
        ];
        let selections = if repeated {
            &selections[..]
        } else {
            &selections[1..]
        };
        without_allocating(|| {
            server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 1, 6);
            for mid in 2..18 {
                let mut frame =
                    peer.custom(mid, Code::GET, "snapshot", selections, false, None, b"");
                frame.bytes[0] = (frame.bytes[0] & !0x30) | 0x10; // NON; unchanged authenticated inner request.
                server.transport_mut().incoming = Some(frame);
                FAIL_RANDOM.with(|flag| flag.set(true));
                let result = server.poll_with(u64::from(mid), |_, _| {
                    panic!("identity refusal cannot redispatch")
                });
                FAIL_RANDOM.with(|flag| flag.set(false));
                assert!(matches!(
                    result,
                    Err(coaptic::app::Error::Identity(
                        coaptic::app::IdentityError::RandomnessUnavailable
                    ))
                ));
                assert!(server.transport_mut().take().is_none());
                let a = server.engine_mut().acquire_rx().unwrap();
                let b = server.engine_mut().acquire_rx().unwrap();
                let c = server.engine_mut().acquire_rx().unwrap();
                let d = server.engine_mut().acquire_rx().unwrap();
                assert!(server.engine_mut().acquire_rx().is_none());
                for id in [a, b, c, d] {
                    server.engine_mut().release_rx(id).unwrap();
                }
            }
            let mut frame = peer.custom(18, Code::GET, "snapshot", selections, false, None, b"");
            frame.bytes[0] = (frame.bytes[0] & !0x30) | 0x10;
            server.transport_mut().incoming = Some(frame);
            server
                .poll_with(18, |_, _| panic!("fresh NON followup cannot redispatch"))
                .unwrap();
            packets(&mut server, &peer, if repeated { 9 } else { 10 }, 11, 6);
        });
    }
}

fn repeated_campaign<S: AppStorage<Token = coaptic::message::Token>>(
    mut server: Server<S>,
    protected: bool,
) {
    let mut peer = Peer::new(&mut server, protected);
    without_allocating(|| {
        server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
        let mut handle = None;
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        ack(&mut server, 1);
        server
            .complete(
                handle.unwrap(),
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                1,
            )
            .unwrap();
        packets(&mut server, &peer, 0, 1, 6);
        for (mid, first, last, szx, start, end) in [
            (2, (1, true), (4, false), 6, 1, 10),
            (3, (8, true), (10, false), 6, 8, 11),
            (4, (18, true), (20, false), 5, 18, 21),
        ] {
            server.transport_mut().incoming = Some(peer.custom(
                mid,
                Code::GET,
                "snapshot",
                &[
                    BlockValue::new(first.0, first.1, szx).unwrap(),
                    BlockValue::new(last.0, last.1, szx).unwrap(),
                ],
                false,
                None,
                b"",
            ));
            server
                .poll_with(u64::from(mid), |_, _| {
                    panic!("recovery must not redispatch")
                })
                .unwrap();
            ack(&mut server, mid);
            packets(&mut server, &peer, start, end, szx);
        }
    });
}
#[test]
fn deferred_qblock2_repeated_fixed_overlap_and_downsize() {
    repeated_campaign(fixed(), false);
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_qblock2_repeated_protected_overlap_and_downsize() {
    repeated_campaign(fixed(), true);
}
#[cfg(feature = "alloc")]
#[test]
fn deferred_qblock2_repeated_allocated_exact_budget() {
    let resources = || {
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>()
    };
    let bytes = resources()
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    for protected in [false, cfg!(feature = "oscore")] {
        let server = App::with_resources(resources().allocated(bytes))
            .allow_unprotected()
            .deterministic_for_tests()
            .bind(Io::default())
            .unwrap();
        repeated_campaign(server, protected);
    }
}

#[test]
fn deferred_qblock2_repeated_preflight_refuses_whole_union_then_recovers() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 1, 6);
            for (index, values) in [
                [(4, false, 6), (1, false, 6)],   // unsorted
                [(1, false, 6), (1, false, 6)],   // duplicate
                [(1, false, 6), (2, false, 5)],   // mixed SZX
                [(10, false, 6), (11, false, 6)], // later invalid after body end
                [(1, true, 5), (11, true, 5)],    // eighteen unique payloads
            ]
            .into_iter()
            .enumerate()
            {
                let mid = index as u16 + 2;
                let blocks =
                    values.map(|(num, more, szx)| BlockValue::new(num, more, szx).unwrap());
                server.transport_mut().incoming =
                    Some(peer.custom(mid, Code::GET, "snapshot", &blocks, false, None, b""));
                let before = server.transport_mut().sends;
                server
                    .poll_with(u64::from(mid), |_, _| {
                        panic!("invalid union cannot redispatch")
                    })
                    .unwrap();
                // Exactly one error, no empty ACK or partial selected payload.
                assert_eq!(server.transport_mut().sends, before + 1);
                reply_code(&mut server, &peer, Code::BAD_REQUEST);
                let spare = server.engine_mut().acquire_tx_body().unwrap();
                assert!(server.engine_mut().acquire_tx_body().is_none());
                server.engine_mut().release_tx_body(spare).unwrap();
            }
            let good = BlockValue::new(1, false, 6).unwrap().encode();
            for (mid, bad) in [(8, &[0, 0, 0, 0][..]), (9, &[0x27][..])] {
                let opts = [
                    Opt::uri_path("snapshot"),
                    Opt::q_block2(&good),
                    Opt::new(coaptic::message::OptionNumber::Q_BLOCK2, bad),
                ];
                server.transport_mut().incoming = Some(
                    peer.encode(
                        &Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
                            .with_token(Token::new(b"owner").unwrap())
                            .with_options(&opts),
                    ),
                );
                server
                    .poll_with(u64::from(mid), |_, _| {
                        panic!("malformed union cannot redispatch")
                    })
                    .unwrap();
                reply_code(&mut server, &peer, Code::BAD_OPTION);
            }
            // Exactly ten distinct responses are allowed; the original body remains complete.
            server.transport_mut().incoming = Some(peer.custom(
                10,
                Code::GET,
                "snapshot",
                &[
                    BlockValue::new(1, true, 6).unwrap(),
                    BlockValue::new(10, false, 6).unwrap(),
                ],
                false,
                None,
                b"",
            ));
            server
                .poll_with(10, |_, _| panic!("valid union cannot redispatch"))
                .unwrap();
            ack(&mut server, 10);
            packets(&mut server, &peer, 1, 11, 6);
        });
    }
}

#[test]
fn deferred_qblock2_repeated_failed_send_and_expiry_preserve_bounds() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            server.transport_mut().incoming = Some(peer.request(1, 0, false, 6));
            let mut handle = None;
            server
                .poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    1,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 1, 6);
            let selections = [
                BlockValue::new(8, true, 6).unwrap(),
                BlockValue::new(10, false, 6).unwrap(),
            ];
            let mut other = peer.custom(2, Code::GET, "snapshot", &selections, false, None, b"");
            other.peer = Endpoint::v4([192, 0, 2, 3], 5683);
            server.transport_mut().incoming = Some(other);
            let mut calls = 0;
            server
                .poll_with(2, |_, _| {
                    calls += 1;
                    Response::new(Code::SERVICE_UNAVAILABLE)
                })
                .unwrap();
            assert_eq!(calls, 1);
            reply_code(&mut server, &peer, Code::SERVICE_UNAVAILABLE);
            server.transport_mut().incoming =
                Some(peer.custom(3, Code::GET, "snapshot", &selections, false, None, b""));
            server.transport_mut().fail_at = Some(server.transport_mut().sends + 3);
            assert!(matches!(
                server.poll_with(3, |_, _| panic!("owned union cannot redispatch")),
                Err(coaptic::app::Error::Io(_))
            ));
            ack(&mut server, 3);
            packets(&mut server, &peer, 8, 9, 6);
            server.transport_mut().fail_at = None;
            server.transport_mut().incoming =
                Some(peer.custom(4, Code::GET, "snapshot", &selections, false, None, b""));
            server
                .poll_with(39, |_, _| panic!("fresh union cannot redispatch"))
                .unwrap();
            ack(&mut server, 4);
            packets(&mut server, &peer, 8, 11, 6);
            // Selection at deadline-1 must not renew the original lifetime.
            server.poll(40).unwrap();
            let a = server.engine_mut().acquire_tx_body().unwrap();
            let b = server.engine_mut().acquire_tx_body().unwrap();
            server.engine_mut().release_tx_body(a).unwrap();
            server.engine_mut().release_tx_body(b).unwrap();
            server.transport_mut().incoming = Some(peer.request(5, 10, false, 6));
            let mut fresh = None;
            server
                .poll_with(41, |_, candidate| {
                    fresh = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 5);
            server
                .complete(
                    fresh.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    42,
                )
                .unwrap();
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}

fn initial_repeated_campaign<S: AppStorage<Token = coaptic::message::Token>>(
    mut server: Server<S>,
    protected: bool,
    non: bool,
) {
    let mut peer = Peer::new(&mut server, protected);
    without_allocating(|| {
        server.transport_mut().incoming = Some(peer.custom(
            1,
            Code::GET,
            "snapshot",
            &[
                BlockValue::new(1, true, 6).unwrap(),
                BlockValue::new(4, false, 6).unwrap(),
            ],
            false,
            None,
            b"",
        ));
        if non {
            let frame = server.transport_mut().incoming.as_mut().unwrap();
            frame.bytes[0] = (frame.bytes[0] & !0x30) | 0x10;
        }
        let mut handle = None;
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        if non {
            assert!(server.transport_mut().take().is_none());
        } else {
            ack(&mut server, 1);
        }
        server
            .complete(
                handle.unwrap(),
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM),
                1,
            )
            .unwrap();
        packets(&mut server, &peer, 1, 10, 6);
        for (mid, first, last, szx, start, end) in [
            (2, (1, true), (4, false), 6, 1, 10),
            (3, (8, true), (10, false), 6, 8, 11),
            (4, (18, true), (20, false), 5, 18, 21),
        ] {
            server.transport_mut().incoming = Some(peer.custom(
                mid,
                Code::GET,
                "snapshot",
                &[
                    BlockValue::new(first.0, first.1, szx).unwrap(),
                    BlockValue::new(last.0, last.1, szx).unwrap(),
                ],
                false,
                None,
                b"",
            ));
            server
                .poll_with(u64::from(mid), |_, _| {
                    panic!("recovery must not redispatch")
                })
                .unwrap();
            ack(&mut server, mid);
            packets(&mut server, &peer, start, end, szx);
        }
    });
}

#[test]
fn deferred_qblock2_initial_fixed_overlap_and_downsize() {
    for non in [false, true] {
        initial_repeated_campaign(fixed(), false, non);
    }
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_qblock2_initial_protected_overlap_and_downsize() {
    for non in [false, true] {
        initial_repeated_campaign(fixed(), true, non);
    }
}
#[cfg(feature = "alloc")]
#[test]
fn deferred_qblock2_initial_allocated_exact_budget() {
    let resources = || {
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>()
    };
    let bytes = resources()
        .allocated(usize::MAX)
        .required_heap_bytes()
        .unwrap();
    for protected in [false, cfg!(feature = "oscore")] {
        assert!(
            App::with_resources(resources().allocated(bytes - 1))
                .allow_unprotected()
                .deterministic_for_tests()
                .bind(Io::default())
                .is_err()
        );
        let server = App::with_resources(resources().allocated(bytes))
            .allow_unprotected()
            .deterministic_for_tests()
            .deferred_lifetime(40)
            .bind(Io::default())
            .unwrap();
        initial_repeated_campaign(server, protected, false);
    }
}
#[test]
fn deferred_qblock2_initial_union_refuses_before_identity_and_recovers() {
    for protected in [false, cfg!(feature = "oscore")] {
        for values in [
            [
                BlockValue::new(0, false, 6).unwrap(),
                BlockValue::new(11, false, 6).unwrap(),
            ],
            [
                BlockValue::new(1, true, 6).unwrap(),
                BlockValue::new(10, true, 6).unwrap(),
            ],
        ] {
            let mut server = fixed();
            let mut peer = Peer::new(&mut server, protected);
            without_allocating(|| {
                // The second case's boundary M=1 is wire-invalid in a repeated request;
                // use two non-boundary suffixes spanning more than ten unique outputs instead.
                let values = if values[1].more() {
                    [
                        BlockValue::new(1, true, 5).unwrap(),
                        BlockValue::new(11, true, 5).unwrap(),
                    ]
                } else {
                    values
                };
                server.transport_mut().incoming =
                    Some(peer.custom(1, Code::GET, "snapshot", &values, false, None, b""));
                let mut handle = None;
                server
                    .poll_with(0, |_, candidate| {
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                ack(&mut server, 1);
                let sends = server.transport().sends;
                #[cfg(feature = "oscore")]
                let seq = server.oscore().map(|ctx| ctx.sender_seq());
                assert!(matches!(
                    server.complete(
                        handle.unwrap(),
                        Response::content(&BODY)
                            .etag(b"snapshot")
                            .content_format(ContentFormat::OCTET_STREAM),
                        1
                    ),
                    Err(coaptic::app::Error::Block(
                        coaptic::error::BlockTransferError::Gap
                    ))
                ));
                assert_eq!(server.transport().sends, sends);
                #[cfg(feature = "oscore")]
                assert_eq!(server.oscore().map(|ctx| ctx.sender_seq()), seq);
                assert!(server.cancel_deferred(handle.unwrap()));
                server.transport_mut().incoming = Some(peer.custom(
                    2,
                    Code::GET,
                    "snapshot",
                    &[
                        BlockValue::new(0, false, 6).unwrap(),
                        BlockValue::new(1, false, 6).unwrap(),
                    ],
                    false,
                    None,
                    b"",
                ));
                server
                    .poll_with(2, |_, candidate| {
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                ack(&mut server, 2);
                server
                    .complete(
                        handle.unwrap(),
                        Response::content(&BODY)
                            .etag(b"snapshot")
                            .content_format(ContentFormat::OCTET_STREAM),
                        3,
                    )
                    .unwrap();
                assert_eq!(
                    decode(&server.transport().output[0].bytes[..server.transport().output[0].len])
                        .unwrap()
                        .message_id(),
                    MessageId::new(1),
                    "refused completion did not consume MID"
                );
                packets(&mut server, &peer, 0, 2, 6);
            });
        }
    }
}

#[test]
fn deferred_qblock2_initial_order_size_and_capacity_refuse_without_admission() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            for (index, values) in [
                [
                    BlockValue::new(2, false, 6).unwrap(),
                    BlockValue::new(1, false, 6).unwrap(),
                ],
                [
                    BlockValue::new(1, false, 6).unwrap(),
                    BlockValue::new(1, false, 6).unwrap(),
                ],
                [
                    BlockValue::new(1, false, 6).unwrap(),
                    BlockValue::new(2, false, 5).unwrap(),
                ],
            ]
            .iter()
            .enumerate()
            {
                server.transport_mut().incoming = Some(peer.custom(
                    index as u16 + 1,
                    Code::GET,
                    "snapshot",
                    values,
                    false,
                    None,
                    b"",
                ));
                server
                    .poll_with(index as u64, |_, _| {
                        panic!("invalid wire selection cannot dispatch")
                    })
                    .unwrap();
                reply_code(&mut server, &peer, Code::BAD_REQUEST);
            }
            let values: [_; 11] =
                core::array::from_fn(|n| BlockValue::new(n as u32, false, 6).unwrap());
            server.transport_mut().incoming =
                Some(peer.custom(4, Code::GET, "snapshot", &values, false, None, b""));
            server
                .poll_with(4, |_, candidate| {
                    assert!(candidate.is_none());
                    Response::deferred()
                })
                .unwrap();
            reply_code(&mut server, &peer, Code::SERVICE_UNAVAILABLE);
            server.transport_mut().incoming =
                Some(peer.custom(5, Code::GET, "snapshot", &values[..10], false, None, b""));
            let mut handle = None;
            server
                .poll_with(5, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
            ack(&mut server, 5);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    6,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 10, 6);
        });
    }
}

#[test]
fn deferred_qblock2_initial_ack_failure_retries_without_redispatch() {
    for protected in [false, cfg!(feature = "oscore")] {
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        without_allocating(|| {
            let request = peer.custom(
                1,
                Code::GET,
                "snapshot",
                &[
                    BlockValue::new(0, false, 6).unwrap(),
                    BlockValue::new(1, false, 6).unwrap(),
                ],
                false,
                None,
                b"",
            );
            server.transport_mut().incoming = Some(request);
            server.transport_mut().fail_at = Some(1);
            let mut handle = None;
            assert!(matches!(
                server.poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                }),
                Err(coaptic::app::Error::Io(_))
            ));
            assert!(handle.is_some());
            assert!(server.transport_mut().take().is_none());
            server.transport_mut().fail_at = None;
            server.transport_mut().incoming = Some(request);
            server
                .poll_with(1, |_, _| {
                    panic!("duplicate admitted work must not redispatch")
                })
                .unwrap();
            ack(&mut server, 1);
            server
                .complete(
                    handle.unwrap(),
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM),
                    2,
                )
                .unwrap();
            packets(&mut server, &peer, 0, 2, 6);
        });
    }
}
