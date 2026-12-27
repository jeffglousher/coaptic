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

#[path = "support/deferred_read.rs"]
mod deferred_read;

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
    fixed_for(40)
}
fn fixed_for(lifetime: u64) -> Server {
    App::with_resources(
        Resources::<Buffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<2>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .deferred_lifetime(lifetime)
    .bind(Io::default())
    .unwrap()
}

struct Peer {
    #[cfg(feature = "oscore")]
    context: Option<coaptic::oscore::SecurityContext>,
    #[cfg(feature = "oscore")]
    stream: Option<(Token, coaptic::oscore::RequestRef)>,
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
                stream: None,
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
        self.selection(
            Message::con(code, MessageId::new(mid), Token::new(b"owner").unwrap()),
            path,
            blocks,
            observe,
            etag,
            body,
        )
    }
    fn selection(
        &mut self,
        request: Message<'_>,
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
        if request.code() == Code::FETCH {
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
        self.encode(&request.with_options(options.as_slice()).with_payload(body))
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
    #[cfg(feature = "oscore")]
    fn stream_binding(&self, token: Token) -> Option<(Token, coaptic::oscore::RequestRef)> {
        self.context
            .as_ref()
            .map(|context| (token, context.lookup(token).unwrap()))
    }
    fn open(&self, frame: Frame) -> Frame {
        #[cfg(feature = "oscore")]
        if let Some(context) = self.context.as_ref() {
            let protected = decode(&frame.bytes[..frame.len]).unwrap();
            assert!(protected.oscore().is_some());
            let mut opened = Frame::default();
            let request = match self.stream {
                Some((token, original)) if token == protected.token() => original,
                _ => context.lookup(protected.token()).unwrap(),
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
        // Reusing the token replaces the peer's latest request. Continue
        // belongs to the first request, while a repair has its own binding.
        #[cfg(feature = "oscore")]
        let original = peer.stream_binding(Token::new(b"owner").unwrap());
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
            #[cfg(feature = "oscore")]
            {
                peer.stream = original.filter(|_| matches!(num, 10 | 20));
            }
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
                .poll_with(if mid == 1 { 1 } else { 3000 + u64::from(mid) }, |_, _| {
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
            if mid == 1 {
                // The full slot cannot retain both the selection and the
                // Location option. Never invent a reply or repeat the handler
                // on a timer. Exact-token delivery can still recover.
                server
                    .poll_with(3001, |_, _| panic!("no timer redispatch"))
                    .unwrap();
                assert!(server.transport_mut().take().is_none());
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
            }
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
fn non_q2_three_repair_sets_preserve_binding_and_original_stream() {
    check_non_q2_stream(false, false);
}

#[test]
fn deferred_non_q2_three_repair_sets_preserve_binding_and_original_stream() {
    check_non_q2_stream(false, true);
}

#[test]
fn immediate_q2_continue_after_repair_of_interrupted_first_set() {
    check_interrupted_set(0, false);
}

#[test]
fn immediate_q2_continue_after_repair_of_interrupted_timer_set() {
    check_interrupted_set(10, false);
}

#[test]
fn immediate_q2_continue_after_paced_repair_of_interrupted_set() {
    check_interrupted_set(10, true);
}

fn check_interrupted_set(base: u32, paced: bool) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for fresh in [false, true] {
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"owner").unwrap();
            let repair = Token::new(b"repair").unwrap();
            let next = Token::new(b"next").unwrap();
            let get = |peer: &mut Peer, mid, token, num| {
                let q = BlockValue::new(num, true, 5).unwrap().encode();
                let options = [Opt::uri_path("snapshot"), Opt::q_block2(&q)];
                peer.encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                        .with_token(token)
                        .with_options(&options),
                )
            };
            without_allocating(|| {
                server.transport_mut().fail_at = Some(base as usize + 8);
                server.transport_mut().incoming = Some(get(&mut peer, 1, owner, 0));
                #[cfg(feature = "oscore")]
                {
                    peer.stream = peer.stream_binding(owner);
                }
                let mut result = server.poll_with(0, |_, _| {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                });
                if base != 0 {
                    result.unwrap();
                    packets(&mut server, &peer, 0, 10, 5);
                    result = server.poll(2000);
                }
                assert!(matches!(result, Err(coaptic::app::Error::Io(_))));
                packets(&mut server, &peer, base, base + 7, 5);
                server.transport_mut().incoming = Some(if paced {
                    let old = BlockValue::new(2, false, 5).unwrap().encode();
                    let tail = BlockValue::new(base + 7, true, 5).unwrap().encode();
                    let options = [
                        Opt::uri_path("snapshot"),
                        Opt::q_block2(&old),
                        Opt::q_block2(&tail),
                    ];
                    peer.encode(
                        &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(2))
                            .with_token(repair)
                            .with_options(&options),
                    )
                } else {
                    get(&mut peer, 2, repair, base + 7)
                });
                server
                    .poll_with(2100, |_, _| panic!("repair redispatched"))
                    .unwrap();
                if paced {
                    let first = &server.transport().output[0];
                    assert_eq!(decode(&first.bytes[..first.len]).unwrap().token(), repair);
                    packets(&mut server, &peer, 2, 3, 5);
                    assert_eq!(server.next_timeout(), Some(4100));
                    server.poll(4100).unwrap();
                }
                for f in &server.transport().output[..server.transport().len] {
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), repair);
                }
                packets(&mut server, &peer, base + 7, base + 10, 5);
                let token = if fresh { next } else { owner };
                server.transport_mut().incoming = Some(get(&mut peer, 3, token, base + 10));
                server
                    .poll_with(if paced { 4200 } else { 2200 }, |_, _| {
                        panic!("Continue redispatched")
                    })
                    .unwrap();
                for f in &server.transport().output[..server.transport().len] {
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), owner);
                }
                packets(&mut server, &peer, base + 10, (base + 20).min(22), 5);
                if base == 0 {
                    server.poll(4200).unwrap();
                    packets(&mut server, &peer, 20, 22, 5);
                }
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn non_q2_timer_keeps_concurrent_streams_independent_after_partial_send() {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        let mut server = fixed();
        let mut peer = Peer::new(&mut server, protected);
        let first = Token::new(b"first").unwrap();
        let second = Token::new(b"second").unwrap();
        let mut calls = 0;
        without_allocating(|| {
            let mut get = |server: &mut Server, peer: &mut Peer, mid, now, token, num| {
                let value = BlockValue::new(num, true, 5).unwrap().encode();
                let options = [Opt::uri_path("object"), Opt::q_block2(&value)];
                let req = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(token)
                    .with_options(&options);
                server.transport_mut().incoming = Some(peer.encode(&req));
                server
                    .poll_with(now, |_, _| {
                        calls += 1;
                        Response::content(&BODY)
                            .etag(b"snapshot")
                            .content_format(ContentFormat::OCTET_STREAM)
                    })
                    .unwrap();
            };
            let drain = |server: &mut Server, peer: &Peer, token, start, end| {
                for f in &server.transport().output[..server.transport().len] {
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), token);
                }
                packets(server, peer, start, end, 5);
            };
            get(&mut server, &mut peer, 1, 0, first, 0);
            drain(&mut server, &peer, first, 0, 10);
            get(&mut server, &mut peer, 2, 100, second, 0);
            drain(&mut server, &peer, second, 0, 10);
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 2);
            assert_eq!(server.next_timeout(), Some(2000));
            server.transport_mut().fail_at = Some(24);
            assert!(matches!(server.poll(2000), Err(coaptic::app::Error::Io(_))));
            drain(&mut server, &peer, first, 10, 13);
            assert_eq!(server.next_timeout(), Some(2100));
            server.poll(2100).unwrap();
            drain(&mut server, &peer, second, 10, 20);
            // The original token selects the partially issued window
            // unambiguously. Resume at the first uncommitted block.
            // Encoding Continue replaces the peer's latest request for
            // this token. The resumed response must still use the first.
            #[cfg(feature = "oscore")]
            if let Some(context) = &peer.context {
                peer.stream = Some((first, context.lookup(first).unwrap()));
            }
            get(&mut server, &mut peer, 3, 2200, first, 10);
            #[cfg(feature = "oscore")]
            if let Some(context) = &peer.context {
                assert_ne!(peer.stream.unwrap().1, context.lookup(first).unwrap());
            }
            drain(&mut server, &peer, first, 13, 20);
            server.poll(4100).unwrap();
            drain(&mut server, &peer, second, 20, 22);
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
            server.poll(4200).unwrap();
            drain(&mut server, &peer, first, 20, 22);
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            assert_eq!(server.next_timeout(), None);
            assert_eq!(calls, 2);
        });
    }
}

#[test]
fn non_q2_timer_keeps_original_binding_and_interval() {
    check_non_q2_stream(true, false);
}

#[test]
fn deferred_non_q2_timer_keeps_original_binding_and_interval() {
    check_non_q2_stream(true, true);
}

#[test]
fn deferred_q2_loss_at_either_boundary_and_interrupted_send_resume() {
    for ty in [Type::Confirmable, Type::NonConfirmable] {
        for (first, second, interrupt) in [
            (true, true, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, false);
            let send = |server: &mut Server, peer: &mut Peer, num, at| {
                let q = BlockValue::new(num, true, 5).unwrap().encode();
                let options = [Opt::uri_path("large"), Opt::q_block2(&q)];
                let mid = 110 + num as u16;
                let req = Message::new(ty, Code::GET, MessageId::new(mid))
                    .with_token(Token::new(b"orig").unwrap())
                    .with_options(&options);
                server.transport_mut().incoming = Some(peer.encode(&req));
                let mut handle = None;
                server
                    .poll_with(at, |_, candidate| {
                        assert_eq!(num, 0, "Continue redispatched");
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                if ty == Type::Confirmable {
                    ack(server, mid);
                }
                if num == 0 {
                    server
                        .complete(
                            handle.unwrap(),
                            Response::content(&BODY)
                                .etag(b"snapshot")
                                .content_format(ContentFormat::OCTET_STREAM),
                            1,
                        )
                        .unwrap();
                }
            };
            without_allocating(|| {
                send(&mut server, &mut peer, 0, 0);
                packets(&mut server, &peer, 0, 10, 5);
                let mut at = if first { 101 } else { 2001 };
                if first {
                    send(&mut server, &mut peer, 10, at);
                } else if interrupt {
                    server.transport_mut().fail_at = Some(server.transport().sends + 4);
                    assert!(matches!(server.poll(at), Err(coaptic::app::Error::Io(_))));
                    packets(&mut server, &peer, 10, 13, 5);
                    server.transport_mut().fail_at = None;
                    at += 2000;
                    assert_eq!(server.next_timeout(), Some(at));
                    server.poll(at).unwrap();
                } else {
                    server.poll(at).unwrap();
                }
                packets(&mut server, &peer, if interrupt { 13 } else { 10 }, 20, 5);
                assert_eq!(server.next_timeout(), Some(at + 2000));
                if second {
                    send(&mut server, &mut peer, 20, at + 100);
                } else {
                    server.poll(at + 1999).unwrap();
                    assert_eq!(server.transport().len, 0);
                    server.poll(at + 2000).unwrap();
                }
                packets(&mut server, &peer, 20, 22, 5);
                assert_eq!(server.next_timeout(), Some(16000));
                server.poll(16000).unwrap();
                assert_eq!(server.transport().len, 0);
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn immediate_con_q2_fresh_continue_keeps_one_get_and_one_stream() {
    check_con_fresh_continue(false);
}

#[test]
fn deferred_con_q2_fresh_continue_keeps_one_get_and_one_stream() {
    check_con_fresh_continue(true);
}

fn check_con_fresh_continue(deferred: bool) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for fresh in [1, 2, 3] {
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"orig").unwrap();
            without_allocating(|| {
                for (num, mask, at, end) in [(0, 0, 0, 10), (10, 1, 101, 20), (20, 2, 201, 22)] {
                    let q = BlockValue::new(num, true, 5).unwrap().encode();
                    let options = [Opt::uri_path("large"), Opt::q_block2(&q)];
                    let token = if mask & fresh == 0 {
                        owner
                    } else {
                        Token::new(&[num as u8]).unwrap()
                    };
                    let mid = 110 + num as u16;
                    let req = Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
                        .with_token(token)
                        .with_options(&options);
                    server.transport_mut().incoming = Some(peer.encode(&req));
                    #[cfg(feature = "oscore")]
                    if num == 0 {
                        peer.stream = peer.stream_binding(owner);
                    }
                    let reply = || {
                        Response::content(&BODY)
                            .etag(b"snapshot")
                            .content_format(ContentFormat::OCTET_STREAM)
                    };
                    let mut handle = None;
                    server
                        .poll_with(at, |_, candidate| {
                            assert_eq!(
                                num, 0,
                                "Continue redispatched, deferred={deferred}, fresh={fresh}"
                            );
                            if deferred {
                                handle = Some(candidate.unwrap());
                                Response::deferred()
                            } else {
                                reply()
                            }
                        })
                        .unwrap();
                    ack(&mut server, mid);
                    if let Some(handle) = handle {
                        server.complete(handle, reply(), 1).unwrap();
                    }
                    for n in num..end {
                        let frame =
                            peer.open(server.transport_mut().take().expect("missing stream block"));
                        let reply = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(reply.ty(), Type::NonConfirmable);
                        assert_eq!(reply.token(), owner);
                        assert_eq!(reply.q_block2().next().unwrap().unwrap().num(), n);
                        assert_eq!(reply.etag().next(), Some(b"snapshot".as_slice()));
                        assert_eq!(reply.size2(), Some(Ok(BODY.len() as u32)));
                        let start = n as usize * 512;
                        assert_eq!(reply.payload(), &BODY[start..start + 512]);
                    }
                    assert_eq!(server.transport().len, 0);
                }
                for tick in [3202, 6404, 16000] {
                    server.poll(tick).unwrap();
                    assert_eq!(server.transport().len, 0);
                }
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn deferred_q2_rejected_continue_con_out_of_range() {
    check_rejected_continue(Type::Confirmable, false);
}

#[test]
fn deferred_q2_rejected_continue_non_out_of_range() {
    check_rejected_continue(Type::NonConfirmable, false);
}

#[test]
fn deferred_q2_rejected_continue_con_busy() {
    check_rejected_continue(Type::Confirmable, true);
}

#[test]
fn deferred_q2_rejected_continue_non_busy() {
    check_rejected_continue(Type::NonConfirmable, true);
}

fn start_deferred_stream(server: &mut Server, peer: &mut Peer) -> Token {
    let owner = Token::new(b"owner").unwrap();
    server.transport_mut().incoming = Some(peer.request(1, 0, true, 5));
    #[cfg(feature = "oscore")]
    {
        peer.stream = peer.stream_binding(owner);
    }
    let mut handle = None;
    server
        .poll_with(0, |_, candidate| {
            handle = candidate;
            Response::deferred()
        })
        .unwrap();
    ack(server, 1);
    server
        .complete(
            handle.unwrap(),
            Response::content(&BODY)
                .etag(b"snapshot")
                .content_format(ContentFormat::OCTET_STREAM),
            1,
        )
        .unwrap();
    packets(server, peer, 0, 10, 5);
    owner
}

#[test]
fn deferred_q2_crossing_continue_resumes_at_the_first_unsent_block() {
    check_crossing_request(10, true, 5);
}

#[test]
fn deferred_q2_crossing_continue_tracks_the_offset_after_downsize() {
    check_crossing_request(20, true, 4);
}

#[test]
fn deferred_q2_crossing_repair_keeps_its_own_token_and_the_stream_cursor() {
    check_crossing_request(10, false, 5);
}

fn check_crossing_request(num: u32, more: bool, szx: u8) {
    for ty in [Type::Confirmable, Type::NonConfirmable] {
        for (protected, fresh) in [(false, true), (false, false), (true, true), (true, false)] {
            if (protected && !cfg!(feature = "oscore")) || (!more && !fresh) {
                continue;
            }
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, protected);
            without_allocating(|| {
                let owner = start_deferred_stream(&mut server, &mut peer);
                server.transport_mut().fail_at = Some(server.transport().sends + 4);
                assert!(matches!(server.poll(2001), Err(coaptic::app::Error::Io(_))));
                packets(&mut server, &peer, 10, 13, 5);
                assert_eq!(server.next_timeout(), Some(4001));

                // The request crossed the automatic send of blocks 10..12.
                let q = BlockValue::new(num, more, szx).unwrap().encode();
                let opts = [Opt::uri_path("snapshot"), Opt::q_block2(&q)];
                let token = if fresh {
                    Token::new(b"next").unwrap()
                } else {
                    owner
                };
                let request = Message::new(ty, Code::GET, MessageId::new(2))
                    .with_token(token)
                    .with_options(&opts);
                server.transport_mut().incoming = Some(peer.encode(&request));
                server
                    .poll_with(2100, |_, _| panic!("follow-up redispatched"))
                    .unwrap();
                if ty == Type::Confirmable {
                    ack(&mut server, 2);
                }
                for frame in &server.transport().output[..server.transport().len] {
                    let expected = if more { owner } else { token };
                    assert_eq!(decode(&frame.bytes[..frame.len]).unwrap().token(), expected);
                }
                match (more, szx) {
                    (false, _) => packets(&mut server, &peer, 10, 11, 5),
                    (true, 5) => packets(&mut server, &peer, 13, 20, 5),
                    _ => packets(&mut server, &peer, 26, 30, 4),
                }
                assert_eq!(server.next_timeout(), Some(4100));
                server.poll(4099).unwrap();
                assert_eq!(server.transport().len, 0);
                server.poll(4100).unwrap();
                if szx == 4 {
                    packets(&mut server, &peer, 30, 40, 4);
                    server.poll(6100).unwrap();
                    packets(&mut server, &peer, 40, 44, 4);
                } else {
                    if !more {
                        packets(&mut server, &peer, 13, 20, 5);
                        server.poll(6100).unwrap();
                    }
                    packets(&mut server, &peer, 20, 22, 5);
                }
                assert_eq!(server.next_timeout(), Some(16000));
                server.poll(16000).unwrap();
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

fn check_rejected_continue(ty: Type, busy: bool) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        let mut server = fixed_for(16000);
        let mut peer = Peer::new(&mut server, protected);
        let fresh = Token::new(b"next").unwrap();
        let repair = Token::new(b"repair").unwrap();
        without_allocating(|| {
            let owner = start_deferred_stream(&mut server, &mut peer);
            if busy {
                let blocks = [1, 11].map(|num| BlockValue::new(num, false, 5).unwrap().encode());
                let opts = [
                    Opt::uri_path("snapshot"),
                    Opt::q_block2(&blocks[0]),
                    Opt::q_block2(&blocks[1]),
                ];
                let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(2))
                    .with_token(repair)
                    .with_options(&opts);
                server.transport_mut().incoming = Some(peer.encode(&request));
                server
                    .poll_with(10, |_, _| panic!("repair redispatched"))
                    .unwrap();
                packets(&mut server, &peer, 1, 2, 5);
            }
            let due = server.next_timeout().unwrap();
            let q = BlockValue::new(if busy { 10 } else { 30 }, true, 5)
                .unwrap()
                .encode();
            let opts = [Opt::uri_path("snapshot"), Opt::q_block2(&q)];
            if busy && ty == Type::NonConfirmable && !protected {
                // A refusal on either active token could end its own transfer.
                for (mid, token) in [(4, owner), (5, repair)] {
                    let repeat = Message::new(ty, Code::GET, MessageId::new(mid))
                        .with_token(token)
                        .with_options(&opts);
                    server.transport_mut().incoming = Some(peer.encode(&repeat));
                    server
                        .poll_with(50 + u64::from(mid), |_, _| panic!("repeat redispatched"))
                        .unwrap();
                    assert!(server.transport_mut().take().is_none());
                    assert_eq!(server.next_timeout(), Some(due));
                }
            }
            let request = Message::new(ty, Code::GET, MessageId::new(3))
                .with_token(fresh)
                .with_options(&opts);
            server.transport_mut().incoming = Some(peer.encode(&request));
            server
                .poll_with(100, |_, _| panic!("Continue redispatched"))
                .unwrap();
            let frame = peer.open(server.transport_mut().take().expect("missing refusal"));
            let reply = decode(&frame.bytes[..frame.len]).unwrap();
            if ty == Type::Confirmable {
                assert_eq!(reply.ty(), Type::Acknowledgement);
                assert_eq!(reply.message_id(), MessageId::new(3));
            } else {
                assert_eq!(reply.ty(), Type::NonConfirmable);
            }
            assert_eq!(reply.token(), fresh);
            assert_eq!(
                reply.code(),
                if busy {
                    Code::SERVICE_UNAVAILABLE
                } else {
                    Code::BAD_REQUEST
                }
            );
            assert!(reply.q_block2().next().is_none());
            assert!(server.transport_mut().take().is_none());
            assert_eq!(server.next_timeout(), Some(due));
            if busy {
                server.poll(due).unwrap();
                let f = &server.transport().output[0];
                assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), repair);
                packets(&mut server, &peer, 11, 12, 5);
            }
            // Neither refusal consumes the stream or changes its next range.
            let next = server.next_timeout().unwrap();
            server.poll(next).unwrap();
            for frame in &server.transport().output[..server.transport().len] {
                assert_eq!(decode(&frame.bytes[..frame.len]).unwrap().token(), owner);
            }
            packets(&mut server, &peer, 10, 20, 5);
            server.poll(16000).unwrap();
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
        });
    }
}

#[test]
fn deferred_con_q2_continues_after_empty_ack_without_another_get() {
    con_q2_without_continue(true);
}

#[test]
fn immediate_con_q2_continues_after_empty_ack_without_another_get() {
    con_q2_without_continue(false);
}

fn con_q2_without_continue(deferred: bool) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for late in [false, true] {
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, protected);
            let q = BlockValue::new(0, true, 5).unwrap().encode();
            let options = [Opt::uri_path("large"), Opt::q_block2(&q)];
            let request = Message::new(Type::Confirmable, Code::GET, MessageId::new(110))
                .with_token(Token::new(b"orig").unwrap())
                .with_options(&options);
            without_allocating(|| {
                server.transport_mut().incoming = Some(peer.encode(&request));
                let mut handle = None;
                let reply = || {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                };
                server
                    .poll_with(0, |_, candidate| {
                        if deferred {
                            handle = Some(candidate.unwrap());
                            Response::deferred()
                        } else {
                            reply()
                        }
                    })
                    .unwrap();
                ack(&mut server, 110);
                if let Some(handle) = handle {
                    server.complete(handle, reply(), 1).unwrap();
                }
                packets(&mut server, &peer, 0, 10, 5);
                let due = if deferred { 2001 } else { 2000 };
                server.poll(due - 1).unwrap();
                assert_eq!(server.transport().len, 0);
                let at = if late { 8000 } else { due };
                server.poll(at).unwrap();
                packets(&mut server, &peer, 10, 20, 5);
                for tick in [at, at + 1, at + 1999] {
                    server.poll(tick).unwrap();
                    assert_eq!(server.transport().len, 0);
                }
                server.poll(at + 2000).unwrap();
                packets(&mut server, &peer, 20, 22, 5);
                if deferred {
                    assert_eq!(server.next_timeout(), Some(16000));
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
                } else {
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
                }
                server.poll(16000).unwrap();
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
                assert_eq!(server.transport().len, 0);
            });
        }
    }
}

fn check_non_q2_stream(withhold_continue: bool, deferred: bool) {
    thread_local! {
        static JITTER: Cell<u32> = const { Cell::new(0) };
    }
    fn sample(bytes: &mut [u8]) -> bool {
        bytes.fill(0);
        if bytes.len() == 4 {
            bytes.copy_from_slice(&JITTER.with(Cell::get).to_be_bytes());
        }
        true
    }
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for borrowed in [false, true] {
            JITTER.with(|value| value.set(437));
            let mut server = App::with_resources(
                Resources::<Buffers>::new()
                    .routes::<1>()
                    .block_wise::<true>()
                    .deferred::<2>(),
            )
            .allow_unprotected()
            .randomness(sample)
            .deferred_lifetime(13000)
            .bind(Io::default())
            .unwrap();
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"owner").unwrap();
            let repair = Token::new(b"repair").unwrap();
            let mut calls = 0;
            without_allocating(|| {
                let mut send = |server: &mut Server,
                                peer: &mut Peer,
                                mid,
                                at,
                                token,
                                values: &[(u32, bool)]| {
                    let blocks: [_; 6] = core::array::from_fn(|i| {
                        let (n, more) = values.get(i).copied().unwrap_or_default();
                        BlockValue::new(n, more, 5).unwrap().encode()
                    });
                    let mut opts = coaptic::message::OptionsBuilder::<7>::new();
                    opts.push(Opt::uri_path("object")).unwrap();
                    for block in &blocks[..values.len()] {
                        opts.push(Opt::q_block2(block)).unwrap();
                    }
                    let req = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                        .with_token(token)
                        .with_options(opts.as_slice());
                    server.transport_mut().incoming = Some(peer.encode(&req));
                    let reply = || {
                        let response = if borrowed {
                            Response::new(Code::CONTENT).payload_borrowed(&BODY)
                        } else {
                            Response::content(&BODY)
                        };
                        response
                            .etag(b"v1")
                            .location_query("item=2")
                            .echo(coaptic::message::Echo::new(b"challenge").unwrap())
                    };
                    let mut handle = None;
                    server
                        .poll_with(at, |_, candidate| {
                            calls += 1;
                            if deferred {
                                handle = Some(candidate.unwrap());
                                Response::deferred()
                            } else {
                                reply()
                            }
                        })
                        .unwrap();
                    if let Some(handle) = handle {
                        server.complete(handle, reply(), at).unwrap();
                    }
                };
                let take = |server: &mut Server, peer: &Peer, token, numbers: &[u32]| {
                    for &n in numbers {
                        let frame = peer.open(server.transport_mut().take().unwrap());
                        let msg = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(msg.token(), token);
                        assert_eq!(msg.code(), Code::CONTENT, "NUM {n}, protected {protected}");
                        assert_eq!(msg.location_query().next(), Some(Ok("item=2")));
                        assert_eq!(msg.echo(), Some(b"challenge".as_slice()));
                        assert_eq!(msg.etag().next(), Some(b"v1".as_slice()));
                        assert!(msg.observe().is_none());
                        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), n);
                        let offset = n as usize * 512;
                        assert_eq!(msg.payload(), &BODY[offset..offset + 512]);
                    }
                    assert_eq!(server.transport().len, 0);
                };
                send(&mut server, &mut peer, 1, 0, owner, &[(0, true)]);
                take(&mut server, &peer, owner, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
                assert_eq!(server.next_timeout(), Some(2437));
                if withhold_continue {
                    JITTER.with(|value| value.set(919));
                    server.poll(2436).unwrap();
                    assert_eq!(server.transport().len, 0);
                    server.poll(2440).unwrap();
                    take(
                        &mut server,
                        &peer,
                        owner,
                        &[10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
                    );
                    assert_eq!(server.next_timeout(), Some(4877));
                    server.poll(4876).unwrap();
                    assert_eq!(server.transport().len, 0);
                    server.poll(4877).unwrap();
                    take(&mut server, &peer, owner, &[20, 21]);
                    if deferred {
                        assert_eq!(server.next_timeout(), Some(13000));
                        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
                        server.poll(13000).unwrap();
                    }
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
                    assert_eq!(server.next_timeout(), None);
                    assert_eq!(calls, 1);
                    return;
                }
                send(
                    &mut server,
                    &mut peer,
                    2,
                    10,
                    Token::new(b"next").unwrap(),
                    &[(10, true)],
                );
                take(
                    &mut server,
                    &peer,
                    owner,
                    &[10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
                );
                send(
                    &mut server,
                    &mut peer,
                    3,
                    4010,
                    repair,
                    &[
                        (8, true),
                        (9, false),
                        (10, false),
                        (16, false),
                        (20, false),
                        (21, true),
                    ],
                );
                take(&mut server, &peer, repair, &[8, 9]);
                assert_eq!(server.next_timeout(), Some(6447));
                // Other exchanges and later sends draw different jitter. RFC
                // 9177 §7.2 keeps the first interval for this entire body.
                JITTER.with(|value| value.set(919));
                let busy = Token::new(b"busy").unwrap();
                send(
                    &mut server,
                    &mut peer,
                    4,
                    5000,
                    busy,
                    &[(2, false), (11, false)],
                );
                let frame = peer.open(server.transport_mut().take().unwrap());
                let refusal = decode(&frame.bytes[..frame.len]).unwrap();
                assert_eq!(refusal.code(), Code::SERVICE_UNAVAILABLE);
                assert_eq!(refusal.token(), busy);
                #[cfg(feature = "oscore")]
                if let Some(context) = peer.context.as_mut() {
                    assert!(context.take(busy).is_some());
                }
                assert_eq!(server.next_timeout(), Some(6447));
                server.poll(6446).unwrap();
                assert_eq!(server.transport().len, 0);
                server.poll(6449).unwrap();
                take(&mut server, &peer, repair, &[10, 16]);
                assert_eq!(server.next_timeout(), Some(8886));
                server.poll(8885).unwrap();
                assert_eq!(server.transport().len, 0);
                server.poll(8886).unwrap();
                take(&mut server, &peer, repair, &[20, 21]);
                send(
                    &mut server,
                    &mut peer,
                    5,
                    12012,
                    Token::new(b"end").unwrap(),
                    &[(20, true)],
                );
                take(&mut server, &peer, owner, &[20, 21]);
                assert_eq!(calls, 1);
                if deferred {
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
                    server.poll(13000).unwrap();
                }
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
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
            #[cfg(feature = "oscore")]
            if !initial_repeated {
                peer.stream = peer.stream_binding(Token::new(b"owner").unwrap());
            }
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
fn immediate_get_q2_repairs_first_block_on_a_fresh_token() {
    first_block_repair(Code::GET, false);
}

#[test]
fn deferred_get_q2_repairs_first_block_on_a_fresh_token() {
    first_block_repair(Code::GET, true);
}

#[test]
fn immediate_fetch_q2_repairs_first_block_on_a_fresh_token() {
    first_block_repair(Code::FETCH, false);
}

#[test]
fn deferred_fetch_q2_repairs_first_block_on_a_fresh_token() {
    first_block_repair(Code::FETCH, true);
}

fn first_block_repair(method: Code, deferred: bool) {
    for ty in [Type::NonConfirmable, Type::Confirmable] {
        for protected in [false, true] {
            if protected && !cfg!(feature = "oscore") {
                continue;
            }
            let mut server = fixed_for(12000);
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"initial").unwrap();
            let request = |peer: &mut Peer, mid, token, more, repeated| {
                let q = BlockValue::new(0, more, 5).unwrap().encode();
                let next = BlockValue::new(1, false, 5).unwrap().encode();
                let format = ContentFormat::CBOR.encode();
                let mut opts = coaptic::message::OptionsBuilder::<4>::new();
                opts.push(Opt::uri_path("selected")).unwrap();
                let body = if method == Code::FETCH {
                    opts.push(Opt::content_format(&format)).unwrap();
                    &b"query"[..]
                } else {
                    &[]
                };
                opts.push(Opt::q_block2(&q)).unwrap();
                if repeated {
                    opts.push(Opt::q_block2(&next)).unwrap();
                }
                peer.encode(
                    &Message::new(ty, method, MessageId::new(mid))
                        .with_token(token)
                        .with_options(opts.as_slice())
                        .with_payload(body),
                )
            };
            without_allocating(|| {
                server.transport_mut().incoming = Some(request(&mut peer, 1, owner, true, false));
                let reply = || {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                };
                let mut handle = None;
                server
                    .poll_with(0, |_, candidate| {
                        if deferred {
                            handle = Some(candidate.unwrap());
                            Response::deferred()
                        } else {
                            reply()
                        }
                    })
                    .unwrap();
                if ty == Type::Confirmable {
                    ack(&mut server, 1);
                }
                if let Some(handle) = handle {
                    server.complete(handle, reply(), 1).unwrap();
                }
                packets(&mut server, &peer, 0, 10, 5);
                for (mid, at, repeated) in [(2u16, 50, false), (3, 250, true)] {
                    let repair = Token::new(&mid.to_be_bytes()).unwrap();
                    server.transport_mut().incoming =
                        Some(request(&mut peer, mid, repair, false, repeated));
                    server
                        .poll_with(at, |_, _| panic!("first-block repair redispatched"))
                        .unwrap();
                    if ty == Type::Confirmable {
                        ack(&mut server, mid);
                    }
                    for f in &server.transport().output[..server.transport().len] {
                        assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), repair);
                    }
                    packets(&mut server, &peer, 0, if repeated { 2 } else { 1 }, 5);
                    assert_eq!(server.next_timeout(), Some(at + 2000));
                }
                // NUM=0 with M set still begins an independent whole read.
                let fresh = Token::new(b"new").unwrap();
                server.transport_mut().incoming = Some(request(&mut peer, 4, fresh, true, false));
                server
                    .poll_with(500, |_, _| Response::content(b"new"))
                    .unwrap();
                let f = peer.open(server.transport_mut().take().unwrap());
                let message = decode(&f.bytes[..f.len]).unwrap();
                assert_eq!(message.token(), fresh);
                assert_eq!(message.payload(), b"new");
                assert_eq!(server.next_timeout(), Some(2250));
                server.poll(2249).unwrap();
                assert_eq!(server.transport().len, 0);
                server.poll(2250).unwrap();
                for f in &server.transport().output[..server.transport().len] {
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), owner);
                }
                packets(&mut server, &peer, 10, 20, 5);
                server.poll(4250).unwrap();
                packets(&mut server, &peer, 20, 22, 5);
                server.poll(12000).unwrap();
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn immediate_fetch_q2_out_of_range_repair_preserves_stream() {
    check_rejected_repair(false, None, Some(b"filter"));
    check_rejected_repair(false, None, None);
}

#[test]
fn deferred_fetch_q2_out_of_range_repair_preserves_stream() {
    check_rejected_repair(true, None, Some(b"filter"));
    check_rejected_repair(true, None, None);
}

#[test]
fn immediate_fetch_q2_out_of_range_repair_in_list_is_atomic() {
    // Validate both the single-set path and a paced list spanning sets.
    check_rejected_repair(false, Some(20), None);
    check_rejected_repair(false, Some(3), None);
}

fn check_rejected_repair(deferred: bool, prefix: Option<u32>, validator: Option<&[u8]>) {
    check_past_end(
        Code::FETCH,
        deferred,
        prefix,
        validator,
        BlockValue::new(22, false, 5).unwrap(),
    );
}

#[test]
fn immediate_get_q2_past_end_continue_preserves_stream() {
    check_past_end(
        Code::GET,
        false,
        None,
        None,
        BlockValue::new(30, true, 5).unwrap(),
    );
}

#[test]
fn immediate_fetch_q2_past_end_continue_preserves_stream() {
    check_past_end(
        Code::FETCH,
        false,
        None,
        None,
        BlockValue::new(30, true, 5).unwrap(),
    );
}

#[test]
fn deferred_fetch_q2_past_end_continue_preserves_stream() {
    check_past_end(
        Code::FETCH,
        true,
        None,
        None,
        BlockValue::new(30, true, 5).unwrap(),
    );
}

fn check_past_end(
    method: Code,
    deferred: bool,
    prefix: Option<u32>,
    validator: Option<&[u8]>,
    past_end: BlockValue,
) {
    for ty in [Type::Confirmable, Type::NonConfirmable] {
        for protected in [false, true] {
            if protected && !cfg!(feature = "oscore") {
                continue;
            }
            let mut server: Server = App::with_resources(
                Resources::<Buffers>::new()
                    .routes::<1>()
                    .block_wise::<true>()
                    .deferred::<2>(),
            )
            .allow_unprotected()
            .randomness(|bytes| {
                bytes.fill(0);
                if bytes.len() == 4 {
                    bytes.copy_from_slice(&625u32.to_be_bytes());
                }
                true
            })
            .deferred_lifetime(12000)
            .bind(Io::default())
            .unwrap();
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"original").unwrap();
            let repair = Token::new(b"gap").unwrap();
            let request = |peer: &mut Peer, mid, token, initial| {
                let format = ContentFormat::CBOR.encode();
                let first = BlockValue::new(0, true, 5).unwrap().encode();
                let valid = prefix.map(|num| BlockValue::new(num, false, 5).unwrap().encode());
                let past = past_end.encode();
                let mut options = coaptic::message::OptionsBuilder::<5>::new();
                if let Some(value) = validator {
                    options.push(Opt::etag(value)).unwrap();
                }
                options.push(Opt::uri_path("series")).unwrap();
                let payload = if method == Code::FETCH {
                    options.push(Opt::content_format(&format)).unwrap();
                    &b"selection"[..]
                } else {
                    &[]
                };
                if initial {
                    options.push(Opt::q_block2(&first)).unwrap();
                } else {
                    if let Some(value) = valid.as_ref() {
                        options.push(Opt::q_block2(value)).unwrap();
                    }
                    options.push(Opt::q_block2(&past)).unwrap();
                }
                peer.encode(
                    &Message::new(ty, method, MessageId::new(mid))
                        .with_token(token)
                        .with_options(options.as_slice())
                        .with_payload(payload),
                )
            };
            without_allocating(|| {
                server.transport_mut().incoming = Some(request(&mut peer, 1, owner, true));
                let mut handle = None;
                let reply = || {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                };
                server
                    .poll_with(10, |_, candidate| {
                        if deferred {
                            handle = Some(candidate.unwrap());
                            Response::deferred()
                        } else {
                            reply()
                        }
                    })
                    .unwrap();
                if ty == Type::Confirmable {
                    ack(&mut server, 1);
                }
                if let Some(handle) = handle {
                    server.complete(handle, reply(), 10).unwrap();
                }
                packets(&mut server, &peer, 0, 10, 5);
                for (mid, due, start, end) in [(2, 2635, 10, 20), (3, 5260, 20, 22)] {
                    assert_eq!(server.next_timeout(), Some(due));
                    server.transport_mut().incoming = Some(request(&mut peer, mid, repair, false));
                    server
                        .poll_with(due - 1, |_, _| panic!("invalid repair redispatched"))
                        .unwrap();
                    let frame = peer.open(server.transport_mut().take().unwrap());
                    let refusal = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(refusal.code(), Code::BAD_REQUEST);
                    assert_eq!(refusal.token(), repair);
                    if ty == Type::Confirmable {
                        assert_eq!(refusal.ty(), Type::Acknowledgement);
                        assert_eq!(refusal.message_id(), MessageId::new(mid));
                    } else {
                        assert_eq!(refusal.ty(), Type::NonConfirmable);
                    }
                    assert!(refusal.q_block2().next().is_none());
                    assert!(refusal.size2().is_none());
                    assert_eq!(server.transport().len, 0);
                    assert_eq!(server.next_timeout(), Some(due));
                    server.poll(due).unwrap();
                    for f in &server.transport().output[..server.transport().len] {
                        assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), owner);
                    }
                    packets(&mut server, &peer, start, end, 5);
                }
                assert_eq!(
                    server.storage_usage().tx_body.unwrap().occupied,
                    usize::from(deferred)
                );
                server.poll(12010).unwrap();
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn immediate_fetch_q2_advances_if_continue_is_lost() {
    check_fetch_stream(false, false);
}

#[test]
fn deferred_fetch_q2_advances_if_continue_is_lost() {
    check_fetch_stream(true, false);
}

#[test]
fn immediate_fetch_q2_fresh_continue_selects_the_query() {
    check_fetch_stream(false, true);
}

#[test]
fn deferred_fetch_q2_fresh_continue_selects_the_query() {
    check_fetch_stream(true, true);
}

fn check_fetch_stream(deferred: bool, explicit: bool) {
    for ty in [Type::NonConfirmable, Type::Confirmable] {
        for protected in [false, true] {
            if protected && !cfg!(feature = "oscore") {
                continue;
            }
            let mut server = fixed_for(16000);
            let mut peer = Peer::new(&mut server, protected);
            let owner = Token::new(b"owner").unwrap();
            let request = |peer: &mut Peer, mid, token, num, more, body: &[u8]| {
                let q = BlockValue::new(num, more, 5).unwrap().encode();
                let format = ContentFormat::CBOR.encode();
                let opts = [
                    Opt::etag(b"filter"),
                    Opt::uri_path("series"),
                    Opt::content_format(&format),
                    Opt::q_block2(&q),
                ];
                peer.encode(
                    &Message::new(ty, Code::FETCH, MessageId::new(mid))
                        .with_token(token)
                        .with_options(&opts)
                        .with_payload(body),
                )
            };
            without_allocating(|| {
                let query = b"selection";
                server.transport_mut().incoming =
                    Some(request(&mut peer, 1, owner, 0, true, query));
                #[cfg(feature = "oscore")]
                {
                    peer.stream = peer.stream_binding(owner);
                }
                let mut handle = None;
                let reply = || {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                };
                server
                    .poll_with(0, |req, candidate| {
                        assert_eq!(req.payload(), query);
                        if deferred {
                            handle = Some(candidate.unwrap());
                            Response::deferred()
                        } else {
                            reply()
                        }
                    })
                    .unwrap();
                if ty == Type::Confirmable {
                    ack(&mut server, 1);
                }
                if let Some(handle) = handle {
                    server.complete(handle, reply(), 1).unwrap();
                }
                packets(&mut server, &peer, 0, 10, 5);
                let due = if deferred { 2001 } else { 2000 };
                let at = if explicit {
                    // A different query of the same length cannot read this
                    // snapshot, even when reusing the original token.
                    server.transport_mut().incoming =
                        Some(request(&mut peer, 3, owner, 10, true, b"selectioN"));
                    server
                        .poll_with(20, |_, _| panic!("wrong query redispatched"))
                        .unwrap();
                    #[cfg(feature = "oscore")]
                    let stream = peer.stream.take();
                    let frame = peer.open(server.transport_mut().take().unwrap());
                    #[cfg(feature = "oscore")]
                    {
                        peer.stream = stream;
                    }
                    let error = decode(&frame.bytes[..frame.len]).unwrap();
                    assert_eq!(error.code(), Code::BAD_REQUEST);
                    assert_eq!(error.token(), owner);
                    assert!(error.q_block2().next().is_none());
                    assert_eq!(server.next_timeout(), Some(due));

                    let repair = Token::new(b"repair").unwrap();
                    server.transport_mut().incoming =
                        Some(request(&mut peer, 4, repair, 3, false, query));
                    server
                        .poll_with(50, |_, _| panic!("FETCH repair redispatched"))
                        .unwrap();
                    if ty == Type::Confirmable {
                        ack(&mut server, 4);
                    }
                    let f = &server.transport().output[0];
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), repair);
                    packets(&mut server, &peer, 3, 4, 5);

                    let next = Token::new(b"next").unwrap();
                    server.transport_mut().incoming =
                        Some(request(&mut peer, 2, next, 10, true, query));
                    server
                        .poll_with(100, |_, _| panic!("FETCH Continue redispatched"))
                        .unwrap();
                    if ty == Type::Confirmable {
                        ack(&mut server, 2);
                    }
                    100
                } else {
                    assert_eq!(server.next_timeout(), Some(due));
                    server.poll(due - 1).unwrap();
                    assert_eq!(server.transport().len, 0);
                    server.poll(due).unwrap();
                    due
                };
                for f in &server.transport().output[..server.transport().len] {
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().token(), owner);
                }
                packets(&mut server, &peer, 10, 20, 5);
                server.poll(at + 1999).unwrap();
                assert_eq!(server.transport().len, 0);
                server.poll(at + 2000).unwrap();
                packets(&mut server, &peer, 20, 22, 5);
                assert_eq!(
                    server.storage_usage().tx_body.unwrap().occupied,
                    usize::from(deferred)
                );
                server.poll(16000).unwrap();
                assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            });
        }
    }
}

#[test]
fn immediate_fetch_q2_spare_query_storage_refuses_then_recovers() {
    let mut server = fixed_for(16000);
    let mut peer = Peer::new(&mut server, false);
    let q = BlockValue::new(0, true, 5).unwrap();
    let reply = || {
        Response::new(Code::CONTENT)
            .payload_borrowed(&BODY)
            .etag(b"snapshot")
            .content_format(ContentFormat::OCTET_STREAM)
    };
    without_allocating(|| {
        // The borrowed representation leaves 1,024 bytes of spare storage.
        // A query larger than both bounds must fail before any partial set.
        server.transport_mut().incoming =
            Some(peer.custom(1, Code::FETCH, "series", &[q], false, None, &[1; 1100]));
        server.poll_with(0, |_, _| reply()).unwrap();
        let frame = server.transport_mut().take().unwrap();
        let refused = decode(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(refused.code(), Code::SERVICE_UNAVAILABLE);
        assert_eq!(refused.ty(), Type::Acknowledgement);
        assert_eq!(refused.message_id(), MessageId::new(1));
        assert!(refused.q_block2().next().is_none());
        assert!(server.transport_mut().take().is_none());
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);

        let mut query = [2; 600];
        server.transport_mut().incoming =
            Some(peer.custom(2, Code::FETCH, "series", &[q], false, None, &query));
        server.poll_with(10, |_, _| reply()).unwrap();
        ack(&mut server, 2);
        packets(&mut server, &peer, 0, 10, 5);
        let next = BlockValue::new(10, true, 5).unwrap();
        for mid in [3, 4] {
            query[599] = if mid == 3 { 3 } else { 2 };
            server.transport_mut().incoming =
                Some(peer.custom(mid, Code::FETCH, "series", &[next], false, None, &query));
            server
                .poll_with(20 + u64::from(mid), |_, _| panic!("query redispatched"))
                .unwrap();
            if mid == 3 {
                let f = server.transport_mut().take().unwrap();
                assert_eq!(decode(&f.bytes[..f.len]).unwrap().code(), Code::BAD_REQUEST);
                assert_eq!(server.next_timeout(), Some(2010));
            } else {
                ack(&mut server, mid);
                packets(&mut server, &peer, 10, 20, 5);
            }
        }
        server.poll(2024).unwrap();
        packets(&mut server, &peer, 20, 22, 5);
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
    });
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
        let mut server = fixed_for(6000);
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
            let elapsed = if repeated {
                packets(&mut server, &peer, 9, 10, 6);
                wait_for_set(&mut server, 5);
                2000
            } else {
                0
            };
            packets(&mut server, &peer, 10, 11, 6);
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
                    .poll_with(elapsed + u64::from(mid), |_, _| {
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
                .poll_with(elapsed + 10, |_, _| {
                    panic!("recovered selection cannot redispatch")
                })
                .unwrap();
            ack(&mut server, 10);
            if repeated {
                packets(&mut server, &peer, 9, 10, 6);
                wait_for_set(&mut server, elapsed + 10);
            }
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}

#[test]
fn deferred_fetch_repairs_a_partial_first_set_before_completion_retry() {
    pending_read_repair(Code::FETCH);
}

#[test]
fn deferred_get_repairs_a_partial_first_set_before_completion_retry() {
    pending_read_repair(Code::GET);
}

fn pending_read_repair(method: Code) {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for validator in [None, Some(&b"filter"[..])] {
            for stop in [3, 9] {
                let mut server = fixed_for(12000);
                let mut peer = Peer::new(&mut server, protected);
                let owner = Token::new(b"owner").unwrap();
                let repair = Token::new(b"repair").unwrap();
                let request = |peer: &mut Peer, mid, token, num, more| {
                    let mut options = coaptic::message::OptionsBuilder::<10>::new();
                    if let Some(tag) = validator {
                        options.push(Opt::etag(tag)).unwrap();
                    }
                    options.push(Opt::uri_path("series")).unwrap();
                    let format = ContentFormat::CBOR.encode();
                    let payload = if method == Code::FETCH {
                        options.push(Opt::content_format(&format)).unwrap();
                        &b"selection"[..]
                    } else {
                        &[]
                    };
                    let values: [_; 7] = core::array::from_fn(|i| {
                        BlockValue::new(num + i as u32, more, 5).unwrap().encode()
                    });
                    let count = if more { 1 } else { 10 - num as usize };
                    for value in &values[..count] {
                        options.push(Opt::q_block2(value)).unwrap();
                    }
                    peer.encode(
                        &Message::new(Type::NonConfirmable, method, MessageId::new(mid))
                            .with_token(token)
                            .with_options(options.as_slice())
                            .with_payload(payload),
                    )
                };
                let reply = || {
                    Response::content(&BODY)
                        .etag(b"snapshot")
                        .content_format(ContentFormat::OCTET_STREAM)
                };
                without_allocating(|| {
                    server.transport_mut().incoming = Some(request(&mut peer, 1, owner, 0, true));
                    #[cfg(feature = "oscore")]
                    {
                        peer.stream = peer.stream_binding(owner);
                    }
                    let mut handle = None;
                    server
                        .poll_with(10, |_, candidate| {
                            handle = candidate;
                            Response::deferred()
                        })
                        .unwrap();
                    let handle = handle.unwrap();
                    server.transport_mut().fail_at = Some(stop as usize + 1);
                    assert!(matches!(
                        server.complete(handle, reply(), 11),
                        Err(coaptic::app::Error::Io(_))
                    ));
                    packets(&mut server, &peer, 0, stop, 5);
                    assert_eq!(server.next_timeout(), Some(12010));

                    for (mid, token, start, end, more) in [
                        (2, repair, stop, 10, false),
                        (3, Token::new(b"next").unwrap(), 10, 20, true),
                        (4, Token::new(b"last").unwrap(), 20, 22, true),
                    ] {
                        server.transport_mut().incoming =
                            Some(request(&mut peer, mid, token, start, more));
                        server
                            .poll_with(109 + u64::from(mid), |_, _| {
                                panic!("partial deferred read redispatched at {start}")
                            })
                            .unwrap();
                        for f in &server.transport().output[..server.transport().len] {
                            assert_eq!(
                                decode(&f.bytes[..f.len]).unwrap().token(),
                                if more { owner } else { repair }
                            );
                        }
                        packets(&mut server, &peer, start, end, 5);
                        assert_eq!(server.next_timeout(), Some(12010));
                    }
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
                    if stop == 9 {
                        // Serving follow-ups must leave the local handle retryable.
                        server.complete(handle, reply(), 200).unwrap();
                        packets(&mut server, &peer, 0, 10, 5);
                    }
                    server.poll(12010).unwrap();
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
                    assert!(server.transport_mut().take().is_none());
                });
            }
        }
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
        #[cfg(feature = "oscore")]
        stream: None,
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
fn immediate_con_q2_fresh_repair_cannot_redispatch_or_displace_one_owner() {
    use coaptic::storage::{BlockKey, BodyTag, profiles};
    static DATA: [u8; 184] = [0xa5; 184];
    enum Finish {
        Send,
        Fail,
        Expire,
    }
    for method in [Code::GET, Code::FETCH] {
        for preloaded in [false, true] {
            for finish in [Finish::Send, Finish::Fail, Finish::Expire] {
                let mut app = App::profile::<profiles::Constrained>()
                    .block_wise::<true>()
                    .allow_unprotected()
                    .deterministic_for_tests()
                    .bind(Io::default())
                    .unwrap();
                assert_eq!(app.engine_mut().capacities().tx_body_slots, Some(1));
                let owner = Token::new(b"A").unwrap();
                let fresh = Token::new(b"B").unwrap();
                let key = BlockKey::new(owner, PEER).with_identity(BodyTag::new(b"v1").unwrap());
                let original = preloaded.then(|| {
                    let id = app.engine_mut().start_q_block2(key, &DATA, 0).unwrap();
                    (id, app.engine_mut().tx_body_transfer(id).unwrap())
                });
                let a = BlockValue::new(8, false, 0).unwrap().encode();
                let b = BlockValue::new(10, false, 0).unwrap().encode();
                let format = ContentFormat::CBOR.encode();
                let request = |mid, token, path: &str, payload: &[u8]| {
                    let mut opts = coaptic::message::OptionsBuilder::<4>::new();
                    opts.push(Opt::uri_path(path)).unwrap();
                    if method == Code::FETCH {
                        opts.push(Opt::content_format(&format)).unwrap();
                    }
                    if !matches!(mid, 6 | 7) {
                        opts.push(Opt::q_block2(&a)).unwrap();
                    }
                    if mid == 1 {
                        opts.push(Opt::q_block2(&b)).unwrap();
                    }
                    let msg = Message::new(
                        if matches!(mid, 1 | 4 | 6) {
                            Type::Confirmable
                        } else {
                            Type::NonConfirmable
                        },
                        method,
                        MessageId::new(mid),
                    )
                    .with_token(token)
                    .with_options(opts.as_slice())
                    .with_payload(payload);
                    let mut frame = Frame::default();
                    frame.len = encode(&msg, &mut frame.bytes).unwrap();
                    frame
                };
                let payload = if method == Code::FETCH {
                    b"query".as_slice()
                } else {
                    &[]
                };
                without_allocating(|| {
                    app.transport_mut().incoming = Some(request(1, owner, "value", payload));
                    app.poll_with(0, |_, _| Response::content(&DATA).etag(b"v1"))
                        .unwrap();
                    let ack = app.transport_mut().take().unwrap();
                    assert!(decode(&ack.bytes[..ack.len]).unwrap().is_empty_ack());
                    let data = app.transport_mut().take().unwrap();
                    assert_eq!(
                        decode(&data.bytes[..data.len])
                            .unwrap()
                            .q_block2()
                            .next()
                            .unwrap()
                            .unwrap()
                            .num(),
                        8
                    );
                    app.transport_mut().incoming = Some(request(2, fresh, "value", payload));
                    app.poll_with(1, |_, _| panic!("busy repair redispatched"))
                        .unwrap();
                    let f = app.transport_mut().take().unwrap();
                    let refused = decode(&f.bytes[..f.len]).unwrap();
                    assert_eq!(refused.token(), fresh);
                    assert_eq!(refused.code(), Code::SERVICE_UNAVAILABLE);
                    assert_eq!(app.next_timeout(), Some(2000));
                    let (path, other) = if method == Code::FETCH {
                        ("value", b"other".as_slice())
                    } else {
                        ("other", payload)
                    };
                    app.transport_mut().incoming = Some(request(3, fresh, path, other));
                    app.poll_with(2, |_, _| Response::bad_request()).unwrap();
                    let f = app.transport_mut().take().unwrap();
                    assert_eq!(decode(&f.bytes[..f.len]).unwrap().code(), Code::BAD_REQUEST);
                    // Reusing the active token without a block selector
                    // cannot restart the original window or run a handler.
                    for mid in [6, 7] {
                        app.transport_mut().incoming = Some(request(mid, owner, path, other));
                        app.poll_with(3, |_, _| panic!("active token redispatched"))
                            .unwrap();
                        if mid == 6 {
                            let f = app.transport_mut().take().unwrap();
                            let refused = decode(&f.bytes[..f.len]).unwrap();
                            assert_eq!(refused.ty(), Type::Acknowledgement);
                            assert_eq!(refused.token(), owner);
                            assert_eq!(refused.code(), Code::SERVICE_UNAVAILABLE);
                        }
                        assert_eq!(app.transport().len, 0);
                        assert_eq!(app.next_timeout(), Some(2000));
                    }
                    match finish {
                        Finish::Send => {
                            // A different selection can dispatch, but a tagged
                            // success needs the sole slot just as A is due.
                            app.transport_mut().incoming = Some(request(4, fresh, path, other));
                            app.poll_with(2000, |_, _| Response::content(&DATA).etag(b"v2"))
                                .unwrap();
                            let f = app.transport_mut().take().unwrap();
                            let busy = decode(&f.bytes[..f.len]).unwrap();
                            assert_eq!(busy.code(), Code::SERVICE_UNAVAILABLE);
                            assert_eq!(busy.ty(), Type::Acknowledgement);
                            assert_eq!(busy.message_id(), MessageId::new(4));
                            assert_eq!(busy.token(), fresh);
                            assert!(busy.q_block2().next().is_none());
                            let f = app.transport_mut().take().unwrap();
                            let tail = decode(&f.bytes[..f.len]).unwrap();
                            assert_eq!(tail.token(), owner);
                            assert_eq!(tail.q_block2().next().unwrap().unwrap().num(), 10);
                            if !preloaded {
                                app.transport_mut().incoming = Some(request(5, fresh, path, other));
                                app.poll_with(2001, |_, _| Response::content(&DATA).etag(b"v2"))
                                    .unwrap();
                                let f = app.transport_mut().take().unwrap();
                                let retry = decode(&f.bytes[..f.len]).unwrap();
                                assert_eq!(retry.code(), Code::CONTENT);
                                assert_eq!(retry.token(), fresh);
                                assert_eq!(retry.q_block2().next().unwrap().unwrap().num(), 8);
                            }
                        }
                        Finish::Fail => {
                            app.transport_mut().fail_at = Some(app.transport().sends + 1);
                            assert!(matches!(app.poll(2000), Err(coaptic::app::Error::Io(_))));
                            app.poll(4000).unwrap();
                        }
                        Finish::Expire => app.poll(247000).unwrap(),
                    }
                    assert_eq!(app.transport().len, 0);
                    if let Some((id, before)) = original {
                        assert_eq!(app.engine_mut().tx_body_transfer(id), Some(before));
                    } else {
                        assert_eq!(app.storage_usage().tx_body.unwrap().occupied, 0);
                    }
                });
            }
        }
    }
}

#[test]
fn due_q2_set_survives_competing_classic_reads() {
    use coaptic::storage::profiles;
    static DATA: [u8; 1200] = [0x42; 1200];
    for (classic, separate) in [(true, false), (false, false), (false, true)] {
        let mut app = App::profile::<profiles::Constrained>()
            .block_wise::<true>()
            .allow_unprotected()
            .deterministic_for_tests()
            .bind(Io::default())
            .unwrap();
        let owner = Token::new(b"A").unwrap();
        let other = Token::new(b"B").unwrap();
        let a = BlockValue::new(8, false, 0).unwrap().encode();
        let b = BlockValue::new(10, false, 0).unwrap().encode();
        let frame = |mid, token, opts: &[Opt<'_>]| {
            let mut f = Frame::default();
            let msg = Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
                .with_token(token)
                .with_options(opts);
            f.len = encode(&msg, &mut f.bytes).unwrap();
            f
        };
        without_allocating(|| {
            app.transport_mut().incoming = Some(frame(
                1,
                owner,
                &[Opt::uri_path("q"), Opt::q_block2(&a), Opt::q_block2(&b)],
            ));
            app.poll_with(0, |_, _| Response::content(&DATA).etag(b"A"))
                .unwrap();
            assert_eq!(app.transport().len, 2);
            app.transport_mut().take().unwrap();
            app.transport_mut().take().unwrap();
            let block = BlockValue::new(0, false, 0).unwrap().encode();
            let opts = [Opt::uri_path("classic"), Opt::block2(&block)];
            app.transport_mut().incoming =
                Some(frame(2, other, &opts[..if classic { 2 } else { 1 }]));
            app.poll_with(2000, |_, _| {
                let bytes = if classic {
                    &DATA[..184]
                } else {
                    DATA.as_slice()
                };
                let reply = Response::content(bytes).etag(b"B");
                if separate { reply.separate() } else { reply }
            })
            .unwrap();
            if separate {
                let f = app.transport_mut().take().unwrap();
                assert!(decode(&f.bytes[..f.len]).unwrap().is_empty_ack());
            }
            let f = app.transport_mut().take().unwrap();
            let reply = decode(&f.bytes[..f.len]).unwrap();
            assert_eq!(reply.code(), Code::SERVICE_UNAVAILABLE);
            assert_eq!(reply.token(), other);
            assert_eq!(
                reply.ty(),
                if separate {
                    Type::NonConfirmable
                } else {
                    Type::Acknowledgement
                }
            );
            assert!(reply.block2().is_none());
            let f = app.transport_mut().take().unwrap();
            let tail = decode(&f.bytes[..f.len]).unwrap();
            assert_eq!(tail.token(), owner);
            assert_eq!(tail.q_block2().next().unwrap().unwrap().num(), 10);
            assert_eq!(app.transport().len, 0);
            assert_eq!(app.storage_usage().tx_body.unwrap().occupied, 0);
        });
    }
}

#[test]
fn duplicate_non_fetch_does_not_interrupt_timed_q2_selection() {
    let mut server = fixed();
    let mut peer = Peer::new(&mut server, false);
    let first = BlockValue::new(9, false, 6).unwrap().encode();
    let last = BlockValue::new(10, false, 6).unwrap().encode();
    let format = ContentFormat::CBOR.encode();
    let options = [
        Opt::uri_path("snapshot"),
        Opt::content_format(&format),
        Opt::q_block2(&first),
        Opt::q_block2(&last),
    ];
    let request = peer.encode(
        &Message::new(Type::NonConfirmable, Code::FETCH, MessageId::new(10))
            .with_token(Token::new(b"owner").unwrap())
            .with_options(&options)
            .with_payload(b"query"),
    );
    without_allocating(|| {
        server.transport_mut().incoming = Some(request);
        server
            .poll_with(0, |request, _| {
                assert_eq!(request.payload(), b"query");
                Response::content(&BODY)
                    .etag(b"snapshot")
                    .content_format(ContentFormat::OCTET_STREAM)
            })
            .unwrap();
        packets(&mut server, &peer, 9, 10, 6);
        server.transport_mut().incoming = Some(request);
        server
            .poll_with(900, |_, _| panic!("duplicate FETCH redispatched"))
            .unwrap();
        assert_eq!(
            server.transport().len,
            0,
            "duplicate must not end the selection"
        );
        assert_eq!(server.next_timeout(), Some(2000));
        server.poll(2000).unwrap();
        packets(&mut server, &peer, 10, 11, 6);
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
    });
}

#[test]
fn immediate_con_q2_sets_keep_ack_and_reply_options_until_release() {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        for separate in [false, true] {
            for fail in [false, true] {
                let mut server = fixed();
                let mut peer = Peer::new(&mut server, protected);
                without_allocating(|| {
                    let blocks = [
                        BlockValue::new(9, false, 5).unwrap(),
                        BlockValue::new(11, false, 5).unwrap(),
                        BlockValue::new(20, false, 5).unwrap(),
                    ];
                    let request = peer.custom(1, Code::GET, "snapshot", &blocks, false, None, b"");
                    server.transport_mut().incoming = Some(request);
                    server
                        .poll_with(5, |_, _| {
                            let reply = Response::content(&BODY)
                                .etag(b"snapshot")
                                .location_path("part")
                                .location_query("version=1")
                                .echo(coaptic::message::Echo::new(b"challenge").unwrap());
                            if separate { reply.separate() } else { reply }
                        })
                        .unwrap();
                    ack(&mut server, 1);
                    let take = |server: &mut Server, num: u32| {
                        let frame = peer.open(server.transport_mut().take().unwrap());
                        let reply = decode(&frame.bytes[..frame.len]).unwrap();
                        assert_eq!(reply.ty(), Type::NonConfirmable);
                        assert_eq!(reply.code(), Code::CONTENT);
                        assert_eq!(reply.token().as_bytes(), b"owner");
                        assert_eq!(reply.location_path().next(), Some(Ok("part")));
                        assert_eq!(reply.location_query().next(), Some(Ok("version=1")));
                        assert_eq!(reply.echo(), Some(b"challenge".as_slice()));
                        assert_eq!(reply.etag().next(), Some(b"snapshot".as_slice()));
                        assert_eq!(reply.size2(), Some(Ok(BODY.len() as u32)));
                        assert_eq!(
                            reply.q_block2().next(),
                            Some(Ok(BlockValue::new(num, true, 5).unwrap()))
                        );
                        let offset = num as usize * 512;
                        assert_eq!(reply.payload(), &BODY[offset..offset + 512]);
                        assert_eq!(server.transport().len, 0);
                        reply.message_id()
                    };
                    let first = take(&mut server, 9);
                    server.transport_mut().incoming = Some(request);
                    server
                        .poll_with(9, |_, _| panic!("duplicate CON redispatched"))
                        .unwrap();
                    ack(&mut server, 1);
                    assert_eq!(server.transport().len, 0);
                    assert_eq!(server.next_timeout(), Some(2005));
                    server.poll(2005).unwrap();
                    let second = take(&mut server, 11);
                    assert_ne!(first, second);
                    assert_eq!(server.next_timeout(), Some(4005));
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
                    if fail {
                        server.transport_mut().fail_at = Some(server.transport().sends + 1);
                        assert!(matches!(server.poll(4005), Err(coaptic::app::Error::Io(_))));
                        assert_eq!(server.transport().len, 0);
                    } else {
                        server.poll(4005).unwrap();
                        let third = take(&mut server, 20);
                        assert_ne!(second, third);
                        assert_ne!(first, third);
                    }
                    assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
                    server.poll(6005).unwrap();
                    assert_eq!(server.transport().len, 0);
                });
            }
        }
    }
}

#[test]
fn deferred_q2_extended_repair_refuses_before_partial_delivery_then_recovers() {
    use coaptic::message::{decode_with_token, extended};
    type Wide = extended::Token<509>;
    coaptic::memory_profile! { RepairBuffers {
        token: Wide,
        rx_datagram: (2, 640), tx_datagram: (2, 640),
        rx_body: (1, 1024), tx_body: (1, 1024), dedup: 4, observe: 1,
    } }
    let mut server = App::with_resources(
        Resources::<RepairBuffers>::new()
            .routes::<1>()
            .block_wise::<true>()
            .deferred::<1>(),
    )
    .allow_unprotected()
    .deterministic_for_tests()
    .deferred_lifetime(5000)
    .bind(Io::default())
    .unwrap();
    let request = |ty, mid, token: &[u8], options: &[Opt<'_>]| {
        let mut frame = Frame::default();
        frame.len = extended::Message {
            ty,
            code: Code::GET,
            id: MessageId::new(mid),
            token,
            options,
            payload: &[],
        }
        .encode(&mut frame.bytes)
        .unwrap();
        frame
    };
    let take = |io: &mut Io, token: &[u8], code, num: Option<u32>| {
        let frame = io.take().unwrap();
        let message = decode_with_token::<Wide>(&frame.bytes[..frame.len]).unwrap();
        assert_eq!(message.token().as_bytes(), token);
        assert_eq!(message.code(), code);
        assert_eq!(message.q_block2().next().map(|q| q.unwrap().num()), num);
        if let Some(n) = num {
            assert_eq!(message.ty(), Type::NonConfirmable);
            assert_eq!(message.payload(), &[n as u8; 16]);
        }
        message.ty()
    };
    let q = BlockValue::new(0, true, 0).unwrap().encode();
    let a = BlockValue::new(9, false, 0).unwrap().encode();
    let b = BlockValue::new(10, false, 0).unwrap().encode();
    let options = [Opt::uri_path("value"), Opt::q_block2(&a), Opt::q_block2(&b)];
    let bytes = [0x33; 509];
    let exact = &bytes[..508];
    let body: [u8; 176] = core::array::from_fn(|i| (i / 16) as u8);
    without_allocating(|| {
        let mut handle = None;
        server.transport_mut().incoming = Some(request(
            Type::NonConfirmable,
            1,
            b"owner",
            &[Opt::uri_path("value"), Opt::q_block2(&q)],
        ));
        server
            .poll_with(0, |_, candidate| {
                handle = candidate;
                Response::deferred()
            })
            .unwrap();
        server
            .complete(
                handle.unwrap(),
                Response::new(Code::CONTENT)
                    .payload_borrowed(&body)
                    .etag(b"v1"),
                1,
            )
            .unwrap();
        for n in 0..10 {
            take(server.transport_mut(), b"owner", Code::CONTENT, Some(n));
        }
        server.transport_mut().incoming = Some(request(Type::NonConfirmable, 2, &bytes, &options));
        server
            .poll_with(2, |_, _| panic!("oversize token redispatched"))
            .unwrap();
        take(
            server.transport_mut(),
            &bytes,
            Code::SERVICE_UNAVAILABLE,
            None,
        );
        assert_eq!(server.transport().len, 0);
        // Refusing the oversized selection cannot disarm the owner's next set.
        assert_eq!(server.next_timeout(), Some(2001));
        server.transport_mut().incoming = Some(request(Type::NonConfirmable, 3, exact, &options));
        server
            .poll_with(3, |_, _| panic!("repair redispatched"))
            .unwrap();
        take(server.transport_mut(), exact, Code::CONTENT, Some(9));
        assert_eq!(server.transport().len, 0);
        server.transport_mut().incoming = Some(request(Type::Confirmable, 4, b"busy", &options));
        server
            .poll_with(4, |_, _| panic!("busy exchange redispatched"))
            .unwrap();
        assert_eq!(
            take(
                server.transport_mut(),
                b"busy",
                Code::SERVICE_UNAVAILABLE,
                None
            ),
            Type::Acknowledgement
        );
        assert_eq!(server.next_timeout(), Some(2003));
        server.poll(2003).unwrap();
        take(server.transport_mut(), exact, Code::CONTENT, Some(10));
        assert_eq!(server.transport().len, 0);
        assert_eq!(server.next_timeout(), Some(4003));
        server.poll(4003).unwrap();
        take(server.transport_mut(), b"owner", Code::CONTENT, Some(10));
        assert_eq!(server.transport().len, 0);
        assert_eq!(server.next_timeout(), Some(5000));
        server.poll(5000).unwrap();
        assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
    });
}

#[test]
fn deferred_non_qblock2_repairs_wait_between_sets_after_downsize() {
    for protected in [false, true] {
        if protected && !cfg!(feature = "oscore") {
            continue;
        }
        let mut server = App::with_resources(
            Resources::<Buffers>::new()
                .routes::<1>()
                .block_wise::<true>()
                .deferred::<2>(),
        )
        .allow_unprotected()
        .deterministic_for_tests()
        .deferred_lifetime(9000)
        .bind(Io::default())
        .unwrap();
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
            let values = [
                BlockValue::new(8, true, 5).unwrap().encode(),
                BlockValue::new(11, false, 5).unwrap().encode(),
                BlockValue::new(20, false, 5).unwrap().encode(),
                BlockValue::new(21, false, 5).unwrap().encode(),
            ];
            let options = [
                Opt::uri_path("snapshot"),
                Opt::q_block2(&values[0]),
                Opt::q_block2(&values[1]),
                Opt::q_block2(&values[2]),
                Opt::q_block2(&values[3]),
            ];
            let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(2))
                .with_token(Token::new(b"owner").unwrap())
                .with_options(&options);
            let repair = peer.encode(&request);
            server.transport_mut().incoming = Some(repair);
            server
                .poll_with(10, |_, _| panic!("no handler re-entry"))
                .unwrap();
            assert_eq!(server.transport().len, 2, "later sets must wait");
            packets(&mut server, &peer, 8, 10, 5);
            assert_eq!(server.next_timeout(), Some(2010));
            if !protected {
                server.transport_mut().incoming = Some(repair);
                server
                    .poll_with(1500, |_, _| panic!("duplicate repair"))
                    .unwrap();
                assert_eq!(server.transport().len, 0);
                assert_eq!(server.next_timeout(), Some(2010));
            }
            server.poll(2009).unwrap();
            assert!(server.transport_mut().take().is_none());
            server.poll(2013).unwrap();
            packets(&mut server, &peer, 11, 12, 5);
            assert_eq!(server.next_timeout(), Some(4013));
            server.poll(4012).unwrap();
            assert!(server.transport_mut().take().is_none());
            server.poll(4013).unwrap();
            packets(&mut server, &peer, 20, 22, 5);
            // A failed timer send drops only the outstanding schedule. A
            // fresh feedback message can still use the immutable representation.
            for (mid, at) in [(3, 5000), (4, 7100)] {
                let retry = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
                    .with_token(Token::new(b"owner").unwrap())
                    .with_options(&options);
                server.transport_mut().incoming = Some(peer.encode(&retry));
                server.poll_with(at, |_, _| panic!("no new GET")).unwrap();
                packets(&mut server, &peer, 8, 10, 5);
                if mid == 3 {
                    server.transport_mut().fail_at = Some(server.transport().sends + 1);
                    assert!(matches!(server.poll(7000), Err(coaptic::app::Error::Io(_))));
                    server.transport_mut().fail_at = None;
                    assert_eq!(server.next_timeout(), Some(9000));
                }
            }
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 1);
            assert_eq!(server.next_timeout(), Some(9000));
            server.poll(9000).unwrap();
            assert_eq!(server.storage_usage().tx_body.unwrap().occupied, 0);
            server.poll(9100).unwrap();
            assert_eq!(server.transport().len, 0);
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
            if repeated {
                packets(&mut server, &peer, 9, 10, 6);
                let due = server.next_timeout().unwrap();
                assert!((2018..=3018).contains(&due));
                server.poll(due).unwrap();
            }
            packets(&mut server, &peer, 10, 11, 6);
        });
    }
}

fn wait_for_set<S: AppStorage<Token = Token>>(server: &mut Server<S>, sent: u64) {
    assert_eq!(server.next_timeout(), Some(sent + 2000));
    server.poll(sent + 1999).unwrap();
    assert_eq!(server.transport().len, 0);
    server.poll(sent + 2000).unwrap();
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
        repeated_windows(&mut server, &mut peer);
    });
}

fn repeated_windows<S: AppStorage<Token = Token>>(server: &mut Server<S>, peer: &mut Peer) {
    let mut elapsed = 0;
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
        let now = elapsed + u64::from(mid);
        server
            .poll_with(now, |_, _| panic!("recovery must not redispatch"))
            .unwrap();
        ack(server, mid);
        let boundary = (start / 10 + 1) * 10;
        packets(server, peer, start, end.min(boundary), szx);
        if end > boundary {
            wait_for_set(server, now);
            elapsed += 2000;
            packets(server, peer, boundary, end, szx);
        }
    }
}
#[test]
fn deferred_qblock2_repeated_fixed_overlap_and_downsize() {
    repeated_campaign(fixed_for(6000), false);
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_qblock2_repeated_protected_overlap_and_downsize() {
    repeated_campaign(fixed_for(6000), true);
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
        let mut server = fixed_for(3000);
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
            packets(&mut server, &peer, 1, 10, 6);
            wait_for_set(&mut server, 10);
            packets(&mut server, &peer, 10, 11, 6);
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
            packets(&mut server, &peer, 8, 10, 6);
            // Selection at deadline-1 must not renew the original lifetime.
            assert_eq!(server.next_timeout(), Some(40));
            server.poll(40).unwrap();
            assert_eq!(server.transport().len, 0);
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
        repeated_windows(&mut server, &mut peer);
    });
}

#[test]
fn deferred_qblock2_initial_fixed_overlap_and_downsize() {
    for non in [false, true] {
        initial_repeated_campaign(fixed_for(6000), false, non);
    }
}
#[cfg(feature = "oscore")]
#[test]
fn deferred_qblock2_initial_protected_overlap_and_downsize() {
    for non in [false, true] {
        initial_repeated_campaign(fixed_for(6000), true, non);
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
            .deferred_lifetime(6000)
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
