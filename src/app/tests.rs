//! Site and [`App::poll`] against a loopback [`DatagramIo`].

use core::sync::atomic::{AtomicUsize, Ordering};

use super::{
    AppAssembled, DEFAULT_ROUTES, Error, INLINE_PAYLOAD, LINK_FORMAT_PER_ROUTE, LinkFormatScratch,
    Method, RESPONSE_BODY, Request, Response, Site, fetch, get, ipatch, link_format_capacity,
    patch, post, put,
};
use crate::app::App;
use crate::error::{EncodeError, SlotMessageError};
use crate::message::{
    BlockValue, Code, ContentFormat, Echo as EchoOpt, EncodedUint, Message, MessageId,
    MissingBlocks, ObserveTransmission, Opt, OptionNumber, OptionsBuilder, ProblemDetails,
    QBlockTransmission, Token, Transmission, Type, decode, encode, encode_uint,
};
use crate::storage::{
    BlockKey, DatagramIo, DedupEntry, DedupKey, Endpoint, ExchangeKey, MemoryLayout, MemoryProfile,
    ObserveKey, profiles,
};

const LARGE: [u8; 2000] = [b'A'; 2000];
const WIRE: usize = 1472;

fn get_temp(_req: Request<'_>) -> Response<'static> {
    Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN)
}

fn get_led(_: Request<'_>) -> Response<'static> {
    // Demo payload. Real LED state is firmware-owned, not an App bag.
    Response::content(b"off")
}

fn put_led(_req: Request<'_>) -> Response<'static> {
    Response::changed()
}

fn post_led(_: Request<'_>) -> Response<'static> {
    Response::changed()
}

fn post_create(_: Request<'_>) -> Response<'static> {
    Response::created()
        .location_path("location1")
        .location_path("location2")
        .location_query("first=1")
        .location_query("second=2")
}

fn post_max_opts(_: Request<'_>) -> Response<'static> {
    let echo = EchoOpt::mint(0, &[]).expect("echo");
    Response::created()
        .location_path("l0")
        .location_path("l1")
        .location_path("l2")
        .location_path("l3")
        .location_path("l4")
        .location_path("l5")
        .location_path("l6")
        .location_path("l7")
        .location_query("q0=0")
        .location_query("q1=1")
        .location_query("q2=2")
        .location_query("q3=3")
        .location_query("q4=4")
        .location_query("q5=5")
        .location_query("q6=6")
        .location_query("q7=7")
        .etag(b"etag1")
        .observe(0)
        .max_age(5)
        .content_format(ContentFormat::TEXT_PLAIN)
        .echo(echo)
}

fn get_large_with_opts(_: Request<'_>) -> Response<'static> {
    let echo = EchoOpt::mint(0, &[]).expect("echo");
    Response::content(&LARGE)
        .content_format(ContentFormat::OCTET_STREAM)
        .location_path("l0")
        .location_path("l1")
        .etag(b"etag1")
        .echo(echo)
}

fn get_separate(_: Request<'_>) -> Response<'static> {
    Response::content(b"separate-payload")
        .content_format(ContentFormat::TEXT_PLAIN)
        .separate()
}

fn put_body(req: Request<'_>) -> Response<'static> {
    if req.has_body() {
        Response::changed().payload_copy(req.body().unwrap_or(&[]))
    } else {
        Response::changed().payload_copy(req.payload())
    }
}

fn fetch_query(req: Request<'_>) -> Response<'static> {
    assert_eq!(req.method(), Some(Method::Fetch));
    Response::content_copy(req.payload()).content_format(ContentFormat::TEXT_PLAIN)
}

fn patch_doc(req: Request<'_>) -> Response<'static> {
    assert_eq!(req.method(), Some(Method::Patch));
    Response::changed().payload_copy(req.payload())
}

fn ipatch_doc(req: Request<'_>) -> Response<'static> {
    assert_eq!(req.method(), Some(Method::IPatch));
    // Distinct from PATCH so a shared handler cannot green both methods.
    Response::changed().payload_copy(b"idempotent")
}

fn put_large(req: Request<'_>) -> Response<'static> {
    if req.body() == Some(&LARGE[..]) {
        Response::changed()
    } else {
        Response::new(Code::BAD_REQUEST)
    }
}

fn get_large(_: Request<'_>) -> Response<'static> {
    Response::content(&LARGE)
        .content_format(ContentFormat::OCTET_STREAM)
        .etag(b"large-v1")
}

fn get_obs(_req: Request<'_>) -> Response<'static> {
    Response::content(b"obs-0")
        .content_format(ContentFormat::TEXT_PLAIN)
        .max_age(5)
        .observe(0)
}

fn obs_snapshot() -> Response<'static> {
    Response::content(b"obs-snap").content_format(ContentFormat::TEXT_PLAIN)
}

#[derive(Default)]
struct Loopback {
    inbox: Option<(Endpoint, [u8; 256], usize)>,
    last_send: Option<(Endpoint, [u8; 256], usize)>,
}

impl crate::storage::DatagramTransport for Loopback {
    type Error = &'static str;
}

impl DatagramIo for Loopback {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some((ep, bytes, n)) = self.inbox.take() else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > 256 {
            return Err("too long");
        }
        let mut slot = [0u8; 256];
        slot[..bytes.len()].copy_from_slice(bytes);
        self.last_send = Some((dest, slot, bytes.len()));
        Ok(bytes.len())
    }
}

/// Captures more than one TX datagram so a separate ACK + CON, or a CON
/// retransmit, can be checked. Send is not delivered to `recv` (the caller
/// injects inbox, or leaves it empty to model loss).
#[derive(Default)]
struct RecordIo {
    inbox: Option<(Endpoint, [u8; 256], usize)>,
    sent: [Option<(Endpoint, [u8; 256], usize)>; 8],
    sent_n: usize,
}

impl RecordIo {
    fn inject(&mut self, peer: Endpoint, message: &Message<'_>) {
        let mut bytes = [0; 256];
        let len = encode(message, &mut bytes).unwrap();
        self.inbox = Some((peer, bytes, len));
    }
}

impl crate::storage::DatagramTransport for RecordIo {
    type Error = &'static str;
}

impl DatagramIo for RecordIo {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some((ep, bytes, n)) = self.inbox.take() else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > 256 {
            return Err("too long");
        }
        if self.sent_n >= self.sent.len() {
            return Err("full");
        }
        let mut slot = [0u8; 256];
        slot[..bytes.len()].copy_from_slice(bytes);
        self.sent[self.sent_n] = Some((dest, slot, bytes.len()));
        self.sent_n += 1;
        Ok(bytes.len())
    }
}

fn encode_req(code: Code, path: &[&str], payload: &[u8]) -> ([u8; 256], usize) {
    encode_req_mid(code, path, payload, 0x1001)
}

fn encode_req_mid(code: Code, path: &[&str], payload: &[u8], mid: u16) -> ([u8; 256], usize) {
    encode_req_echo(Type::Confirmable, code, path, payload, None, None, mid)
}

fn encode_req_with_echo(
    code: Code,
    path: &[&str],
    payload: &[u8],
    echo: &EchoOpt,
) -> ([u8; 256], usize) {
    encode_req_echo(
        Type::Confirmable,
        code,
        path,
        payload,
        None,
        Some(echo.as_slice()),
        0x1001,
    )
}

fn encode_req_with_echo_mid(
    code: Code,
    path: &[&str],
    payload: &[u8],
    echo: &EchoOpt,
    mid: u16,
) -> ([u8; 256], usize) {
    encode_req_echo(
        Type::Confirmable,
        code,
        path,
        payload,
        None,
        Some(echo.as_slice()),
        mid,
    )
}

fn encode_req_ty(
    ty: Type,
    code: Code,
    path: &[&str],
    payload: &[u8],
    no_response: Option<u32>,
) -> ([u8; 256], usize) {
    encode_req_echo(ty, code, path, payload, no_response, None, 0x1001)
}

fn encode_req_echo(
    ty: Type,
    code: Code,
    path: &[&str],
    payload: &[u8],
    no_response: Option<u32>,
    echo: Option<&[u8]>,
    mid: u16,
) -> ([u8; 256], usize) {
    let token = Token::new(&[0xA1]).expect("token");
    let mut opts = OptionsBuilder::<8>::new();
    for segment in path {
        opts.push(Opt::uri_path(segment)).expect("path");
    }
    let cf = ContentFormat::TEXT_PLAIN.encode();
    if code == Code::FETCH {
        opts.push(Opt::content_format(&cf)).unwrap();
    }
    let nr = no_response.map(EncodedUint::new);
    if let Some(ref encoded) = nr {
        opts.push(Opt::no_response(encoded)).expect("nr");
    }
    if let Some(echo) = echo {
        opts.push(Opt::echo(echo)).expect("echo");
    }
    let msg = Message::new(ty, code, MessageId::new(mid))
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(payload);
    let mut buf = [0u8; 256];
    let n = encode(&msg, &mut buf).expect("encode");
    (buf, n)
}

fn encode_req_extra(
    code: Code,
    path: &[&str],
    extra: &[Opt<'_>],
    payload: &[u8],
) -> ([u8; 256], usize) {
    let token = Token::new(&[0xA1]).expect("token");
    let mut opts = OptionsBuilder::<8>::new();
    for segment in path {
        opts.push(Opt::uri_path(segment)).expect("path");
    }
    for opt in extra {
        opts.push(*opt).expect("extra");
    }
    let msg = Message::new(Type::Confirmable, code, MessageId::new(0x1001))
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(payload);
    let mut buf = [0u8; 256];
    let n = encode(&msg, &mut buf).expect("encode");
    (buf, n)
}

fn app_with_site(io: Loopback) -> App<profiles::Default, Loopback> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_temp))
        .route(&["leds", "0"], get(get_led).put(put_led))
        .allow_unprotected()
        .bind(io)
        .expect("bind")
}

struct LastReply {
    ty: Type,
    code: Code,
    payload: [u8; 64],
    payload_len: usize,
    content_format: Option<ContentFormat>,
    block2: Option<BlockValue>,
    block1: Option<BlockValue>,
    echo: Option<EchoOpt>,
}

fn last_reply<const BLOCK_WISE: bool>(
    app: &App<profiles::Default, Loopback, DEFAULT_ROUTES, BLOCK_WISE>,
) -> LastReply
where
    profiles::Default: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    let (_, bytes, n) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..n]).expect("decode reply");
    let mut payload = [0u8; 64];
    let payload_len = parsed.payload().len().min(64);
    payload[..payload_len].copy_from_slice(&parsed.payload()[..payload_len]);
    LastReply {
        ty: parsed.ty(),
        code: parsed.code(),
        payload,
        payload_len,
        content_format: parsed.content_format().and_then(Result::ok),
        block2: parsed.block2().and_then(Result::ok),
        block1: parsed.block1().and_then(Result::ok),
        echo: EchoOpt::from_option(parsed.echo()),
    }
}

#[test]
fn get_sensors_temp_is_content() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"21.5");
    assert_eq!(parsed.content_format, Some(ContentFormat::TEXT_PLAIN));
    assert!(parsed.block2.is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn constrained_plain_get_is_content() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_temp))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let (_, bytes, n) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..n]).expect("decode");
    assert_eq!(parsed.code(), Code::CONTENT);
    assert_eq!(parsed.payload(), b"21.5");
    assert!(parsed.block1().is_none());
    assert!(parsed.block2().is_none());
}

#[test]
fn malformed_block2_is_bad_option() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::new(OptionNumber::BLOCK2, &[1, 0, 0, 0])];
    let (wire, n) = encode_req_extra(Code::GET, &["sensors", "temp"], &extra, &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement, "CON still ACK'd");
    assert_eq!(parsed.code, Code::BAD_OPTION);
    assert_ne!(parsed.code, Code::CONTENT, "must not ignore bad Block2");
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    assert_eq!(
        &parsed.payload[..parsed.payload_len],
        b"\xa2\x20\x6aBad Option\x23\x18\x82",
    );
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn unrecognized_critical_option_is_bad_option() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [
        Opt::new(OptionNumber::new(65001), &[]),
        Opt::new(OptionNumber::new(65001), &[]),
        Opt::new(OptionNumber::new(65003), &[]),
    ];
    let (wire, n) = encode_req_extra(Code::GET, &["sensors", "temp"], &extra, &[]);
    let request = decode(&wire[..n]).unwrap();
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement, "CON still ACK'd");
    assert_eq!(parsed.code, Code::BAD_OPTION);
    assert_ne!(
        parsed.code,
        Code::CONTENT,
        "must not dispatch unknown critical"
    );
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    let first = app.transport().last_send.unwrap();
    let format = ContentFormat::PROBLEM_DETAILS.encode();
    let options = [Opt::content_format(&format)];
    let mut expected = [0; 256];
    let expected_len = encode(
        &Message::new(
            Type::Acknowledgement,
            Code::BAD_OPTION,
            request.message_id(),
        )
        .with_token(request.token())
        .with_options(&options)
        .with_payload(b"\xa3\x20\x6aBad Option\x23\x18\x82\x27\x19\xfd\xe9"),
        &mut expected,
    )
    .unwrap();
    assert_eq!(first.0, peer);
    assert_eq!(&first.1[..first.2], &expected[..expected_len]);

    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("duplicate");
    let replay = app.transport().last_send.unwrap();
    assert_eq!(replay.0, first.0);
    assert_eq!(&replay.1[..replay.2], &first.1[..first.2]);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn unrecognized_critical_non_is_reset_and_next_request_recovers() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mid = MessageId::new(91);
    let options = [
        Opt::uri_path("sensors"),
        Opt::uri_path("temp"),
        Opt::new(OptionNumber::new(65003), &[]),
    ];
    let request = Message::new(Type::NonConfirmable, Code::GET, mid)
        .with_token(Token::from_checked(b"probe"))
        .with_options(&options);
    let mut wire = [0; 256];
    let len = encode(&request, &mut wire).unwrap();
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, len)),
        last_send: None,
    });

    app.poll(0).unwrap();
    let (dest, sent, len) = app.transport().last_send.unwrap();
    assert_eq!(dest, peer);
    assert_eq!(len, 4);
    let reset = decode(&sent[..len]).unwrap();
    assert_eq!(reset.ty(), Type::Reset);
    assert_eq!(reset.code(), Code::EMPTY);
    assert_eq!(reset.message_id(), mid);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);

    let (wire, len) = encode_req_extra(Code::GET, &["sensors", "temp"], &[], &[]);
    app.transport_mut().inbox = Some((peer, wire, len));
    app.poll(1).unwrap();
    assert_eq!(last_reply(&app).code, Code::CONTENT);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_unknown_critical_option_replays_the_authenticated_refusal() {
    use crate::oscore::{DeriveParams, SecurityContext};

    let context = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[3; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = context(&[1], &[2]);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::from_checked(&[7]);
    let opts = [Opt::new(OptionNumber::new(65001), &[])];
    let request = Message::new(Type::Confirmable, Code::GET, MessageId::new(17))
        .with_token(token)
        .with_options(&opts);
    let mut wire = [0; 256];
    let n = client.protect_request(&request, &mut wire).unwrap();
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.set_oscore(&mut Some(context(&[2], &[1]))).unwrap();
    app.poll(0).unwrap();
    let first = app.transport().last_send.unwrap();
    let outer = decode(&first.1[..first.2]).unwrap();
    assert!(outer.oscore().is_some());
    let mut scratch = [0; 256];
    let reply = client
        .unprotect_response(&outer, client.lookup(token).unwrap(), &mut scratch)
        .unwrap();
    assert_eq!(reply.code(), Code::BAD_OPTION);
    assert_eq!(
        reply.content_format(),
        Some(Ok(ContentFormat::PROBLEM_DETAILS))
    );
    assert_eq!(
        reply.payload(),
        b"\xa3\x20\x6aBad Option\x23\x18\x82\x27\x19\xfd\xe9"
    );

    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let replay = app.transport().last_send.unwrap();
    assert_eq!(&replay.1[..replay.2], &first.1[..first.2]);
}

#[test]
fn repeated_block2_is_bad_option_in_either_order() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    CALLS.store(0, Ordering::SeqCst);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for malformed_first in [false, true] {
        let values: [&[u8]; 2] = if malformed_first {
            [&[1; 4], &[]]
        } else {
            [&[], &[1; 4]]
        };
        let options = values.map(|value| Opt::new(OptionNumber::BLOCK2, value));
        let (wire, n) = encode_wide(Code::GET, &["bench"], &options, 0x3a01);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(
                "bench",
                get(|_| {
                    CALLS.fetch_add(1, Ordering::SeqCst);
                    Response::content(b"x").etag(b"fixture")
                }),
            )
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        app.poll(0).unwrap();
        assert_eq!(last_wide(&app).code(), Code::BAD_OPTION);
        assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
    }
}

#[test]
fn oscore_option_without_context_is_bad_option_not_outer_post() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::new(OptionNumber::OSCORE, &[0x09])];
    let (wire, n) = encode_req_extra(Code::POST, &["items"], &extra, b"ciphertext");
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["items"], post(post_create))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement, "CON still ACK'd");
    assert_eq!(parsed.code, Code::BAD_OPTION);
    assert_ne!(
        parsed.code,
        Code::CREATED,
        "OSCORE without context must not run the outer POST handler"
    );
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn oscore_option_without_context_is_bad_option_not_outer_fetch() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::new(OptionNumber::OSCORE, &[0x09])];
    let (wire, n) = encode_req_extra(Code::FETCH, &["probe"], &extra, b"ciphertext");
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["probe"], fetch(fetch_query))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement, "CON still ACK'd");
    assert_eq!(parsed.code, Code::BAD_OPTION);
    assert_ne!(
        parsed.code,
        Code::CONTENT,
        "OSCORE without context must not run the outer FETCH handler"
    );
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn proxy_uri_is_505_not_404() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_get(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"21.5")
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::proxy_uri("coap://example.com/x")];
    let (wire, n) = encode_req_extra(Code::GET, &[], &extra, &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(counting_get))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement, "CON still ACK'd");
    assert_eq!(parsed.code, Code::PROXYING_NOT_SUPPORTED);
    assert_ne!(parsed.code, Code::NOT_FOUND, "must not 4.04 a Proxy-Uri");
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    assert_eq!(HITS.load(Ordering::SeqCst), 0, "handler must not run");
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn proxy_scheme_is_505_before_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_get(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN)
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::proxy_scheme("coap")];
    let (wire, n) = encode_req_extra(Code::GET, &["sensors", "temp"], &extra, &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(counting_get))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::PROXYING_NOT_SUPPORTED);
    assert_ne!(
        parsed.code,
        Code::CONTENT,
        "must not dispatch a Proxy-Scheme request"
    );
    assert_eq!(HITS.load(Ordering::SeqCst), 0, "handler must not run");
}

#[test]
fn created_response_carries_location_path_and_query() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::POST, &["items"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["items"], post(post_create))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let (_, bytes, n) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..n]).expect("decode created");
    assert_eq!(parsed.ty(), Type::Acknowledgement);
    assert_eq!(parsed.code(), Code::CREATED);
    let mut segs = parsed.location_path();
    assert_eq!(segs.next().map(|s| s.expect("utf8")), Some("location1"));
    assert_eq!(segs.next().map(|s| s.expect("utf8")), Some("location2"));
    assert!(segs.next().is_none());
    let mut qs = parsed.location_query();
    assert_eq!(qs.next().map(|s| s.expect("utf8")), Some("first=1"));
    assert_eq!(qs.next().map(|s| s.expect("utf8")), Some("second=2"));
    assert!(qs.next().is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn duplicate_con_get_replays_without_second_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_get(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN)
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(counting_get))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 1);
    let (_, first, first_n) = app.transport().sent[0].expect("ack");
    let parsed = decode(&first[..first_n]).expect("decode");
    assert_eq!(parsed.ty(), Type::Acknowledgement);
    assert_eq!(parsed.code(), Code::CONTENT);
    assert_eq!(parsed.payload(), b"21.5");
    assert_eq!(app.engine_mut().tx_occupied(), 0);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "handler must not re-run");
    assert_eq!(app.transport().sent_n, 2);
    let (_, replay, replay_n) = app.transport().sent[1].expect("replay");
    assert_eq!(&first[..first_n], &replay[..replay_n]);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn duplicate_con_post_does_not_reinvoke_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_post(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::POST, &["leds", "0"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["leds", "0"], post(counting_post))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 1);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "POST must not re-run");
    assert_eq!(app.transport().sent_n, 2);
    let (_, first, first_n) = app.transport().sent[0].expect("first ack");
    let (_, replay, replay_n) = app.transport().sent[1].expect("replay");
    assert_eq!(&first[..first_n], &replay[..replay_n]);
    let parsed = decode(&replay[..replay_n]).expect("decode");
    assert_eq!(parsed.ty(), Type::Acknowledgement);
    assert_eq!(parsed.code(), Code::CHANGED);
}

#[test]
fn duplicate_con_patch_does_not_reinvoke_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_patch(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::changed().payload_copy(b"patched")
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::PATCH, &["delta"], b"p");
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["delta"], patch(counting_patch))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "PATCH must not re-run");
    let (_, first, first_n) = app.transport().sent[0].expect("first");
    let (_, replay, replay_n) = app.transport().sent[1].expect("replay");
    assert_eq!(&first[..first_n], &replay[..replay_n]);
}

#[test]
fn duplicate_con_fetch_does_not_reinvoke_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_fetch(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content_copy(b"sel").content_format(ContentFormat::TEXT_PLAIN)
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::FETCH, &["query"], b"sel");
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["query"], fetch(counting_fetch))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        1,
        "FETCH must not re-run (App policy; RFC 8132 calls FETCH idempotent)"
    );
    let (_, first, first_n) = app.transport().sent[0].expect("first");
    let (_, replay, replay_n) = app.transport().sent[1].expect("replay");
    assert_eq!(&first[..first_n], &replay[..replay_n]);
}

#[test]
fn duplicate_con_separate_replays_empty_ack() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_separate(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"separate-payload")
            .content_format(ContentFormat::TEXT_PLAIN)
            .separate()
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let req_mid = MessageId::new(0x1001);
    let (wire, n) = encode_req(Code::GET, &["separate"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["separate"], get(counting_separate))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 2, "empty ACK then CON");
    assert_eq!(app.engine_mut().tx_occupied(), 1, "pending CON");

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "handler must not re-run");
    assert_eq!(app.transport().sent_n, 3, "replay empty ACK only");
    let (_, replay, replay_n) = app.transport().sent[2].expect("replay ACK");
    let ack = decode(&replay[..replay_n]).expect("decode");
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), req_mid);
    assert_eq!(app.engine_mut().tx_occupied(), 1, "body CON still pending");
}

#[test]
fn separate_classic_block_refuses_a_full_body_pool_then_retries_held_wire_bytes() {
    fn handler(_: Request<'_>) -> Response<'static> {
        Response::content(&LARGE).etag(b"body").separate()
    }
    fn oversized(_: Request<'_>) -> Response<'static> {
        static BODY: [u8; profiles::Default::TX_BODY_BYTES + 1] =
            [0; profiles::Default::TX_BODY_BYTES + 1];
        Response::content(&BODY).etag(b"big").separate()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("large", get(handler))
        .route("oversized", get(oversized))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let block = BlockValue::from_size(1, false, 1024).unwrap().encode();
    let (wire, n) = encode_wide(Code::GET, &["oversized"], &[Opt::block2(&block)], 9);
    app.transport_mut().inbox = Some((peer, wire, n));
    assert_eq!(
        app.poll(0),
        Err(Error::Block(crate::error::BlockTransferError::Overflow))
    );
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(&app.transport().sends[0][..4], &[0x60, 0, 0, 9]);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    app.transport_mut().send_n = 0;
    let held = [(); profiles::Default::TX_BODY_SLOTS]
        .map(|()| app.engine_mut().acquire_tx_body().unwrap());
    let (wire, n) = encode_wide(Code::GET, &["large"], &[Opt::block2(&block)], 10);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    let io = app.transport();
    assert_eq!(io.send_n, 2);
    assert_eq!(&io.sends[0][..io.send_lens[0]], &[0x60, 0, 0, 10]);
    let refused = decode(&io.sends[1][..io.send_lens[1]]).unwrap();
    assert_eq!(refused.ty(), Type::NonConfirmable);
    assert_eq!(refused.code(), Code::SERVICE_UNAVAILABLE);
    assert_eq!(refused.token(), decode(&wire[..n]).unwrap().token());
    assert!(refused.block2().is_none());
    assert!(refused.payload().is_empty());
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    for body in held {
        app.engine_mut().release_tx_body(body).unwrap();
    }

    app.transport_mut().send_n = 0;
    let (wire, n) = encode_wide(Code::GET, &["large"], &[Opt::block2(&block)], 11);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(app.transport().send_n, 2);
    let io = app.transport();
    let first_ack = &io.sends[0][..io.send_lens[0]];
    assert_eq!(first_ack, &[0x60, 0, 0, 11]);
    let response = decode(&io.sends[1][..io.send_lens[1]]).unwrap();
    assert_eq!(response.ty(), Type::Confirmable);
    let returned_block = response.block2().unwrap().unwrap();
    assert_eq!(returned_block.num(), 1);
    assert!(!returned_block.more());
    assert_eq!(response.payload(), &LARGE[1024..]);
    assert_eq!(response.etag().next(), Some(&b"body"[..]));
    let mid = response.message_id();
    assert_ne!(mid, MessageId::new(11));

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    assert_eq!(app.transport().send_n, 3);
    assert_eq!(
        &app.transport().sends[2][..app.transport().send_lens[2]],
        &[0x60, 0, 0, 11]
    );
    app.poll(3500).unwrap();
    let io = app.transport();
    assert_eq!(io.send_n, 4);
    assert_eq!(
        &io.sends[3][..io.send_lens[3]],
        &io.sends[1][..io.send_lens[1]]
    );
    let mut ack = [0; WIRE];
    let n = encode(&Message::empty_ack(mid), &mut ack).unwrap();
    app.transport_mut().inbox = Some((peer, ack, n));
    app.poll(3501).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    #[cfg(feature = "diagnostics")]
    {
        let work = app.engine().work_metrics();
        assert_eq!(work.body_snapshot_bytes, 0);
        assert_eq!(work.block_tx_staged_bytes, 0);
    }
}

#[test]
fn duplicate_con_get_after_exchange_lifetime_reruns_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_get(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN)
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(counting_get))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);

    let live = u64::from(Transmission::EXCHANGE_LIFETIME_MS) - 1;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(live).expect("still live");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS))
        .expect("expired");
    assert_eq!(HITS.load(Ordering::SeqCst), 2);
}

#[test]
fn duplicate_con_post_empty_dedup_row_acks_without_rerun() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_post(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mid = MessageId::new(0x1001);
    let (wire, n) = encode_req(Code::POST, &["leds", "0"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["leds", "0"], post(counting_post))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 1);

    // access_tx-fail / pin-evict leftover: live row, nothing to send.
    let key = DedupKey::new(mid, peer);
    assert!(app.engine_mut().remove_dedup(key));
    let empty =
        DedupEntry::new(mid, peer).with_due_ms(u64::from(Transmission::EXCHANGE_LIFETIME_MS));
    assert!(!empty.has_usable_replay());
    app.engine_mut().insert_dedup(empty).expect("empty row");

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit on empty row");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "POST must not re-run");
    assert_eq!(app.transport().sent_n, 2, "must ACK, not silence");
    let (_, ack_bytes, ack_n) = app.transport().sent[1].expect("empty ACK");
    let ack = decode(&ack_bytes[..ack_n]).expect("decode");
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), mid);

    let id = app.engine().lookup_dedup(key).expect("row stays live");
    let stored = app.engine().dedup_entry(id).expect("entry");
    assert!(
        stored.has_usable_replay(),
        "empty Hit must persist a usable ACK, not stay metadata-only"
    );

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).expect("second retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 3);
    let (_, again, again_n) = app.transport().sent[2].expect("replay");
    let again_ack = decode(&again[..again_n]).expect("decode");
    assert!(again_ack.is_empty_ack());

    let live = u64::from(Transmission::EXCHANGE_LIFETIME_MS) - 1;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(live).expect("still live");
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        1,
        "must not silence-then-rerun before EXCHANGE_LIFETIME"
    );
}

#[test]
fn duplicate_con_post_insert_failure_does_not_rerun() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting_post(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let filler = Endpoint::v4([192, 0, 2, 99], 5683);
    let mid = MessageId::new(0x1001);
    let (wire, n) = encode_req(Code::POST, &["leds", "0"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["leds", "0"], post(counting_post))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");

    // Never-expire Engine-pair rows fill the table. App will not evict
    // `due_ms == 0`, so store_request_dedup fails after the first POST.
    for i in 0..profiles::Default::DEDUP_ENTRIES {
        let row = DedupEntry::new(MessageId::new(i as u16), filler);
        assert_eq!(row.due_ms(), 0);
        app.engine_mut().insert_dedup(row).expect("fill");
    }

    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 1);
    let key = DedupKey::new(mid, peer);
    assert!(
        app.engine().lookup_dedup(key).is_none(),
        "insert must fail while the table is full of never-expire rows"
    );

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit after insert failure");
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        1,
        "POST must not re-run when Dedup insert failed"
    );
    assert_eq!(app.transport().sent_n, 2, "must ACK, not silence");
    let (_, ack_bytes, ack_n) = app.transport().sent[1].expect("fail-closed ACK");
    let ack = decode(&ack_bytes[..ack_n]).expect("decode");
    assert!(ack.is_empty_ack(), "no cached replay: empty ACK");
    assert_eq!(ack.message_id(), mid);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).expect("second retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().sent_n, 3);

    let live = u64::from(Transmission::EXCHANGE_LIFETIME_MS) - 1;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(live).expect("still live");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS))
        .expect("expired");
    assert_eq!(
        HITS.load(Ordering::SeqCst),
        2,
        "after EXCHANGE_LIFETIME a new exchange may run"
    );
}

#[test]
fn push_opt_fails_loud_when_builder_is_full() {
    let mut opts = OptionsBuilder::<1>::new();
    super::push_opt(&mut opts, Opt::uri_path("a")).expect("first");
    assert_eq!(
        super::push_opt(&mut opts, Opt::uri_path("b")),
        Err(EncodeError::OptionsFull)
    );
}

#[test]
fn created_metadata_on_wire_excludes_unsolicited_observe() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::POST, &["items"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["items"], post(post_max_opts))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let (_, bytes, n) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..n]).expect("decode created");
    assert_eq!(parsed.code(), Code::CREATED);
    assert_ne!(parsed.code(), Code::INTERNAL_SERVER_ERROR);
    let mut segs = parsed.location_path();
    for want in ["l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7"] {
        assert_eq!(segs.next().map(|s| s.expect("utf8")), Some(want));
    }
    assert!(segs.next().is_none());
    let mut qs = parsed.location_query();
    for want in [
        "q0=0", "q1=1", "q2=2", "q3=3", "q4=4", "q5=5", "q6=6", "q7=7",
    ] {
        assert_eq!(qs.next().map(|s| s.expect("utf8")), Some(want));
    }
    assert!(qs.next().is_none());
    assert_eq!(parsed.etag().next(), Some(&b"etag1"[..]));
    assert!(parsed.observe().is_none());
    assert_eq!(
        parsed.content_format().and_then(Result::ok),
        Some(ContentFormat::TEXT_PLAIN)
    );
    assert!(parsed.echo().is_some());
    assert_eq!(parsed.max_age().and_then(Result::ok), Some(5));
}

#[test]
fn separate_response_is_empty_ack_then_con() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xA1]).expect("token");
    let req_mid = MessageId::new(0x1001);
    let (wire, n) = encode_req(Code::GET, &["separate"], &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["separate"], get(get_separate))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(app.transport().sent_n, 2, "empty ACK then CON");

    let (_, ack_bytes, ack_n) = app.transport().sent[0].expect("empty ACK");
    let ack = decode(&ack_bytes[..ack_n]).expect("decode ACK");
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), req_mid);

    let (_, con_bytes, con_n) = app.transport().sent[1].expect("CON");
    let con = decode(&con_bytes[..con_n]).expect("decode CON");
    assert_eq!(con.ty(), Type::Confirmable);
    assert_eq!(con.code(), Code::CONTENT);
    assert_eq!(con.token(), token);
    assert_eq!(con.payload(), b"separate-payload");
    assert_eq!(
        con.content_format().and_then(Result::ok),
        Some(ContentFormat::TEXT_PLAIN)
    );
    assert_ne!(con.message_id(), req_mid);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 1, "pending CON");

    let mut ack_wire = [0u8; 256];
    let ack_n = encode(&Message::empty_ack(con.message_id()), &mut ack_wire).expect("encode ACK");
    app.transport_mut().inbox = Some((peer, ack_wire, ack_n));
    app.poll(0).expect("ack poll");
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn empty_con_is_rst() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mid = MessageId::new(0x5049);
    let ping = Message::new(Type::Confirmable, Code::EMPTY, mid);
    let mut wire = [0u8; 256];
    let n = encode(&ping, &mut wire).expect("encode ping");
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let (_, bytes, n) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..n]).expect("decode RST");
    assert!(parsed.is_empty_rst());
    assert_eq!(parsed.message_id(), mid);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn unknown_path_is_not_found() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["nope"], &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::NOT_FOUND);
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    let details = ProblemDetails::decode(&parsed.payload[..parsed.payload_len]).expect("cbor");
    assert_eq!(details.response_code(), Some(Code::NOT_FOUND));
    assert_eq!(details.title_text(), Some("Not Found"));
}

#[test]
fn wrong_method_is_not_allowed() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::POST, &["sensors", "temp"], &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::METHOD_NOT_ALLOWED);
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    let details = ProblemDetails::decode(&parsed.payload[..parsed.payload_len]).expect("cbor");
    assert_eq!(details.response_code(), Some(Code::METHOD_NOT_ALLOWED));
    assert_eq!(details.title_text(), Some("Method Not Allowed"));
}

#[test]
fn fresh_problem_dispatch_matches_public_builder_wire_and_success_control() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = app_with_site(Loopback {
        inbox: None,
        last_send: None,
    });
    for (offset, (method, path, expected)) in [
        (
            Code::GET,
            &["missing"][..],
            Response::<Token>::problem(Code::NOT_FOUND).title("Not Found"),
        ),
        (
            Code::POST,
            &["sensors", "temp"][..],
            Response::problem(Code::METHOD_NOT_ALLOWED).title("Method Not Allowed"),
        ),
        (
            Code::GET,
            &["sensors", "temp"][..],
            Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mid = 25 + offset as u16;
        let (wire, len) = encode_req_mid(method, path, &[], mid);
        let request = decode(&wire[..len]).unwrap();
        let format = expected.format().unwrap().encode();
        let opts = [Opt::content_format(&format)];
        let mut wanted = [0; 256];
        let expected_len = encode(
            &Message::new(Type::Acknowledgement, expected.code(), MessageId::new(mid))
                .with_token(request.token())
                .with_options(&opts)
                .with_payload(expected.payload()),
            &mut wanted,
        )
        .unwrap();
        app.transport_mut().last_send = None;
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(offset as u64).unwrap();
        let (dest, actual, actual_len) = app.transport().last_send.expect("response");
        assert_eq!(dest, peer);
        assert_eq!(&actual[..actual_len], &wanted[..expected_len]);
    }
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

fn rfc8132_loopback(io: Loopback) -> App<profiles::Default, Loopback> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["query"], fetch(fetch_query))
        .route(&["delta"], patch(patch_doc))
        .route(&["idem"], ipatch(ipatch_doc))
        .allow_unprotected()
        .bind(io)
        .expect("bind")
}

fn poll_rfc8132(
    code: Code,
    path: &[&str],
    payload: &[u8],
) -> (LastReply, App<profiles::Default, Loopback>) {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(code, path, payload);
    let mut app = rfc8132_loopback(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let reply = last_reply(&app);
    (reply, app)
}

#[test]
fn fetch_query_is_content() {
    let (parsed, mut app) = poll_rfc8132(Code::FETCH, &["query"], b"sel");
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"sel");
    assert_eq!(parsed.content_format, Some(ContentFormat::TEXT_PLAIN));
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn patch_delta_is_changed() {
    let (parsed, mut app) = poll_rfc8132(Code::PATCH, &["delta"], b"delta");
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::CHANGED);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"delta");
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn ipatch_delta_is_changed() {
    let (parsed, mut app) = poll_rfc8132(Code::IPATCH, &["idem"], b"delta");
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::CHANGED);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"idempotent");
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn fetch_on_get_route_is_not_allowed() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::FETCH, &["sensors", "temp"], b"sel");
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::METHOD_NOT_ALLOWED);
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    let details = ProblemDetails::decode(&parsed.payload[..parsed.payload_len]).expect("cbor");
    assert_eq!(details.response_code(), Some(Code::METHOD_NOT_ALLOWED));
    assert_eq!(details.title_text(), Some("Method Not Allowed"));
}

#[test]
fn put_led_is_changed() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::PUT, &["leds", "0"], b"1");
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    assert_eq!(last_reply(&app).code, Code::CHANGED);

    let (wire, n) = encode_req_mid(Code::GET, &["leds", "0"], &[], 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"off");
}

// Deterministic routing fixture only; the policy security contract is tested
// separately with authenticated tokens. This fixture is not a MAC example.
fn test_echo_policy(check: super::EchoCheck) -> super::EchoDecision {
    if check
        .echo
        .ok()
        .flatten()
        .is_some_and(|echo| echo.is_time_fresh(check.now_ms, ECHO_FRESH_MS))
    {
        super::EchoDecision::Accept
    } else {
        super::EchoDecision::Challenge(EchoOpt::mint(check.now_ms, &[]).unwrap())
    }
}

const ECHO_FRESH_MS: u64 = 5;

fn assert_echo_401(app: &App<profiles::Default, Loopback>, now_ms: u64) -> EchoOpt {
    let parsed = last_reply(app);
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.code, Code::UNAUTHORIZED);
    assert_eq!(parsed.content_format, Some(ContentFormat::PROBLEM_DETAILS));
    let details = ProblemDetails::decode(&parsed.payload[..parsed.payload_len]).expect("cbor");
    assert_eq!(details.response_code(), Some(Code::UNAUTHORIZED));
    assert_eq!(details.title_text(), Some("Unauthorized"));
    let echo = parsed.echo.expect("RFC 9175 Echo on 4.01");
    assert!(echo.is_time_fresh(now_ms, ECHO_FRESH_MS));
    assert_eq!(echo.issued_at(), Some(now_ms));
    echo
}

#[test]
fn echo_freshness_missing_is_401_problem() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::PUT, &["leds", "0"], b"1");
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.echo_policy(test_echo_policy);
    app.poll(10).expect("poll");
    let challenge = assert_echo_401(&app, 10);

    let (wire, n) = encode_req_with_echo_mid(Code::PUT, &["leds", "0"], b"1", &challenge, 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(11).expect("retry");
    assert_eq!(last_reply(&app).code, Code::CHANGED);
}

#[test]
fn echo_freshness_stale_is_401_problem() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let stale = EchoOpt::mint(9, &[]).expect("mint");
    let (wire, n) = encode_req_with_echo(Code::PUT, &["leds", "0"], b"1", &stale);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.echo_policy(test_echo_policy);
    app.poll(15).expect("poll");
    assert_echo_401(&app, 15);
}

#[test]
fn echo_freshness_fresh_runs_handler() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let fresh = EchoOpt::mint(9, &[]).expect("mint");
    let (wire, n) = encode_req_with_echo(Code::PUT, &["leds", "0"], b"1", &fresh);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.echo_policy(test_echo_policy);
    app.poll(10).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CHANGED);
    assert!(parsed.echo.is_none());
}

#[test]
fn echo_freshness_builder_missing_is_401_problem() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::PUT, &["leds", "0"], b"1");
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .echo_policy(test_echo_policy)
        .block_wise::<false>()
        .route(&["leds", "0"], get(get_led).put(put_led))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(10).expect("poll");
    assert_echo_401(&app, 10);
}

#[test]
fn get_led_is_demo_payload() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(&parsed.payload[..parsed.payload_len], b"off");
}

#[test]
fn non_request_gets_non_response() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req_ty(
        Type::NonConfirmable,
        Code::GET,
        &["sensors", "temp"],
        &[],
        None,
    );
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::NonConfirmable);
    assert_eq!(parsed.code, Code::CONTENT);
}

#[test]
fn no_response_suppresses_success() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req_ty(
        Type::NonConfirmable,
        Code::GET,
        &["sensors", "temp"],
        &[],
        Some(u32::from(crate::message::NoResponse::SUPPRESS_2)),
    );
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    app.poll(0).expect("poll");
    assert!(app.transport().last_send.is_none());
}

#[test]
fn no_response_con_sends_empty_ack() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let req_mid = MessageId::new(0x1001);
    let (wire, n) = encode_req_ty(
        Type::Confirmable,
        Code::GET,
        &["sensors", "temp"],
        &[],
        Some(u32::from(crate::message::NoResponse::SUPPRESS_2)),
    );
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_temp))
        .allow_unprotected()
        .bind(RecordIo {
            inbox: Some((peer, wire, n)),
            ..RecordIo::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(app.transport().sent_n, 1, "empty ACK only");
    let (_, bytes, n) = app.transport().sent[0].expect("ack");
    let ack = decode(&bytes[..n]).expect("decode");
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), req_mid);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn well_known_core_lists_registered_paths() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &[".well-known", "core"], &[]);
    // Catalog must be generated from these `.route` registrations (not a stored string).
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["a"], get(get_temp))
        .route(&["b"], get(get_led))
        .well_known_core()
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(parsed.content_format, Some(ContentFormat::LINK_FORMAT));
    let body = core::str::from_utf8(&parsed.payload[..parsed.payload_len]).expect("utf8");
    assert!(body.contains("</a>"), "{body}");
    assert!(body.contains("</b>"), "{body}");
    assert!(!body.contains(".well-known"), "{body}");
    assert_eq!(body, "</a>,</b>");
}

#[test]
fn well_known_q_block2_probe_returns_the_first_block() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let q = BlockValue::from_size(0, false, 16).expect("szx").encode();
    let (wire, n) = encode_wide(
        Code::GET,
        &[".well-known", "core"],
        &[Opt::q_block2(&q)],
        0x1400,
    );
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["sensors", "temperature"], get(get_temp))
        .well_known_core()
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    consume_q_empty_ack(&mut app, MessageId::new(0x1400));
    assert_eq!(app.transport().send_n, 1);
    let response = last_wide(&app);
    assert_eq!(response.ty(), Type::NonConfirmable);
    let block = response.q_block2().next().expect("Q-Block2").expect("val");
    assert_eq!(block.num(), 0);
    assert!(block.more());
    assert_eq!(block.size(), 16);
    assert!(response.etag().next().is_some());
    assert_eq!(response.payload().len(), 16);
}

/// Sixteen short registered paths. Catalog is 143 bytes — past
/// [`INLINE_PAYLOAD`] (128), so a 128-byte write would silently drop links.
const TEN_PLUS_ROUTES: [&str; 16] = [
    "ep/00", "ep/01", "ep/02", "ep/03", "ep/04", "ep/05", "ep/06", "ep/07", "ep/08", "ep/09",
    "ep/10", "ep/11", "ep/12", "ep/13", "ep/14", "ep/15",
];

const TEN_PLUS_CATALOG: &str = concat!(
    "</ep/00>,</ep/01>,</ep/02>,</ep/03>,</ep/04>,</ep/05>,</ep/06>,</ep/07>,",
    "</ep/08>,</ep/09>,</ep/10>,</ep/11>,</ep/12>,</ep/13>,</ep/14>,</ep/15>"
);

fn well_known_request() -> ([u8; 256], usize) {
    encode_req(Code::GET, &[".well-known", "core"], &[])
}

fn dispatch_well_known<'a, const N: usize>(site: &Site<N>, scratch: &'a mut [u8]) -> Response<'a> {
    let (wire, n) = well_known_request();
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    site.dispatch(req, scratch)
}

fn assert_full_catalog(body: &str) {
    assert!(
        TEN_PLUS_CATALOG.len() > INLINE_PAYLOAD,
        "catalog must exceed INLINE_PAYLOAD so a 128-byte write would truncate"
    );
    assert_eq!(body, TEN_PLUS_CATALOG);
    assert_eq!(
        body.bytes().filter(|&b| b == b',').count(),
        TEN_PLUS_ROUTES.len() - 1
    );
    for path in TEN_PLUS_ROUTES {
        assert_eq!(body.matches(path).count(), 1, "{path} in {body}");
    }
}

#[test]
fn well_known_core_lists_all_registered_routes_past_inline() {
    const _: () = assert!(link_format_capacity::<16>() == 16 * LINK_FORMAT_PER_ROUTE);
    const _: () = assert!(link_format_capacity::<16>() > INLINE_PAYLOAD);

    let mut site = Site::<16>::new();
    for path in TEN_PLUS_ROUTES {
        site.route(path, get(get_temp));
    }
    site.well_known_core();
    assert_eq!(site.len(), 16);
    assert_eq!(site.capacity(), 16);

    let mut scratch = LinkFormatScratch::<16>::new();
    let response = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
    let body = core::str::from_utf8(response.payload()).expect("utf8");
    assert_full_catalog(body);
}

#[test]
fn well_known_core_poll_lists_every_upfront_route() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = well_known_request();
    let mut builder = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .routes::<16>();
    for path in TEN_PLUS_ROUTES {
        builder = builder.route(path, get(get_temp));
    }
    let mut app = builder
        .well_known_core()
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    assert_eq!(app.site().len(), 16);
    assert_eq!(app.site().capacity(), 16);
    app.poll(0).expect("poll");

    let (_, bytes, sent) = app.transport().last_send.expect("sent");
    let parsed = decode(&bytes[..sent]).expect("decode reply");
    assert_eq!(parsed.code(), Code::CONTENT);
    assert_eq!(
        parsed.content_format().and_then(Result::ok),
        Some(ContentFormat::LINK_FORMAT)
    );
    let body = core::str::from_utf8(parsed.payload()).expect("utf8");
    assert_full_catalog(body);
}

#[test]
fn well_known_core_overflow_is_internal_error() {
    const TOO_LONG: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    const _: () = assert!(TOO_LONG.len() + 3 > INLINE_PAYLOAD);

    let mut site = Site::<1>::new();
    site.route(TOO_LONG, get(get_temp)).well_known_core();
    let mut scratch = LinkFormatScratch::<1>::new();
    let response = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(response.code(), Code::INTERNAL_SERVER_ERROR);
    assert!(response.payload().is_empty());
    assert_ne!(response.format(), Some(ContentFormat::LINK_FORMAT));
}

/// A path longer than [`LINK_FORMAT_PER_ROUTE`] still fits on N=1 because
/// capacity floors at [`INLINE_PAYLOAD`].
#[test]
fn well_known_core_small_n_keeps_inline_floor() {
    const PATH: &str = "sensors/temperature/celsius";
    const _: () = assert!(PATH.len() + 3 > LINK_FORMAT_PER_ROUTE);
    const _: () = assert!(PATH.len() + 3 <= INLINE_PAYLOAD);
    const _: () = assert!(link_format_capacity::<1>() == INLINE_PAYLOAD);

    let mut site = Site::<1>::new();
    site.route(PATH, get(get_temp)).well_known_core();
    let mut scratch = LinkFormatScratch::<1>::new();
    let response = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
    let body = core::str::from_utf8(response.payload()).expect("utf8");
    assert_eq!(body, "</sensors/temperature/celsius>");
}

#[test]
fn discovery_uri_preserves_decoded_segment_identity() {
    const SEGMENTS: [&str; 2] = ["AZaz09-._~!$&'()*+,;=:@", "a/b %2E?#<>\"\0é☃"];
    let mut site = Site::<1>::new();
    site.route(&SEGMENTS, get(get_temp)).well_known_core();
    let mut scratch = LinkFormatScratch::<1>::new();
    let response = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
    let body = core::str::from_utf8(response.payload()).unwrap();
    assert_eq!(
        body,
        "</AZaz09-._~!$&'()*+,;=:@/a%2Fb%20%252E%3F%23%3C%3E%22%00%C3%A9%E2%98%83>"
    );
    // Resolve the advertised path into decoded CoAP options, independently
    // checking that URI delimiters do not change the segment sequence.
    let target = body.strip_prefix("</").unwrap().strip_suffix('>').unwrap();
    for (encoded, original) in target.split('/').zip(SEGMENTS) {
        let mut decoded = [0u8; 128];
        let mut n = 0;
        let mut bytes = encoded.as_bytes();
        while let Some((&byte, rest)) = bytes.split_first() {
            if byte == b'%' {
                decoded[n] =
                    u8::from_str_radix(core::str::from_utf8(&rest[..2]).unwrap(), 16).unwrap();
                bytes = &rest[2..];
            } else {
                decoded[n] = byte;
                bytes = rest;
            }
            n += 1;
        }
        assert_eq!(&decoded[..n], original.as_bytes());
    }
    assert_eq!(target.split('/').count(), SEGMENTS.len());
}

#[test]
fn discovery_uri_distinguishes_literal_slash_and_percent_text() {
    let mut site = Site::<3>::new();
    site.route(&["a/b"], get(get_temp))
        .route("a/b", get(get_led))
        .route(&["%2F"], get(get_temp))
        .well_known_core();
    let mut scratch = LinkFormatScratch::<3>::new();
    let response = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(response.payload(), b"</a%2Fb>,</a/b>,</%252F>");
}

#[test]
fn discovery_uri_empty_catalog_needs_no_scratch() {
    let mut site = Site::<0>::new();
    site.well_known_core();
    let response = dispatch_well_known(&site, &mut []);
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
    assert!(response.payload().is_empty());
}

#[test]
fn discovery_uri_wire_reply_applies_query_filters() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let query = [Opt::uri_query("rt=missing")];
    let (wire, n) = encode_req_extra(Code::GET, &[".well-known", "core"], &query, &[]);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["a/b"], get(get_temp))
        .route(&[], get(get_led))
        .well_known_core()
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .unwrap();
    app.poll(0).unwrap();
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(parsed.content_format, Some(ContentFormat::LINK_FORMAT));
    assert!(parsed.payload[..parsed.payload_len].is_empty());

    let query = [Opt::uri_query("href=/a%2F*")];
    let (mut wire, n) = encode_req_extra(Code::GET, &[".well-known", "core"], &query, &[]);
    wire[2..4].copy_from_slice(&0x1002u16.to_be_bytes());
    app.io.inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(parsed.content_format, Some(ContentFormat::LINK_FORMAT));
    assert_eq!(&parsed.payload[..parsed.payload_len], b"</a%2Fb>");

    let query = [Opt::uri_query("href=/")];
    let (mut wire, n) = encode_req_extra(Code::GET, &[".well-known", "core"], &query, &[]);
    wire[2..4].copy_from_slice(&0x1003u16.to_be_bytes());
    app.io.inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CONTENT);
    assert_eq!(parsed.content_format, Some(ContentFormat::LINK_FORMAT));
    assert_eq!(&parsed.payload[..parsed.payload_len], b"</>");
}

#[test]
fn discovery_uri_encoded_capacity_refuses_then_recovers() {
    let mut site = Site::<1>::new();
    site.route("é", get(get_temp)).well_known_core();
    let identity = site.observe_resource(&["é"]);
    let mut short = [0xA5; 8];
    let refused = dispatch_well_known(&site, &mut short);
    assert_eq!(refused.code(), Code::INTERNAL_SERVER_ERROR);
    assert!(refused.payload().is_empty());
    assert_eq!(refused.format(), None);
    assert_eq!(short, [0xA5; 8]);
    assert_eq!(site.observe_resource(&["é"]), identity);
    let mut exact = [0; 9];
    let recovered = dispatch_well_known(&site, &mut exact);
    assert_eq!(recovered.code(), Code::CONTENT);
    assert_eq!(recovered.payload(), b"</%C3%A9>");
}

#[test]
fn discovery_uri_expansion_respects_existing_scratch_bound() {
    const PATH: &str = "%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%";
    assert!(PATH.len() + 3 <= INLINE_PAYLOAD);
    assert!(PATH.len() * 3 + 3 > INLINE_PAYLOAD);
    let mut site = Site::<1>::new();
    site.route(PATH, get(get_temp)).well_known_core();
    let mut scratch = LinkFormatScratch::<1>::new();
    let refused = dispatch_well_known(&site, scratch.as_mut());
    assert_eq!(refused.code(), Code::INTERNAL_SERVER_ERROR);
    assert!(refused.payload().is_empty());
    assert!(site.remove_route(PATH).unwrap());
    site.try_route("ok", get(get_temp)).unwrap();
    assert_eq!(
        dispatch_well_known(&site, scratch.as_mut()).payload(),
        b"</ok>"
    );
}

#[test]
fn discovery_uri_dot_routes_refuse_without_mutation() {
    use super::{IntoPath, PathError, RouteError};
    struct DotAdapter;
    impl IntoPath for DotAdapter {
        fn fill_path(self, out: &mut [&'static str]) -> Result<usize, PathError> {
            out[0] = "..";
            Ok(1)
        }
    }
    let mut site = Site::<2>::new();
    site.try_route("ok", get(get_temp)).unwrap();
    let identity = site.observe_resource(&["ok"]);
    for path in [".", "..", "a/../b", "x/./y"] {
        assert_eq!(
            site.try_route(path, get(get_led)).err(),
            Some(RouteError::Path(PathError::DotSegment))
        );
    }
    assert_eq!(
        site.try_route(&[".."], get(get_led)).err(),
        Some(RouteError::Path(PathError::DotSegment))
    );
    assert_eq!(
        site.try_route(DotAdapter, get(get_led)).err(),
        Some(RouteError::Path(PathError::DotSegment))
    );
    assert_eq!(site.len(), 1);
    assert_eq!(site.observe_resource(&["ok"]), identity);
    site.try_route(&["%2E"], get(get_led)).unwrap();
    assert_eq!(site.len(), 2);
}

#[test]
fn discovery_uri_inbound_dot_refuses_before_dispatch_and_recovers() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("ok", get(get_temp))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    for (i, segment) in [".", ".."].into_iter().enumerate() {
        let raw_mid = 0x2010 + i as u16;
        let mid = MessageId::new(raw_mid);
        let (wire, n) = encode_req_mid(Code::GET, &["ok", segment], &[], raw_mid);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll_with(i as u64, |_, _| panic!("invalid path dispatched"))
            .unwrap();
        let (destination, bytes, sent) = app.transport().last_send.expect("fresh refusal");
        let reply = decode(&bytes[..sent]).unwrap();
        assert_eq!(destination, peer);
        assert_eq!(reply.message_id(), mid);
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.token(), Token::new(&[0xA1]).unwrap());
        assert_eq!(reply.code(), Code::BAD_REQUEST);
    }
    let (wire, n) = encode_req_mid(Code::GET, &["ok"], &[], 0x2012);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(2).unwrap();
    let reply = last_reply(&app);
    assert_eq!(reply.code, Code::CONTENT);
    assert_eq!(&reply.payload[..reply.payload_len], b"21.5");
    let (wire, n) = encode_req(Code::GET, &[""], &[]);
    let request =
        crate::app::request::DecodedTestRequest::new(decode(&wire[..n]).unwrap(), peer).unwrap();
    let request = request.view();
    assert_eq!(request.path(), &[""]);
}

#[test]
fn discovery_uri_outgoing_dot_refuses_before_io_and_recovers() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    assert!(matches!(
        app.get("a/../b").to(peer).send(0),
        Err(Error::Path)
    ));
    assert!(matches!(app.get(&["."]).to(peer).send(0), Err(Error::Path)));
    assert!(app.transport().last_send.is_none());
    app.get(&["%2E"]).to(peer).send(0).unwrap();
    let (_, bytes, n) = app.transport().last_send.unwrap();
    let parsed = decode(&bytes[..n]).unwrap();
    assert_eq!(parsed.uri_path().next().unwrap().unwrap(), "%2E");
}

/// IANA experimental 65000–65535. Even ⇒ elective (LSB clear); unrecognized
/// critical options (e.g. 65001) are 4.02 before the handler, so this
/// number is safe to carry through decode and App dispatch.
#[derive(Clone, Copy)]
struct Experimental(OptionNumber);

impl Experimental {
    const fn new() -> Self {
        Self(OptionNumber::new(65000))
    }

    const fn number(self) -> OptionNumber {
        self.0
    }
}

fn put_std_and_custom(req: Request<'_>) -> Response<'static> {
    let experimental = Experimental::new();
    match (req.content_format(), req.get_option(experimental.number())) {
        (Some(Ok(ContentFormat::JSON)), Some(opt)) => Response::changed().payload_copy(opt.value()),
        _ => Response::new(Code::BAD_REQUEST),
    }
}

#[test]
fn request_carries_standard_and_custom_option() {
    let experimental = Experimental::new();
    assert!(!experimental.number().is_critical());

    let cf = ContentFormat::JSON.encode();
    let extra = [
        Opt::content_format(&cf),
        Opt::new(experimental.number(), b"vendor-x"),
    ];
    let (wire, n) = encode_req_extra(Code::PUT, &["probe"], &extra, &[]);

    let parsed = decode(&wire[..n]).expect("decode");
    assert_eq!(
        parsed.content_format().and_then(Result::ok),
        Some(ContentFormat::JSON)
    );
    assert_eq!(
        parsed.get_option(experimental.number()).map(Opt::value),
        Some(&b"vendor-x"[..])
    );
    parsed.check_rfc7252_options().expect("elective custom");

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["probe"], put(put_std_and_custom))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let reply = last_reply(&app);
    assert_eq!(reply.code, Code::CHANGED);
    assert_eq!(&reply.payload[..reply.payload_len], b"vendor-x");
}

#[test]
fn site_dispatch_table() {
    let mut site = Site::<4>::new();
    site.route(&["sensors", "temp"], get(get_temp))
        .route(&["leds", "0"], get(get_led).put(put_led));

    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).code(), Code::CONTENT);

    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).code(), Code::CONTENT);
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).payload(), b"off");
}

#[test]
fn route_path_splits_static_uri() {
    let mut site = Site::<4>::new();
    site.route("sensors/temp", get(get_temp));
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).code(), Code::CONTENT);
}

#[test]
fn route_slash_path_ignores_leading_slash() {
    let mut site = Site::<4>::new();
    site.route("/leds/0", get(get_led));
    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).code(), Code::CONTENT);
}

#[test]
#[should_panic(expected = "empty segment")]
fn route_rejects_empty_segments() {
    let mut site = Site::<4>::new();
    site.route("sensors//temp", get(get_temp));
}

#[test]
fn checked_routes_refuse_without_mutation_and_replace_when_full() {
    use super::{PathError, RouteError};
    let mut site = Site::<1>::new();
    site.try_route_path("/leds/0", get(get_led)).unwrap();
    let identity = site.observe_resource(&["leds", "0"]);
    assert_eq!(
        site.try_route("new", get(get_temp)).err(),
        Some(RouteError::Full)
    );
    assert_eq!(
        site.try_route("leds//0", post(post_led)).err(),
        Some(RouteError::Path(PathError::EmptySegment))
    );
    assert_eq!(
        site.try_route("a/b/c/d/e/f/g/h/i", get(get_temp)).err(),
        Some(RouteError::Path(PathError::TooLong))
    );
    assert_eq!(site.len(), 1);
    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let req = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..n]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 1]).payload(), b"off");
    site.try_route(&["leds", "0"], post(post_led)).unwrap();
    assert_eq!(site.len(), 1);
    assert_eq!(site.observe_resource(&["leds", "0"]), identity);
    assert_eq!(
        site.dispatch(req, &mut [0; 1]).code(),
        Code::METHOD_NOT_ALLOWED
    );
    let (wire, n) = encode_req(Code::POST, &["leds", "0"], &[]);
    let req = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..n]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 1]).code(), Code::CHANGED);
}

#[test]
fn checked_routes_support_root_and_zero_capacity() {
    use super::RouteError;
    let mut empty = Site::<0>::new();
    assert_eq!(
        empty.try_route(&[], get(get_led)).err(),
        Some(RouteError::Full)
    );
    assert!(empty.is_empty());
    let mut site = Site::<1>::new();
    site.try_route(&[], get(get_led)).unwrap();
    let (wire, n) = encode_req(Code::GET, &[], &[]);
    let req = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..n]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 1]).payload(), b"off");
}

#[test]
fn checked_routes_refuse_invalid_adapter_count_without_mutation() {
    use super::{IntoPath, MAX_PATH_SEGMENTS, PathError, RouteError};
    struct Overreported;
    impl IntoPath for Overreported {
        fn fill_path(self, _: &mut [&'static str]) -> Result<usize, PathError> {
            Ok(MAX_PATH_SEGMENTS + 1)
        }
    }
    let mut site = Site::<2>::new();
    site.try_route("leds/0", get(get_led)).unwrap();
    assert_eq!(
        site.try_route(Overreported, get(get_temp)).err(),
        Some(RouteError::Path(PathError::TooLong))
    );
    assert_eq!(site.len(), 1);
    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let req = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..n]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 1]).payload(), b"off");
    site.try_route("new", get(get_temp)).unwrap();
    assert_eq!(site.len(), 2);
}

#[test]
fn route_removal_preserves_other_identity_dispatch_and_catalog_with_holes() {
    let mut site = Site::<2>::new();
    site.route("first", get(get_led))
        .route("second", get(get_temp))
        .well_known_core();
    let second = site.observe_resource(&["second"]);
    assert!(site.remove_route("first").unwrap());
    assert!(!site.remove_route("first").unwrap());
    assert_eq!(site.len(), 1);
    assert_eq!(site.observe_resource(&["second"]), second);
    assert_eq!(
        site.remove_route("bad//path"),
        Err(super::PathError::EmptySegment)
    );
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["second"], &[]);
    let req =
        crate::app::request::DecodedTestRequest::new(decode(&wire[..n]).unwrap(), peer).unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 128]).payload(), b"21.5");
    let (wire, n) = encode_req(Code::GET, &[".well-known", "core"], &[]);
    let req =
        crate::app::request::DecodedTestRequest::new(decode(&wire[..n]).unwrap(), peer).unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 128]).payload(), b"</second>");
    site.try_route("third", get(get_led)).unwrap();
    assert!(site.is_full());
    assert_eq!(site.observe_resource(&["second"]), second);
    let (wire, n) = encode_req(Code::GET, &["first"], &[]);
    let req =
        crate::app::request::DecodedTestRequest::new(decode(&wire[..n]).unwrap(), peer).unwrap();
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0; 128]).code(), Code::NOT_FOUND);
    assert!(site.remove_route("third").unwrap());
    // The original convenience API also inserts into the vacant slot.
    site.route("fourth", get(get_led));
    assert_eq!(site.len(), 2);
    assert_eq!(site.observe_resource(&["second"]), second);
    let (wire, n) = encode_req(Code::GET, &[".well-known", "core"], &[]);
    let req =
        crate::app::request::DecodedTestRequest::new(decode(&wire[..n]).unwrap(), peer).unwrap();
    let req = req.view();
    assert_eq!(
        site.dispatch(req, &mut [0; 128]).payload(),
        b"</fourth>,</second>"
    );
}

#[test]
fn route_removal_handles_zero_capacity_root_and_exact_segments() {
    let mut zero = Site::<0>::new();
    assert_eq!(zero.remove_route(&[]), Ok(false));
    assert!(zero.is_empty());
    let mut site = Site::<2>::new();
    site.route(&["a/b"], get(get_led))
        .route("a/b", get(get_temp));
    assert_eq!(site.remove_route("/a/b"), Ok(true));
    assert_eq!(site.len(), 1);
    assert!(!site.observe_resource(&["a/b"]).is_none());
    assert_eq!(site.remove_route(&["a/b"]), Ok(true));
    assert!(site.is_empty());
    site.route(&[], get(get_led));
    assert_eq!(site.remove_route(&[]), Ok(true));
    assert!(site.is_empty());
    assert_eq!(
        site.remove_route("bad//path"),
        Err(super::PathError::EmptySegment)
    );
}

#[test]
fn route_removal_waits_for_call_cancellation_and_collection_without_io() {
    use super::{PathError, RouteRemovalError};
    let mut app = App::profile::<profiles::Constrained>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("target", get(get_led))
        .bind(RecordIo::default())
        .unwrap();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let call = app.get("remote").to(peer).send(0).unwrap();
    let sent = app.transport().sent_n;
    let metrics = app.metrics();
    assert_eq!(app.remove_route("missing"), Ok(false));
    assert_eq!(
        app.remove_route("bad//path"),
        Err(RouteRemovalError::Path(PathError::EmptySegment))
    );
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    assert_eq!(app.transport().sent_n, sent);
    assert_eq!(app.metrics(), metrics);
    assert!(app.site.route_index(&["target"]).is_some());
    assert!(app.cancel(call));
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::Cancelled
    );
    assert_eq!(app.remove_route("target"), Ok(true));
    assert_eq!(app.transport().sent_n, sent);
    app.try_route("replacement", get(get_temp)).unwrap();
    assert!(app.get("fresh").to(peer).send(1).is_ok());
}

#[test]
fn route_removal_waits_for_deferred_and_duplicate_history_expiry() {
    use super::RouteRemovalError;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .block_wise::<false>()
        .deferred::<1>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("target", get(get_led))
        .bind(RecordIo::default())
        .unwrap();
    let (wire, n) = encode_req(Code::POST, &["target"], b"work");
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    assert!(app.cancel_deferred(handle.unwrap()));
    // Cancellation must not erase duplicate history to reclaim configuration early.
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    let sent = app.transport().sent_n;
    app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS))
        .unwrap();
    assert_eq!(app.remove_route("target"), Ok(true));
    assert_eq!(app.transport().sent_n, sent);
    app.try_route("fresh", get(get_temp)).unwrap();
    assert_eq!(app.site.len(), 1);
}

#[test]
fn route_removal_waits_for_observe_terminal_response_and_history() {
    use super::RouteRemovalError;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[3]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .block_wise::<false>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("target", get(get_obs))
        .bind(WideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide_token(
        Code::GET,
        &["target"],
        &[Opt::observe_register()],
        100,
        token,
    );
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert!(
        app.engine
            .lookup_observe(ObserveKey::new(token, peer))
            .is_some()
    );
    let sends = app.transport().send_n;
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    assert_eq!(app.transport().send_n, sends);
    assert_eq!(
        app.notify(1, &["target"], Response::not_found()).unwrap(),
        1
    );
    let terminal = last_wide(&app);
    assert_eq!(terminal.code(), Code::NOT_FOUND);
    assert_eq!(terminal.ty(), Type::Confirmable);
    let terminal_mid = terminal.message_id();
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    let ack = Message::empty_ack(terminal_mid);
    let mut wire = [0; WIRE];
    let n = encode(&ack, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    assert!(
        app.engine
            .lookup_observe(ObserveKey::new(token, peer))
            .is_none()
    );
    app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS) + 1)
        .unwrap();
    assert_eq!(app.remove_route("target"), Ok(true));
    app.try_route("fresh", get(get_temp)).unwrap();
    assert_eq!(
        app.signal(&["fresh"]),
        0,
        "freed slot must not inherit observers"
    );
}

#[test]
fn route_removal_waits_for_retained_transfer_body_and_recovers_after_release() {
    use super::RouteRemovalError;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .block_wise::<true>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("target", get(get_led))
        .bind(RecordIo::default())
        .unwrap();
    let key = BlockKey::new(Token::new(&[8]).unwrap(), peer);
    let block = BlockValue::new(0, true, 0).unwrap();
    app.engine
        .apply_block1(key, block, &[7; 16], Some(32))
        .unwrap();
    let body = app.engine.lookup_rx_body(key).unwrap();
    assert_eq!(app.remove_route("target"), Err(RouteRemovalError::Busy));
    assert_eq!(app.engine.lookup_rx_body(key), Some(body));
    assert_eq!(app.transport().sent_n, 0);
    app.engine.release_rx_body(body).unwrap();
    assert_eq!(app.remove_route("target"), Ok(true));
    app.try_route("fresh", get(get_temp)).unwrap();
    app.engine
        .apply_block1(key, block, &[9; 16], Some(32))
        .unwrap();
    assert!(app.engine.lookup_rx_body(key).is_some());
}

#[test]
fn replacing_route_changes_handler() {
    let mut site = Site::<2>::new();
    site.route(&["leds", "0"], get(get_led));
    site.route(&["leds", "0"], post(post_led));

    let (wire, n) = encode_req(Code::GET, &["leds", "0"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(
        site.dispatch(req, &mut [0u8; 1]).code(),
        Code::METHOD_NOT_ALLOWED
    );

    let (wire, n) = encode_req(Code::POST, &["leds", "0"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(site.dispatch(req, &mut [0u8; 1]).code(), Code::CHANGED);
}

#[test]
fn response_builders() {
    assert_eq!(
        Response::<crate::message::Token>::changed().code(),
        Code::CHANGED
    );
    assert_eq!(
        Response::<crate::message::Token>::not_found().code(),
        Code::NOT_FOUND
    );
    assert_eq!(
        Response::<crate::message::Token>::method_not_allowed().code(),
        Code::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        Response::<crate::message::Token>::content(b"x").payload(),
        b"x"
    );
    let cf = Response::<crate::message::Token>::content(b"x")
        .content_format(ContentFormat::LINK_FORMAT)
        .max_age(60)
        .observe(3)
        .etag(b"ab");
    assert_eq!(cf.format(), Some(ContentFormat::LINK_FORMAT));
    assert_eq!(cf.max_age_secs(), Some(60));
    assert_eq!(cf.observe_seq(), Some(3));
    assert_eq!(cf.etag_bytes(), Some(&b"ab"[..]));
    let created = Response::<crate::message::Token>::created()
        .location_path("location1")
        .location_path("location2")
        .location_query("first=1")
        .location_query("second=2");
    assert_eq!(created.code(), Code::CREATED);
    assert_eq!(created.location_paths(), &["location1", "location2"]);
    assert_eq!(created.location_queries(), &["first=1", "second=2"]);
    assert!(
        Response::<crate::message::Token>::content(b"later")
            .separate()
            .is_separate()
    );
    assert!(!Response::<crate::message::Token>::content(b"now").is_separate());
    let echo = EchoOpt::mint(9, &[]).expect("mint");
    assert_eq!(
        Response::<crate::message::Token>::unauthorized()
            .echo(echo)
            .echo_option(),
        Some(echo)
    );

    let problem = Response::<crate::message::Token>::problem(Code::BAD_REQUEST)
        .title("Bad Request")
        .detail("Uri-Path is not UTF-8");
    assert_eq!(problem.code(), Code::BAD_REQUEST);
    assert_eq!(problem.format(), Some(ContentFormat::PROBLEM_DETAILS));
    let details = problem.problem_details().expect("problem");
    assert_eq!(details.response_code(), Some(Code::BAD_REQUEST));
    assert_eq!(details.title_text(), Some("Bad Request"));
    assert_eq!(details.detail_text(), Some("Uri-Path is not UTF-8"));
    assert!(
        Response::<crate::message::Token>::not_found()
            .problem_details()
            .is_none()
    );
}

#[test]
fn request_view_has_path_token_and_no_body() {
    use crate::message::OwnedToken;

    fn assert_send<T: OwnedToken + Send>() {
        fn accepts_send(_: impl Send) {}
        accepts_send(None::<Request<'_, T>>);
    }
    fn assert_sync<T: OwnedToken + Sync>() {
        fn accepts_sync(_: impl Sync) {}
        accepts_sync(None::<Request<'_, T>>);
    }
    assert_send::<Token>();
    assert_sync::<Token>();
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let parsed = decode(&wire[..n]).expect("decode");
    let req =
        crate::app::request::DecodedTestRequest::new(parsed, Endpoint::v4([192, 0, 2, 1], 5683))
            .expect("req");
    let req = req.view();
    assert_eq!(req.path(), &["sensors", "temp"][..]);
    assert_eq!(req.token(), Token::new(&[0xA1]).expect("token"));
    assert!(!req.has_body());
    assert!(req.body().is_none());
    assert!(req.payload().is_empty());
    assert!(req.content_format().is_none());
    assert!(req.uri_query().next().is_none());
}

struct BlockReq<'a> {
    code: Code,
    path: &'a [&'a str],
    payload: &'a [u8],
    num: u32,
    more: bool,
    size: u16,
    mid: u16,
    size1: Option<u32>,
    q_block: bool,
}

fn encode_req_block1(
    code: Code,
    path: &[&str],
    payload: &[u8],
    num: u32,
    more: bool,
    size: u16,
    mid: u16,
) -> ([u8; 256], usize) {
    encode_block_req(BlockReq {
        code,
        path,
        payload,
        num,
        more,
        size,
        mid,
        size1: None,
        q_block: false,
    })
}

fn encode_block_req(req: BlockReq<'_>) -> ([u8; 256], usize) {
    let token = Token::new(&[0xA1]).expect("token");
    let mut opts = OptionsBuilder::<8>::new();
    for segment in req.path {
        opts.push(Opt::uri_path(segment)).expect("path");
    }
    let size1_enc = req.size1.map(encode_uint);
    if let Some(ref encoded) = size1_enc {
        opts.push(Opt::size1(encoded)).expect("size1");
    }
    let block = BlockValue::from_size(req.num, req.more, req.size).expect("block");
    let encoded = block.encode();
    if req.q_block {
        opts.push(Opt::q_block1(&encoded)).expect("q-block1");
        opts.push(Opt::request_tag(b"upload-1"))
            .expect("request-tag");
    } else {
        opts.push(Opt::block1(&encoded)).expect("block1");
    }
    let msg = Message::new(Type::Confirmable, req.code, MessageId::new(req.mid))
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(req.payload);
    let mut buf = [0u8; 256];
    let n = encode(&msg, &mut buf).expect("encode");
    (buf, n)
}

const LED_PATH: &[&str] = &["leds", "0"];

fn q_block1(payload: &[u8], num: u32, more: bool, mid: u16, size1: u32) -> BlockReq<'_> {
    BlockReq {
        code: Code::PUT,
        path: LED_PATH,
        payload,
        num,
        more,
        size: 16,
        mid,
        size1: Some(size1),
        q_block: true,
    }
}

#[test]
fn block1_incomplete_is_continue() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let payload = [0xABu8; 16];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &payload, 0, true, 16, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let reply = last_reply(&app);
    assert_eq!(reply.code, Code::CONTINUE);
    let block1 = reply.block1.expect("RFC 7959 echoes Block1 on 2.31");
    assert_eq!(block1.num(), 0);
    assert!(block1.more());
}

#[test]
fn block1_option_storage_refusal_does_not_advertise_a_body_limit() {
    let query = core::str::from_utf8(&[b'x'; 250]).unwrap();
    let block = BlockValue::from_size(0, true, 16).unwrap().encode();
    let opts = [
        Opt::uri_path("leds"),
        Opt::uri_path("0"),
        Opt::uri_query(query),
        Opt::uri_query(query),
        Opt::block1(&block),
    ];
    let request = Message::new(Type::Confirmable, Code::PUT, MessageId::new(17))
        .with_token(Token::from_checked(&[7]))
        .with_options(&opts)
        .with_payload(&[3; 16]);
    let mut wire = [0; WIRE];
    let n = encode(&request, &mut wire).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((Endpoint::v4([192, 0, 2, 1], 5683), wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    let reply = last_wide(&app);
    assert_eq!(reply.code(), Code::REQUEST_ENTITY_TOO_LARGE);
    assert!(reply.block1().is_none());
    assert!(reply.size1().is_none());
}

#[cfg(feature = "oscore")]
#[test]
fn protected_block1_limit_is_in_the_authenticated_reply() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let context = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[3; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = context(&[1], &[2]);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::WithRxBody<profiles::Constrained, 1, 1024>>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    app.set_oscore(&mut Some(context(&[2], &[1]))).unwrap();
    let token = Token::from_checked(&[7]);
    for num in 0..=16u16 {
        let block = BlockValue::from_size(u32::from(num), num < 16, 64)
            .unwrap()
            .encode();
        let opts = [
            Opt::uri_path("leds"),
            Opt::uri_path("0"),
            Opt::block1(&block),
        ];
        let request = Message::new(Type::Confirmable, Code::PUT, MessageId::new(17 + num))
            .with_token(token)
            .with_options(&opts)
            .with_payload(&[3; 64]);
        let mut wire = [0; 256];
        let n = client.protect_request(&request, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll(u64::from(num)).unwrap();
        let (_, packet, len) = app.transport().last_send.unwrap();
        let outer = decode(&packet[..len]).unwrap();
        assert!(outer.oscore().is_some());
        assert!(outer.size1().is_none());
        let mut scratch = [0; 256];
        let reply = client
            .unprotect_response(&outer, client.lookup(token).unwrap(), &mut scratch)
            .unwrap();
        if num < 16 {
            assert_eq!(reply.code(), Code::CONTINUE);
            assert!(reply.size1().is_none());
        } else {
            assert_eq!(reply.code(), Code::REQUEST_ENTITY_TOO_LARGE);
            assert!(reply.block1().is_none());
            assert_eq!(reply.size1(), Some(Ok(1024)));
        }
    }
    assert!(
        app.engine()
            .rx_body_transfer(crate::storage::SlotId::from_index(0))
            .is_none()
    );
}

#[test]
fn block1_known_limit_advertises_the_receive_body_size() {
    type Profile = profiles::WithRxBody<profiles::Constrained, 1, 1024>;
    let mut app = App::profile::<Profile>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: None,
            last_send: None,
        })
        .expect("bind");
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for num in (0..=16u16).chain([16]) {
        let mid = 0x1070 + num;
        let more = num < 16;
        let (wire, n) =
            encode_req_block1(Code::PUT, LED_PATH, &[7; 64], u32::from(num), more, 64, mid);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll(u64::from(mid)).expect("poll");
        let (to, packet, len) = app.transport().last_send.expect("reply");
        let reply = decode(&packet[..len]).expect("decode");
        assert_eq!(to, peer);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.ty(), Type::Acknowledgement);
        if more {
            assert_eq!(reply.code(), Code::CONTINUE);
            assert!(reply.size1().is_none());
        } else {
            assert_eq!(reply.code(), Code::REQUEST_ENTITY_TOO_LARGE);
            assert!(reply.block1().is_none());
            assert_eq!(reply.size1(), Some(Ok(1024)));
        }
    }
    let next = Endpoint::v4([192, 0, 2, 2], 5683);
    for (num, more, code) in [(0, true, Code::CONTINUE), (1, false, Code::CHANGED)] {
        let mid = 0x1100 + num;
        let (wire, n) =
            encode_req_block1(Code::PUT, LED_PATH, &[9; 16], u32::from(num), more, 16, mid);
        app.transport_mut().inbox = Some((next, wire, n));
        app.transport_mut().last_send = None;
        app.poll(u64::from(mid)).unwrap();
        let (to, bytes, len) = app.transport().last_send.unwrap();
        let reply = decode(&bytes[..len]).unwrap();
        assert_eq!(to, next);
        assert_eq!(reply.code(), code);
        if !more {
            assert_eq!(reply.payload(), &[9; 32]);
        }
    }
}

#[test]
fn block1_full_pool_preserves_the_owner_and_admits_the_refused_peer_after_release() {
    let first = Endpoint::v4([192, 0, 2, 1], 5683);
    let second = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: None,
            last_send: None,
        })
        .expect("bind");

    for (index, (peer, value, num, more, expected)) in [
        (first, 1, 0, true, Code::CONTINUE),
        (second, 2, 0, true, Code::REQUEST_ENTITY_TOO_LARGE),
        (second, 3, 1, false, Code::REQUEST_ENTITY_INCOMPLETE),
        (first, 2, 1, false, Code::CHANGED),
        (second, 4, 0, true, Code::CONTINUE),
        (second, 5, 1, false, Code::CHANGED),
    ]
    .into_iter()
    .enumerate()
    {
        let mid = 0x1040 + index as u16;
        let (wire, n) = encode_req_block1(Code::PUT, LED_PATH, &[value; 16], num, more, 16, mid);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll(index as u64).expect("poll");
        let (to, packet, len) = app.transport().last_send.expect("reply");
        let reply = decode(&packet[..len]).expect("decode");
        assert_eq!(to, peer);
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.token(), Token::new(&[0xA1]).expect("token"));
        assert_eq!(reply.code(), expected);
        if expected == Code::REQUEST_ENTITY_TOO_LARGE {
            assert!(reply.block1().is_none());
            assert!(reply.size1().is_none());
        }
        if expected == Code::CHANGED {
            assert_eq!(reply.payload().len(), 32);
            assert_eq!(&reply.payload()[..16], &[value - 1; 16]);
            assert_eq!(&reply.payload()[16..], &[value; 16]);
        }
    }
    assert_eq!(app.metrics().saturated, 1);
}

#[test]
fn block1_acked_num_retransmit_is_continue() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let payload = [0xABu8; 16];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &payload, 0, true, 16, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("first NUM0");
    assert_eq!(last_reply(&app).code, Code::CONTINUE);

    // Lossy retransmit of the already-acked NUM (same CON MID + payload).
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &payload, 0, true, 16, 0x1001);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("retransmit NUM0");
    let reply = last_reply(&app);
    assert_eq!(
        reply.code,
        Code::CONTINUE,
        "retransmit of acked NUM must replay 2.31, not 4.08"
    );
    let block1 = reply.block1.expect("RFC 7959 echoes Block1 on 2.31");
    assert_eq!(block1.num(), 0);
    assert!(block1.more());

    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &payload, 2, true, 16, 0x1003);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(2).expect("gap NUM2");
    assert_eq!(
        last_reply(&app).code,
        Code::REQUEST_ENTITY_INCOMPLETE,
        "true Gap stays 4.08"
    );
}

#[test]
fn block_and_qblock_do_not_share_a_packet_or_a_body() {
    // RFC 9177 §4.1: without an Inner/Outer split, Block and Q-Block in one
    // packet are 4.02. A later request that uses the other option is a
    // separate body; it does not continue the first transfer.
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn take(req: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let bytes = req.body().unwrap_or(req.payload());
        Response::changed().payload_copy(bytes)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let block = BlockValue::from_size(0, true, 16).unwrap().encode();
    let mut mixed = OptionsBuilder::<8>::new();
    mixed.push(Opt::uri_path("leds")).unwrap();
    mixed.push(Opt::uri_path("0")).unwrap();
    mixed.push(Opt::q_block1(&block)).unwrap();
    mixed.push(Opt::block1(&block)).unwrap();
    let size1 = encode_uint(16);
    mixed.push(Opt::size1(&size1)).unwrap();
    mixed.push(Opt::request_tag(b"upload-1")).unwrap();
    let msg = Message::new(Type::Confirmable, Code::PUT, MessageId::new(0x2101))
        .with_token(Token::new(&[0xA1]).unwrap())
        .with_options(mixed.as_slice())
        .with_payload(&[0xAB; 16]);
    let mut wire = [0u8; 256];
    let n = encode(&msg, &mut wire).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(take))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .unwrap();
    app.poll(0).unwrap();
    assert_eq!(last_reply(&app).code, Code::BAD_OPTION);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);

    let classic = [b'A'; 16];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &classic, 0, true, 16, 0x2102);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).unwrap();
    assert_eq!(last_reply(&app).code, Code::CONTINUE);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);

    let (wire, n) = encode_block_req(BlockReq {
        code: Code::PUT,
        path: LED_PATH,
        payload: b"q",
        num: 0,
        more: false,
        size: 16,
        mid: 0x2103,
        size1: Some(1),
        q_block: true,
    });
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(2).unwrap();
    let q_reply = last_reply(&app);
    assert_eq!(q_reply.code, Code::CHANGED);
    assert_eq!(&q_reply.payload[..q_reply.payload_len], b"q");

    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], b"Z", 1, false, 16, 0x2104);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(3).unwrap();
    let classic_reply = last_reply(&app);
    assert_eq!(classic_reply.code, Code::CHANGED);
    let mut expected = [b'A'; 17];
    expected[16] = b'Z';
    assert_eq!(
        &classic_reply.payload[..classic_reply.payload_len],
        &expected
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 2);

    let download = BlockValue::from_size(0, false, 16).unwrap().encode();
    let mut download_mix = OptionsBuilder::<8>::new();
    download_mix.push(Opt::uri_path("leds")).unwrap();
    download_mix.push(Opt::uri_path("0")).unwrap();
    download_mix.push(Opt::block2(&download)).unwrap();
    download_mix.push(Opt::q_block2(&download)).unwrap();
    let download_msg = Message::new(Type::Confirmable, Code::GET, MessageId::new(0x2105))
        .with_token(Token::new(&[0xA2]).unwrap())
        .with_options(download_mix.as_slice());
    let mut download_wire = [0u8; 256];
    let n = encode(&download_msg, &mut download_wire).unwrap();
    app.transport_mut().inbox = Some((peer, download_wire, n));
    app.transport_mut().last_send = None;
    app.poll(4).unwrap();
    assert_eq!(last_reply(&app).code, Code::BAD_OPTION);
    assert_eq!(CALLS.load(Ordering::SeqCst), 2);
}

#[test]
fn block1_smaller_szx_continues_at_the_filled_byte() {
    fn take(req: Request<'_>) -> Response<'static> {
        let bytes = req.body().expect("assembled body");
        assert_eq!(bytes.len(), 80);
        assert!(bytes[..64].iter().all(|byte| *byte == b'A'));
        assert!(bytes[64..].iter().all(|byte| *byte == b'C'));
        Response::changed()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first = [b'A'; 64];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &first, 0, true, 64, 0x2201);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(take))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .unwrap();
    app.poll(0).unwrap();
    assert_eq!(last_reply(&app).code, Code::CONTINUE);

    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &[b'B'; 16], 1, true, 16, 0x2202);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).unwrap();
    assert_eq!(last_reply(&app).code, Code::REQUEST_ENTITY_INCOMPLETE);

    let tail = [b'C'; 16];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &tail, 4, false, 16, 0x2203);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(2).unwrap();
    assert_eq!(last_reply(&app).code, Code::CHANGED);
}

#[test]
fn client_adopts_smaller_block1_size_from_continue() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.put("upload").payload(&LARGE).to(peer).send(0).unwrap();
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(first.block1().unwrap().unwrap().szx(), BlockValue::SZX_MAX);
    let block = BlockValue::from_size(0, true, 64).unwrap().encode();
    let opts = [Opt::block1(&block)];
    let ack = Message::new(Type::Acknowledgement, Code::CONTINUE, first.message_id())
        .with_token(call.token())
        .with_options(&opts);
    let mut wire = [0u8; WIRE];
    let n = encode(&ack, &mut wire).unwrap();
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let next = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let block = next.block1().unwrap().unwrap();
    assert_eq!(block.num(), 16);
    assert_eq!(block.szx(), 2);
    assert_eq!(next.payload(), &LARGE[1024..1088]);
}

#[test]
fn block1_complete_exposes_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first = [b'A'; 16];
    let second = *b"REST";
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &first, 0, true, 16, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(last_reply(&app).code, Code::CONTINUE);

    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &second, 1, false, 16, 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CHANGED);
    assert_eq!(
        &parsed.payload[..parsed.payload_len],
        b"AAAAAAAAAAAAAAAAREST"
    );
}

#[test]
fn qblock1_incomplete_con_is_empty_ack() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let payload = [0xABu8; 16];
    let (wire, n) = encode_block_req(q_block1(&payload, 0, true, 0x1001, 32));
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(last_reply(&app).code, Code::EMPTY);
}

#[test]
fn qblock1_complete_exposes_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first = [b'A'; 16];
    let second = *b"REST";
    let (wire, n) = encode_block_req(q_block1(&first, 0, true, 0x1001, 20));
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(last_reply(&app).code, Code::EMPTY);

    let (wire, n) = encode_block_req(q_block1(&second, 1, false, 0x1002, 20));
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("poll");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::CHANGED);
    assert_eq!(
        &parsed.payload[..parsed.payload_len],
        b"AAAAAAAAAAAAAAAAREST"
    );
}

#[test]
fn qblock1_full_pool_refusal_preserves_the_admitted_upload_and_allows_reuse() {
    let first = Endpoint::v4([192, 0, 2, 1], 5683);
    let second = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();

    for (step, (peer, num, value, expected)) in [
        (first, 0, 1, Code::EMPTY),
        (second, 0, 3, Code::REQUEST_ENTITY_TOO_LARGE),
        (first, 1, 2, Code::CHANGED),
        (second, 0, 3, Code::EMPTY),
        (second, 1, 4, Code::CHANGED),
    ]
    .into_iter()
    .enumerate()
    {
        let mid = 0x1040 + step as u16;
        let (wire, len) = encode_block_req(q_block1(&[value; 16], num, num == 0, mid, 32));
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(step as u64).unwrap();
        let (dest, wire, len) = app.transport_mut().last_send.take().unwrap();
        let reply = decode(&wire[..len]).unwrap();
        assert_eq!(dest, peer);
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.code(), expected);
        assert!(reply.q_block1().is_none());
        assert!(reply.size1().is_none());
        if expected == Code::CHANGED {
            assert_eq!(reply.payload().len(), 32);
            assert_eq!(&reply.payload()[..16], &[value - 1; 16]);
            assert_eq!(&reply.payload()[16..], &[value; 16]);
        }
    }
    assert_eq!(app.metrics().saturated, 1);
}

#[test]
fn qblock1_rejects_known_oversize_before_requiring_a_body_slot() {
    type Profile = profiles::WithRxBody<profiles::Constrained, 1, 1024>;
    let too_large = Endpoint::v4([192, 0, 2, 1], 5683);
    let acceptable = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<Profile>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();

    for (step, (peer, num, size, expected)) in [
        (too_large, 0, 1040, Code::REQUEST_ENTITY_TOO_LARGE),
        (acceptable, 0, 32, Code::EMPTY),
        (acceptable, 1, 32, Code::CHANGED),
    ]
    .into_iter()
    .enumerate()
    {
        let mid = 0x1050 + step as u16;
        let (wire, len) = encode_block_req(q_block1(&[5; 16], num, num == 0, mid, size));
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(step as u64).unwrap();
        let (dest, wire, len) = app.transport_mut().last_send.take().unwrap();
        let reply = decode(&wire[..len]).unwrap();
        assert_eq!(dest, peer);
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.code(), expected);
        assert!(reply.q_block1().is_none());
        if expected == Code::REQUEST_ENTITY_TOO_LARGE {
            assert_eq!(reply.size1(), Some(Ok(1024)));
        } else {
            assert!(reply.size1().is_none());
        }
        if expected == Code::CHANGED {
            assert_eq!(reply.payload(), &[5; 32]);
        }
    }
    assert_eq!(app.metrics().saturated, 0);
}

#[test]
fn qblock1_holes_are_request_entity_incomplete() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first = [0x11u8; 16];
    let last = [0x33u8; 8];
    let (mut wire, n) = encode_block_req(q_block1(&first, 0, true, 0x1001, 40));
    wire[0] |= 0x10; // NON payloads use delayed missing-block reporting.
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(app.transport().last_send.is_none());

    let (mut wire, n) = encode_block_req(q_block1(&last, 2, false, 0x1002, 40));
    wire[0] |= 0x10;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("poll");
    assert!(app.transport().last_send.is_none());

    app.transport_mut().inbox = None;
    app.transport_mut().last_send = None;
    app.poll(2).expect("armed");
    assert!(app.transport().last_send.is_none());
    app.poll(1 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
        .expect("recover");
    let parsed = last_reply(&app);
    assert_eq!(parsed.ty, Type::NonConfirmable);
    assert_eq!(parsed.code, Code::REQUEST_ENTITY_INCOMPLETE);
    assert_eq!(parsed.content_format, Some(ContentFormat::MISSING_BLOCKS));
    let mut nums = [0u32; 4];
    let n =
        MissingBlocks::decode(&parsed.payload[..parsed.payload_len], &mut nums).expect("cbor-seq");
    assert_eq!(&nums[..n], &[1]);
    assert!(ProblemDetails::decode(&parsed.payload[..parsed.payload_len]).is_err());
}

#[test]
fn qblock1_duplicate_con_repeats_ack_and_preserves_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let payload = [0xABu8; 16];
    let (wire, n) = encode_block_req(q_block1(&payload, 0, true, 0x1001, 32));
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(last_reply(&app).code, Code::EMPTY);

    let (wire, n) = encode_block_req(q_block1(&payload, 0, true, 0x1002, 32));
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().last_send = None;
    app.poll(1).expect("duplicate");
    let parsed = last_reply(&app);
    assert_eq!(parsed.code, Code::EMPTY);
    assert_eq!(parsed.ty, Type::Acknowledgement);
    assert_eq!(parsed.payload_len, 0);
    let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
        .with_identity(crate::storage::BodyTag::new(b"upload-1").unwrap());
    let id = app.engine.lookup_rx_body(key).unwrap();
    assert_eq!(app.engine.rx_body_payload(id), Some(payload.as_slice()));
}

#[test]
fn qblock2_recover_sent_from_poll() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xA1]).expect("token");
    let key = BlockKey::new(token, peer);
    let body: [u8; 40] = core::array::from_fn(|i| (i + 7) as u8);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(Loopback::default())
        .expect("bind");
    let engine = app.engine_mut();
    engine
        .apply_q_block2(
            key,
            BlockValue::from_size(0, true, 16).expect("0"),
            &body[..16],
            Some(40),
        )
        .expect("0");
    engine
        .apply_q_block2(
            key,
            BlockValue::from_size(2, false, 16).expect("2"),
            &body[32..],
            Some(40),
        )
        .expect("2");
    assert_eq!(app.next_timeout(), Some(0));
    app.poll(0).expect("arm");
    assert_eq!(
        app.next_timeout(),
        Some(u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
    );
    assert!(app.transport().last_send.is_none());
    app.poll(u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
        .expect("poll recover");
    let (_, bytes, n) = app.transport().last_send.expect("sent recover");
    let parsed = decode(&bytes[..n]).expect("decode recover");
    assert_eq!(parsed.ty(), Type::NonConfirmable);
    assert_eq!(parsed.code(), Code::GET);
    assert_eq!(parsed.token(), token);
    let mut nums = [0u32; 2];
    let mut count = 0usize;
    for item in parsed.q_block2() {
        let v = item.expect("val");
        assert!(!v.more());
        nums[count] = v.num();
        count += 1;
    }
    assert_eq!(&nums[..count], &[1]);
    assert!(parsed.observe().is_none());
}

#[test]
fn block_wise_bind_uses_body_pools() {
    let app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(Loopback::default())
        .expect("bind");
    assert!(app.engine().has_body_pools());
}

struct WideLoopback {
    inbox: Option<(Endpoint, [u8; WIRE], usize)>,
    sends: [[u8; WIRE]; 4],
    send_lens: [usize; 4],
    send_n: usize,
}

impl Default for WideLoopback {
    fn default() -> Self {
        Self {
            inbox: None,
            sends: [[0; WIRE]; 4],
            send_lens: [0; 4],
            send_n: 0,
        }
    }
}

struct QWideLoopback {
    inbox: Option<(Endpoint, [u8; WIRE], usize)>,
    sends: [[u8; WIRE]; 16],
    send_lens: [usize; 16],
    send_n: usize,
}

impl Default for QWideLoopback {
    fn default() -> Self {
        Self {
            inbox: None,
            sends: [[0; WIRE]; 16],
            send_lens: [0; 16],
            send_n: 0,
        }
    }
}

impl crate::storage::DatagramTransport for QWideLoopback {
    type Error = &'static str;
}

impl DatagramIo for QWideLoopback {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some((ep, bytes, n)) = self.inbox.take() else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, _dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > WIRE {
            return Err("too long");
        }
        if self.send_n >= self.sends.len() {
            return Err("send log full");
        }
        let i = self.send_n;
        self.sends[i][..bytes.len()].copy_from_slice(bytes);
        self.send_lens[i] = bytes.len();
        self.send_n += 1;
        Ok(bytes.len())
    }
}

impl crate::storage::DatagramTransport for WideLoopback {
    type Error = &'static str;
}

impl DatagramIo for WideLoopback {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some((ep, bytes, n)) = self.inbox.take() else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, _dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > WIRE {
            return Err("too long");
        }
        if self.send_n >= self.sends.len() {
            return Err("send log full");
        }
        let i = self.send_n;
        self.sends[i][..bytes.len()].copy_from_slice(bytes);
        self.send_lens[i] = bytes.len();
        self.send_n += 1;
        Ok(bytes.len())
    }
}

fn encode_wide(code: Code, path: &[&str], extra: &[Opt<'_>], mid: u16) -> ([u8; WIRE], usize) {
    encode_wide_token(code, path, extra, mid, Token::new(&[0xA1]).expect("token"))
}

/// Observe register wire with a one-byte Token (NSTART fan-out tests).
fn encode_nstart_wire(
    code: Code,
    path: &[&str],
    extra: &[Opt<'_>],
    mid: u16,
    token: u8,
) -> ([u8; WIRE], usize) {
    encode_wide_token(code, path, extra, mid, Token::new(&[token]).expect("token"))
}

fn encode_wide_token(
    code: Code,
    path: &[&str],
    extra: &[Opt<'_>],
    mid: u16,
    token: Token,
) -> ([u8; WIRE], usize) {
    let mut opts = OptionsBuilder::<8>::new();
    for segment in path {
        opts.push(Opt::uri_path(segment)).expect("path");
    }
    for opt in extra {
        opts.push(*opt).expect("extra");
    }
    let msg = Message::new(Type::Confirmable, code, MessageId::new(mid))
        .with_token(token)
        .with_options(opts.as_slice());
    let mut buf = [0u8; WIRE];
    let n = encode(&msg, &mut buf).expect("encode");
    (buf, n)
}

fn last_wide<const BLOCK_WISE: bool>(
    app: &App<profiles::Default, WideLoopback, DEFAULT_ROUTES, BLOCK_WISE>,
) -> crate::message::ParsedMessage<'_>
where
    profiles::Default: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    let n = app.transport().send_n;
    assert!(n > 0, "expected a send");
    decode(&app.transport().sends[n - 1][..app.transport().send_lens[n - 1]]).expect("decode")
}

#[test]
fn duplicate_con_post_oversize_ack_replays_from_tx_pin() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    static BODY: [u8; DedupEntry::REPLAY_MAX + 16] = [b'P'; DedupEntry::REPLAY_MAX + 16];
    fn counting_post(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::changed().payload_copy_full(&BODY)
    }
    HITS.store(0, Ordering::SeqCst);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::POST, &["bulk"], &[], 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["bulk"], post(counting_post))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("first");
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(app.engine_mut().tx_occupied(), 1, "oversize ACK pins TX");
    let first_n = app.transport().send_lens[0];
    let mut first = [0u8; WIRE];
    first[..first_n].copy_from_slice(&app.transport().sends[0][..first_n]);
    let parsed = decode(&first[..first_n]).expect("decode");
    assert_eq!(parsed.ty(), Type::Acknowledgement);
    assert_eq!(parsed.code(), Code::CHANGED);
    assert!(first_n > DedupEntry::REPLAY_MAX);

    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("retransmit");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "POST must not re-run");
    assert_eq!(app.transport().send_n, 2);
    assert_eq!(app.transport().send_lens[1], first_n);
    assert_eq!(
        &app.transport().sends[1][..first_n],
        &first[..first_n],
        "replay must match pinned ACK bytes"
    );
    assert_eq!(app.engine_mut().tx_occupied(), 1);
}

#[test]
fn large_get_ships_block2_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::GET, &["large"], &[], 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(get_large))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    {
        let first = last_wide(&app);
        assert_eq!(first.code(), Code::CONTENT);
        assert_eq!(
            first.content_format().and_then(Result::ok),
            Some(ContentFormat::OCTET_STREAM)
        );
        let block = first.block2().expect("Block2").expect("val");
        assert_eq!(block.num(), 0);
        assert!(block.more());
        assert_eq!(block.szx(), BlockValue::SZX_MAX);
        assert_eq!(first.payload(), &LARGE[..1024]);
    }

    let next = BlockValue::from_size(1, false, 1024)
        .expect("num 1")
        .encode();
    let extra = [Opt::block2(&next)];
    let (wire, n) = encode_wide(Code::GET, &["large"], &extra, 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("poll");
    let second = last_wide(&app);
    let block = second.block2().expect("Block2").expect("val");
    assert_eq!(block.num(), 1);
    assert!(!block.more());
    assert_eq!(second.payload(), &LARGE[1024..]);
    assert_eq!(second.etag().next(), Some(&b"large-v1"[..]));
}

#[test]
fn large_get_location_etag_echo_and_block2_all_on_wire() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::GET, &["loud"], &[], 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["loud"], get(get_large_with_opts))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    let first = last_wide(&app);
    assert_eq!(first.code(), Code::CONTENT);
    assert_ne!(first.code(), Code::INTERNAL_SERVER_ERROR);
    let block = first.block2().expect("Block2").expect("val");
    assert_eq!(block.num(), 0);
    assert!(block.more());
    let mut segs = first.location_path();
    assert_eq!(segs.next().map(|s| s.expect("utf8")), Some("l0"));
    assert_eq!(segs.next().map(|s| s.expect("utf8")), Some("l1"));
    assert!(segs.next().is_none());
    assert_eq!(first.etag().next(), Some(&b"etag1"[..]));
    assert!(first.echo().is_some());
}

#[test]
fn large_get_without_body_pools_fails_clearly() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::GET, &["large"], &[], 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["large"], get(get_large))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    assert_eq!(
        app.poll(0),
        Err(Error::Message(SlotMessageError::Encode(
            EncodeError::BufferTooSmall
        )))
    );
}

// Consume the independently checked empty ACK so range-focused tests can
// inspect just the subsequent NON payload transcript.
fn consume_q_empty_ack(
    app: &mut App<profiles::Default, WideLoopback, DEFAULT_ROUTES, true>,
    mid: MessageId,
) {
    assert!(app.transport().send_n > 0);
    let ack = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), mid);
    let io = app.transport_mut();
    for index in 1..io.send_n {
        io.sends[index - 1] = io.sends[index];
        io.send_lens[index - 1] = io.send_lens[index];
    }
    io.send_n -= 1;
}

#[test]
fn large_get_q_block2_issues_a_window() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let q = BlockValue::from_size(0, true, 1024).expect("q").encode();
    let extra = [Opt::q_block2(&q)];
    let (wire, n) = encode_wide(Code::GET, &["large"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(get_large))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    consume_q_empty_ack(&mut app, MessageId::new(0x1001));
    assert_eq!(app.transport().send_n, 2);

    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).expect("first");
    assert_eq!(first.ty(), Type::NonConfirmable);
    let q0 = first.q_block2().next().expect("Q-Block2").expect("val");
    assert_eq!(q0.num(), 0);
    assert!(q0.more());
    assert_eq!(first.payload(), &LARGE[..1024]);
    assert_eq!(first.size2().and_then(Result::ok), Some(2000));
    assert_eq!(first.etag().next(), Some(&b"large-v1"[..]));

    let second = decode(&app.transport().sends[1][..app.transport().send_lens[1]]).expect("second");
    assert_eq!(second.ty(), Type::NonConfirmable);
    let q1 = second.q_block2().next().expect("Q-Block2").expect("val");
    assert_eq!(q1.num(), 1);
    assert!(!q1.more());
    assert_eq!(second.payload(), &LARGE[1024..]);
    assert_eq!(second.etag().next(), Some(&b"large-v1"[..]));
}

#[test]
fn qblock2_single_selection_honors_num_and_reclaims_temporary_snapshots() {
    use crate::storage::SlotId;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("large", get(get_large))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for cycle in 0..16 {
        // Literal Q-Block2 integers: NUM=0/M=0/SZX=6 or NUM=1/M=0/SZX=6.
        let num = cycle % 2;
        let q = [if num == 0 { 0x06 } else { 0x16 }];
        let (wire, n) = encode_wide(
            Code::GET,
            &["large"],
            &[Opt::opaque(crate::message::OptionNumber::Q_BLOCK2, &q)],
            0x3400 + cycle,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(u64::from(cycle)).unwrap();
        consume_q_empty_ack(&mut app, MessageId::new(0x3400 + cycle));
        assert_eq!(app.transport().send_n, 1);
        let response = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(response.ty(), Type::NonConfirmable);
        assert_ne!(response.message_id(), MessageId::new(0x3400 + cycle));
        assert_eq!(response.token(), Token::new(&[0xa1]).unwrap());
        let block = response.q_block2().next().unwrap().unwrap();
        assert_eq!(block.num(), u32::from(num));
        assert_eq!(block.more(), num == 0);
        assert_eq!(block.szx(), 6);
        assert_eq!(
            response.payload(),
            if num == 0 {
                &LARGE[..1024]
            } else {
                &LARGE[1024..]
            }
        );
        assert_eq!(response.etag().next(), Some(&b"large-v1"[..]));
        assert_eq!(response.size2(), Some(Ok(2000)));
        assert_eq!(app.engine.tx_occupied(), 0);
        for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
            assert!(
                app.engine
                    .tx_body_transfer(SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn qblock2_missing_tail_reissues_only_selected_blocks_without_advancing_window() {
    static BODY: [u8; 184] = [b'Q'; 184];
    fn body(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for cached in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(body))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let retained = if cached {
            let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
                .with_identity(crate::storage::BodyTag::new(b"v1").unwrap());
            let id = app.engine.start_q_block2(key, &BODY, 0).unwrap();
            for _ in 0..10 {
                app.engine.next_q_block2(id).unwrap();
            }
            Some((id, app.engine.tx_body_transfer(id).unwrap()))
        } else {
            None
        };
        // NUM=8/M=1/SZX=0 requests just blocks 8 and 9, not 0..7 or 10..11.
        let q = [0x88];
        let (wire, n) = encode_wide(
            Code::GET,
            &["large"],
            &[Opt::opaque(crate::message::OptionNumber::Q_BLOCK2, &q)],
            0x3500,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        consume_q_empty_ack(&mut app, MessageId::new(0x3500));
        assert_eq!(app.transport().send_n, 2);
        for index in 0..2 {
            let response =
                decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
            let block = response.q_block2().next().unwrap().unwrap();
            assert_eq!(block.num(), 8 + index as u32);
            assert!(block.more());
            assert_eq!(
                response.payload(),
                &BODY[128 + index * 16..144 + index * 16]
            );
            assert_eq!(response.size2(), Some(Ok(184)));
            assert_eq!(response.etag().next(), Some(&b"v1"[..]));
        }
        if let Some((id, before)) = retained {
            assert_eq!(app.engine.tx_body_transfer(id), Some(before));
            // M=0 is also a reissue and must not acknowledge/advance the set.
            let q = [0x20];
            let (wire, n) = encode_wide(
                Code::GET,
                &["large"],
                &[Opt::opaque(crate::message::OptionNumber::Q_BLOCK2, &q)],
                0x3501,
            );
            app.transport_mut().send_n = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(1).unwrap();
            consume_q_empty_ack(&mut app, MessageId::new(0x3501));
            assert_eq!(app.transport().send_n, 1);
            assert_eq!(app.engine.tx_body_transfer(id), Some(before));
            let response =
                decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
            assert_eq!(response.q_block2().next().unwrap().unwrap().num(), 2);
            // Changed SZX cannot silently select a different byte range.
            let q = [0x21];
            let (wire, n) = encode_wide(
                Code::GET,
                &["large"],
                &[Opt::opaque(crate::message::OptionNumber::Q_BLOCK2, &q)],
                0x3502,
            );
            app.transport_mut().send_n = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            assert_eq!(
                app.poll(2),
                Err(Error::Block(crate::error::BlockTransferError::SzxMismatch))
            );
            assert_eq!(app.transport().send_n, 0);
            assert_eq!(app.engine.tx_body_transfer(id), Some(before));
        } else {
            for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
                assert!(
                    app.engine
                        .tx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn qblock2_out_of_range_selection_refuses_without_leaking_state() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("large", get(get_large))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for cycle in 0..12 {
        let q = [0x26]; // NUM=2, beyond the 2000-byte body at SZX=6.
        let (wire, n) = encode_wide(
            Code::GET,
            &["large"],
            &[Opt::opaque(crate::message::OptionNumber::Q_BLOCK2, &q)],
            0x3600 + cycle,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        assert_eq!(
            app.poll(u64::from(cycle)),
            Err(Error::Block(crate::error::BlockTransferError::Gap))
        );
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine.tx_occupied(), 0);
        for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
            assert!(
                app.engine
                    .tx_body_transfer(crate::storage::SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn qblock2_client_requests_entire_body_with_m_set() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let request = app.get("large").q_block2();
    request.to(peer).send(0).unwrap();
    let request = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let q = request.q_block2().next().unwrap().unwrap();
    assert_eq!(q.encode().as_bytes(), &[0x0e]);
}

fn observe_registered<const BLOCK_WISE: bool>(
    app: &App<profiles::Default, WideLoopback, DEFAULT_ROUTES, BLOCK_WISE>,
    peer: Endpoint,
) -> bool
where
    profiles::Default: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    observe_live(app, peer, Token::new(&[0xA1]).expect("token"))
}

fn observe_live<const BLOCK_WISE: bool>(
    app: &App<profiles::Default, WideLoopback, DEFAULT_ROUTES, BLOCK_WISE>,
    peer: Endpoint,
    token: Token,
) -> bool
where
    profiles::Default: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    app.engine()
        .lookup_observe(ObserveKey::new(token, peer))
        .is_some()
}

#[test]
fn observe_insert_miss_strips_observe_option() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .expect("bind");

    let n = profiles::Default::OBSERVE_ENTRIES;
    for i in 0..n {
        let token = Token::new(&[i as u8 + 1]).expect("token");
        let (wire, len) = encode_wide_token(
            Code::GET,
            &["sensors", "temp"],
            &extra,
            0x1001 + i as u16,
            token,
        );
        app.transport_mut().inbox = Some((peer, wire, len));
        app.transport_mut().send_n = 0;
        app.poll(0).expect("register");
        let reply = last_wide(&app);
        assert_eq!(reply.code(), Code::CONTENT);
        assert_eq!(reply.observe().and_then(Result::ok), Some(0));
        assert!(observe_live(&app, peer, token));
    }

    let overflow = Token::new(&[0xFF]).expect("token");
    let (wire, len) = encode_wide_token(Code::GET, &["sensors", "temp"], &extra, 0x10FF, overflow);
    app.transport_mut().inbox = Some((peer, wire, len));
    app.transport_mut().send_n = 0;
    app.poll(0).expect("overflow register");
    let reply = last_wide(&app);
    assert_eq!(reply.code(), Code::CONTENT, "still a representation");
    assert!(
        reply.observe().is_none(),
        "insert miss must not claim registration"
    );
    assert!(!observe_live(&app, peer, overflow));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[test]
fn observe_register_notify_deregister() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    {
        let first = last_wide(&app);
        assert_eq!(first.code(), Code::CONTENT);
        assert_eq!(first.token(), Token::new(&[0xA1]).expect("token"));
        assert_eq!(first.observe().and_then(Result::ok), Some(0));
        assert_eq!(first.payload(), b"obs-0");
    }
    assert!(observe_registered(&app, peer));

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-1").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(sent, 1);
    {
        let note = last_wide(&app);
        assert_eq!(note.ty(), Type::NonConfirmable);
        assert_eq!(note.code(), Code::CONTENT);
        assert_eq!(note.token(), Token::new(&[0xA1]).expect("token"));
        assert_eq!(note.observe().and_then(Result::ok), Some(1));
        assert_eq!(note.payload(), b"obs-1");
    }

    let extra = [Opt::observe_deregister()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(20).expect("poll");
    assert!(!observe_registered(&app, peer));

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(30, &["sensors", "temp"], Response::content(b"obs-2"))
        .expect("notify after deregister");
    assert_eq!(sent, 0);
}

#[test]
fn cancellation_preserves_shared_peer_non_deadline() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for token in [1, 2] {
        let (wire, n) = encode_nstart_wire(
            Code::GET,
            &["x"],
            &[Opt::observe_register()],
            100 + u16::from(token),
            token,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(token)).unwrap();
    }
    app.transport_mut().send_n = 0;
    let content = || Response::content(b"value").content_format(ContentFormat::TEXT_PLAIN);
    assert_eq!(app.notify(10, &["x"], content()).unwrap(), 1);
    let sent = last_wide(&app);
    assert_eq!(sent.ty(), Type::NonConfirmable);
    let token = sent.token();
    let mid = sent.message_id();
    let (wire, n) = encode_wide_token(Code::GET, &["x"], &[Opt::observe_deregister()], 103, token);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(11).unwrap();
    assert!(
        app.engine
            .lookup_observe(ObserveKey::new(token, peer))
            .is_none()
    );
    assert_eq!(app.signal(&["x"]), 1);
    let due = 10 + u64::from(ObserveTransmission::NON_TIMEOUT_MS);
    assert_eq!(app.next_poll_at(12), Some(due));
    assert_eq!(app.notify(due - 1, &["x"], content()).unwrap(), 0);
    let mut wire = [0; WIRE];
    let n = encode(&Message::new(Type::Reset, Code::EMPTY, mid), &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(due - 1).unwrap();
    assert_eq!(app.notify(due, &["x"], content()).unwrap(), 1);
    assert_ne!(last_wide(&app).token(), token);
}

#[test]
fn notify_nstart_one_per_endpoint() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_nstart_wire(Code::GET, &["sensors", "temp"], &extra, 0x1001, 0xA1);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("first register");
    let (wire, n) = encode_nstart_wire(Code::GET, &["sensors", "temp"], &extra, 0x1002, 0xA2);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).expect("second register");

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-n").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(
        sent, 1,
        "NSTART=1: one notify per endpoint even with two rows"
    );
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(app.metrics().observe_notify, 1);
    assert_eq!(app.metrics().nstart_reject, 1);
}

#[cfg(feature = "alloc")]
#[test]
fn notification_cache_overflow_checks_live_credit_and_wakes_after_release() {
    use crate::storage::{AllocMemory, Capacities, Engine, ObserveInterest, ObserveLifetime};
    let capacities = Capacities {
        observe_entries: super::NOTIFY_HELD_CACHE + 1,
        ..Capacities::from_profile::<profiles::Constrained>()
    };
    let mut engine =
        Engine::from_storage(AllocMemory::<Token>::try_new(capacities, usize::MAX).unwrap());
    let mid = MessageId::new(9);
    for n in 0..super::NOTIFY_HELD_CACHE {
        let mut row = ObserveInterest::new(Token::EMPTY, Endpoint::v4([192, 0, 2, n as u8], 5683));
        row.record_notify(0, mid, true);
        engine.insert_observe(row).unwrap();
    }
    // The ninth physical endpoint overflows the inline set and is held by
    // both an Observe row and a pending CON. Releasing either alone is insufficient.
    let endpoint = Endpoint::v4([192, 0, 2, 99], 5683);
    let tx = engine.acquire_tx().unwrap();
    let pending = engine.reserve_pending_con(tx, endpoint, mid).unwrap();
    let mut row = ObserveInterest::new(Token::EMPTY, endpoint);
    row.record_notify(0, mid, false);
    let expiry = u64::from(ObserveTransmission::NON_TIMEOUT_MS);
    row = row.with_lifetime(Some(ObserveLifetime::unacked(expiry, 30, mid)));
    engine.insert_observe(row).unwrap();
    let cache = super::NotifyHeldCache::from_engine(&engine, 0);
    assert!(cache.overflow);
    assert!(cache.contains(&engine, endpoint, 0));
    assert_eq!(
        super::notification_wakeup(&engine, endpoint, 0),
        Some(expiry)
    );
    assert_eq!(super::notification_wakeup(&engine, endpoint, expiry), None);
    engine.take_observe(row.key()).unwrap();
    assert!(cache.contains(&engine, endpoint, expiry));
    assert!(engine.cancel_pending_con(pending));
    engine.release_tx(tx).unwrap();
    assert!(!cache.contains(&engine, endpoint, expiry));
    assert_eq!(
        super::notification_wakeup(&engine, endpoint, expiry),
        Some(expiry)
    );
}

#[test]
fn notify_fans_out_to_distinct_endpoints() {
    let peer_a = Endpoint::v4([192, 0, 2, 1], 5683);
    let peer_b = Endpoint::v4([192, 0, 2, 3], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_nstart_wire(Code::GET, &["sensors", "temp"], &extra, 0x1001, 0xA1);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer_a, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("register a");
    let (wire, n) = encode_nstart_wire(Code::GET, &["sensors", "temp"], &extra, 0x1002, 0xB1);
    app.transport_mut().inbox = Some((peer_b, wire, n));
    app.poll(1).expect("register b");

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-n").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(sent, 2);
    assert_eq!(app.transport().send_n, 2);
}

fn inject_empty_rst(
    app: &mut App<profiles::Default, WideLoopback>,
    peer: Endpoint,
    mid: MessageId,
) {
    let mut wire = [0u8; WIRE];
    let n = encode(&Message::empty_rst(mid), &mut wire).expect("rst");
    app.transport_mut().inbox = Some((peer, wire, n));
}

#[test]
fn observe_non_notify_rst_drops_interest() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(observe_registered(&app, peer));

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-1").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(sent, 1);
    let note = last_wide(&app);
    assert_eq!(note.ty(), Type::NonConfirmable);
    let mid = note.message_id();
    assert!(!note.token().is_empty(), "notify Token is not empty");

    inject_empty_rst(&mut app, peer, mid);
    app.poll(11).expect("rst");
    assert!(
        !observe_registered(&app, peer),
        "RFC 7641 RST of NON notify must drop the observer"
    );

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(12, &["sensors", "temp"], Response::content(b"obs-2"))
        .expect("notify after rst");
    assert_eq!(sent, 0);
}

#[test]
fn observe_con_notify_rst_drops_interest() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(observe_registered(&app, peer));

    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-non").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("first non");
    assert_eq!(sent, 1);
    assert_eq!(last_wide(&app).ty(), Type::NonConfirmable);

    let now = 10 + ObserveTransmission::CONFIRM_INTERVAL_MS;
    app.transport_mut().send_n = 0;
    let sent = app
        .notify(
            now,
            &["sensors", "temp"],
            Response::content(b"obs-con").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("con notify");
    assert_eq!(sent, 1);
    let note = last_wide(&app);
    assert_eq!(note.ty(), Type::Confirmable);
    let mid = note.message_id();

    inject_empty_rst(&mut app, peer, mid);
    app.poll(now).expect("rst");
    assert!(
        !observe_registered(&app, peer),
        "RFC 7641 RST of CON notify must drop the observer"
    );
}

#[test]
fn empty_con_ping_rst_does_not_drop_observe() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(observe_registered(&app, peer));

    inject_empty_rst(&mut app, peer, MessageId::new(0x5049));
    app.poll(1).expect("unrelated rst");
    assert!(
        observe_registered(&app, peer),
        "empty RST with a foreign MID must not cancel Observe"
    );
}

#[test]
fn observe_max_age_expiry_preserves_interest() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(observe_registered(&app, peer));

    app.poll(5_000).expect("stale representation");
    assert!(observe_registered(&app, peer));
    assert_eq!(
        app.notify(
            5_001,
            &["sensors", "temp"],
            Response::content(b"updated").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
}

#[test]
fn observe_source_sends_on_signal_poll() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert!(observe_registered(&app, peer));

    assert_eq!(app.signal(&["sensors", "temp"]), 1);
    app.transport_mut().send_n = 0;
    app.poll(10).expect("poll notify");
    let note = last_wide(&app);
    assert_eq!(note.token(), Token::new(&[0xA1]).expect("token"));
    assert_eq!(note.observe().and_then(Result::ok), Some(1));
    assert_eq!(note.payload(), b"obs-snap");
}

#[test]
fn observe_signal_survives_tx_saturated_poll() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("register");
    assert!(observe_registered(&app, peer));

    let key = ObserveKey::new(Token::new(&[0xA1]).expect("token"), peer);
    let id = app.engine().lookup_observe(key).expect("row");
    assert_eq!(app.engine().observe_interest(id).expect("row").seq(), 0);

    let mut held = [None; profiles::Default::TX_DATAGRAM_SLOTS];
    {
        let engine = app.engine_mut();
        for slot in &mut held {
            *slot = engine.acquire_tx();
        }
        assert!(engine.acquire_tx().is_none(), "TX full");
    }

    assert_eq!(app.signal(&["sensors", "temp"]), 1);
    app.transport_mut().send_n = 0;
    let err = app.poll(10).expect_err("TX full");
    assert_eq!(err, Error::Saturated);
    let row = app.engine().observe_interest(id).expect("still registered");
    assert!(row.is_pending(), "due must survive send miss");
    assert_eq!(row.seq(), 0, "seq must not gap");
    assert_eq!(app.transport().send_n, 0);

    for tx in held.into_iter().flatten() {
        app.engine_mut().release_tx(tx).expect("free TX");
    }
    app.poll(10).expect("retry notify");
    let note = last_wide(&app);
    assert_eq!(note.observe().and_then(Result::ok), Some(1));
    assert_eq!(note.payload(), b"obs-snap");
    let row = app.engine().observe_interest(id).expect("row");
    assert!(!row.is_pending());
    assert_eq!(row.seq(), 1);
}

/// Send writes into recv so one App is both client and server.
#[derive(Default)]
struct Echo {
    pending: Option<(Endpoint, [u8; 256], usize)>,
}

impl crate::storage::DatagramTransport for Echo {
    type Error = &'static str;
}

impl DatagramIo for Echo {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        let Some((ep, bytes, n)) = self.pending.take() else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > 256 {
            return Err("too long");
        }
        let mut slot = [0u8; 256];
        slot[..bytes.len()].copy_from_slice(bytes);
        self.pending = Some((dest, slot, bytes.len()));
        Ok(bytes.len())
    }
}

fn echo_app() -> App<profiles::Default, Echo> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_temp))
        .route(&["leds", "0"], get(get_led).put(put_body))
        .allow_unprotected()
        .bind(Echo::default())
        .expect("bind")
}

#[test]
fn client_get_round_trip_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert!(app.take_response(call).is_none());
    app.poll(0).expect("server handle");
    assert!(app.take_response(call).is_none());
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload(), b"21.5");
    assert!(!response.payload_truncated());
    assert_eq!(response.payload_src_len(), 4);
    assert!(response.body().is_none());
    assert_eq!(response.format(), Some(ContentFormat::TEXT_PLAIN));
    assert_eq!(response.token(), Some(call.token()));
    assert_eq!(response.peer(), Some(peer));
    assert_eq!(response.ty(), Some(Type::Acknowledgement));
    assert!(app.take_response(call).is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_take_response_truncates_non_block_payload_at_inline() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let (mid, token) = {
        let (_, bytes, n) = app.transport().sent[0].expect("first");
        let first = decode(&bytes[..n]).expect("decode first");
        (first.message_id(), first.token())
    };
    let payload = [b'x'; 200];
    inject_piggyback_ack(&mut app, peer, mid, token, &payload);
    app.poll(0).expect("match");
    assert_eq!(
        app.take_response_with(call, |_| panic!("incomplete representation")),
        Err(crate::ResponseBufferError::Unavailable)
    );
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload().len(), INLINE_PAYLOAD);
    assert_eq!(response.payload(), &payload[..INLINE_PAYLOAD]);
    assert!(response.payload_truncated());
    assert_eq!(response.payload_src_len(), 200);
    assert!(
        response.body().is_none(),
        "datagram App has no Block2 assembled hold"
    );
}

#[test]
fn client_take_response_inline_payload_exact_is_not_truncated() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let (mid, token) = {
        let (_, bytes, n) = app.transport().sent[0].expect("first");
        let first = decode(&bytes[..n]).expect("decode first");
        (first.message_id(), first.token())
    };
    let payload = [b'y'; INLINE_PAYLOAD];
    inject_piggyback_ack(&mut app, peer, mid, token, &payload);
    app.poll(0).expect("match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.payload(), &payload);
    assert!(!response.payload_truncated());
    assert_eq!(response.payload_src_len(), INLINE_PAYLOAD);
}

#[test]
fn client_put_round_trip_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let call = app
        .put(&["leds", "0"])
        .to(peer)
        .payload(b"on")
        .content_format(ContentFormat::TEXT_PLAIN)
        .send(0)
        .expect("send");
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CHANGED);
    assert_eq!(response.payload(), b"on");
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

fn echo_rfc8132_app() -> App<profiles::Default, Echo> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["query"], fetch(fetch_query))
        .route(&["delta"], patch(patch_doc))
        .route(&["idem"], ipatch(ipatch_doc))
        .allow_unprotected()
        .bind(Echo::default())
        .expect("bind")
}

fn client_rfc8132_round_trip(
    send: impl FnOnce(&mut App<profiles::Default, Echo>, Endpoint) -> crate::Call,
    expect_code: Code,
    expect_payload: &[u8],
) {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_rfc8132_app();
    let call = send(&mut app, peer);
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), expect_code);
    assert_eq!(response.payload(), expect_payload);
    assert_eq!(response.token(), Some(call.token()));
    assert_eq!(response.peer(), Some(peer));
    assert!(app.take_response(call).is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_fetch_round_trip_without_slot_id() {
    client_rfc8132_round_trip(
        |app, peer| {
            app.fetch(&["query"])
                .to(peer)
                .payload(b"sel")
                .content_format(ContentFormat::TEXT_PLAIN)
                .send(0)
                .expect("send")
        },
        Code::CONTENT,
        b"sel",
    );
}

#[test]
fn client_patch_round_trip_without_slot_id() {
    client_rfc8132_round_trip(
        |app, peer| {
            app.patch(&["delta"])
                .to(peer)
                .payload(b"delta")
                .send(0)
                .expect("send")
        },
        Code::CHANGED,
        b"delta",
    );
}

#[test]
fn client_ipatch_round_trip_without_slot_id() {
    client_rfc8132_round_trip(
        |app, peer| {
            app.ipatch(&["idem"])
                .to(peer)
                .payload(b"delta")
                .send(0)
                .expect("send")
        },
        Code::CHANGED,
        b"idempotent",
    );
}

#[test]
fn client_non_get_matches() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .non()
        .send(0)
        .expect("send");
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload(), b"21.5");
    assert_eq!(response.ty(), Some(Type::NonConfirmable));
}

#[test]
fn client_get_sends_query_accept_etag_if_match_and_block2() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .expect("bind");
    let block = BlockValue::from_size(0, false, 64).expect("szx");
    let _call = app
        .get("query")
        .to(peer)
        .query("first=1")
        .query("second=2")
        .accept(ContentFormat::TEXT_PLAIN)
        .etag(b"etag1")
        .if_match(b"etag1")
        .if_none_match()
        .block2(block)
        .send(0)
        .expect("send");
    assert_eq!(app.transport().sent_n, 1);
    let (_, bytes, n) = app.transport().sent[0].expect("tx");
    let parsed = decode(&bytes[..n]).expect("decode");
    assert_eq!(parsed.code(), Code::GET);
    let mut queries = parsed.uri_query();
    assert_eq!(queries.next().and_then(Result::ok), Some("first=1"));
    assert_eq!(queries.next().and_then(Result::ok), Some("second=2"));
    assert!(queries.next().is_none());
    assert_eq!(
        parsed.accept().and_then(Result::ok),
        Some(ContentFormat::TEXT_PLAIN)
    );
    assert_eq!(parsed.etag().next(), Some(&b"etag1"[..]));
    assert_eq!(parsed.if_match().next(), Some(&b"etag1"[..]));
    assert!(parsed.if_none_match());
    let b2 = parsed.block2().and_then(Result::ok).expect("block2");
    assert_eq!(b2.num(), 0);
    assert!(!b2.more());
    assert_eq!(b2.size(), 64);
}

#[test]
fn client_full_path_query_and_extras_all_on_wire() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .expect("bind");
    let block = BlockValue::from_size(0, false, 64).expect("szx");
    let path = ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"];
    let _call = app
        .get(&path)
        .to(peer)
        .query("a=0")
        .query("a=1")
        .query("a=2")
        .query("a=3")
        .query("a=4")
        .query("a=5")
        .query("a=6")
        .query("a=7")
        .accept(ContentFormat::TEXT_PLAIN)
        .etag(b"etag1")
        .if_match(b"etag1")
        .if_none_match()
        .block2(block)
        .send(0)
        .expect("send");
    assert_eq!(app.transport().sent_n, 1);
    let (_, bytes, n) = app.transport().sent[0].expect("tx");
    let parsed = decode(&bytes[..n]).expect("decode");
    assert_eq!(parsed.code(), Code::GET);
    let mut segs = parsed.uri_path();
    for want in path {
        assert_eq!(segs.next().and_then(Result::ok), Some(want));
    }
    assert!(segs.next().is_none());
    let mut queries = parsed.uri_query();
    for i in 0..8 {
        let want = match i {
            0 => "a=0",
            1 => "a=1",
            2 => "a=2",
            3 => "a=3",
            4 => "a=4",
            5 => "a=5",
            6 => "a=6",
            _ => "a=7",
        };
        assert_eq!(queries.next().and_then(Result::ok), Some(want));
    }
    assert!(queries.next().is_none());
    assert_eq!(
        parsed.accept().and_then(Result::ok),
        Some(ContentFormat::TEXT_PLAIN)
    );
    assert_eq!(parsed.etag().next(), Some(&b"etag1"[..]));
    assert_eq!(parsed.if_match().next(), Some(&b"etag1"[..]));
    assert!(parsed.if_none_match());
    assert!(parsed.block2().and_then(Result::ok).is_some());
}

fn get_tagged(_: Request<'_>) -> Response<'static> {
    Response::valid().etag(b"etag1")
}

#[test]
fn client_take_response_copies_etag() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["validate"], get(get_tagged))
        .allow_unprotected()
        .bind(Echo::default())
        .expect("bind");
    let call = app.get("validate").to(peer).send(0).expect("send");
    app.poll(0).expect("server");
    app.poll(0).expect("client");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::VALID);
    assert_eq!(response.etag_bytes(), Some(&b"etag1"[..]));
}

#[test]
fn client_get_unknown_path_is_problem_details() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let call = app.get(&["nope"]).to(peer).send(0).expect("send");
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::NOT_FOUND);
    let details = response.problem_details().expect("cbor");
    assert_eq!(details.response_code(), Some(Code::NOT_FOUND));
    assert_eq!(details.title_text(), Some("Not Found"));
}

#[test]
fn client_path_too_long_is_error() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let err = app
        .get(&["a", "b", "c", "d", "e", "f", "g", "h", "too-many"])
        .to(peer)
        .send(0)
        .expect_err("path");
    assert_eq!(err, Error::Path);
}

/// Send queues into recv so one App is both client and server (Block2 / Q-Block2).
#[derive(Default)]
struct Pipe {
    slots: [Option<(Endpoint, [u8; WIRE], usize)>; 8],
    head: usize,
    len: usize,
}

impl crate::storage::DatagramTransport for Pipe {
    type Error = &'static str;
}

impl DatagramIo for Pipe {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        if self.len == 0 {
            return Ok(None);
        }
        let i = self.head;
        let Some((ep, bytes, n)) = self.slots[i].take() else {
            return Ok(None);
        };
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        if n > buf.len() {
            return Err("short buf");
        }
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(Some((n, ep)))
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if bytes.len() > WIRE {
            return Err("too long");
        }
        if self.len >= self.slots.len() {
            return Err("pipe full");
        }
        let i = (self.head + self.len) % self.slots.len();
        let mut slot = [0u8; WIRE];
        slot[..bytes.len()].copy_from_slice(bytes);
        self.slots[i] = Some((dest, slot, bytes.len()));
        self.len += 1;
        Ok(bytes.len())
    }
}

fn pipe_app() -> App<profiles::Default, Pipe, DEFAULT_ROUTES, true> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(get_large))
        .route(&["upload"], put(put_large))
        .allow_unprotected()
        .bind(Pipe::default())
        .expect("bind")
}

struct Taken {
    code: Code,
    format: Option<ContentFormat>,
    token: Option<Token>,
    peer: Option<Endpoint>,
    has_body: bool,
    body: [u8; RESPONSE_BODY],
    body_len: usize,
}

fn poll_until_response(
    app: &mut App<profiles::Default, Pipe, DEFAULT_ROUTES, true>,
    call: crate::Call,
) -> Taken {
    for t in 0u64..16 {
        app.poll(t).expect("poll");
        if let Some(response) = app.take_response(call) {
            let response = response.expect("remote response");
            let mut body = [0u8; RESPONSE_BODY];
            let (has_body, body_len) = match response.body() {
                Some(src) => {
                    body[..src.len()].copy_from_slice(src);
                    (true, src.len())
                }
                None => (false, 0),
            };
            return Taken {
                code: response.code(),
                format: response.format(),
                token: response.token(),
                peer: response.peer(),
                has_body,
                body,
                body_len,
            };
        }
    }
    panic!("client block-wise exchange did not complete");
}

#[test]
fn client_get_block2_assembles_body_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    let call = app.get(&["large"]).to(peer).send(0).expect("send");
    let response = poll_until_response(&mut app, call);
    assert_eq!(response.code, Code::CONTENT);
    assert_eq!(response.format, Some(ContentFormat::OCTET_STREAM));
    assert!(response.has_body);
    assert_eq!(&response.body[..response.body_len], &LARGE[..]);
    assert_eq!(response.token, Some(call.token()));
    assert_eq!(response.peer, Some(peer));
    assert!(app.take_response(call).is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    // The colocated server keeps bounded wire replies for CON retransmission.
    app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS) + 100)
        .unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_put_block1_assembles_body_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    let call = app
        .put(&["upload"])
        .to(peer)
        .payload(&LARGE)
        .content_format(ContentFormat::OCTET_STREAM)
        .send(0)
        .expect("send");
    let response = poll_until_response(&mut app, call);
    assert_eq!(response.code, Code::CHANGED);
    assert_eq!(response.token, Some(call.token()));
    assert_eq!(response.peer, Some(peer));
    assert!(app.take_response(call).is_none());
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_put_q_block1_assembles_body_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    let call = app
        .put(&["upload"])
        .to(peer)
        .payload(&LARGE)
        .request_tag(crate::storage::BodyTag::new(b"upload-1").unwrap())
        .q_block1()
        .send(0)
        .expect("send");
    let response = poll_until_response(&mut app, call);
    assert_eq!(response.code, Code::CHANGED);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_get_q_block2_assembles_body_without_slot_id() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    let call = app
        .get(&["large"])
        .to(peer)
        .q_block2()
        .send(0)
        .expect("send");
    let response = poll_until_response(&mut app, call);
    assert_eq!(response.code, Code::CONTENT);
    assert!(response.has_body);
    assert_eq!(&response.body[..response.body_len], &LARGE[..]);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_get_slash_path_round_trip() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let call = app.get("sensors/temp").to(peer).send(0).expect("send");
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload(), b"21.5");
}

#[test]
fn client_empty_path_segment_is_error() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_app();
    let err = app
        .get("sensors//temp")
        .to(peer)
        .send(0)
        .expect_err("empty");
    assert_eq!(err, Error::Path);
    let err = app
        .get(&["sensors", "", "temp"])
        .to(peer)
        .send(0)
        .expect_err("empty slice");
    assert_eq!(err, Error::Path);
}

fn echo_obs_app() -> App<profiles::Default, Echo> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(Echo::default())
        .expect("bind")
}

fn client_observe_live(app: &App<profiles::Default, Echo>, call: crate::Call) -> bool {
    let key = ObserveKey::new_client(call.token(), call.peer());
    app.engine().lookup_observe(key).is_some()
}

#[test]
fn client_observe_register_notify_deregister() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_obs_app();
    let call = app
        .get("sensors/temp")
        .observe()
        .to(peer)
        .send(0)
        .expect("send");
    app.poll(0).expect("server handle");
    app.poll(0).expect("client match");
    app.take_response_with(call, |initial| {
        assert_eq!(initial.code(), Code::CONTENT);
        assert_eq!(initial.payload(), b"obs-0");
        assert_eq!(initial.observe_seq(), Some(0));
        assert_eq!(initial.token(), Some(call.token()));
    })
    .expect("complete inline representation")
    .expect("initial")
    .expect("remote response");
    assert!(client_observe_live(&app, call));

    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-1").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(sent, 1);
    app.poll(10).expect("client notify");
    let note = app
        .take_response(call)
        .expect("notification")
        .expect("remote response");
    assert_eq!(note.payload(), b"obs-1");
    assert_eq!(note.observe_seq(), Some(1));
    assert_eq!(note.token(), Some(call.token()));
    assert_eq!(note.peer(), Some(peer));

    let stop = app
        .get("sensors/temp")
        .deregister()
        .to(peer)
        .send(20)
        .expect("deregister");
    assert_eq!(stop, call);
    assert!(!client_observe_live(&app, call));
    app.poll(20).expect("server deregister");
    app.poll(20).expect("client deregister reply");
    let _ = app.take_response(call);

    let sent = app
        .notify(30, &["sensors", "temp"], Response::content(b"obs-2"))
        .expect("notify after stop");
    assert_eq!(sent, 0);
    app.poll(30).expect("no notify");
    assert!(app.take_response(call).is_none());
    assert!(!client_observe_live(&app, call));
}

fn record_client() -> App<profiles::Default, RecordIo> {
    App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .expect("bind")
}

#[test]
fn next_timeout_observes_retransmission_without_consuming_it() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    assert_eq!(app.next_timeout(), None);
    let call = app.get("value").to(peer).send(100).unwrap();
    let first = app.next_timeout().unwrap();
    assert_eq!(app.next_poll_at(100), Some(first));
    assert_eq!(app.next_poll_at(first + 1), Some(first + 1));
    assert!(first >= 100 + u64::from(Transmission::ACK_TIMEOUT_MS));
    let sent = app.transport().sent_n;
    assert_eq!(app.next_timeout(), Some(first));
    assert_eq!(app.transport().sent_n, sent);
    app.poll(first - 1).unwrap();
    assert_eq!(app.transport().sent_n, sent);
    app.poll(first).unwrap();
    assert_eq!(app.transport().sent_n, sent + 1);
    assert!(app.next_timeout().unwrap() > first);
    assert!(app.cancel(call));
    assert_eq!(app.next_timeout(), None);
}

#[test]
fn dedup_maintenance_sees_engine_mutations_on_same_and_regressed_clock() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let permanent = DedupEntry::new(MessageId::new(50), peer);
    app.engine_mut().insert_dedup(permanent).unwrap();
    for (index, now) in [10, 9, u64::MAX].into_iter().enumerate() {
        app.poll(now).unwrap();
        let tx = app.engine_mut().acquire_tx().unwrap();
        let entry = DedupEntry::new(MessageId::new(51 + index as u16), peer)
            .with_due_ms(now)
            .with_tx_pin(tx);
        let id = app.engine_mut().insert_dedup(entry).unwrap();
        assert_eq!(app.engine().dedup_entry_ref(id), Some(&entry));
        assert_eq!(app.next_timeout(), Some(now));
        app.poll(now - 1).unwrap();
        assert_eq!(app.engine().lookup_dedup(entry.key()), Some(id));
        assert_eq!(app.engine_mut().tx_occupied(), 1);
        app.poll(now).unwrap();
        assert_eq!(app.engine().dedup_entry_ref(id), None);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        assert!(app.engine().lookup_dedup(permanent.key()).is_some());
        assert_eq!(app.next_timeout(), None);
    }
}

#[test]
fn client_expiry_snapshot_preserves_completed_future_and_simultaneous_calls() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let completed = app.get("done").to(peer).deadline(20).send(0).unwrap();
    overload_reply(&mut app, completed, Code::CONTENT, None, 1);
    let future = app
        .get("later")
        .to(peer)
        .non()
        .deadline(30)
        .send(1)
        .unwrap();
    let first = app
        .get("first")
        .to(peer)
        .non()
        .deadline(20)
        .send(1)
        .unwrap();
    let second = app
        .get("second")
        .to(peer)
        .non()
        .deadline(20)
        .send(1)
        .unwrap();
    app.poll(19).unwrap();
    assert!(app.take_response(first).is_none());
    assert!(app.take_response(second).is_none());
    app.poll(20).unwrap();
    for call in [first, second] {
        assert_eq!(
            app.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::DeadlineExceeded
        );
    }
    assert!(app.take_response(future).is_none());
    assert_eq!(app.next_timeout(), Some(30));
    assert_eq!(
        app.take_response(completed).unwrap().unwrap().code(),
        Code::CONTENT
    );
    assert!(app.cancel(future));
    let _ = app.take_response(future);

    // A newly installed Call must still expire on a repeated poll timestamp.
    let new = app.get("new").to(peer).non().deadline(20).send(19).unwrap();
    app.poll(20).unwrap();
    assert_eq!(
        app.take_response(new).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    let last = app
        .get("last")
        .to(peer)
        .non()
        .deadline(u64::MAX)
        .send(u64::MAX - 1)
        .unwrap();
    app.poll(u64::MAX - 1).unwrap();
    assert!(app.take_response(last).is_none());
    app.poll(u64::MAX).unwrap();
    assert_eq!(
        app.take_response(last).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    assert_eq!(app.next_timeout(), None);
}

#[test]
fn next_poll_at_retained_ingress_does_not_rotate_or_consume_slots() {
    let mut app = record_client();
    assert_eq!(app.next_poll_at(10), None);
    let rx = app.engine_mut().acquire_rx().unwrap();
    let cursor = app.engine_mut().rx_cursor();
    assert_eq!(app.next_poll_at(10), Some(10));
    assert_eq!(app.next_poll_at(11), Some(11));
    assert_eq!(app.engine_mut().rx_cursor(), cursor);
    assert_eq!(app.engine_mut().rx_occupied(), 1);
    app.engine_mut().release_rx(rx).unwrap();
    assert_eq!(app.next_poll_at(12), None);
}

#[test]
fn next_timeout_excludes_completed_call_deadline_until_collection() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let call = app.get("value").to(peer).deadline(9_000).send(0).unwrap();
    overload_reply(&mut app, call, Code::CONTENT, None, 1);
    assert_eq!(app.next_timeout(), None);
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::CONTENT
    );
}

fn inject_piggyback_ack(
    app: &mut App<profiles::Default, RecordIo>,
    peer: Endpoint,
    mid: MessageId,
    token: Token,
    payload: &[u8],
) {
    let cf = ContentFormat::TEXT_PLAIN.encode();
    let mut opts = OptionsBuilder::<4>::new();
    opts.push(Opt::content_format(&cf)).expect("cf");
    let ack = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(payload);
    let mut buf = [0u8; 256];
    let n = encode(&ack, &mut buf).expect("ack");
    app.transport_mut().inbox = Some((peer, buf, n));
}

fn inject_separate_con(
    app: &mut App<profiles::Default, RecordIo>,
    peer: Endpoint,
    mid: MessageId,
    token: Token,
    payload: &[u8],
) {
    let cf = ContentFormat::TEXT_PLAIN.encode();
    let mut opts = OptionsBuilder::<4>::new();
    opts.push(Opt::content_format(&cf)).expect("cf");
    let con = Message::new(Type::Confirmable, Code::CONTENT, mid)
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(payload);
    let mut buf = [0u8; 256];
    let n = encode(&con, &mut buf).expect("separate");
    app.transport_mut().inbox = Some((peer, buf, n));
}

#[test]
fn client_separate_response_stops_con_retransmit() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let (req_mid, token) = {
        let (_, bytes, n) = app.transport().sent[0].expect("first");
        let first = decode(&bytes[..n]).expect("decode first");
        (first.message_id(), first.token())
    };
    assert_eq!(token, call.token());
    assert_eq!(app.engine_mut().tx_occupied(), 1);

    let sep_mid = MessageId::new(req_mid.get().wrapping_add(1));
    assert_ne!(sep_mid, req_mid);
    inject_separate_con(&mut app, peer, sep_mid, token, b"later");
    app.poll(0).expect("match separate");
    let response = app
        .take_response(call)
        .expect("matched")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload(), b"later");
    assert_eq!(
        app.engine_mut().tx_occupied(),
        0,
        "request pending CON must be released"
    );

    let after_match = app.transport().sent_n;
    let timeout = u64::from(Transmission::ACK_TIMEOUT_MS);
    app.poll(timeout).expect("past request RTO");
    assert_eq!(
        app.transport().sent_n,
        after_match,
        "separate CON must stop request retransmit"
    );
}

#[test]
fn client_con_retransmit_after_dropped_first_send() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert_eq!(app.transport().sent_n, 1);
    let mut first_wire = [0u8; 256];
    let (first_ty, first_code, first_token, mid, first_n) = {
        let (_, bytes, n) = app.transport().sent[0].expect("first");
        first_wire[..n].copy_from_slice(&bytes[..n]);
        let first = decode(&bytes[..n]).expect("decode first");
        (
            first.ty(),
            first.code(),
            first.token(),
            first.message_id(),
            n,
        )
    };
    assert_eq!(first_ty, Type::Confirmable);
    assert_eq!(first_code, Code::GET);
    assert_eq!(first_token, call.token());
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    assert!(app.take_response(call).is_none());

    let timeout = u64::from(Transmission::ACK_TIMEOUT_MS);
    app.poll(timeout - 1).expect("before RTO");
    assert_eq!(app.transport().sent_n, 1);

    app.poll(timeout).expect("retransmit");
    assert_eq!(app.transport().sent_n, 2);
    let mut retry_wire = [0u8; 256];
    let (retry_ty, retry_code, retry_mid, retry_token, retry_n) = {
        let (_, bytes, n) = app.transport().sent[1].expect("retry");
        retry_wire[..n].copy_from_slice(&bytes[..n]);
        let retry = decode(&bytes[..n]).expect("decode retry");
        (
            retry.ty(),
            retry.code(),
            retry.message_id(),
            retry.token(),
            n,
        )
    };
    assert_eq!(
        &first_wire[..first_n],
        &retry_wire[..retry_n],
        "Due resends the same CON bytes"
    );
    assert_eq!(retry_ty, Type::Confirmable);
    assert_eq!(retry_code, Code::GET);
    assert_eq!(retry_mid, mid);
    assert_eq!(retry_token, call.token());
    assert_eq!(retry_n, first_n);

    inject_piggyback_ack(&mut app, peer, mid, call.token(), b"21.5");
    app.poll(timeout).expect("client match");
    let response = app
        .take_response(call)
        .expect("matched after loss")
        .expect("remote response");
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.payload(), b"21.5");
    assert_eq!(response.token(), Some(call.token()));
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_con_give_up_releases_after_max_retransmit() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert_eq!(app.transport().sent_n, 1);

    let mut now = u64::from(Transmission::ACK_TIMEOUT_MS);
    let mut timeout = Transmission::ACK_TIMEOUT_MS;
    for _ in 0..Transmission::MAX_RETRANSMIT {
        app.poll(now).expect("due");
        timeout = timeout.saturating_mul(2);
        now = now.saturating_add(u64::from(timeout));
    }
    assert_eq!(
        app.transport().sent_n,
        1 + usize::from(Transmission::MAX_RETRANSMIT)
    );
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    assert!(app.take_response(call).is_none());

    app.poll(now).expect("give up");
    assert_eq!(
        app.transport().sent_n,
        1 + usize::from(Transmission::MAX_RETRANSMIT),
        "GiveUp does not send"
    );
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::TimedOut
    );
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn poll_progresses_when_rx_saturated() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .expect("bind");
    {
        let engine = app.engine_mut();
        for _ in 0..profiles::Constrained::RX_DATAGRAM_SLOTS {
            let id = engine.acquire_rx().expect("rx");
            engine
                .storage_mut()
                .rx_datagram_mut()
                .pin(id)
                .expect("pin stuck RX");
        }
        assert_eq!(
            engine.rx_occupied(),
            profiles::Constrained::RX_DATAGRAM_SLOTS
        );
    }

    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert_eq!(app.transport().sent_n, 1);

    let timeout = u64::from(Transmission::ACK_TIMEOUT_MS);
    let err = app.poll(timeout).expect_err("RX pool full");
    assert_eq!(err, Error::Saturated);
    assert_eq!(
        app.transport().sent_n,
        2,
        "RTO Due must still send when recv_from is Saturated"
    );
    assert!(app.take_response(call).is_none());
}

#[test]
fn client_second_con_nstart_does_not_leak_tx() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let first = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("first CON");
    assert_eq!(app.transport().sent_n, 1);
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    let first_mid = {
        let (_, bytes, n) = app.transport().sent[0].expect("first wire");
        decode(&bytes[..n]).expect("decode first").message_id()
    };
    assert!(app.engine().lookup_pending_con(first_mid, peer).is_some());

    let err = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect_err("NSTART");
    assert_eq!(err, Error::Saturated);
    assert_eq!(
        app.transport().sent_n,
        1,
        "second CON must not go on the wire without RTO"
    );
    assert_eq!(app.engine_mut().tx_occupied(), 1, "no orphan TX");
    assert!(app.engine().lookup_pending_con(first_mid, peer).is_some());
    assert!(app.take_response(first).is_none());
}

fn client_exchange_live(app: &App<profiles::Default, RecordIo>, call: crate::Call) -> bool {
    let key = ExchangeKey::new(call.token(), call.peer());
    app.engine().lookup_exchange(key).is_some()
}

fn inject_empty(app: &mut App<profiles::Default, RecordIo>, peer: Endpoint, msg: Message<'_>) {
    app.transport_mut().inject(peer, &msg);
}

#[test]
fn rst_for_separate_response_in_reused_tx_preserves_call_awaiting_response() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for same_token in [false, true] {
        let mut app = App::profile::<profiles::Constrained>()
            .block_wise::<false>()
            .route("separate", get(get_separate))
            .allow_unprotected()
            .deterministic_for_tests()
            .bind(RecordIo::default())
            .unwrap();
        let first = app.get("remote").to(peer).send(0).unwrap();
        let (_, bytes, len) = app.transport().sent[0].unwrap();
        let first_mid = decode(&bytes[..len]).unwrap().message_id();
        app.transport_mut()
            .inject(peer, &Message::empty_ack(first_mid));
        app.poll(1).unwrap();

        let token = if same_token {
            first.token()
        } else {
            Token::new(b"other").unwrap()
        };
        let path = [Opt::uri_path("separate")];
        let get = Message::new(Type::Confirmable, Code::GET, MessageId::new(0x701))
            .with_options(&path)
            .with_token(token);
        app.transport_mut().inject(peer, &get);
        app.poll(2).unwrap();
        let (_, bytes, len) = app.transport().sent[2].unwrap();
        let sent = decode(&bytes[..len]).unwrap();
        assert_eq!(
            (sent.ty(), sent.code(), sent.token()),
            (Type::Confirmable, Code::CONTENT, token)
        );
        assert_ne!(sent.message_id(), first_mid);
        app.transport_mut()
            .inject(peer, &Message::empty_rst(sent.message_id()));
        app.poll(3).unwrap();
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        assert!(app.take_response(first).is_none());

        let reply = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(0x702))
            .with_token(first.token())
            .with_payload(b"original reply");
        app.transport_mut().inject(peer, &reply);
        app.poll(4).unwrap();
        assert_eq!(
            app.take_response(first).unwrap().unwrap().payload(),
            b"original reply"
        );
    }
}

// Leave a Call awaiting its separate reply, then position the bounded pool so
// the next send reuses the datagram that held the original request.
fn awaiting_separate_on_next_tx(
    app: &mut App<profiles::Default, RecordIo>,
    peer: Endpoint,
) -> crate::Call {
    let call = app.get("first").to(peer).send(0).unwrap();
    let id = app
        .engine
        .lookup_exchange(ExchangeKey::new(call.token(), peer))
        .unwrap();
    let entry = app.engine.exchange_entry(id).unwrap();
    inject_empty(app, peer, Message::empty_ack(entry.message_id()));
    app.poll(1).unwrap();
    assert_eq!(app.engine.tx_occupied(), 0);
    for _ in 0..app.engine.capacities().tx_datagram_slots {
        if app.engine.tx_cursor() == entry.tx_slot().index() {
            break;
        }
        app.engine.rotate_tx();
    }
    assert_eq!(app.engine.tx_cursor(), entry.tx_slot().index());
    call
}

#[test]
fn failed_send_on_reused_tx_keeps_acknowledged_call() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let first = awaiting_separate_on_next_tx(&mut app, peer);
    app.transport_mut().sent_n = app.transport().sent.len();
    assert!(matches!(
        app.get("second").to(peer).send(2),
        Err(Error::Io(_))
    ));
    assert!(client_exchange_live(&app, first));
    assert_eq!(app.engine.tx_occupied(), 0);
    app.transport_mut().sent_n = 0;
    let retry = app.get("second").to(peer).send(3).unwrap();
    assert!(app.cancel(retry));
    inject_separate_con(&mut app, peer, MessageId::new(501), first.token(), b"first");
    app.poll(4).unwrap();
    assert_eq!(
        app.take_response(first).unwrap().unwrap().payload(),
        b"first"
    );
}

#[test]
fn retransmit_give_up_on_reused_tx_completes_only_its_call() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let first = awaiting_separate_on_next_tx(&mut app, peer);
    let second = app.get("second").to(peer).send(2).unwrap();
    for _ in 0..=Transmission::MAX_RETRANSMIT {
        app.poll(app.next_timeout().unwrap()).unwrap();
    }
    assert_eq!(
        app.take_response(second).unwrap().unwrap_err(),
        crate::CallFailure::TimedOut
    );
    assert!(client_exchange_live(&app, first));
    assert!(app.take_response(first).is_none());
    assert!(app.cancel(first));
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn client_empty_rst_forgets_outstanding_call() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert!(client_exchange_live(&app, call));
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    let mid = {
        let (_, bytes, n) = app.transport().sent[0].expect("wire");
        decode(&bytes[..n]).expect("decode").message_id()
    };

    inject_empty(&mut app, peer, Message::empty_rst(mid));
    app.poll(0).expect("rst");
    let response = app.take_response(call).expect("rst completes Call");
    assert_eq!(response.unwrap_err(), crate::CallFailure::Reset);
    assert!(!client_exchange_live(&app, call));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[test]
fn client_empty_ack_then_silence_expires_exchange() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let mid = {
        let (_, bytes, n) = app.transport().sent[0].expect("wire");
        decode(&bytes[..n]).expect("decode").message_id()
    };

    inject_empty(&mut app, peer, Message::empty_ack(mid));
    app.poll(0).expect("ack");
    assert!(
        app.take_response(call).is_none(),
        "empty ACK is not a response"
    );
    assert!(
        client_exchange_live(&app, call),
        "exchange waits for the separate body"
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);

    let life = u64::from(Transmission::EXCHANGE_LIFETIME_MS);
    app.poll(life - 1).expect("before lifetime");
    assert!(client_exchange_live(&app, call));
    assert!(app.take_response(call).is_none());

    app.poll(life).expect("expire");
    let response = app.take_response(call).expect("lifetime snapshot");
    assert_eq!(response.unwrap_err(), crate::CallFailure::TimedOut);
    assert!(!client_exchange_live(&app, call));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_non_loss_expires_exchange() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .non()
        .to(peer)
        .send(0)
        .expect("send");
    assert!(client_exchange_live(&app, call));
    assert_eq!(app.engine_mut().tx_occupied(), 0, "NON releases TX");

    let life = u64::from(Transmission::NON_LIFETIME_MS);
    app.poll(life - 1).expect("before NON lifetime");
    assert!(client_exchange_live(&app, call));
    assert!(app.take_response(call).is_none());

    app.poll(life).expect("expire NON");
    let response = app.take_response(call).expect("NON lifetime snapshot");
    assert_eq!(response.unwrap_err(), crate::CallFailure::TimedOut);
    assert!(!client_exchange_live(&app, call));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn client_fifth_untaken_send_is_saturated() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let mut calls = [None; 4];
    for (i, slot) in calls.iter_mut().enumerate() {
        let call = app
            .get(&["sensors", "temp"])
            .to(peer)
            .send(0)
            .expect("send");
        let (mid, token) = {
            let (_, bytes, n) = app.transport().sent[i].expect("wire");
            let parsed = decode(&bytes[..n]).expect("decode");
            (parsed.message_id(), parsed.token())
        };
        assert_eq!(token, call.token());
        inject_piggyback_ack(&mut app, peer, mid, token, b"21.5");
        app.poll(0).expect("complete");
        *slot = Some(call);
    }
    let err = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect_err("inbox full");
    assert_eq!(err, Error::Saturated);
    assert_eq!(
        app.transport().sent_n,
        4,
        "fifth send must not go on the wire"
    );
    for call in calls {
        let response = app
            .take_response(call.expect("call"))
            .expect("untaken reply kept")
            .expect("remote response");
        assert_eq!(response.code(), Code::CONTENT);
        assert_eq!(response.payload(), b"21.5");
    }
    app.get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send after take");
}

#[test]
fn metrics_server_get_moves_rx_tx_progress() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["sensors", "temp"], &[]);
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, n)),
        last_send: None,
    });
    assert_eq!(app.metrics(), crate::Metrics::ZERO);
    app.poll(0).expect("poll");
    let snap = app.metrics();
    assert_eq!(snap.rx_accepted, 1);
    assert_eq!(snap.rx_error, 0);
    assert_eq!(snap.tx_ok, 1);
    assert_eq!(snap.tx_fail, 0);
    assert_eq!(snap.progress, 1);
    last_reply(&app);
}

#[test]
fn metrics_malformed_datagram_is_rx_error() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut wire = [0u8; 256];
    wire[0] = 0x40;
    let mut app = app_with_site(Loopback {
        inbox: Some((peer, wire, 1)),
        last_send: None,
    });
    app.poll(0).expect("drop");
    let snap = app.metrics();
    assert_eq!(snap.rx_accepted, 1);
    assert_eq!(snap.rx_error, 1);
    assert_eq!(snap.tx_ok, 0);
}

#[test]
fn metrics_observe_register_notify_deregister() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .expect("bind");
    app.poll(0).expect("register");
    assert_eq!(app.metrics().observe_register, 1);
    assert_eq!(app.metrics().rx_accepted, 1);
    assert_eq!(app.metrics().tx_ok, 1);

    app.reset_metrics();
    let sent = app
        .notify(
            10,
            &["sensors", "temp"],
            Response::content(b"obs-1").content_format(ContentFormat::TEXT_PLAIN),
        )
        .expect("notify");
    assert_eq!(sent, 1);
    assert_eq!(app.metrics().observe_notify, 1);
    assert_eq!(app.metrics().tx_ok, 1);

    let extra = [Opt::observe_deregister()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(20).expect("deregister");
    assert_eq!(app.metrics().observe_cancel, 1);
}

#[test]
fn metrics_client_retransmit_and_give_up() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    assert_eq!(app.metrics().tx_ok, 1);

    let timeout = u64::from(Transmission::ACK_TIMEOUT_MS);
    app.poll(timeout - 1).expect("before RTO");
    assert_eq!(app.metrics().con_retransmit, 0);

    app.poll(timeout).expect("retransmit");
    assert_eq!(app.metrics().con_retransmit, 1);
    assert_eq!(app.metrics().tx_ok, 2);
    assert_eq!(app.metrics().give_up, 0);

    let mut now = timeout;
    let mut wait = Transmission::ACK_TIMEOUT_MS.saturating_mul(2);
    for _ in 1..Transmission::MAX_RETRANSMIT {
        now = now.saturating_add(u64::from(wait));
        app.poll(now).expect("due");
        wait = wait.saturating_mul(2);
    }
    assert_eq!(
        app.metrics().con_retransmit,
        u32::from(Transmission::MAX_RETRANSMIT)
    );
    now = now.saturating_add(u64::from(wait));
    app.poll(now).expect("give up");
    assert_eq!(app.metrics().give_up, 1);
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::TimedOut
    );
}

#[test]
fn metrics_nstart_reject() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let _first = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("first CON");
    let err = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect_err("NSTART");
    assert_eq!(err, Error::Saturated);
    assert_eq!(app.metrics().nstart_reject, 1);
    assert_eq!(app.metrics().tx_ok, 1);
}

#[test]
fn metrics_empty_rst_path() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let mid = {
        let (_, bytes, n) = app.transport().sent[0].expect("wire");
        decode(&bytes[..n]).expect("decode").message_id()
    };
    inject_empty(&mut app, peer, Message::empty_rst(mid));
    app.poll(0).expect("rst");
    assert_eq!(app.metrics().empty_rst, 1);
    assert_eq!(app.metrics().rx_accepted, 1);
    assert!(app.take_response(call).is_some());
}

#[test]
fn metrics_block1_assemble() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let payload = [0xABu8; 16];
    let (wire, n) = encode_req_block1(Code::PUT, &["leds", "0"], &payload, 0, true, 16, 0x1001);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["leds", "0"], put(put_body))
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            last_send: None,
        })
        .expect("bind");
    app.poll(0).expect("poll");
    assert_eq!(app.metrics().block1_assemble, 1);
    assert_eq!(last_reply(&app).code, Code::CONTINUE);
}

#[test]
fn metrics_rx_saturated_and_reset() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .expect("bind");
    {
        let engine = app.engine_mut();
        for _ in 0..profiles::Constrained::RX_DATAGRAM_SLOTS {
            let id = engine.acquire_rx().expect("rx");
            engine
                .storage_mut()
                .rx_datagram_mut()
                .pin(id)
                .expect("pin stuck RX");
        }
    }
    app.reset_metrics();
    let _call = app
        .get(&["sensors", "temp"])
        .to(peer)
        .send(0)
        .expect("send");
    let timeout = u64::from(Transmission::ACK_TIMEOUT_MS);
    let err = app.poll(timeout).expect_err("RX pool full");
    assert_eq!(err, Error::Saturated);
    assert_eq!(app.metrics().saturated, 1);
    assert_eq!(app.metrics().con_retransmit, 1);
    app.reset_metrics();
    assert_eq!(app.metrics(), crate::Metrics::ZERO);
}

#[cfg(feature = "oscore")]
#[test]
fn options_full_500_under_oscore_is_protected() {
    use crate::oscore::{DeriveParams, SecurityContext};
    use crate::storage::{EngineBuilder, Memory};

    const MASTER_SECRET: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    const MASTER_SALT: [u8; 8] = [0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40];
    let mut client = SecurityContext::derive(DeriveParams {
        master_secret: &MASTER_SECRET,
        master_salt: &MASTER_SALT,
        sender_id: &[],
        recipient_id: &[0x01],
        id_context: &[],
    })
    .unwrap();
    let mut server = SecurityContext::derive(DeriveParams {
        master_secret: &MASTER_SECRET,
        master_salt: &MASTER_SALT,
        sender_id: &[0x01],
        recipient_id: &[],
        id_context: &[],
    })
    .unwrap();

    let token = Token::from_checked(&[1]);
    let req = Message::new(Type::Confirmable, Code::GET, MessageId::new(1)).with_token(token);
    let mut wire = [0u8; 256];
    let n = client.protect_request(&req, &mut wire).unwrap();
    let protected = decode(&wire[..n]).unwrap();
    let mut inner = [0u8; 256];
    let (_plain, request) = server.unprotect_request(&protected, &mut inner).unwrap();

    let mut engine = EngineBuilder::new()
        .profile::<profiles::Default>()
        .block_wise(false)
        .build(Memory::<profiles::Default>::new())
        .expect("engine");
    let tx = engine.acquire_tx().expect("tx");
    let ctx = Some(server);
    super::encode_options_full_500::<_, &'static str, 4>(
        &mut engine,
        Endpoint::v4([127, 0, 0, 1], 5683),
        tx,
        Type::Acknowledgement,
        MessageId::new(1),
        token,
        &ctx,
        Some(request),
    )
    .expect("protect 5.00");

    let access = engine.access_tx(tx).expect("access");
    let parsed = decode(access.as_bytes()).expect("decode");
    assert!(
        parsed.oscore().is_some(),
        "OptionsFull 5.00 under OSCORE must be protected"
    );
    assert_ne!(
        parsed.code(),
        Code::INTERNAL_SERVER_ERROR,
        "outer code must not leak unprotected 5.00"
    );
}

#[cfg(feature = "oscore")]
#[test]
fn options_full_500_oscore_without_request_is_not_plaintext() {
    use crate::oscore::{DeriveParams, Error as OscoreError, SecurityContext};
    use crate::storage::{EngineBuilder, Memory};

    const MASTER_SECRET: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    let server = SecurityContext::derive(DeriveParams {
        master_secret: &MASTER_SECRET,
        master_salt: &[],
        sender_id: &[0x01],
        recipient_id: &[],
        id_context: &[],
    })
    .unwrap();

    let mut engine = EngineBuilder::new()
        .profile::<profiles::Default>()
        .block_wise(false)
        .build(Memory::<profiles::Default>::new())
        .expect("engine");
    let tx = engine.acquire_tx().expect("tx");
    let ctx = Some(server);
    let err = super::encode_options_full_500::<_, &'static str, 4>(
        &mut engine,
        Endpoint::v4([127, 0, 0, 1], 5683),
        tx,
        Type::Acknowledgement,
        MessageId::new(1),
        Token::from_checked(&[1]),
        &ctx,
        None,
    )
    .unwrap_err();
    assert_eq!(err, Error::Oscore(OscoreError::Context));
    let access = engine.access_tx(tx).expect("empty tx");
    assert!(
        access.as_bytes().is_empty(),
        "must not emit unprotected 5.00 when RequestRef is missing"
    );
}

#[test]
fn response_unknown_option_policy_precedes_completion_and_ack() {
    for ty in [
        Type::Confirmable,
        Type::NonConfirmable,
        Type::Acknowledgement,
    ] {
        for critical in [true, false] {
            let peer = Endpoint::v4([192, 0, 2, 2], 5683);
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<false>()
                .allow_unprotected()
                .bind(RecordIo::default())
                .unwrap();
            let call = app.get("value").to(peer).send(0).unwrap();
            let (_, req, rn) = app.transport().sent[0].unwrap();
            let request_mid = decode(&req[..rn]).unwrap().message_id();
            let mid = if ty == Type::Acknowledgement {
                request_mid
            } else {
                MessageId::new(400)
            };
            let extras = [Opt::new(
                OptionNumber::new(if critical { 65001 } else { 65000 }),
                &[],
            )];
            let msg = Message::new(ty, Code::CONTENT, mid)
                .with_token(call.token())
                .with_options(&extras)
                .with_payload(b"answer");
            let mut wire = [0u8; 256];
            let n = encode(&msg, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(1).unwrap();
            assert_eq!(app.take_response(call).is_some(), !critical);
            assert_eq!(app.engine_mut().rx_occupied(), 0);
            if ty == Type::Confirmable {
                let (_, reply, rn) = app.transport().sent[1].unwrap();
                let response = decode(&reply[..rn]).unwrap();
                assert_eq!(
                    response.ty(),
                    if critical {
                        Type::Reset
                    } else {
                        Type::Acknowledgement
                    }
                );
                assert_eq!(response.message_id(), mid);
                assert!(response.is_empty());
            } else {
                assert_eq!(app.transport().sent_n, 1, "no ACK or RST to ACK/NON");
            }
            if critical && ty == Type::Acknowledgement {
                assert_eq!(app.engine_mut().tx_occupied(), 0, "matching ACK stops RTO");
                app.poll(u64::from(Transmission::ACK_TIMEOUT_MS) * 2)
                    .unwrap();
                assert_eq!(
                    app.transport().sent_n,
                    1,
                    "rejected ACK body is not a lost ACK"
                );
                assert!(app.take_response(call).is_none());
            }
        }
    }
}

#[test]
fn block2_requests_with_new_tokens_select_requested_ranges_and_release_slots() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(get_large))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .expect("bind");
    // More independent requests than the TX body pool capacity, including
    // backwards seeks and a smaller negotiated size. Tokens need not match.
    for (i, num) in [2, 0, 1, 2, 3, 0].into_iter().enumerate() {
        let block = BlockValue::from_size(num, false, 512)
            .expect("block")
            .encode();
        let token = Token::from_checked(&[i as u8]);
        let (wire, n) = encode_wide_token(
            Code::GET,
            &["large"],
            &[Opt::block2(&block)],
            0x7000 + i as u16,
            token,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(i as u64).expect("requested block");
        let response = last_wide(&app);
        let got = response.block2().unwrap().unwrap();
        assert_eq!(got.num(), num);
        assert_eq!(got.size(), 512);
        assert_eq!(response.token(), token);
        let offset = num as usize * 512;
        let end = (offset + 512).min(LARGE.len());
        assert_eq!(response.payload(), &LARGE[offset..end]);
        assert_eq!(got.more(), end < LARGE.len());
        assert!(
            app.engine_mut()
                .lookup_tx_body(BlockKey::new(token, peer))
                .is_none()
        );
    }
}

#[test]
fn block2_outside_representation_refuses_without_retaining_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let block = BlockValue::from_size(100, false, 512).unwrap().encode();
    let (wire, n) = encode_wide(Code::GET, &["large"], &[Opt::block2(&block)], 0x7100);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(get_large))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).expect("bad range is a protocol rejection");
    assert_eq!(last_wide(&app).code(), Code::BAD_REQUEST);
    assert!(
        app.engine_mut()
            .lookup_tx_body(BlockKey::new(Token::from_checked(&[0xA1]), peer))
            .is_none()
    );
}

#[test]
fn block2_continuations_preserve_ordered_queries_and_accept() {
    const ROUTE: &[&str] = &["sensors", "zone/one", "history"];
    const QUERIES: [&str; 4] = ["rt=Type1", "", "rt=Type1", "if=If1"];
    const BODY: [u8; 2000] = {
        let mut bytes = [0; 2000];
        let mut i = 0;
        while i < bytes.len() {
            bytes[i] = (i / 64 + i % 64) as u8;
            i += 1;
        }
        bytes
    };
    fn checked_large(request: Request<'_>) -> Response<'static> {
        assert_eq!(request.path(), ROUTE);
        assert!(request.uri_query().eq(QUERIES.map(Ok)));
        Response::content(&BODY)
            .content_format(ContentFormat::OCTET_STREAM)
            .etag(b"history")
    }
    #[derive(Default)]
    struct CheckedPipe {
        pipe: Pipe,
        requests: usize,
    }
    impl crate::storage::DatagramTransport for CheckedPipe {
        type Error = &'static str;
    }

    impl DatagramIo for CheckedPipe {
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.pipe.recv(buf)
        }
        fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            let parsed = decode(bytes).unwrap();
            if parsed.code() == Code::GET {
                assert!(parsed.uri_path().eq(ROUTE.iter().copied().map(Ok)));
                assert!(parsed.uri_query().eq(QUERIES.map(Ok)));
                assert_eq!(
                    parsed.block2().unwrap().unwrap().num() as usize,
                    self.requests
                );
                assert_eq!(parsed.accept(), Some(Ok(ContentFormat::OCTET_STREAM)));
                assert_eq!(parsed.echo(), Some(&b"challenge"[..]));
                assert_eq!(
                    parsed.no_response(),
                    Some(Ok(crate::message::NoResponse::DEFAULT))
                );
                assert_eq!(parsed.request_tag().next(), Some(&b"response"[..]));
                self.requests += 1;
            }
            self.pipe.send(dest, bytes)
        }
    }
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(ROUTE, get(checked_large))
        .allow_unprotected()
        .bind(CheckedPipe::default())
        .unwrap();
    let call = app
        .get(ROUTE)
        .to(Endpoint::v4([192, 0, 2, 2], 5683))
        .query("rt=Type1")
        .query("")
        .query("rt=Type1")
        .query("if=If1")
        .accept(ContentFormat::OCTET_STREAM)
        .echo(EchoOpt::new(b"challenge").unwrap())
        .no_response(crate::message::NoResponse::DEFAULT)
        .request_tag(crate::storage::BodyTag::new(b"response").unwrap())
        .block2(BlockValue::from_size(0, false, 64).unwrap())
        .send(0)
        .unwrap();
    let mut complete = false;
    for now in 0..200 {
        app.poll(now).unwrap();
        if let Some(response) = app.take_response(call) {
            let response = response.expect("remote response");
            assert_eq!(response.body(), Some(&BODY[..]));
            complete = true;
            break;
        }
    }
    assert!(complete);
    assert_eq!(app.transport().requests, BODY.len().div_ceil(64));
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn query_retention_bounds_refuse_before_sending_or_occupying_slots() {
    let bytes = [b'a'; 257];
    let text = core::str::from_utf8(&bytes).unwrap();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for (first, second, accepted) in [(255, 1, true), (255, 2, false), (256, 0, false)] {
        let mut app = pipe_app();
        let result = app
            .get("large")
            .to(peer)
            .query(&text[..first])
            .query(&text[..second])
            .send(0);
        if accepted {
            assert!(result.is_ok());
            assert_eq!(app.transport().len, 1);
        } else {
            assert_eq!(
                result,
                Err(Error::Message(SlotMessageError::Encode(
                    EncodeError::OptionValueTooLong
                )))
            );
            assert_eq!(app.transport().len, 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            assert!(
                app.get("large").to(peer).send(1).is_ok(),
                "refusal must not consume a live call"
            );
        }
    }
}

#[test]
fn excess_query_count_is_refused_instead_of_silently_dropped() {
    let mut app = pipe_app();
    let mut outgoing = app.get("large").to(Endpoint::v4([192, 0, 2, 2], 5683));
    for _ in 0..9 {
        outgoing = outgoing.query("rt=x");
    }
    assert_eq!(
        outgoing.send(0),
        Err(Error::Message(SlotMessageError::Encode(
            EncodeError::OptionValueTooLong
        )))
    );
    assert_eq!(app.transport().len, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn block1_and_qblock1_preserve_query_and_accept_on_every_upload_block() {
    struct CheckedUpload {
        pipe: Pipe,
        requests: usize,
        assembled: [u8; 2000],
        filled: usize,
    }
    impl Default for CheckedUpload {
        fn default() -> Self {
            Self {
                pipe: Pipe::default(),
                requests: 0,
                assembled: [0; 2000],
                filled: 0,
            }
        }
    }
    impl crate::storage::DatagramTransport for CheckedUpload {
        type Error = &'static str;
    }

    impl DatagramIo for CheckedUpload {
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.pipe.recv(buf)
        }
        fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            let parsed = decode(bytes).unwrap();
            if parsed.code() == Code::PUT {
                let mut queries = parsed.uri_query();
                assert_eq!(queries.next(), Some(Ok("target=one")));
                assert_eq!(queries.next(), Some(Ok("")));
                assert_eq!(queries.next(), Some(Ok("version=2")));
                assert_eq!(queries.next(), None);
                assert_eq!(parsed.accept(), Some(Ok(ContentFormat::OCTET_STREAM)));
                assert_eq!(
                    parsed.no_response(),
                    Some(Ok(crate::message::NoResponse::DEFAULT))
                );
                assert_eq!(
                    parsed
                        .get_option(OptionNumber::NO_RESPONSE)
                        .unwrap()
                        .value(),
                    &[]
                );
                assert_eq!(parsed.echo(), Some(&b"challenge"[..]));
                assert_eq!(
                    parsed.content_format(),
                    Some(Ok(ContentFormat::OCTET_STREAM))
                );
                if parsed.q_block1().is_some() {
                    assert_eq!(parsed.request_tag().next(), Some(&b"upload-1"[..]));
                }
                let block = parsed
                    .block1()
                    .or_else(|| parsed.q_block1())
                    .unwrap()
                    .unwrap();
                let offset = block.num() as usize * usize::from(block.size());
                assert_eq!(offset, self.filled);
                self.assembled[offset..offset + parsed.payload().len()]
                    .copy_from_slice(parsed.payload());
                self.filled += parsed.payload().len();
                self.requests += 1;
            }
            self.pipe.send(dest, bytes)
        }
    }
    for qblock in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(
                "upload",
                put(|req: Request<'_>| {
                    assert_eq!(req.body().unwrap(), &LARGE[..]);
                    Response::changed()
                }),
            )
            .allow_unprotected()
            .bind(CheckedUpload::default())
            .unwrap();
        let mut request = app
            .put("upload")
            .to(Endpoint::v4([192, 0, 2, 2], 5683))
            .query("target=one")
            .query("")
            .query("version=2")
            .accept(ContentFormat::OCTET_STREAM)
            .echo(EchoOpt::new(b"challenge").unwrap())
            .content_format(ContentFormat::OCTET_STREAM)
            .no_response(crate::message::NoResponse::DEFAULT)
            .payload(&LARGE);
        if qblock {
            request = request
                .request_tag(crate::storage::BodyTag::new(b"upload-1").unwrap())
                .q_block1();
        }
        let call = request.send(0).unwrap();
        let mut complete = false;
        for now in 0..100 {
            app.poll(now).unwrap();
            if let Some(response) = app.take_response(call) {
                let response = response.expect("remote response");
                assert_eq!(response.code(), Code::CHANGED);
                complete = true;
                break;
            }
        }
        assert!(complete);
        assert!(app.transport().requests > 1);
        assert_eq!(
            &app.transport().assembled[..app.transport().filled],
            &LARGE[..]
        );
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn upload_query_overflow_refuses_without_io_or_body_allocation() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let long = [b'x'; 257];
    let text = core::str::from_utf8(&long).unwrap();
    for qblock in [false, true] {
        for count_overflow in [false, true] {
            let mut app = pipe_app();
            let mut outgoing = app.put("upload").to(peer).payload(&LARGE);
            if qblock {
                outgoing = outgoing
                    .request_tag(crate::storage::BodyTag::new(b"upload-1").unwrap())
                    .q_block1();
            }
            if count_overflow {
                for _ in 0..9 {
                    outgoing = outgoing.query("x=1");
                }
            } else {
                outgoing = outgoing.query(&text[..255]).query(&text[..2]);
            }
            assert_eq!(
                outgoing.send(0),
                Err(Error::Message(SlotMessageError::Encode(
                    EncodeError::OptionValueTooLong
                )))
            );
            assert_eq!(app.transport().len, 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            // A rejected upload must not consume the bounded outgoing body pool
            // or live-call admission: all normal block-wise work still completes.
            let call = app.put("upload").to(peer).payload(&LARGE).send(1).unwrap();
            assert_eq!(poll_until_response(&mut app, call).code, Code::CHANGED);
            assert_eq!(app.engine_mut().rx_occupied(), 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
        }
    }
}

#[test]
fn fragmented_etag_refuses_instead_of_becoming_unconditional() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for qblock in [false, true] {
        let mut app = pipe_app();
        let mut request = app.put("upload").to(peer).payload(&LARGE);
        if qblock {
            request = request
                .request_tag(crate::storage::BodyTag::new(b"upload-1").unwrap())
                .q_block1();
        }
        request = request.etag(b"version");
        assert_eq!(request.send(0), Err(Error::ConditionalUploadUnsupported));
        assert_eq!(
            app.transport().len,
            0,
            "no unconditional fragment may escape"
        );
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        let call = app.put("upload").to(peer).payload(&LARGE).send(1).unwrap();
        assert_eq!(poll_until_response(&mut app, call).code, Code::CHANGED);
    }
}

#[test]
fn single_datagram_conditional_upload_preserves_conditions() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for condition in 0..3 {
        let mut app = pipe_app();
        let request = app.put("upload").to(peer).payload(b"small");
        let request = match condition {
            0 => request.if_match(b"version"),
            1 => request.if_none_match(),
            _ => request.etag(b"version"),
        };
        request.send(0).unwrap();
        let (_, bytes, n) = app.transport().slots[0].as_ref().unwrap();
        let message = decode(&bytes[..*n]).unwrap();
        assert_eq!(message.payload(), b"small");
        assert!(message.block1().is_none());
        let option = match condition {
            0 => OptionNumber::IF_MATCH,
            1 => OptionNumber::IF_NONE_MATCH,
            _ => OptionNumber::ETAG,
        };
        assert_eq!(
            message.get_option(option).map(Opt::value),
            Some(if condition == 1 {
                &b""[..]
            } else {
                &b"version"[..]
            })
        );
    }
}

#[test]
fn qblock_upload_requires_tag_and_refusal_preserves_capacity() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    assert_eq!(
        app.put("upload")
            .to(peer)
            .payload(&LARGE)
            .q_block1()
            .send(0),
        Err(Error::RequestTagRequired)
    );
    assert_eq!(app.transport().len, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    let call = app
        .put("upload")
        .to(peer)
        .payload(&LARGE)
        .request_tag(crate::storage::BodyTag::EMPTY)
        .q_block1()
        .send(1)
        .unwrap();
    assert_eq!(poll_until_response(&mut app, call).code, Code::CHANGED);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn active_request_tag_cannot_be_recycled_at_the_same_peer() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let other = Endpoint::v4([192, 0, 2, 3], 5683);
    let tag = crate::storage::BodyTag::new(b"unique").unwrap();
    let mut app = pipe_app();
    let first = app.get("large").to(peer).request_tag(tag).send(0).unwrap();
    assert_eq!(
        app.get("large").to(peer).request_tag(tag).send(0),
        Err(Error::RequestTagInUse)
    );
    assert_eq!(app.transport().len, 1);
    assert_eq!(poll_until_response(&mut app, first).code, Code::CONTENT);
    app.get("large").to(peer).request_tag(tag).send(1).unwrap();
    app.get("large").to(other).request_tag(tag).send(1).unwrap();
}

#[test]
fn block1_repeated_request_tags_keep_concurrent_uploads_separate() {
    check_repeated_request_tags(false, b"origin", false);
    check_repeated_request_tags(false, b"", true);
}

#[test]
fn qblock1_repeated_request_tags_keep_concurrent_uploads_separate() {
    check_repeated_request_tags(true, b"origin", false);
    check_repeated_request_tags(true, b"", true);
}

fn check_repeated_request_tags(q: bool, primary: &[u8], reuse_token: bool) {
    type Profile = profiles::WithRxBody<profiles::Default, 2, 1024>;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<Profile>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();

    // Same primary tag and concatenated bytes, different ordered lists.
    let a: &[&[u8]] = &[primary, b"", b"proxy"];
    let b: &[&[u8]] = &[primary, b"proxy", b""];
    let c: &[&[u8]] = &[primary, b"proxy"];
    let pending = if q { Code::EMPTY } else { Code::CONTINUE };
    for (step, (tags, num, value, changed_query, expected)) in [
        (a, 0, 1, false, pending),
        (b, 0, 3, false, pending),
        (c, 0, 5, false, Code::REQUEST_ENTITY_TOO_LARGE),
        (b, 1, 9, true, Code::REQUEST_ENTITY_INCOMPLETE),
        (b, 1, 4, false, Code::CHANGED),
        (c, 0, 5, false, pending),
        (a, 1, 2, false, Code::CHANGED),
        (c, 1, 6, false, Code::CHANGED),
    ]
    .into_iter()
    .enumerate()
    {
        let mid = 0x4110 + step as u16;
        let token = if reuse_token { 1u16 } else { mid };
        let block = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
        let size = encode_uint(32);
        let mut opts = OptionsBuilder::<8>::new();
        for segment in LED_PATH {
            opts.push(Opt::uri_path(segment)).unwrap();
        }
        if changed_query {
            opts.push(Opt::uri_query("part=b")).unwrap();
        }
        opts.push(if q {
            Opt::q_block1(&block)
        } else {
            Opt::block1(&block)
        })
        .unwrap();
        opts.push(Opt::size1(&size)).unwrap();
        for tag in tags {
            opts.push(Opt::request_tag(tag)).unwrap();
        }
        let payload = [value; 16];
        let request = Message::new(Type::Confirmable, Code::PUT, MessageId::new(mid))
            .with_token(Token::new(&token.to_be_bytes()).unwrap())
            .with_options(opts.as_slice())
            .with_payload(&payload);
        let mut wire = [0; 256];
        let len = encode(&request, &mut wire).unwrap();
        assert_eq!(
            app.engine()
                .admitted_upload(&decode(&wire[..len]).unwrap(), peer),
            num == 1 && !changed_query,
            "admission at step {step}"
        );
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(step as u64).unwrap();
        let (_, wire, len) = app.transport_mut().last_send.take().unwrap();
        let reply = decode(&wire[..len]).unwrap();
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert_eq!(reply.code(), expected, "step {step}");
        if expected == Code::CHANGED {
            assert_eq!(reply.payload().len(), 32);
            assert_eq!(&reply.payload()[..16], &[value - 1; 16]);
            assert_eq!(&reply.payload()[16..], &payload);
        }
    }
    assert_eq!(app.metrics().saturated, 1);
}

#[test]
fn qblock1_repeated_request_tags_direct_future_and_duplicate_to_the_right_window() {
    type Profile = profiles::WithRxBody<profiles::Default, 2, 1024>;
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<Profile>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(|_| panic!("incomplete upload")))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    // A never advances. B sees a future payload, closes its first window
    // out of order, then repeats the block that triggered Continue.
    for (step, num) in [0, 0, 10, 1, 2, 3, 4, 5, 6, 7, 9, 8, 8]
        .into_iter()
        .enumerate()
    {
        let mid = 0x4210 + step as u16;
        let block = BlockValue::from_size(num, true, 16).unwrap().encode();
        let size = encode_uint(192);
        let options = [
            Opt::uri_path("leds"),
            Opt::uri_path("0"),
            Opt::q_block1(&block),
            Opt::size1(&size),
            Opt::request_tag(b"origin"),
            Opt::request_tag(if step == 0 { b"a" } else { b"b" }),
        ];
        let request = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(mid))
            .with_token(Token::new(&mid.to_be_bytes()).unwrap())
            .with_options(&options)
            .with_payload(b"abcdefghijklmnop");
        let mut wire = [0; 256];
        let n = encode(&request, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(step as u64).unwrap();
        let sent = app.transport_mut().last_send.take();
        if num == 8 {
            let (_, wire, n) = sent.expect("Continue from the second window owner");
            let reply = decode(&wire[..n]).unwrap();
            assert_eq!(reply.code(), Code::CONTINUE);
            assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
        } else {
            assert!(sent.is_none(), "unexpected reply at step {step}");
        }
    }
}

#[test]
fn qblock1_checks_each_tag_and_still_requires_size1_before_dispatch() {
    let block = BlockValue::from_size(0, false, 16).unwrap().encode();
    for (tags, expected) in [
        (&[][..], Code::BAD_REQUEST),
        (&[&b"123456789"[..]][..], Code::BAD_OPTION),
        (&[&b"a"[..], &b"123456789"[..]][..], Code::BAD_OPTION),
        (&[&b"a"[..], &b"b"[..]][..], Code::BAD_REQUEST),
    ] {
        let mut opts = OptionsBuilder::<8>::new();
        opts.push(Opt::q_block1(&block)).unwrap();
        for tag in tags {
            opts.push(Opt::request_tag(tag)).unwrap();
        }
        let (wire, n) = encode_wide(Code::PUT, &["upload"], opts.as_slice(), 0x7711);
        let peer = Endpoint::v4([192, 0, 2, 2], 5683);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(
                "upload",
                put(|_: Request<'_>| -> Response<'static> {
                    panic!("invalid tag reached handler")
                }),
            )
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        app.poll(0).unwrap();
        assert_eq!(last_wide(&app).code(), expected);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
    }
}

#[test]
fn disabled_block_assembly_refuses_before_handler_dispatch() {
    let (wire, n) = encode_req_block1(Code::PUT, &["upload"], &[0x11; 16], 0, true, 16, 0x7111);
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(
            "upload",
            put(|_: Request<'_>| -> Response<'static> {
                panic!("fragment reached non-block handler")
            }),
        )
        .allow_unprotected()
        .bind(Loopback {
            inbox: Some((peer, wire, n)),
            ..Loopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    assert_eq!(last_reply(&app).code, Code::BAD_OPTION);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[test]
fn empty_query_values_count_toward_the_option_bound() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    let mut outgoing = app.get("value").to(peer);
    for _ in 0..9 {
        outgoing = outgoing.query("");
    }
    assert_eq!(
        outgoing.send(0),
        Err(Error::Message(SlotMessageError::Encode(
            EncodeError::OptionValueTooLong
        )))
    );
    assert_eq!(app.transport().len, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert!(app.get("value").to(peer).query("").send(1).is_ok());
}

#[test]
fn local_failures_are_not_remote_gateway_timeout_responses() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app.get("value").to(peer).send(0).unwrap();
    let (_, request, len) = app.transport().sent[0].unwrap();
    let mid = decode(&request[..len]).unwrap().message_id();
    let message =
        Message::new(Type::Acknowledgement, Code::GATEWAY_TIMEOUT, mid).with_token(call.token());
    let mut wire = [0; 256];
    let n = encode(&message, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert!(
        !app.cancel(call),
        "completed response must not be replaced by cancellation"
    );
    assert_eq!(
        app.take_response_with(call, |reply| reply.code())
            .unwrap()
            .unwrap()
            .unwrap(),
        Code::GATEWAY_TIMEOUT
    );
    assert!(!app.cancel(call));
}

#[test]
fn untaken_cancelled_calls_remain_bounded_and_release_after_take() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let mut calls = [None; 4];
    for saved in &mut calls {
        let call = app.get("value").to(peer).send(0).unwrap();
        assert!(app.cancel(call));
        assert!(!app.cancel(call));
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        *saved = Some(call);
    }
    assert_eq!(app.get("value").to(peer).send(1), Err(Error::Saturated));
    assert_eq!(app.transport().sent_n, 4);
    for call in calls.into_iter().flatten() {
        assert_eq!(
            app.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::Cancelled
        );
        assert!(app.take_response(call).is_none());
    }
    assert!(app.get("value").to(peer).send(2).is_ok());
}

#[test]
fn one_pass_expires_simultaneous_calls_and_preserves_a_later_deadline() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let first = app.get("a").non().to(peer).deadline(20).send(0).unwrap();
    let later = app.get("b").non().to(peer).deadline(30).send(1).unwrap();
    let last = app.get("c").to(peer).deadline(20).send(2).unwrap();
    app.poll(20).unwrap();
    for call in [last, first] {
        assert_eq!(
            app.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::DeadlineExceeded
        );
    }
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.next_timeout(), Some(30));
    assert!(app.take_response(later).is_none());
    let reused = app.get("d").to(peer).send(21).unwrap();
    app.poll(30).unwrap();
    assert_eq!(
        app.take_response(later).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    assert!(app.cancel(reused));
}

#[test]
fn deadline_refusal_boundary_and_reused_tx_ownership() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    for deadline in [0, 10] {
        assert_eq!(
            app.get("value").to(peer).deadline(deadline).send(10),
            Err(Error::DeadlineElapsed)
        );
    }
    assert_eq!(app.transport().sent_n, 0);
    let first = app
        .get("value")
        .non()
        .to(peer)
        .deadline(20)
        .send(10)
        .unwrap();
    let second = app.get("other").to(peer).send(11).unwrap();
    assert_eq!(app.next_timeout(), Some(20));
    app.poll(19).unwrap();
    assert!(app.take_response(first).is_none());
    app.poll(20).unwrap();
    assert_eq!(
        app.take_response(first).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    assert_eq!(
        app.engine_mut().tx_occupied(),
        1,
        "expired NON must not free another call's reused TX"
    );
    assert!(client_exchange_live(&app, second));
    assert!(app.next_timeout().unwrap() > 20);
    assert!(app.cancel(second));
    assert_eq!(app.next_timeout(), None);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(
        app.transport().sent_n,
        2,
        "cancellation emits no extra message"
    );
}

#[test]
fn cancellation_reclaims_tagged_upload_and_download_bodies() {
    use crate::storage::BodyTag;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let tag = BodyTag::new(b"upload").unwrap();
    let call = app
        .put("upload")
        .to(peer)
        .request_tag(tag)
        .payload(&LARGE)
        .send(0)
        .unwrap();
    let tx_key = BlockKey::new(call.token(), peer).with_identity(tag);
    assert!(app.engine_mut().lookup_tx_body(tx_key).is_some());
    let rx_key = BlockKey::new(call.token(), peer).with_identity(BodyTag::new(b"etag").unwrap());
    let block = BlockValue::from_size(0, true, 16).unwrap();
    app.engine_mut()
        .apply_block2(rx_key, block, &[1; 16], Some(32))
        .unwrap();
    assert!(app.cancel(call));
    assert!(app.engine_mut().lookup_rx_body(rx_key).is_none());
    assert!(app.engine_mut().lookup_tx_body(tx_key).is_none());
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::Cancelled
    );
    assert!(
        app.put("upload")
            .to(peer)
            .request_tag(tag)
            .payload(&LARGE)
            .send(1)
            .is_ok()
    );
}

#[test]
fn deadline_terminates_observe_after_the_initial_response() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_obs_app();
    let call = app
        .get("sensors/temp")
        .observe()
        .to(peer)
        .deadline(20)
        .send(0)
        .unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    assert!(app.take_response(call).unwrap().is_ok());
    assert!(client_observe_live(&app, call));
    app.poll(19).unwrap();
    assert!(app.take_response(call).is_none());
    app.poll(20).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    assert!(!client_observe_live(&app, call));
}

#[test]
fn deadline_progresses_when_receive_fails() {
    struct BadReceive;
    impl crate::storage::DatagramTransport for BadReceive {
        type Error = &'static str;
    }

    impl DatagramIo for BadReceive {
        fn recv(&mut self, _: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            Err("receive failure")
        }
        fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            Ok(bytes.len())
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(BadReceive)
        .unwrap();
    let call = app.get("value").to(peer).deadline(1).send(0).unwrap();
    assert!(app.poll(1).is_err());
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::DeadlineExceeded
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[derive(Default)]
struct ReceiveFaultIo<T> {
    inner: T,
    fail_receive: bool,
    fail_send: bool,
}

impl<T: DatagramIo<Error = &'static str>> crate::storage::DatagramTransport for ReceiveFaultIo<T> {
    type Error = &'static str;
}

impl<T: DatagramIo<Error = &'static str>> DatagramIo for ReceiveFaultIo<T> {
    fn recv(&mut self, buf: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
        if self.fail_receive {
            Err("receive failure")
        } else {
            self.inner.recv(buf)
        }
    }

    fn send(&mut self, dest: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
        if self.fail_send {
            Err("send failure")
        } else {
            self.inner.send(dest, bytes)
        }
    }
}

#[test]
fn terminal_body_expiry_rechecks_occupancy_after_empty_polls_and_pin_release() {
    use crate::storage::{BodyTag, SlotPool};

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(ReceiveFaultIo {
            fail_receive: true,
            ..ReceiveFaultIo::<WideLoopback>::default()
        })
        .unwrap();
    let error = Err(Error::Io(crate::storage::DatagramIoError::Io(
        "receive failure",
    )));
    let key = BlockKey::new(Token::new(b"terminal").unwrap(), peer)
        .with_identity(BodyTag::new(b"old").unwrap());
    for deadline in [20, u64::MAX] {
        assert_eq!(app.engine.storage().tx_body().occupied_count(), 0);
        assert_eq!(app.poll(if deadline == 20 { 10 } else { u64::MAX }), error);
        let id = app.engine.start_block2(key, &LARGE, 6).unwrap();
        let mut retained = app.engine.tx_body_transfer(id).unwrap();
        retained.remember_notification(Code::BAD_REQUEST, None, None);
        retained.expire_terminal_at(deadline);
        app.engine
            .storage_mut()
            .tx_body_mut()
            .set_transfer(id, retained)
            .unwrap();
        assert_eq!(app.poll(deadline - 1), error);
        assert_eq!(app.engine.tx_body_transfer(id), Some(retained));
        assert_eq!(app.engine.tx_body_payload(id), Some(&LARGE[..]));
        assert_eq!(app.engine.storage().tx_body().occupied_count(), 1);
        if deadline == 20 {
            // A backwards clock sample must not turn a future deadline due.
            assert_eq!(app.poll(9), error);
            assert_eq!(app.engine.tx_body_transfer(id), Some(retained));
            app.engine.storage_mut().tx_body_mut().pin(id).unwrap();
            assert_eq!(app.poll(deadline), error);
            assert_eq!(app.engine.tx_body_transfer(id), Some(retained));
            assert_eq!(app.engine.tx_body_payload(id), Some(&LARGE[..]));
            assert_eq!(app.engine.storage().tx_body().occupied_count(), 1);
            app.engine.storage_mut().tx_body_mut().unpin(id).unwrap();
        }
        // Retry the same timestamp after unpinning; receive refusal is unchanged.
        assert_eq!(app.poll(deadline), error);
        assert!(app.engine.tx_body_transfer(id).is_none());
        assert!(app.engine.tx_body_payload(id).is_none());
        assert!(app.engine.lookup_tx_body(key).is_none());
        assert_eq!(app.engine.storage().tx_body().occupied_count(), 0);
    }
    let fresh_key = key.with_identity(BodyTag::new(b"fresh").unwrap());
    let fresh = app.engine.start_block2(fresh_key, b"fresh", 6).unwrap();
    let retained = app.engine.tx_body_transfer(fresh).unwrap();
    assert!(retained.terminal_deadline().is_none());
    assert_eq!(app.poll(u64::MAX), error);
    assert_eq!(app.engine.tx_body_transfer(fresh), Some(retained));
    assert_eq!(app.engine.tx_body_payload(fresh), Some(&b"fresh"[..]));
    assert_eq!(app.engine.lookup_tx_body(fresh_key), Some(fresh));
    assert!(app.engine.lookup_tx_body(key).is_none());
    assert_eq!(app.engine.storage().tx_body().occupied_count(), 1);
}

#[test]
fn receive_failure_preserves_con_retries_and_give_up() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(ReceiveFaultIo::<RecordIo>::default())
        .unwrap();
    let call = app.get("value").to(peer).send(0).unwrap();
    let first = app.transport().inner.sent[0].unwrap();
    app.transport_mut().fail_receive = true;

    let error = Err(Error::Io(crate::storage::DatagramIoError::Io(
        "receive failure",
    )));
    let mut now = u64::from(Transmission::ACK_TIMEOUT_MS);
    let mut timeout = Transmission::ACK_TIMEOUT_MS;
    for attempt in 0..Transmission::MAX_RETRANSMIT {
        // Failed receives must neither advance an early RTO nor skip a due one.
        assert_eq!(app.poll(now - 1), error);
        assert_eq!(app.transport().inner.sent_n, 1 + usize::from(attempt));
        assert_eq!(app.poll(now), error);
        assert_eq!(app.transport().inner.sent_n, 2 + usize::from(attempt));
        let retry = app.transport().inner.sent[1 + usize::from(attempt)].unwrap();
        assert_eq!(retry, first, "retransmit the original complete datagram");
        assert!(app.take_response(call).is_none());
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        timeout *= 2;
        now += u64::from(timeout);
    }
    assert_eq!(app.poll(now), error);
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::TimedOut
    );
    assert_eq!(
        app.transport().inner.sent_n,
        1 + usize::from(Transmission::MAX_RETRANSMIT)
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(
        app.metrics().con_retransmit,
        u32::from(Transmission::MAX_RETRANSMIT)
    );
    assert_eq!(app.metrics().give_up, 1);
    assert_eq!(
        app.metrics().rx_error,
        2 * u32::from(Transmission::MAX_RETRANSMIT) + 1
    );
    assert!(app.get("value").to(peer).send(now).is_ok());
}

#[test]
fn receive_failure_reports_later_send_failure_first() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(ReceiveFaultIo::<RecordIo>::default())
        .unwrap();
    app.get("value").to(peer).send(0).unwrap();
    app.transport_mut().fail_receive = true;
    app.transport_mut().fail_send = true;
    assert_eq!(
        app.poll(u64::from(Transmission::ACK_TIMEOUT_MS)),
        Err(Error::Io(crate::storage::DatagramIoError::Io(
            "send failure"
        )))
    );
    assert_eq!(app.metrics().rx_error, 1);
    assert_eq!(app.metrics().tx_fail, 1);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 1);
}

#[test]
fn receive_failure_does_not_starve_observe_notification() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register()],
        0x1001,
    );
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("sensors/temp", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(ReceiveFaultIo {
            inner: WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            },
            ..ReceiveFaultIo::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    assert_eq!(app.signal(&["sensors", "temp"]), 1);
    app.transport_mut().inner.send_n = 0;
    app.transport_mut().fail_receive = true;
    for now in [10, 11] {
        assert_eq!(
            app.poll(now),
            Err(Error::Io(crate::storage::DatagramIoError::Io(
                "receive failure"
            )))
        );
    }
    assert_eq!(app.transport().inner.send_n, 1);
    let inner = &app.transport().inner;
    let note = decode(&inner.sends[0][..inner.send_lens[0]]).unwrap();
    assert_eq!(note.observe(), Some(Ok(1)));
    assert_eq!(note.payload(), b"obs-snap");
}

#[test]
fn receive_failure_preserves_qblock_recovery_and_releases_exhausted_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(ReceiveFaultIo::<Loopback>::default())
        .unwrap();
    for (num, now) in [(0, 0), (3, 1)] {
        let (mut wire, n) =
            encode_block_req(q_block1(&[b'A'; 16], num, num != 3, 100 + num as u16, 64));
        wire[0] |= 0x10; // NON; holes 1 and 2 remain in the received set.
        app.transport_mut().inner.inbox = Some((peer, wire, n));
        app.poll(now).unwrap();
    }
    app.transport_mut().fail_receive = true;
    let mut delay = u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    let mut now = 1 + delay;
    for _ in 0..QBlockTransmission::NON_MAX_RETRANSMIT {
        app.transport_mut().inner.last_send = None;
        assert_eq!(
            app.poll(now),
            Err(Error::Io(crate::storage::DatagramIoError::Io(
                "receive failure"
            )))
        );
        let (_, bytes, n) = app.transport().inner.last_send.unwrap();
        let report = decode(&bytes[..n]).unwrap();
        assert_eq!(report.ty(), Type::NonConfirmable);
        assert_eq!(report.code(), Code::REQUEST_ENTITY_INCOMPLETE);
        let mut missing = [0; 4];
        let count = MissingBlocks::decode(report.payload(), &mut missing).unwrap();
        assert_eq!(&missing[..count], &[1, 2]);
        delay *= 2;
        now += delay;
    }
    app.transport_mut().inner.last_send = None;
    assert!(app.poll(now).is_err());
    assert!(app.transport().inner.last_send.is_none());
    for index in 0..app.engine().capacities().rx_body_slots.unwrap() {
        assert!(
            app.engine()
                .rx_body_transfer(crate::storage::SlotId::from_index(index))
                .is_none()
        );
    }
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[test]
fn deadline_wins_at_exact_boundary_but_preserves_an_earlier_response() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for received_at in [9, 10] {
        let mut app = record_client();
        let call = app.get("value").to(peer).deadline(10).send(0).unwrap();
        let (_, request, len) = app.transport().sent[0].unwrap();
        let mid = decode(&request[..len]).unwrap().message_id();
        let message = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
            .with_token(call.token())
            .with_payload(b"value");
        let mut wire = [0; 256];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(received_at).unwrap();
        app.poll(11).unwrap();
        let result = app.take_response(call).unwrap();
        if received_at == 9 {
            assert_eq!(result.unwrap().payload(), b"value");
        } else {
            assert_eq!(result.unwrap_err(), crate::CallFailure::DeadlineExceeded);
        }
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn missing_initial_block_completes_with_typed_failure_and_reclaims_state() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("large").to(peer).send(0).unwrap();
    let request = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let block = BlockValue::from_size(1, true, 16).unwrap().encode();
    let options = [Opt::block2(&block)];
    let message = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
        .with_token(call.token())
        .with_options(&options)
        .with_payload(&[1; 16]);
    let mut wire = [0; WIRE];
    let n = encode(&message, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::BlockTransfer(crate::error::BlockTransferError::Gap)
    );
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert!(app.get("value").to(peer).send(2).is_ok());
}

#[test]
fn qblock1_bad_size_never_dispatches_and_valid_retry_completes_once() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn handler(req: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        put_body(req)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for bad_hint in [None, Some(0), Some(19), Some(21), Some(u32::MAX)] {
        CALLS.store(0, Ordering::SeqCst);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(LED_PATH, put(handler))
            .allow_unprotected()
            .bind(Loopback {
                inbox: None,
                last_send: None,
            })
            .unwrap();
        for phase in 0..4 {
            let payload: &[u8] = if phase < 2 {
                b"AAAAAAAAAAAAAAAA"
            } else {
                b"REST"
            };
            let mut req = q_block1(
                payload,
                if phase < 2 { 0 } else { 1 },
                phase < 2,
                0x1100 + phase,
                20,
            );
            req.size1 = match phase {
                0 => None,
                2 => bad_hint,
                _ => Some(20),
            };
            let (wire, n) = encode_block_req(req);
            app.transport_mut().inbox = Some((peer, wire, n));
            app.transport_mut().last_send = None;
            app.poll(u64::from(phase)).unwrap();
            let reply = last_reply(&app);
            match phase {
                0 | 2 => assert_eq!(
                    reply.code,
                    if phase == 0 || bad_hint.is_none() {
                        Code::BAD_REQUEST
                    } else {
                        Code::REQUEST_ENTITY_INCOMPLETE
                    }
                ),
                1 => assert_eq!(reply.code, Code::EMPTY),
                _ => {
                    assert_eq!(reply.code, Code::CHANGED);
                    assert_eq!(&reply.payload[..reply.payload_len], b"AAAAAAAAAAAAAAAAREST");
                }
            }
            assert_eq!(CALLS.load(Ordering::SeqCst), usize::from(phase == 3));
        }
    }
}

#[test]
fn qblock2_full_body_preference_accepts_an_untagged_small_response() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let q = BlockValue::from_size(0, true, 16).unwrap().encode();
    let (wire, n) = encode_wide(Code::GET, &["temp"], &[Opt::q_block2(&q)], 0x1200);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["temp"], get(get_temp))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    assert_eq!(app.transport().send_n, 1);
    let reply = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(reply.code(), Code::CONTENT);
    assert_eq!(reply.payload(), b"21.5");
    assert_eq!(reply.message_id(), MessageId::new(0x1200));
    assert!(reply.q_block2().next().is_none());
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn qblock2_full_body_preference_preserves_separate_delivery() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let q = BlockValue::from_size(0, true, 16).unwrap().encode();
    let (wire, n) = encode_wide(Code::GET, &["temp"], &[Opt::q_block2(&q)], 0x1200);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["temp"], get(get_separate))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    let io = app.transport();
    assert_eq!(io.send_n, 2);
    let ack = decode(&io.sends[0][..io.send_lens[0]]).unwrap();
    assert!(ack.is_empty_ack());
    assert_eq!(ack.message_id(), MessageId::new(0x1200));
    let reply = decode(&io.sends[1][..io.send_lens[1]]).unwrap();
    assert_eq!(reply.ty(), Type::Confirmable);
    assert_ne!(reply.message_id(), ack.message_id());
    assert_eq!(reply.token(), Token::new(&[0xa1]).unwrap());
    assert_eq!(reply.payload(), b"separate-payload");
    assert!(reply.q_block2().next().is_none());
}

#[test]
fn qblock2_full_body_preference_requires_block_support_before_dispatch() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let q = BlockValue::from_size(0, true, 16).unwrap().encode();
    let (wire, n) = encode_wide(Code::POST, &["upload"], &[Opt::q_block2(&q)], 0x1200);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(
            &["upload"],
            post(|_| panic!("unsupported Q option reached the handler")),
        )
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    let io = app.transport();
    assert_eq!(io.send_n, 1);
    let reply = decode(&io.sends[0][..io.send_lens[0]]).unwrap();
    assert_eq!(reply.code(), Code::BAD_OPTION);

    let mut non = [0u8; WIRE];
    let options = [Opt::uri_path("upload"), Opt::q_block2(&q)];
    let msg = Message::new(Type::NonConfirmable, Code::POST, MessageId::new(0x1201))
        .with_options(&options);
    let n = encode(&msg, &mut non).unwrap();
    app.transport_mut().inbox = Some((peer, non, n));
    app.poll(1).unwrap();
    assert_eq!(
        app.transport().send_n,
        1,
        "unsupported NON is silently ignored"
    );
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[test]
fn qblock2_full_body_preference_on_upload_keeps_the_final_ack() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn accept(req: Request<'_>) -> Response<'static> {
        assert_eq!(req.body().unwrap(), b"AAAAAAAAAAAAAAAAREST");
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::created()
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["upload"], post(accept))
        .allow_unprotected()
        .bind(Loopback {
            inbox: None,
            last_send: None,
        })
        .unwrap();
    let q2 = BlockValue::from_size(0, true, 16).unwrap().encode();
    let size = encode_uint(20);
    for (step, num) in [0u32, 1, 1].into_iter().enumerate() {
        let q1 = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
        let opts = [
            Opt::uri_path("upload"),
            Opt::q_block1(&q1),
            Opt::q_block2(&q2),
            Opt::size1(&size),
            Opt::request_tag(b"upload-1"),
        ];
        let mid = MessageId::new(0x1300 + num as u16);
        let token = Token::new(&[0xa1 + num as u8]).unwrap();
        let msg = Message::new(Type::Confirmable, Code::POST, mid)
            .with_token(token)
            .with_options(&opts)
            .with_payload(if num == 0 {
                b"AAAAAAAAAAAAAAAA"
            } else {
                b"REST"
            });
        let mut wire = [0u8; 256];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll(step as u64).unwrap();
        let (_, bytes, n) = app.transport().last_send.unwrap();
        let reply = decode(&bytes[..n]).unwrap();
        assert_eq!(reply.ty(), Type::Acknowledgement);
        assert_eq!(reply.message_id(), mid);
        assert_eq!(
            reply.code(),
            if num == 0 { Code::EMPTY } else { Code::CREATED }
        );
        if num != 0 {
            assert_eq!(reply.token(), token);
        }
        assert!(reply.payload().is_empty());
        assert!(reply.q_block2().next().is_none());
        assert_eq!(CALLS.load(Ordering::SeqCst), usize::from(num != 0));
    }
}

#[test]
fn qblock2_transfer_without_etag_is_refused_before_sending_or_retaining_body() {
    use crate::error::BlockTransferError;
    use crate::storage::SlotId;
    fn no_tag(_: Request<'_>) -> Response<'static> {
        Response::content(&LARGE)
    }
    fn small_no_tag(_: Request<'_>) -> Response<'static> {
        Response::content(b"small")
    }
    fn one_over(_: Request<'_>) -> Response<'static> {
        Response::content(b"0123456789abcdefg")
    }
    for (handler, whole, size) in [
        (no_tag as fn(Request<'_>) -> Response<'static>, false, 1024),
        (small_no_tag, false, 1024),
        (no_tag, true, 1024),
        (one_over, true, 16),
    ] {
        let peer = Endpoint::v4([192, 0, 2, 1], 5683);
        let q = BlockValue::from_size(0, whole, size).unwrap().encode();
        let (wire, n) = encode_wide(Code::GET, &["large"], &[Opt::q_block2(&q)], 0x1200);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(&["large"], get(handler))
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        assert_eq!(
            app.poll(0),
            Err(Error::Block(BlockTransferError::MissingIdentity))
        );
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine.tx_occupied(), 0);
        for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
            assert!(
                app.engine
                    .tx_body_transfer(SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn qblock2_continuation_refuses_changed_identity_or_body_then_recovers() {
    use crate::error::BlockTransferError;
    use core::sync::atomic::{AtomicUsize, Ordering};
    static MODE: AtomicUsize = AtomicUsize::new(0);
    static BODY: [u8; 168] = [b'A'; 168];
    static OTHER: [u8; 168] = [b'B'; 168];
    fn handler(_: Request<'_>) -> Response<'static> {
        match MODE.load(Ordering::SeqCst) {
            0 => Response::content(&BODY).etag(b"changed"),
            1 => Response::content(&OTHER).etag(b"body"),
            _ => Response::content(&BODY).etag(b"body"),
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(&["large"], get(handler))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let key = BlockKey::new(Token::new(&[0xA1]).unwrap(), peer)
        .with_identity(crate::storage::BodyTag::new(b"body").unwrap());
    let id = app.engine.start_q_block2(key, &BODY, 0).unwrap();
    for _ in 0..crate::storage::BlockTransfer::MAX_PAYLOADS {
        app.engine.next_q_block2(id).unwrap();
    }
    let before = app.engine.tx_body_transfer(id).unwrap();
    for mode in 0..3 {
        MODE.store(mode, Ordering::SeqCst);
        let q = BlockValue::from_size(10, true, 16).unwrap().encode();
        let (wire, n) = encode_wide(
            Code::GET,
            &["large"],
            &[Opt::q_block2(&q)],
            0x1300 + mode as u16,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        if mode < 2 {
            assert_eq!(
                app.poll(mode as u64),
                Err(Error::Block(BlockTransferError::IdentityMismatch))
            );
            assert_eq!(app.engine.tx_body_transfer(id), Some(before));
            assert_eq!(app.engine.tx_body_payload(id), Some(BODY.as_slice()));
            assert_eq!(app.transport().send_n, 0);
        } else {
            app.poll(2).unwrap();
            consume_q_empty_ack(&mut app, MessageId::new(0x1302));
            assert_eq!(app.transport().send_n, 1);
            let reply = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
            assert_eq!(reply.etag().next(), Some(&b"body"[..]));
            assert_eq!(reply.payload(), &BODY[160..]);
            assert_eq!(reply.size2(), Some(Ok(168)));
            assert!(app.engine.tx_body_transfer(id).is_none());
        }
    }
}

#[test]
fn static_body_matching_checks_length_and_distinct_storage_bytes() {
    use super::retained_body_matches;
    use crate::storage::BodySlots;
    static BODY: [u8; 64] = [b'A'; 64];
    static OTHER: [u8; 32] = [b'B'; 32];
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let key = BlockKey::new(
        Token::new(b"same").unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .with_identity(crate::storage::BodyTag::new(b"v1").unwrap());
    let first = &BODY[..32];
    let equal = &BODY[32..];
    assert_ne!(first.as_ptr(), equal.as_ptr());
    let id = app.engine.start_static_q_block2(key, first, 0).unwrap();
    assert!(core::ptr::eq(
        app.engine.tx_body_payload(id).unwrap(),
        first
    ));
    assert!(retained_body_matches(&mut app.engine, id, first));
    assert!(!retained_body_matches(&mut app.engine, id, &first[..16]));
    assert!(retained_body_matches(&mut app.engine, id, equal));
    assert!(!retained_body_matches(&mut app.engine, id, &OTHER));

    // Advanced mutation must break the address shortcut and preserve exact
    // comparison even when a caller restores an earlier transfer descriptor.
    let before = app.engine.tx_body_transfer(id).unwrap();
    {
        let mut access = app.engine.storage_mut().access_tx_body_mut(id).unwrap();
        access.bytes_mut()[0] = b'B';
    }
    app.engine
        .storage_mut()
        .set_tx_body_transfer(id, before)
        .unwrap();
    assert!(!retained_body_matches(&mut app.engine, id, first));
    assert_eq!(app.engine.tx_body_payload(id).unwrap()[0], b'B');
    app.engine.release_tx_body(id).unwrap();
}

#[test]
fn response_option_bounds_are_typed_sticky_and_preserve_exact_values() {
    use crate::ResponseError;
    static LONG: [u8; 256] = [b'x'; 256];
    let long = core::str::from_utf8(&LONG).unwrap();
    for n in [0, 9] {
        assert_eq!(
            Response::<crate::message::Token>::content(b"ok")
                .etag(&[1; 9][..n])
                .validate(),
            Err(ResponseError::EtagLength)
        );
    }
    for n in [1, 8] {
        let response = Response::<crate::message::Token>::content(b"ok").etag(&[1; 8][..n]);
        assert_eq!(response.validate(), Ok(()));
        assert_eq!(response.etag_bytes(), Some(&[1; 8][..n]));
    }
    let invalid = Response::<crate::message::Token>::content(b"ok")
        .etag(&[1; 9])
        .etag(b"good")
        .location_path(".");
    assert_eq!(invalid.validate(), Err(ResponseError::EtagLength));
    for segment in [".", ".."] {
        assert_eq!(
            Response::<crate::message::Token>::created()
                .location_path(segment)
                .validate(),
            Err(ResponseError::LocationDotSegment)
        );
    }
    assert_eq!(
        Response::<crate::message::Token>::created()
            .location_path(long)
            .validate(),
        Err(ResponseError::LocationPathBounds)
    );
    assert_eq!(
        Response::<crate::message::Token>::created()
            .location_query(long)
            .validate(),
        Err(ResponseError::LocationQueryBounds)
    );
    let mut response = Response::<crate::message::Token>::created()
        .location_path(&long[..255])
        .location_query(&long[..255]);
    for _ in 1..super::LOCATION_MAX {
        response = response.location_path("").location_query("");
    }
    assert_eq!(response.validate(), Ok(()));
    assert_eq!(response.location_paths().len(), 8);
    assert_eq!(response.location_queries().len(), 8);
    assert_eq!(response.location_paths()[1..], [""; 7]);
    assert_eq!(response.location_queries()[1..], [""; 7]);
    assert_eq!(
        response.location_path("").validate(),
        Err(ResponseError::LocationPathBounds)
    );
    assert_eq!(
        response.location_query("").validate(),
        Err(ResponseError::LocationQueryBounds)
    );
}

#[test]
fn location_wire_preserves_empty_segments_and_maximum_counts_and_lengths() {
    static LONG: [u8; 255] = [b'x'; 255];
    fn handler(_: Request<'_>) -> Response<'static> {
        let long = core::str::from_utf8(&LONG).unwrap();
        let mut response = Response::created()
            .etag(b"12345678")
            .location_path(long)
            .location_query(long);
        for _ in 1..super::LOCATION_MAX {
            response = response.location_path("").location_query("");
        }
        response
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::GET, &["test"], &[], 0x1400);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["test"], get(handler))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    let reply = last_wide(&app);
    assert_eq!(reply.etag().next(), Some(&b"12345678"[..]));
    for (i, value) in reply.location_path().enumerate() {
        assert_eq!(
            value.unwrap().as_bytes(),
            if i == 0 { &LONG[..] } else { &[] }
        );
    }
    for (i, value) in reply.location_query().enumerate() {
        assert_eq!(
            value.unwrap().as_bytes(),
            if i == 0 { &LONG[..] } else { &[] }
        );
    }
    assert_eq!(reply.location_path().count(), 8);
    assert_eq!(reply.location_query().count(), 8);
}

#[test]
fn truncated_handler_response_refuses_wire_and_observe_then_recovers() {
    use crate::ResponseError;

    fn handler(request: Request<'_>) -> Response<'static> {
        let response = Response::content_copy(request.payload()).observe(0);
        if request.payload().first() == Some(&b's') {
            response.separate()
        } else {
            response
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xA1]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("test", get(handler))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for mid in 0..12 {
        let payload = [if mid % 2 == 0 { b's' } else { b'p' }; INLINE_PAYLOAD + 1];
        let options = [Opt::observe_register(), Opt::uri_path("test")];
        let request = Message::new(Type::Confirmable, Code::GET, MessageId::new(0x1800 + mid))
            .with_token(token)
            .with_options(&options)
            .with_payload(&payload);
        let mut wire = [0; WIRE];
        let n = encode(&request, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        assert_eq!(
            app.poll(u64::from(mid)),
            Err(Error::Response(ResponseError::PayloadTruncated))
        );
        assert_eq!(app.transport().send_n, 0);
        assert!(!observe_live(&app, peer, token));
    }
    let payload = [b'z'; INLINE_PAYLOAD];
    let options = [Opt::observe_register(), Opt::uri_path("test")];
    let request = Message::new(Type::Confirmable, Code::GET, MessageId::new(0x1900))
        .with_token(token)
        .with_options(&options)
        .with_payload(&payload);
    let mut wire = [0; WIRE];
    let n = encode(&request, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(12).unwrap();
    assert!(observe_live(&app, peer, token));
    assert_eq!(app.transport().send_n, 1);
    let io = app.transport();
    assert_eq!(
        decode(&io.sends[0][..io.send_lens[0]]).unwrap().payload(),
        payload
    );
    assert_eq!(
        app.notify(
            13,
            &["test"],
            Response::content_copy(&[0; INLINE_PAYLOAD + 1])
        ),
        Err(Error::Response(ResponseError::PayloadTruncated))
    );
    assert_eq!(app.transport().send_n, 1);
}

#[test]
fn invalid_response_refuses_separate_ack_and_observe_then_recovers() {
    use crate::ResponseError;
    use core::sync::atomic::{AtomicBool, Ordering};
    static VALID: AtomicBool = AtomicBool::new(false);
    fn handler(_: Request<'_>) -> Response<'static> {
        if VALID.load(Ordering::SeqCst) {
            Response::content(b"ok").etag(b"good").observe(0)
        } else {
            Response::content(b"bad").etag(b"too-long-tag").separate()
        }
    }
    VALID.store(false, Ordering::SeqCst);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xA1]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["test"], get(handler))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    // Repeat beyond RX/TX capacity: refusal must release every request.
    for mid in 0..12 {
        let (wire, n) = encode_wide(
            Code::GET,
            &["test"],
            &[Opt::observe_register()],
            0x1500 + mid,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        assert_eq!(
            app.poll(u64::from(mid)),
            Err(Error::Response(ResponseError::EtagLength))
        );
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine.tx_occupied(), 0);
        assert!(!observe_live(&app, peer, token));
    }
    VALID.store(true, Ordering::SeqCst);
    let (wire, n) = encode_wide(Code::GET, &["test"], &[Opt::observe_register()], 0x1600);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(12).unwrap();
    assert!(observe_live(&app, peer, token));
    let id = app
        .engine
        .lookup_observe(ObserveKey::new(token, peer))
        .unwrap();
    let before = app.engine.observe_interest(id).unwrap();
    assert_eq!(
        app.notify(13, &["test"], Response::content(b"bad").location_path("..")),
        Err(Error::Response(ResponseError::LocationDotSegment))
    );
    assert_eq!(app.engine.observe_interest(id), Some(before));
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(
        app.notify(14, &["test"], Response::content(b"good").etag(b"new")),
        Ok(1)
    );
}

#[test]
fn invalid_handler_response_releases_assembled_upload_body() {
    use crate::ResponseError;
    use crate::storage::SlotId;
    fn handler(req: Request<'_>) -> Response<'static> {
        assert_eq!(req.body(), Some(&b"body"[..]));
        Response::changed().location_query(core::str::from_utf8(&LONG).unwrap())
    }
    static LONG: [u8; 256] = [b'x'; 256];
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(handler))
        .allow_unprotected()
        .bind(Loopback {
            inbox: None,
            last_send: None,
        })
        .unwrap();
    for mid in 0..12 {
        let (wire, n) = encode_req_block1(Code::PUT, LED_PATH, b"body", 0, false, 16, 0x1700 + mid);
        app.transport_mut().inbox = Some((peer, wire, n));
        assert_eq!(
            app.poll(u64::from(mid)),
            Err(Error::Response(ResponseError::LocationQueryBounds))
        );
        assert!(app.transport().last_send.is_none());
        for index in 0..app.engine.capacities().rx_body_slots.unwrap() {
            assert!(
                app.engine
                    .rx_body_transfer(SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn client_snapshot_retains_location_max_age_echo_and_unknown_options() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.post("create").to(peer).send(0).unwrap();
    let mid = decode(&app.transport().sends[0][..app.transport().send_lens[0]])
        .unwrap()
        .message_id();
    let max_age = encode_uint(0);
    let options = [
        Opt::etag(b"version"),
        Opt::location_path(""),
        Opt::location_path("a/b"),
        Opt::location_path(""),
        Opt::max_age(&max_age),
        Opt::location_query(""),
        Opt::location_query("x=é&y"),
        Opt::echo(b"challenge"),
        Opt::new(OptionNumber::new(2048), b"opaque"),
    ];
    let msg = Message::new(Type::Acknowledgement, Code::CREATED, mid)
        .with_token(call.token())
        .with_options(&options)
        .with_payload(b"created");
    let mut wire = [0; WIRE];
    let n = encode(&msg, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let response = app.take_response(call).unwrap().unwrap();
    assert_eq!(response.location_paths(), &["", "a/b", ""]);
    assert_eq!(response.location_queries(), &["", "x=é&y"]);
    assert_eq!(response.max_age_secs(), Some(0));
    assert_eq!(
        response.echo_option(),
        Some(EchoOpt::new(b"challenge").unwrap())
    );
    assert_eq!(response.etag_bytes(), Some(&b"version"[..]));
    assert_eq!(response.payload(), b"created");
    assert!(response.received_options().eq(options));
    assert_eq!(response.validate(), Ok(()));
}

#[test]
fn client_rejects_reserved_location_extensions_without_delivering_a_reply() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let locations: [&[Opt<'_>]; 4] = [
        &[],
        &[Opt::location_path("created")],
        &[Opt::location_query("view=full")],
        &[
            Opt::location_path("created"),
            Opt::location_query("view=full"),
        ],
    ];
    for ty in [
        Type::Acknowledgement,
        Type::Confirmable,
        Type::NonConfirmable,
    ] {
        for reserved in [128, 132, 136, 140] {
            for location in locations {
                let mut app = App::profile::<profiles::Constrained>()
                    .deterministic_for_tests()
                    .block_wise::<false>()
                    .allow_unprotected()
                    .bind(Loopback::default())
                    .unwrap();
                let call = app.post("new").to(peer).send(0).unwrap();
                let (_, sent, len) = app.transport_mut().last_send.take().unwrap();
                let request = decode(&sent[..len]).unwrap();
                let mut wire = [0; 256];
                let mid = if ty == Type::Acknowledgement {
                    request.message_id()
                } else {
                    let ack = crate::message::empty_ack(request.message_id());
                    let len = encode(&ack, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, len));
                    app.poll(1).unwrap();
                    MessageId::new(request.message_id().get().wrapping_add(1))
                };
                let mut options = OptionsBuilder::<3>::new();
                for option in location {
                    options.push(*option).unwrap();
                }
                options
                    .push(Opt::new(OptionNumber::new(reserved), &[]))
                    .unwrap();
                let reply = Message::new(ty, Code::CREATED, mid)
                    .with_token(call.token())
                    .with_options(options.as_slice())
                    .with_payload(b"first");
                let len = encode(&reply, &mut wire).unwrap();
                app.transport_mut().inbox = Some((peer, wire, len));
                app.poll(2).unwrap();

                if location.is_empty() {
                    assert_eq!(
                        app.take_response(call).unwrap().unwrap().payload(),
                        b"first"
                    );
                    continue;
                }
                assert!(
                    app.take_response(call).is_none(),
                    "{ty:?} option {reserved}"
                );
                match ty {
                    Type::Confirmable => {
                        let (dest, bytes, len) = app.transport_mut().last_send.take().unwrap();
                        assert_eq!(dest, peer);
                        assert_eq!(len, 4);
                        let reset = decode(&bytes[..len]).unwrap();
                        assert_eq!(reset.ty(), Type::Reset);
                        assert_eq!(reset.code(), Code::EMPTY);
                        assert_eq!(reset.message_id(), mid);
                    }
                    _ => assert!(app.transport().last_send.is_none()),
                }
                assert_eq!(app.engine_mut().tx_occupied(), 0);

                let valid = Message::new(
                    Type::Confirmable,
                    Code::CREATED,
                    MessageId::new(mid.get().wrapping_add(1)),
                )
                .with_token(call.token())
                .with_options(location)
                .with_payload(b"valid");
                let len = encode(&valid, &mut wire).unwrap();
                app.transport_mut().inbox = Some((peer, wire, len));
                app.poll(3).unwrap();
                assert_eq!(
                    app.take_response(call).unwrap().unwrap().payload(),
                    b"valid"
                );
                assert_eq!(app.engine_mut().rx_occupied(), 0);
                assert_eq!(app.engine_mut().tx_occupied(), 0);
            }
        }
    }
}

#[test]
fn client_metadata_byte_count_and_location_bounds_refuse_without_partial_reply() {
    for mode in 0..8 {
        let peer = Endpoint::v4([192, 0, 2, 2], 5683);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let call = app.get("value").to(peer).send(0).unwrap();
        let request = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        let mut options = OptionsBuilder::<25>::new();
        let bytes = [0x5a; 512];
        match mode {
            0 | 1 => {
                // Exact retained header bound, followed by one byte over it.
                // Header + actual Token + option delta/length extension bytes.
                let overhead = 4 + call.token().len() + 5;
                let len = super::RESPONSE_OPTION_BYTES - overhead + mode;
                options
                    .push(Opt::new(OptionNumber::new(2048), &bytes[..len]))
                    .unwrap();
            }
            2 | 3 => {
                for index in 0..(super::RESPONSE_OPTION_COUNT + mode - 2) {
                    options
                        .push(Opt::new(OptionNumber::new(2048 + 2 * index as u16), &[]))
                        .unwrap();
                }
            }
            _ => {
                for _ in 0..(super::LOCATION_MAX + mode % 2) {
                    options
                        .push(if mode < 6 {
                            Opt::location_path("")
                        } else {
                            Opt::location_query("")
                        })
                        .unwrap();
                }
            }
        }
        let msg = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
            .with_token(call.token())
            .with_options(options.as_slice());
        let mut wire = [0; WIRE];
        let n = encode(&msg, &mut wire).unwrap();
        if mode <= 1 {
            assert_eq!(n, super::RESPONSE_OPTION_BYTES + mode);
        }
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(1).unwrap();
        let result = app.take_response(call).unwrap();
        if mode % 2 == 0 {
            let response = result.unwrap();
            assert!(
                response
                    .received_options()
                    .eq(options.as_slice().iter().copied())
            );
        } else {
            assert_eq!(
                result.unwrap_err(),
                crate::CallFailure::ResponseMetadataBounds
            );
        }
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        assert!(app.get("next").to(peer).send(2).is_ok());
    }
}

#[test]
fn legacy_collection_requires_the_completed_body_and_recovers_after_release() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (index, bytes) in [b"first".as_slice(), b"missing", b"reused"]
        .into_iter()
        .enumerate()
    {
        let now = index as u64 * 2;
        let call = app.get("value").non().to(peer).send(now).unwrap();
        let block = BlockValue::from_size(0, false, 16).unwrap().encode();
        let options = [Opt::block2(&block)];
        let message = Message::new(
            Type::NonConfirmable,
            Code::CONTENT,
            MessageId::new(60 + index as u16),
        )
        .with_token(call.token())
        .with_options(&options)
        .with_payload(bytes);
        let mut wire = [0; WIRE];
        let len = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(now + 1).unwrap();
        if index == 1 {
            let engine = app.engine_mut();
            let body = engine
                .lookup_rx_body(BlockKey::new(call.token(), peer))
                .unwrap();
            engine.release_rx_body(body).unwrap();
            assert_eq!(
                app.take_response(call).unwrap().unwrap_err(),
                crate::CallFailure::BlockTransfer(crate::error::BlockTransferError::Slot(
                    crate::storage::SlotError::NotOccupied
                ))
            );
        } else {
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(bytes)
            );
        }
        assert!(app.take_response(call).is_none());
    }
}

#[test]
fn later_block_metadata_refusal_releases_the_assembly_for_reuse() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (start, oversize) in [(0u64, true), (10, false)] {
        let call = app.get("value").to(peer).send(start).unwrap();
        for num in 0..2 {
            let last = app.transport().send_n - 1;
            let mid = decode(&app.transport().sends[last][..app.transport().send_lens[last]])
                .unwrap()
                .message_id();
            let block = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
            let mut options = OptionsBuilder::<{ super::LOCATION_MAX + 2 }>::new();
            if oversize && num == 1 {
                for _ in 0..=super::LOCATION_MAX {
                    options.push(Opt::location_path("x")).unwrap();
                }
            }
            options.push(Opt::block2(&block)).unwrap();
            let message = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
                .with_token(call.token())
                .with_options(options.as_slice())
                .with_payload(if num == 0 { b"abcdefghijklmnop" } else { b"q" });
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(start + u64::from(num) + 1).unwrap();
            if num == 0 {
                assert!(app.take_response(call).is_none());
            }
        }
        let result = app.take_response(call).unwrap();
        if oversize {
            assert_eq!(
                result.unwrap_err(),
                crate::CallFailure::ResponseMetadataBounds
            );
        } else {
            assert_eq!(result.unwrap().body(), Some(&b"abcdefghijklmnopq"[..]));
        }
        use crate::storage::Storage;
        assert!(app.engine_mut().storage_mut().rx_body().unwrap().is_empty());
    }
}

#[test]
fn block2_retains_first_fragment_metadata_and_never_exposes_partial_reply() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("value").to(peer).observe().send(0).unwrap();
    for num in 0..2 {
        let index = app.transport().send_n - 1;
        let request =
            decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
        assert_eq!(request.token() == call.token(), num == 0);
        let mid = request.message_id();
        let block = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
        let mut options = OptionsBuilder::<8>::new();
        options.push(Opt::etag(b"body")).unwrap();
        if num == 0 {
            options.push(Opt::observe_register()).unwrap();
            options.push(Opt::location_path("first")).unwrap();
            options
                .push(Opt::new(OptionNumber::CONTENT_FORMAT, &[0]))
                .unwrap();
            options.push(Opt::new(OptionNumber::MAX_AGE, &[5])).unwrap();
        }
        options.push(Opt::block2(&block)).unwrap();
        let msg = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
            .with_token(request.token())
            .with_options(options.as_slice())
            .with_payload(if num == 0 {
                b"abcdefghijklmnop"
            } else {
                b"qrstuvwx"
            });
        let mut wire = [0; WIRE];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(num) + 1).unwrap();
        if num == 0 {
            assert!(app.take_response(call).is_none());
        }
    }
    let response = app.take_response(call).unwrap().unwrap();
    assert_eq!(response.body(), Some(&b"abcdefghijklmnopqrstuvwx"[..]));
    assert_eq!(response.location_paths(), &["first"]);
    assert_eq!(response.max_age_secs(), Some(5));
    assert_eq!(response.received_at_ms(), Some(1));
    assert_eq!(response.observe_seq(), Some(0));
    assert_eq!(response.format(), Some(ContentFormat::TEXT_PLAIN));
    assert!(
        app.engine
            .lookup_observe(ObserveKey::new_client(call.token(), peer))
            .is_some()
    );
    assert!(app.cancel(call));
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::Cancelled
    );
}

#[test]
fn four_untaken_response_metadata_snapshots_remain_distinct_and_bounded() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let names = ["one", "two", "three", "four"];
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let mut calls = [None; 4];
    for (index, name) in names.iter().enumerate() {
        let call = app.get("value").to(peer).non().send(0).unwrap();
        calls[index] = Some(call);
        let options = [Opt::location_path(name)];
        let msg = Message::new(
            Type::NonConfirmable,
            Code::CONTENT,
            MessageId::new(100 + index as u16),
        )
        .with_token(call.token())
        .with_options(&options);
        let mut wire = [0; WIRE];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(1).unwrap();
    }
    assert_eq!(app.get("overflow").to(peer).send(2), Err(Error::Saturated));
    for index in [2, 0, 3, 1] {
        let response = app.take_response(calls[index].unwrap()).unwrap().unwrap();
        assert_eq!(response.location_paths(), &[names[index]]);
        assert_eq!(response.received_options().count(), 1);
    }
    app.transport_mut().send_n = 0;
    assert!(app.get("next").to(peer).send(3).is_ok());
}

#[test]
fn block2_metadata_overflow_reclaims_partial_body_and_call() {
    use crate::storage::SlotId;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("value").to(peer).send(0).unwrap();
    for num in 0..2 {
        let index = app.transport().send_n - 1;
        let mid = decode(&app.transport().sends[index][..app.transport().send_lens[index]])
            .unwrap()
            .message_id();
        let block = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
        let mut options = OptionsBuilder::<3>::new();
        options.push(Opt::etag(b"body")).unwrap();
        options.push(Opt::block2(&block)).unwrap();
        let huge = [1; 600];
        if num == 1 {
            options
                .push(Opt::new(OptionNumber::new(2048), &huge))
                .unwrap();
        }
        let msg = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
            .with_token(call.token())
            .with_options(options.as_slice())
            .with_payload(if num == 0 {
                b"abcdefghijklmnop"
            } else {
                b"qrstuvwx"
            });
        let mut wire = [0; WIRE];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(num) + 1).unwrap();
        if num == 0 {
            assert!(app.take_response(call).is_none());
        }
    }
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::ResponseMetadataBounds
    );
    for index in 0..app.engine.capacities().rx_body_slots.unwrap() {
        assert!(
            app.engine
                .rx_body_transfer(SlotId::from_index(index))
                .is_none()
        );
    }
    assert_eq!(app.engine.tx_occupied(), 0);
    assert!(app.get("next").to(peer).send(3).is_ok());
}

#[test]
fn malformed_elective_response_values_remain_raw_without_creating_observe() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("value").to(peer).observe().send(0).unwrap();
    let mid = decode(&app.transport().sends[0][..app.transport().send_lens[0]])
        .unwrap()
        .message_id();
    let options = [
        Opt::etag(&[]),
        Opt::new(OptionNumber::OBSERVE, &[1; 4]),
        Opt::new(OptionNumber::LOCATION_PATH, &[0xff]),
        Opt::location_path(".."),
        Opt::new(OptionNumber::CONTENT_FORMAT, &[1; 3]),
        Opt::new(OptionNumber::MAX_AGE, &[1; 5]),
        Opt::echo(&[]),
    ];
    let msg = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
        .with_token(call.token())
        .with_options(&options)
        .with_payload(b"ok");
    let mut wire = [0; WIRE];
    let n = encode(&msg, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let response = app.take_response(call).unwrap().unwrap();
    assert_eq!(response.etag_bytes(), None);
    assert_eq!(response.format(), None);
    assert_eq!(response.observe_seq(), None);
    assert_eq!(response.max_age_secs(), None);
    assert_eq!(response.echo_option(), None);
    assert!(response.location_paths().is_empty());
    assert!(response.received_options().eq(options));
    assert!(!observe_live(&app, peer, call.token()));
}

#[test]
fn explicit_echo_retry_uses_received_challenge_and_preserves_request() {
    fn handler(req: Request<'_>) -> Response<'static> {
        assert_eq!(req.payload(), b"set-value");
        assert_eq!(req.uri_query().next(), Some(Ok("version=1")));
        if req.echo() == Some(&b"opaque-challenge"[..]) {
            Response::changed()
        } else {
            Response::new(Code::UNAUTHORIZED).echo(EchoOpt::new(b"opaque-challenge").unwrap())
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("value", put(handler))
        .allow_unprotected()
        .bind(Pipe::default())
        .unwrap();
    let first = app
        .put("value")
        .to(peer)
        .query("version=1")
        .payload(b"set-value")
        .send(0)
        .unwrap();
    app.poll(0).unwrap();
    app.poll(1).unwrap();
    let challenge = {
        let response = app.take_response(first).unwrap().unwrap();
        assert_eq!(response.code(), Code::UNAUTHORIZED);
        assert_eq!(response.peer(), Some(peer));
        response.echo_option().unwrap()
    };
    assert_eq!(app.transport().len, 0, "retry is explicit");
    let retry = app
        .put("value")
        .to(peer)
        .query("version=1")
        .payload(b"set-value")
        .echo(challenge)
        .send(2)
        .unwrap();
    assert_ne!(retry.token(), first.token());
    app.poll(2).unwrap();
    app.poll(3).unwrap();
    assert_eq!(
        app.take_response(retry).unwrap().unwrap().code(),
        Code::CHANGED
    );
}

#[test]
fn client_no_response_preserves_bitmap_and_never_reports_silence_as_success() {
    use crate::message::NoResponse;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for non in [false, true] {
        for (mask, found, expected) in [
            (0, true, Some(Code::CHANGED)),
            (2, true, None),
            (2, false, Some(Code::NOT_FOUND)),
            (26, false, None),
        ] {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .route("value", put(|_: Request<'_>| Response::changed()))
                .allow_unprotected()
                .bind(Pipe::default())
                .unwrap();
            let mut request = app
                .put(if found { "value" } else { "missing" })
                .to(peer)
                .payload(b"update")
                .no_response(NoResponse::new(mask))
                .deadline(20);
            if non {
                request = request.non();
            }
            let call = request.send(0).unwrap();
            let (_, wire, n) = app.transport().slots[app.transport().head].unwrap();
            let parsed = decode(&wire[..n]).unwrap();
            assert_eq!(parsed.no_response(), Some(Ok(NoResponse::new(mask))));
            if mask == 0 {
                assert_eq!(
                    parsed
                        .get_option(OptionNumber::NO_RESPONSE)
                        .unwrap()
                        .value(),
                    &[]
                );
            }
            app.poll(0).unwrap();
            app.poll(1).unwrap();
            if let Some(code) = expected {
                assert_eq!(app.take_response(call).unwrap().unwrap().code(), code);
            } else {
                assert!(app.take_response(call).is_none());
                app.poll(20).unwrap();
                assert_eq!(
                    app.take_response(call).unwrap().unwrap_err(),
                    crate::CallFailure::DeadlineExceeded
                );
            }
            assert_eq!(app.engine.tx_occupied(), 0);
        }
    }
}

#[test]
fn no_response_upload_refusal_preserves_capacity_for_zero_recovery() {
    use crate::message::NoResponse;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for qblock in [false, true] {
        let mut app = pipe_app();
        for mask in [2, 8, 16, 24, 26, 1, 128, 255] {
            if (qblock && mask & NoResponse::SUPPRESS_4 == 0)
                || (!qblock && mask & NoResponse::SUPPRESS_2 == 0)
            {
                continue;
            }
            let mut request = app
                .put("upload")
                .to(peer)
                .payload(&LARGE)
                .request_tag(crate::storage::BodyTag::new(b"zero").unwrap())
                .no_response(NoResponse::new(mask));
            if qblock {
                request = request.q_block1();
            }
            assert_eq!(request.send(0), Err(Error::NoResponseUploadUnsupported));
            assert_eq!(app.transport().len, 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            for index in 0..app.engine().capacities().tx_body_slots.unwrap() {
                assert!(
                    app.engine()
                        .tx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
        let mut request = app
            .put("upload")
            .to(peer)
            .payload(&LARGE)
            .request_tag(crate::storage::BodyTag::new(b"zero").unwrap())
            .no_response(NoResponse::DEFAULT);
        if qblock {
            request = request.q_block1();
        }
        let call = request.send(0).unwrap();
        assert_eq!(poll_until_response(&mut app, call).code, Code::CHANGED);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn no_response_unsupported_upload_and_observe_refuse_before_io() {
    use crate::message::NoResponse;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = pipe_app();
    assert_eq!(
        app.put("upload")
            .to(peer)
            .payload(&LARGE)
            .no_response(NoResponse::new(2))
            .send(0),
        Err(Error::NoResponseUploadUnsupported)
    );
    assert_eq!(
        app.put("upload")
            .to(peer)
            .payload(b"small")
            .q_block1()
            .non()
            .no_response(NoResponse::new(8))
            .send(0),
        Err(Error::NoResponseUploadUnsupported)
    );
    assert_eq!(
        app.get("value")
            .to(peer)
            .observe()
            .no_response(NoResponse::new(2))
            .send(0),
        Err(Error::NoResponseObserveUnsupported)
    );
    assert_eq!(app.transport().len, 0);
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(
        app.get("value")
            .to(peer)
            .deregister()
            .no_response(NoResponse::new(NoResponse::SUPPRESS_ALL))
            .send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(app.transport().len, 0);
}

#[test]
fn failed_upload_send_retires_partial_window_and_preserves_other_call() {
    use crate::storage::{BodyTag, SlotId};
    struct FaultIo {
        sends: usize,
        fail_at: usize,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, _: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            Ok(None)
        }
        fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            self.sends += 1;
            if self.sends == self.fail_at {
                if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("injected upload failure")
                }
            } else {
                Ok(bytes.len())
            }
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let other = Endpoint::v4([192, 0, 2, 3], 5683);
    for qblock in [false, true] {
        for confirmable in [false, true] {
            for short in [false, true] {
                for fail_at in 1..=if qblock && !confirmable { 3 } else { 1 } {
                    let mut app = App::profile::<profiles::Default>()
                        .deterministic_for_tests()
                        .block_wise::<true>()
                        .allow_unprotected()
                        .bind(FaultIo {
                            sends: 0,
                            fail_at: usize::MAX,
                            short,
                        })
                        .unwrap();
                    let other_call = app.get("other").to(other).send(0).unwrap();
                    for iteration in 0..12 {
                        app.transport_mut().sends = 0;
                        app.transport_mut().fail_at = fail_at;
                        let request = app.put("value").to(peer).payload(&[7; 3000]);
                        let request = if qblock {
                            request
                                .q_block1()
                                .request_tag(BodyTag::new(b"upload").unwrap())
                        } else {
                            request
                        };
                        let request = if confirmable { request } else { request.non() };
                        assert!(request.send(iteration).is_err());
                        assert_eq!(app.transport().sends, fail_at);
                        assert_eq!(
                            app.engine.tx_occupied(),
                            1,
                            "only the unrelated CON may remain"
                        );
                        for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
                            assert!(
                                app.engine
                                    .tx_body_transfer(SlotId::from_index(index))
                                    .is_none()
                            );
                        }
                        assert!(app.take_response(other_call).is_none());
                    }
                    app.transport_mut().fail_at = usize::MAX;
                    let call = app.get("value").to(peer).send(12).unwrap();
                    assert!(app.cancel(call));
                    assert!(app.cancel(other_call));
                    assert_eq!(app.engine.tx_occupied(), 0);
                }
            }
        }
    }
}

#[test]
fn client_observe_serial_order_wrap_and_time_boundary() {
    use crate::message::encode_uint;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let cases = [
        (10, 9, 1, false),
        (10, 10, 1, false),
        (10, 11, 1, true),
        (0xfffffe, 1, 1, true),
        (1, 0xfffffe, 1, false),
        (10, 0x80000a, 1, false),
        (0x80000a, 10, 1, false),
        (10, 9, 128_000, false),
        (10, 9, 128_001, true),
        (10, 10, 128_001, true),
    ];
    for (previous, next, time, accepted) in cases {
        for ty in [Type::Confirmable, Type::NonConfirmable] {
            for take_initial in [false, true] {
                let mut app = record_client();
                let call = app.get("value").observe().to(peer).non().send(0).unwrap();
                for (index, sequence, now, payload) in
                    [(0, previous, 0, b"old"), (1, next, time, b"new")]
                {
                    let seq = encode_uint(sequence);
                    let age = encode_uint(1000);
                    let opts = [Opt::observe(&seq), Opt::max_age(&age)];
                    let message = Message::new(ty, Code::CONTENT, MessageId::new(100 + index))
                        .with_token(call.token())
                        .with_options(&opts)
                        .with_payload(payload);
                    let mut wire = [0; 256];
                    let n = encode(&message, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.transport_mut().sent_n = 0;
                    app.poll(now).unwrap();
                    assert_eq!(app.transport().sent_n, usize::from(ty == Type::Confirmable));
                    if ty == Type::Confirmable {
                        let (_, bytes, n) = app.transport().sent[0].unwrap();
                        let ack = decode(&bytes[..n]).unwrap();
                        assert!(ack.is_empty());
                        assert_eq!(ack.ty(), Type::Acknowledgement);
                        assert_eq!(ack.message_id(), message.message_id());
                    }
                    if index == 0 && take_initial {
                        assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"old");
                    }
                }
                let response = app.take_response(call);
                if accepted {
                    let response = response.unwrap().unwrap();
                    assert_eq!(response.payload(), b"new");
                    assert_eq!(response.observe_seq(), Some(next));
                    assert_eq!(response.received_at_ms(), Some(time));
                } else if take_initial {
                    assert!(response.is_none());
                } else {
                    assert_eq!(response.unwrap().unwrap().payload(), b"old");
                }
                let interest = app
                    .engine
                    .lookup_observe(ObserveKey::new_client(call.token(), peer))
                    .unwrap();
                let lifetime = app
                    .engine
                    .observe_interest(interest)
                    .unwrap()
                    .lifetime()
                    .unwrap();
                assert_eq!(
                    lifetime.due_ms(),
                    1_000_000 + if accepted { time } else { 0 }
                );
                assert_eq!(app.engine.tx_occupied(), 0);
            }
        }
    }
}

#[test]
fn stale_observe_block_zero_cannot_replace_incomplete_representation() {
    use crate::message::encode_uint;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let call = app.get("value").observe().to(peer).non().send(0).unwrap();
    let mut continuation = None;
    for (step, sequence, number, tag, payload) in [
        (0, Some(10), 0, b"a", &b"abcdefghijklmnop"[..]),
        (1, Some(9), 0, b"b", &b"XXXXXXXXXXXXXXXX"[..]),
        (2, None, 1, b"a", &b"qrstuvwx"[..]),
    ] {
        let seq = sequence.map(encode_uint);
        let age = encode_uint(1000);
        let block = BlockValue::from_size(number, number == 0, 16)
            .unwrap()
            .encode();
        let mut opts = OptionsBuilder::<4>::new();
        opts.push(Opt::etag(tag)).unwrap();
        if let Some(seq) = &seq {
            opts.push(Opt::observe(seq)).unwrap();
        }
        opts.push(Opt::max_age(&age)).unwrap();
        opts.push(Opt::block2(&block)).unwrap();
        let message = Message::new(
            if step == 1 {
                Type::Confirmable
            } else {
                Type::NonConfirmable
            },
            Code::CONTENT,
            MessageId::new(100 + step),
        )
        .with_token(if number == 0 {
            call.token()
        } else {
            continuation.expect("follow-up GET")
        })
        .with_options(opts.as_slice())
        .with_payload(payload);
        let mut wire = [0; 256];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        let sends = app.transport().sent_n;
        app.poll(u64::from(step)).unwrap();
        if step == 0 {
            let (dest, bytes, len) = app.transport().sent[sends].expect("follow-up GET");
            let request = crate::message::decode(&bytes[..len]).unwrap();
            assert_eq!(dest, peer);
            assert_eq!(request.code(), Code::GET);
            assert_eq!(
                request.block2(),
                Some(Ok(BlockValue::from_size(1, false, 16).unwrap()))
            );
            assert!(request.observe().is_none());
            assert_ne!(request.token(), call.token(), "RFC 7959 section 3.4");
            continuation = Some(request.token());
        }
        if step < 2 {
            assert!(app.take_response(call).is_none());
        }
        if step == 1 {
            assert_eq!(
                app.transport().sent_n,
                sends + 1,
                "stale notification must not launch a replacement download"
            );
            let (_, bytes, len) = app.transport().sent[sends].unwrap();
            let ack = decode(&bytes[..len]).unwrap();
            assert!(ack.is_empty_ack());
            assert_eq!(ack.message_id(), message.message_id());
        }
    }
    let response = app.take_response(call).unwrap().unwrap();
    assert_eq!(response.body(), Some(&b"abcdefghijklmnopqrstuvwx"[..]));
    assert_eq!(response.observe_seq(), Some(10));
    assert_eq!(response.received_at_ms(), Some(0));
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn observe_block2_separate_exchange_retires_with_its_owner() {
    use crate::message::{empty_rst, encode_uint};
    use crate::storage::{ExchangeKey, Storage};
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for action in ["reset", "cancel", "newer"] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        let call = app.get("value").observe().to(peer).send(0).unwrap();
        let (_, request, n) = app.transport().sent[0].unwrap();
        let mid = decode(&request[..n]).unwrap().message_id();
        let first = BlockValue::from_size(0, true, 16).unwrap().encode();
        let options = [
            Opt::etag(b"a"),
            Opt::observe_register(),
            Opt::block2(&first),
        ];
        app.transport_mut().inject(
            peer,
            &Message::new(Type::Acknowledgement, Code::CONTENT, mid)
                .with_token(call.token())
                .with_options(&options)
                .with_payload(b"abcdefghijklmnop"),
        );
        app.poll(1).unwrap();
        let (_, bytes, n) = app.transport().sent[1].expect("continuation");
        let get = decode(&bytes[..n]).unwrap();
        let key = ExchangeKey::new(get.token(), peer);
        assert_ne!(get.token(), call.token());
        assert!(app.engine.lookup_exchange(key).is_some());
        assert!(app.take_response(call).is_none());
        match action {
            "reset" => {
                app.transport_mut()
                    .inject(peer, &empty_rst(get.message_id()));
                app.poll(2).unwrap();
                assert_eq!(
                    app.take_response(call).unwrap().unwrap_err(),
                    crate::CallFailure::Reset
                );
            }
            "cancel" => {
                assert!(app.cancel(call));
                assert_eq!(
                    app.take_response(call).unwrap().unwrap_err(),
                    crate::CallFailure::Cancelled
                );
            }
            _ => {
                let seq = encode_uint(1);
                let next = [Opt::observe(&seq)];
                app.transport_mut().inject(
                    peer,
                    &Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(100))
                        .with_token(call.token())
                        .with_options(&next)
                        .with_payload(b"new"),
                );
                app.poll(2).unwrap();
                let (_, bytes, n) = app.transport().sent[2].expect("notify ACK");
                assert!(decode(&bytes[..n]).unwrap().is_empty_ack());
                let response = app.take_response(call).expect("new observation").unwrap();
                assert_eq!(response.payload(), b"new");
                assert_eq!(response.observe_seq(), Some(1));
            }
        }
        assert!(app.engine.lookup_exchange(key).is_none());
        assert_eq!(app.engine.tx_occupied(), 0);
        assert!(app.engine_mut().storage_mut().rx_body().unwrap().is_empty());
        let last = BlockValue::from_size(1, false, 16).unwrap().encode();
        let options = [Opt::etag(b"a"), Opt::block2(&last)];
        app.transport_mut().inject(
            peer,
            &Message::new(Type::Acknowledgement, Code::CONTENT, get.message_id())
                .with_token(get.token())
                .with_options(&options)
                .with_payload(b"stale"),
        );
        app.poll(3).unwrap();
        assert!(app.take_response(call).is_none());
        assert!(app.engine_mut().storage_mut().rx_body().unwrap().is_empty());
    }
}

#[test]
fn newer_observe_block_zero_replaces_one_slot_assembly_without_mixing_versions() {
    use crate::storage::Storage;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for tags in [
        [None, None],
        [Some(b"a"), Some(b"a")],
        [Some(b"a"), Some(b"b")],
    ] {
        let mut app = App::profile::<profiles::Constrained>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        let call = app.get("value").observe().to(peer).non().send(0).unwrap();
        let first = BlockValue::from_size(0, true, 16).unwrap().encode();
        let mut tokens = [call.token(); 2];
        for (turn, tag) in tags.iter().enumerate() {
            let seq = encode_uint(1 + turn as u32);
            let mut opts = OptionsBuilder::<3>::new();
            if let Some(tag) = tag {
                opts.push(Opt::etag(*tag)).unwrap();
            }
            opts.push(Opt::observe(&seq)).unwrap();
            opts.push(Opt::block2(&first)).unwrap();
            let body = if turn == 0 {
                b"0123456789abcdef"
            } else {
                b"abcdefghijklmnop"
            };
            app.transport_mut().inject(
                peer,
                &Message::new(
                    Type::NonConfirmable,
                    Code::CONTENT,
                    MessageId::new(10 + turn as u16),
                )
                .with_token(call.token())
                .with_options(opts.as_slice())
                .with_payload(body),
            );
            app.poll(1 + turn as u64).unwrap();
            assert!(app.take_response(call).is_none());
            let (_, wire, n) = app.transport().sent[1 + turn].expect("each version needs a GET");
            let request = decode(&wire[..n]).unwrap();
            assert_eq!(request.code(), Code::GET);
            tokens[turn] = request.token();
            assert_ne!(tokens[turn], call.token());
        }
        assert_ne!(tokens[0], tokens[1]);
        let last = BlockValue::from_size(1, false, 16).unwrap().encode();
        for (turn, token) in tokens.iter().enumerate() {
            let mut opts = OptionsBuilder::<2>::new();
            if let Some(tag) = tags[turn] {
                opts.push(Opt::etag(tag)).unwrap();
            }
            opts.push(Opt::block2(&last)).unwrap();
            app.transport_mut().inject(
                peer,
                &Message::new(
                    Type::NonConfirmable,
                    Code::CONTENT,
                    MessageId::new(12 + turn as u16),
                )
                .with_token(*token)
                .with_options(opts.as_slice())
                .with_payload(if turn == 0 { b"old" } else { b"q" }),
            );
            app.poll(3 + turn as u64).unwrap();
            if turn == 0 {
                assert!(app.take_response(call).is_none());
            }
        }
        let response = app.take_response(call).unwrap().unwrap();
        assert_eq!(response.observe_seq(), Some(2));
        assert_eq!(response.body(), Some(&b"abcdefghijklmnopq"[..]));
        assert!(app.engine_mut().storage_mut().rx_body().unwrap().is_empty());
    }
}

#[test]
fn notification_mid_does_not_acknowledge_an_unrelated_request() {
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let observe = app.get("obs").observe().to(peer).non().send(0).unwrap();
    app.transport_mut().inject(
        peer,
        &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(33))
            .with_token(observe.token())
            .with_options(&[Opt::observe_register()])
            .with_payload(b"one"),
    );
    app.poll(1).unwrap();
    assert!(app.take_response(observe).unwrap().is_ok());
    let other = app.get("other").to(peer).send(2).unwrap();
    let (_, bytes, len) = app.transport().sent[1].unwrap();
    let request = decode(&bytes[..len]).unwrap();
    assert_eq!(request.token(), other.token());
    let mid = request.message_id();
    let pending = app.engine.lookup_pending_con(mid, peer).unwrap();
    let deadline = app
        .engine
        .pending_con(pending)
        .unwrap()
        .rto()
        .next_timeout_ms()
        .unwrap();
    let seq = encode_uint(1);
    app.transport_mut().inject(
        peer,
        &Message::new(Type::Confirmable, Code::CONTENT, mid)
            .with_token(observe.token())
            .with_options(&[Opt::observe(&seq)])
            .with_payload(b"two"),
    );
    app.poll(3).unwrap();
    assert_eq!(
        app.take_response(observe).unwrap().unwrap().payload(),
        b"two"
    );
    assert_eq!(app.engine.lookup_pending_con(mid, peer), Some(pending));
    app.poll(deadline).unwrap();
    let (_, retry, n) = app.transport().sent[3].expect("unrelated request retransmission");
    assert_eq!(&retry[..n], &bytes[..len]);
    assert!(app.cancel(other));
}

#[test]
fn observe_block2_after_registration_lifetime_uses_its_own_timeout() {
    use crate::message::{Transmission, encode_uint};
    use crate::storage::{ExchangeKey, Storage};
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let lifetime = u64::from(Transmission::NON_LIFETIME_MS);
    for answer in [true, false] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        let call = app.get("value").observe().to(peer).non().send(0).unwrap();
        app.transport_mut().inject(
            peer,
            &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(10))
                .with_token(call.token())
                .with_options(&[Opt::observe_register()])
                .with_payload(b"initial"),
        );
        app.poll(1).unwrap();
        assert_eq!(
            app.take_response(call).unwrap().unwrap().payload(),
            b"initial"
        );
        let now = lifetime + 1;
        let seq = encode_uint(1);
        let first = BlockValue::from_size(0, true, 16).unwrap().encode();
        let opts = [Opt::etag(b"v"), Opt::observe(&seq), Opt::block2(&first)];
        app.transport_mut().inject(
            peer,
            &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(11))
                .with_token(call.token())
                .with_options(&opts)
                .with_payload(b"abcdefghijklmnop"),
        );
        app.poll(now).unwrap();
        let (_, wire, n) = app.transport().sent[1].expect("late follow-up");
        let token = decode(&wire[..n]).unwrap().token();
        assert_ne!(token, call.token());
        let last = BlockValue::from_size(1, false, 16).unwrap().encode();
        let opts = [Opt::etag(b"v"), Opt::block2(&last)];
        app.transport_mut().inject(
            peer,
            &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(12))
                .with_token(call.token())
                .with_options(&opts)
                .with_payload(b"wrong exchange"),
        );
        app.poll(now + 1).unwrap();
        assert!(app.take_response(call).is_none());
        assert!(
            app.engine
                .lookup_exchange(ExchangeKey::new(token, peer))
                .is_some()
        );
        if answer {
            app.transport_mut().inject(
                peer,
                &Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(13))
                    .with_token(token)
                    .with_options(&opts)
                    .with_payload(b"q"),
            );
            app.poll(now + 2).unwrap();
            assert_eq!(
                app.take_response(call).unwrap().unwrap().body(),
                Some(&b"abcdefghijklmnopq"[..])
            );
        } else {
            app.poll(now + lifetime - 1).unwrap();
            assert!(app.take_response(call).is_none());
            app.poll(now + lifetime).unwrap();
            assert_eq!(
                app.take_response(call).unwrap().unwrap_err(),
                crate::CallFailure::TimedOut
            );
        }
        assert!(
            app.engine
                .lookup_exchange(ExchangeKey::new(token, peer))
                .is_none()
        );
        assert!(app.engine_mut().storage_mut().rx_body().unwrap().is_empty());
    }
}

#[test]
fn client_observe_survives_stale_data_then_ends_on_final_response() {
    use crate::message::encode_uint;
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    for iteration in 0..12 {
        app.transport_mut().sent_n = 0;
        let call = app.get("value").observe().to(peer).non().send(0).unwrap();
        for (sequence, now) in [(0, 0), (1, 2)] {
            let seq = encode_uint(sequence);
            let zero = encode_uint(0);
            let opts = [Opt::observe(&seq), Opt::max_age(&zero)];
            let message = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(100 + sequence as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(b"value");
            let mut wire = [0; 256];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(now).unwrap();
            assert_eq!(
                app.take_response(call).unwrap().unwrap().observe_seq(),
                Some(sequence)
            );
            app.poll(now + 1).unwrap();
            assert!(
                app.engine
                    .lookup_observe(ObserveKey::new_client(call.token(), peer))
                    .is_some()
            );
            assert!(app.take_response(call).is_none());
        }
        let code = if iteration % 2 == 0 {
            Code::NOT_FOUND
        } else {
            Code::CONTENT
        };
        let final_message =
            Message::new(Type::Confirmable, code, MessageId::new(200 + iteration * 2))
                .with_token(call.token())
                .with_payload(b"final");
        inject_empty(&mut app, peer, final_message);
        app.poll(4).unwrap();
        assert_eq!(app.take_response(call).unwrap().unwrap().code(), code);
        assert!(
            app.engine
                .lookup_observe(ObserveKey::new_client(call.token(), peer))
                .is_none()
        );
        app.transport_mut().sent_n = 0;
        inject_empty(&mut app, peer, final_message);
        app.poll(5).unwrap();
        let (_, wire, n) = app.transport().sent[0].unwrap();
        let ack = decode(&wire[..n]).unwrap();
        assert!(ack.is_empty_ack());
        assert_eq!(ack.message_id(), final_message.message_id());
        assert!(app.take_response(call).is_none());
        // A new unsolicited response after termination still receives RST.
        let unknown = Message::new(Type::Confirmable, code, MessageId::new(201 + iteration * 2))
            .with_token(call.token())
            .with_payload(b"new");
        app.transport_mut().sent_n = 0;
        inject_empty(&mut app, peer, unknown);
        app.poll(6).unwrap();
        let (_, wire, n) = app.transport().sent[0].unwrap();
        let reset = decode(&wire[..n]).unwrap();
        assert!(reset.is_empty_rst());
        assert_eq!(reset.message_id(), unknown.message_id());
        assert!(app.take_response(call).is_none());
        assert_eq!(app.engine.tx_occupied(), 0);
    }
}

#[test]
fn accepted_response_ack_cache_is_bounded_and_expires_without_redelivery() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let mut first = None;
    let mut last = None;
    // Default has eight dedup rows. A ninth accepted response evicts the oldest.
    for index in 0..9u16 {
        app.transport_mut().sent_n = 0;
        let now = u64::from(index);
        let call = app.get("value").to(peer).non().send(now).unwrap();
        let response = Message::new(
            Type::Confirmable,
            Code::CONTENT,
            MessageId::new(300 + index),
        )
        .with_token(call.token())
        .with_payload(b"value");
        inject_empty(&mut app, peer, response);
        app.poll(now).unwrap();
        assert_eq!(
            app.take_response(call).unwrap().unwrap().payload(),
            &b"value"[..]
        );
        assert!(app.take_response(call).is_none());
        if index == 0 {
            first = Some(call);
        }
        last = Some(call);
        assert_eq!(app.engine.rx_occupied(), 0);
        assert_eq!(app.engine.tx_occupied(), 0);
    }
    let first = first.unwrap();
    let last = last.unwrap();
    for (call, mid, now, expect_ack) in [
        (first, 300, 10, false),
        (last, 308, 11, true),
        (
            last,
            308,
            8 + u64::from(Transmission::EXCHANGE_LIFETIME_MS),
            false,
        ),
    ] {
        app.transport_mut().sent_n = 0;
        let response = Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(mid))
            .with_token(call.token())
            .with_payload(b"value");
        inject_empty(&mut app, peer, response);
        app.poll(now).unwrap();
        assert_eq!(app.transport().sent_n, 1);
        let (_, wire, n) = app.transport().sent[0].unwrap();
        let reply = decode(&wire[..n]).unwrap();
        assert_eq!(reply.is_empty_ack(), expect_ack);
        assert_eq!(reply.is_empty_rst(), !expect_ack);
        assert_eq!(reply.message_id(), MessageId::new(mid));
        assert!(app.take_response(call).is_none());
        assert_eq!(app.engine.rx_occupied(), 0);
        assert_eq!(app.engine.tx_occupied(), 0);
    }
}

#[test]
fn unsolicited_observe_option_does_not_create_subscription() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    for _ in 0..12 {
        app.transport_mut().sent_n = 0;
        let call = app.get("value").to(peer).non().send(0).unwrap();
        let opts = [Opt::observe_register()];
        let response = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(100))
            .with_token(call.token())
            .with_options(&opts);
        inject_empty(&mut app, peer, response);
        app.poll(0).unwrap();
        assert_eq!(
            app.take_response(call).unwrap().unwrap().code(),
            Code::CONTENT
        );
        assert!(
            app.engine
                .lookup_observe(ObserveKey::new_client(call.token(), peer))
                .is_none()
        );
    }
}

#[test]
fn observe_max_age_zero_keeps_congestion_hold_and_con_retries() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for acknowledge in [false, true] {
        let (wire, n) = encode_wide(
            Code::GET,
            &["sensors", "temp"],
            &[Opt::observe_register()],
            0x1001,
        );
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .route(&["sensors", "temp"], get(get_obs))
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        app.poll(0).unwrap();
        assert_eq!(
            app.notify(
                0,
                &["sensors", "temp"],
                Response::content(b"non")
                    .content_format(ContentFormat::TEXT_PLAIN)
                    .max_age(0)
            )
            .unwrap(),
            1
        );
        app.poll(1).unwrap();
        assert!(observe_registered(&app, peer));
        assert_eq!(
            app.notify(
                1,
                &["sensors", "temp"],
                Response::content(b"held").content_format(ContentFormat::TEXT_PLAIN)
            )
            .unwrap(),
            0
        );
        let now = ObserveTransmission::CONFIRM_INTERVAL_MS;
        app.transport_mut().send_n = 0;
        assert_eq!(
            app.notify(
                now,
                &["sensors", "temp"],
                Response::content(b"con")
                    .content_format(ContentFormat::TEXT_PLAIN)
                    .max_age(0)
            )
            .unwrap(),
            1
        );
        let mid = last_wide(&app).message_id();
        assert_eq!(last_wide(&app).ty(), Type::Confirmable);
        app.poll(now).unwrap();
        assert!(observe_registered(&app, peer));
        assert_eq!(app.engine.tx_occupied(), 1);
        if acknowledge {
            let mut wire = [0; WIRE];
            let n = encode(&Message::empty_ack(mid), &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(now + 1).unwrap();
            assert_eq!(app.engine.tx_occupied(), 0);
            app.transport_mut().send_n = 0;
            app.poll(now + 62_000).unwrap();
            assert!(observe_registered(&app, peer));
            assert_eq!(app.transport().send_n, 0);
        } else {
            for delta in [2_000, 6_000, 14_000, 30_000, 62_000] {
                app.transport_mut().send_n = 0;
                app.poll(now + delta).unwrap();
                assert_eq!(observe_registered(&app, peer), delta < 62_000);
                assert_eq!(app.transport().send_n, usize::from(delta < 62_000));
            }
            assert_eq!(app.engine.tx_occupied(), 0);
        }
    }
}

#[test]
fn observe_signal_at_max_age_boundary_is_not_discarded() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register()],
        0x1001,
    );
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    assert_eq!(app.signal(&["sensors", "temp"]), 1);
    app.poll(5_000).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert!(observe_registered(&app, peer));
    assert_eq!(last_wide(&app).observe().and_then(Result::ok), Some(1));
}

#[test]
fn observe_notification_format_and_terminal_response_contract() {
    fn plain(_: Request<'_>) -> Response<'static> {
        Response::content(b"initial")
            .content_format(ContentFormat::TEXT_PLAIN)
            .observe(0)
    }
    fn absent(_: Request<'_>) -> Response<'static> {
        Response::content(b"initial").observe(0)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for initial_format in [None, Some(ContentFormat::TEXT_PLAIN)] {
        for next_format in [
            None,
            Some(ContentFormat::TEXT_PLAIN),
            Some(ContentFormat::OCTET_STREAM),
        ] {
            for code in [Code::CONTENT, Code::NOT_FOUND, Code::SERVICE_UNAVAILABLE] {
                let handler = if initial_format.is_some() {
                    plain
                } else {
                    absent
                };
                let (wire, n) =
                    encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 0x1001);
                let mut app = App::profile::<profiles::Default>()
                    .deterministic_for_tests()
                    .block_wise::<false>()
                    .route("obs", get(handler))
                    .allow_unprotected()
                    .bind(WideLoopback {
                        inbox: Some((peer, wire, n)),
                        ..WideLoopback::default()
                    })
                    .unwrap();
                app.poll(0).unwrap();
                let token = last_wide(&app).token();
                assert_eq!(last_wide(&app).observe().and_then(Result::ok), Some(0));
                let mut response = Response::new(code).observe(99).payload_copy(b"next");
                if let Some(format) = next_format {
                    response = response.content_format(format);
                }
                assert_eq!(app.notify(1, &["obs"], response).unwrap(), 1);
                let note = last_wide(&app);
                let mismatch = code.is_success() && initial_format != next_format;
                assert_eq!(
                    note.code(),
                    if mismatch { Code::NOT_ACCEPTABLE } else { code }
                );
                assert_eq!(note.token(), token);
                if code.is_success() && !mismatch {
                    assert!(note.observe().is_some());
                    assert_eq!(note.content_format().and_then(Result::ok), initial_format);
                    assert_eq!(note.payload(), b"next");
                    assert!(
                        app.engine
                            .lookup_observe(ObserveKey::new(token, peer))
                            .is_some()
                    );
                } else {
                    assert!(note.observe().is_none());
                    assert!(
                        app.engine
                            .lookup_observe(ObserveKey::new(token, peer))
                            .is_none()
                    );
                    assert_eq!(app.notify(3_001, &["obs"], response).unwrap(), 0);
                }
            }
        }
    }
}

#[test]
fn observe_deregistration_strips_handler_observe_and_releases_relation() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (index, option) in [Opt::observe_register(), Opt::observe_deregister()]
        .into_iter()
        .enumerate()
    {
        let (wire, n) = encode_wide(
            Code::GET,
            &["sensors", "temp"],
            &[option],
            0x1001 + index as u16,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(index as u64).unwrap();
        assert_eq!(last_wide(&app).observe().is_some(), index == 0);
        assert_eq!(observe_registered(&app, peer), index == 0);
    }
}

#[cfg(feature = "oscore")]
fn fixture_echo_mac(
    peer: Endpoint,
    protected: bool,
    issued: u64,
) -> hkdf::hmac::Hmac<sha2::Sha256> {
    use hkdf::hmac::{KeyInit, Mac};
    extern crate std;
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let mut key = [0; 32];
        getrandom::fill(&mut key).expect("test entropy");
        key
    });
    let mut mac = hkdf::hmac::Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    mac.update(b"coaptic-echo-fixture-v1");
    mac.update(&issued.to_be_bytes());
    if let Some((address, port)) = peer.as_ipv4() {
        mac.update(&[4]);
        mac.update(&address);
        mac.update(&port.to_be_bytes());
    } else {
        let (address, port) = peer.as_ipv6().expect("IPv6");
        mac.update(&[6]);
        mac.update(&address);
        mac.update(&port.to_be_bytes());
        mac.update(&peer.scope_id().to_be_bytes());
    }
    mac.update(&[u8::from(protected)]);
    mac
}

#[cfg(feature = "oscore")]
fn fixture_issued_echo(peer: Endpoint, protected: bool, now: u64) -> EchoOpt {
    use hkdf::hmac::Mac;
    let tag = fixture_echo_mac(peer, protected, now)
        .finalize()
        .into_bytes();
    EchoOpt::mint(now, &tag).unwrap()
}

#[cfg(feature = "oscore")]
fn fixture_authenticated_echo_policy(check: super::EchoCheck) -> super::EchoDecision {
    use hkdf::hmac::Mac;
    let verified = check.echo.ok().flatten().is_some_and(|echo| {
        echo.as_slice().len() == 40
            && echo.is_time_fresh(check.now_ms, ECHO_FRESH_MS)
            && fixture_echo_mac(
                check.peer,
                check.oscore_protected,
                echo.issued_at().unwrap(),
            )
            .verify_slice(&echo.as_slice()[8..])
            .is_ok()
    });
    if verified {
        super::EchoDecision::Accept
    } else {
        super::EchoDecision::Challenge(fixture_issued_echo(
            check.peer,
            check.oscore_protected,
            check.now_ms,
        ))
    }
}

#[cfg(feature = "oscore")]
#[test]
fn explicit_echo_policy_checks_issuance_peer_scope_class_and_expiry_before_handler() {
    static EFFECTS: AtomicUsize = AtomicUsize::new(0);
    fn effect(_: Request<'_>) -> Response<'static> {
        EFFECTS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    let peer = Endpoint::v6_scoped([1; 16], 5683, 4);
    let issued = fixture_issued_echo(peer, false, 9);
    let mut altered = [0; 40];
    altered.copy_from_slice(issued.as_slice());
    altered[39] ^= 1;
    for (echo, sender, now, accepted) in [
        (issued, peer, 9, true),
        (issued, peer, 13, true),
        (issued, peer, 14, false),
        (fixture_issued_echo(peer, false, 11), peer, 10, false),
        (EchoOpt::mint(9, &[]).unwrap(), peer, 10, false),
        (EchoOpt::new(&altered).unwrap(), peer, 10, false),
        (issued, Endpoint::v6_scoped([1; 16], 5683, 5), 10, false),
        (issued, Endpoint::v6_scoped([1; 16], 5684, 4), 10, false),
        (issued, Endpoint::v6_scoped([2; 16], 5683, 4), 10, false),
        (fixture_issued_echo(peer, true, 9), peer, 10, false),
    ] {
        let before = EFFECTS.load(Ordering::SeqCst);
        let (wire, n) = encode_req_with_echo(Code::PUT, &["effect"], b"one", &echo);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .echo_policy(fixture_authenticated_echo_policy)
            .route("effect", put(effect))
            .allow_unprotected()
            .bind(Loopback {
                inbox: Some((sender, wire, n)),
                last_send: None,
            })
            .unwrap();
        app.poll(now).unwrap();
        assert_eq!(
            last_reply(&app).code,
            if accepted {
                Code::CHANGED
            } else {
                Code::UNAUTHORIZED
            }
        );
        assert_eq!(
            EFFECTS.load(Ordering::SeqCst) - before,
            usize::from(accepted)
        );
        assert_eq!(app.engine.tx_occupied(), 0);
    }
}

#[test]
fn echo_policy_issuance_failure_is_closed_and_reclaims_rx() {
    fn deny(check: super::EchoCheck) -> super::EchoDecision {
        assert_eq!(check.echo, Ok(None));
        assert!(!check.oscore_protected);
        super::EchoDecision::Reject
    }
    fn unreachable(_: Request<'_>) -> Response<'static> {
        panic!("rejected request reached handler")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .echo_policy(deny)
        .block_wise::<false>()
        .route("effect", put(unreachable))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    for mid in 1..=12 {
        let (wire, n) = encode_req_mid(Code::PUT, &["effect"], b"one", mid);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(mid)).unwrap();
        let response = last_reply(&app);
        assert_eq!(response.code, Code::UNAUTHORIZED);
        assert!(response.echo.is_none());
        assert_eq!(app.engine.tx_occupied(), 0);
    }
}

#[test]
fn echo_policy_receives_malformed_values_without_body_or_handler_effects() {
    fn policy(check: super::EchoCheck) -> super::EchoDecision {
        assert_eq!(check.echo, Err(crate::error::ValueError::EchoLength));
        super::EchoDecision::Reject
    }
    fn unreachable(_: Request<'_>) -> Response<'static> {
        panic!("invalid Echo reached handler")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .echo_policy(policy)
        .route("effect", put(unreachable))
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    for value in [&[][..], &[0; 41][..]] {
        let block = BlockValue::from_size(0, true, 16).unwrap().encode();
        let opts = [
            Opt::uri_path("effect"),
            Opt::block1(&block),
            Opt::new(OptionNumber::ECHO, value),
        ];
        let message = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(100))
            .with_token(Token::from_checked(&[1]))
            .with_options(&opts)
            .with_payload(b"abcdefghijklmnop");
        let mut wire = [0; 256];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        let (_, bytes, n) = app.transport().sent[app.transport().sent_n - 1].unwrap();
        assert_eq!(decode(&bytes[..n]).unwrap().code(), Code::UNAUTHORIZED);
        for index in 0..app.engine.capacities().rx_body_slots.unwrap() {
            assert!(
                app.engine
                    .rx_body_transfer(crate::storage::SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn app_security_is_required_before_entropy_storage_or_transport_work() {
    struct UntouchedIo;
    impl crate::storage::DatagramTransport for UntouchedIo {
        type Error = ();
    }

    impl DatagramIo for UntouchedIo {
        fn recv(&mut self, _: &mut [u8]) -> Result<Option<(usize, Endpoint)>, ()> {
            panic!("security refusal must not receive");
        }
        fn send(&mut self, _: Endpoint, _: &[u8]) -> Result<usize, ()> {
            panic!("security refusal must not send");
        }
    }
    assert!(matches!(
        App::builder()
            .randomness(|_| panic!("security refusal must not request entropy"))
            .bind(UntouchedIo),
        Err(crate::BuildError::SecurityRequired)
    ));
    assert!(matches!(
        App::builder().deterministic_for_tests().bind(UntouchedIo),
        Err(crate::BuildError::SecurityRequired)
    ));
    assert!(matches!(
        App::builder().deterministic_for_tests().bind_storage(
            UntouchedIo,
            crate::storage::Memory::<profiles::Default>::new()
        ),
        Err(crate::BuildError::SecurityRequired)
    ));
    #[cfg(feature = "alloc")]
    assert!(matches!(
        App::builder().deterministic_for_tests().bind_alloc(
            UntouchedIo,
            crate::storage::Capacities {
                rx_datagram_slots: 0,
                ..crate::storage::Capacities::from_profile::<profiles::Default>()
            }
        ),
        Err(crate::BuildError::SecurityRequired)
    ));
    let mut unprotected = App::builder()
        .deterministic_for_tests()
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    unprotected.get("test").to(peer).send(0).unwrap();
    let (_, bytes, n) = unprotected.transport().last_send.unwrap();
    let packet = decode(&bytes[..n]).unwrap();
    assert_eq!(packet.code(), Code::GET);
    assert!(packet.oscore().is_none());
}

#[test]
fn app_randomness_is_explicit_and_failure_never_substitutes_counters() {
    assert!(matches!(
        App::profile::<profiles::Default>()
            .block_wise::<false>()
            .allow_unprotected()
            .bind(RecordIo::default()),
        Err(crate::BuildError::RandomnessRequired)
    ));
    assert!(matches!(
        App::profile::<profiles::Default>()
            .randomness(|_| false)
            .block_wise::<false>()
            .allow_unprotected()
            .bind(RecordIo::default()),
        Err(crate::BuildError::RandomnessUnavailable)
    ));
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for source in [
        (|bytes: &mut [u8]| {
            bytes.fill(0);
            bytes.len() != 8
        }) as super::RandomSource,
        (|bytes: &mut [u8]| {
            bytes.fill(0);
            bytes.len() != 4
        }) as super::RandomSource,
    ] {
        let mut app = App::profile::<profiles::Default>()
            .randomness(source)
            .block_wise::<false>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        for _ in 0..12 {
            assert_eq!(
                app.get("value").to(peer).send(0),
                Err(Error::Identity(super::IdentityError::RandomnessUnavailable))
            );
            assert_eq!(app.transport().sent_n, 0);
            assert_eq!(app.engine.tx_occupied(), 0);
        }
    }
}

#[test]
fn injected_entropy_drives_wire_identity_and_exact_retransmission_boundary() {
    fn fill(bytes: &mut [u8]) -> bool {
        match bytes.len() {
            2 => bytes.copy_from_slice(&0x1234u16.to_be_bytes()),
            4 => bytes.copy_from_slice(&1000u32.to_be_bytes()),
            8 => bytes.copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]),
            _ => return false,
        }
        true
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .randomness(fill)
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let call = app.get("value").to(peer).send(100).unwrap();
    let (_, first, n) = app.transport().sent[0].unwrap();
    assert_eq!(call.token().as_bytes(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(decode(&first[..n]).unwrap().message_id().get(), 0x1234);
    // Repeated active Tokens are rejected after bounded retries, before I/O.
    assert_eq!(
        app.get("other").to(peer).send(100),
        Err(Error::Identity(super::IdentityError::TokenExhausted))
    );
    assert_eq!(app.transport().sent_n, 1);
    app.poll(3099).unwrap();
    assert_eq!(app.transport().sent_n, 1);
    app.poll(3100).unwrap();
    assert_eq!(app.transport().sent_n, 2);
    let (_, retransmitted, rn) = app.transport().sent[1].unwrap();
    assert_eq!(&retransmitted[..rn], &first[..n]);
    app.poll(9099).unwrap();
    assert_eq!(app.transport().sent_n, 2);
    app.poll(9100).unwrap();
    assert_eq!(app.transport().sent_n, 3);
    assert!(app.cancel(call));
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn entropy_failure_during_fragment_start_reclaims_preallocated_tx_and_body() {
    static DRAWS: AtomicUsize = AtomicUsize::new(0);
    fn fill(bytes: &mut [u8]) -> bool {
        bytes.fill(0);
        bytes.len() != 4 || DRAWS.fetch_add(1, Ordering::SeqCst) == 0
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for qblock in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .randomness(fill)
            .block_wise::<true>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        for _ in 0..12 {
            // Both modes retain the first encoded block and its MID/jitter.
            // Refuse that initial draw before emitting any fragment.
            DRAWS.store(1, Ordering::SeqCst);
            let request = app.put("value").to(peer).payload(&[7; 3000]);
            let result = if qblock {
                request
                    .request_tag(crate::storage::BodyTag::new(b"entropy").unwrap())
                    .q_block1()
                    .send(0)
            } else {
                request.send(0)
            };
            assert_eq!(
                result,
                Err(Error::Identity(super::IdentityError::RandomnessUnavailable))
            );
            assert_eq!(DRAWS.load(Ordering::SeqCst), 2);
            assert_eq!(app.transport().sent_n, 0);
            assert_eq!(app.engine.tx_occupied(), 0);
            for i in 0..app.engine.capacities().tx_body_slots.unwrap() {
                assert!(
                    app.engine
                        .tx_body_transfer(crate::storage::SlotId::from_index(i))
                        .is_none()
                );
            }
            // Restoring entropy admits fresh work without resetting the App.
            DRAWS.store(0, Ordering::SeqCst);
            let fresh = app.get("value").to(peer).send(1).unwrap();
            assert_eq!(app.transport().sent_n, 1);
            assert!(app.cancel(fresh));
            assert!(app.take_response(fresh).unwrap().is_err());
            app.transport_mut().sent_n = 0;
        }
    }
}

#[test]
fn entropy_failure_during_classic_upload_continuation_reclaims_and_recovers() {
    static DRAWS: AtomicUsize = AtomicUsize::new(0);
    static FAIL_AT: AtomicUsize = AtomicUsize::new(1);
    fn fill(bytes: &mut [u8]) -> bool {
        bytes.fill(0);
        bytes.len() != 4 || DRAWS.fetch_add(1, Ordering::SeqCst) != FAIL_AT.load(Ordering::SeqCst)
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .randomness(fill)
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    DRAWS.store(0, Ordering::SeqCst);
    FAIL_AT.store(1, Ordering::SeqCst);
    let call = app
        .put("value")
        .to(peer)
        .payload(&[7; 3000])
        .send(0)
        .unwrap();
    assert_eq!(DRAWS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().send_n, 1);
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let block = first.block1().unwrap().unwrap();
    assert_eq!(block.num(), 0);
    assert!(block.more());
    assert_eq!(first.payload(), &[7; 1024]);
    let encoded = block.encode();
    let options = [Opt::block1(&encoded)];
    let reply = Message::new(Type::Acknowledgement, Code::CONTINUE, first.message_id())
        .with_token(call.token())
        .with_options(&options);
    let mut bytes = [0; WIRE];
    let n = encode(&reply, &mut bytes).unwrap();
    app.transport_mut().inbox = Some((peer, bytes, n));
    assert_eq!(
        app.poll(1),
        Err(Error::Identity(super::IdentityError::RandomnessUnavailable))
    );
    assert_eq!(DRAWS.load(Ordering::SeqCst), 2);
    assert_eq!(
        app.transport().send_n,
        1,
        "failed entropy must not emit continuation"
    );
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::ContinuationFailed
    );
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(app.engine.rx_occupied(), 0);
    for i in 0..app.engine.capacities().tx_body_slots.unwrap() {
        assert!(
            app.engine
                .tx_body_transfer(crate::storage::SlotId::from_index(i))
                .is_none()
        );
    }
    FAIL_AT.store(usize::MAX, Ordering::SeqCst);
    app.transport_mut().send_n = 0;
    let fresh = app
        .put("value")
        .to(peer)
        .payload(&[7; 3000])
        .send(10)
        .unwrap();
    let mut received = 0;
    for index in 0..3 {
        assert_eq!(app.transport().send_n, index + 1);
        let sent =
            decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
        let block = sent.block1().unwrap().unwrap();
        assert_eq!(block.num(), index as u32);
        let count = if index < 2 { 1024 } else { 952 };
        assert_eq!(sent.payload(), &[7; 3000][received..received + count]);
        received += count;
        let encoded = block.encode();
        let options = [Opt::block1(&encoded)];
        let reply = Message::new(
            Type::Acknowledgement,
            if index < 2 {
                Code::CONTINUE
            } else {
                Code::CHANGED
            },
            sent.message_id(),
        )
        .with_token(fresh.token())
        .with_options(&options);
        let mut bytes = [0; WIRE];
        let n = encode(&reply, &mut bytes).unwrap();
        app.transport_mut().inbox = Some((peer, bytes, n));
        app.poll(11 + index as u64).unwrap();
    }
    assert_eq!(received, 3000);
    assert_eq!(
        app.take_response(fresh).unwrap().unwrap().code(),
        Code::CHANGED
    );
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn entropy_failure_during_q_upload_continuation_reclaims_and_recovers() {
    static DRAWS: AtomicUsize = AtomicUsize::new(0);
    static FAIL_AT: AtomicUsize = AtomicUsize::new(1);
    fn fill(bytes: &mut [u8]) -> bool {
        bytes.fill(0);
        bytes.len() != 4 || DRAWS.fetch_add(1, Ordering::SeqCst) != FAIL_AT.load(Ordering::SeqCst)
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .randomness(fill)
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    DRAWS.store(0, Ordering::SeqCst);
    FAIL_AT.store(1, Ordering::SeqCst);
    let call = app
        .put("value")
        .to(peer)
        .payload(&[7; 3000])
        .q_block1()
        .request_tag(crate::storage::BodyTag::new(b"entropy").unwrap())
        .send(0)
        .unwrap();
    assert_eq!(DRAWS.load(Ordering::SeqCst), 1);
    assert_eq!(app.transport().send_n, 1);
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let block = first.q_block1().unwrap().unwrap();
    assert_eq!(block.num(), 0);
    assert!(block.more());
    assert_eq!(first.payload(), &[7; 1024]);
    let reply = Message::new(Type::Acknowledgement, Code::EMPTY, first.message_id());
    let mut bytes = [0; WIRE];
    let n = encode(&reply, &mut bytes).unwrap();
    app.transport_mut().inbox = Some((peer, bytes, n));
    assert_eq!(
        app.poll(1),
        Err(Error::Identity(super::IdentityError::RandomnessUnavailable))
    );
    assert_eq!(DRAWS.load(Ordering::SeqCst), 2);
    assert_eq!(
        app.transport().send_n,
        1,
        "failed entropy must not emit continuation"
    );
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::ContinuationFailed
    );
    assert_eq!(app.engine.tx_occupied(), 0);
    assert_eq!(app.engine.rx_occupied(), 0);
    for i in 0..app.engine.capacities().tx_body_slots.unwrap() {
        assert!(
            app.engine
                .tx_body_transfer(crate::storage::SlotId::from_index(i))
                .is_none()
        );
    }
    FAIL_AT.store(usize::MAX, Ordering::SeqCst);
    app.transport_mut().send_n = 0;
    let fresh = app
        .put("value")
        .to(peer)
        .payload(&[7; 3000])
        .q_block1()
        .request_tag(crate::storage::BodyTag::new(b"entropy").unwrap())
        .send(10)
        .unwrap();
    let mut received = 0;
    for index in 0..3 {
        assert_eq!(app.transport().send_n, index + 1);
        let sent =
            decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
        let block = sent.q_block1().unwrap().unwrap();
        assert_eq!(block.num(), index as u32);
        let count = if index < 2 { 1024 } else { 952 };
        assert_eq!(sent.payload(), &[7; 3000][received..received + count]);
        received += count;
        let reply = if index < 2 {
            Message::new(Type::Acknowledgement, Code::EMPTY, sent.message_id())
        } else {
            Message::new(Type::Acknowledgement, Code::CHANGED, sent.message_id())
                .with_token(sent.token())
        };
        let mut bytes = [0; WIRE];
        let n = encode(&reply, &mut bytes).unwrap();
        app.transport_mut().inbox = Some((peer, bytes, n));
        app.poll(11 + index as u64).unwrap();
    }
    assert_eq!(received, 3000);
    assert_eq!(
        app.take_response(fresh).unwrap().unwrap().code(),
        Code::CHANGED
    );
    assert_eq!(app.engine.tx_occupied(), 0);
}

#[test]
fn response_non_and_qblock_window_use_shared_local_mid_space() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for ty in [Type::Confirmable, Type::NonConfirmable] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(get_large))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let q = BlockValue::from_size(0, true, 1024).unwrap().encode();
        let opts = [Opt::uri_path("large"), Opt::q_block2(&q)];
        let request = Message::new(ty, Code::GET, MessageId::new(500))
            .with_token(Token::from_checked(&[44]))
            .with_options(&opts);
        let mut wire = [0; WIRE];
        let n = encode(&request, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        if ty == Type::Confirmable {
            consume_q_empty_ack(&mut app, MessageId::new(500));
        }
        assert_eq!(app.transport().send_n, 2);
        let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        let second = decode(&app.transport().sends[1][..app.transport().send_lens[1]]).unwrap();
        assert_eq!(first.message_id().get(), 1);
        assert_eq!(second.message_id().get(), 2);
        app.get("other").to(peer).non().send(1).unwrap();
        assert_eq!(last_wide(&app).message_id().get(), 3);
    }
}

#[test]
fn reused_non_response_mid_does_not_cancel_a_deferred_q_observation() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(b"owner").unwrap();
    let key = ObserveKey::new(token, peer);
    let lifetime = u64::from(Transmission::EXCHANGE_LIFETIME_MS);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .deferred::<1>()
        .deferred_lifetime(lifetime * 2)
        .block_wise::<true>()
        .route("obs", get(get_obs).observe(obs_snapshot))
        .route("temp", get(get_temp))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let q = BlockValue::new(0, true, 0).unwrap().encode();
    let (wire, n) = encode_wide_non(
        &["obs"],
        &[Opt::observe_register(), Opt::q_block2(&q)],
        100,
        token,
    );
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    app.complete(
        handle.unwrap(),
        Response::content(&[0x42; 32]).etag(b"v1").max_age(600),
        1,
    )
    .unwrap();
    let mids = [0, 1].map(|i| {
        let msg = decode(&app.io.sends[i][..app.io.send_lens[i]]).unwrap();
        assert!(msg.observe().is_some());
        assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), i as u32);
        msg.message_id()
    });
    assert_eq!(app.io.send_n, 2);
    // Allocate the rest of this cycle before the allocator can reuse it.
    for _ in 2..65_536 {
        app.ids
            .next_for::<&'static str, _, _>(&app.engine, &mut app.io, 1)
            .unwrap();
    }
    for (i, old) in mids.into_iter().enumerate() {
        let now = lifetime + 1 + 2 * i as u64;
        let (wire, n) =
            encode_wide_non(&["temp"], &[], 101 + i as u16, Token::new(b"new").unwrap());
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(now).unwrap();
        let msg = decode(&app.io.sends[i + 2][..app.io.send_lens[i + 2]]).unwrap();
        assert_eq!(msg.payload(), b"21.5");
        assert_eq!(msg.message_id(), old);
        let mut wire = [0; WIRE];
        let n = encode(&Message::new(Type::Reset, Code::EMPTY, old), &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(now + 1).unwrap();
        assert!(app.engine.lookup_observe(key).is_some(), "old block {i}");
        assert!(super::response_body_for(&mut app.engine, BlockKey::new(token, peer)).is_some());
    }
}

#[test]
fn mid_reuse_wait_also_requires_pending_transmissions_to_finish() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app.get("first").to(peer).send(0).unwrap();
    for _ in 1..65536 {
        app.ids
            .next_for::<&'static str, _, _>(&app.engine, &mut app.io, 0)
            .unwrap();
    }
    assert_eq!(
        app.get("next").to(peer).non().send(247_000),
        Err(Error::Identity(super::IdentityError::MessageIdExhausted))
    );
    assert_eq!(app.transport().sent_n, 1);
    assert!(app.cancel(call));
    app.take_response(call).unwrap().unwrap_err();
    let next = app.get("next").to(peer).non().send(247_000).unwrap();
    let (_, bytes, n) = app.transport().sent[1].unwrap();
    assert_eq!(decode(&bytes[..n]).unwrap().message_id().get(), 1);
    assert!(app.cancel(next));
}

#[test]
fn observe_cancellation_matches_every_retained_option_and_fetch_payload() {
    // RFC 7641 3.6: all options except ETags repeat the registration.
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for change in 0..12 {
        let mut app = record_client();
        let original = app
            .get("sensors/temp")
            .non()
            .observe()
            .to(peer)
            .send(0)
            .unwrap();
        let mut stop = app.get("sensors/temp").non().deregister().to(peer);
        stop = match change {
            0 => stop.query("x=1"),
            1 => stop.query(""),
            2 => stop.accept(ContentFormat::TEXT_PLAIN),
            3 => stop.content_format(ContentFormat::TEXT_PLAIN),
            4 => stop.if_match(b"m"),
            5 => stop.if_none_match(),
            6 => stop.echo(crate::message::Echo::new(b"issued").unwrap()),
            7 => stop.no_response(crate::message::NoResponse::new(0)),
            8 => stop.request_tag(crate::storage::BodyTag::EMPTY),
            9 => stop.block2(BlockValue::new(0, false, 0).unwrap()),
            10 => stop.q_block2(),
            _ => stop.payload(b"different"),
        };
        assert_eq!(
            stop.send(1),
            Err(Error::ObserveCancellationMismatch),
            "change {change}"
        );
        assert_eq!(app.transport().sent_n, 1);
        // Refusal must leave the original selectable. A different ETag is legal.
        let stop = app
            .get("sensors/temp")
            .deregister_call(original)
            .etag(b"new")
            .to(peer)
            .send(2)
            .unwrap();
        assert_eq!(stop, original);
        let (_, bytes, n) = app.transport().sent[1].unwrap();
        let wire = decode(&bytes[..n]).unwrap();
        assert_eq!(wire.token(), original.token());
        assert_eq!(wire.observe(), Some(Ok(1)));
        assert_eq!(wire.etag().next(), Some(b"new".as_slice()));
    }
    let mut app = record_client();
    let first = app
        .fetch("sensors/temp")
        .content_format(ContentFormat::TEXT_PLAIN)
        .non()
        .observe()
        .payload(b"a")
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(
        app.get("sensors/temp")
            .non()
            .deregister()
            .payload(b"a")
            .to(peer)
            .send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(
        app.fetch("sensors/temp")
            .content_format(ContentFormat::TEXT_PLAIN)
            .non()
            .deregister()
            .payload(b"b")
            .to(peer)
            .send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(
        app.fetch("sensors/temp")
            .content_format(ContentFormat::TEXT_PLAIN)
            .non()
            .deregister()
            .payload(b"a")
            .to(peer)
            .send(1)
            .unwrap(),
        first
    );
}

#[test]
fn observe_aggregation_preserves_exact_query_order_and_cancellation() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let a = app
        .get("sensors/temp")
        .non()
        .observe()
        .query("a")
        .query("")
        .to(peer)
        .send(0)
        .unwrap();
    let b = app
        .get("sensors/temp")
        .non()
        .observe()
        .query("")
        .query("a")
        .to(peer)
        .send(0)
        .unwrap();
    let duplicate = app
        .get("sensors/temp")
        .non()
        .observe()
        .query("a")
        .query("")
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(duplicate, a);
    assert_eq!(
        app.get("sensors/temp")
            .non()
            .deregister_call(b)
            .query("a")
            .query("")
            .to(peer)
            .send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(app.transport().sent_n, 2);
    assert_eq!(
        app.get("sensors/temp")
            .non()
            .deregister_call(duplicate)
            .query("a")
            .query("")
            .to(peer)
            .send(1)
            .unwrap(),
        duplicate
    );
    assert_eq!(
        app.get("sensors/temp")
            .non()
            .deregister()
            .query("")
            .query("a")
            .to(peer)
            .send(1)
            .unwrap(),
        b
    );
    assert_eq!(
        app.get("sensors/temp")
            .non()
            .deregister()
            .query("a")
            .query("")
            .to(peer)
            .send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(
        app.get("missing").non().deregister().to(peer).send(1),
        Err(Error::ObserveCancellationMismatch)
    );
}

#[test]
fn observe_cancellation_identity_bound_refuses_before_io_without_consuming_capacity() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    // Four header bytes, Uri-Path, zero-valued Content-Format and payload marker = eight.
    let at_bound = [b'x'; 504];
    let over_bound = [b'x'; 505];
    for _ in 0..12 {
        assert_eq!(
            app.fetch("x")
                .content_format(ContentFormat::TEXT_PLAIN)
                .observe()
                .payload(&over_bound)
                .to(peer)
                .send(0),
            Err(Error::ObserveRequestTooLarge)
        );
    }
    assert_eq!(app.transport().send_n, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    let call = app
        .fetch("x")
        .content_format(ContentFormat::TEXT_PLAIN)
        .observe()
        .payload(&at_bound)
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert!(app.cancel(call));
}

#[test]
fn observe_cancellation_replaces_unread_notification_and_old_pending_request() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_obs_app();
    let call = app.get("sensors/temp").observe().to(peer).send(0).unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    // Leave the initial notification unread. It must not masquerade as the
    // result of the new cancellation request sharing the same Token.
    assert_eq!(
        app.get("sensors/temp")
            .deregister_call(call)
            .to(peer)
            .send(1)
            .unwrap(),
        call
    );
    assert!(app.take_response(call).is_none());
    app.poll(1).unwrap();
    app.poll(1).unwrap();
    assert!(
        app.take_response(call)
            .unwrap()
            .unwrap()
            .observe_seq()
            .is_none()
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);

    let mut app = record_client();
    let call = app.get("x").observe().to(peer).send(0).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    assert_eq!(
        app.get("x").deregister_call(call).to(peer).send(1).unwrap(),
        call
    );
    assert_eq!(
        app.engine_mut().tx_occupied(),
        1,
        "old registration CON retired"
    );
    app.poll(2000).unwrap();
    assert_eq!(
        app.transport().sent_n,
        2,
        "old registration must not retransmit"
    );
    app.poll(2001).unwrap();
    let (_, bytes, n) = app.transport().sent[2].unwrap();
    assert_eq!(decode(&bytes[..n]).unwrap().observe(), Some(Ok(1)));
}

#[test]
fn failed_observe_cancellation_retires_local_state_and_reports_uncertainty() {
    struct CancelIo {
        inner: RecordIo,
        fail: bool,
    }
    impl crate::storage::DatagramTransport for CancelIo {
        type Error = &'static str;
    }

    impl DatagramIo for CancelIo {
        fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.inner.recv(bytes)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                Err("injected cancellation failure")
            } else {
                self.inner.send(peer, bytes)
            }
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(CancelIo {
            inner: RecordIo::default(),
            fail: false,
        })
        .unwrap();
    for _ in 0..12 {
        app.transport_mut().inner.sent_n = 0;
        let call = app.get("x").observe().to(peer).send(0).unwrap();
        app.transport_mut().fail = true;
        assert!(matches!(
            app.get("x").deregister_call(call).to(peer).send(1),
            Err(Error::Io(_))
        ));
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        assert_eq!(
            app.get("x").deregister_call(call).to(peer).send(2),
            Err(Error::ObserveCancellationMismatch)
        );
        assert_eq!(
            app.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::CancellationFailed
        );
        assert!(app.take_response(call).is_none());
        app.transport_mut().fail = false;
    }
}

#[test]
fn observe_cancellation_cannot_select_an_unread_terminal_response() {
    fn decline(_: Request<'_>) -> Response<'static> {
        Response::not_found()
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(decline))
        .allow_unprotected()
        .bind(Echo::default())
        .unwrap();
    let call = app.get("x").observe().to(peer).send(0).unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    assert_eq!(
        app.get("x").deregister_call(call).to(peer).send(1),
        Err(Error::ObserveCancellationMismatch)
    );
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::NOT_FOUND
    );
}

#[test]
fn observe_client_and_server_roles_do_not_overwrite_or_cancel_each_other() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = echo_obs_app();
    let call = app.get("sensors/temp").observe().to(peer).send(0).unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    let server_key = ObserveKey::new(call.token(), peer);
    let client_key = ObserveKey::new_client(call.token(), peer);
    let server = app.engine.lookup_observe(server_key).unwrap();
    let client = app.engine.lookup_observe(client_key).unwrap();
    assert_ne!(server, client);
    assert!(
        app.engine
            .observe_interest(client)
            .unwrap()
            .resource()
            .is_none()
    );
    assert_eq!(
        app.notify(
            1,
            &["sensors", "temp"],
            Response::content(b"one notification").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
    app.poll(1).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap().payload(),
        b"one notification"
    );
    assert!(app.cancel(call));
    assert!(app.engine.lookup_observe(client_key).is_none());
    assert!(
        app.engine.lookup_observe(server_key).is_some(),
        "local cancellation must not remove the independent observer"
    );
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        crate::CallFailure::Cancelled
    );
    // The peer's existing server relation terminates when its CON is reset.
    app.notify(
        86_400_002,
        &["sensors", "temp"],
        Response::content(b"late").content_format(ContentFormat::TEXT_PLAIN),
    )
    .unwrap();
    app.poll(86_400_002).unwrap();
    app.poll(86_400_002).unwrap();
    assert!(app.engine.lookup_observe(server_key).is_none());
}

#[test]
fn observe_route_identity_keeps_literal_slashes_and_segments_distinct() {
    fn slash() -> Response<'static> {
        Response::content(b"literal").content_format(ContentFormat::TEXT_PLAIN)
    }
    fn segments() -> Response<'static> {
        Response::content(b"segments").content_format(ContentFormat::TEXT_PLAIN)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["a/b"], get(get_obs).observe(slash))
        .route(&["a", "b"], get(get_obs).observe(segments))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let paths: [&[&str]; 2] = [&["a/b"], &["a", "b"]];
    let tokens = [Token::new(&[1]).unwrap(), Token::new(&[2]).unwrap()];
    for (i, path) in paths.iter().enumerate() {
        let (wire, n) = encode_wide_token(
            Code::GET,
            path,
            &[Opt::observe_register()],
            100 + i as u16,
            tokens[i],
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(i as u64).unwrap();
    }
    assert_ne!(
        app.site.observe_resource(paths[0]),
        app.site.observe_resource(paths[1])
    );
    assert!(app.site.observe_resource(&["missing"]).is_none());
    for (i, path) in paths.iter().enumerate() {
        app.transport_mut().send_n = 0;
        assert_eq!(app.signal(path), 1);
        app.poll(10_000 * (i as u64 + 1)).unwrap();
        let note = last_wide(&app);
        assert_eq!(note.token(), tokens[i]);
        assert_eq!(
            note.payload(),
            if i == 0 {
                b"literal".as_slice()
            } else {
                b"segments".as_slice()
            }
        );
        assert_eq!(app.transport().send_n, 1);
    }
    assert_eq!(app.signal(&["missing"]), 0);
    assert_eq!(
        app.notify(30_000, &["missing"], Response::content(b"no"))
            .unwrap(),
        0
    );
}

#[test]
fn delete_queues_reliable_terminal_notifications_and_preserves_endpoint_nstart() {
    fn remove(_: Request<'_>) -> Response<'static> {
        Response::deleted()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(get_obs).delete(remove))
        .route("other", get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (i, path) in ["x", "x", "other"].into_iter().enumerate() {
        let token = Token::new(&[i as u8 + 1]).unwrap();
        let (wire, n) = encode_wide_token(
            Code::GET,
            &[path],
            &[Opt::observe_register()],
            100 + i as u16,
            token,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(i as u64).unwrap();
    }
    app.transport_mut().send_n = 0;
    let (wire, n) = encode_wide_token(Code::DELETE, &["x"], &[], 200, Token::new(&[99]).unwrap());
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(10).unwrap();
    assert_eq!(last_wide(&app).code(), Code::DELETED);
    assert!(observe_live(&app, peer, Token::new(&[1]).unwrap()));
    assert!(observe_live(&app, peer, Token::new(&[2]).unwrap()));
    app.transport_mut().send_n = 0;
    app.poll(11).unwrap();
    let first_mid = last_wide(&app).message_id();
    let first_token = last_wide(&app).token();
    assert_eq!(last_wide(&app).code(), Code::NOT_FOUND);
    assert_eq!(last_wide(&app).ty(), Type::Confirmable);
    assert!(last_wide(&app).observe().is_none());
    assert!(!observe_live(&app, peer, first_token));
    let first_wire = app.transport().sends[0];
    let first_len = app.transport().send_lens[0];
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify(
            12,
            &["other"],
            Response::content(b"wait").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        0
    );
    app.poll(2010).unwrap();
    assert_eq!(app.transport().send_n, 0);
    app.poll(2011).unwrap();
    assert_eq!(
        &app.transport().sends[0][..app.transport().send_lens[0]],
        &first_wire[..first_len]
    );
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    app.transport_mut().send_n = 0;
    let ack = Message::new(Type::Acknowledgement, Code::EMPTY, first_mid);
    let mut wire = [0; WIRE];
    let n = encode(&ack, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2012).unwrap();
    assert_eq!(
        app.transport().send_n,
        1,
        "ACK permits exactly one next terminal CON"
    );
    let second_mid = last_wide(&app).message_id();
    assert_ne!(last_wide(&app).token(), first_token);
    assert_eq!(last_wide(&app).code(), Code::NOT_FOUND);
    assert!(last_wide(&app).observe().is_none());
    assert_eq!(
        app.notify(
            2012,
            &["other"],
            Response::content(b"wait").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        0
    );
    let ack = Message::new(Type::Acknowledgement, Code::EMPTY, second_mid);
    let n = encode(&ack, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2013).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(
        app.notify(
            2014,
            &["other"],
            Response::content(b"alive").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
    assert_eq!(last_wide(&app).token(), Token::new(&[3]).unwrap());
}

#[test]
fn deleted_observer_survives_local_send_failures_until_terminal_delivery() {
    fn remove(_: Request<'_>) -> Response<'static> {
        Response::deleted()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[1]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(get_obs).delete(remove))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (time, code, options) in [
        (0, Code::GET, &[Opt::observe_register()][..]),
        (1, Code::DELETE, &[][..]),
    ] {
        let (wire, n) = encode_wide_token(code, &["x"], options, 100 + time as u16, token);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(time).unwrap();
    }
    let key = ObserveKey::new(token, peer);
    let id = app.engine.lookup_observe(key).unwrap();
    let mut held = [None; profiles::Default::TX_DATAGRAM_SLOTS];
    for slot in &mut held {
        *slot = app.engine.acquire_tx();
    }
    assert_eq!(app.poll(2), Err(Error::Saturated));
    for slot in held.into_iter().flatten() {
        app.engine.release_tx(slot).unwrap();
    }
    app.transport_mut().send_n = 4; // Transport injects its explicit send error.
    for time in 3..15 {
        assert!(matches!(app.poll(time), Err(Error::Io(_))));
        let row = app.engine.observe_interest(id).unwrap();
        assert!(row.is_deleted() && row.is_pending());
        assert_eq!(row.seq(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
    app.transport_mut().send_n = 0;
    app.poll(15).unwrap();
    assert_eq!(last_wide(&app).code(), Code::NOT_FOUND);
    assert!(last_wide(&app).observe().is_none());
    assert!(app.engine.lookup_observe(key).is_none());
    assert_eq!(
        app.engine_mut().tx_occupied(),
        1,
        "terminal CON retains only delivery state"
    );
}

#[test]
fn failed_delete_keeps_observers_and_pending_non_hold_delays_successful_delete_notice() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static ALLOW: AtomicBool = AtomicBool::new(false);
    fn remove(_: Request<'_>) -> Response<'static> {
        if ALLOW.load(Ordering::SeqCst) {
            Response::deleted()
        } else {
            Response::new(Code::FORBIDDEN)
        }
    }
    ALLOW.store(false, Ordering::SeqCst);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[1]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(get_obs).delete(remove))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide_token(Code::GET, &["x"], &[Opt::observe_register()], 100, token);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    let (wire, n) = encode_wide_token(Code::DELETE, &["x"], &[], 101, token);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(last_wide(&app).code(), Code::FORBIDDEN);
    assert_eq!(
        app.notify(
            2,
            &["x"],
            Response::content(b"still there").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
    ALLOW.store(true, Ordering::SeqCst);
    app.transport_mut().send_n = 0;
    let (wire, n) = encode_wide_token(Code::DELETE, &["x"], &[], 102, token);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(3).unwrap();
    app.transport_mut().send_n = 0;
    app.poll(4).unwrap();
    assert_eq!(
        app.transport().send_n,
        0,
        "deletion does not discard prior NON pacing hold"
    );
    let wake = 2 + u64::from(ObserveTransmission::NON_TIMEOUT_MS);
    assert_eq!(app.next_poll_at(4), Some(wake));
    assert_eq!(app.next_poll_at(wake), Some(wake));
    app.poll(10_000).unwrap();
    assert_eq!(last_wide(&app).code(), Code::NOT_FOUND);
    assert_eq!(last_wide(&app).ty(), Type::Confirmable);
}

#[test]
fn terminal_notification_give_up_reclaims_delivery_and_unblocks_other_observers() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("x", get(get_obs))
        .route("other", get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for (i, path) in ["x", "other"].into_iter().enumerate() {
        let (wire, n) = encode_wide_token(
            Code::GET,
            &[path],
            &[Opt::observe_register()],
            100 + i as u16,
            Token::new(&[i as u8 + 1]).unwrap(),
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(i as u64).unwrap();
    }
    app.transport_mut().send_n = 0;
    assert_eq!(app.notify(10, &["x"], Response::not_found()).unwrap(), 1);
    assert!(!observe_live(&app, peer, Token::new(&[1]).unwrap()));
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    for time in [2010, 6010, 14010, 30010] {
        app.transport_mut().send_n = 0;
        app.poll(time).unwrap();
        assert_eq!(app.transport().send_n, 1);
        assert_eq!(last_wide(&app).code(), Code::NOT_FOUND);
        assert_eq!(
            app.notify(
                time,
                &["other"],
                Response::content(b"wait").content_format(ContentFormat::TEXT_PLAIN)
            )
            .unwrap(),
            0
        );
    }
    app.transport_mut().send_n = 0;
    app.poll(62010).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.transport().send_n, 0);
    assert_eq!(
        app.notify(
            62010,
            &["other"],
            Response::content(b"available").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
}

#[test]
fn failed_classic_continuations_retire_calls_and_bodies_immediately() {
    struct FaultIo {
        inbox: Option<(Endpoint, [u8; WIRE], usize)>,
        last: [u8; WIRE],
        len: usize,
        fail: bool,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            Ok(self.inbox.take().map(|(peer, wire, n)| {
                bytes[..n].copy_from_slice(&wire[..n]);
                (n, peer)
            }))
        }
        fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                return if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("continuation failure")
                };
            }
            self.last[..bytes.len()].copy_from_slice(bytes);
            self.len = bytes.len();
            Ok(bytes.len())
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for upload in [false, true] {
        for non in [false, true] {
            for short in [false, true] {
                let mut app = App::profile::<profiles::Default>()
                    .deterministic_for_tests()
                    .block_wise::<true>()
                    .allow_unprotected()
                    .bind(FaultIo {
                        inbox: None,
                        last: [0; WIRE],
                        len: 0,
                        fail: false,
                        short,
                    })
                    .unwrap();
                let other = app
                    .get("other")
                    .to(Endpoint::v4([192, 0, 2, 3], 5683))
                    .send(0)
                    .unwrap();
                for now in 1..=12 {
                    app.transport_mut().fail = false;
                    let request = if upload {
                        app.put("value").payload(&[7; 3000])
                    } else {
                        app.get("value")
                    };
                    let request = if non { request.non() } else { request };
                    let call = request.to(peer).send(now).unwrap();
                    let parsed = decode(&app.transport().last[..app.transport().len]).unwrap();
                    let block = if upload {
                        parsed.block1().unwrap().unwrap()
                    } else {
                        BlockValue::from_size(0, true, 16).unwrap()
                    }
                    .encode();
                    let opts = [if upload {
                        Opt::block1(&block)
                    } else {
                        Opt::block2(&block)
                    }];
                    let msg = Message::new(
                        if non {
                            Type::NonConfirmable
                        } else {
                            Type::Acknowledgement
                        },
                        if upload {
                            Code::CONTINUE
                        } else {
                            Code::CONTENT
                        },
                        parsed.message_id(),
                    )
                    .with_token(call.token())
                    .with_options(&opts)
                    .with_payload(if upload { &[][..] } else { &[5; 16][..] });
                    let mut wire = [0; WIRE];
                    let n = encode(&msg, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.transport_mut().fail = true;
                    assert!(app.poll(now).is_err());
                    assert_eq!(
                        app.take_response(call).unwrap().unwrap_err(),
                        crate::CallFailure::ContinuationFailed
                    );
                    assert!(app.take_response(call).is_none());
                    assert!(app.take_response(other).is_none());
                    assert_eq!(app.engine.tx_occupied(), 1);
                    assert_eq!(app.engine.rx_occupied(), 0);
                    for i in 0..app.engine.capacities().rx_body_slots.unwrap() {
                        assert!(
                            app.engine
                                .rx_body_transfer(crate::storage::SlotId::from_index(i))
                                .is_none()
                        );
                    }
                    for i in 0..app.engine.capacities().tx_body_slots.unwrap() {
                        assert!(
                            app.engine
                                .tx_body_transfer(crate::storage::SlotId::from_index(i))
                                .is_none()
                        );
                    }
                }
                app.transport_mut().fail = false;
                assert!(app.cancel(other));
                assert!(app.get("recovered").to(peer).send(20).is_ok());
            }
        }
    }
}

#[test]
fn failed_qblock2_window_continuations_retire_partial_representation() {
    struct FaultIo {
        inbox: Option<(Endpoint, [u8; WIRE], usize)>,
        last: [u8; WIRE],
        len: usize,
        fail: bool,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            Ok(self.inbox.take().map(|(peer, wire, n)| {
                bytes[..n].copy_from_slice(&wire[..n]);
                (n, peer)
            }))
        }
        fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                return if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("continuation failure")
                };
            }
            self.last[..bytes.len()].copy_from_slice(bytes);
            self.len = bytes.len();
            Ok(bytes.len())
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for non in [false, true] {
        for short in [false, true] {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .bind(FaultIo {
                    inbox: None,
                    last: [0; WIRE],
                    len: 0,
                    fail: false,
                    short,
                })
                .unwrap();
            let other = app
                .get("other")
                .to(Endpoint::v4([192, 0, 2, 3], 5683))
                .send(0)
                .unwrap();
            for now in 1..=12 {
                app.transport_mut().fail = false;
                let request = app.get("value").q_block2();
                let request = if non { request.non() } else { request };
                let call = request.to(peer).send(now).unwrap();
                for num in 0..10 {
                    let block = BlockValue::from_size(num, true, 16).unwrap().encode();
                    let size = crate::message::encode_uint(200);
                    let opts = [Opt::etag(b"repr"), Opt::size2(&size), Opt::q_block2(&block)];
                    let msg = Message::new(
                        Type::NonConfirmable,
                        Code::CONTENT,
                        MessageId::new(500 + num as u16),
                    )
                    .with_token(call.token())
                    .with_options(&opts)
                    .with_payload(&[5; 16]);
                    let mut wire = [0; WIRE];
                    let n = encode(&msg, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.transport_mut().fail = num == 9;
                    if num == 9 {
                        assert!(app.poll(now).is_err());
                    } else {
                        app.poll(now).unwrap();
                        assert!(app.take_response(call).is_none());
                    }
                }
                assert_eq!(
                    app.take_response(call).unwrap().unwrap_err(),
                    crate::CallFailure::ContinuationFailed
                );
                assert!(app.take_response(call).is_none());
                assert!(app.take_response(other).is_none());
                assert_eq!(app.engine.tx_occupied(), 1);
                assert_eq!(app.engine.rx_occupied(), 0);
                for i in 0..app.engine.capacities().rx_body_slots.unwrap() {
                    assert!(
                        app.engine
                            .rx_body_transfer(crate::storage::SlotId::from_index(i))
                            .is_none()
                    );
                }
                for i in 0..app.engine.capacities().tx_body_slots.unwrap() {
                    assert!(
                        app.engine
                            .tx_body_transfer(crate::storage::SlotId::from_index(i))
                            .is_none()
                    );
                }
            }
            app.transport_mut().fail = false;
            assert!(app.cancel(other));
            assert!(app.get("recovered").to(peer).send(20).is_ok());
        }
    }
}

#[test]
fn qblock2_repeated_selections_send_the_union_once() {
    repeated_q2_union(false);
}

#[test]
fn qblock2_repeated_selections_preserve_preloaded_body() {
    repeated_q2_union(true);
}

fn repeated_q2_union(cached: bool) {
    static BODY: [u8; 184] = [b'R'; 184];
    fn body(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let cases: &[(&[u8], &[u32])] = &[
        (&[0x80, 0xa0], &[8, 10]),
        (&[0x78, 0x80, 0x90], &[7, 8, 9]),
        (&[0x98, 0xa0, 0xb8], &[9, 10, 11]),
    ];
    for &(values, expected) in cases {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(body))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let before = if cached {
            let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
                .with_identity(crate::storage::BodyTag::new(b"v1").unwrap());
            let id = app.engine.start_q_block2(key, &BODY, 0).unwrap();
            for _ in 0..10 {
                app.engine.next_q_block2(id).unwrap();
            }
            Some((id, app.engine.tx_body_transfer(id).unwrap()))
        } else {
            None
        };
        let mut options = crate::message::OptionsBuilder::<4>::new();
        for v in values {
            options
                .push(Opt::opaque(
                    OptionNumber::Q_BLOCK2,
                    core::slice::from_ref(v),
                ))
                .unwrap();
        }
        let (wire, n) = encode_wide(Code::GET, &["large"], options.as_slice(), 0x3700);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        consume_q_empty_ack(&mut app, MessageId::new(0x3700));
        let first = expected.iter().take_while(|&&n| n < 10).count();
        assert_eq!(app.transport().send_n, first, "first NON response set");
        if first < expected.len() {
            assert_eq!(app.next_timeout(), Some(2000));
            app.poll(1999).unwrap();
            assert_eq!(app.transport().send_n, first);
            app.poll(2000).unwrap();
        }
        assert_eq!(app.transport().send_n, expected.len());
        for (index, &num) in expected.iter().enumerate() {
            let reply =
                decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
            let block = reply.q_block2().next().unwrap().unwrap();
            assert_eq!(reply.ty(), Type::NonConfirmable);
            assert_eq!(reply.token().as_bytes(), &[0xa1]);
            assert_eq!(block.num(), num);
            assert_eq!(
                reply.payload(),
                &BODY[num as usize * 16..((num as usize + 1) * 16).min(BODY.len())]
            );
            assert_eq!(reply.etag().next(), Some(&b"v1"[..]));
            assert_eq!(reply.size2(), Some(Ok(BODY.len() as u32)));
            if index > 0 {
                let previous = decode(
                    &app.transport().sends[index - 1][..app.transport().send_lens[index - 1]],
                )
                .unwrap();
                assert_ne!(reply.message_id(), previous.message_id());
            }
        }
        if let Some((id, before)) = before {
            assert_eq!(app.engine.tx_body_transfer(id), Some(before));
        } else {
            for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
                assert!(
                    app.engine
                        .tx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn qblock2_invalid_later_options_refuse_before_handler_and_preserve_cached_body() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn body(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&LARGE).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let cases: &[(&[u8], Code)] = &[
        (&[0x20, 0x10], Code::BAD_REQUEST), // Decreasing NUM.
        (&[0x20, 0x20], Code::BAD_REQUEST), // Duplicate NUM.
        (&[0x20, 0x31], Code::BAD_REQUEST), // Different SZX.
        (&[0x20, 0x37], Code::BAD_OPTION),  // Invalid datagram Q SZX.
    ];
    for &(values, expected) in cases {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(body))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
            .with_identity(crate::storage::BodyTag::new(b"v1").unwrap());
        let id = app.engine.start_q_block2(key, &LARGE, 0).unwrap();
        let before = app.engine.tx_body_transfer(id).unwrap();
        let mut options = crate::message::OptionsBuilder::<4>::new();
        for v in values {
            options
                .push(Opt::opaque(
                    OptionNumber::Q_BLOCK2,
                    core::slice::from_ref(v),
                ))
                .unwrap();
        }
        let (wire, n) = encode_wide(Code::GET, &["large"], options.as_slice(), 0x3800);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        assert_eq!(app.transport().send_n, 1);
        let reply = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(reply.code(), expected);
        assert!(reply.q_block2().next().is_none());
        assert_eq!(app.engine.tx_body_transfer(id), Some(before));
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
}

#[test]
fn qblock2_later_out_of_range_selection_is_preflighted_before_output() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("large", get(get_large))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    // Valid block 0 then invalid block 2 for 2000 bytes / 1024.
    let opts = [
        Opt::opaque(OptionNumber::Q_BLOCK2, &[0x06]),
        Opt::opaque(OptionNumber::Q_BLOCK2, &[0x26]),
    ];
    let (wire, n) = encode_wide(Code::GET, &["large"], &opts, 0x3900);
    app.transport_mut().inbox = Some((peer, wire, n));
    assert_eq!(
        app.poll(0),
        Err(Error::Block(crate::error::BlockTransferError::Gap))
    );
    assert_eq!(app.transport().send_n, 0);
    for index in 0..app.engine.capacities().tx_body_slots.unwrap() {
        assert!(
            app.engine
                .tx_body_transfer(crate::storage::SlotId::from_index(index))
                .is_none()
        );
    }
}

#[test]
fn qblock_options_refuse_mixed_classic_and_repeated_non_recovery_before_dispatch() {
    fn never(_: Request<'_>) -> Response<'static> {
        panic!("invalid block options reached handler")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let cases: &[&[(OptionNumber, &[u8])]] = &[
        &[
            (OptionNumber::Q_BLOCK1, &[0]),
            (OptionNumber::BLOCK2, &[0]),
            (OptionNumber::REQUEST_TAG, &[]),
        ],
        &[
            (OptionNumber::Q_BLOCK1, &[0]),
            (OptionNumber::BLOCK1, &[0]),
            (OptionNumber::REQUEST_TAG, &[]),
        ],
        &[(OptionNumber::BLOCK1, &[0]), (OptionNumber::Q_BLOCK2, &[0])],
        &[(OptionNumber::BLOCK2, &[0]), (OptionNumber::Q_BLOCK2, &[0])],
        &[
            (OptionNumber::Q_BLOCK1, &[0]),
            (OptionNumber::Q_BLOCK1, &[0]),
            (OptionNumber::REQUEST_TAG, &[]),
        ],
        &[
            (OptionNumber::OBSERVE, &[]),
            (OptionNumber::Q_BLOCK2, &[0x20]),
            (OptionNumber::Q_BLOCK2, &[0x30]),
        ],
        &[
            (OptionNumber::Q_BLOCK2, &[0x20]),
            (OptionNumber::Q_BLOCK2, &[0, 0, 0, 0]),
        ],
        &[
            (OptionNumber::Q_BLOCK2, &[0x20]),
            (OptionNumber::Q_BLOCK2, &[7]),
        ],
        &[
            (OptionNumber::Q_BLOCK2, &[0x20]),
            (OptionNumber::Q_BLOCK2, &[0x08]),
        ],
        &[
            (OptionNumber::Q_BLOCK2, &[0x08]),
            (OptionNumber::Q_BLOCK2, &[0x10]),
        ],
    ];
    for case in cases {
        let mut options = crate::message::OptionsBuilder::<4>::new();
        for &(number, value) in *case {
            options.push(Opt::opaque(number, value)).unwrap();
        }
        let (wire, n) = encode_wide(Code::GET, &["large"], options.as_slice(), 0x3a00);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(never))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        assert_eq!(app.transport().send_n, 1);
        assert_eq!(
            decode(&app.transport().sends[0][..app.transport().send_lens[0]])
                .unwrap()
                .code(),
            Code::BAD_OPTION
        );
    }
}

#[test]
fn qblock1_missing_required_metadata_is_bad_request_without_body_admission() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn handler(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let block = BlockValue::from_size(0, false, 16).unwrap().encode();
    let size = encode_uint(0);
    for has_tag in [false, true] {
        for has_size in [false, true] {
            let mut opts = OptionsBuilder::<4>::new();
            opts.push(Opt::q_block1(&block)).unwrap();
            if has_size {
                opts.push(Opt::size1(&size)).unwrap();
            }
            if has_tag {
                opts.push(Opt::request_tag(&[])).unwrap();
            }
            let (wire, n) = encode_wide(Code::PUT, &["upload"], opts.as_slice(), 0x3b00);
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .route("upload", put(handler))
                .allow_unprotected()
                .bind(WideLoopback::default())
                .unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(0).unwrap();
            assert_eq!(
                last_wide(&app).code(),
                if has_tag && has_size {
                    Code::CHANGED
                } else {
                    Code::BAD_REQUEST
                }
            );
            assert_eq!(app.transport().send_n, 1);
            for index in 0..app.engine.capacities().rx_body_slots.unwrap() {
                assert!(
                    app.engine
                        .rx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
}

#[test]
fn qblock1_con_ack_non_set_continue_and_final_handler_effect_are_distinct() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static BODY: [u8; 168] = [b'A'; 168];
    fn finish(request: Request<'_>) -> Response<'static> {
        assert_eq!(request.body(), Some(BODY.as_slice()));
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::changed()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for non in [false, true] {
        CALLS.store(0, Ordering::SeqCst);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(LED_PATH, put(finish))
            .allow_unprotected()
            .bind(Loopback::default())
            .unwrap();
        for num in 0..11 {
            let offset = num as usize * 16;
            let (mut wire, n) = encode_block_req(q_block1(
                &BODY[offset..(offset + 16).min(BODY.len())],
                num,
                num < 10,
                0x3c00 + num as u16,
                BODY.len() as u32,
            ));
            if non {
                wire[0] |= 0x10;
            }
            app.transport_mut().last_send = None;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(u64::from(num)).unwrap();
            if num == 10 {
                assert_eq!(last_reply(&app).code, Code::CHANGED);
            } else if non && num < 9 {
                assert!(app.transport().last_send.is_none());
            } else if non {
                let (_, wire, n) = app.transport().last_send.unwrap();
                let reply = decode(&wire[..n]).unwrap();
                assert_eq!(reply.code(), Code::CONTINUE);
                assert_eq!(reply.ty(), Type::NonConfirmable);
                let q = reply.q_block1().unwrap().unwrap();
                assert_eq!(q.encode().as_bytes(), &[0x98]); // NUM9/M1/SZX0.
                assert!(reply.block1().is_none());
                assert_eq!(reply.token(), Token::new(&[0xa1]).unwrap());
            } else {
                let (_, wire, n) = app.transport().last_send.unwrap();
                let ack = decode(&wire[..n]).unwrap();
                assert!(ack.is_empty_ack());
                assert_eq!(ack.message_id(), MessageId::new(0x3c00 + num as u16));
                assert_eq!(ack.token(), Token::EMPTY);
            }
            assert_eq!(CALLS.load(Ordering::SeqCst), usize::from(num == 10));
        }
    }
}

#[test]
fn qblock1_non_out_of_order_and_duplicate_payloads_wait_for_the_entire_set() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(|_| panic!("incomplete body dispatched")))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    for (index, num) in [0, 2, 3, 4, 5, 6, 7, 8, 9, 9, 1, 1].into_iter().enumerate() {
        let (mut wire, n) =
            encode_block_req(q_block1(&[b'A'; 16], num, true, 0x3d00 + index as u16, 176));
        wire[0] |= 0x10;
        app.transport_mut().last_send = None;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(index as u64).unwrap();
        if index < 10 {
            assert!(app.transport().last_send.is_none());
        } else {
            let (_, wire, n) = app.transport().last_send.unwrap();
            let reply = decode(&wire[..n]).unwrap();
            assert_eq!(reply.code(), Code::CONTINUE);
            assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
        }
    }
}

#[test]
fn qblock1_arrival_at_recovery_deadline_invalidates_old_missing_report() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for complete in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(LED_PATH, put(put_body))
            .allow_unprotected()
            .bind(Loopback::default())
            .unwrap();
        // NUM 0 and final NUM 3 leave holes 1 and 2.
        for (num, time) in [(0, 0), (3, 1)] {
            let (mut wire, n) =
                encode_block_req(q_block1(&[b'A'; 16], num, num != 3, 100 + num as u16, 64));
            wire[0] |= 0x10;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(time).unwrap();
        }
        if complete {
            let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 1, true, 101, 64));
            wire[0] |= 0x10;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(1).unwrap();
        }
        let due = 1 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
        let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 2, true, 102, 64));
        wire[0] |= 0x10;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().last_send = None;
        app.poll(due).unwrap();
        if complete {
            let reply = last_reply(&app);
            assert_eq!(reply.code, Code::CHANGED);
            assert_eq!(&reply.payload[..reply.payload_len], &[b'A'; 64]);
        } else {
            assert!(
                app.transport().last_send.is_none(),
                "stale missing report sent after arrival"
            );
            app.poll(due + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS) - 1)
                .unwrap();
            assert!(app.transport().last_send.is_none());
            app.poll(due + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
                .unwrap();
            let reply = last_reply(&app);
            assert_eq!(reply.code, Code::REQUEST_ENTITY_INCOMPLETE);
            let mut nums = [0; 4];
            let n = MissingBlocks::decode(&reply.payload[..reply.payload_len], &mut nums).unwrap();
            assert_eq!(&nums[..n], &[1]);
        }
    }
}

#[test]
fn qblock2_completion_at_recovery_deadline_does_not_send_obsolete_get() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("value").q_block2().non().to(peer).send(0).unwrap();
    app.transport_mut().send_n = 0;
    let due = 1 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    for (num, now) in [(0, 0), (2, 1), (1, due)] {
        let q = BlockValue::from_size(num, num != 2, 16).unwrap().encode();
        let size = encode_uint(48);
        let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&q)];
        let message = Message::new(
            Type::NonConfirmable,
            Code::CONTENT,
            MessageId::new(100 + num as u16),
        )
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(&[b'A'; 16]);
        let mut wire = [0; WIRE];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(now).unwrap();
        assert_eq!(
            app.transport().send_n,
            0,
            "completed body must not trigger stale recovery"
        );
    }
    let reply = app.take_response(call).unwrap().unwrap();
    assert_eq!(reply.body(), Some(&[b'A'; 48][..]));
}

#[test]
fn observe_reregistration_does_not_inherit_a_replaced_rows_due_notification() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for replacement in ["first", "second"] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .route("first", get(get_obs).observe(obs_snapshot))
            .route("second", get(get_obs).observe(obs_snapshot))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let (wire, n) = encode_wide(Code::GET, &["first"], &[Opt::observe_register()], 100);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        // Force replacement to reuse the released row rather than an empty
        // slot elsewhere in the table.
        for index in 1..app.engine().capacities().observe_entries {
            let token = Token::new(&[index as u8, 0x55]).unwrap();
            assert!(
                app.engine_mut()
                    .insert_observe(crate::storage::ObserveInterest::new(token, peer))
                    .is_some()
            );
        }
        assert_eq!(app.signal(&["first"]), 1);
        let (wire, n) = encode_wide(Code::GET, &[replacement], &[Opt::observe_register()], 101);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(10).unwrap();
        assert_eq!(
            app.transport().send_n,
            1,
            "old scheduled slot notified the replacement row"
        );
        let refreshed = u32::from(replacement == "first");
        assert_eq!(last_wide(&app).observe(), Some(Ok(refreshed)));
        assert_eq!(app.signal(&[replacement]), 1);
        app.transport_mut().send_n = 0;
        app.poll(11).unwrap();
        assert_eq!(app.transport().send_n, 1);
        assert_eq!(last_wide(&app).observe(), Some(Ok(refreshed + 1)));
    }
}

#[test]
fn observe_signal_survives_unrelated_ingress_response_send_failure() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("obs", get(get_obs).observe(obs_snapshot))
        .route("plain", get(get_temp))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let token = Token::new(&[0xa1]).unwrap();
    let (wire, n) = encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 100);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(app.signal(&["obs"]), 1);
    let id = app
        .engine()
        .lookup_observe(ObserveKey::new(token, peer))
        .unwrap();
    let (wire, n) = encode_wide(Code::GET, &["plain"], &[], 101);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().send_n = 4; // Fail the unrelated response before notify.
    assert!(matches!(app.poll(10), Err(Error::Io(_))));
    let row = app.engine().observe_interest(id).unwrap();
    assert!(row.is_pending());
    assert_eq!(row.seq(), 0);
    app.transport_mut().send_n = 0;
    app.poll(11).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(last_wide(&app).observe(), Some(Ok(1)));
    assert_eq!(last_wide(&app).payload(), b"obs-snap");
}

#[test]
fn qblock1_last_hole_at_give_up_deadline_completes_before_reclamation() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for arrival in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(LED_PATH, put(put_body))
            .allow_unprotected()
            .bind(Loopback::default())
            .unwrap();
        for (num, payload) in [(0, &[b'A'; 16][..]), (2, &[b'A'; 8][..])] {
            let (mut wire, n) =
                encode_block_req(q_block1(payload, num, num == 0, 100 + num as u16, 40));
            wire[0] |= 0x10;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(0).unwrap();
        }
        let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
            .with_identity(crate::storage::BodyTag::new(b"upload-1").unwrap());
        let id = app.engine().lookup_rx_body(key).unwrap();
        for _ in 0..QBlockTransmission::NON_MAX_RETRANSMIT {
            let due = app
                .engine()
                .rx_body_transfer(id)
                .unwrap()
                .q_receive()
                .unwrap()
                .next_timeout_ms();
            app.poll(due).unwrap();
            assert_eq!(last_reply(&app).code, Code::REQUEST_ENTITY_INCOMPLETE);
        }
        let due = app
            .engine()
            .rx_body_transfer(id)
            .unwrap()
            .q_receive()
            .unwrap()
            .next_timeout_ms();
        app.transport_mut().last_send = None;
        if arrival {
            let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 1, true, 101, 40));
            wire[0] |= 0x10;
            app.transport_mut().inbox = Some((peer, wire, n));
        }
        app.poll(due).unwrap();
        if arrival {
            let reply = last_reply(&app);
            assert_eq!(reply.code, Code::CHANGED);
            assert_eq!(&reply.payload[..reply.payload_len], &[b'A'; 40]);
        } else {
            assert!(app.transport().last_send.is_none());
        }
        assert!(app.engine().lookup_rx_body(key).is_none());
    }
}

#[test]
fn qblock2_give_up_retires_call_and_preserves_other_calls_and_reused_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for arrival in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let call = app.get("value").q_block2().non().to(peer).send(0).unwrap();
        let other = app.get("other").q_block2().non().to(peer).send(0).unwrap();
        // Keep the partial reply fresh past retry exhaustion at 124 s.
        let age = encode_uint(180);
        for num in [0, 2] {
            let q = BlockValue::from_size(num, num == 0, 16).unwrap().encode();
            let size = encode_uint(48);
            let opts = [
                Opt::etag(b"v1"),
                Opt::max_age(&age),
                Opt::size2(&size),
                Opt::q_block2(&q),
            ];
            let message = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(100 + num as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[b'A'; 16]);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(0).unwrap();
        }
        let id = (0..app.engine().capacities().rx_body_slots.unwrap())
            .map(crate::storage::SlotId::from_index)
            .find(|id| app.engine().rx_body_transfer(*id).is_some())
            .unwrap();
        for _ in 0..QBlockTransmission::NON_MAX_RETRANSMIT {
            let due = app
                .engine()
                .rx_body_transfer(id)
                .unwrap()
                .q_receive()
                .unwrap()
                .next_timeout_ms();
            app.transport_mut().send_n = 0;
            app.poll(due).unwrap();
            assert_eq!(app.transport().send_n, 1);
            assert!(app.take_response(call).is_none());
        }
        let due = app
            .engine()
            .rx_body_transfer(id)
            .unwrap()
            .q_receive()
            .unwrap()
            .next_timeout_ms();
        app.transport_mut().send_n = 0;
        if arrival {
            let q = BlockValue::from_size(1, true, 16).unwrap().encode();
            let size = encode_uint(48);
            let opts = [
                Opt::etag(b"v1"),
                Opt::max_age(&age),
                Opt::size2(&size),
                Opt::q_block2(&q),
            ];
            let message = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(101))
                .with_token(call.token())
                .with_options(&opts)
                .with_payload(&[b'A'; 16]);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
        }
        app.poll(due).unwrap();
        assert_eq!(app.transport().send_n, 0);
        assert!(app.take_response(other).is_none());
        // Complete another body before consuming the old call's outcome.
        let q = BlockValue::from_size(0, false, 16).unwrap().encode();
        let size = encode_uint(16);
        let opts = [Opt::etag(b"v2"), Opt::size2(&size), Opt::q_block2(&q)];
        let message = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(200))
            .with_token(other.token())
            .with_options(&opts)
            .with_payload(&[b'B'; 16]);
        let mut wire = [0; WIRE];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(due + 1).unwrap();
        let outcome = app.take_response(call).expect("terminal outcome");
        if arrival {
            assert_eq!(outcome.unwrap().body(), Some(&[b'A'; 48][..]));
        } else {
            assert_eq!(outcome.unwrap_err(), crate::CallFailure::TimedOut);
        }
        assert_eq!(
            app.take_response(other).unwrap().unwrap().body(),
            Some(&[b'B'; 16][..])
        );
        assert!(app.take_response(call).is_none());
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn qblock1_confirmable_upload_waits_for_matching_ack_between_payloads() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app
        .put("upload")
        .q_block1()
        .request_tag(crate::storage::BodyTag::new(b"qcon").unwrap())
        .payload(&LARGE)
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(app.transport().send_n, 1, "one outstanding CON payload");
    let first = last_wide(&app);
    assert_eq!(first.ty(), Type::Confirmable);
    assert_eq!(first.q_block1().unwrap().unwrap().num(), 0);
    assert_eq!(first.payload(), &LARGE[..1024]);
    let mid = first.message_id();
    let mut final_mid = mid;
    for (from, ack_mid, advances) in [
        (Endpoint::v4([192, 0, 2, 9], 5683), mid, false),
        (peer, MessageId::new(mid.get().wrapping_add(10)), false),
        (peer, mid, true),
        (peer, mid, false),
    ] {
        app.transport_mut().send_n = 0;
        let mut wire = [0; WIRE];
        let n = encode(&Message::empty_ack(ack_mid), &mut wire).unwrap();
        app.transport_mut().inbox = Some((from, wire, n));
        app.poll(1).unwrap();
        assert_eq!(app.transport().send_n, usize::from(advances));
        if advances {
            let next = last_wide(&app);
            assert_eq!(next.ty(), Type::Confirmable);
            assert_ne!(next.message_id(), mid);
            final_mid = next.message_id();
            assert_eq!(next.q_block1().unwrap().unwrap().num(), 1);
            assert!(!next.q_block1().unwrap().unwrap().more());
            assert_eq!(next.payload(), &LARGE[1024..]);
        }
        assert!(app.take_response(call).is_none());
        assert_eq!(app.engine_mut().tx_occupied(), 1);
    }
    let final_reply =
        Message::new(Type::Acknowledgement, Code::CHANGED, final_mid).with_token(call.token());
    let mut wire = [0; WIRE];
    let n = encode(&final_reply, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::CHANGED
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    for index in 0..app.engine().capacities().tx_body_slots.unwrap() {
        assert!(
            app.engine()
                .tx_body_transfer(crate::storage::SlotId::from_index(index))
                .is_none()
        );
    }
}

#[test]
fn qblock1_confirmable_continuation_failures_release_only_the_upload() {
    struct FaultIo {
        pipe: WideLoopback,
        fail: bool,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.pipe.recv(out)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("injected continuation failure")
                }
            } else {
                self.pipe.send(peer, bytes)
            }
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for short in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(FaultIo {
                pipe: WideLoopback::default(),
                fail: false,
                short,
            })
            .unwrap();
        let other = app
            .get("other")
            .to(Endpoint::v4([192, 0, 2, 9], 5683))
            .send(0)
            .unwrap();
        for now in 1..13 {
            app.transport_mut().pipe.send_n = 0;
            app.transport_mut().fail = false;
            let call = app
                .put("upload")
                .q_block1()
                .request_tag(crate::storage::BodyTag::new(b"tag").unwrap())
                .payload(&LARGE)
                .to(peer)
                .send(now)
                .unwrap();
            let mid = decode(&app.transport().pipe.sends[0][..app.transport().pipe.send_lens[0]])
                .unwrap()
                .message_id();
            let mut wire = [0; WIRE];
            let n = encode(&Message::empty_ack(mid), &mut wire).unwrap();
            app.transport_mut().pipe.inbox = Some((peer, wire, n));
            app.transport_mut().fail = true;
            assert!(app.poll(now).is_err());
            assert_eq!(
                app.take_response(call).unwrap().unwrap_err(),
                crate::CallFailure::ContinuationFailed
            );
            assert!(app.take_response(other).is_none());
            assert_eq!(app.engine_mut().tx_occupied(), 1);
            assert_eq!(app.engine_mut().rx_occupied(), 0);
            for index in 0..app.engine().capacities().tx_body_slots.unwrap() {
                assert!(
                    app.engine()
                        .tx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn qblock1_confirmable_upload_advances_across_a_full_acknowledged_set() {
    struct LargeUpload;
    impl MemoryProfile for LargeUpload {
        type Token = crate::message::Token;
        const RX_DATAGRAM_SLOTS: usize = 4;
        const RX_DATAGRAM_BYTES: usize = WIRE;
        const TX_DATAGRAM_SLOTS: usize = 4;
        const TX_DATAGRAM_BYTES: usize = WIRE;
        const DEDUP_ENTRIES: usize = 8;
        const OBSERVE_ENTRIES: usize = 4;
        const RX_BODY_SLOTS: usize = 2;
        const RX_BODY_BYTES: usize = 4096;
        const TX_BODY_SLOTS: usize = 2;
        const TX_BODY_BYTES: usize = 12288;
        type RxDatagram = <profiles::Default as MemoryProfile>::RxDatagram;
        type TxDatagram = <profiles::Default as MemoryProfile>::TxDatagram;
        type RxBody = <profiles::Default as MemoryProfile>::RxBody;
        type TxBody = crate::storage::BodyPool<2, 12288>;
        type Dedup = <profiles::Default as MemoryProfile>::Dedup;
        type Observe = <profiles::Default as MemoryProfile>::Observe;
        type Exchange = <profiles::Default as MemoryProfile>::Exchange;
        type RxScratch = <profiles::Default as MemoryProfile>::RxScratch;
        type ResidentRxScratch = <profiles::Default as MemoryProfile>::ResidentRxScratch;
        type TxScratch = <profiles::Default as MemoryProfile>::TxScratch;
    }
    static BODY: [u8; 11000] = [b'Q'; 11000];
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<LargeUpload>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app
        .put("upload")
        .q_block1()
        .request_tag(crate::storage::BodyTag::new(b"tag").unwrap())
        .payload(&BODY)
        .to(peer)
        .send(0)
        .unwrap();
    for num in 0..11 {
        assert_eq!(app.transport().send_n, 1);
        assert_eq!(app.engine_mut().tx_occupied(), 1);
        let request = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(request.ty(), Type::Confirmable);
        assert_eq!(request.q_block1().unwrap().unwrap().num(), num);
        let offset = num as usize * 1024;
        assert_eq!(
            request.payload(),
            &BODY[offset..(offset + 1024).min(BODY.len())]
        );
        let message = if num == 10 {
            Message::new(Type::Acknowledgement, Code::CHANGED, request.message_id())
                .with_token(call.token())
        } else {
            Message::empty_ack(request.message_id())
        };
        let mut wire = [0; WIRE];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(num) + 1).unwrap();
    }
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::CHANGED
    );
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn qblock2_confirmable_request_gets_empty_ack_then_all_non_payloads() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn body(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&LARGE).etag(b"v1")
    }
    fn separate_body(request: Request<'_>) -> Response<'static> {
        body(request).separate()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for (non, separate) in [(false, false), (true, false), (false, true), (true, true)] {
        CALLS.store(0, Ordering::SeqCst);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(
                "large",
                if separate {
                    get(separate_body)
                } else {
                    get(body)
                },
            )
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let q = BlockValue::from_size(0, true, 1024).unwrap().encode();
        let (mut wire, n) = encode_wide(Code::GET, &["large"], &[Opt::q_block2(&q)], 0x1234);
        if non {
            wire[0] |= 0x10;
        }
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        let skip = usize::from(!non);
        assert_eq!(app.transport().send_n, 2 + skip);
        if !non {
            let ack = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
            assert!(ack.is_empty_ack());
            assert_eq!(ack.message_id(), MessageId::new(0x1234));
        }
        for index in 0..2 {
            let response = decode(
                &app.transport().sends[index + skip][..app.transport().send_lens[index + skip]],
            )
            .unwrap();
            assert_eq!(response.ty(), Type::NonConfirmable);
            assert_eq!(
                response.q_block2().next().unwrap().unwrap().num(),
                index as u32
            );
            assert_eq!(
                response.payload(),
                &LARGE[index * 1024..((index + 1) * 1024).min(LARGE.len())]
            );
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        if !non {
            app.transport_mut().send_n = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(1).unwrap();
            assert_eq!(app.transport().send_n, 1);
            assert!(last_wide(&app).is_empty_ack());
            assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn qblock1_cancelled_upload_resets_the_missing_report_and_releases_both_owners() {
    static BODY: [u8; 3000] = [b'Q'; 3000];
    let uploader = Endpoint::v4([192, 0, 2, 1], 5683);
    let receiver = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut server = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("upload", put(|_| panic!("incomplete body")))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let mut client = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let tag = crate::storage::BodyTag::new(b"missing").unwrap();
    let call = client
        .put("upload")
        .q_block1()
        .non()
        .request_tag(tag)
        .payload(&BODY)
        .to(receiver)
        .send(0)
        .unwrap();
    let send = client.transport();
    assert_eq!(send.send_n, 3);
    server.transport_mut().inbox = Some((uploader, send.sends[0], send.send_lens[0]));
    server.poll(0).unwrap();
    let key = BlockKey::new(call.token(), uploader).with_identity(tag);
    assert!(server.engine().lookup_rx_body(key).is_some());
    assert!(client.cancel(call));
    assert!(matches!(
        client.take_response(call),
        Some(Err(crate::CallFailure::Cancelled))
    ));
    client.transport_mut().send_n = 0;
    let due = u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    server.poll(due).unwrap();
    let report = last_wide(&server);
    assert_eq!(report.code(), Code::REQUEST_ENTITY_INCOMPLETE);
    assert_eq!(
        report.content_format(),
        Some(Ok(ContentFormat::MISSING_BLOCKS))
    );
    let mid = report.message_id();
    let send = server.transport();
    client.transport_mut().inbox = Some((receiver, send.sends[0], send.send_lens[0]));
    client.poll(due).unwrap();
    assert_eq!(client.transport().send_n, 1);
    assert!(last_wide(&client).is_empty_rst());
    assert_eq!(last_wide(&client).message_id(), mid);
    let send = client.transport();
    server.transport_mut().inbox = Some((uploader, send.sends[0], send.send_lens[0]));
    server.poll(due + 1).unwrap();
    assert!(server.engine().lookup_rx_body(key).is_none());
    assert_eq!(client.engine().tx_body_occupied_hint(), Some(0));
    server.poll(3 * due).unwrap();
    assert_eq!(server.transport().send_n, 1);
}

#[test]
fn qblock1_reset_matches_only_the_current_report_and_peer() {
    let uploader = Endpoint::v4([192, 0, 2, 1], 5683);
    let stranger = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(put_body))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    let (mut first, n) = encode_block_req(q_block1(&[1; 16], 0, true, 100, 48));
    first[0] |= 0x10;
    let key = BlockKey::new(decode(&first[..n]).unwrap().token(), uploader)
        .with_identity(crate::storage::BodyTag::new(b"upload-1").unwrap());
    app.transport_mut().inbox = Some((uploader, first, n));
    app.poll(0).unwrap();
    let due = u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    app.poll(due).unwrap();
    let (_, sent, len) = app.transport_mut().last_send.take().unwrap();
    let original = decode(&sent[..len]).unwrap().message_id();
    // Accepting another payload retires the old report even with holes left.
    let (mut second, n2) = encode_block_req(q_block1(&[2; 16], 1, true, 101, 48));
    second[0] |= 0x10;
    app.transport_mut().inbox = Some((uploader, second, n2));
    app.poll(due + 1).unwrap();
    let mut wire = [0; 256];
    let len = encode(&Message::empty_rst(original), &mut wire).unwrap();
    app.transport_mut().inbox = Some((uploader, wire, len));
    app.poll(due + 2).unwrap();
    assert!(app.engine().lookup_rx_body(key).is_some());
    let now = 2 * due + 1;
    app.poll(now).unwrap();
    let (_, sent, len) = app.transport_mut().last_send.take().unwrap();
    let current = decode(&sent[..len]).unwrap().message_id();
    assert_ne!(current, original);
    for (from, control) in [
        (uploader, Message::empty_rst(original)),
        (uploader, Message::empty_ack(current)),
        (stranger, Message::empty_rst(current)),
    ] {
        let len = encode(&control, &mut wire).unwrap();
        app.transport_mut().inbox = Some((from, wire, len));
        app.poll(now + 1).unwrap();
        assert!(app.engine().lookup_rx_body(key).is_some());
    }
    // A successful retry supersedes its predecessor even with no progress.
    let now = now + 2 * due;
    app.poll(now).unwrap();
    let (_, sent, len) = app.transport_mut().last_send.take().unwrap();
    let retry = decode(&sent[..len]).unwrap().message_id();
    assert_ne!(retry, current);
    let len = encode(&Message::empty_rst(current), &mut wire).unwrap();
    app.transport_mut().inbox = Some((uploader, wire, len));
    app.poll(now + 1).unwrap();
    assert!(app.engine().lookup_rx_body(key).is_some());
    let len = encode(&Message::empty_rst(retry), &mut wire).unwrap();
    app.transport_mut().inbox = Some((uploader, wire, len));
    app.poll(now + 2).unwrap();
    assert!(app.engine().lookup_rx_body(key).is_none());
    // Delayed duplicate Reset must not delete a new occupant of the slot.
    let (mut fresh, len_fresh) = encode_block_req(q_block1(&[4; 16], 0, true, 102, 48));
    fresh[0] |= 0x10;
    app.transport_mut().inbox = Some((uploader, fresh, len_fresh));
    app.poll(now + 3).unwrap();
    app.transport_mut().inbox = Some((uploader, wire, len));
    app.poll(now + 4).unwrap();
    assert!(app.engine().lookup_rx_body(key).is_some());
}

#[test]
fn qblock1_missing_report_reissues_exact_ranges_and_retains_upload_until_final_response() {
    static BODY: [u8; 3000] = [b'Q'; 3000];
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let tag = crate::storage::BodyTag::new(b"missing").unwrap();
    let call = app
        .put("upload")
        .q_block1()
        .non()
        .request_tag(tag)
        .query("x=1")
        .query("")
        .accept(ContentFormat::OCTET_STREAM)
        .content_format(ContentFormat::OCTET_STREAM)
        .echo(EchoOpt::new(b"challenge").unwrap())
        .payload(&BODY)
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(app.transport().send_n, 3);
    let key = BlockKey::new(call.token(), peer).with_identity(tag);
    let id = app.engine().lookup_tx_body(key).unwrap();
    let before = app.engine().tx_body_transfer(id).unwrap();
    app.transport_mut().send_n = 0;
    let cf = ContentFormat::MISSING_BLOCKS.encode();
    let opts = [Opt::content_format(&cf)];
    let report = Message::new(
        Type::NonConfirmable,
        Code::REQUEST_ENTITY_INCOMPLETE,
        MessageId::new(500),
    )
    .with_token(call.token())
    .with_options(&opts)
    .with_payload(&[0, 2]);
    let mut wire = [0; WIRE];
    let n = encode(&report, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(app.transport().send_n, 2);
    for (index, num) in [0, 2].into_iter().enumerate() {
        let request =
            decode(&app.transport().sends[index][..app.transport().send_lens[index]]).unwrap();
        assert_eq!(request.ty(), Type::NonConfirmable);
        assert_eq!(request.code(), Code::PUT);
        assert_eq!(request.token(), call.token());
        assert_eq!(request.uri_path().next(), Some(Ok("upload")));
        let mut queries = request.uri_query();
        assert_eq!(queries.next(), Some(Ok("x=1")));
        assert_eq!(queries.next(), Some(Ok("")));
        assert!(queries.next().is_none());
        assert_eq!(request.accept(), Some(Ok(ContentFormat::OCTET_STREAM)));
        assert_eq!(
            request.content_format(),
            Some(Ok(ContentFormat::OCTET_STREAM))
        );
        assert_eq!(request.echo(), Some(&b"challenge"[..]));
        assert_eq!(request.request_tag().next(), Some(&b"missing"[..]));
        assert_eq!(request.size1(), Some(Ok(3000)));
        let block = request.q_block1().unwrap().unwrap();
        assert_eq!(block.num(), num);
        assert_eq!(block.more(), num == 0);
        assert_eq!(block.szx(), 6);
        let offset = num as usize * 1024;
        assert_eq!(
            request.payload(),
            &BODY[offset..(offset + 1024).min(BODY.len())]
        );
    }
    // Only report history may change. Reissuing ranges never advances a set.
    let retained = app.engine().tx_body_transfer(id).unwrap();
    assert_eq!(retained.next_num(), before.next_num());
    assert_eq!(retained.window_mask(), before.window_mask());
    let mut expected = before;
    assert_eq!(expected.admit_q1_repair(MessageId::new(500)), Ok(true));
    assert_eq!(retained, expected);
    assert!(app.take_response(call).is_none());
    let reply = Message::new(Type::NonConfirmable, Code::CHANGED, MessageId::new(501))
        .with_token(call.token());
    let n = encode(&reply, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::CHANGED
    );
    assert!(app.engine().lookup_tx_body(key).is_none());
}

#[test]
fn qblock1_invalid_missing_reports_are_silent_and_preserve_later_recovery() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let tag = crate::storage::BodyTag::new(b"tag").unwrap();
    let call = app
        .put("upload")
        .q_block1()
        .non()
        .request_tag(tag)
        .payload(&[7; 3000])
        .to(peer)
        .send(0)
        .unwrap();
    let id = app
        .engine()
        .lookup_tx_body(BlockKey::new(call.token(), peer).with_identity(tag))
        .unwrap();
    let before = app.engine().tx_body_transfer(id);
    let invalid: &[&[u8]] = &[
        &[],
        &[1, 1],
        &[2, 1],
        &[0, 3],
        &[0, 0x18],
        &[0x81, 1],
        &[0x20],
        &[0xfa, 0, 0, 0, 0],
        &[0x1a, 0xff, 0xff, 0xff, 0xff],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    ];
    let cf = ContentFormat::MISSING_BLOCKS.encode();
    let opts = [Opt::content_format(&cf)];
    let mut wire = [0; WIRE];
    for (index, payload) in invalid.iter().enumerate() {
        let report = Message::new(
            Type::NonConfirmable,
            Code::REQUEST_ENTITY_INCOMPLETE,
            MessageId::new(500 + index as u16),
        )
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(payload);
        let n = encode(&report, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(index as u64).unwrap();
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine().tx_body_transfer(id), before);
        assert!(app.take_response(call).is_none());
    }
    let unknown = Token::new(b"wrong").unwrap();
    let repeated = [Opt::content_format(&cf), Opt::content_format(&cf)];
    for (options, payload) in [
        (&opts[..], &[2, 1][..]),
        (&opts[..], &[][..]),
        (&[][..], &[1][..]),
        (&repeated[..], &[1][..]),
    ] {
        let report = Message::new(
            Type::NonConfirmable,
            Code::REQUEST_ENTITY_INCOMPLETE,
            MessageId::new(549),
        )
        .with_token(unknown)
        .with_options(options)
        .with_payload(payload);
        let n = encode(&report, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(10).unwrap();
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine().tx_body_transfer(id), before);
    }
    for (from, token) in [
        (Endpoint::v4([192, 0, 2, 9], 5683), call.token()),
        (peer, unknown),
    ] {
        let report = Message::new(
            Type::NonConfirmable,
            Code::REQUEST_ENTITY_INCOMPLETE,
            MessageId::new(550),
        )
        .with_token(token)
        .with_options(&opts)
        .with_payload(&[1]);
        let n = encode(&report, &mut wire).unwrap();
        app.transport_mut().inbox = Some((from, wire, n));
        app.poll(11).unwrap();
        // A valid report for an unknown (peer, token) is reset. It cannot
        // cause a reissue on the still-live upload or change its occupancy.
        assert_eq!(app.transport().send_n, 1);
        assert!(last_wide(&app).is_empty_rst());
        assert_eq!(last_wide(&app).message_id(), MessageId::new(550));
        app.transport_mut().send_n = 0;
        assert_eq!(app.engine().tx_body_transfer(id), before);
    }
    let report = Message::new(
        Type::NonConfirmable,
        Code::REQUEST_ENTITY_INCOMPLETE,
        MessageId::new(560),
    )
    .with_token(call.token())
    .with_options(&opts)
    .with_payload(&[1]);
    let n = encode(&report, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(12).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(last_wide(&app).q_block1().unwrap().unwrap().num(), 1);
    assert!(app.take_response(call).is_none());
    // A fresh report can still request the same range after a lost repair.
    // A delayed copy of either report cannot trigger another transmission.
    for (mid, sends) in [
        (0, 1),
        (560, 0),
        (u16::MAX, 1),
        (0, 0),
        (u16::MAX, 0),
        (1, 1),
        (2, 1),
        (3, 1),
        (560, 0),
        (0, 0),
        (3, 0),
    ] {
        let report = Message::new(
            Type::NonConfirmable,
            Code::REQUEST_ENTITY_INCOMPLETE,
            MessageId::new(mid),
        )
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(&[1]);
        let n = encode(&report, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(12).unwrap();
        assert_eq!(app.transport().send_n, sends);
        assert!(app.take_response(call).is_none());
    }
    // An ordinary 4.08 without the missing-blocks format remains a final error.
    let reply = Message::new(
        Type::NonConfirmable,
        Code::REQUEST_ENTITY_INCOMPLETE,
        MessageId::new(561),
    )
    .with_token(call.token());
    let n = encode(&reply, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(13).unwrap();
    assert_eq!(
        app.take_response(call).unwrap().unwrap().code(),
        Code::REQUEST_ENTITY_INCOMPLETE
    );
    assert!(app.engine().tx_body_transfer(id).is_none());
}

#[test]
fn qblock1_report_capacity_preserves_options_then_refuses_and_reuses() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let tag = crate::storage::BodyTag::new(b"tag").unwrap();
    let number = Experimental::new().number();
    let value = [0x5a; 460];
    let controls = [Opt::new(number, &value)];
    let cf = ContentFormat::MISSING_BLOCKS.encode();
    let opts = [Opt::content_format(&cf)];
    // The saved FETCH header and elective option use 4 + 5 + 460 bytes.
    // Leave an odd byte at the end and exercise the counter bound separately.
    for (options, limit) in [(&controls[..], 5 + (512 - 469) / 2), (&[][..], 255)] {
        app.transport_mut().send_n = 0;
        let call = app
            .put("upload")
            .q_block1()
            .non()
            .request_tag(tag)
            .custom_options(options)
            .payload(&[7; 1850])
            .to(peer)
            .send(0)
            .unwrap();
        let key = BlockKey::new(call.token(), peer).with_identity(tag);
        for (mid, fresh) in (0..limit).map(|id| (id, true)).chain([
            (0, false),
            (5, false),
            (limit - 1, false),
            (limit, true),
        ]) {
            let report = Message::new(
                Type::NonConfirmable,
                Code::REQUEST_ENTITY_INCOMPLETE,
                MessageId::new(mid),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[1]);
            let mut wire = [0; WIRE];
            let n = encode(&report, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.transport_mut().send_n = 0;
            let result = app.poll(1);
            if mid == limit {
                assert!(matches!(
                    result,
                    Err(Error::Block(crate::error::BlockTransferError::Overflow))
                ));
                assert_eq!(app.transport().send_n, 0);
                break;
            }
            result.unwrap();
            assert_eq!(app.transport().send_n, usize::from(fresh));
            if fresh {
                let repair = last_wide(&app);
                assert_eq!(
                    repair.get_option(number).map(Opt::value),
                    options.first().map(|o| o.value())
                );
                assert_eq!(repair.q_block1().unwrap().unwrap().num(), 1);
            }
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::ContinuationFailed
        );
        assert!(app.engine().lookup_tx_body(key).is_none());
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn qblock1_missing_reissue_send_failures_retire_partial_output_and_preserve_other_call() {
    struct FaultIo {
        pipe: WideLoopback,
        count: usize,
        fail_at: usize,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.pipe.recv(out)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            self.count += 1;
            if self.count == self.fail_at {
                if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("reissue failure")
                }
            } else {
                self.pipe.send(peer, bytes)
            }
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for short in [false, true] {
        for fail_at in [1, 2] {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .bind(FaultIo {
                    pipe: WideLoopback::default(),
                    count: 0,
                    fail_at: usize::MAX,
                    short,
                })
                .unwrap();
            let other = app
                .get("other")
                .to(Endpoint::v4([192, 0, 2, 9], 5683))
                .send(0)
                .unwrap();
            for now in 1..13 {
                app.transport_mut().pipe.send_n = 0;
                app.transport_mut().fail_at = usize::MAX;
                let call = app
                    .put("upload")
                    .q_block1()
                    .non()
                    .request_tag(crate::storage::BodyTag::new(b"tag").unwrap())
                    .payload(&[7; 3000])
                    .to(peer)
                    .send(now)
                    .unwrap();
                let cf = ContentFormat::MISSING_BLOCKS.encode();
                let opts = [Opt::content_format(&cf)];
                let message = Message::new(
                    Type::NonConfirmable,
                    Code::REQUEST_ENTITY_INCOMPLETE,
                    MessageId::new(500 + now as u16),
                )
                .with_token(call.token())
                .with_options(&opts)
                .with_payload(&[0, 2]);
                let mut wire = [0; WIRE];
                let n = encode(&message, &mut wire).unwrap();
                app.transport_mut().pipe.inbox = Some((peer, wire, n));
                app.transport_mut().pipe.send_n = 0;
                app.transport_mut().count = 0;
                app.transport_mut().fail_at = fail_at;
                assert!(app.poll(now).is_err());
                assert_eq!(app.transport().pipe.send_n, fail_at - 1);
                assert_eq!(
                    app.take_response(call).unwrap().unwrap_err(),
                    crate::CallFailure::ContinuationFailed
                );
                assert!(app.take_response(other).is_none());
                assert_eq!(app.engine_mut().tx_occupied(), 1);
                assert_eq!(app.engine_mut().rx_occupied(), 0);
                for index in 0..app.engine().capacities().tx_body_slots.unwrap() {
                    assert!(
                        app.engine()
                            .tx_body_transfer(crate::storage::SlotId::from_index(index))
                            .is_none()
                    );
                }
            }
        }
    }
}

#[test]
fn con_qblock2_observe_crosses_windows_without_pull_and_keeps_duplicate_blocks() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .full_responses()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app
        .get("obs")
        .observe()
        .q_block2()
        .to(peer)
        .send(0)
        .unwrap();
    let request_mid = last_wide(&app).message_id();
    let format = encode_uint(42);
    let options = [Opt::observe_register(), Opt::content_format(&format)];
    let initial = Message::new(Type::Acknowledgement, Code::CONTENT, request_mid)
        .with_token(call.token())
        .with_options(&options)
        .with_payload(b"initial");
    let mut wire = [0; WIRE];
    let n = encode(&initial, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let mut output = [0; 704];
    assert_eq!(
        app.take_response_into(call, &mut output)
            .unwrap()
            .unwrap()
            .unwrap()
            .payload(),
        b"initial"
    );

    for epoch in 1..=2 {
        for num in 0..22 {
            let block = BlockValue::new(num, num < 21, 1).unwrap().encode();
            let size = encode_uint(704);
            let observed = encode_uint(epoch);
            let etag = [epoch as u8];
            let options = [
                Opt::etag(&etag),
                Opt::observe(&observed),
                Opt::content_format(&format),
                Opt::size2(&size),
                Opt::q_block2(&block),
            ];
            let payload = [epoch as u8; 32];
            let mid = MessageId::new((100 + epoch * 32 + num) as u16);
            let response = Message::new(Type::Confirmable, Code::CONTENT, mid)
                .with_token(call.token())
                .with_options(&options)
                .with_payload(&payload);
            let n = encode(&response, &mut wire).unwrap();
            // Repeat blocks at and after both ten-block boundaries, then the
            // final block while the complete body is still in the inbox.
            for _ in 0..if matches!(num, 9 | 10 | 19 | 21) {
                2
            } else {
                1
            } {
                app.transport_mut().send_n = 0;
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(u64::from(epoch * 100 + num)).unwrap();
                assert_eq!(app.transport().send_n, 1, "only the exact CON ACK");
                let ack = last_wide(&app);
                assert_eq!(ack.ty(), Type::Acknowledgement);
                assert_eq!(ack.code(), Code::EMPTY);
                assert_eq!(ack.message_id(), mid);
                assert!(ack.q_block2().next().is_none());
                if num < 21 {
                    assert!(
                        app.take_response(call).is_none(),
                        "no partial/failure reply"
                    );
                }
            }
        }
        let reply = app
            .take_response_into(call, &mut output)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply.payload(), &[epoch as u8; 704]);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
    assert!(app.cancel(call));
}

#[test]
fn qblock2_timed_recovery_preserves_request_identity_and_selects_only_holes() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for non in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let request = app
            .get("large/part")
            .q_block2()
            .query("x=1")
            .query("")
            .accept(ContentFormat::OCTET_STREAM)
            .echo(EchoOpt::new(b"challenge").unwrap())
            .to(peer);
        let call = if non { request.non() } else { request }.send(0).unwrap();
        for num in [0, 3] {
            let block = BlockValue::from_size(num, num != 3, 16).unwrap().encode();
            let size = encode_uint(64);
            let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&block)];
            let response = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(100 + num as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[b'A'; 16]);
            let mut wire = [0; WIRE];
            let n = encode(&response, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(0).unwrap();
        }
        app.transport_mut().send_n = 0;
        app.poll(u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
            .unwrap();
        assert_eq!(app.transport().send_n, 1);
        let recovery = last_wide(&app);
        assert_eq!(recovery.ty(), Type::NonConfirmable);
        assert_eq!(recovery.code(), Code::GET);
        assert_eq!(recovery.token(), call.token());
        let mut path = recovery.uri_path();
        assert_eq!(path.next(), Some(Ok("large")));
        assert_eq!(path.next(), Some(Ok("part")));
        assert!(path.next().is_none());
        let mut query = recovery.uri_query();
        assert_eq!(query.next(), Some(Ok("x=1")));
        assert_eq!(query.next(), Some(Ok("")));
        assert!(query.next().is_none());
        assert_eq!(recovery.accept(), Some(Ok(ContentFormat::OCTET_STREAM)));
        assert_eq!(recovery.echo(), Some(&b"challenge"[..]));
        let mut blocks = recovery.q_block2();
        for num in [1, 2] {
            let block = blocks.next().unwrap().unwrap();
            assert_eq!(block, BlockValue::from_size(num, false, 16).unwrap());
        }
        assert!(blocks.next().is_none());
        assert!(app.take_response(call).is_none());
        for num in [2, 1] {
            let block = BlockValue::from_size(num, true, 16).unwrap().encode();
            let size = encode_uint(64);
            let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&block)];
            let message = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(200 + num as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[b'A'; 16]);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(4001).unwrap();
        }
        assert_eq!(
            app.take_response(call).unwrap().unwrap().body(),
            Some(&[b'A'; 64][..])
        );
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
    }
}

#[test]
fn qblock2_timed_recovery_send_failure_retires_call_without_harming_other_call() {
    struct FaultIo {
        pipe: WideLoopback,
        fail: bool,
        short: bool,
    }
    impl crate::storage::DatagramTransport for FaultIo {
        type Error = &'static str;
    }

    impl DatagramIo for FaultIo {
        fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.pipe.recv(out)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                if self.short {
                    Ok(bytes.len() - 1)
                } else {
                    Err("recovery failure")
                }
            } else {
                self.pipe.send(peer, bytes)
            }
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for short in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(FaultIo {
                pipe: WideLoopback::default(),
                fail: false,
                short,
            })
            .unwrap();
        let other = app
            .get("other")
            .non()
            .to(Endpoint::v4([192, 0, 2, 9], 5683))
            .send(0)
            .unwrap();
        for iteration in 0..12 {
            let now = iteration * 5000;
            app.transport_mut().fail = false;
            app.transport_mut().pipe.send_n = 0;
            let call = app
                .get("large")
                .q_block2()
                .non()
                .to(peer)
                .send(now)
                .unwrap();
            let block = BlockValue::from_size(0, true, 16).unwrap().encode();
            let size = encode_uint(48);
            let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&block)];
            let message = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(100 + iteration as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[b'A'; 16]);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().pipe.inbox = Some((peer, wire, n));
            app.poll(now).unwrap();
            let block = BlockValue::from_size(2, false, 16).unwrap().encode();
            let opts = [Opt::etag(b"v1"), Opt::size2(&size), Opt::q_block2(&block)];
            let message = Message::new(
                Type::NonConfirmable,
                Code::CONTENT,
                MessageId::new(200 + iteration as u16),
            )
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(&[b'A'; 16]);
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().pipe.inbox = Some((peer, wire, n));
            app.poll(now).unwrap();
            app.transport_mut().fail = true;
            assert!(app.poll(now + 4000).is_err());
            assert_eq!(
                app.take_response(call).unwrap().unwrap_err(),
                crate::CallFailure::ContinuationFailed
            );
            assert!(app.take_response(other).is_none());
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            assert_eq!(app.engine_mut().rx_occupied(), 0);
            for index in 0..app.engine().capacities().rx_body_slots.unwrap() {
                assert!(
                    app.engine()
                        .rx_body_transfer(crate::storage::SlotId::from_index(index))
                        .is_none()
                );
            }
        }
        assert!(app.cancel(other));
    }
}

#[test]
fn download_followups_retain_conditions_and_fetch_selection() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for method in [Code::GET, Code::FETCH, Code::POST] {
        for mode in 0..3 {
            for condition in [false, true] {
                let mut app = App::profile::<profiles::Default>()
                    .deterministic_for_tests()
                    .block_wise::<true>()
                    .allow_unprotected()
                    .bind(WideLoopback::default())
                    .unwrap();
                let request = match method {
                    Code::GET => app.get("search/items"),
                    Code::FETCH => app.fetch("search/items").payload(b"selection"),
                    _ => app.post("search/items").payload(b"selection"),
                };
                let request = request
                    .non()
                    .etag(b"cached")
                    .query("a=1")
                    .content_format(ContentFormat::JSON)
                    .accept(ContentFormat::OCTET_STREAM)
                    .to(peer);
                let request = if condition {
                    request.if_match(b"v0")
                } else {
                    request.if_none_match()
                };
                let call = if mode == 0 {
                    request
                } else {
                    request.q_block2()
                }
                .send(0)
                .unwrap();
                let count = if mode == 2 {
                    10
                } else if mode == 1 {
                    2
                } else {
                    1
                };
                for index in 0..count {
                    let num = if mode == 1 && index == 1 { 2 } else { index };
                    let block = BlockValue::from_size(num, mode != 1 || num != 2, 16)
                        .unwrap()
                        .encode();
                    let size = encode_uint(if mode == 1 { 48 } else { 176 });
                    let option = if mode == 0 {
                        Opt::block2(&block)
                    } else {
                        Opt::q_block2(&block)
                    };
                    let opts = if mode == 0 {
                        [Opt::etag(b"v1"), option, Opt::size2(&size)]
                    } else {
                        [Opt::etag(b"v1"), Opt::size2(&size), option]
                    };
                    let response = Message::new(
                        Type::NonConfirmable,
                        Code::CONTENT,
                        MessageId::new(100 + num as u16),
                    )
                    .with_token(call.token())
                    .with_options(&opts)
                    .with_payload(&[b'A'; 16]);
                    let mut wire = [0; WIRE];
                    let n = encode(&response, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.poll(0).unwrap();
                }
                if mode == 1 {
                    app.poll(4000).unwrap();
                }
                assert_eq!(app.transport().send_n, 2);
                let next = last_wide(&app);
                assert_eq!(next.code(), method);
                assert_eq!(
                    next.payload(),
                    if method == Code::FETCH {
                        &b"selection"[..]
                    } else {
                        &[]
                    }
                );
                assert_eq!(
                    next.etag().next(),
                    (mode == 0 && method != Code::GET).then_some(&b"cached"[..])
                );
                assert_eq!(next.content_format(), Some(Ok(ContentFormat::JSON)));
                assert_eq!(next.accept(), Some(Ok(ContentFormat::OCTET_STREAM)));
                let mut path = next.uri_path();
                assert_eq!(path.next(), Some(Ok("search")));
                assert_eq!(path.next(), Some(Ok("items")));
                assert_eq!(next.uri_query().next(), Some(Ok("a=1")));
                assert_eq!(next.if_match().next(), condition.then_some(&b"v0"[..]));
                assert_eq!(next.if_none_match(), !condition);
                let selection = if mode == 0 {
                    next.block2().unwrap().unwrap()
                } else {
                    next.q_block2().next().unwrap().unwrap()
                };
                assert_eq!(selection.num(), if mode == 2 { 10 } else { 1 });
                assert!(app.cancel(call));
            }
        }
    }
}

#[test]
fn oversized_fetch_selection_is_refused_before_io_or_call_admission() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for _ in 0..12 {
        assert_eq!(
            app.fetch("search")
                .payload(&[7; 512])
                .content_format(ContentFormat::JSON)
                .to(peer)
                .send(0),
            Err(Error::FetchRequestTooLarge)
        );
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
    let call = app
        .fetch("search")
        .payload(&[7; 480])
        .content_format(ContentFormat::JSON)
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert!(app.cancel(call));
}

#[test]
fn retained_conditional_tags_refuse_overflow_before_sending() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for _ in 0..12 {
        for etag in [false, true] {
            let request = app.get("large").to(peer);
            let request = if etag {
                request.etag(&[7; 9])
            } else {
                request.if_match(&[7; 9])
            };
            assert_eq!(
                request.send(0),
                Err(Error::Message(SlotMessageError::Encode(
                    EncodeError::OptionValueTooLong
                )))
            );
            assert_eq!(app.transport().send_n, 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
        }
    }
    let call = app
        .get("large")
        .if_match(&[])
        .etag(&[7; 8])
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(last_wide(&app).if_match().next(), Some(&[][..]));
    assert_eq!(last_wide(&app).etag().next(), Some(&[7; 8][..]));
    assert!(app.cancel(call));
}

#[test]
fn fetch_requires_one_valid_content_format_before_handler_or_body_admission() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    CALLS.store(0, Ordering::SeqCst);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for case in 0..5 {
        let cf = ContentFormat::TEXT_PLAIN.encode();
        let block = BlockValue::from_size(0, true, 16).unwrap().encode();
        let mut opts = OptionsBuilder::<5>::new();
        opts.push(Opt::uri_path("search")).unwrap();
        match case {
            0 => {}
            1 => {
                opts.push(Opt::opaque(OptionNumber::CONTENT_FORMAT, &[1, 0, 0]))
                    .unwrap();
            }
            2 => {
                opts.push(Opt::content_format(&cf)).unwrap();
                opts.push(Opt::content_format(&cf)).unwrap();
            }
            _ => {
                opts.push(Opt::content_format(&cf)).unwrap();
            }
        }
        if case < 3 {
            opts.push(Opt::block1(&block)).unwrap();
        }
        let message = Message::new(Type::Confirmable, Code::FETCH, MessageId::new(50 + case))
            .with_token(Token::new(&[7]).unwrap())
            .with_options(opts.as_slice())
            .with_payload(if case == 4 { &[] } else { &[b'A'; 16] });
        let mut wire = [0; WIRE];
        let n = encode(&message, &mut wire).unwrap();
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route(
                "search",
                fetch(|req| {
                    CALLS.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(req.content_format(), Some(Ok(ContentFormat::TEXT_PLAIN)));
                    Response::content(b"ok")
                }),
            )
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        app.poll(0).unwrap();
        assert_eq!(
            last_wide(&app).code(),
            match case {
                0 => Code::BAD_REQUEST,
                1 | 2 => Code::BAD_OPTION,
                _ => Code::CONTENT,
            }
        );
        assert_eq!(
            CALLS.load(Ordering::SeqCst),
            usize::from(case.saturating_sub(2))
        );
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        for index in 0..app.engine().capacities().rx_body_slots.unwrap() {
            assert!(
                app.engine()
                    .rx_body_transfer(crate::storage::SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn client_fetch_requires_format_without_consuming_call_capacity() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    for _ in 0..12 {
        for body in [&[][..], &b"selection"[..]] {
            assert_eq!(
                app.fetch("search").payload(body).to(peer).send(0),
                Err(Error::FetchContentFormatRequired)
            );
            assert_eq!(app.transport().send_n, 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
        }
    }
    let call = app
        .fetch("search")
        .content_format(ContentFormat::TEXT_PLAIN)
        .to(peer)
        .send(0)
        .unwrap();
    assert_eq!(
        last_wide(&app).content_format(),
        Some(Ok(ContentFormat::TEXT_PLAIN))
    );
    assert!(app.cancel(call));
}

#[test]
fn established_observe_does_not_accept_ack_as_an_unsolicited_notification() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let call = app.get("value").observe().to(peer).send(0).unwrap();
    let mid = last_wide(&app).message_id();
    let mut wire = [0; WIRE];
    for step in 0..4 {
        let sequence = encode_uint(if step == 0 { 0 } else { 1 });
        let opts = [Opt::observe(&sequence)];
        let ty = if step == 3 {
            Type::NonConfirmable
        } else {
            Type::Acknowledgement
        };
        let id = if step == 1 {
            MessageId::new(mid.get().wrapping_add(1))
        } else {
            mid
        };
        let message = Message::new(ty, Code::CONTENT, id)
            .with_token(call.token())
            .with_options(&opts)
            .with_payload(b"value");
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(step).unwrap();
        if step == 1 || step == 2 {
            assert!(app.take_response(call).is_none());
        } else {
            assert_eq!(
                app.take_response(call).unwrap().unwrap().payload(),
                b"value"
            );
        }
    }
    assert!(app.cancel(call));
}

// A larger Engine pool must not turn App's fixed hold into silent truncation.
struct LargeDownload;
impl MemoryProfile for LargeDownload {
    type Token = crate::message::Token;
    const RX_DATAGRAM_SLOTS: usize = 4;
    const RX_DATAGRAM_BYTES: usize = WIRE;
    const TX_DATAGRAM_SLOTS: usize = 4;
    const TX_DATAGRAM_BYTES: usize = WIRE;
    const DEDUP_ENTRIES: usize = 8;
    const OBSERVE_ENTRIES: usize = 4;
    const RX_BODY_SLOTS: usize = 2;
    const RX_BODY_BYTES: usize = 8192;
    const TX_BODY_SLOTS: usize = 2;
    const TX_BODY_BYTES: usize = 4096;
    type RxDatagram = <profiles::Default as MemoryProfile>::RxDatagram;
    type TxDatagram = <profiles::Default as MemoryProfile>::TxDatagram;
    type RxBody = crate::storage::BodyPool<2, 8192>;
    type TxBody = <profiles::Default as MemoryProfile>::TxBody;
    type Dedup = <profiles::Default as MemoryProfile>::Dedup;
    type Observe = <profiles::Default as MemoryProfile>::Observe;
    type Exchange = <profiles::Default as MemoryProfile>::Exchange;
    type RxScratch = <profiles::Default as MemoryProfile>::RxScratch;
    type ResidentRxScratch = <profiles::Default as MemoryProfile>::ResidentRxScratch;
    type TxScratch = <profiles::Default as MemoryProfile>::TxScratch;
}

#[test]
fn client_assembled_body_boundary_refusal_cleanup_and_reuse() {
    fn exercise<
        P: MemoryProfile<Token = Token>
            + MemoryLayout<true, Store = crate::storage::Memory<P, crate::storage::WithBodies<P>>>,
    >()
    where
        crate::storage::Memory<P, crate::storage::WithBodies<P>>: super::AppStorage<Token = Token>,
    {
        let peer = Endpoint::v4([192, 0, 2, 1], 5683);
        let body: [u8; 4097] = core::array::from_fn(|index| (index % 251) as u8);
        for q in [false, true] {
            let mut app = App::profile::<P>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .bind(WideLoopback::default())
                .unwrap();
            let other = app.get("other").non().to(peer).send(0).unwrap();
            for (round, len) in [4095, 4096, 4097, 4096, 4097, 4095].into_iter().enumerate() {
                app.transport_mut().send_n = 0;
                let request = app.get("body").non().to(peer);
                let request = if q { request.q_block2() } else { request };
                let call = request.send(round as u64 * 10).unwrap();
                let mut done = false;
                for (num, payload) in body[..len].chunks(1024).enumerate() {
                    let block = BlockValue::from_size(num as u32, (num + 1) * 1024 < len, 1024)
                        .unwrap()
                        .encode();
                    let size = encode_uint(len as u32);
                    let mut opts = OptionsBuilder::<3>::new();
                    opts.push(Opt::etag(b"body")).unwrap();
                    opts.push(Opt::size2(&size)).unwrap();
                    opts.push(if q {
                        Opt::q_block2(&block)
                    } else {
                        Opt::block2(&block)
                    })
                    .unwrap();
                    let response = Message::new(
                        Type::NonConfirmable,
                        Code::CONTENT,
                        MessageId::new(100 + (round * 10 + num) as u16),
                    )
                    .with_token(call.token())
                    .with_options(opts.as_slice())
                    .with_payload(payload);
                    let mut wire = [0; WIRE];
                    let n = encode(&response, &mut wire).unwrap();
                    app.transport_mut().send_n = 0;
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.poll((round * 10 + num) as u64 + 1).unwrap();
                    if let Some(outcome) = app.take_response(call) {
                        if len <= RESPONSE_BODY {
                            assert_eq!(num + 1, len.div_ceil(1024));
                            assert_eq!(outcome.unwrap().body(), Some(&body[..len]));
                        } else {
                            assert!(
                                outcome.is_err(),
                                "oversized assembled body must not succeed"
                            );
                        }
                        done = true;
                        break;
                    }
                }
                assert!(done);
                assert!(app.take_response(call).is_none());
                assert!(app.take_response(other).is_none());
                assert_eq!(app.engine_mut().rx_occupied(), 0);
                assert_eq!(app.engine_mut().tx_occupied(), 0);
                for index in 0..app.engine().capacities().rx_body_slots.unwrap() {
                    assert!(
                        app.engine()
                            .rx_body_transfer(crate::storage::SlotId::from_index(index))
                            .is_none()
                    );
                }
            }
            assert!(app.cancel(other));
        }
    }
    exercise::<profiles::Default>();
    exercise::<LargeDownload>();
}

#[test]
fn qblock2_repeated_aligned_requests_reselect_without_advancing_or_losing_state() {
    #[derive(Default)]
    struct WindowIo {
        inbox: Option<(Endpoint, [u8; 64], usize)>,
        sent: [Option<([u8; 64], usize)>; 12],
        count: usize,
    }
    impl crate::storage::DatagramTransport for WindowIo {
        type Error = &'static str;
    }

    impl DatagramIo for WindowIo {
        fn recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            let Some((peer, wire, n)) = self.inbox.take() else {
                return Ok(None);
            };
            out[..n].copy_from_slice(&wire[..n]);
            Ok(Some((n, peer)))
        }
        fn send(&mut self, _: Endpoint, wire: &[u8]) -> Result<usize, Self::Error> {
            if wire.len() > 64 || self.count == 12 {
                return Err("bounded capture full");
            }
            let mut bytes = [0; 64];
            bytes[..wire.len()].copy_from_slice(wire);
            self.sent[self.count] = Some((bytes, wire.len()));
            self.count += 1;
            Ok(wire.len())
        }
    }
    static BODY: [u8; 384] = [b'Q'; 384];
    fn body(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for confirmable in [false, true] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(body))
            .allow_unprotected()
            .bind(WindowIo::default())
            .unwrap();
        let token = Token::new(b"q").unwrap();
        let key =
            BlockKey::new(token, peer).with_identity(crate::storage::BodyTag::new(b"v1").unwrap());
        // Admit through the handler so this also checks the static-payload
        // retention path, rather than preloading a copied Engine snapshot.
        let q = BlockValue::from_size(0, true, 16).unwrap().encode();
        let opts = [Opt::uri_path("large"), Opt::q_block2(&q)];
        let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(99))
            .with_token(token)
            .with_options(&opts);
        let mut wire = [0; 64];
        let n = encode(&request, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        assert_eq!(app.transport().count, 10);
        let id = super::response_body_for(&mut app.engine, key).unwrap();
        assert!(core::ptr::eq(
            app.engine.tx_body_payload(id).unwrap(),
            BODY.as_slice()
        ));
        let mut previous = app.engine.tx_body_transfer(id).unwrap();
        // Initial/full-body reselection, valid Continue, repeated Continue,
        // old-set reselection, an invalid future Continue, then completion.
        for (index, num) in [0, 10, 10, 0, 30, 20].into_iter().enumerate() {
            let q = BlockValue::from_size(num, true, 16).unwrap().encode();
            let opts = [Opt::uri_path("large"), Opt::q_block2(&q)];
            let mid = MessageId::new(100 + index as u16);
            let request = Message::new(
                if confirmable {
                    Type::Confirmable
                } else {
                    Type::NonConfirmable
                },
                Code::GET,
                mid,
            )
            .with_token(token)
            .with_options(&opts);
            let mut wire = [0; 64];
            let n = encode(&request, &mut wire).unwrap();
            app.transport_mut().count = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            let result = app.poll(index as u64);
            if num == 30 {
                assert_eq!(
                    result,
                    Err(Error::Block(
                        crate::error::BlockTransferError::OutsideWindow
                    ))
                );
                assert_eq!(app.transport().count, 0);
                assert_eq!(app.engine.tx_body_transfer(id), Some(previous));
                continue;
            }
            result.unwrap();
            let skip = usize::from(confirmable);
            if confirmable {
                let (wire, n) = app.transport().sent[0].unwrap();
                let ack = decode(&wire[..n]).unwrap();
                assert!(ack.is_empty_ack());
                assert_eq!(ack.message_id(), mid);
            }
            let count = if num == 20 { 4 } else { 10 };
            assert_eq!(app.transport().count, count + skip);
            for offset in 0..count {
                let (wire, n) = app.transport().sent[offset + skip].unwrap();
                let response = decode(&wire[..n]).unwrap();
                let block = response.q_block2().next().unwrap().unwrap();
                assert_eq!(response.ty(), Type::NonConfirmable);
                assert_eq!(block.num(), num + offset as u32);
                assert_eq!(block.more(), num + (offset as u32) < 23);
                assert_eq!(
                    response.payload(),
                    &BODY[(num as usize + offset) * 16..(num as usize + offset + 1) * 16]
                );
                assert_eq!(response.size2(), Some(Ok(384)));
                assert_eq!(response.etag().next(), Some(&b"v1"[..]));
            }
            if num == 20 {
                assert!(app.engine.tx_body_transfer(id).is_none());
            } else if index == 1 {
                previous = app.engine.tx_body_transfer(id).unwrap();
                assert_eq!(previous.window_base(), 10);
            } else {
                // Reselecting a full set restarts only the mandatory
                // inter-set delay. It cannot advance the window or refresh
                // the snapshot lifetime, even with a different request MID.
                previous.arm_q2_window(index as u64, 0);
                assert_eq!(previous.q2_window_due(), Some(2000 + index as u64));
                assert_eq!(app.engine.tx_body_transfer(id), Some(previous));
            }
            assert_eq!(app.engine.rx_occupied(), 0);
            assert_eq!(app.engine.tx_occupied(), 0);
        }
    }
}

#[test]
fn outgoing_upload_lookup_and_cleanup_preserve_same_key_server_body() {
    fn app() -> App<profiles::Default, WideLoopback, DEFAULT_ROUTES, true> {
        App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap()
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = app().get("probe").non().to(peer).send(0).unwrap().token();
    let tag = crate::storage::BodyTag::new(b"shared").unwrap();
    let key = BlockKey::new(token, peer).with_identity(tag);
    for q in [false, true] {
        for server_q in [false, true] {
            for finish in 0..3 {
                let mut app = app();
                // The server body occupies the first matching-key slot.
                let server_body = if server_q {
                    app.engine.start_q_block2(key, &[b'S'; 32], 0)
                } else {
                    app.engine.start_block2(key, &[b'S'; 32], 0)
                }
                .unwrap();
                let retained = app.engine.tx_body_transfer(server_body).unwrap();
                let outgoing = app.put("upload").payload(&LARGE).request_tag(tag).to(peer);
                let outgoing = if q { outgoing.q_block1() } else { outgoing };
                let call = outgoing.send(0).unwrap();
                assert_eq!(call.token(), token);
                let first =
                    decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
                let first_mid = first.message_id();
                if finish == 1 {
                    assert!(app.cancel(call));
                    assert_eq!(
                        app.take_response(call).unwrap().unwrap_err(),
                        crate::CallFailure::Cancelled
                    );
                } else {
                    let block = BlockValue::from_size(0, true, 1024).unwrap().encode();
                    let opts = [Opt::block1(&block)];
                    let ack = if q {
                        Message::empty_ack(first_mid)
                    } else {
                        Message::new(Type::Acknowledgement, Code::CONTINUE, first_mid)
                            .with_token(token)
                            .with_options(&opts)
                    };
                    let mut wire = [0; WIRE];
                    let n = encode(&ack, &mut wire).unwrap();
                    app.transport_mut().send_n = if finish == 2 { 4 } else { 0 };
                    app.transport_mut().inbox = Some((peer, wire, n));
                    let result = app.poll(1);
                    if finish == 2 {
                        assert!(result.is_err());
                        assert_eq!(
                            app.take_response(call).unwrap().unwrap_err(),
                            crate::CallFailure::ContinuationFailed
                        );
                    } else {
                        result.unwrap();
                        assert!(app.take_response(call).is_none());
                        assert_eq!(app.transport().send_n, 1);
                        let next =
                            decode(&app.transport().sends[0][..app.transport().send_lens[0]])
                                .unwrap();
                        assert_eq!(next.payload(), &LARGE[1024..]);
                        assert_eq!(
                            if q { next.q_block1() } else { next.block1() }
                                .unwrap()
                                .unwrap()
                                .num(),
                            1
                        );
                        let ack =
                            Message::new(Type::Acknowledgement, Code::CHANGED, next.message_id())
                                .with_token(token);
                        let mut wire = [0; WIRE];
                        let n = encode(&ack, &mut wire).unwrap();
                        app.transport_mut().send_n = 0;
                        app.transport_mut().inbox = Some((peer, wire, n));
                        app.poll(2).unwrap();
                        assert_eq!(
                            app.take_response(call).unwrap().unwrap().code(),
                            Code::CHANGED
                        );
                    }
                }
                assert!(app.take_response(call).is_none());
                assert!(
                    app.engine
                        .lookup_tx_body_role(
                            key,
                            if q {
                                crate::storage::BlockRole::OutgoingQBlock1
                            } else {
                                crate::storage::BlockRole::OutgoingBlock1
                            }
                        )
                        .is_none()
                );
                assert_eq!(app.engine.tx_body_transfer(server_body), Some(retained));
                assert_eq!(
                    app.engine.tx_body_payload(server_body),
                    Some(&[b'S'; 32][..])
                );
                assert_eq!(app.engine.rx_occupied(), 0);
                assert_eq!(app.engine.tx_occupied(), 0);
            }
        }
    }
}

#[test]
fn observe_reregistration_advances_sequence_without_inheriting_old_lifecycle() {
    use crate::storage::{ObserveInterest, ObserveResource};
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xa1]).unwrap();
    for prior_seq in [0, 1, 0x7f_ffff, 0xff_fffe, 0xff_ffff] {
        for same_resource in [false, true] {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<false>()
                .route("obs", get(get_obs))
                .allow_unprotected()
                .bind(WideLoopback::default())
                .unwrap();
            let key = ObserveKey::new(token, peer);
            let resource = app.site.observe_resource(&["obs"]);
            let old_resource = if same_resource {
                resource
            } else {
                ObserveResource::NONE
            };
            let interest = ObserveInterest::new(token, peer)
                .with_resource(old_resource)
                .with_seq(prior_seq);
            app.engine_mut().insert_observe(interest).unwrap();
            app.engine_mut().signal_observe(key).unwrap();
            // A client subscription with the same Token and peer is a separate row.
            let client_id = app
                .engine_mut()
                .insert_observe(ObserveInterest::new_client(token, peer).with_seq(123))
                .unwrap();
            let expected = if same_resource {
                (prior_seq + 1) & 0xff_ffff
            } else {
                0
            };
            let (wire, n) = encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 100);
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(10).unwrap();
            assert_eq!(app.transport().send_n, 1);
            assert_eq!(last_wide(&app).observe(), Some(Ok(expected)));
            let id = app.engine().lookup_observe(key).unwrap();
            let row = app.engine().observe_interest(id).unwrap();
            assert_eq!(row.seq(), expected);
            assert!(!row.is_pending());
            assert_eq!(row.resource(), resource);
            assert_eq!(app.engine().observe_interest(client_id).unwrap().seq(), 123);
            // An exact duplicate request replays the original response, without
            // replacing the new row or incrementing the sequence again.
            app.transport_mut().send_n = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(11).unwrap();
            assert_eq!(last_wide(&app).observe(), Some(Ok(expected)));
            assert_eq!(app.engine().observe_interest(id).unwrap().seq(), expected);
            app.transport_mut().send_n = 0;
            assert_eq!(
                app.notify(
                    12,
                    &["obs"],
                    Response::content(b"new").content_format(ContentFormat::TEXT_PLAIN)
                )
                .unwrap(),
                1
            );
            assert_eq!(
                last_wide(&app).observe(),
                Some(Ok((expected + 1) & 0xff_ffff))
            );
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            assert_eq!(app.engine_mut().rx_occupied(), 0);
        }
    }
}

#[test]
fn client_reregistration_preserves_call_identity_ordering_and_deadline() {
    // A synthetic capable peer retains client interoperability coverage;
    // App server declines FETCH/query Observe until it owns selection.
    fn capable_reply(wire: &[u8], sequence: u32) -> ([u8; WIRE], usize) {
        let request = decode(wire).unwrap();
        let seq = encode_uint(sequence);
        let cf = encode_uint(0);
        let opts = [Opt::observe(&seq), Opt::content_format(&cf)];
        let response = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
            .with_token(request.token())
            .with_options(&opts)
            .with_payload(b"selected");
        let mut bytes = [0; WIRE];
        let n = encode(&response, &mut bytes).unwrap();
        (bytes, n)
    }
    let client_ep = Endpoint::v4([192, 0, 2, 1], 5683);
    let server_ep = Endpoint::v4([192, 0, 2, 2], 5683);
    for fetch_request in [false, true] {
        let mut client = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let request = if fetch_request {
            client.fetch("obs")
        } else {
            client.get("obs")
        };
        let call = request
            .observe()
            .query("v=1")
            .payload(b"selection")
            .content_format(ContentFormat::OCTET_STREAM)
            .accept(ContentFormat::TEXT_PLAIN)
            .etag(b"old")
            .deadline(50_000)
            .to(server_ep)
            .send(0)
            .unwrap();
        let (wire, n) = (client.transport().sends[0], client.transport().send_lens[0]);
        let (wire, n) = capable_reply(&wire[..n], 0);
        client.transport_mut().inbox = Some((server_ep, wire, n));
        client.poll(1).unwrap();
        assert_eq!(
            client.take_response(call).unwrap().unwrap().observe_seq(),
            Some(0)
        );
        client.transport_mut().send_n = 0;
        // Every mismatch is refused before it can disturb the live relation.
        for mismatch in 0..6 {
            let request = if fetch_request {
                client.fetch(if mismatch == 0 { "wrong" } else { "obs" })
            } else {
                client.get(if mismatch == 0 { "wrong" } else { "obs" })
            };
            let result = request
                .reregister_call(call)
                .query(if mismatch == 1 { "v=2" } else { "v=1" })
                .payload(if mismatch == 2 {
                    b"different"
                } else {
                    b"selection"
                })
                .content_format(if mismatch == 3 {
                    ContentFormat::TEXT_PLAIN
                } else {
                    ContentFormat::OCTET_STREAM
                })
                .accept(if mismatch == 4 {
                    ContentFormat::OCTET_STREAM
                } else {
                    ContentFormat::TEXT_PLAIN
                })
                .to(if mismatch == 5 { client_ep } else { server_ep })
                .send(2);
            assert!(matches!(result, Err(Error::ObserveRefreshMismatch)));
            assert_eq!(client.transport().send_n, 0);
            assert!(
                client
                    .engine()
                    .lookup_observe(ObserveKey::new_client(call.token(), server_ep))
                    .is_some()
            );
        }
        for round in 1..=3u32 {
            client.transport_mut().send_n = 0;
            let request = if fetch_request {
                client.fetch("obs")
            } else {
                client.get("obs")
            };
            let refreshed = request
                .reregister_call(call)
                .query("v=1")
                .payload(b"selection")
                .content_format(ContentFormat::OCTET_STREAM)
                .accept(ContentFormat::TEXT_PLAIN)
                .etag(b"new")
                .to(server_ep)
                .send(u64::from(round) * 100)
                .unwrap();
            assert_eq!(refreshed, call);
            let (wire, n) = (client.transport().sends[0], client.transport().send_lens[0]);
            let request = decode(&wire[..n]).unwrap();
            assert_eq!(request.token(), call.token());
            assert_eq!(request.observe(), Some(Ok(0)));
            assert_eq!(request.etag().next(), Some(&b"new"[..]));
            let old = encode_uint(round - 1);
            let options = [Opt::observe(&old)];
            for ty in [Type::NonConfirmable, Type::Confirmable] {
                let stale_notification = Message::new(
                    ty,
                    Code::CONTENT,
                    MessageId::new(1000 + round as u16 * 2 + u16::from(ty == Type::Confirmable)),
                )
                .with_token(call.token())
                .with_options(&options)
                .with_payload(b"stale");
                let mut bytes = [0; WIRE];
                let size = encode(&stale_notification, &mut bytes).unwrap();
                client.transport_mut().inbox = Some((server_ep, bytes, size));
                client.poll(u64::from(round) * 100 + 1).unwrap();
                assert!(client.take_response(call).is_none());
                assert_eq!(
                    client.engine_mut().tx_occupied(),
                    1,
                    "stale notification cannot ACK the refresh"
                );
            }
            let stale = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
                .with_token(call.token())
                .with_options(&options)
                .with_payload(b"stale");
            let mut stale_wire = [0; WIRE];
            let stale_n = encode(&stale, &mut stale_wire).unwrap();
            client.transport_mut().inbox = Some((server_ep, stale_wire, stale_n));
            client.poll(u64::from(round) * 100 + 1).unwrap();
            assert!(client.take_response(call).is_none());
            assert_eq!(
                client.engine_mut().tx_occupied(),
                0,
                "stale ACK must stop request retransmission"
            );
            let (wire, n) = capable_reply(&wire[..n], round);
            client.transport_mut().inbox = Some((server_ep, wire, n));
            client.poll(u64::from(round) * 100 + 3).unwrap();
            assert_eq!(
                client.take_response(call).unwrap().unwrap().observe_seq(),
                Some(round)
            );
        }
        client.poll(50_000).unwrap();
        assert_eq!(
            client.take_response(call).unwrap().unwrap_err(),
            crate::CallFailure::DeadlineExceeded
        );
        assert_eq!(client.engine_mut().tx_occupied(), 0);
        assert_eq!(client.engine_mut().rx_occupied(), 0);
    }
}

#[test]
fn client_observe_format_change_is_terminal_without_delivering_wrong_representation() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for initial_format in [None, Some(ContentFormat::TEXT_PLAIN)] {
        for confirmable in [false, true] {
            for invalid in 0..4 {
                if invalid == 1 && initial_format.is_none() {
                    continue;
                }
                let mut app = record_client();
                let call = app.get("obs").observe().non().to(peer).send(0).unwrap();
                for step in 0..3 {
                    let sequence = encode_uint(step);
                    let initial = initial_format.map(|format| encode_uint(u32::from(format.get())));
                    let changed = encode_uint(u32::from(ContentFormat::OCTET_STREAM.get()));
                    let mut options = OptionsBuilder::<4>::new();
                    options.push(Opt::observe(&sequence)).unwrap();
                    options.push(Opt::etag(b"v1")).unwrap();
                    if step == 0 {
                        if let Some(format) = &initial {
                            options.push(Opt::content_format(format)).unwrap();
                        }
                    } else if step == 2 {
                        match invalid {
                            0 => {
                                options.push(Opt::content_format(&changed)).unwrap();
                            }
                            1 => {}
                            2 => {
                                options
                                    .push(Opt::opaque(OptionNumber::CONTENT_FORMAT, &[1, 2, 3]))
                                    .unwrap();
                            }
                            _ => {
                                options.push(Opt::content_format(&changed)).unwrap();
                                options.push(Opt::content_format(&changed)).unwrap();
                            }
                        }
                    }
                    let ty = if confirmable {
                        Type::Confirmable
                    } else {
                        Type::NonConfirmable
                    };
                    let message = Message::new(
                        ty,
                        if step == 1 {
                            Code::VALID
                        } else {
                            Code::CONTENT
                        },
                        MessageId::new(100 + step as u16),
                    )
                    .with_token(call.token())
                    .with_options(options.as_slice())
                    .with_payload(if step == 1 {
                        b""
                    } else {
                        b"representation"
                    });
                    let mut wire = [0; 256];
                    let n = encode(&message, &mut wire).unwrap();
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.poll(u64::from(step) + 1).unwrap();
                    let result = app.take_response(call).unwrap();
                    if step == 0 {
                        assert_eq!(result.unwrap().payload(), b"representation");
                    } else if step == 1 {
                        assert_eq!(result.unwrap().code(), Code::VALID);
                    } else {
                        assert_eq!(
                            result.unwrap_err(),
                            crate::CallFailure::ObserveFormatMismatch
                        );
                        if confirmable {
                            let (_, bytes, len) =
                                app.transport().sent[app.transport().sent_n - 1].unwrap();
                            assert_eq!(decode(&bytes[..len]).unwrap().ty(), Type::Reset);
                        }
                    }
                }
                assert!(
                    app.engine()
                        .lookup_observe(ObserveKey::new_client(call.token(), peer))
                        .is_none()
                );
                assert_eq!(app.engine_mut().rx_occupied(), 0);
                assert_eq!(app.engine_mut().tx_occupied(), 0);
            }
        }
    }
}

#[test]
fn observe_aggregation_uses_cache_key_without_spending_capacity_or_extending_deadline() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for is_fetch in [false, true] {
        let mut app = record_client();
        let request = if is_fetch {
            app.fetch("obs")
        } else {
            app.get("obs")
        };
        let original = request
            .observe()
            .non()
            .query("a")
            .query("")
            .payload(b"selection")
            .content_format(ContentFormat::OCTET_STREAM)
            .accept(ContentFormat::TEXT_PLAIN)
            .deadline(1000)
            .to(peer)
            .send(0)
            .unwrap();
        for _ in 0..20 {
            let request = if is_fetch {
                app.fetch("obs")
            } else {
                app.get("obs")
            };
            let repeated = request
                .observe()
                .query("a")
                .query("")
                .payload(if is_fetch {
                    b"selection"
                } else {
                    b"ignored GET payload"
                })
                .content_format(ContentFormat::OCTET_STREAM)
                .accept(ContentFormat::TEXT_PLAIN)
                .etag(b"new")
                .echo(EchoOpt::mint(0, b"new").unwrap())
                .block2(BlockValue::from_size(0, false, 16).unwrap())
                .deadline(2000)
                .to(peer)
                .send(1)
                .unwrap();
            assert_eq!(repeated, original);
            assert_eq!(app.transport().sent_n, 1);
        }
        let mut others = [None; 3];
        for (difference, slot) in others.iter_mut().enumerate() {
            let request = if is_fetch {
                app.fetch("obs")
            } else {
                app.get("obs")
            };
            let other = request
                .observe()
                .non()
                .query(if difference == 0 { "b" } else { "a" })
                .query("")
                .payload(if difference == 2 {
                    b"different"
                } else {
                    b"selection"
                })
                .content_format(if difference == 2 && !is_fetch {
                    ContentFormat::TEXT_PLAIN
                } else {
                    ContentFormat::OCTET_STREAM
                })
                .accept(if difference == 1 {
                    ContentFormat::OCTET_STREAM
                } else {
                    ContentFormat::TEXT_PLAIN
                })
                .to(peer)
                .send(2)
                .unwrap();
            assert_ne!(other, original);
            *slot = Some(other);
        }
        let request = if is_fetch {
            app.fetch("obs")
        } else {
            app.get("obs")
        };
        assert_eq!(
            request
                .observe()
                .non()
                .query("a")
                .query("")
                .payload(b"selection")
                .content_format(ContentFormat::OCTET_STREAM)
                .accept(ContentFormat::TEXT_PLAIN)
                .to(peer)
                .send(3)
                .unwrap(),
            original
        );
        assert!(matches!(
            app.get("fifth").observe().non().to(peer).send(3),
            Err(Error::Saturated)
        ));
        assert_eq!(app.transport().sent_n, 4);
        app.poll(1000).unwrap();
        assert_eq!(
            app.take_response(original).unwrap().unwrap_err(),
            crate::CallFailure::DeadlineExceeded
        );
        for other in others.into_iter().flatten() {
            assert!(app.cancel(other));
            app.take_response(other).unwrap().unwrap_err();
        }
        let replacement = app.get("obs").observe().non().to(peer).send(1001).unwrap();
        assert_ne!(replacement, original);
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn observe_non_read_methods_are_refused_before_io_or_capacity_consumption() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    for _ in 0..8 {
        for cancel in [false, true] {
            for method in 0..5 {
                let request = match method {
                    0 => app.post("x"),
                    1 => app.put("x"),
                    2 => app.delete("x"),
                    3 => app.patch("x"),
                    _ => app.ipatch("x"),
                };
                let request = if cancel {
                    request.deregister()
                } else {
                    request.observe()
                };
                assert!(matches!(
                    request.to(peer).send(0),
                    Err(Error::ObserveMethodUnsupported)
                ));
                assert_eq!(app.transport().sent_n, 0);
            }
        }
    }
    for path in ["a", "b", "c", "d"] {
        app.get(path).observe().non().to(peer).send(1).unwrap();
    }
    assert_eq!(app.transport().sent_n, 4);
}

#[test]
fn retained_classic_response_refuses_changed_bytes_or_etag_without_advancing() {
    use crate::error::BlockTransferError;
    use crate::storage::{BodyTag, SlotId};
    static BODY: [u8; 2000] = [b'A'; 2000];
    fn stable(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    fn changed(_: Request<'_>) -> Response<'static> {
        Response::content(&[b'B'; 2000]).etag(b"v1")
    }
    fn shorter(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY[..1999]).etag(b"v1")
    }
    fn retagged(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v2")
    }
    fn untagged(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for handler in [changed, shorter, retagged, untagged] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("changed", get(handler))
            .route("stable", get(stable))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
            .with_identity(BodyTag::new(b"v1").unwrap());
        let id = app.engine.start_block2(key, &BODY, 6).unwrap();
        app.engine.next_block2(id).unwrap();
        let before = app.engine.tx_body_transfer(id).unwrap();
        let block = [0x16];
        let (wire, n) = encode_wide(
            Code::GET,
            &["changed"],
            &[Opt::opaque(OptionNumber::BLOCK2, &block)],
            0x7300,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        assert!(matches!(
            app.poll(1),
            Err(Error::Block(BlockTransferError::IdentityMismatch))
        ));
        assert_eq!(app.transport().send_n, 0);
        assert_eq!(app.engine.tx_body_transfer(id), Some(before));
        assert_eq!(app.engine.tx_body_payload(id), Some(&BODY[..]));
        let (wire, n) = encode_wide(
            Code::GET,
            &["stable"],
            &[Opt::opaque(OptionNumber::BLOCK2, &block)],
            0x7301,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(2).unwrap();
        let response = last_wide(&app);
        assert_eq!(response.payload(), &BODY[1024..]);
        assert_eq!(response.etag().next(), Some(&b"v1"[..]));
        assert!(app.engine.tx_body_transfer(id).is_none());
        assert!(app.engine.tx_body_transfer(SlotId::from_index(1)).is_none());
    }
}

#[test]
fn retained_notification_survives_incomplete_followups_and_send_failure() {
    use crate::error::BlockTransferError;
    use crate::storage::{BodyTag, ObserveInterest};
    static BODY: [u8; 4096] = {
        let mut bytes = [0; 4096];
        let mut i = 0;
        while i < bytes.len() {
            bytes[i] = (i / 1024) as u8 + (i % 251) as u8;
            i += 1;
        }
        bytes
    };
    fn stable(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    fn changed(_: Request<'_>) -> Response<'static> {
        Response::content(&[b'B'; 4096]).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for failed_num in [0, 2, 3] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("stable", get(stable))
            .route("changed", get(changed))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let key = BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
            .with_identity(BodyTag::new(b"v1").unwrap());
        let resource = app.site.observe_resource(&["stable"]);
        app.engine
            .insert_observe(ObserveInterest::new(key.token(), peer).with_resource(resource))
            .unwrap();
        assert_eq!(
            app.notify(0, &["stable"], Response::content(&BODY).etag(b"v1"))
                .unwrap(),
            1
        );
        assert_eq!(last_wide(&app).payload(), &BODY[..1024]);
        assert!(last_wide(&app).observe().is_some());
        let id = app.engine.lookup_tx_body(key).unwrap();
        for num in 1..=3u8 {
            let block = [(num << 4) | 6];
            let (wire, n) = encode_wide(
                Code::GET,
                &["stable"],
                &[Opt::opaque(OptionNumber::BLOCK2, &block)],
                0x7400 + u16::from(num),
            );
            if num == failed_num {
                app.transport_mut().send_n = 4;
                app.transport_mut().inbox = Some((peer, wire, n));
                assert!(app.poll(u64::from(num) * 10).is_err());
                assert_eq!(
                    app.engine.tx_body_payload(id),
                    if num == 3 { None } else { Some(&BODY[..]) }
                );
                let pins = (0..app.engine.capacities().dedup_entries)
                    .filter_map(|n| {
                        app.engine
                            .dedup_entry(crate::storage::SlotId::from_index(n))
                    })
                    .filter(|row| row.tx_pin().is_some())
                    .count();
                assert_eq!(app.engine.tx_occupied(), pins);
            }
            app.transport_mut().send_n = 0;
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(u64::from(num) * 10 + 1).unwrap();
            let response = last_wide(&app);
            let start = usize::from(num) * 1024;
            assert_eq!(response.payload(), &BODY[start..start + 1024]);
            assert_eq!(response.etag().next(), Some(&b"v1"[..]));
            assert!(response.observe().is_none());
            if num < 3 {
                assert_eq!(app.engine.tx_body_payload(id), Some(&BODY[..]));
                let before = app.engine.tx_body_transfer(id).unwrap();
                let (bad, bad_n) = encode_wide(
                    Code::GET,
                    &["changed"],
                    &[Opt::opaque(OptionNumber::BLOCK2, &block)],
                    0x7500 + u16::from(num),
                );
                app.transport_mut().send_n = 0;
                app.transport_mut().inbox = Some((peer, bad, bad_n));
                assert!(matches!(
                    app.poll(u64::from(num) * 10 + 2),
                    Err(Error::Block(BlockTransferError::IdentityMismatch))
                ));
                assert_eq!(app.transport().send_n, 0);
                assert_eq!(app.engine.tx_body_transfer(id), Some(before));
            } else {
                assert!(app.engine.tx_body_transfer(id).is_none());
                assert!(app.engine.start_block2(key, &BODY, 6).is_ok());
            }
        }
    }
}

#[test]
fn notification_snapshot_lifecycle_reclaims_only_server_response_body() {
    use crate::storage::ObserveInterest;
    static BODY: [u8; 4096] = [b'L'; 4096];
    fn current(_: Request<'_>) -> Response<'static> {
        Response::content(b"current").observe(0)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xa1]).unwrap();
    for mode in 0..5 {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("obs", get(current))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let resource = app.site.observe_resource(&["obs"]);
        app.engine
            .insert_observe(ObserveInterest::new(token, peer).with_resource(resource))
            .unwrap();
        let client = app
            .engine
            .insert_observe(ObserveInterest::new_client(token, peer))
            .unwrap();
        let key = BlockKey::new(token, peer);
        let upload = app.engine.start_block1(key, b"client upload", 0).unwrap();
        let now = if mode == 1 || mode == 4 {
            ObserveTransmission::CONFIRM_INTERVAL_MS
        } else {
            0
        };
        if mode == 1 || mode == 4 {
            assert_eq!(
                app.notify(0, &["obs"], Response::content(b"first"))
                    .unwrap(),
                1
            );
            app.transport_mut().send_n = 0;
        }
        assert_eq!(
            app.notify(now, &["obs"], Response::content(&BODY)).unwrap(),
            1
        );
        let note = last_wide(&app);
        let mid = note.message_id();
        assert_eq!(note.ty() == Type::Confirmable, mode == 1 || mode == 4);
        let body = super::response_body_for(&mut app.engine, key).unwrap();
        let mut unrelated = [0; WIRE];
        let n = encode(
            &Message::empty_rst(MessageId::new(mid.get().wrapping_add(1))),
            &mut unrelated,
        )
        .unwrap();
        app.transport_mut().inbox = Some((peer, unrelated, n));
        app.poll(now + 1).unwrap();
        assert!(app.engine.tx_body_transfer(body).is_some());
        app.transport_mut().send_n = 0;
        match mode {
            0 | 1 => {
                let mut wire = [0; WIRE];
                let n = encode(&Message::empty_rst(mid), &mut wire).unwrap();
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(now + 2).unwrap();
            }
            2 | 3 => {
                let option = if mode == 2 {
                    Opt::observe_deregister()
                } else {
                    Opt::observe_register()
                };
                let (wire, n) = encode_wide(Code::GET, &["obs"], &[option], 0x7600);
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(now + 2).unwrap();
            }
            _ => {
                for delta in [2_000, 6_000, 14_000, 30_000, 62_000] {
                    app.transport_mut().send_n = 0;
                    app.poll(now + delta).unwrap();
                }
            }
        }
        assert!(app.engine.tx_body_transfer(body).is_none(), "mode {mode}");
        assert_eq!(
            app.engine.tx_body_payload(upload),
            Some(&b"client upload"[..])
        );
        assert!(app.engine.observe_interest(client).is_some());
        assert_eq!(
            app.engine
                .lookup_observe(ObserveKey::new(token, peer))
                .is_some(),
            mode == 3
        );
        assert_eq!(app.engine.rx_occupied(), 0);
        assert_eq!(app.engine.tx_occupied(), 0);
        assert!(app.engine.start_block2(key, &BODY, 6).is_ok());
    }
}

#[test]
fn classic_block2_orders_etag_format_and_block_on_every_fragment() {
    static BODY: [u8; 2000] = {
        let mut body = [0; 2000];
        let mut i = 0;
        while i < body.len() {
            body[i] = (i % 251) as u8;
            i += 1;
        }
        body
    };
    fn handler(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY)
            .content_format(ContentFormat::OCTET_STREAM)
            .etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for num in 0..4u8 {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("large", get(handler))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let request = [(num << 4) | 5];
        let (wire, n) = encode_wide(
            Code::GET,
            &["large"],
            &[Opt::opaque(OptionNumber::BLOCK2, &request)],
            0x1234,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        // ACK, 2.05, token a1, ETag, Content-Format 42, Block2, payload marker.
        let block = request[0] | if num < 3 { 8 } else { 0 };
        let prefix = [
            0x61, 69, 0x12, 0x34, 0xa1, 0x42, b'v', b'1', 0x81, 42, 0xb1, block, 0xff,
        ];
        let io = app.transport();
        assert_eq!(io.send_n, 1);
        let reply = &io.sends[0][..io.send_lens[0]];
        let start = usize::from(num) * 512;
        assert_eq!(
            reply.strip_prefix(&prefix[..]),
            Some(&BODY[start..(start + 512).min(BODY.len())])
        );
    }
}

#[test]
fn classic_block2_replays_exact_fragment_without_reexecuting_handler() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static BODY: [u8; 3000] = [b'C'; 3000];
    fn handler(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&BODY).etag(b"v1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for code in [Code::GET, Code::POST] {
        for num in 0..3u8 {
            for fail_first in [false, true] {
                CALLS.store(0, Ordering::SeqCst);
                let mut app = App::profile::<profiles::Default>()
                    .deterministic_for_tests()
                    .block_wise::<true>()
                    .route("large", get(handler).post(handler))
                    .allow_unprotected()
                    .bind(WideLoopback::default())
                    .unwrap();
                let value = [(num << 4) | 6];
                let (wire, n) = encode_wide(
                    code,
                    &["large"],
                    &[Opt::opaque(OptionNumber::BLOCK2, &value)],
                    0x7800,
                );
                app.transport_mut().send_n = if fail_first { 4 } else { 0 };
                app.transport_mut().inbox = Some((peer, wire, n));
                assert_eq!(app.poll(0).is_err(), fail_first);
                assert_eq!(CALLS.load(Ordering::SeqCst), 1);
                app.transport_mut().send_n = 0;
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(1).unwrap();
                let first = app.transport().sends[0];
                let first_len = app.transport().send_lens[0];
                let response = last_wide(&app);
                let offset = usize::from(num) * 1024;
                assert_eq!(
                    response.payload(),
                    &BODY[offset..(offset + 1024).min(BODY.len())]
                );
                assert_eq!(response.etag().next(), Some(&b"v1"[..]));
                app.transport_mut().send_n = 0;
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(2).unwrap();
                assert_eq!(
                    &app.transport().sends[0][..app.transport().send_lens[0]],
                    &first[..first_len]
                );
                assert_eq!(CALLS.load(Ordering::SeqCst), 1);
                app.transport_mut().send_n = 0;
                app.poll(u64::from(Transmission::EXCHANGE_LIFETIME_MS) + 1)
                    .unwrap();
                assert_eq!(app.engine.tx_occupied(), 0);
                assert_eq!(app.engine.rx_occupied(), 0);
                assert!(
                    super::response_body_for(
                        &mut app.engine,
                        BlockKey::new(Token::new(&[0xa1]).unwrap(), peer)
                    )
                    .is_none()
                );
            }
        }
    }
}

#[test]
fn response_unprocessed_options_preserves_fields_and_refuses_overflow() {
    use crate::message::ProblemError;
    let original = Response::<crate::message::Token>::problem(Code::BAD_OPTION)
        .title("Bad Option")
        .detail("unsupported");
    let response = original.unprocessed_options(&[23, 60]).unwrap();
    let details = response.problem_details().unwrap();
    assert_eq!(details.response_code(), Some(Code::BAD_OPTION));
    assert_eq!(details.title_text(), Some("Bad Option"));
    assert_eq!(details.detail_text(), Some("unsupported"));
    assert!(details.unprocessed_options().eq([23, 60]));
    assert!(matches!(
        original.unprocessed_options(&[]),
        Err(ProblemError::Invalid)
    ));
    assert!(matches!(
        original.unprocessed_options(&[u64::MAX; 32]),
        Err(ProblemError::BufferTooSmall)
    ));
    let malformed = Response::<crate::message::Token>::content(b"not cbor")
        .content_format(ContentFormat::PROBLEM_DETAILS);
    assert!(matches!(
        malformed.unprocessed_options(&[1]),
        Err(ProblemError::Invalid)
    ));
    let plain = Response::<crate::message::Token>::new(Code::BAD_OPTION)
        .unprocessed_options(&[23])
        .unwrap();
    assert_eq!(plain.payload(), &[0xa2, 0x23, 0x18, 0x82, 0x27, 0x17]);
}

#[test]
fn replay_cache_admission_distinguishes_eviction_from_real_saturation() {
    use crate::storage::{DedupEntry, DedupKey};
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for evictable in [false, true] {
        let mut app = record_client();
        let capacity = app.engine.capacities().tx_datagram_slots;
        for index in 0..capacity {
            let tx = app.engine.acquire_tx().unwrap();
            app.engine.write_tx(tx, &[b'R'; 128], peer).unwrap();
            if evictable {
                let entry = DedupEntry::new(MessageId::new(100 + index as u16), peer)
                    .with_due_ms(1000 + index as u64)
                    .with_tx_pin(tx);
                app.engine.insert_dedup(entry).unwrap();
            }
        }
        let before = app.metrics().saturated;
        let acquired = super::acquire_tx_or_evict(&mut app.engine);
        if evictable {
            assert!(acquired.is_some());
            assert_eq!(
                app.metrics().saturated,
                before,
                "recoverable cache eviction is not caller-visible saturation"
            );
            let id = app
                .engine
                .lookup_dedup(DedupKey::new(MessageId::new(100), peer))
                .unwrap();
            let evicted = app.engine.dedup_entry(id).unwrap();
            assert!(evicted.tx_pin().is_none());
            assert!(
                evicted.replay().is_some(),
                "old request remains ACKed without re-execution"
            );
            app.engine.release_tx(acquired.unwrap()).unwrap();
            assert_eq!(app.engine.tx_occupied(), capacity - 2);
        } else {
            assert!(acquired.is_none());
            assert_eq!(app.metrics().saturated, before);
            assert_eq!(app.metrics().admission_tx_refused, 1);
            assert_eq!(app.engine.tx_occupied(), capacity);
        }
    }
}

#[test]
fn observe_reregistration_after_removal_starts_a_new_relation() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let register = [Opt::observe_register()];
    for by_rst in [true, false] {
        let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &register, 0x1101);
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .route(&["sensors", "temp"], get(get_obs))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        assert_eq!(last_wide(&app).observe(), Some(Ok(0)));
        app.transport_mut().send_n = 0;
        assert_eq!(
            app.notify(
                1,
                &["sensors", "temp"],
                Response::content(b"obs-1").content_format(ContentFormat::TEXT_PLAIN),
            )
            .unwrap(),
            1
        );
        assert_eq!(last_wide(&app).observe(), Some(Ok(1)));
        let mid = last_wide(&app).message_id();
        app.transport_mut().send_n = 0;
        if by_rst {
            inject_empty_rst(&mut app, peer, mid);
            app.poll(2).unwrap();
        } else {
            let (bye, len) = encode_wide(
                Code::GET,
                &["sensors", "temp"],
                &[Opt::observe_deregister()],
                0x1102,
            );
            app.transport_mut().inbox = Some((peer, bye, len));
            app.poll(2).unwrap();
        }
        assert!(!observe_registered(&app, peer));
        assert_eq!(
            app.notify(
                3,
                &["sensors", "temp"],
                Response::content(b"gone").content_format(ContentFormat::TEXT_PLAIN),
            )
            .unwrap(),
            0
        );
        let (again, again_n) = encode_wide(Code::GET, &["sensors", "temp"], &register, 0x1103);
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, again, again_n));
        app.poll(4).unwrap();
        assert!(observe_registered(&app, peer));
        assert_eq!(last_wide(&app).observe(), Some(Ok(0)));
        app.transport_mut().send_n = 0;
        assert_eq!(
            app.notify(
                5,
                &["sensors", "temp"],
                Response::content(b"again").content_format(ContentFormat::TEXT_PLAIN),
            )
            .unwrap(),
            1
        );
        assert_eq!(last_wide(&app).payload(), b"again");
        assert_eq!(last_wide(&app).observe(), Some(Ok(1)));
    }
}

#[test]
fn observe_notifications_decline_query_selection_and_recover_queryless() {
    let peer_a = Endpoint::v4([192, 0, 2, 1], 5683);
    let peer_b = Endpoint::v4([192, 0, 2, 3], 5683);
    let token_a = Token::new(&[0xa1]).unwrap();
    let token_b = Token::new(&[0xb1]).unwrap();
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide_token(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register(), Opt::uri_query("u=c")],
        0x1201,
        token_a,
    );
    app.transport_mut().inbox = Some((peer_a, wire, n));
    app.poll(0).unwrap();
    let (wire, n) = encode_wide_token(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register(), Opt::uri_query("u=f")],
        0x1202,
        token_b,
    );
    app.transport_mut().inbox = Some((peer_b, wire, n));
    app.poll(1).unwrap();
    assert!(last_wide(&app).observe().is_none());
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify(
            2,
            &["sensors", "temp"],
            Response::content(b"wrong").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        0
    );
    assert_eq!(app.transport().send_n, 0);
    assert!(!observe_live(&app, peer_a, token_a));
    assert!(!observe_live(&app, peer_b, token_b));
    let (wire, n) = encode_wide_token(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register()],
        0x1203,
        token_a,
    );
    app.transport_mut().inbox = Some((peer_a, wire, n));
    app.poll(3).unwrap();
    assert_eq!(last_wide(&app).observe(), Some(Ok(0)));
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify(
            4,
            &["sensors", "temp"],
            Response::content(b"fresh").content_format(ContentFormat::TEXT_PLAIN)
        )
        .unwrap(),
        1
    );
    assert_eq!(last_wide(&app).payload(), b"fresh");
    assert!(!observe_live(&app, peer_b, token_b));
}

#[test]
fn observe_transfer_registration_and_selection_capacity_refusal_recover() {
    fn snapshot(_: Request<'_>) -> Response<'static> {
        Response::content(b"0123456789abcdef0123456789abcdef")
            .content_format(ContentFormat::TEXT_PLAIN)
            .etag(b"version1")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(&[0xa1]).unwrap();
    for method in [Code::GET, Code::FETCH] {
        // Both transfer profiles register; a later selection-capacity refusal
        // must still retire the same-token relation and allow a fresh request.
        for (number, value) in [(OptionNumber::BLOCK2, 0x10), (OptionNumber::Q_BLOCK2, 0x10)] {
            for refresh in [false, true] {
                let mut app = App::profile::<profiles::Default>()
                    .deterministic_for_tests()
                    .block_wise::<true>()
                    .route(
                        "obs",
                        get(snapshot).fetch(snapshot).observe_selected(snapshot),
                    )
                    .allow_unprotected()
                    .bind(WideLoopback::default())
                    .unwrap();
                let cf = ContentFormat::CBOR.encode();
                let ordinary = [Opt::observe_register(), Opt::content_format(&cf)];
                if refresh {
                    let (wire, n) = encode_wide_token(method, &["obs"], &ordinary, 100, token);
                    app.transport_mut().inbox = Some((peer, wire, n));
                    app.poll(0).unwrap();
                    assert!(observe_live(&app, peer, token));
                    app.transport_mut().send_n = 0;
                }
                let block = [value];
                let options = [
                    Opt::observe_register(),
                    Opt::content_format(&cf),
                    Opt::new(number, &block),
                ];
                let (wire, n) = encode_wide_token(method, &["obs"], &options, 101, token);
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(1).unwrap();
                let response = last_wide(&app);
                assert_eq!(response.code(), Code::CONTENT);
                assert_eq!(response.observe(), Some(Ok(u32::from(refresh))));
                let selected = response
                    .get_options(number)
                    .next()
                    .unwrap()
                    .as_block()
                    .unwrap();
                assert_eq!(
                    selected.num(),
                    if number == OptionNumber::BLOCK2 { 0 } else { 1 }
                );
                assert!(observe_live(&app, peer, token));
                app.transport_mut().send_n = 0;
                let query = [b'x'; 255];
                let query = core::str::from_utf8(&query).unwrap();
                let oversized = [
                    Opt::observe_register(),
                    Opt::content_format(&cf),
                    Opt::uri_query(query),
                    Opt::uri_query(query),
                ];
                let (wire, n) = encode_wide_token(method, &["obs"], &oversized, 102, token);
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(2).unwrap();
                assert_eq!(last_wide(&app).code(), Code::CONTENT);
                assert!(last_wide(&app).observe().is_none());
                assert!(!observe_live(&app, peer, token));
                // A declined refresh must not leave a stale relation emitting
                // notifications after the ordinary response ended observation.
                assert_eq!(app.notify(3, &["obs"], snapshot_for_test()).unwrap(), 0);
                app.transport_mut().send_n = 0;
                let (wire, n) = encode_wide_token(method, &["obs"], &ordinary, 103, token);
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(4).unwrap();
                assert_eq!(last_wide(&app).observe(), Some(Ok(0)));
                assert!(observe_live(&app, peer, token));
            }
        }
    }

    fn snapshot_for_test() -> Response<'static> {
        Response::content(b"updated").content_format(ContentFormat::TEXT_PLAIN)
    }
}

#[test]
fn observe_sequence_starts_at_zero_on_a_new_app() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let extra = [Opt::observe_register()];
    let (wire, n) = encode_wide(Code::GET, &["sensors", "temp"], &extra, 0x1301);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    for step in 1..=3u32 {
        app.transport_mut().send_n = 0;
        assert_eq!(
            app.notify(
                u64::from(step) * 3_001,
                &["sensors", "temp"],
                Response::content(b"n").content_format(ContentFormat::TEXT_PLAIN),
            )
            .unwrap(),
            1
        );
        assert_eq!(last_wide(&app).observe(), Some(Ok(step)));
    }
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["sensors", "temp"], get(get_obs))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(last_wide(&app).observe(), Some(Ok(0)));
}

#[test]
fn large_notification_metadata_is_repeated_through_the_final_block() {
    use crate::storage::ObserveInterest;
    static BODY: [u8; 4096] = [b'N'; 4096];
    fn follow(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY)
            .etag(b"v1")
            .content_format(ContentFormat::OCTET_STREAM)
            .max_age(60)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for (format, max_age) in [(Some(ContentFormat::TEXT_PLAIN), Some(15u32)), (None, None)] {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("note", get(follow))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let resource = app.site.observe_resource(&["note"]);
        app.engine
            .insert_observe(
                ObserveInterest::new(Token::new(&[0xa1]).unwrap(), peer)
                    .with_resource(resource)
                    .with_content_format(format),
            )
            .unwrap();
        let mut note = Response::content(&BODY).etag(b"v1");
        if let Some(format) = format {
            note = note.content_format(format);
        }
        if let Some(seconds) = max_age {
            note = note.max_age(seconds);
        }
        assert_eq!(app.notify(0, &["note"], note).unwrap(), 1);
        let first = last_wide(&app);
        assert_eq!(first.content_format().transpose().unwrap(), format);
        assert_eq!(first.max_age().transpose().unwrap(), max_age);
        assert!(first.observe().is_some());
        assert_eq!(first.payload(), &BODY[..1024]);
        for num in 1..=3u8 {
            let block = [(num << 4) | 6];
            let (wire, n) = encode_wide(
                Code::GET,
                &["note"],
                &[Opt::opaque(OptionNumber::BLOCK2, &block)],
                0x7700 + u16::from(num),
            );
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(u64::from(num)).unwrap();
            let response = last_wide(&app);
            let start = usize::from(num) * 1024;
            assert_eq!(response.payload(), &BODY[start..start + 1024]);
            assert_eq!(response.content_format().transpose().unwrap(), format);
            assert_eq!(response.max_age().transpose().unwrap(), max_age);
            assert!(response.observe().is_none());
            assert_eq!(response.etag().next(), Some(&b"v1"[..]));
        }
    }
}

#[test]
fn qblock1_duplicate_after_set_repeats_continue_only_for_the_finishing_block() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(|_| panic!("incomplete body dispatched")))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    for num in 0..10u32 {
        let (mut wire, n) =
            encode_block_req(q_block1(&[b'A'; 16], num, true, 0x3e00 + num as u16, 176));
        wire[0] |= 0x10;
        app.transport_mut().last_send = None;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(num)).unwrap();
        if num < 9 {
            assert!(app.transport().last_send.is_none());
        } else {
            let (_, bytes, len) = app.transport().last_send.unwrap();
            let reply = decode(&bytes[..len]).unwrap();
            assert_eq!(reply.code(), Code::CONTINUE);
            assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
        }
    }
    let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 0, true, 0x3e10, 176));
    wire[0] |= 0x10;
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(20).unwrap();
    assert!(app.transport().last_send.is_none());
    let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 9, true, 0x3e19, 176));
    wire[0] |= 0x10;
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(21).unwrap();
    let (_, bytes, len) = app.transport().last_send.unwrap();
    let reply = decode(&bytes[..len]).unwrap();
    assert_eq!(reply.code(), Code::CONTINUE);
    assert_eq!(reply.ty(), Type::NonConfirmable);
    assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
    let (wire, n) = encode_block_req(q_block1(&[b'A'; 16], 3, true, 0x3e23, 176));
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(22).unwrap();
    let (_, bytes, len) = app.transport().last_send.unwrap();
    let ack = decode(&bytes[..len]).unwrap();
    assert!(ack.is_empty_ack());

    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(|_| panic!("incomplete body dispatched")))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    for num in 1..=9u32 {
        let (mut wire, n) =
            encode_block_req(q_block1(&[b'A'; 16], num, true, 0x3f00 + num as u16, 176));
        wire[0] |= 0x10;
        app.transport_mut().last_send = None;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(num)).unwrap();
        assert!(app.transport().last_send.is_none());
    }
    let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 0, true, 0x3f00, 176));
    wire[0] |= 0x10;
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(10).unwrap();
    let (_, bytes, len) = app.transport().last_send.unwrap();
    let reply = decode(&bytes[..len]).unwrap();
    assert_eq!(reply.code(), Code::CONTINUE);
    assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
    let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 0, true, 0x3f10, 176));
    wire[0] |= 0x10;
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(11).unwrap();
    let (_, bytes, len) = app.transport().last_send.unwrap();
    let reply = decode(&bytes[..len]).unwrap();
    assert_eq!(reply.q_block1().unwrap().unwrap().num(), 9);
    let (mut wire, n) = encode_block_req(q_block1(&[b'A'; 16], 1, true, 0x3f11, 176));
    wire[0] |= 0x10;
    app.transport_mut().last_send = None;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(12).unwrap();
    assert!(app.transport().last_send.is_none());
}

#[test]
fn qblock1_missing_reports_are_one_per_poll_and_not_held_for_nstart() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(LED_PATH, put(|_| panic!("incomplete body dispatched")))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    struct Step {
        token: &'static [u8],
        tag: &'static [u8],
        num: u32,
        more: bool,
        mid: u16,
        now: u64,
    }
    let steps = [
        Step {
            token: &[0x11],
            tag: b"tag-a",
            num: 0,
            more: true,
            mid: 100,
            now: 0,
        },
        Step {
            token: &[0x22],
            tag: b"tag-b",
            num: 0,
            more: true,
            mid: 110,
            now: 0,
        },
        Step {
            token: &[0x11],
            tag: b"tag-a",
            num: 2,
            more: false,
            mid: 102,
            now: 1,
        },
        Step {
            token: &[0x22],
            tag: b"tag-b",
            num: 2,
            more: false,
            mid: 112,
            now: 1,
        },
    ];
    for step in steps {
        let Step {
            token,
            tag,
            num,
            more,
            mid,
            now,
        } = step;
        let payload = [b'A'; 16];
        let block = BlockValue::from_size(num, more, 16).unwrap().encode();
        let size = encode_uint(48);
        let mut opts = OptionsBuilder::<8>::new();
        opts.push(Opt::uri_path("leds")).unwrap();
        opts.push(Opt::uri_path("0")).unwrap();
        opts.push(Opt::q_block1(&block)).unwrap();
        opts.push(Opt::size1(&size)).unwrap();
        opts.push(Opt::request_tag(tag)).unwrap();
        let msg = Message::new(Type::NonConfirmable, Code::PUT, MessageId::new(mid))
            .with_token(Token::new(token).unwrap())
            .with_options(opts.as_slice())
            .with_payload(&payload);
        let mut wire = [0u8; 256];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().last_send = None;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(now).unwrap();
        assert!(app.transport().last_send.is_none());
    }
    let due = 1 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS);
    let mut tokens = [Token::EMPTY; 2];
    for slot in &mut tokens {
        app.transport_mut().last_send = None;
        app.poll(due).unwrap();
        let (_, bytes, n) = app.transport().last_send.expect("report");
        let reply = decode(&bytes[..n]).unwrap();
        assert_eq!(reply.ty(), Type::NonConfirmable);
        assert_eq!(reply.code(), Code::REQUEST_ENTITY_INCOMPLETE);
        *slot = reply.token();
    }
    assert_ne!(tokens[0], tokens[1]);
    app.transport_mut().last_send = None;
    app.poll(due).unwrap();
    assert!(app.transport().last_send.is_none());
}

#[test]
fn full_datagram_collection_preserves_bytes_and_retries_short_buffer() {
    for borrowed in [false, true] {
        exercise_full_datagram_collection(borrowed);
    }
}

fn exercise_full_datagram_collection(borrowed: bool) {
    use crate::{
        CallFailure, ResponseBufferError,
        storage::{DatagramSlots, SlotId},
    };
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .full_responses()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let call = app.get("value").to(peer).send(0).unwrap();
    let request = app.transport_mut().sent[0].unwrap();
    let mid = decode(&request.1[..request.2]).unwrap().message_id();
    let body: [u8; 200] = core::array::from_fn(|index| index as u8);
    let format = ContentFormat::new(60).encode();
    let opts = [Opt::location_path("receipt"), Opt::content_format(&format)];
    let reply = Message::new(Type::Acknowledgement, Code::CONTENT, mid)
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(&body);
    let mut wire = [0; 256];
    let n = encode(&reply, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    app.poll(2).unwrap(); // held RX must not be dispatched a second time
    assert_eq!(app.engine_mut().rx_occupied(), 1);
    assert_eq!(
        app.next_poll_at(2),
        None,
        "held response is not dispatch work"
    );
    let mut short = [0xA5; 199];
    assert!(matches!(
        app.take_response_into(call, &mut short),
        Err(ResponseBufferError::TooSmall {
            required: 200,
            available: 199
        })
    ));
    assert_eq!(short, [0xA5; 199]);
    if borrowed {
        let slot = (0..app.engine().capacities().rx_datagram_slots)
            .find_map(|index| {
                let wire = app
                    .engine()
                    .storage()
                    .rx_payload(SlotId::from_index(index))?;
                Some(decode(wire).unwrap().payload().as_ptr())
            })
            .unwrap();
        let format = app
            .take_response_with(call, |reply| {
                assert_eq!(reply.payload().as_ptr(), slot);
                assert_eq!(reply.payload(), body);
                assert_eq!(reply.location_paths(), &["receipt"]);
                reply.format()
            })
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(format, Some(ContentFormat::new(60)));
        assert_eq!(app.engine_mut().rx_occupied(), 0);
        assert!(
            app.take_response_with(call, |_| panic!("consumed reply"))
                .unwrap()
                .is_none()
        );
        let reuse = app.get("value").to(peer).send(3).unwrap();
        assert!(
            app.take_response_with(reuse, |_| panic!("pending Call"))
                .unwrap()
                .is_none()
        );
        assert!(app.cancel(reuse));
        assert_eq!(
            app.take_response_with(reuse, |_| panic!("local failure")),
            Ok(Some(Err(CallFailure::Cancelled)))
        );
        return;
    }
    let mut output = [0; 200];
    let response = app
        .take_response_into(call, &mut output)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.payload(), body);
    assert!(!response.payload_truncated());
    assert_eq!(response.payload_src_len(), 200);
    assert_eq!(response.format(), Some(ContentFormat::new(60)));
    assert_eq!(response.location_paths(), &["receipt"]);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert!(app.take_response_into(call, &mut output).unwrap().is_none());
}

fn exercise_client_without_block_storage<S: super::AppStorage<Token = Token>>(
    mut app: App<profiles::Default, WideLoopback, DEFAULT_ROUTES, false, S>,
    protected: bool,
) {
    use crate::{CallFailure, error::BlockTransferError};

    #[cfg(feature = "oscore")]
    let mut server = {
        use crate::oscore::{DeriveParams, SecurityContext};
        // Public test identity; no persisted security state is exercised.
        let make = |sender, recipient| {
            SecurityContext::derive(DeriveParams {
                master_secret: &[0x42; 16],
                master_salt: &[],
                sender_id: sender,
                recipient_id: recipient,
                id_context: &[],
            })
            .unwrap()
        };
        if protected {
            app.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
            Some(make(&[2], &[1]))
        } else {
            None
        }
    };
    #[cfg(not(feature = "oscore"))]
    assert!(!protected);

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for (round, (q_block, more)) in [(false, true), (false, false), (true, true), (true, false)]
        .into_iter()
        .enumerate()
    {
        let now = round as u64 * 10;
        // Unsupported assembly must retire its Call and request binding,
        // including when the received block happens to be the last one.
        for blocked in [true, false] {
            app.transport_mut().send_n = 0;
            let call = app.get("value").to(peer).send(now).unwrap();
            let transport = app.transport();
            let request = decode(&transport.sends[0][..transport.send_lens[0]]).unwrap();
            let block = BlockValue::from_size(0, more, 16).unwrap().encode();
            let size = encode_uint(if more { 32 } else { 16 });
            let mut opts = OptionsBuilder::<3>::new();
            if blocked {
                opts.push(Opt::etag(b"v1")).unwrap();
                opts.push(if q_block {
                    Opt::q_block2(&block)
                } else {
                    Opt::block2(&block)
                })
                .unwrap();
                opts.push(Opt::size2(&size)).unwrap();
            }
            let body: [u8; 16] = core::array::from_fn(|index| index as u8);
            let reply = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
                .with_token(call.token())
                .with_options(opts.as_slice())
                .with_payload(&body);
            let mut wire = [0; WIRE];
            let n = {
                #[cfg(feature = "oscore")]
                if let Some(server) = server.as_mut() {
                    let mut inner = [0; WIRE];
                    let (_, binding) = server.unprotect_request(&request, &mut inner).unwrap();
                    server.protect_response(&reply, binding, &mut wire).unwrap()
                } else {
                    encode(&reply, &mut wire).unwrap()
                }
                #[cfg(not(feature = "oscore"))]
                encode(&reply, &mut wire).unwrap()
            };
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(now + 1).unwrap();
            let mut output = [0xA5; 16];
            let result = app.take_response_into(call, &mut output).unwrap().unwrap();
            if blocked {
                assert_eq!(
                    result.unwrap_err(),
                    CallFailure::BlockTransfer(BlockTransferError::NoBodyPools)
                );
                assert_eq!(output, [0xA5; 16]);
            } else {
                let reply = result.unwrap();
                assert_eq!(reply.code(), Code::CONTENT);
                assert_eq!(reply.payload(), body);
                assert!(!reply.payload_truncated());
            }
            assert_eq!(app.engine_mut().rx_occupied(), 0);
            assert_eq!(app.engine_mut().tx_occupied(), 0);
            assert!(app.take_response(call).is_none());
        }
    }
}

#[test]
fn client_without_block_storage_refuses_fragments_and_recovers() {
    for protected in [false, true] {
        #[cfg(not(feature = "oscore"))]
        if protected {
            continue;
        }
        for full in [false, true] {
            let builder = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<false>()
                .allow_unprotected();
            let builder = if full {
                builder.full_responses()
            } else {
                builder
            };
            let app = builder.bind(WideLoopback::default()).unwrap();
            exercise_client_without_block_storage(app, protected);
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn client_alloc_without_block_storage_refuses_fragments_and_recovers() {
    for protected in [false, true] {
        #[cfg(not(feature = "oscore"))]
        if protected {
            continue;
        }
        let app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .full_responses()
            .allow_unprotected()
            .bind_alloc(
                WideLoopback::default(),
                crate::storage::Capacities::from_profile::<profiles::Default>(),
            )
            .unwrap();
        exercise_client_without_block_storage(app, protected);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn one_app_allocated_storage_collects_beyond_legacy_hold_without_truncation() {
    for borrowed in [false, true] {
        exercise_large_collection(borrowed);
    }
}

#[cfg(feature = "alloc")]
fn exercise_large_collection(borrowed: bool) {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut capacities = crate::storage::Capacities::from_profile::<profiles::Default>()
        .with_block_wise::<profiles::Default>();
    capacities.rx_body_bytes = Some(8192);
    capacities.tx_body_bytes = Some(8192);
    let mut app = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .full_responses()
        .allow_unprotected()
        .bind_alloc(WideLoopback::default(), capacities)
        .unwrap();
    let call = app.get("large").non().to(peer).send(0).unwrap();
    let body: [u8; 6000] = core::array::from_fn(|index| (index % 251) as u8);
    for (num, payload) in body.chunks(1024).enumerate() {
        let block = BlockValue::from_size(num as u32, (num + 1) * 1024 < body.len(), 1024)
            .unwrap()
            .encode();
        let size = encode_uint(body.len() as u32);
        let opts = [Opt::etag(b"v1"), Opt::block2(&block), Opt::size2(&size)];
        let response = Message::new(
            Type::NonConfirmable,
            Code::CONTENT,
            MessageId::new(100 + num as u16),
        )
        .with_token(call.token())
        .with_options(&opts)
        .with_payload(payload);
        let mut wire = [0; WIRE];
        let n = encode(&response, &mut wire).unwrap();
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(num as u64 + 1).unwrap();
    }
    let mut output = [0xA5; 6000];
    assert!(matches!(
        app.take_response_into(call, &mut output[..5999]),
        Err(crate::ResponseBufferError::TooSmall {
            required: 6000,
            available: 5999
        })
    ));
    assert_eq!(output, [0xA5; 6000]);
    let held = (0..capacities.rx_body_slots.unwrap())
        .find_map(|index| {
            app.engine()
                .rx_body_payload(crate::storage::SlotId::from_index(index))
                .map(|bytes| bytes.as_ptr())
        })
        .unwrap();
    if borrowed {
        app.take_response_with(call, |reply| {
            assert_eq!(reply.payload().as_ptr(), held);
            assert_eq!(reply.payload(), body);
            assert_eq!(reply.body(), Some(&body[..]));
        })
        .unwrap()
        .unwrap()
        .unwrap();
    } else {
        let response = app
            .take_response_into(call, &mut output)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.payload(), body);
        assert_eq!(response.body(), Some(&body[..]));
        assert_eq!(response.payload_src_len(), body.len());
        assert!(!response.payload_truncated());
    }
    for i in 0..capacities.rx_body_slots.unwrap() {
        assert!(
            app.engine()
                .rx_body_transfer(crate::storage::SlotId::from_index(i))
                .is_none()
        );
    }
}

#[test]
fn deferred_completion_acknowledges_once_and_retransmits_only_wire_response() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .deferred::<4>()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let (wire, n) = encode_req(Code::POST, &["durable"], b"work");
    let mut handle = None;
    let mut calls = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll_with(0, |request, candidate| {
        assert_eq!(request.payload(), b"work");
        calls += 1;
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    let handle = handle.unwrap();
    assert!(
        decode(&app.transport_mut().sent[0].unwrap().1[..4])
            .unwrap()
            .is_empty_ack()
    );
    assert_eq!(app.transport_mut().sent_n, 1);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll_with(1, |_, _| {
        calls += 1;
        Response::changed()
    })
    .unwrap();
    assert_eq!(calls, 1);
    app.complete(
        handle,
        Response::changed().payload_borrowed(b"durable-receipt"),
        2,
    )
    .unwrap();
    assert_eq!(app.transport_mut().sent_n, 3); // ACK, duplicate ACK, completed CON
    let sent = app.transport_mut().sent[2].unwrap();
    let response = decode(&sent.1[..sent.2]).unwrap();
    assert_eq!(response.ty(), Type::Confirmable);
    assert_eq!(response.payload(), b"durable-receipt");
    app.poll(2002).unwrap(); // deliberate response loss
    assert_eq!(app.transport_mut().sent[3], Some(sent));
    assert!(matches!(
        app.complete(handle, Response::changed(), 2003),
        Err(Error::DeferredUnknown)
    ));
    let ack = Message::empty_ack(response.message_id());
    let mut ack_wire = [0; 256];
    let n = encode(&ack, &mut ack_wire).unwrap();
    app.transport_mut().inbox = Some((peer, ack_wire, n));
    app.poll(2004).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn deferred_capacity_expiry_and_stale_handles_are_explicit() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .deferred::<4>()
        .deferred_lifetime(10)
        .block_wise::<false>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let mut handles = [None; 4];
    for (index, handle) in handles.iter_mut().enumerate() {
        let (wire, n) = encode_req_mid(Code::POST, &["durable"], b"work", 100 + index as u16);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll_with(0, |_, candidate| {
            *handle = candidate;
            Response::deferred()
        })
        .unwrap();
        assert!(handle.is_some());
    }
    let full = app.resource_usage();
    assert_eq!(full.deferred.capacity, 4);
    assert_eq!(full.deferred.occupied, 4);
    assert_eq!(app.next_timeout(), Some(10));
    let (wire, n) = encode_req_mid(Code::POST, &["durable"], b"work", 104);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll_with(1, |_, candidate| {
        assert!(candidate.is_none());
        Response::deferred()
    })
    .unwrap();
    let refusal = app.transport_mut().sent[4].unwrap();
    assert_eq!(
        decode(&refusal.1[..refusal.2]).unwrap().code(),
        Code::SERVICE_UNAVAILABLE
    );
    assert!(app.cancel_deferred(handles[0].unwrap()));
    assert!(!app.cancel_deferred(handles[0].unwrap()));
    assert_eq!(app.resource_usage().deferred.occupied, 3);
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut new = None;
    // New MID is needed after the refusal's live duplicate history.
    let (wire, n) = encode_req_mid(Code::POST, &["durable"], b"work", 105);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll_with(2, |_, candidate| {
        new = candidate;
        Response::deferred()
    })
    .unwrap();
    assert_ne!(new, handles[0]);
    assert!(matches!(
        app.complete(handles[0].unwrap(), Response::changed(), 3),
        Err(Error::DeferredUnknown)
    ));
    assert!(matches!(
        app.complete(handles[1].unwrap(), Response::changed(), 10),
        Err(Error::DeferredUnknown)
    ));
    let truncated = Response::content_copy(&[0; 129]);
    assert!(matches!(
        app.complete(new.unwrap(), truncated, 11),
        Err(Error::Response(crate::ResponseError::PayloadTruncated))
    ));
    app.complete(new.unwrap(), Response::changed(), 11).unwrap();
}

#[test]
fn borrowed_response_tracks_exact_large_payload_length() {
    let body = [7; 70_000];
    let response = Response::<crate::message::Token>::new(Code::CONTENT).payload_borrowed(&body);
    assert_eq!(response.payload_src_len(), body.len());
    assert_eq!(response.payload(), body);
    assert!(!response.payload_truncated());
}

#[cfg(feature = "oscore")]
#[test]
fn canceled_oscore_deferred_response_resets_without_spending_other_call_state() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let make = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[3; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let mut server = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .deferred::<4>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    client.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
    server.set_oscore(&mut Some(make(&[2], &[1]))).unwrap();
    let old = client
        .post("durable")
        .to(peer)
        .payload(b"old")
        .send(0)
        .unwrap();
    server.transport_mut().inbox = Some((
        peer,
        client.transport().sends[0],
        client.transport().send_lens[0],
    ));
    let mut old_handle = None;
    server
        .poll_with(1, |_, handle| {
            old_handle = handle;
            Response::deferred()
        })
        .unwrap();
    client.transport_mut().inbox = Some((
        peer,
        server.transport().sends[0],
        server.transport().send_lens[0],
    ));
    client.poll(2).unwrap();
    assert!(client.cancel(old));
    assert_eq!(
        client.take_response(old).unwrap().unwrap_err(),
        crate::CallFailure::Cancelled
    );
    server
        .complete(old_handle.unwrap(), Response::content(b"late"), 3)
        .unwrap();
    let late = server.transport().sends[1];
    let late_len = server.transport().send_lens[1];
    let mid = decode(&late[..late_len]).unwrap().message_id();
    assert!(server.engine().lookup_pending_con(mid, peer).is_some());
    let next = client
        .post("durable")
        .to(peer)
        .payload(b"next")
        .send(4)
        .unwrap();
    let binding = client.oscore().unwrap().lookup(next.token());
    let replay = client.oscore().unwrap().replay_checkpoint();
    server.transport_mut().inbox = Some((
        peer,
        client.transport().sends[1],
        client.transport().send_lens[1],
    ));
    let mut next_handle = None;
    server
        .poll_with(5, |_, handle| {
            next_handle = handle;
            Response::deferred()
        })
        .unwrap();
    // Unexpected NON and ACK must not trigger a response or spend live state.
    for ty in [0x10, 0x20] {
        let mut other = late;
        other[0] = (other[0] & 0xcf) | ty;
        client.transport_mut().inbox = Some((peer, other, late_len));
        client.poll(6).unwrap();
        assert_eq!(client.transport().send_n, 2);
    }
    client.transport_mut().inbox = Some((peer, late, late_len));
    client.poll(7).unwrap();
    assert_eq!(client.transport().send_n, 3);
    let reset = client.transport().sends[2];
    let reset_len = client.transport().send_lens[2];
    let parsed = decode(&reset[..reset_len]).unwrap();
    assert_eq!(reset_len, 4);
    assert_eq!(parsed.ty(), Type::Reset);
    assert_eq!(parsed.message_id(), mid);
    assert!(parsed.token().is_empty());
    assert!(parsed.oscore().is_none());
    assert_eq!(client.oscore().unwrap().lookup(next.token()), binding);
    assert_eq!(client.oscore().unwrap().replay_checkpoint(), replay);
    assert!(client.take_response(next).is_none());
    server.transport_mut().inbox = Some((peer, reset, reset_len));
    server.poll(8).unwrap();
    assert!(server.engine().lookup_pending_con(mid, peer).is_none());
    server
        .complete(next_handle.unwrap(), Response::content(b"next reply"), 9)
        .unwrap();
    client.transport_mut().inbox = Some((
        peer,
        server.transport().sends[3],
        server.transport().send_lens[3],
    ));
    client.poll(10).unwrap();
    assert_eq!(
        client.take_response(next).unwrap().unwrap().payload(),
        b"next reply"
    );
}

#[cfg(feature = "oscore")]
#[test]
fn deferred_oscore_completion_preserves_authenticated_request_binding() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let secret = [3; 16];
    let make = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &secret,
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .deferred::<4>()
        .block_wise::<false>()
        .full_responses()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let mut server = crate::App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .deferred::<4>()
        .block_wise::<false>()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    client.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
    server.set_oscore(&mut Some(make(&[2], &[1]))).unwrap();
    let call = client
        .post("durable")
        .to(peer)
        .payload(b"request")
        .content_format(ContentFormat::new(60))
        .send(0)
        .unwrap();
    let transport = client.transport_mut();
    let request_wire = transport.sends[0];
    let request_len = transport.send_lens[0];
    let mut handle = None;
    server.transport_mut().inbox = Some((peer, request_wire, request_len));
    server
        .poll_with(1, |request, candidate| {
            assert_eq!(request.payload(), b"request");
            assert_eq!(request.content_format(), Some(Ok(ContentFormat::new(60))));
            handle = candidate;
            Response::deferred()
        })
        .unwrap();
    let transport = server.transport_mut();
    client.transport_mut().inbox = Some((peer, transport.sends[0], transport.send_lens[0]));
    client.poll(2).unwrap();
    assert!(client.take_response(call).is_none());
    let body = [0xA3; 300];
    server
        .complete(
            handle.unwrap(),
            Response::new(Code::CHANGED)
                .payload_borrowed(&body)
                .content_format(ContentFormat::new(60)),
            3,
        )
        .unwrap();
    let transport = server.transport_mut();
    assert!(
        decode(&transport.sends[1][..transport.send_lens[1]])
            .unwrap()
            .oscore()
            .is_some()
    );
    client.transport_mut().inbox = Some((peer, transport.sends[1], transport.send_lens[1]));
    client.poll(4).unwrap();
    let mut output = [0; 300];
    let response = client
        .take_response_into(call, &mut output)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.code(), Code::CHANGED);
    assert_eq!(response.format(), Some(ContentFormat::new(60)));
    assert_eq!(response.payload(), body);
}

#[cfg(feature = "alloc")]
#[test]
fn deferred_block2_snapshot_serves_followups_without_repeating_domain_work() {
    use alloc::collections::VecDeque;
    for protected in [false, true] {
        #[cfg(not(feature = "oscore"))]
        if protected {
            continue;
        }
        let peer = Endpoint::v4([192, 0, 2, 1], 5683);
        let mut capacities = crate::storage::Capacities::from_profile::<profiles::Default>()
            .with_block_wise::<profiles::Default>();
        capacities.rx_body_bytes = Some(81920);
        capacities.tx_body_bytes = Some(81920);
        let mut client = crate::App::builder()
            .deterministic_for_tests()
            .deferred::<4>()
            .block_wise::<true>()
            .full_responses()
            .allow_unprotected()
            .bind_alloc(WideLoopback::default(), capacities)
            .unwrap();
        let mut server = crate::App::builder()
            .deterministic_for_tests()
            .deferred::<4>()
            .block_wise::<true>()
            .allow_unprotected()
            .bind_alloc(WideLoopback::default(), capacities)
            .unwrap();
        #[cfg(feature = "oscore")]
        if protected {
            use crate::oscore::{DeriveParams, SecurityContext};
            let secret = [3; 16];
            let make = |sender, recipient| {
                SecurityContext::derive(DeriveParams {
                    master_secret: &secret,
                    master_salt: &[],
                    sender_id: sender,
                    recipient_id: recipient,
                    id_context: &[],
                })
                .unwrap()
            };
            client.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
            server.set_oscore(&mut Some(make(&[2], &[1]))).unwrap();
        }
        let mut domain_calls = 0;
        // Reuse the same four TX slots while more than eight dedup replies
        // pass through each large transfer and a subsequent durable request.
        for round in 0..2 {
            let body: alloc::vec::Vec<u8> = (0..70001).map(|index| (index % 251) as u8).collect();
            let call = client
                .post("durable")
                .to(peer)
                .payload(b"domain-command")
                .content_format(ContentFormat::CBOR)
                .send(round * 1000)
                .unwrap();
            let transport = client.transport_mut();
            let mut queued = VecDeque::from([(transport.sends[0], transport.send_lens[0])]);
            transport.send_n = 0;
            let mut finished = false;
            let mut output = alloc::vec![0; 70001];
            for now in (round * 1000 + 1)..(round * 1000 + 300) {
                let Some((wire, n)) = queued.pop_front() else {
                    break;
                };
                server.transport_mut().send_n = 0;
                server.transport_mut().inbox = Some((peer, wire, n));
                let mut handle = None;
                server
                    .poll_with(now, |request, candidate| {
                        domain_calls += 1;
                        assert_eq!(request.payload(), b"domain-command");
                        handle = candidate;
                        Response::deferred()
                    })
                    .unwrap();
                if let Some(handle) = handle {
                    server
                        .complete(
                            handle,
                            Response::new(Code::CHANGED)
                                .payload_borrowed(&body)
                                .content_format(ContentFormat::CBOR)
                                .etag(b"stable"),
                            now,
                        )
                        .unwrap();
                }
                let transport = server.transport_mut();
                let replies = transport.sends;
                let lengths = transport.send_lens;
                let count = transport.send_n;
                for i in 0..count {
                    client.transport_mut().inbox = Some((peer, replies[i], lengths[i]));
                    client.poll(now).unwrap();
                    let transport = client.transport_mut();
                    for i in 0..transport.send_n {
                        queued.push_back((transport.sends[i], transport.send_lens[i]));
                    }
                    transport.send_n = 0;
                    if let Some(response) = client.take_response_into(call, &mut output).unwrap() {
                        let response = response.unwrap();
                        assert_eq!(response.code(), Code::CHANGED);
                        assert_eq!(response.payload(), body);
                        assert_eq!(response.format(), Some(ContentFormat::CBOR));
                        assert_eq!(response.etag_bytes(), Some(&b"stable"[..]));
                        finished = true;
                    }
                }
            }
            assert!(finished, "protected={protected}");
            assert_eq!(domain_calls, round + 1);
            assert!(server.deferred.rows.iter().all(Option::is_none));
            for i in 0..capacities.tx_body_slots.unwrap() {
                assert!(
                    server
                        .engine()
                        .tx_body_transfer(crate::storage::SlotId::from_index(i))
                        .is_none()
                );
            }
            assert!(server.engine_mut().tx_occupied() <= capacities.tx_datagram_slots);
        }
    }
}

#[test]
fn failed_deferred_ack_retains_work_and_completion_send_failure_keeps_handle() {
    #[derive(Default)]
    struct Failable {
        io: RecordIo,
        fail: bool,
    }
    impl crate::storage::DatagramTransport for Failable {
        type Error = &'static str;
    }

    impl DatagramIo for Failable {
        fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.io.recv(bytes)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                self.fail = false;
                return Err("injected send failure");
            }
            self.io.send(peer, bytes)
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = crate::App::builder()
        .deterministic_for_tests()
        .deferred::<4>()
        .allow_unprotected()
        .bind(Failable::default())
        .unwrap();
    let (wire, n) = encode_req(Code::POST, &["durable"], b"work");
    let mut handle = None;
    let mut calls = 0;
    app.transport_mut().io.inbox = Some((peer, wire, n));
    app.transport_mut().fail = true;
    assert!(
        app.poll_with(0, |_, candidate| {
            calls += 1;
            handle = candidate;
            Response::deferred()
        })
        .is_err()
    );
    let handle = handle.unwrap();
    app.transport_mut().io.inbox = Some((peer, wire, n));
    app.poll_with(1, |_, _| {
        calls += 1;
        Response::changed()
    })
    .unwrap();
    assert_eq!(calls, 1);
    app.transport_mut().fail = true;
    assert!(app.complete(handle, Response::changed(), 2).is_err());
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    app.complete(handle, Response::changed(), 3).unwrap();
    assert!(matches!(
        app.complete(handle, Response::changed(), 4),
        Err(Error::DeferredUnknown)
    ));
}

#[test]
fn deferred_block2_wrong_route_refuses_and_expiry_reclaims_snapshot() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = crate::App::builder()
        .deterministic_for_tests()
        .deferred::<4>()
        .block_wise::<true>()
        .deferred_lifetime(10)
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide(Code::POST, &["durable"], &[], 100);
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    let body = [7; 2000];
    app.complete(
        handle.unwrap(),
        Response::new(Code::CHANGED)
            .payload_borrowed(&body)
            .etag(b"v1"),
        1,
    )
    .unwrap();
    assert!(app.deferred.rows.iter().flatten().any(|row| row.completed));
    app.transport_mut().send_n = 0;
    let block = BlockValue::from_size(1, false, 1024).unwrap().encode();
    let (wire, n) = encode_wide(Code::POST, &["another"], &[Opt::block2(&block)], 101);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll_with(2, |_, _| panic!("wrong route must not dispatch work"))
        .unwrap();
    let io = app.transport_mut();
    assert_eq!(
        decode(&io.sends[0][..io.send_lens[0]]).unwrap().code(),
        Code::BAD_REQUEST
    );
    assert!(app.deferred.rows.iter().flatten().any(|row| row.completed));
    app.poll(10).unwrap();
    assert!(app.deferred.rows.iter().all(Option::is_none));
    for i in 0..app.engine().capacities().tx_body_slots.unwrap() {
        assert!(
            app.engine()
                .tx_body_transfer(crate::storage::SlotId::from_index(i))
                .is_none()
        );
    }
}

#[cfg(feature = "oscore")]
#[test]
fn deferred_send_retry_uses_fresh_oscore_sequence_even_for_changed_intent() {
    use crate::oscore::{DeriveParams, SecurityContext};
    #[derive(Default)]
    struct Failable {
        io: RecordIo,
        fail: bool,
    }
    impl crate::storage::DatagramTransport for Failable {
        type Error = &'static str;
    }

    impl DatagramIo for Failable {
        fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
            self.io.recv(bytes)
        }
        fn send(&mut self, peer: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> {
            if self.fail {
                self.fail = false;
                return Err("injected uncertain send");
            }
            self.io.send(peer, bytes)
        }
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let secret = [3; 16];
    let make = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &secret,
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = make(&[1], &[2]);
    let mut app = crate::App::builder()
        .deterministic_for_tests()
        .deferred::<4>()
        .allow_unprotected()
        .bind(Failable::default())
        .unwrap();
    app.set_oscore(&mut Some(make(&[2], &[1]))).unwrap();
    let request = Message::new(Type::Confirmable, Code::POST, MessageId::new(100))
        .with_token(Token::new(b"request").unwrap());
    let mut wire = [0; 256];
    let n = client.protect_request(&request, &mut wire).unwrap();
    app.transport_mut().io.inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    assert_eq!(app.oscore().unwrap().sender_seq(), 0);
    app.transport_mut().fail = true;
    assert!(
        app.complete(
            handle.unwrap(),
            Response::changed().payload_borrowed(b"first"),
            1
        )
        .is_err()
    );
    assert_eq!(app.oscore().unwrap().sender_seq(), 1);
    app.complete(
        handle.unwrap(),
        Response::changed().payload_borrowed(b"second"),
        2,
    )
    .unwrap();
    assert_eq!(app.oscore().unwrap().sender_seq(), 2);
}

fn explicit_con_app(now: u64) -> App<profiles::Default, WideLoopback> {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 100);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("obs", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(now).unwrap();
    app.transport_mut().send_n = 0;
    app
}

fn inject_observe_control(
    app: &mut App<profiles::Default, WideLoopback>,
    peer: Endpoint,
    mid: MessageId,
    ty: Type,
) {
    let mut wire = [0; WIRE];
    let n = encode(&Message::new(ty, Code::EMPTY, mid), &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
}

#[test]
fn explicit_con_notification_resets_adaptive_deadline_without_clock_wrap() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for now in [
        0,
        u64::MAX - ObserveTransmission::CONFIRM_INTERVAL_MS - 100,
        u64::MAX - 100,
    ] {
        let mut app = explicit_con_app(now);
        assert_eq!(
            app.notify_confirmable(now, &["obs"], obs_snapshot())
                .unwrap(),
            1
        );
        assert_eq!(last_wide(&app).ty(), Type::Confirmable);
        let mid = last_wide(&app).message_id();
        let id = app
            .engine()
            .lookup_observe(ObserveKey::new(Token::new(&[0xa1]).unwrap(), peer))
            .unwrap();
        let due = now.saturating_add(ObserveTransmission::CONFIRM_INTERVAL_MS);
        assert_eq!(
            app.engine().observe_interest(id).unwrap().confirm_due_ms(),
            Some(due)
        );
        inject_observe_control(&mut app, peer, mid, Type::Acknowledgement);
        app.poll(now + 1).unwrap();
        app.transport_mut().send_n = 0;
        assert_eq!(app.notify(now + 2, &["obs"], obs_snapshot()).unwrap(), 1);
        assert_eq!(last_wide(&app).ty(), Type::NonConfirmable);
        assert_eq!(
            app.notify_confirmable(now + 3, &["obs"], obs_snapshot())
                .unwrap(),
            0
        );
        assert_eq!(app.transport().send_n, 1, "explicit CON bypassed NON hold");
        assert_eq!(
            app.engine().observe_interest(id).unwrap().confirm_due_ms(),
            Some(due),
            "refused send changed adaptive policy"
        );
    }
}

#[test]
fn explicit_con_notification_send_failure_retries_as_con_and_recovers() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = explicit_con_app(0);
    let id = app
        .engine()
        .lookup_observe(ObserveKey::new(Token::new(&[0xa1]).unwrap(), peer))
        .unwrap();
    app.transport_mut().send_n = 4;
    assert!(matches!(
        app.notify_confirmable(0, &["obs"], obs_snapshot()),
        Err(Error::Io(_))
    ));
    let row = app.engine().observe_interest(id).unwrap();
    assert!(row.must_confirm(0));
    assert!(row.is_pending());
    assert_eq!(row.seq(), 0);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.metrics().observe_notify, 0);
    app.transport_mut().send_n = 0;
    app.poll(1).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(last_wide(&app).ty(), Type::Confirmable);
    assert_eq!(last_wide(&app).payload(), b"obs-snap");
    assert_eq!(last_wide(&app).observe(), Some(Ok(1)));
    let mid = last_wide(&app).message_id();
    inject_observe_control(&mut app, peer, mid, Type::Reset);
    app.poll(2).unwrap();
    assert!(!observe_registered(&app, peer));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(
        app.notify_confirmable(3, &["obs"], obs_snapshot()).unwrap(),
        0
    );
    let (wire, n) = encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 101);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.transport_mut().send_n = 0;
    app.poll(4).unwrap();
    assert_eq!(
        app.notify_confirmable(5, &["obs"], obs_snapshot()).unwrap(),
        1
    );
    assert_eq!(last_wide(&app).ty(), Type::Confirmable);
}

#[test]
fn explicit_con_notification_controls_require_matching_mid_and_endpoint() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let other = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = explicit_con_app(0);
    let (wire, n) = encode_wide(Code::GET, &["obs"], &[Opt::observe_register()], 101);
    app.transport_mut().inbox = Some((other, wire, n));
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify_confirmable(1, &["obs"], obs_snapshot()).unwrap(),
        2
    );
    let token = Token::new(&[0xa1]).unwrap();
    let first = app
        .engine()
        .lookup_observe(ObserveKey::new(token, peer))
        .unwrap();
    let second = app
        .engine()
        .lookup_observe(ObserveKey::new(token, other))
        .unwrap();
    let first_mid = app
        .engine()
        .observe_interest(first)
        .unwrap()
        .notify_hold()
        .unwrap()
        .con_mid()
        .unwrap();
    let second_mid = app
        .engine()
        .observe_interest(second)
        .unwrap()
        .notify_hold()
        .unwrap()
        .con_mid()
        .unwrap();
    assert_ne!(first_mid, second_mid);
    for ty in [Type::Acknowledgement, Type::Reset] {
        for (endpoint, mid) in [(other, first_mid), (peer, second_mid)] {
            inject_observe_control(&mut app, endpoint, mid, ty);
            app.poll(2).unwrap();
            assert_eq!(
                app.notify_confirmable(2, &["obs"], obs_snapshot()).unwrap(),
                0
            );
            assert_eq!(app.transport().send_n, 2);
            assert!(
                app.engine()
                    .observe_interest(first)
                    .unwrap()
                    .is_notify_held(2)
            );
            assert!(
                app.engine()
                    .observe_interest(second)
                    .unwrap()
                    .is_notify_held(2)
            );
        }
    }
    inject_observe_control(&mut app, peer, first_mid, Type::Acknowledgement);
    app.poll(3).unwrap();
    assert!(
        !app.engine()
            .observe_interest(first)
            .unwrap()
            .is_notify_held(3)
    );
    assert!(
        app.engine()
            .observe_interest(second)
            .unwrap()
            .is_notify_held(3)
    );
    inject_observe_control(&mut app, other, second_mid, Type::Reset);
    app.poll(4).unwrap();
    assert!(app.engine().observe_interest(first).is_some());
    assert!(app.engine().observe_interest(second).is_none());
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify_confirmable(5, &["obs"], obs_snapshot()).unwrap(),
        1
    );
}

#[test]
fn explicit_con_notification_preserves_per_endpoint_admission_and_validation() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = explicit_con_app(0);
    let (wire, n) = encode_nstart_wire(Code::GET, &["obs"], &[Opt::observe_register()], 101, 0xa2);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    app.transport_mut().send_n = 0;
    assert!(matches!(
        app.notify_confirmable(2, &["obs"], obs_snapshot().location_path("..")),
        Err(Error::Response(_))
    ));
    for token in [0xa1, 0xa2] {
        let id = app
            .engine()
            .lookup_observe(ObserveKey::new(Token::new(&[token]).unwrap(), peer))
            .unwrap();
        let row = app.engine().observe_interest(id).unwrap();
        assert!(!row.must_confirm(2));
        assert_eq!(row.seq(), 0);
    }
    assert_eq!(
        app.notify_confirmable(2, &["missing"], obs_snapshot())
            .unwrap(),
        0
    );
    assert_eq!(app.transport().send_n, 0);
    assert_eq!(
        app.notify_confirmable(2, &["obs"], obs_snapshot()).unwrap(),
        1
    );
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(last_wide(&app).ty(), Type::Confirmable);
    assert_eq!(app.metrics().observe_notify, 1);
    assert_eq!(app.metrics().nstart_reject, 1);
}

#[test]
fn supersession_mid_exhaustion_refuses_and_retained_block2_can_shrink() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    for block_body in [false, true] {
        let (wire, n) = encode_wide(
            Code::GET,
            &["sensors", "temp"],
            &[Opt::observe_register()],
            0x1001,
        );
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("sensors/temp", get(get_obs).observe(obs_snapshot))
            .allow_unprotected()
            .bind(WideLoopback {
                inbox: Some((peer, wire, n)),
                ..WideLoopback::default()
            })
            .unwrap();
        app.poll(0).unwrap();
        let key = ObserveKey::new(last_wide(&app).token(), peer);
        let response = if block_body {
            Response::content(&[7; 2000])
                .content_format(ContentFormat::TEXT_PLAIN)
                .etag(b"large")
        } else {
            obs_snapshot()
        };
        app.notify_confirmable(1, &["sensors", "temp"], response)
            .unwrap();
        let mid = last_wide(&app).message_id();
        let slot = app.engine.lookup_pending_con(mid, peer).unwrap();
        let original = app.engine.pending_con(slot).unwrap();
        let row_id = app.engine.lookup_observe(key).unwrap();
        let old_row = app.engine.observe_interest(row_id).unwrap();
        let old_wire = app.transport().sends[1];
        let old_len = app.transport().send_lens[1];
        if !block_body {
            for _ in 1..65536 {
                app.ids
                    .next_for::<&'static str, _, _>(&app.engine, &mut app.io, 1)
                    .unwrap();
            }
        }
        assert_eq!(app.signal(&["sensors", "temp"]), 1);
        let due = original.rto().next_timeout_ms().unwrap();
        if block_body {
            app.poll(due).unwrap();
            assert_ne!(last_wide(&app).message_id(), mid);
            assert_eq!(last_wide(&app).payload(), b"obs-snap");
            assert!(
                super::response_body_for(&mut app.engine, BlockKey::new(key.token(), peer))
                    .is_none()
            );
            assert_eq!(
                app.engine.pending_con(slot).unwrap().rto(),
                original.rto().next_attempt(due).unwrap()
            );
            continue;
        }
        let error = app.poll(due).unwrap_err();
        assert_eq!(
            error,
            Error::Identity(super::IdentityError::MessageIdExhausted)
        );
        assert_eq!(last_wide(&app).message_id(), mid);
        assert_eq!(
            &app.transport().sends[2][..app.transport().send_lens[2]],
            &old_wire[..old_len]
        );
        let after = app.engine.pending_con(slot).unwrap();
        assert_eq!(after.rto(), original.rto().next_attempt(due).unwrap());
        let row = app.engine.observe_interest(row_id).unwrap();
        assert_eq!(row.notify_hold(), old_row.notify_hold());
        assert_eq!(row.seq(), old_row.seq());
        assert!(row.is_pending());
        assert!(row.superseded_con_mids().is_empty());
    }
}

#[test]
fn observe_snapshot_matches_repeated_custom_cache_keys_across_tokens() {
    const KEY: OptionNumber = OptionNumber::new(65000);
    let mut wire = [0; 96];
    let token = Token::new(b"owner").unwrap();
    let opts = [
        Opt::uri_path("obs"),
        Opt::new(KEY, b"a"),
        Opt::new(KEY, b"b"),
    ];
    let get = Message::con(Code::GET, MessageId::new(1), token).with_options(&opts);
    let n = encode(&get, &mut wire).unwrap();
    let retained = super::DeferredSelection::from_request(&decode(&wire[..n]).unwrap()).unwrap();
    for (first, second, matches) in [(b"a", b"b", true), (b"b", b"a", false), (b"a", b"c", false)] {
        let opts = [
            Opt::uri_path("obs"),
            Opt::new(KEY, first),
            Opt::new(KEY, second),
        ];
        let follow = Message::con(Code::GET, MessageId::new(2), Token::new(b"next").unwrap())
            .with_options(&opts);
        let n = encode(&follow, &mut wire).unwrap();
        let parsed = decode(&wire[..n]).unwrap();
        assert!(!retained.matches_parts(&parsed, &[]));
        assert_eq!(
            super::DeferredSelection::matches_selection(
                retained.bytes.get(..usize::from(retained.len)),
                token.as_bytes(),
                &parsed,
                &[],
                super::DeferredSelection::selects,
            ),
            matches
        );
    }
}

#[test]
fn deferred_selection_preserves_get_validator_behavior() {
    let with_tag = [Opt::etag(b"v1"), Opt::uri_path("select")];
    let no_tag = [Opt::uri_path("select")];
    for code in [Code::GET, Code::FETCH] {
        let make = |options: &[Opt<'_>]| {
            let message =
                Message::new(Type::NonConfirmable, code, MessageId::new(1)).with_options(options);
            let mut wire = [0; 64];
            let n = encode(&message, &mut wire).unwrap();
            super::DeferredSelection::from_request(&decode(&wire[..n]).unwrap()).unwrap()
        };
        assert_eq!(make(&with_tag) == make(&no_tag), code == Code::GET);
    }
}

#[test]
fn deferred_selection_borrowed_match_agrees_with_serialized_identity() {
    use crate::message::{OwnedToken, decode_with_token};

    fn selection<K: OwnedToken>(
        message: &Message<'_, K>,
        payload: &[u8],
    ) -> super::DeferredSelection {
        let mut wire = [0; 2048];
        let n = encode(message, &mut wire).unwrap();
        let parsed = decode_with_token::<K>(&wire[..n]).unwrap();
        super::DeferredSelection::from_parts(&parsed, payload).unwrap()
    }
    fn check<K: OwnedToken>(
        stored: &super::DeferredSelection,
        message: &Message<'_, K>,
        payload: &[u8],
        expected: bool,
    ) {
        let mut wire = [0; 2048];
        let n = encode(message, &mut wire).unwrap();
        let parsed = decode_with_token::<K>(&wire[..n]).unwrap();
        let old = super::DeferredSelection::from_parts(&parsed, payload);
        assert_eq!(old.ok().as_ref() == Some(stored), expected);
        assert_eq!(stored.matches_parts(&parsed, payload), expected);
    }

    let token = Token::new(b"token").unwrap();
    let options = [
        Opt::new(OptionNumber::IF_MATCH, b"v0"),
        Opt::etag(b"v1"),
        Opt::uri_path(""),
        Opt::uri_path("a"),
        Opt::uri_path("b"),
        Opt::new(OptionNumber::CONTENT_FORMAT, &[0]),
        Opt::uri_query(""),
        Opt::new(OptionNumber::ACCEPT, &[0]),
    ];
    let message = Message::con(Code::FETCH, MessageId::new(1), token)
        .with_options(&options)
        .with_payload(b"wire fragment");
    let stored = selection(&message, b"assembled selection");
    check(&stored, &message, b"assembled selection", true);
    check(&stored, &message, b"changed selection", false);
    check(
        &stored,
        &message.with_token(Token::new(b"other").unwrap()),
        b"assembled selection",
        false,
    );
    let changed_method = Message::con(Code::GET, MessageId::new(1), token).with_options(&options);
    check(&stored, &changed_method, b"assembled selection", false);
    let changed_transport = Message::non(Code::FETCH, MessageId::new(999), token)
        .with_options(&options)
        .with_payload(b"another fragment");
    check(&stored, &changed_transport, b"assembled selection", true);

    let mut reordered = options;
    reordered.swap(3, 4);
    check(
        &stored,
        &message.with_options(&reordered),
        b"assembled selection",
        false,
    );
    let mut changed = options;
    changed[5] = Opt::new(OptionNumber::CONTENT_FORMAT, &[]);
    check(
        &stored,
        &message.with_options(&changed),
        b"assembled selection",
        false,
    );
    let no_empty_path = [
        options[0], options[1], options[3], options[4], options[5], options[6], options[7],
    ];
    check(
        &stored,
        &message.with_options(&no_empty_path),
        b"assembled selection",
        false,
    );
    let ignored = [
        options[0],
        options[1],
        Opt::observe_register(),
        options[2],
        options[3],
        options[4],
        options[5],
        options[6],
        options[7],
        Opt::new(OptionNumber::BLOCK2, &[0]),
        Opt::new(OptionNumber::ECHO, b"fresh"),
    ];
    check(
        &stored,
        &message.with_options(&ignored),
        b"assembled selection",
        true,
    );
    let mut changed_tag = options;
    changed_tag[1] = Opt::etag(b"v2");
    check(
        &stored,
        &message.with_options(&changed_tag),
        b"assembled selection",
        false,
    );
    let get = selection(&changed_method, b"ignored body");
    check(
        &get,
        &changed_method.with_options(&changed_tag),
        b"different body",
        true,
    );

    type LongToken = crate::message::extended::Token<32>;
    let long = LongToken::new(&[7; 16]).unwrap();
    let extended = message.with_token(long);
    let stored = selection(&extended, b"assembled selection");
    check(&stored, &extended, b"assembled selection", true);
    let mut other = [7; 16];
    other[15] = 8;
    check(
        &stored,
        &extended.with_token(LongToken::new(&other).unwrap()),
        b"assembled selection",
        false,
    );

    // Equality cannot hide admission overflow: an extra selected empty option
    // changes the sequence, and a byte beyond the admitted 512 changes its value.
    let repeated = [Opt::uri_path(""); super::client::RESPONSE_OPTION_COUNT + 1];
    let request = Message::con(Code::GET, MessageId::new(1), Token::EMPTY)
        .with_options(&repeated[..super::client::RESPONSE_OPTION_COUNT]);
    let stored = selection(&request, &[]);
    check(&stored, &request, &[], true);
    check(&stored, &request.with_options(&repeated), &[], false);
    let value = [b'x'; 505];
    let fits = [Opt::new(OptionNumber::URI_QUERY, &value[..504])];
    let too_large = [Opt::new(OptionNumber::URI_QUERY, &value)];
    let request = request.with_options(&fits);
    let stored = selection(&request, &[]);
    assert_eq!(
        usize::from(stored.len),
        super::client::RESPONSE_OPTION_BYTES
    );
    check(&stored, &request, &[], true);
    check(&stored, &request.with_options(&too_large), &[], false);
}

#[test]
fn deferred_selection_borrowed_match_refuses_invalid_retained_prefix() {
    let message = Message::con(Code::GET, MessageId::new(1), Token::EMPTY);
    let mut wire = [0; 16];
    let n = encode(&message, &mut wire).unwrap();
    let parsed = decode(&wire[..n]).unwrap();
    let stored = super::DeferredSelection::from_request(&parsed).unwrap();
    for len in [0u16, 3, super::client::RESPONSE_OPTION_BYTES as u16 + 1] {
        let mut invalid = stored;
        invalid.len = len;
        assert!(!invalid.matches_parts(&parsed, &[]));
    }
    let mut invalid = stored;
    invalid.bytes[0] = 0;
    assert!(!invalid.matches_parts(&parsed, &[]));
    let mut invalid = stored;
    invalid.bytes[0] &= !0x30; // Valid CON, but admission always retains NON.
    assert!(!invalid.matches_parts(&parsed, &[]));
    let mut invalid = stored;
    invalid.bytes[3] = 1; // Admission always canonicalizes the MID to zero.
    assert!(!invalid.matches_parts(&parsed, &[]));
    let mut invalid = stored;
    invalid.bytes[usize::from(invalid.len)] = 0xf0; // Reserved option delta.
    invalid.len += 1;
    assert!(!invalid.matches_parts(&parsed, &[]));
}

fn terminal_q_app(
    peer: Endpoint,
    token: Token,
) -> (
    App<profiles::Default, WideLoopback, DEFAULT_ROUTES, true>,
    crate::storage::SlotId,
) {
    use crate::storage::BodyTag;

    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route(
            "obs",
            get(|request| get_obs(request).etag(b"initial")).observe(obs_snapshot),
        )
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let q = BlockValue::new(0, false, 6).unwrap().encode();
    let (wire, n) = encode_wide_token(
        Code::GET,
        &["obs"],
        &[Opt::observe_register(), Opt::q_block2(&q)],
        1,
        token,
    );
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(
        app.notify_confirmable(
            5000,
            &["obs"],
            Response::new(Code::INTERNAL_SERVER_ERROR)
                .with_static(&LARGE)
                .etag(b"terminal"),
        )
        .unwrap(),
        1
    );
    assert!(
        app.engine
            .lookup_observe(ObserveKey::new(token, peer))
            .is_none()
    );
    let id = app
        .engine
        .lookup_tx_body(
            BlockKey::new(token, peer).with_identity(BodyTag::new(b"terminal").unwrap()),
        )
        .unwrap();
    (app, id)
}

#[test]
fn ordinary_requests_update_terminal_q_selection_after_send_and_while_pinned() {
    use crate::storage::SlotError;

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(b"terminal").unwrap();
    let oversized = [b'x'; 200];
    let mut option_overflow = [Opt::uri_query("x"); 25];
    option_overflow[0] = Opt::uri_path("changed");
    let cases: &[&[Opt<'_>]] = &[
        &[
            Opt::etag(b"ignored"),
            Opt::uri_path("changed"),
            Opt::uri_query("b=2"),
            Opt::uri_query("a=1"),
        ],
        &[Opt::new(OptionNumber::URI_PATH, &oversized); 3],
        &[Opt::uri_path(".")],
        &[Opt::new(OptionNumber::URI_PATH, &[0xff])],
        &[Opt::uri_path("")],
        &[Opt::uri_path("x"); 9],
        &option_overflow,
    ];
    for mode in 0..4 {
        for (case, options) in cases.iter().enumerate() {
            let (mut app, id) = terminal_q_app(peer, token);
            let before = app.engine.tx_body_transfer(id).unwrap();
            assert!(before.q_observe_sequence().is_some());
            assert!(before.observe_selection().is_some());
            if mode & 2 != 0 {
                core::mem::forget(app.engine.access_tx_body_mut(id).unwrap());
            }
            app.transport_mut().send_n = if mode & 1 != 0 { 4 } else { 0 };
            let message = Message::new(Type::Confirmable, Code::GET, MessageId::new(2))
                .with_token(token)
                .with_options(options);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            let expected = if case == 0 || case == 4 {
                let mut bytes = [0; 512];
                let len = encode(
                    &Message::new(Type::NonConfirmable, Code::GET, MessageId::new(0))
                        .with_token(token)
                        .with_options(if case == 0 { &options[1..] } else { options }),
                    &mut bytes,
                )
                .unwrap() as u16;
                Some(crate::storage::ObserveSelection { bytes, len })
            } else {
                None
            };
            app.transport_mut().inbox = Some((peer, wire, n));
            let mut dispatched = false;
            let outcome = app.poll_with(5001, |_, candidate| {
                assert!(candidate.is_none());
                dispatched = true;
                Response::bad_request()
            });
            assert_eq!(
                dispatched,
                matches!(case, 0 | 1 | 4 | 6),
                "case={case}, mode={mode}"
            );
            if mode & 1 != 0 {
                assert!(matches!(outcome, Err(Error::Io(_))));
            } else {
                outcome.unwrap();
            }
            let after = app.engine.tx_body_transfer(id).unwrap();
            assert_eq!(after.observe_selection(), expected);
            let mut expected_transfer = before;
            expected_transfer.retain_observe_selection(expected);
            assert_eq!(after, expected_transfer);
            if mode & 2 != 0 {
                assert!(app.engine.tx_body_is_pinned(id));
                assert_eq!(app.engine.release_tx_body(id), Err(SlotError::Pinned));
            }
            assert_eq!(app.engine.tx_body_payload(id), Some(LARGE.as_slice()));
            assert_eq!(app.engine.rx_occupied(), 0);
        }
    }
}

#[test]
fn ordinary_fragmented_fetch_retains_complete_terminal_q_selection_after_send() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(b"terminal").unwrap();
    let payload: [u8; 64] = core::array::from_fn(|i| i as u8);
    for fail_send in [false, true] {
        let (mut app, id) = terminal_q_app(peer, token);
        let original = app.engine.tx_body_transfer(id).unwrap();
        for num in 0..2 {
            app.transport_mut().send_n = if fail_send && num == 1 { 4 } else { 0 };
            let block = BlockValue::new(num, num == 0, 1).unwrap().encode();
            let format = ContentFormat::OCTET_STREAM.encode();
            let options = [
                Opt::etag(b"v1"),
                Opt::etag(b"v2"),
                Opt::uri_path("changed"),
                Opt::content_format(&format),
                Opt::uri_query("b=2"),
                Opt::uri_query("a=1"),
                Opt::block1(&block),
            ];
            let message = Message::new(
                Type::Confirmable,
                Code::FETCH,
                MessageId::new(2 + num as u16),
            )
            .with_token(token)
            .with_options(&options)
            .with_payload(&payload[num as usize * 32..(num as usize + 1) * 32]);
            let mut wire = [0; WIRE];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            let mut dispatched = false;
            let outcome = app.poll_with(5001 + u64::from(num), |request, candidate| {
                assert!(candidate.is_none());
                assert_eq!(request.body(), Some(payload.as_slice()));
                dispatched = true;
                Response::bad_request()
            });
            assert_eq!(dispatched, num == 1);
            if fail_send && num == 1 {
                assert!(matches!(outcome, Err(Error::Io(_))));
            } else {
                outcome.unwrap();
            }
            if num == 0 {
                assert_eq!(app.engine.tx_body_transfer(id), Some(original));
            }
        }
        let transfer = app.engine.tx_body_transfer(id).unwrap();
        let selection = transfer.observe_selection().unwrap();
        let retained = decode(&selection.bytes[..usize::from(selection.len)]).unwrap();
        assert_eq!(retained.code(), Code::FETCH);
        assert_eq!(retained.payload(), payload);
        let mut tags = retained.etag();
        assert_eq!(tags.next(), Some(b"v1".as_slice()));
        assert_eq!(tags.next(), Some(b"v2".as_slice()));
        assert_eq!(tags.next(), None);
        let mut queries = retained.uri_query();
        assert_eq!(queries.next(), Some(Ok("b=2")));
        assert_eq!(queries.next(), Some(Ok("a=1")));
        assert_eq!(queries.next(), None);
        assert_eq!(app.engine.tx_body_payload(id), Some(LARGE.as_slice()));
        assert_eq!(app.engine.rx_occupied(), 0);
        for index in 0..app.engine.capacities().rx_body_slots.unwrap() {
            assert!(
                app.engine
                    .rx_body_transfer(crate::storage::SlotId::from_index(index))
                    .is_none()
            );
        }
    }
}

#[test]
fn fetch_observe_requestless_source_does_not_register_selection() {
    fn selected(request: Request<'_>) -> Response<'static> {
        if request.payload() == b"b" {
            Response::content(b"selected-b")
        } else {
            Response::content(b"selected-a")
        }
    }
    fn snapshot() -> Response<'static> {
        Response::content(b"selected-a")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("obs", fetch(selected).observe(snapshot))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let zero = encode_uint(0);
    let options = [
        Opt::observe(&zero),
        Opt::uri_path("obs"),
        Opt::content_format(&zero),
    ];
    let request = Message::new(Type::NonConfirmable, Code::FETCH, MessageId::new(1))
        .with_token(Token::new(b"b").unwrap())
        .with_options(&options)
        .with_payload(b"b");
    let mut wire = [0; WIRE];
    let n = encode(&request, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(last_wide(&app).payload(), b"selected-b");
    assert_eq!(last_wide(&app).observe(), None);
    assert_eq!(app.signal(&["obs"]), 0);
    app.poll(3000).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(last_wide(&app).payload(), b"selected-b");
}

#[test]
fn get_observe_requestless_source_does_not_register_query_selection() {
    fn selected(request: Request<'_>) -> Response<'static> {
        Response::content(if request.uri_query().next() == Some(Ok("b")) {
            b"selected-b"
        } else {
            b"selected-a"
        })
    }
    fn snapshot() -> Response<'static> {
        Response::content(b"selected-a")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("obs", get(selected).observe(snapshot))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let options = [
        Opt::observe_register(),
        Opt::uri_path("obs"),
        Opt::uri_query("b"),
    ];
    let request = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(1))
        .with_token(Token::new(b"b").unwrap())
        .with_options(&options);
    let mut wire = [0; WIRE];
    let n = encode(&request, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(last_wide(&app).payload(), b"selected-b");
    assert_eq!(last_wide(&app).observe(), None);
    assert_eq!(app.signal(&["obs"]), 0);
    app.poll(3000).unwrap();
    assert_eq!(app.transport().send_n, 1);
    assert_eq!(
        last_wide(&app).payload(),
        b"selected-b",
        "source cannot recover GET query"
    );
}

fn overload_reply(
    app: &mut App<profiles::Default, RecordIo>,
    call: crate::Call,
    code: Code,
    age: Option<&[u8]>,
    now: u64,
) {
    let (_, request, len) = app
        .transport()
        .sent
        .iter()
        .flatten()
        .copied()
        .find(|(_, bytes, len)| decode(&bytes[..*len]).unwrap().token() == call.token())
        .unwrap_or_else(|| app.transport().sent[app.transport().sent_n - 1].unwrap());
    let mid = decode(&request[..len]).unwrap().message_id();
    let mut options = OptionsBuilder::<1>::new();
    if let Some(age) = age {
        options.push(Opt::new(OptionNumber::MAX_AGE, age)).unwrap();
    }
    let reply = Message::new(Type::Acknowledgement, code, mid)
        .with_token(call.token())
        .with_options(options.as_slice());
    let mut wire = [0; 256];
    let len = encode(&reply, &mut wire).unwrap();
    app.transport_mut().inbox = Some((call.peer(), wire, len));
    app.poll(now).unwrap();
}

#[test]
fn overload_backoff_defaults_zero_expiry_and_collection() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for code in [Code::TOO_MANY_REQUESTS, Code::SERVICE_UNAVAILABLE] {
        for (age, delay) in [(None, 60_000), (Some(&[2][..]), 2_000), (Some(&[][..]), 0)] {
            let mut app = record_client();
            let call = app.get("target").to(peer).send(0).unwrap();
            overload_reply(&mut app, call, code, age, 10);
            assert_eq!(app.next_timeout(), (delay > 0).then_some(10 + delay));
            assert_eq!(app.take_response(call).unwrap().unwrap().code(), code);
            let usage = app.resource_usage();
            assert_eq!(usage.client_cooldowns, usize::from(delay > 0));
            assert_eq!(usage.client_requests.occupied, usize::from(delay > 0));
            assert_eq!(usage.completed_replies, 0);
            assert_eq!(usage.client_replies.occupied, 0);
            assert_eq!(app.next_timeout(), (delay > 0).then_some(10 + delay));
            if delay > 0 {
                let sent = app.transport().sent_n;
                assert_eq!(
                    app.get("target").to(peer).send(10 + delay - 1),
                    Err(Error::Backoff {
                        until_ms: 10 + delay
                    })
                );
                assert_eq!(app.transport().sent_n, sent);
            }
            assert!(app.get("target").to(peer).send(10 + delay).is_ok());
        }
    }
}

#[test]
fn overload_backoff_is_scoped_to_method_peer_path_and_query() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    for variant in 0..4 {
        let mut app = record_client();
        let call = app.get("target").query("a=1").to(peer).send(0).unwrap();
        overload_reply(&mut app, call, Code::TOO_MANY_REQUESTS, Some(&[3]), 10);
        app.take_response(call).unwrap().unwrap();
        assert!(matches!(
            app.get("target").query("a=1").to(peer).send(11),
            Err(Error::Backoff { .. })
        ));
        let other = match variant {
            0 => app.post("target").query("a=1").to(peer).send(11),
            1 => app.get("other").query("a=1").to(peer).send(11),
            2 => app.get("target").query("a=2").to(peer).send(11),
            _ => app
                .get("target")
                .query("a=1")
                .to(Endpoint::v4([192, 0, 2, 3], 5683))
                .send(11),
        };
        assert!(other.is_ok());
    }
}

#[test]
fn overload_backoff_rejects_unmatched_and_malformed_instructions() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let call = app.get("target").to(peer).send(0).unwrap();
    let wrong = crate::Call::new(Token::new(&[99]).unwrap(), peer);
    overload_reply(&mut app, wrong, Code::TOO_MANY_REQUESTS, Some(&[10]), 1);
    assert!(app.take_response(call).is_none());
    overload_reply(&mut app, call, Code::TOO_MANY_REQUESTS, Some(&[1; 5]), 2);
    let _ = app.take_response(call);
    assert!(app.get("target").to(peer).send(3).is_ok());
}

#[test]
fn overload_loopback_capacity_is_retained_until_retry_time() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .client_calls::<1>()
        .block_wise::<false>()
        .route("target", get(|_| Response::too_many_requests(2)))
        .allow_unprotected()
        .bind(Echo::default())
        .unwrap();
    let call = app.get("target").to(peer).send(0).unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    let response = app.take_response(call).unwrap().unwrap();
    assert_eq!(response.code(), Code::TOO_MANY_REQUESTS);
    assert_eq!(response.max_age_secs(), Some(2));
    assert_eq!(
        app.get("target").to(peer).send(1),
        Err(Error::Backoff { until_ms: 2000 })
    );
    assert_eq!(app.get("other").to(peer).send(1), Err(Error::Saturated));
    assert!(app.get("other").to(peer).send(2000).is_ok());
}

#[test]
fn overload_concurrent_retirement_merges_identity_and_keeps_longest_delay() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = record_client();
    let first = app.get("target").non().to(peer).send(0).unwrap();
    let second = app.get("target").non().to(peer).send(0).unwrap();
    overload_reply(&mut app, first, Code::TOO_MANY_REQUESTS, Some(&[4]), 1);
    overload_reply(&mut app, second, Code::TOO_MANY_REQUESTS, Some(&[2]), 2);
    app.take_response(first).unwrap().unwrap();
    app.take_response(second).unwrap().unwrap();
    assert_eq!(
        app.get("target").to(peer).send(2002),
        Err(Error::Backoff { until_ms: 4001 })
    );
    // Both cooldowns now reserve one Call, leaving three admissions.
    for last in 3..6 {
        assert!(
            app.get("ready")
                .non()
                .to(Endpoint::v4([192, 0, 2, last], 5683))
                .send(2002)
                .is_ok()
        );
    }
}

#[test]
fn overload_completion_and_cooldown_share_one_admission() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Gateway>()
        .deterministic_for_tests()
        .client_calls::<2>()
        .block_wise::<false>()
        .route("target", get(|_| Response::too_many_requests(2)))
        .route("ready", get(|_| Response::content(b"ok")))
        .allow_unprotected()
        .bind(Echo::default())
        .unwrap();
    let first = app.get("target").to(peer).send(0).unwrap();
    app.poll(0).unwrap();
    app.poll(0).unwrap();
    // An uncollected overload response and its cooldown occupy one slot.
    let second = app.get("ready").to(peer).send(1).unwrap();
    app.poll(1).unwrap();
    app.poll(1).unwrap();
    assert_eq!(app.take_response(second).unwrap().unwrap().payload(), b"ok");
    assert!(!app.cancel(first));
    assert_eq!(
        app.take_response(first).unwrap().unwrap().code(),
        Code::TOO_MANY_REQUESTS
    );
    assert_eq!(
        app.get("target").to(peer).send(2),
        Err(Error::Backoff { until_ms: 2000 })
    );
    // Repeated retirement cannot erase cooldown; ordinary poll expires it.
    assert!(!app.cancel(first));
    app.poll(2000).unwrap();
    assert!(app.get("target").to(peer).send(2000).is_ok());
    let ready = app
        .get("ready")
        .to(Endpoint::v4([192, 0, 2, 3], 5683))
        .send(2000);
    assert!(ready.is_ok(), "second slot after expiry: {ready:?}");
}

#[cfg(feature = "oscore")]
#[test]
fn overload_oscore_requires_authenticated_response_and_resets_with_context() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let make = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[0x42; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let receive_overload = |app: &mut App<profiles::Default, RecordIo>, call: super::Call| {
        let mut server = make(&[2], &[1]);
        let (_, bytes, len) = app.transport().sent[0].unwrap();
        let request = decode(&bytes[..len]).unwrap();
        let mut inner = [0; 256];
        let (_, binding) = server.unprotect_request(&request, &mut inner).unwrap();
        let options = [Opt::new(OptionNumber::MAX_AGE, &[2])];
        let reply = Message::new(
            Type::Acknowledgement,
            Code::TOO_MANY_REQUESTS,
            request.message_id(),
        )
        .with_token(call.token())
        .with_options(&options);
        let mut wire = [0; 256];
        let len = server.protect_response(&reply, binding, &mut wire).unwrap();
        let mut bad = wire;
        bad[len - 1] ^= 1;
        app.transport_mut().inbox = Some((peer, bad, len));
        let _ = app.poll(1);
        assert!(app.take_response(call).is_none());
        app.transport_mut().inbox = Some((peer, wire, len));
        app.poll(2).unwrap();
    };
    let take_overload = |app: &mut App<profiles::Default, RecordIo>, call| {
        assert_eq!(
            app.take_response(call).unwrap().unwrap().code(),
            Code::TOO_MANY_REQUESTS
        );
    };

    let mut app = record_client();
    app.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
    let call = app.get("target").to(peer).send(0).unwrap();
    receive_overload(&mut app, call);
    take_overload(&mut app, call);
    assert_eq!(
        app.get("target").to(peer).send(3),
        Err(Error::Backoff { until_ms: 2002 })
    );
    app.set_oscore(&mut Some(make(&[1], &[2]))).unwrap();
    assert!(app.get("target").to(peer).send(4).is_ok());

    for collected in [true, false] {
        let mut app = record_client();
        let owner = app
            .install_association(peer, [1; 32], 1, &mut Some(make(&[1], &[2])))
            .unwrap();
        let call = app.get("target").to_association(owner).send(0).unwrap();
        receive_overload(&mut app, call);
        if collected {
            take_overload(&mut app, call);
        }
        assert_eq!(
            app.get("target").to_association(owner).send(3),
            Err(Error::Backoff { until_ms: 2002 })
        );
        let context = app.remove_association(owner).unwrap();
        if !collected {
            assert_eq!(
                app.take_response(call).unwrap().unwrap_err(),
                super::CallFailure::AssociationRevoked
            );
        }
        assert!(app.take_response(call).is_none());
        let next = app
            .install_association(peer, [1; 32], 2, &mut Some(context))
            .unwrap();
        assert!(app.get("target").to_association(next).send(4).is_ok());
    }
}

#[cfg(feature = "oscore")]
#[test]
fn association_builder_order_and_empty_managed_ingress() {
    use super::OscoreInstallError;
    use crate::oscore::{DeriveParams, SecurityContext};

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let context = |kid, client| {
        let kid = [kid];
        let server = [0];
        let (sender_id, recipient_id) = if client {
            (&kid, &server)
        } else {
            (&server, &kid)
        };
        SecurityContext::derive(DeriveParams {
            master_secret: &[kid[0]; 16],
            master_salt: &[],
            sender_id,
            recipient_id,
            id_context: &[],
        })
        .unwrap()
    };
    let protected_requests = |kid| {
        let mut client = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .oscore(context(kid, true))
            .bind(WideLoopback::default())
            .unwrap();
        core::array::from_fn::<_, 3, _>(|index| {
            let call = client.get("bench").to(peer).send(index as u64).unwrap();
            let io = client.transport_mut();
            let packet = (peer, io.sends[0], io.send_lens[0]);
            io.send_n = 0;
            assert!(client.cancel(call));
            let _ = client.take_response(call).unwrap().unwrap_err();
            packet
        })
    };
    let [first, live, fresh] = protected_requests(1);
    let [wrong, ..] = protected_requests(2);
    let (plain, plain_len) = encode_nstart_wire(Code::GET, &["bench"], &[], 999, 9);
    let plain = (peer, plain, plain_len);

    for primary_first in [true, false] {
        let seed = App::with_resources(super::resources::SmallDevice::new().associations::<2>())
            .deterministic_for_tests();
        let mut server = if primary_first {
            seed.oscore(context(1, false)).require_associations()
        } else {
            seed.require_associations().oscore(context(1, false))
        }
        .bind(WideLoopback::default())
        .unwrap();
        let mut managed = Some(context(2, false));
        assert_eq!(
            server.install_association(peer, [2; 32], 1, &mut managed),
            Err(OscoreInstallError::Busy)
        );
        assert!(managed.is_some());
        for (i, (packet, expected)) in [(wrong, None), (first, Some(None))].into_iter().enumerate()
        {
            server.transport_mut().inbox = Some(packet);
            server.transport_mut().send_n = 0;
            let mut dispatched = None;
            server
                .poll_with(i as u64, |request, _| {
                    assert_eq!(request.peer(), peer);
                    assert!(dispatched.replace(request.association()).is_none());
                    Response::content(b"ok")
                })
                .unwrap();
            assert_eq!(dispatched, expected);
        }
    }

    let mut server = App::with_resources(super::resources::SmallDevice::new().associations::<2>())
        .deterministic_for_tests()
        .require_associations()
        .bind(WideLoopback::default())
        .unwrap();
    let mut primary = Some(context(1, false));
    assert!(matches!(
        server.set_oscore(&mut primary),
        Err(OscoreInstallError::Busy)
    ));
    assert!(primary.is_some());
    let mut owner = None;
    for (i, packet) in [first, plain, live, fresh, plain].into_iter().enumerate() {
        if i == 2 {
            owner = Some(
                server
                    .install_association(peer, [1; 32], 1, &mut primary)
                    .unwrap(),
            );
            assert!(primary.is_none());
        }
        if i == 3 {
            server.remove_association(owner.take().unwrap()).unwrap();
        }
        server.transport_mut().inbox = Some(packet);
        server.transport_mut().send_n = 0;
        let mut dispatched = None;
        server
            .poll_with(i as u64, |request, _| {
                assert_eq!(request.peer(), peer);
                assert!(dispatched.replace(request.association()).is_none());
                Response::content(b"ok")
            })
            .unwrap();
        assert_eq!(dispatched, owner.map(Some));
        if owner.is_none() {
            assert_eq!(server.transport().send_n, 0);
        }
    }
}

#[cfg(feature = "oscore")]
#[test]
fn associations_isolate_same_endpoint_token_mid_and_deferred_replies() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let make = |secret: u8, sender: &[u8], recipient: &[u8]| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[secret; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let client = || {
        App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap()
    };
    let mut a = client();
    let mut b = client();
    a.set_oscore(&mut Some(make(3, &[1], &[0]))).unwrap();
    b.set_oscore(&mut Some(make(4, &[2], &[0]))).unwrap();
    let mut server = App::with_resources(
        super::resources::SmallDevice::new()
            .associations::<2>()
            .deferred::<2>(),
    )
    .deterministic_for_tests()
    .require_associations()
    .bind(WideLoopback::default())
    .unwrap();
    let owner_a = server
        .install_association(peer, [1; 32], 7, &mut Some(make(3, &[0], &[1])))
        .unwrap();
    let owner_b = server
        .install_association(peer, [2; 32], 8, &mut Some(make(4, &[0], &[2])))
        .unwrap();
    let mut excess = Some(make(5, &[0], &[3]));
    assert_eq!(
        server.install_association(peer, [3; 32], 9, &mut excess),
        Err(super::OscoreInstallError::Capacity)
    );
    assert!(excess.is_some());
    assert!(matches!(
        server.get("x").to(peer).send(0),
        Err(Error::Oscore(crate::oscore::Error::Context))
    ));
    let ca = a.post("work").to(peer).payload(b"a").send(0).unwrap();
    let cb = b.post("work").to(peer).payload(b"b").send(0).unwrap();
    assert_eq!(ca.token(), cb.token());
    let mut handles = [None; 2];
    for (i, (client, owner)) in [(&mut a, owner_a), (&mut b, owner_b)]
        .into_iter()
        .enumerate()
    {
        let io = client.transport_mut();
        server.transport_mut().inbox = Some((peer, io.sends[0], io.send_lens[0]));
        server
            .poll_with(i as u64 + 1, |request, handle| {
                assert_eq!(request.association(), Some(owner));
                assert_eq!(request.peer(), peer);
                handles[i] = handle;
                Response::deferred()
            })
            .unwrap();
    }
    for (i, (client, call, payload)) in [
        (&mut a, ca, b"owner-a".as_slice()),
        (&mut b, cb, b"owner-b".as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        server
            .complete(
                handles[i].unwrap(),
                Response::changed().payload_copy(payload),
                3 + i as u64,
            )
            .unwrap();
        let io = server.transport_mut();
        client.transport_mut().inbox = Some((peer, io.sends[2 + i], io.send_lens[2 + i]));
        client.poll(5 + i as u64).unwrap();
        assert_eq!(
            client.take_response(call).unwrap().unwrap().payload(),
            payload
        );
        let io = client.transport_mut();
        server.transport_mut().inbox = Some((peer, io.sends[1], io.send_lens[1]));
        server.poll(7 + i as u64).unwrap();
    }
}

#[cfg(feature = "oscore")]
#[test]
fn associations_revoke_pending_calls_and_refuse_stale_slot_handles() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let make = |id: u8| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[id; 16],
            master_salt: &[],
            sender_id: &[0],
            recipient_id: &[id],
            id_context: &[],
        })
        .unwrap()
    };
    let a = Endpoint::v4([192, 0, 2, 1], 5683);
    let b = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::with_resources(
        super::resources::Resources::<AdmissionTwoConCalls, 4>::new()
            .associations::<2>()
            .client_calls::<2>(),
    )
    .deterministic_for_tests()
    .require_associations()
    .bind(WideLoopback::default())
    .unwrap();
    let old = app
        .install_association(a, [1; 32], 1, &mut Some(make(1)))
        .unwrap();
    let other = app
        .install_association(b, [2; 32], 1, &mut Some(make(2)))
        .unwrap();
    let call = app.get("x").to_association(old).send(0).unwrap();
    let survivor = app.get("x").to_association(other).send(0).unwrap();
    let context = app.remove_association(old).unwrap();
    assert!(app.take_response(survivor).is_none());
    let fresh = app
        .install_association(a, [1; 32], 2, &mut Some(context))
        .unwrap();
    assert_ne!(fresh, old);
    assert!(matches!(
        app.get("x").to_association(old).send(1),
        Err(Error::Oscore(crate::oscore::Error::Context))
    ));
    assert_eq!(
        app.remove_association(old).unwrap_err(),
        super::OscoreInstallError::UnknownAssociation
    );
    assert!(matches!(
        app.get("x").to_association(fresh).send(1),
        Err(Error::Saturated)
    ));
    assert_eq!(app.transport().send_n, 2);
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        super::CallFailure::AssociationRevoked
    );
    let fresh_call = app.get("x").to_association(fresh).send(1).unwrap();
    assert_ne!(fresh_call, call);
    assert!(app.cancel(fresh_call));
    app.take_response(fresh_call).unwrap().unwrap_err();
    app.remove_association(fresh).unwrap();
    app.remove_association(other).unwrap();
    assert!(matches!(
        app.get("x").to(a).send(2),
        Err(Error::Oscore(crate::oscore::Error::Context))
    ));
    assert_eq!(app.transport_mut().send_n, 3);
    app.poll(5_000).unwrap();
    assert_eq!(
        app.transport_mut().send_n,
        3,
        "revocation cancels retransmits"
    );
}

#[cfg(feature = "oscore")]
#[test]
fn associations_checkpoint_failure_blocks_effects_and_restored_replay_stays_rejected() {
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
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut client = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .oscore(make(&[1], &[0]))
        .bind(WideLoopback::default())
        .unwrap();
    let build = || {
        App::with_resources(super::resources::SmallDevice::new().associations::<2>())
            .deterministic_for_tests()
            .require_associations()
            .require_oscore_checkpoint()
            .bind(WideLoopback::default())
            .unwrap()
    };
    let mut server = build();
    let owner = server
        .install_association(peer, [1; 32], 9, &mut Some(make(&[0], &[1])))
        .unwrap();
    let other = server
        .install_association(
            Endpoint::v4([192, 0, 2, 2], 5683),
            [2; 32],
            10,
            &mut Some(make(&[0], &[2])),
        )
        .unwrap();
    client.post("effect").to(peer).send(0).unwrap();
    let io = client.transport_mut();
    let packet = (peer, io.sends[0], io.send_lens[0]);
    server.transport_mut().inbox = Some(packet);
    let mut initial = None;
    let mut accepted = None;
    let mut other_checkpoint = None;
    let mut effects = 0;
    assert!(matches!(
        server.poll_with_association_checkpoint(
            1,
            |association, checkpoint| {
                let association = association.unwrap();
                if association == owner {
                    if initial.is_none() {
                        initial = Some(checkpoint);
                        true
                    } else {
                        accepted = Some(checkpoint);
                        false
                    }
                } else {
                    assert_eq!(association, other);
                    other_checkpoint = Some(checkpoint);
                    true
                }
            },
            |_, _| {
                effects += 1;
                Response::changed()
            }
        ),
        Err(Error::OscoreCheckpointFailed)
    ));
    assert_eq!(effects, 0);
    assert_eq!(server.transport_mut().send_n, 0);
    assert_ne!(initial, accepted);
    assert!(other_checkpoint.is_some());
    server
        .poll_with_association_checkpoint(
            2,
            |_, _| true,
            |_, _| panic!("failed request must not redispatch"),
        )
        .unwrap();
    let mut restored = make(&[0], &[1]);
    restored.restore_replay(accepted.unwrap()).unwrap();
    restored.restore_sender_reservation(64).unwrap();
    restored
        .reserve_sender_sequences(64, |end| {
            assert_eq!(end, 128);
            Ok::<_, ()>(())
        })
        .unwrap();
    let mut restarted = build();
    let restored_owner = restarted
        .install_association(peer, [1; 32], 9, &mut Some(restored))
        .unwrap();
    assert_eq!(
        restarted
            .association_context(restored_owner)
            .unwrap()
            .sender_seq(),
        64
    );
    restarted.transport_mut().inbox = Some(packet);
    restarted
        .poll_with_association_checkpoint(
            3,
            |association, _| {
                assert_eq!(association.unwrap().epoch(), 9);
                true
            },
            |_, _| panic!("replayed ciphertext must not perform effects"),
        )
        .unwrap();
    assert_eq!(restarted.transport_mut().send_n, 0);
}

#[cfg(feature = "oscore")]
#[test]
fn associations_share_endpoint_nstart_and_pinned_revocation_stops_old_sends() {
    use crate::oscore::{DeriveParams, SecurityContext};
    let make = |id: u8| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[id; 16],
            master_salt: &[],
            sender_id: &[0],
            recipient_id: &[id],
            id_context: &[],
        })
        .unwrap()
    };
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::with_resources(
        super::resources::Resources::<AdmissionTwoConCalls, 4>::new()
            .associations::<2>()
            .client_calls::<2>(),
    )
    .deterministic_for_tests()
    .require_associations()
    .bind(WideLoopback::default())
    .unwrap();
    let a = app
        .install_association(peer, [1; 32], 1, &mut Some(make(1)))
        .unwrap();
    let b = app
        .install_association(peer, [2; 32], 2, &mut Some(make(2)))
        .unwrap();
    let call = app.get("x").to_association(a).send(0).unwrap();
    assert!(matches!(
        app.get("x").to_association(b).send(0),
        Err(Error::Saturated)
    ));
    let tx = app
        .engine()
        .lookup_exchange(ExchangeKey::new(call.token(), a.route))
        .unwrap();
    let tx = app.engine().exchange_entry(tx).unwrap().tx_slot();
    app.engine_mut()
        .storage_mut()
        .tx_datagram_mut()
        .pin(tx)
        .unwrap();
    assert_eq!(
        app.remove_association(a).unwrap_err(),
        super::OscoreInstallError::Busy
    );
    assert!(!app.association_is_active(a));
    let revoked = app.resource_usage();
    assert_eq!(revoked.security.unwrap().occupied, 2);
    assert_eq!(revoked.revoked_associations, 1);
    assert!(!app.association_context(a).unwrap().has_live_requests());
    assert_eq!(
        app.take_response(call).unwrap().unwrap_err(),
        super::CallFailure::AssociationRevoked
    );
    assert_eq!(
        app.remove_association(a).unwrap_err(),
        super::OscoreInstallError::Busy
    );
    assert!(app.take_response(call).is_none());
    let survivor = app.get("x").to_association(b).send(1).unwrap();
    app.poll(2001).unwrap();
    assert_eq!(app.transport_mut().send_n, 3);
    assert_eq!(
        app.transport().sends[1],
        app.transport().sends[2],
        "only surviving ciphertext retransmits"
    );
    app.engine_mut()
        .storage_mut()
        .tx_datagram_mut()
        .unpin(tx)
        .unwrap();
    app.remove_association(a).unwrap();
    let reclaimed = app.resource_usage();
    assert_eq!(reclaimed.security.unwrap().occupied, 1);
    assert_eq!(reclaimed.revoked_associations, 0);
    assert!(app.association_is_active(b));
    assert!(app.cancel(survivor));
}

#[cfg(feature = "oscore")]
#[test]
fn association_notification_wakeup_observes_other_owner_physical_hold() {
    use crate::storage::ObserveInterest;
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("held", get(get_obs))
        .route("pending", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let physical = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut held = ObserveInterest::new(Token::new(&[1]).unwrap(), physical.with_association(1))
        .with_resource(app.site.observe_resource(&["held"]));
    held.record_notify(10, MessageId::new(42), false);
    app.engine.insert_observe(held).unwrap();
    let pending = app.site.observe_resource(&["pending"]);
    app.engine
        .insert_observe(
            ObserveInterest::new(Token::new(&[2]).unwrap(), physical.with_association(2))
                .with_resource(pending),
        )
        .unwrap();
    assert_eq!(app.engine.signal_observe_resource(pending), 1);
    let due = 10 + u64::from(ObserveTransmission::NON_TIMEOUT_MS);
    assert_eq!(app.next_poll_at(11), Some(due));
    assert_eq!(app.next_poll_at(due), Some(due));
}

#[test]
fn shared_peer_wake_keeps_held_deadline_without_hiding_a_later_free_peer() {
    use crate::storage::ObserveInterest;

    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("watch", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(Loopback::default())
        .unwrap();
    let held = Endpoint::v4([192, 0, 2, 1], 5683);
    let free = Endpoint::v4([192, 0, 2, 2], 5683);
    let resource = app.site.observe_resource(&["watch"]);
    let mut first = ObserveInterest::new(Token::from_checked(&[1]), held).with_resource(resource);
    first.record_notify(10, MessageId::new(42), false);
    let second = ObserveInterest::new(Token::from_checked(&[2]), held).with_resource(resource);
    let later = ObserveInterest::new(Token::from_checked(&[3]), free).with_resource(resource);
    for row in [first, second, later] {
        app.engine.insert_observe(row).unwrap();
    }
    assert_eq!(app.signal(&["watch"]), 3);
    assert_eq!(app.next_poll_at(11), Some(11));
    app.engine.take_observe(later.key()).unwrap();
    let deadline = 10 + u64::from(ObserveTransmission::NON_TIMEOUT_MS);
    assert_eq!(app.next_poll_at(11), Some(deadline));
    assert_eq!(app.next_poll_at(deadline), Some(deadline));
}

#[test]
fn selected_observe_retains_get_and_fetch_selection_through_deferred_completion() {
    fn selected(request: Request<'_>) -> Response<'static> {
        assert_eq!(request.path(), &["obs"]);
        assert!(request.uri_query().map(Result::unwrap).eq(["b=2", "a=1"]));
        if request.method() == Some(Method::Fetch) {
            assert_eq!(request.content_format(), Some(Ok(ContentFormat::CBOR)));
            assert_eq!(request.payload(), b"selector");
            Response::content(b"fetch-result").content_format(ContentFormat::TEXT_PLAIN)
        } else {
            assert_eq!(request.method(), Some(Method::Get));
            Response::content(b"get-result").content_format(ContentFormat::TEXT_PLAIN)
        }
    }
    for method in [Code::GET, Code::FETCH] {
        for deferred in [false, true] {
            let peer = Endpoint::v4([192, 0, 2, 1], 5683);
            let mut app = App::profile::<profiles::Constrained>()
                .deterministic_for_tests()
                .deferred::<1>()
                .block_wise::<false>()
                .route(
                    "obs",
                    get(selected).fetch(selected).observe_selected(selected),
                )
                .allow_unprotected()
                .bind(WideLoopback::default())
                .unwrap();
            let cf = ContentFormat::CBOR.encode();
            let mut options = OptionsBuilder::<6>::new();
            options.push(Opt::observe_register()).unwrap();
            options.push(Opt::uri_path("obs")).unwrap();
            if method == Code::FETCH {
                options.push(Opt::content_format(&cf)).unwrap();
            }
            options.push(Opt::uri_query("b=2")).unwrap();
            options.push(Opt::uri_query("a=1")).unwrap();
            let message = Message::new(Type::Confirmable, method, MessageId::new(300))
                .with_token(Token::from_checked(&[0xa1]))
                .with_options(options.as_slice())
                .with_payload(if method == Code::FETCH {
                    b"selector"
                } else {
                    b""
                });
            let mut wire = [0; 1472];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            if deferred {
                let mut handle = None;
                app.poll_with(0, |_, candidate| {
                    handle = candidate;
                    Response::deferred()
                })
                .unwrap();
                app.complete(
                    handle.unwrap(),
                    Response::content(b"initial").content_format(ContentFormat::TEXT_PLAIN),
                    1,
                )
                .unwrap();
                let i = app.transport().send_n - 1;
                let mid = decode(&app.transport().sends[i][..app.transport().send_lens[i]])
                    .unwrap()
                    .message_id();
                let ack = crate::message::empty_ack(mid);
                let mut wire = [0; 1472];
                let n = encode(&ack, &mut wire).unwrap();
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(2).unwrap();
            } else {
                app.poll(0).unwrap();
            }
            assert_eq!(app.signal(&["obs"]), 1);
            app.poll(10).unwrap();
            let i = app.transport().send_n - 1;
            let parsed = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
            assert_eq!(parsed.observe().and_then(Result::ok), Some(1));
            assert_eq!(
                parsed.payload(),
                if method == Code::FETCH {
                    b"fetch-result".as_slice()
                } else {
                    b"get-result".as_slice()
                }
            );
        }
    }
}

#[test]
fn selected_observe_isolates_payloads_declines_oversize_and_reclaims_on_cancel() {
    fn source(request: Request<'_>) -> Response<'static> {
        if request.payload().len() > 128 {
            Response::content(b"ordinary")
        } else {
            Response::content_copy(request.payload())
        }
    }
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route("obs", fetch(source).observe_selected(source))
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();
    let cf = ContentFormat::CBOR.encode();
    let mut options = OptionsBuilder::<4>::new();
    options.push(Opt::observe_register()).unwrap();
    options.push(Opt::uri_path("obs")).unwrap();
    options.push(Opt::content_format(&cf)).unwrap();
    for (i, payload) in [b"first".as_slice(), b"second".as_slice(), &[0; 600]]
        .into_iter()
        .enumerate()
    {
        let peer = Endpoint::v4([192, 0, 2, i as u8 + 1], 5683);
        let message = Message::new(
            Type::Confirmable,
            Code::FETCH,
            MessageId::new(i as u16 + 10),
        )
        .with_token(Token::from_checked(&[1]))
        .with_options(options.as_slice())
        .with_payload(payload);
        let mut wire = [0; WIRE];
        let n = encode(&message, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(i as u64).unwrap();
        let t = app.transport();
        let last = t.send_n - 1;
        let reply = decode(&t.sends[last][..t.send_lens[last]]).unwrap();
        assert_eq!(reply.observe().is_some(), i < 2);
    }
    app.transport_mut().send_n = 0;
    let block = crate::message::BlockValue::new(1, false, 0)
        .unwrap()
        .encode();
    let followup = [
        Opt::uri_path("obs"),
        Opt::content_format(&cf),
        Opt::block2(&block),
    ];
    let message = Message::new(Type::Confirmable, Code::FETCH, MessageId::new(90))
        .with_token(Token::from_checked(&[1]))
        .with_options(&followup)
        .with_payload(b"different");
    let mut wire = [0; WIRE];
    let n = encode(&message, &mut wire).unwrap();
    app.transport_mut().inbox = Some((Endpoint::v4([192, 0, 2, 1], 5683), wire, n));
    app.poll(9).unwrap();
    let t = app.transport();
    assert_eq!(
        decode(&t.sends[0][..t.send_lens[0]]).unwrap().code(),
        Code::BAD_REQUEST
    );
    app.transport_mut().send_n = 0;
    assert_eq!(app.signal(&["obs"]), 2);
    app.poll(10).unwrap();
    app.poll(11).unwrap();
    let t = app.transport();
    assert_eq!(t.send_n, 2);
    let a = decode(&t.sends[0][..t.send_lens[0]]).unwrap();
    let b = decode(&t.sends[1][..t.send_lens[1]]).unwrap();
    assert!([a.payload(), b.payload()].contains(&b"first".as_slice()));
    assert!([a.payload(), b.payload()].contains(&b"second".as_slice()));
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let opts = [
        Opt::observe_deregister(),
        Opt::uri_path("obs"),
        Opt::content_format(&cf),
    ];
    let message = Message::new(Type::Confirmable, Code::FETCH, MessageId::new(99))
        .with_token(Token::from_checked(&[1]))
        .with_options(&opts)
        .with_payload(b"first");
    let mut wire = [0; WIRE];
    let n = encode(&message, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(12).unwrap();
    assert_eq!(app.signal(&["obs"]), 1);
}

#[test]
fn deleted_observe_supersedes_pending_con_and_releases_retained_body() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_wide(
        Code::GET,
        &["sensors", "temp"],
        &[Opt::observe_register()],
        0x1001,
    );
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("sensors/temp", get(get_obs).observe(obs_snapshot))
        .allow_unprotected()
        .bind(WideLoopback {
            inbox: Some((peer, wire, n)),
            ..WideLoopback::default()
        })
        .unwrap();
    app.poll(0).unwrap();
    let key = ObserveKey::new(last_wide(&app).token(), peer);
    app.notify_confirmable(
        1,
        &["sensors", "temp"],
        Response::content(&[7; 2000])
            .content_format(ContentFormat::TEXT_PLAIN)
            .etag(b"large"),
    )
    .unwrap();
    let mid = last_wide(&app).message_id();
    let slot = app.engine.lookup_pending_con(mid, peer).unwrap();
    let original = app.engine.pending_con(slot).unwrap();
    let block_key = BlockKey::new(key.token(), peer);
    assert!(super::response_body_for(&mut app.engine, block_key).is_some());
    let row = app
        .engine
        .observe_interest(app.engine.lookup_observe(key).unwrap())
        .unwrap();
    assert_eq!(app.engine.mark_observe_resource_deleted(row.resource()), 1);
    let due = original.rto().next_timeout_ms().unwrap();
    app.poll(due).unwrap();
    let reply = last_wide(&app);
    assert_eq!(reply.code(), Code::NOT_FOUND);
    assert_ne!(reply.message_id(), mid);
    assert_eq!(reply.observe(), None);
    assert!(app.engine.lookup_observe(key).is_none());
    assert!(super::response_body_for(&mut app.engine, block_key).is_none());
    let terminal = app.engine.pending_con(slot).unwrap();
    assert_eq!(terminal.rto(), original.rto().next_attempt(due).unwrap());
}

#[test]
fn admission_reserve_refuses_before_handler_and_recovers() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn handle(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"ok")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["work"], get(handle))
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let ordinary = super::admission::ordinary_tx(app.engine_mut()).unwrap();
    assert!(super::admission::ordinary_tx(app.engine_mut()).is_none());
    for (index, ty) in [Type::Confirmable, Type::NonConfirmable]
        .into_iter()
        .enumerate()
    {
        let (wire, n) = encode_req_ty(ty, Code::GET, &["work"], &[], None);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(index as u64).unwrap();
        let (_, bytes, n) = app.transport().sent[index].unwrap();
        let parsed = decode(&bytes[..n]).unwrap();
        assert_eq!(parsed.code(), Code::SERVICE_UNAVAILABLE);
        assert_eq!(parsed.max_age(), Some(Ok(1)));
        if ty == Type::NonConfirmable {
            assert_ne!(parsed.message_id(), MessageId::new(0x1001));
        } else {
            assert_eq!(parsed.message_id(), MessageId::new(0x1001));
        }
        assert_eq!(app.engine_mut().tx_occupied(), 1);
        assert_eq!(app.engine_mut().rx_occupied(), 0);
    }
    assert_eq!(HITS.load(Ordering::SeqCst), 0);
    assert_eq!(app.engine_mut().metrics().admission_refusal_sent, 2);
    app.engine_mut().release_tx(ordinary).unwrap();
    let (wire, n) = encode_req_mid(Code::GET, &["work"], &[], 0x1002);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(3).unwrap();
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    let (_, bytes, n) = app.transport().sent[2].unwrap();
    assert_eq!(decode(&bytes[..n]).unwrap().code(), Code::CONTENT);
}

#[cfg(feature = "alloc")]
#[test]
fn separate_con_peers_share_ordinary_tx_capacity_and_recover_after_ack() {
    const BODY: &[u8] = &[b'a'; 64];
    for tx_slots in [4, 5] {
        let capacities = crate::storage::Capacities {
            rx_datagram_slots: 4,
            rx_datagram_bytes: 1472,
            tx_datagram_slots: tx_slots,
            tx_datagram_bytes: 1472,
            dedup_entries: 8,
            observe_entries: 4,
            rx_body_slots: Some(1),
            rx_body_bytes: Some(1024),
            tx_body_slots: Some(2),
            tx_body_bytes: Some(1024),
        };
        let mut app = App::builder()
            .routes::<1>()
            .block_wise::<true>()
            .deterministic_for_tests()
            .allow_unprotected()
            .route("bench", get(|_| Response::content(BODY).separate()))
            .bind_alloc(RecordIo::default(), capacities)
            .unwrap();
        let mut pending = [None; 4];
        for lane in 0..4u16 {
            let peer = Endpoint::v4([192, 0, 2, 1], 10000 + lane);
            let id = 100 + lane;
            let (request, n_request) = encode_req_mid(Code::GET, &["bench"], &[], id);
            app.transport_mut().inbox = Some((peer, request, n_request));
            app.transport_mut().sent_n = 0;
            app.poll(u64::from(lane)).unwrap();

            let io = app.transport();
            let (dest, bytes, n) = io.sent[0].unwrap();
            let reply = decode(&bytes[..n]).unwrap();
            assert_eq!(dest, peer);
            assert_eq!(reply.message_id(), MessageId::new(id));
            if usize::from(lane) == tx_slots - 1 {
                assert_eq!(io.sent_n, 1);
                assert_eq!(reply.ty(), Type::Acknowledgement);
                assert_eq!(reply.code(), Code::SERVICE_UNAVAILABLE);
                assert_eq!(reply.max_age(), Some(Ok(1)));
                assert_eq!(reply.token().as_bytes(), &[0xA1]);
                assert!(reply.payload().is_empty());
            } else {
                assert!(reply.is_empty_ack());
                assert_eq!(io.sent_n, 2);
                let (dest, bytes, n) = io.sent[1].unwrap();
                let response = decode(&bytes[..n]).unwrap();
                assert_eq!(dest, peer);
                assert_eq!(response.ty(), Type::Confirmable);
                assert_eq!(response.code(), Code::CONTENT);
                assert_eq!(response.payload(), BODY);
                assert_eq!(response.token().as_bytes(), &[0xA1]);
                pending[usize::from(lane)] = Some((peer, response.message_id()));
            }
            if lane >= 2 {
                // At the ordinary-slot limit a duplicate still replays just
                // the original ACK, including the entire 5.03 refusal.
                let original_ack = io.sent[0].unwrap();
                app.transport_mut().inbox = Some((peer, request, n_request));
                app.transport_mut().sent_n = 0;
                app.poll(u64::from(lane)).unwrap();
                assert_eq!(app.transport().sent_n, 1);
                assert_eq!(app.transport().sent[0], Some(original_ack));
            }
        }
        assert_eq!(app.engine_mut().tx_occupied(), tx_slots - 1);
        assert_eq!(app.metrics().admission_tx_refused, u32::from(tx_slots == 4));
        for (peer, mid) in pending.into_iter().flatten() {
            app.transport_mut().inject(peer, &Message::empty_ack(mid));
            app.poll(10).unwrap();
        }
        assert_eq!(app.engine_mut().tx_occupied(), 0);
        let peer = Endpoint::v4([192, 0, 2, 1], 10003);
        let (request, n) = encode_req_mid(Code::GET, &["bench"], &[], 200);
        app.transport_mut().inbox = Some((peer, request, n));
        app.transport_mut().sent_n = 0;
        app.poll(1010).unwrap();
        assert_eq!(app.transport().sent_n, 2);
        let (_, bytes, n) = app.transport().sent[1].unwrap();
        let response = decode(&bytes[..n]).unwrap();
        assert_eq!(response.code(), Code::CONTENT);
        assert_eq!(response.ty(), Type::Confirmable);
        assert_eq!(response.payload(), BODY);
        app.transport_mut()
            .inject(peer, &Message::empty_ack(response.message_id()));
        app.poll(1011).unwrap();
        assert_eq!(app.engine_mut().tx_occupied(), 0);
    }
}

#[test]
fn admission_control_send_failure_returns_reserve_and_counts() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let (wire, n) = encode_req(Code::GET, &["work"], &[]);
    let mut io = RecordIo::default();
    io.sent_n = io.sent.len();
    io.inbox = Some((peer, wire, n));
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["work"], get(get_temp))
        .allow_unprotected()
        .bind(io)
        .unwrap();
    let held = super::admission::ordinary_tx(app.engine_mut()).unwrap();
    assert!(app.poll(0).is_err());
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert_eq!(app.engine_mut().metrics().admission_refusal_unsent, 1);
    app.engine_mut().release_tx(held).unwrap();
}

#[test]
fn admission_full_response_credit_lasts_until_collection() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let other = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .full_responses()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let call = app.get("value").to(peer).send(0).unwrap();
    let (_, bytes, n) = app.transport().sent[0].unwrap();
    let request = decode(&bytes[..n]).unwrap();
    let mut wire = [0; 256];
    let response = Message::new(Type::Acknowledgement, Code::CONTENT, request.message_id())
        .with_token(request.token())
        .with_payload(b"value");
    let n = encode(&response, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.engine_mut().rx_occupied(), 1);
    assert!(matches!(
        app.get("other").to(other).send(2),
        Err(Error::Saturated)
    ));
    assert_eq!(app.engine_mut().metrics().admission_rx_refused, 1);
    let mut output = [0; 16];
    assert_eq!(
        app.take_response_into(call, &mut output)
            .unwrap()
            .unwrap()
            .unwrap()
            .payload(),
        b"value"
    );
    assert_eq!(app.engine_mut().rx_occupied(), 0);
    assert!(app.get("other").to(other).send(3).is_ok());
}

crate::memory_profile! {
    AdmissionOnePacket {
        rx_datagram: (1, 256), tx_datagram: (1, 256),
        rx_body: (0, 0), tx_body: (0, 0), dedup: 1, observe: 1,
    }
}

#[test]
fn admission_app_requires_headroom_raw_engine_keeps_physical_capacity() {
    assert!(matches!(
        App::profile::<AdmissionOnePacket>()
            .deterministic_for_tests()
            .block_wise::<false>()
            .allow_unprotected()
            .bind(RecordIo::default()),
        Err(crate::BuildError::PacketHeadroom)
    ));
    let mut engine = crate::storage::EngineBuilder::new()
        .profile::<AdmissionOnePacket>()
        .block_wise(false)
        .build(crate::storage::Memory::<AdmissionOnePacket>::new())
        .unwrap();
    let rx = engine.acquire_rx().unwrap();
    assert!(engine.acquire_rx().is_none());
    let tx = engine.acquire_tx().unwrap();
    assert!(engine.acquire_tx().is_none());
    assert_eq!(engine.metrics().hard_rx_exhausted, 1);
    assert_eq!(engine.metrics().hard_tx_exhausted, 1);
    engine.release_rx(rx).unwrap();
    engine.release_tx(tx).unwrap();
}

#[test]
fn admission_upload_identity_accepts_changed_token_not_changed_request() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut engine = crate::storage::EngineBuilder::new()
        .profile::<profiles::Constrained>()
        .block_wise(true)
        .build(crate::storage::Memory::<profiles::Constrained>::with_block_wise())
        .unwrap();
    let b0 = BlockValue::new(0, true, 0).unwrap().encode();
    let b1 = BlockValue::new(1, false, 0).unwrap().encode();
    let size = encode_uint(32);
    let first = [
        Opt::uri_path("upload"),
        Opt::q_block1(&b0),
        Opt::size1(&size),
        Opt::request_tag(b"tag"),
    ];
    let msg = Message::new(Type::Confirmable, Code::PUT, MessageId::new(1))
        .with_token(Token::new(&[1]).unwrap())
        .with_options(&first)
        .with_payload(&[0; 16]);
    let rx = engine.acquire_rx().unwrap();
    engine.encode_rx(rx, &msg).unwrap();
    engine.set_rx_endpoint(rx, peer).unwrap();
    engine.apply_q_block1_rx(rx).unwrap();
    engine.release_rx(rx).unwrap();
    for (path, tag, condition, expected) in [
        ("upload", &b"tag"[..], false, true),
        ("other", &b"tag"[..], false, false),
        ("upload", &b"bad"[..], false, false),
        ("upload", &b"tag"[..], true, false),
    ] {
        let mut opts = OptionsBuilder::<8>::new();
        if condition {
            opts.push(Opt::if_none_match()).unwrap();
        }
        opts.push(Opt::uri_path(path)).unwrap();
        opts.push(Opt::q_block1(if condition { &b0 } else { &b1 }))
            .unwrap();
        opts.push(Opt::size1(&size)).unwrap();
        opts.push(Opt::request_tag(tag)).unwrap();
        let msg = Message::new(Type::Confirmable, Code::PUT, MessageId::new(2))
            .with_token(Token::new(&[2]).unwrap())
            .with_options(opts.as_slice())
            .with_payload(&[0; 16]);
        let mut bytes = [0; 256];
        let n = encode(&msg, &mut bytes).unwrap();
        assert_eq!(
            engine.admitted_upload(&decode(&bytes[..n]).unwrap(), peer),
            expected
        );
    }
}

#[test]
fn admission_observe_cancellation_releases_relation_without_handler() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn observe(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"value").observe(0)
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .route(&["value"], get(observe))
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let (wire, n) = encode_req_extra(Code::GET, &["value"], &[Opt::observe_register()], &[]);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    let key = ObserveKey::new(Token::new(&[0xa1]).unwrap(), peer);
    assert!(app.engine.lookup_observe(key).is_some());
    let held = super::admission::ordinary_tx(&mut app.engine).unwrap();
    let options = [Opt::observe_deregister(), Opt::uri_path("value")];
    let msg = Message::new(Type::Confirmable, Code::GET, MessageId::new(0x1002))
        .with_token(key.token())
        .with_options(&options);
    let mut wire = [0; 256];
    let n = encode(&msg, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert!(app.engine.lookup_observe(key).is_none());
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    let (_, bytes, n) = app.transport().sent[1].unwrap();
    assert_eq!(
        decode(&bytes[..n]).unwrap().code(),
        Code::SERVICE_UNAVAILABLE
    );
    app.engine.release_tx(held).unwrap();
}

// Two concurrent full-response Calls need two RX credits plus ingress headroom.
crate::memory_profile! {
    pub(super) AdmissionTwoRxCalls {
        rx_datagram: (3, 1152), tx_datagram: (2, 1152),
        rx_body: (1, 4096), tx_body: (1, 4096), dedup: 4, observe: 2,
    }
}
// The association tests retain two independent CON owners (including pinned
// revocation), so their TX dimension also needs two ordinary slots plus control.
#[cfg(feature = "oscore")]
crate::memory_profile! {
    AdmissionTwoConCalls {
        rx_datagram: (3, 1152), tx_datagram: (3, 1152),
        rx_body: (1, 4096), tx_body: (1, 4096), dedup: 4, observe: 2,
    }
}

#[test]
fn admission_failed_completion_releases_rx_credit_before_collection() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<false>()
        .full_responses()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let failed = app.get("first").to(peer).non().deadline(1).send(0).unwrap();
    app.poll(2).unwrap();
    assert_eq!(app.resource_usage().completed_replies, 1);
    let next = app.get("next").to(peer).non().send(3).unwrap();
    let usage = app.resource_usage();
    assert_eq!(
        usage.client_requests.occupied, 2,
        "failed completion retains its Call row alongside the newly admitted Call"
    );
    assert_eq!(
        usage.client_replies.occupied, 1,
        "only the failure has completed; the new Call has no reply yet"
    );
    assert_eq!(usage.completed_replies, 1);
    assert!(app.take_response(next).is_none());
    assert!(app.take_response(failed).unwrap().is_err());
    assert!(app.cancel(next));
}

#[test]
fn dedup_expiry_preserves_live_replay_and_releases_only_due_tx_pins() {
    use crate::storage::Storage;
    let mut app = record_client();
    let peer = Endpoint::v4([192, 0, 2, 50], 5683);
    let tx = app.engine.acquire_tx().unwrap();
    app.engine.write_tx(tx, b"retained reply", peer).unwrap();
    let due = DedupEntry::new(MessageId::new(500), peer)
        .with_due_ms(10)
        .with_tx_pin(tx);
    let future = DedupEntry::new(MessageId::new(501), peer)
        .with_due_ms(u64::MAX)
        .with_replay(b"future");
    let manual = DedupEntry::new(MessageId::new(502), peer).with_replay(b"manual");
    app.engine.insert_dedup(due).unwrap();
    app.engine.insert_dedup(future).unwrap();
    app.engine.insert_dedup(manual).unwrap();
    let mut closed = None;
    super::expire_request_dedup(&mut app.engine, &mut closed, 9);
    assert_eq!(
        app.engine
            .dedup_entry(app.engine.lookup_dedup(due.key()).unwrap()),
        Some(due)
    );
    assert_eq!(app.engine.tx_occupied(), 1);
    super::expire_request_dedup(&mut app.engine, &mut closed, 10);
    assert!(app.engine.lookup_dedup(due.key()).is_none());
    assert_eq!(app.engine.tx_occupied(), 0);
    // Reuse the released TX slot. A stale deadline must not release its new owner.
    let reused = app.engine.acquire_tx().unwrap();
    app.engine.write_tx(reused, b"new owner", peer).unwrap();
    super::expire_request_dedup(&mut app.engine, &mut closed, 11);
    assert!(app.engine.storage_mut().tx_datagram().is_occupied(reused));
    super::expire_request_dedup(&mut app.engine, &mut closed, u64::MAX);
    assert!(app.engine.lookup_dedup(future.key()).is_none());
    assert!(app.engine.lookup_dedup(manual.key()).is_some());
    assert_eq!(app.engine.tx_occupied(), 1);
}

#[cfg(feature = "alloc")]
#[test]
fn allocated_expiry_refresh_tracks_the_existing_walk_and_pin_release() {
    use crate::storage::{AllocMemory, Capacities, DedupExpiry, DedupSlots, Engine};
    let storage =
        AllocMemory::<Token>::try_new(Capacities::from_profile::<profiles::Default>(), usize::MAX)
            .unwrap();
    let mut engine = Engine::from_storage(storage);
    let peer = Endpoint::v4([192, 0, 2, 51], 5683);
    let tx = engine.acquire_tx().unwrap();
    engine.write_tx(tx, b"retained", peer).unwrap();
    let old = DedupEntry::new(MessageId::new(510), peer)
        .with_due_ms(10)
        .with_tx_pin(tx);
    let live = DedupEntry::new(MessageId::new(511), peer)
        .with_due_ms(100)
        .with_replay(b"live");
    let manual = DedupEntry::new(MessageId::new(512), peer).with_replay(b"manual");
    engine.insert_dedup(old).unwrap();
    engine.insert_dedup(live).unwrap();
    engine.insert_dedup(manual).unwrap();
    let mut closed = None;
    assert_eq!(engine.storage().dedup_expiry_check(9), DedupExpiry::Skip);
    super::expire_request_dedup(&mut engine, &mut closed, 10);
    assert!(engine.lookup_dedup(old.key()).is_none());
    assert_eq!(engine.tx_occupied(), 0);
    // The private unique-key backend can retain the exact live-row minimum.
    assert_eq!(engine.storage().dedup_expiry_check(11), DedupExpiry::Skip);
    let reused = engine.acquire_tx().unwrap();
    engine.write_tx(reused, b"new owner", peer).unwrap();
    super::expire_request_dedup(&mut engine, &mut closed, 11);
    assert_eq!(engine.storage().dedup_expiry_check(12), DedupExpiry::Skip);
    assert_eq!(engine.tx_occupied(), 1);
    let earlier = DedupEntry::new(MessageId::new(513), peer)
        .with_due_ms(13)
        .with_replay(b"earlier");
    engine.insert_dedup(earlier).unwrap();
    super::expire_request_dedup(&mut engine, &mut closed, 13);
    assert!(engine.lookup_dedup(earlier.key()).is_none());
    super::expire_request_dedup(&mut engine, &mut closed, 14);
    assert_eq!(engine.storage().dedup_expiry_check(99), DedupExpiry::Skip);
    assert_eq!(
        engine.dedup_entry(engine.lookup_dedup(live.key()).unwrap()),
        Some(live)
    );
    super::expire_request_dedup(&mut engine, &mut closed, u64::MAX);
    assert!(engine.lookup_dedup(live.key()).is_none());
    assert!(engine.lookup_dedup(manual.key()).is_some());
    super::expire_request_dedup(&mut engine, &mut closed, u64::MAX);
    assert_eq!(
        engine.storage().dedup_expiry_check(u64::MAX),
        DedupExpiry::Skip
    );
    assert_eq!(engine.tx_occupied(), 1);
}

#[cfg(feature = "alloc")]
#[test]
fn static_only_tx_serves_static_block2_deferred_and_observe_and_refuses_copies() {
    use crate::error::BlockTransferError;
    use crate::storage::{AllocMemory, Capacities, ObserveSlots};

    static BODY: [u8; 2000] = [b'S'; 2000];
    static BODY2: [u8; 1800] = [b'T'; 1800];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    fn static_body(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"s-v1")
    }
    fn observe_body() -> Response<'static> {
        if NEXT.load(Ordering::SeqCst) == 0 {
            Response::content(&BODY).etag(b"s-v1")
        } else {
            Response::content(&BODY2).etag(b"s-v2")
        }
    }
    fn copied_body(_: Request<'_>) -> Response<'static> {
        Response::new(Code::CONTENT)
            .payload_copy_full(&BODY)
            .etag(b"copy-v1")
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let caps =
        Capacities::from_profile::<profiles::Default>().with_block_wise::<profiles::Default>();
    let bind = |handler: fn(Request<'_>) -> Response<'static>| {
        let memory = AllocMemory::<Token>::try_new_static_tx(caps, usize::MAX).unwrap();
        App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .deferred::<1>()
            .block_wise::<true>()
            .route("large", get(handler).observe(observe_body))
            .allow_unprotected()
            .bind_storage(WideLoopback::default(), memory)
            .unwrap()
    };

    let block = BlockValue::from_size(0, false, 1024).unwrap().encode();
    let (wire, n) = encode_wide(Code::GET, &["large"], &[Opt::block2(&block)], 0x4100);
    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(first.code(), Code::CONTENT);
    assert_eq!(first.payload().len(), 1024);
    assert_eq!(
        &app.transport().sends[0]
            [app.transport().send_lens[0] - 1024..app.transport().send_lens[0]],
        &BODY[..1024]
    );

    // Immediate GET can encode a borrowed range without occupying a TX body
    // slot. Snapshotting paths below still refuse a non-`'static` body.
    let mut app = bind(copied_body);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();

    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    app.complete(handle.unwrap(), Response::content(&BODY).etag(b"s-v1"), 1)
        .unwrap();
    let i = app.transport().send_n - 1;
    let deferred = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
    assert_eq!(deferred.code(), Code::CONTENT);
    assert_eq!(deferred.payload().len(), 1024);

    let mut app = bind(copied_body);
    app.transport_mut().inbox = Some((peer, wire, n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    assert_eq!(
        app.complete(
            handle.unwrap(),
            Response::new(Code::CONTENT)
                .payload_copy_full(&BODY)
                .etag(b"copy-v1"),
            1,
        ),
        Err(Error::Block(BlockTransferError::Overflow))
    );

    let q = BlockValue::from_size(0, true, 1024).unwrap().encode();
    let (q_wire, q_n) = encode_wide(Code::GET, &["large"], &[Opt::q_block2(&q)], 0x4101);
    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, q_wire, q_n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    app.complete(handle.unwrap(), Response::content(&BODY).etag(b"s-v1"), 1)
        .unwrap();
    assert!(app.transport().send_n >= 2);

    let extra = [Opt::observe_register()];
    let (obs_wire, obs_n) = encode_wide(Code::GET, &["large"], &extra, 0x4102);
    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, obs_wire, obs_n));
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify(10, &["large"], Response::content(&BODY).etag(b"s-v1"))
            .unwrap(),
        1
    );
    let note = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(note.code(), Code::CONTENT);
    assert_eq!(note.payload().len(), 1024);

    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, obs_wire, obs_n));
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    assert_eq!(
        app.notify(
            10,
            &["large"],
            Response::new(Code::CONTENT)
                .payload_copy_full(&BODY)
                .etag(b"copy-v1"),
        ),
        Err(Error::Block(BlockTransferError::Overflow))
    );

    let q = BlockValue::from_size(0, true, 1024).unwrap().encode();
    let (q_wire, q_n) = encode_wide(Code::GET, &["large"], &[Opt::q_block2(&q)], 0x4103);
    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, q_wire, q_n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    app.complete(handle.unwrap(), Response::content(b"").etag(b"s-v1"), 1)
        .unwrap();
    assert!(app.transport().send_n >= 2);

    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, q_wire, q_n));
    let mut handle = None;
    app.poll_with(0, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    app.complete(
        handle.unwrap(),
        Response::new(Code::CONTENT)
            .payload_borrowed(&[])
            .etag(b"s-v1"),
        1,
    )
    .unwrap();
    assert!(app.transport().send_n >= 2);

    let extra = [Opt::observe_register()];
    let (obs_wire, obs_n) = encode_wide(Code::GET, &["large"], &extra, 0x4104);
    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, obs_wire, obs_n));
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    let sent = app
        .notify_confirmable(1, &["large"], Response::content(&BODY).etag(b"s-v1"))
        .unwrap();
    assert_eq!(sent, 1);
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(first.ty(), Type::Confirmable);
    let mid = first.message_id();
    let token = first.token();
    let key = ObserveKey::new(token, peer);
    let observe_id = app.engine.lookup_observe(key).unwrap();
    NEXT.store(1, Ordering::SeqCst);
    app.engine
        .storage_mut()
        .update_observe_interest(observe_id, |row| {
            row.mark_due();
            Some(())
        });
    let slot = app.engine.lookup_pending_con(mid, peer).unwrap();
    let due = app
        .engine
        .pending_con(slot)
        .unwrap()
        .rto()
        .next_timeout_ms()
        .unwrap();
    app.transport_mut().send_n = 0;
    app.poll(due).unwrap();
    let replaced = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(replaced.code(), Code::CONTENT);
    assert_ne!(replaced.message_id(), mid);
    assert_eq!(replaced.payload().len(), 1024);
    assert_eq!(replaced.etag().next(), Some(&b"s-v2"[..]));
    let _ = replaced;
    let body_id = app
        .engine
        .lookup_tx_body(
            BlockKey::new(token, peer)
                .with_identity(crate::storage::BodyTag::new(b"s-v2").unwrap()),
        )
        .unwrap();
    assert_eq!(
        app.engine.tx_body_payload(body_id).unwrap().as_ptr(),
        BODY2.as_ptr()
    );
    NEXT.store(0, Ordering::SeqCst);

    let mut app = bind(static_body);
    app.transport_mut().inbox = Some((peer, obs_wire, obs_n));
    app.poll(0).unwrap();
    app.transport_mut().send_n = 0;
    app.notify_confirmable(1, &["large"], Response::content(&BODY).etag(b"s-v1"))
        .unwrap();
    let first = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    let mid = first.message_id();
    let key = ObserveKey::new(first.token(), peer);
    let row = app
        .engine
        .observe_interest(app.engine.lookup_observe(key).unwrap())
        .unwrap();
    assert_eq!(app.engine.mark_observe_resource_deleted(row.resource()), 1);
    let slot = app.engine.lookup_pending_con(mid, peer).unwrap();
    let due = app
        .engine
        .pending_con(slot)
        .unwrap()
        .rto()
        .next_timeout_ms()
        .unwrap();
    app.transport_mut().send_n = 0;
    app.poll(due).unwrap();
    let terminal = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(terminal.code(), Code::NOT_FOUND);
    assert_ne!(terminal.message_id(), mid);
}

#[test]
fn one_slot_observe_registration_serves_distinct_token_block2_followup() {
    static BODY: [u8; 849] = [b'V'; 849];
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn series(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&BODY).etag(b"v1")
    }
    fn snapshot() -> Response<'static> {
        Response::content(&BODY).etag(b"v1")
    }
    fn borrowed(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::new(Code::CONTENT)
            .payload_copy_full(&BODY)
            .etag(b"v1")
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first_token = Token::new(&[0xCB, 0x07, 0xE7, 0x47, 0x6E, 0x00, 0x00, 0x60]).unwrap();
    let next_token = Token::new(&[0xCB, 0x07, 0xE7, 0x47, 0x6E, 0x00, 0x01, 0xB6]).unwrap();
    let block0 = BlockValue::from_size(0, false, 128).unwrap().encode();
    let block1 = BlockValue::from_size(1, false, 128).unwrap().encode();

    for handler in [series as fn(Request<'_>) -> Response<'static>, borrowed] {
        CALLS.store(0, Ordering::SeqCst);
        let mut app = App::profile::<profiles::Constrained>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .route("series", get(handler).observe(snapshot))
            .allow_unprotected()
            .bind(WideLoopback::default())
            .unwrap();
        let (wire, n) = encode_wide_token(
            Code::GET,
            &["series"],
            &[Opt::observe_register(), Opt::block2(&block0)],
            0x7103,
            first_token,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(0).unwrap();
        let registered = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(registered.code(), Code::CONTENT);
        assert_eq!(registered.token(), first_token);
        assert_eq!(registered.observe().and_then(Result::ok), Some(0));
        assert_eq!(registered.payload(), &BODY[..128]);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(app.engine.tx_body_occupied_hint(), Some(1));

        app.transport_mut().send_n = 0;
        let (wire, n) = encode_wide_token(
            Code::GET,
            &["series"],
            &[Opt::block2(&block1)],
            0x7104,
            next_token,
        );
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(1).unwrap();
        assert_eq!(app.transport().send_n, 1);
        let follow = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(follow.code(), Code::CONTENT);
        assert_eq!(follow.token(), next_token);
        assert!(follow.observe().is_none());
        assert_eq!(follow.etag().next(), Some(&b"v1"[..]));
        assert_eq!(follow.payload(), &BODY[128..256]);
        assert_eq!(
            CALLS.load(Ordering::SeqCst),
            1,
            "distinct-token Block2 follow-up must reuse the retained Observe body"
        );

        let foreign = Endpoint::v4([192, 0, 2, 9], 5683);
        app.transport_mut().send_n = 0;
        let (wire, n) = encode_wide_token(
            Code::GET,
            &["series"],
            &[Opt::block2(&block1)],
            0x7201,
            Token::new(b"foreign1").unwrap(),
        );
        app.transport_mut().inbox = Some((foreign, wire, n));
        let isolated = app.poll(20);
        assert!(
            isolated.is_err() || CALLS.load(Ordering::SeqCst) > 1,
            "a different peer must not reuse the retained Observe body"
        );
        if app.transport().send_n > 0 {
            assert!(CALLS.load(Ordering::SeqCst) > 1);
        }
        CALLS.store(1, Ordering::SeqCst);

        for (index, num) in (2u32..).enumerate() {
            let start = (num as usize) * 128;
            if start >= BODY.len() {
                break;
            }
            let end = (start + 128).min(BODY.len());
            let block = BlockValue::from_size(num, false, 128).unwrap().encode();
            let token = Token::new(&[0xCB, 0x07, 0xE7, 0x47, 0x6E, 0x00, num as u8, 0xC0]).unwrap();
            app.transport_mut().send_n = 0;
            let (wire, n) = encode_wide_token(
                Code::GET,
                &["series"],
                &[Opt::block2(&block)],
                0x7105 + index as u16,
                token,
            );
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(2 + index as u64).unwrap();
            let parsed = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
            assert_eq!(parsed.code(), Code::CONTENT);
            assert_eq!(parsed.token(), token);
            assert!(parsed.observe().is_none());
            assert_eq!(parsed.payload(), &BODY[start..end]);
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }
}

fn encode_wide_non(
    path: &[&str],
    extra: &[Opt<'_>],
    mid: u16,
    token: Token,
) -> ([u8; WIRE], usize) {
    let mut opts = OptionsBuilder::<8>::new();
    for segment in path {
        opts.push(Opt::uri_path(segment)).expect("path");
    }
    for opt in extra {
        opts.push(*opt).expect("extra");
    }
    let msg = Message::new(Type::NonConfirmable, Code::GET, MessageId::new(mid))
        .with_token(token)
        .with_options(opts.as_slice());
    let mut buf = [0u8; WIRE];
    let n = encode(&msg, &mut buf).expect("encode");
    (buf, n)
}

#[test]
fn plain_q_continue_resumes_the_original_stream_and_releases_one_slot() {
    static BODY: [u8; 997] = [0x51; 997];
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn download(request: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let reply = if request.token().as_bytes() == b"static" {
            Response::content(&BODY)
        } else {
            Response::new(Code::CONTENT).payload_borrowed(&BODY)
        };
        reply.etag(b"body").max_age(42)
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("download", get(download))
        .allow_unprotected()
        .bind(QWideLoopback::default())
        .unwrap();
    let mut mid = 100u16;
    for (name, size) in [(b"static".as_slice(), 64u16), (b"borrowed", 32)] {
        let owner = Token::new(name).unwrap();
        CALLS.store(0, Ordering::SeqCst);
        let mut received = 0;
        while received < BODY.len() {
            let num = received / usize::from(size);
            let selector = BlockValue::from_size(num as u32, true, size)
                .unwrap()
                .encode();
            let token = if num == 0 {
                owner
            } else {
                Token::new(&mid.to_be_bytes()).unwrap()
            };
            let (wire, n) = encode_wide_non(&["download"], &[Opt::q_block2(&selector)], mid, token);
            app.transport_mut().inbox = Some((peer, wire, n));
            app.transport_mut().send_n = 0;
            let outcome = app.poll(u64::from(mid));
            assert_eq!(CALLS.load(Ordering::SeqCst), 1, "NUM {num}, {outcome:?}");
            outcome.unwrap();
            mid += 1;
            let count = (BODY.len() - received).div_ceil(usize::from(size)).min(10);
            assert_eq!(app.transport().send_n, count);
            for i in 0..count {
                let msg =
                    decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
                let q = msg.q_block2().next().unwrap().unwrap();
                let end = (received + usize::from(size)).min(BODY.len());
                assert_eq!(msg.token(), owner);
                assert!(msg.observe().is_none());
                assert_eq!(msg.etag().next(), Some(&b"body"[..]));
                assert_eq!(msg.max_age().and_then(Result::ok), Some(42));
                assert_eq!(msg.size2().and_then(Result::ok), Some(BODY.len() as u32));
                assert_eq!(q.num() as usize, num + i);
                assert_eq!(q.more(), end < BODY.len());
                assert_eq!(msg.payload(), &BODY[received..end]);
                received = end;
            }
            assert_eq!(
                app.engine.tx_body_occupied_hint(),
                Some(usize::from(received < BODY.len()))
            );
        }
    }
}

#[test]
fn plain_q_continue_preserves_repairs_and_expires_abandoned_streams() {
    // With 32-byte blocks the next set completes the response. With
    // 16-byte blocks another set remains outstanding at the deadline.
    for size in [32, 16] {
        check_plain_q_expiry(size);
    }
}

fn check_plain_q_expiry(size: u16) {
    static BODY: [u8; 705] = [b'P'; 705];
    fn download(_: Request<'_>) -> Response<'static> {
        Response::content(&BODY).etag(b"p")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let other = Endpoint::v4([192, 0, 2, 2], 5683);
    let owner = Token::new(b"owner").unwrap();
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("item", get(download))
        .allow_unprotected()
        .bind(QWideLoopback::default())
        .unwrap();
    let mut mid = 0u16;
    let request = |mid: u16, num, more, token, tag: &[u8]| {
        let q = BlockValue::from_size(num, more, size).unwrap().encode();
        encode_wide_non(
            &["item"],
            &[Opt::q_block2(&q), Opt::request_tag(tag)],
            mid,
            token,
        )
    };
    let (wire, n) = request(mid, 0, true, owner, b"A");
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(app.transport().send_n, 10);
    let id = crate::storage::SlotId::from_index(0);
    let initial = app.engine.tx_body_transfer(id).unwrap();
    for (source, tag) in [(other, b"A"), (peer, b"B")] {
        mid += 1;
        let (wire, n) = request(mid, 10, true, Token::new(b"other").unwrap(), tag);
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((source, wire, n));
        app.poll(u64::from(mid)).unwrap();
        assert_eq!(app.transport().send_n, 1);
        let busy = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        assert_eq!(busy.ty(), Type::NonConfirmable);
        assert_eq!(busy.code(), Code::SERVICE_UNAVAILABLE);
        assert_eq!(busy.token(), Token::new(b"other").unwrap());
        assert_eq!(busy.max_age().and_then(Result::ok), Some(1));
        assert!(busy.q_block2().next().is_none());
        assert!(busy.payload().is_empty());
        assert_eq!(app.engine.tx_body_transfer(id), Some(initial));
    }
    for (num, more, count) in [(3, false, 1), (10, true, 10), (10, true, 10), (8, true, 2)] {
        mid += 1;
        let fresh = Token::new(&mid.to_be_bytes()).unwrap();
        let (wire, n) = request(mid, num, more, fresh, b"A");
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(mid)).unwrap();
        assert_eq!(app.transport().send_n, count);
        for i in 0..count {
            let msg = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
            assert_eq!(msg.token(), if num == 10 { owner } else { fresh });
            assert!(msg.observe().is_none());
            assert_eq!(
                msg.q_block2().next().unwrap().unwrap().num(),
                num + i as u32
            );
        }
        assert_eq!(
            app.engine.tx_body_transfer(id).unwrap().window_base(),
            if num == 3 { 0 } else { 10 }
        );
    }
    // Only opening the next window at t=4 advances the inactivity deadline.
    // Duplicate Continue and missing-block repair do not keep a slot forever.
    let due = 4 + u64::from(Transmission::EXCHANGE_LIFETIME_MS);
    app.transport_mut().send_n = 0;
    app.poll(due - 1).unwrap();
    let count = if size == 32 { 3 } else { 10 };
    assert_eq!(app.transport().send_n, count);
    for i in 0..count {
        let msg = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
        let q = msg.q_block2().next().unwrap().unwrap();
        let start = (20 + i) * usize::from(size);
        let end = (start + usize::from(size)).min(BODY.len());
        assert_eq!(msg.token(), owner);
        assert_eq!((q.num(), q.more()), (20 + i as u32, end < BODY.len()));
        assert_eq!(msg.payload(), &BODY[start..end]);
    }
    assert_eq!(
        app.engine.tx_body_occupied_hint(),
        Some(usize::from(size == 16))
    );
    app.transport_mut().send_n = 0;
    app.poll(due).unwrap();
    assert_eq!(app.engine.tx_body_occupied_hint(), Some(0));
    assert_eq!(app.transport().send_n, 0);
    let (wire, n) = request(mid + 1, 0, true, owner, b"B");
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(due + 1).unwrap();
    assert_eq!(app.transport().send_n, 10);
}

#[test]
fn plain_q_continue_refuses_ambiguous_streams_until_an_owner_finishes() {
    static BODY: [u8; 341] = [b'x'; 341];
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn download(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&BODY).etag(b"v")
    }
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::WithTxBody<profiles::Constrained, 2, 1024>>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("item", get(download))
        .allow_unprotected()
        .bind(QWideLoopback::default())
        .unwrap();
    let a = Token::new(b"a").unwrap();
    let b = Token::new(b"b").unwrap();
    let c = Token::new(b"c").unwrap();
    for (mid, token, num, slots) in [
        (1, a, 0, 1),
        (2, b, 0, 2),
        (3, c, 10, 2),
        (4, b, 10, 1),
        (5, c, 10, 0),
    ] {
        let q = BlockValue::from_size(num, true, 32).unwrap().encode();
        let (wire, n) = encode_wide_non(&["item"], &[Opt::q_block2(&q)], mid, token);
        app.transport_mut().inbox = Some((peer, wire, n));
        app.transport_mut().send_n = 0;
        app.poll(u64::from(mid)).unwrap();
        assert_eq!(app.engine.tx_body_occupied_hint(), Some(slots));
        let msg = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
        if mid == 3 {
            assert_eq!(msg.code(), Code::BAD_REQUEST);
            assert!(msg.q_block2().next().is_none());
        } else {
            assert_eq!(msg.token(), if mid == 5 { a } else { token });
            assert_eq!(msg.q_block2().next().unwrap().unwrap().num(), num);
        }
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 2);
}

#[test]
fn one_slot_q_observe_continue_reuses_body_and_keeps_observe() {
    static BODY: [u8; 997] = [b'Q'; 997];
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn series(_: Request<'_>) -> Response<'static> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Response::content(&BODY).etag(b"v0")
    }
    fn snapshot() -> Response<'static> {
        Response::content(&BODY).etag(b"v0")
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let first = Token::new(b"token-a").unwrap();
    let next = Token::new(b"token-b").unwrap();
    let q0 = BlockValue::from_size(0, true, 64).unwrap().encode();
    let q10 = BlockValue::from_size(10, true, 64).unwrap().encode();

    CALLS.store(0, Ordering::SeqCst);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("series", get(series).observe(snapshot))
        .allow_unprotected()
        .bind(QWideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide_non(
        &["series"],
        &[Opt::observe_register(), Opt::q_block2(&q0)],
        0x8100,
        first,
    );
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();

    let mut seen = [false; 10];
    let mut now = 0u64;
    for _ in 0..20 {
        for i in 0..app.transport().send_n {
            let parsed = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
            let block = parsed.q_block2().next().unwrap().unwrap();
            assert_eq!(parsed.token(), first);
            assert_eq!(parsed.observe().and_then(Result::ok), Some(0));
            seen[block.num() as usize] = true;
        }
        app.transport_mut().send_n = 0;
        if seen.iter().all(|got| *got) {
            break;
        }
        now = app.next_poll_at(now).unwrap_or(now + 1).max(now + 1);
        app.poll(now).unwrap();
    }
    assert!(
        seen.iter().all(|got| *got),
        "first Q window must deliver blocks 0-9"
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(app.engine.tx_body_occupied_hint(), Some(1));

    let (wire, n) = encode_wide_non(&["series"], &[Opt::q_block2(&q10)], 0x8101, next);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(now + 1).unwrap();
    assert!(
        app.transport().send_n > 0,
        "Continue must reply from the retained body"
    );
    let mut continued = [false; 6];
    now += 1;
    for _ in 0..12 {
        for i in 0..app.transport().send_n {
            let follow = decode(&app.transport().sends[i][..app.transport().send_lens[i]]).unwrap();
            let block = follow.q_block2().next().unwrap().unwrap();
            assert!((10..16).contains(&block.num()));
            assert_eq!(follow.token(), first);
            assert_eq!(follow.observe().and_then(Result::ok), Some(0));
            let start = block.num() as usize * 64;
            let end = (start + 64).min(BODY.len());
            assert_eq!(follow.payload(), &BODY[start..end]);
            continued[block.num() as usize - 10] = true;
        }
        app.transport_mut().send_n = 0;
        if continued.iter().all(|got| *got) {
            break;
        }
        now = app.next_poll_at(now).unwrap_or(now + 1).max(now + 1);
        app.poll(now).unwrap();
    }
    assert!(
        continued.iter().all(|got| *got),
        "Continue must deliver blocks 10-15 on the observation token"
    );
    assert_eq!(
        CALLS.load(Ordering::SeqCst),
        1,
        "distinct-token Q-Block2 Continue must reuse the retained Observe body"
    );
}

#[test]
fn one_slot_q_observe_repair_reuses_notification_body_without_observe() {
    static BODY0: [u8; 849] = [b'A'; 849];
    static BODY1: [u8; 849] = [b'B'; 849];
    static VERSION: AtomicUsize = AtomicUsize::new(0);
    fn series(_: Request<'_>) -> Response<'static> {
        if VERSION.load(Ordering::SeqCst) == 0 {
            Response::content(&BODY0).etag(b"v0")
        } else {
            Response::content(&BODY1).etag(b"v1")
        }
    }
    fn snapshot() -> Response<'static> {
        if VERSION.load(Ordering::SeqCst) == 0 {
            Response::content(&BODY0).etag(b"v0")
        } else {
            Response::content(&BODY1).etag(b"v1")
        }
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let token = Token::new(b"repair-a").unwrap();
    let repair = Token::new(b"repair-b").unwrap();
    let q0 = BlockValue::from_size(0, true, 256).unwrap().encode();
    let q1 = BlockValue::from_size(1, false, 256).unwrap().encode();

    VERSION.store(0, Ordering::SeqCst);
    let mut app = App::profile::<profiles::Constrained>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("series", get(series).observe(snapshot))
        .allow_unprotected()
        .bind(QWideLoopback::default())
        .unwrap();
    let (wire, n) = encode_wide_non(
        &["series"],
        &[Opt::observe_register(), Opt::q_block2(&q0)],
        0x8200,
        token,
    );
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    assert_eq!(app.transport().send_n, 4);
    app.transport_mut().send_n = 0;

    VERSION.store(1, Ordering::SeqCst);
    let notify_at = 3_200u64;
    app.notify(
        notify_at,
        &["series"],
        Response::content(&BODY1).etag(b"v1"),
    )
    .unwrap();
    let mut now = notify_at;
    let mut seen = 0usize;
    for _ in 0..12 {
        seen += app.transport().send_n;
        app.transport_mut().send_n = 0;
        if seen >= 4 {
            break;
        }
        now = app.next_poll_at(now).unwrap_or(now + 1).max(now + 1);
        app.poll(now).unwrap();
    }
    assert!(
        seen >= 4,
        "notification must deliver the four changed blocks"
    );
    assert_eq!(app.engine.tx_body_occupied_hint(), Some(1));

    let (wire, n) = encode_wide_non(&["series"], &[Opt::q_block2(&q1)], 0x8201, repair);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(now + 1).unwrap();
    assert_eq!(app.transport().send_n, 1);
    let parsed = decode(&app.transport().sends[0][..app.transport().send_lens[0]]).unwrap();
    assert_eq!(parsed.token(), repair);
    assert!(parsed.observe().is_none());
    assert_eq!(parsed.etag().next(), Some(&b"v1"[..]));
    assert_eq!(parsed.payload(), &BODY1[256..512]);
}

#[test]
fn discovery_accept_and_etag_validation_through_app() {
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("sensors/temp", get(|_| Response::content(b"21.5")))
        .route("sensors/humidity", get(|_| Response::content(b"50%")))
        .well_known_core()
        .allow_unprotected()
        .bind(WideLoopback::default())
        .unwrap();

    // Baseline GET /.well-known/core yields 2.05 Content with ETag.
    let (wire, n) = encode_wide(Code::GET, &[".well-known", "core"], &[], 0x9100);
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(0).unwrap();
    let initial = last_wide(&app);
    assert_eq!(initial.code(), Code::CONTENT);
    assert_eq!(
        initial.content_format(),
        Some(Ok(ContentFormat::LINK_FORMAT))
    );
    let etag: [u8; 4] = initial.etag().next().unwrap().try_into().unwrap();
    assert_eq!(app.engine.tx_body_occupied_hint(), Some(0));

    // Mismatched Accept -> 4.06 Not Acceptable.
    let (wire, n) = encode_wide(
        Code::GET,
        &[".well-known", "core"],
        &[Opt::new(OptionNumber::ACCEPT, &[0])],
        0x9101,
    );
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    let refused = last_wide(&app);
    assert_eq!(refused.code(), Code::NOT_ACCEPTABLE);
    assert!(refused.payload().is_empty());
    assert_eq!(refused.content_format(), None);

    // Matching ETag with Block2(0, 0, 16) -> 2.03 Valid directly, no TX body slot occupied.
    let b2 = BlockValue::from_size(0, false, 16).unwrap().encode();
    let (wire, n) = encode_wide(
        Code::GET,
        &[".well-known", "core"],
        &[Opt::etag(&etag), Opt::block2(&b2)],
        0x9102,
    );
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    let valid = last_wide(&app);
    assert_eq!(valid.code(), Code::VALID);
    assert!(valid.payload().is_empty());
    assert_eq!(valid.etag().next(), Some(etag.as_slice()));
    assert_eq!(valid.block2(), None);
    assert_eq!(app.engine.tx_body_occupied_hint(), Some(0));

    // Matching ETag with Block2(1, 0, 16) -> follow-up block slice (2.05), NOT 2.03 Valid.
    let b2_num1 = BlockValue::from_size(1, false, 16).unwrap().encode();
    let (wire, n) = encode_wide(
        Code::GET,
        &[".well-known", "core"],
        &[Opt::etag(&etag), Opt::block2(&b2_num1)],
        0x9103,
    );
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(3).unwrap();
    let block1 = last_wide(&app);
    assert_eq!(block1.code(), Code::CONTENT);
    assert_eq!(block1.block2().unwrap().unwrap().num(), 1);
    assert!(!block1.payload().is_empty());

    // Matching ETag with Q-Block2(0, M=1, 16) -> initial validation returns 2.03 Valid.
    let qb2_init = BlockValue::from_size(0, true, 16).unwrap().encode();
    let (wire, n) = encode_wide(
        Code::GET,
        &[".well-known", "core"],
        &[Opt::etag(&etag), Opt::q_block2(&qb2_init)],
        0x9104,
    );
    app.transport_mut().send_n = 0;
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(4).unwrap();
    let q_valid = last_wide(&app);
    assert_eq!(q_valid.code(), Code::VALID);
    assert!(q_valid.payload().is_empty());
    assert_eq!(q_valid.etag().next(), Some(etag.as_slice()));

    // Matching ETag with Q-Block2(1, M=0, 16) or Q-Block2(0, M=0, 16) -> repair returns 2.05 block.
    for (i, num) in [0u32, 1u32].into_iter().enumerate() {
        let qb2_repair = BlockValue::from_size(num, false, 16).unwrap().encode();
        let (wire, n) = encode_wide(
            Code::GET,
            &[".well-known", "core"],
            &[Opt::etag(&etag), Opt::q_block2(&qb2_repair)],
            0x9105 + i as u16,
        );
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(5 + i as u64).unwrap();
        let repaired = last_wide(&app);
        assert_eq!(repaired.code(), Code::CONTENT);
        assert_eq!(repaired.q_block2().next().unwrap().unwrap().num(), num);
        assert!(!repaired.payload().is_empty());
    }
    assert_eq!(app.engine_mut().rx_occupied(), 0);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_discovery_enforces_accept_and_validates_etag() {
    use crate::oscore::{DeriveParams, SecurityContext};

    let derive = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[0x44; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let mut client = derive(&[1], &[2]);
    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .route("sensors/temp", get(|_| Response::content(b"21.5")))
        .well_known_core()
        .oscore(derive(&[2], &[1]))
        .bind(WideLoopback::default())
        .unwrap();

    fn send_protected(
        app: &mut App<profiles::Default, WideLoopback, DEFAULT_ROUTES, true>,
        peer: Endpoint,
        client: &mut SecurityContext,
        mid: u16,
        tok: u8,
        extra: &[Opt<'_>],
    ) -> (Code, Option<[u8; 4]>, bool) {
        let token = Token::from_checked(&[tok]);
        let mut opts = OptionsBuilder::<6>::new();
        for opt in extra {
            if opt.number() < OptionNumber::URI_PATH {
                opts.push(*opt).unwrap();
            }
        }
        opts.push(Opt::uri_path(".well-known")).unwrap();
        opts.push(Opt::uri_path("core")).unwrap();
        for opt in extra {
            if opt.number() >= OptionNumber::URI_PATH {
                opts.push(*opt).unwrap();
            }
        }
        let inner = Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
            .with_token(token)
            .with_options(opts.as_slice());
        let mut wire = [0u8; 1472];
        let n = client.protect_request(&inner, &mut wire).unwrap();
        app.transport_mut().send_n = 0;
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(u64::from(mid)).unwrap();
        let outer = last_wide(app);
        let mut plain = [0u8; 1472];
        let reply = client
            .unprotect_response(&outer, client.lookup(token).unwrap(), &mut plain)
            .unwrap();
        let etag = reply.etag().next().and_then(|e| e.try_into().ok());
        (reply.code(), etag, reply.payload().is_empty())
    }

    let (code, etag, empty) = send_protected(&mut app, peer, &mut client, 1, 1, &[]);
    assert_eq!(code, Code::CONTENT);
    assert!(!empty);
    let etag = etag.unwrap();

    let (code, _, empty) = send_protected(
        &mut app,
        peer,
        &mut client,
        2,
        2,
        &[Opt::new(OptionNumber::ACCEPT, &[0])],
    );
    assert_eq!(code, Code::NOT_ACCEPTABLE);
    assert!(empty);

    let (code, echoed, empty) =
        send_protected(&mut app, peer, &mut client, 3, 3, &[Opt::etag(&etag)]);
    assert_eq!(code, Code::VALID);
    assert_eq!(echoed, Some(etag));
    assert!(empty);
}

#[test]
fn critical_option_length_and_repeatability_enforced_for_con_and_non() {
    static HITS: AtomicUsize = AtomicUsize::new(0);
    fn counting(_: Request<'_>) -> Response<'static> {
        HITS.fetch_add(1, Ordering::SeqCst);
        Response::content(b"ok")
    }

    let peer = Endpoint::v4([192, 0, 2, 1], 5683);
    let long_256 = [b'a'; 256];
    let bad_if_match = [Opt::new(OptionNumber::IF_MATCH, &[1; 9])];
    let empty_uri_host = [Opt::new(OptionNumber::URI_HOST, &[])];
    let long_uri_host = [Opt::new(OptionNumber::URI_HOST, &long_256)];
    let bad_utf8_uri_host = [Opt::new(OptionNumber::URI_HOST, &[0xFF])];
    let repeat_uri_host = [
        Opt::new(OptionNumber::URI_HOST, b"a"),
        Opt::new(OptionNumber::URI_HOST, b"b"),
    ];
    let non_empty_if_none_match = [Opt::new(OptionNumber::IF_NONE_MATCH, &[1])];
    let repeat_if_none_match = [
        Opt::new(OptionNumber::IF_NONE_MATCH, &[]),
        Opt::new(OptionNumber::IF_NONE_MATCH, &[]),
    ];
    let long_uri_port = [Opt::new(OptionNumber::URI_PORT, &[1, 2, 3])];
    let repeat_uri_port = [
        Opt::new(OptionNumber::URI_PORT, &[0x16, 0x33]),
        Opt::new(OptionNumber::URI_PORT, &[0x16, 0x33]),
    ];
    let long_uri_path = [Opt::new(OptionNumber::URI_PATH, &long_256)];
    let long_uri_query = [Opt::new(OptionNumber::URI_QUERY, &long_256)];
    let long_accept = [Opt::new(OptionNumber::ACCEPT, &[0, 0, 40])];
    let repeat_accept = [
        Opt::new(OptionNumber::ACCEPT, &[0]),
        Opt::new(OptionNumber::ACCEPT, &[0]),
    ];
    let repeat_block2 = [
        Opt::new(OptionNumber::BLOCK2, &[]),
        Opt::new(OptionNumber::BLOCK2, &[]),
    ];
    let repeat_block1 = [
        Opt::new(OptionNumber::BLOCK1, &[]),
        Opt::new(OptionNumber::BLOCK1, &[]),
    ];
    let bad_q_block1 = [Opt::new(OptionNumber::Q_BLOCK1, &[1, 2, 3, 4])];
    let oscore_without_ctx = [Opt::new(OptionNumber::OSCORE, &[0x09])];
    let empty_proxy_uri = [Opt::new(OptionNumber::PROXY_URI, &[])];
    let repeat_proxy_uri = [Opt::proxy_uri("coap://a"), Opt::proxy_uri("coap://b")];
    let empty_proxy_scheme = [Opt::new(OptionNumber::PROXY_SCHEME, &[])];
    let long_proxy_scheme = [Opt::new(OptionNumber::PROXY_SCHEME, &long_256)];
    let repeat_proxy_scheme = [Opt::proxy_scheme("coap"), Opt::proxy_scheme("coaps")];
    let proxy_with_bad_accept = [
        Opt::new(OptionNumber::ACCEPT, &[0, 0, 40]),
        Opt::proxy_uri("coap://example.com/x"),
    ];

    let cases: [(&str, &[Opt<'_>]); 23] = [
        ("if-match > 8", &bad_if_match),
        ("uri-host empty", &empty_uri_host),
        ("uri-host > 255", &long_uri_host),
        ("uri-host invalid utf8", &bad_utf8_uri_host),
        ("uri-host repeated", &repeat_uri_host),
        ("if-none-match non-empty", &non_empty_if_none_match),
        ("if-none-match repeated", &repeat_if_none_match),
        ("uri-port > 2", &long_uri_port),
        ("uri-port repeated", &repeat_uri_port),
        ("uri-path > 255", &long_uri_path),
        ("uri-query > 255", &long_uri_query),
        ("accept > 2", &long_accept),
        ("accept repeated", &repeat_accept),
        ("block2 repeated", &repeat_block2),
        ("block1 repeated", &repeat_block1),
        ("q-block1 > 3", &bad_q_block1),
        ("oscore without context", &oscore_without_ctx),
        ("proxy-uri empty", &empty_proxy_uri),
        ("proxy-uri repeated", &repeat_proxy_uri),
        ("proxy-scheme empty", &empty_proxy_scheme),
        ("proxy-scheme > 255", &long_proxy_scheme),
        ("proxy-scheme repeated", &repeat_proxy_scheme),
        ("proxy-uri with bad accept", &proxy_with_bad_accept),
    ];

    let mut mid = 0x9200u16;
    for (label, extra) in cases {
        for ty in [Type::Confirmable, Type::NonConfirmable] {
            HITS.store(0, Ordering::SeqCst);
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .route("probe", get(counting).put(counting))
                .allow_unprotected()
                .bind(WideLoopback::default())
                .unwrap();

            let mut opts = OptionsBuilder::<8>::new();
            for opt in extra {
                if opt.number() < OptionNumber::URI_PATH {
                    opts.push(*opt).unwrap();
                }
            }
            opts.push(Opt::uri_path("probe")).unwrap();
            for opt in extra {
                if opt.number() >= OptionNumber::URI_PATH {
                    opts.push(*opt).unwrap();
                }
            }
            let message = Message::new(ty, Code::GET, MessageId::new(mid))
                .with_token(Token::from_checked(&[0x51]))
                .with_options(opts.as_slice());
            let mut wire = [0u8; 1472];
            let n = encode(&message, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(0).unwrap();

            assert_eq!(
                HITS.load(Ordering::SeqCst),
                0,
                "{label} ({ty:?}) dispatched"
            );
            let reply = last_wide(&app);
            if ty == Type::Confirmable {
                assert_eq!(reply.ty(), Type::Acknowledgement, "{label} CON");
                assert_eq!(reply.code(), Code::BAD_OPTION, "{label} CON");
            } else {
                assert_eq!(reply.ty(), Type::Reset, "{label} NON must Reset");
                assert_eq!(reply.code(), Code::EMPTY, "{label} NON Reset empty");
                assert_eq!(reply.message_id(), MessageId::new(mid), "{label} NON MID");
            }
            assert_eq!(app.engine_mut().rx_occupied(), 0, "{label} rx leaked");
            assert_eq!(app.engine_mut().tx_occupied(), 0, "{label} tx leaked");

            // Immediate recovery: valid request with padded 2-byte Accept succeeds.
            let (ok_wire, ok_n) = encode_wide(
                Code::GET,
                &["probe"],
                &[Opt::new(OptionNumber::ACCEPT, &[0, 0])],
                mid.wrapping_add(1),
            );
            app.transport_mut().inbox = Some((peer, ok_wire, ok_n));
            app.poll(1).unwrap();
            assert_eq!(last_wide(&app).code(), Code::CONTENT, "{label} recovery");
            assert_eq!(HITS.load(Ordering::SeqCst), 1, "{label} recovery hit");
            mid = mid.wrapping_add(2);
        }
    }
}

#[test]
fn response_rejects_request_only_repeated_malformed_and_mixed_critical_options() {
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let b0 = BlockValue::from_size(0, false, 16).unwrap().encode();
    let b1 = BlockValue::from_size(1, false, 16).unwrap().encode();

    let if_match = [Opt::new(OptionNumber::IF_MATCH, &[1])];
    let uri_host = [Opt::new(OptionNumber::URI_HOST, b"example.com")];
    let if_none_match = [Opt::if_none_match()];
    let uri_port = [Opt::new(OptionNumber::URI_PORT, &[0x16, 0x33])];
    let oscore_opt = [Opt::new(OptionNumber::OSCORE, &[0])];
    let uri_path = [Opt::uri_path("value")];
    let uri_query = [Opt::new(OptionNumber::URI_QUERY, b"k=v")];
    let accept = [Opt::new(OptionNumber::ACCEPT, &[0])];
    let proxy_uri = [Opt::new(OptionNumber::PROXY_URI, b"coap://example.com/")];
    let proxy_scheme = [Opt::new(OptionNumber::PROXY_SCHEME, b"coap")];
    let dup_block1 = [Opt::block1(&b0), Opt::block1(&b1)];
    let dup_q_block1 = [Opt::q_block1(&b0), Opt::q_block1(&b1)];
    let dup_block2 = [Opt::block2(&b0), Opt::block2(&b1)];
    let dup_q_block2 = [Opt::q_block2(&b0), Opt::q_block2(&b1)];
    let bad_len_block1 = [Opt::new(OptionNumber::BLOCK1, &[0, 0, 0, 0])];
    let bad_szx_block1 = [Opt::new(OptionNumber::BLOCK1, &[0x07])];
    let bad_len_q_block1 = [Opt::new(OptionNumber::Q_BLOCK1, &[0, 0, 0, 0])];
    let bad_szx_q_block1 = [Opt::new(OptionNumber::Q_BLOCK1, &[0x07])];
    let bad_len_block2 = [Opt::new(OptionNumber::BLOCK2, &[0, 0, 0, 0])];
    let bad_szx_block2 = [Opt::new(OptionNumber::BLOCK2, &[0x07])];
    let bad_len_q_block2 = [Opt::new(OptionNumber::Q_BLOCK2, &[0, 0, 0, 0])];
    let bad_szx_q_block2 = [Opt::new(OptionNumber::Q_BLOCK2, &[0x07])];
    let mix_block1_q1 = [Opt::q_block1(&b0), Opt::block1(&b0)];
    let mix_block2_q2 = [Opt::block2(&b0), Opt::q_block2(&b0)];
    let mix_block1_q2 = [Opt::block1(&b0), Opt::q_block2(&b0)];
    let mix_q1_block2 = [Opt::q_block1(&b0), Opt::block2(&b0)];

    let cases: &[(&str, &[Opt<'_>])] = &[
        ("if-match", &if_match),
        ("uri-host", &uri_host),
        ("if-none-match", &if_none_match),
        ("uri-port", &uri_port),
        ("oscore", &oscore_opt),
        ("uri-path", &uri_path),
        ("uri-query", &uri_query),
        ("accept", &accept),
        ("proxy-uri", &proxy_uri),
        ("proxy-scheme", &proxy_scheme),
        ("repeated block1", &dup_block1),
        ("repeated q-block1", &dup_q_block1),
        ("repeated block2", &dup_block2),
        ("repeated q-block2", &dup_q_block2),
        ("block1 > 3", &bad_len_block1),
        ("block1 szx 7", &bad_szx_block1),
        ("q-block1 > 3", &bad_len_q_block1),
        ("q-block1 szx 7", &bad_szx_q_block1),
        ("block2 > 3", &bad_len_block2),
        ("block2 szx 7", &bad_szx_block2),
        ("q-block2 > 3", &bad_len_q_block2),
        ("q-block2 szx 7", &bad_szx_q_block2),
        ("mixed block1 + q-block1", &mix_block1_q1),
        ("mixed block2 + q-block2", &mix_block2_q2),
        ("mixed block1 + q-block2", &mix_block1_q2),
        ("mixed q-block1 + block2", &mix_q1_block2),
    ];

    for ty in [
        Type::Confirmable,
        Type::NonConfirmable,
        Type::Acknowledgement,
    ] {
        for &(name, opts) in cases {
            let mut app = App::profile::<profiles::Default>()
                .deterministic_for_tests()
                .block_wise::<true>()
                .allow_unprotected()
                .bind(RecordIo::default())
                .unwrap();
            let call = app.get("value").to(peer).send(0).unwrap();
            let (_, req, rn) = app.transport().sent[0].unwrap();
            let request_mid = decode(&req[..rn]).unwrap().message_id();
            let mid = if ty == Type::Acknowledgement {
                request_mid
            } else {
                MessageId::new(410)
            };
            let msg = Message::new(ty, Code::CONTENT, mid)
                .with_token(call.token())
                .with_options(opts)
                .with_payload(b"answer");
            let mut wire = [0u8; 256];
            let n = encode(&msg, &mut wire).unwrap();
            app.transport_mut().inbox = Some((peer, wire, n));
            app.poll(1).unwrap();
            assert!(
                app.take_response(call).is_none(),
                "{name} ({ty:?}) must be rejected"
            );
            assert_eq!(app.engine_mut().rx_occupied(), 0, "{name} rx leak");
            assert_eq!(
                app.engine.rx_body_occupied_hint(),
                Some(0),
                "{name} rx body leak"
            );
            if ty == Type::Confirmable {
                let (_, reply, rn) = app.transport().sent[1].unwrap();
                let rst = decode(&reply[..rn]).unwrap();
                assert!(rst.is_empty_rst(), "{name} CON must receive Empty Reset");
                assert_eq!(rst.message_id(), mid, "{name} Reset MID");
            } else {
                assert_eq!(app.transport().sent_n, 1, "{name} ({ty:?}) no ACK/RST");
            }
            if ty == Type::Acknowledgement {
                assert_eq!(
                    app.engine_mut().tx_occupied(),
                    0,
                    "{name} matching ACK stops RTO"
                );
                app.poll(u64::from(Transmission::ACK_TIMEOUT_MS) * 2)
                    .unwrap();
                assert_eq!(app.transport().sent_n, 1, "{name} rejected ACK no retry");
                assert!(app.take_response(call).is_none());
            } else {
                // Recovery: a subsequent valid reply still completes the live Call.
                let ok = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(411))
                    .with_token(call.token())
                    .with_payload(b"valid");
                let n = encode(&ok, &mut wire).unwrap();
                app.transport_mut().inbox = Some((peer, wire, n));
                app.poll(2).unwrap();
                let resp = app.take_response(call).unwrap().unwrap();
                assert_eq!(resp.code(), Code::CONTENT);
                assert_eq!(resp.payload(), b"valid");
            }
        }
    }

    // Positive controls: Block1 + Block2 and Q-Block1 + Q-Block2 (same family) are allowed.
    let pair_classic = [Opt::block2(&b0), Opt::block1(&b0)];
    let pair_q = [
        Opt::etag(b"e1"),
        Opt::q_block1(&b0),
        Opt::new(OptionNumber::SIZE2, &[4]),
        Opt::q_block2(&b0),
    ];
    let legal_pairs: &[(&str, &[Opt<'_>])] = &[
        ("block1 + block2", &pair_classic),
        ("q-block1 + q-block2", &pair_q),
    ];
    for &(name, opts) in legal_pairs {
        let mut app = App::profile::<profiles::Default>()
            .deterministic_for_tests()
            .block_wise::<true>()
            .allow_unprotected()
            .bind(RecordIo::default())
            .unwrap();
        let call = app.post("value").to(peer).payload(b"hi").send(0).unwrap();
        let msg = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(420))
            .with_token(call.token())
            .with_options(opts)
            .with_payload(b"done");
        let mut wire = [0u8; 256];
        let n = encode(&msg, &mut wire).unwrap();
        app.transport_mut().inbox = Some((peer, wire, n));
        app.poll(1).unwrap();
        let resp = app.take_response(call).unwrap().unwrap();
        assert_eq!(resp.code(), Code::CONTENT, "{name} should succeed");
        assert_eq!(resp.body().unwrap(), b"done", "{name} body");
    }

    // Observe preservation: rejected critical options on a notification must
    // not deliver or terminate the live observation.
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .allow_unprotected()
        .bind(RecordIo::default())
        .unwrap();
    let call = app.get("stream").observe().to(peer).send(0).unwrap();
    let (_, req, rn) = app.transport().sent[0].unwrap();
    let req_mid = decode(&req[..rn]).unwrap().message_id();
    let obs0 = [Opt::new(OptionNumber::OBSERVE, &[])];
    let init = Message::new(Type::Acknowledgement, Code::CONTENT, req_mid)
        .with_token(call.token())
        .with_options(&obs0)
        .with_payload(b"v0");
    let mut wire = [0u8; 256];
    let n = encode(&init, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"v0");

    let bad_notify_opts = [
        Opt::new(OptionNumber::OBSERVE, &[1]),
        Opt::uri_path("stream"),
    ];
    let bad_notify = Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(430))
        .with_token(call.token())
        .with_options(&bad_notify_opts)
        .with_payload(b"poison");
    let n = encode(&bad_notify, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(2).unwrap();
    assert!(app.take_response(call).is_none());
    let (_, rst_wire, rst_len) = app.transport().sent[1].unwrap();
    let rst = decode(&rst_wire[..rst_len]).unwrap();
    assert!(rst.is_empty_rst());
    assert_eq!(rst.message_id(), MessageId::new(430));

    let obs2 = [Opt::new(OptionNumber::OBSERVE, &[2])];
    let next_notify = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(431))
        .with_token(call.token())
        .with_options(&obs2)
        .with_payload(b"v2");
    let n = encode(&next_notify, &mut wire).unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(3).unwrap();
    assert_eq!(app.take_response(call).unwrap().unwrap().payload(), b"v2");
}

#[cfg(feature = "oscore")]
#[test]
fn protected_response_rejects_inner_and_outer_critical_options_and_repeated_oscore() {
    use crate::oscore::{DeriveParams, OscoreHeader, SecurityContext};

    // RFC 8613 §2 Table 1: OSCORE option value length is 0..=255 bytes.
    let mut max_valid = [0u8; 255];
    max_valid[0] = 0x08; // k=1, remaining 254 bytes are KID
    assert!(OscoreHeader::parse(&max_valid).is_ok());
    let mut oversized = [0u8; 256];
    oversized[0] = 0x08; // k=1, remaining bytes are KID
    assert!(OscoreHeader::parse(&oversized).is_err());

    let derive = |sender, recipient| {
        SecurityContext::derive(DeriveParams {
            master_secret: &[0x55; 16],
            master_salt: &[],
            sender_id: sender,
            recipient_id: recipient,
            id_context: &[],
        })
        .unwrap()
    };
    let peer = Endpoint::v4([192, 0, 2, 2], 5683);
    let mut app = App::profile::<profiles::Default>()
        .deterministic_for_tests()
        .block_wise::<true>()
        .oscore(derive(&[1], &[2]))
        .bind(RecordIo::default())
        .unwrap();
    let mut server = derive(&[2], &[1]);

    let call = app.get("secret").to(peer).send(0).unwrap();
    let (_, req_wire, req_len) = app.transport().sent[0].unwrap();
    let mut plain = [0u8; 256];
    let outer_req = decode(&req_wire[..req_len]).unwrap();
    // 0. Repeated outer OSCORE option on a request must be rejected without consuming replay.
    let req_oscore = outer_req.oscore().unwrap();
    let dup_req_opts = [
        Opt::new(OptionNumber::OSCORE, req_oscore),
        Opt::new(OptionNumber::OSCORE, &[]),
    ];
    let dup_req = Message::new(outer_req.ty(), outer_req.code(), outer_req.message_id())
        .with_token(outer_req.token())
        .with_options(&dup_req_opts)
        .with_payload(outer_req.payload());
    let mut dup_req_wire = [0u8; 256];
    let dup_req_n = encode(&dup_req, &mut dup_req_wire).unwrap();
    let dup_req_parsed = decode(&dup_req_wire[..dup_req_n]).unwrap();
    assert!(
        server
            .unprotect_request(&dup_req_parsed, &mut plain)
            .is_err()
    );
    let (_, req_ref) = server.unprotect_request(&outer_req, &mut plain).unwrap();

    // 1. Protected CON response with inner request-only critical option (Accept) -> Empty Reset.
    let bad_inner_opts = [Opt::new(OptionNumber::ACCEPT, &[0])];
    let bad_inner = Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(500))
        .with_token(call.token())
        .with_options(&bad_inner_opts)
        .with_payload(b"bad");
    let mut wire = [0u8; 256];
    let n = server
        .protect_response(&bad_inner, req_ref, &mut wire)
        .unwrap();
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(1).unwrap();
    assert!(app.take_response(call).is_none());
    let (_, rst_wire, rst_len) = app.transport().sent[1].unwrap();
    let rst = decode(&rst_wire[..rst_len]).unwrap();
    assert!(rst.is_empty_rst());
    assert_eq!(rst.message_id(), MessageId::new(500));

    // 2. Protected CON response with stitched outer Class U request-only Uri-Host -> Empty Reset.
    let host_inner = Message::new(Type::Confirmable, Code::CONTENT, MessageId::new(502))
        .with_token(call.token())
        .with_payload(b"host-bad");
    let host_n = server
        .protect_response(&host_inner, req_ref, &mut wire)
        .unwrap();
    let host_outer = decode(&wire[..host_n]).unwrap();
    let host_outer_opts = [
        Opt::new(OptionNumber::URI_HOST, b"example.com"),
        Opt::new(OptionNumber::OSCORE, host_outer.oscore().unwrap()),
    ];
    let host_outer_msg = Message::new(host_outer.ty(), host_outer.code(), host_outer.message_id())
        .with_token(host_outer.token())
        .with_options(&host_outer_opts)
        .with_payload(host_outer.payload());
    let mut host_wire = [0u8; 256];
    let host_wire_n = encode(&host_outer_msg, &mut host_wire).unwrap();
    app.transport_mut().inbox = Some((peer, host_wire, host_wire_n));
    app.poll(2).unwrap();
    assert!(app.take_response(call).is_none());
    let (_, host_rst_wire, host_rst_len) = app.transport().sent[2].unwrap();
    let host_rst = decode(&host_rst_wire[..host_rst_len]).unwrap();
    assert!(host_rst.is_empty_rst());
    assert_eq!(host_rst.message_id(), MessageId::new(502));

    // 3. Protected NON response with outer repeated OSCORE option -> rejected silently.
    let good_inner = Message::new(Type::NonConfirmable, Code::CONTENT, MessageId::new(501))
        .with_token(call.token())
        .with_payload(b"ok");
    let n = server
        .protect_response(&good_inner, req_ref, &mut wire)
        .unwrap();
    let good_outer = decode(&wire[..n]).unwrap();
    let oscore_bytes = good_outer.oscore().unwrap();
    let dup_outer_opts = [
        Opt::new(OptionNumber::OSCORE, oscore_bytes),
        Opt::new(OptionNumber::OSCORE, &[]),
    ];
    let dup_outer = Message::new(good_outer.ty(), good_outer.code(), good_outer.message_id())
        .with_token(good_outer.token())
        .with_options(&dup_outer_opts)
        .with_payload(good_outer.payload());
    let mut dup_wire = [0u8; 256];
    let dup_n = encode(&dup_outer, &mut dup_wire).unwrap();
    app.transport_mut().inbox = Some((peer, dup_wire, dup_n));
    app.poll(3).unwrap();
    assert!(
        app.take_response(call).is_none(),
        "repeated outer OSCORE option must be rejected"
    );

    // 4. Genuine protected response still completes the Call cleanly.
    app.transport_mut().inbox = Some((peer, wire, n));
    app.poll(4).unwrap();
    let resp = app.take_response(call).unwrap().unwrap();
    assert_eq!(resp.code(), Code::CONTENT);
    assert_eq!(resp.payload(), b"ok");
}
