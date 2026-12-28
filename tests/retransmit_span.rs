//! The caller may sleep past the transmit span in either App role.
use coaptic::app::{AppBuilder, AppStorage, AsyncIoError};
use coaptic::message::{Code, Message, MessageId, Opt, Token, Transmission, Type, decode, encode};
use coaptic::platform::AsyncTimer;
use coaptic::storage::{
    AsyncDatagramIo, DatagramIo, DatagramIoError, DatagramTransport, ObserveKey, PendingCon,
    PendingRto, Present,
};
use coaptic::{App, CallFailure, Endpoint, Error, Request, Response, get, profiles};
use std::{
    cell::Cell,
    future::{Future, pending, poll_fn},
    pin::pin,
    task::{Context, Poll, Waker},
};

const PEER: Endpoint = Endpoint::v4([192, 0, 2, 8], 5683);
const START: u64 = 100;
const LAST: u64 = START + Transmission::MAX_TRANSMIT_SPAN_MS as u64;

#[test]
fn rto_retains_standard_schedule_and_handles_clock_edges() {
    assert_eq!(core::mem::size_of::<PendingRto>(), 16);
    let mut rto = PendingRto::new(START, u32::MAX);
    assert!(rto.next_attempt(START - 1).is_none());
    for offset in [3_000, 9_000, 21_000, 45_000] {
        assert_eq!(rto.next_timeout_ms(), Some(START + offset));
        rto = rto.next_attempt(START + offset).unwrap();
    }
    assert_eq!(rto.next_timeout_ms(), Some(START + 93_000));
    assert_eq!(rto.attempts(), 4);
    assert_eq!(rto.timeout_ms(), 48_000);
    assert!(!rto.is_due(START + 92_999));
    assert!(rto.next_attempt(START + 93_000).is_none());

    let near_end = PendingRto::new(u64::MAX - 2_001, 0);
    let retry = near_end.next_attempt(u64::MAX - 1).unwrap();
    assert_eq!(retry.next_timeout_ms(), Some(u64::MAX));
    assert!(retry.is_due(u64::MAX));
    assert!(retry.next_attempt(u64::MAX).is_none());
    assert!(
        PendingRto::new(u64::MAX - 2_000, 0)
            .next_attempt(u64::MAX)
            .is_none()
    );
}

struct Io<'a> {
    clock: &'a Cell<u64>,
    waiting: bool,
    accept_at: Option<u64>,
    send_polls: usize,
    incoming: Option<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl<'a> Io<'a> {
    fn new(clock: &'a Cell<u64>) -> Self {
        Self {
            clock,
            waiting: false,
            accept_at: None,
            send_polls: 0,
            incoming: None,
            sent: Vec::new(),
        }
    }

    fn request(&mut self, mid: u16) {
        let path = [Opt::uri_path("read")];
        let request = Message::new(Type::Confirmable, Code::GET, MessageId::new(mid))
            .with_token(Token::new(&mid.to_be_bytes()).unwrap())
            .with_options(&path);
        let mut bytes = [0; 32];
        let count = encode(&request, &mut bytes).unwrap();
        self.incoming = Some(bytes[..count].to_vec());
    }
}

impl DatagramTransport for Io<'_> {
    type Error = ();
}

impl DatagramIo for Io<'_> {
    fn recv(&mut self, bytes: &mut [u8]) -> Result<Option<(usize, Endpoint)>, ()> {
        Ok(self.incoming.take().map(|received| {
            bytes[..received.len()].copy_from_slice(&received);
            (received.len(), PEER)
        }))
    }

    fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
        self.sent.push(bytes.to_vec());
        Ok(bytes.len())
    }
}

impl AsyncDatagramIo for Io<'_> {
    async fn recv(&mut self, _: &mut [u8]) -> Result<(usize, Endpoint), ()> {
        pending().await
    }

    async fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, ()> {
        poll_fn(|_| {
            self.send_polls += 1;
            if self.waiting {
                return Poll::Pending;
            }
            if let Some(time) = self.accept_at {
                self.clock.set(time);
            }
            self.sent.push(bytes.to_vec());
            Poll::Ready(Ok(bytes.len()))
        })
        .await
    }
}

struct Timer<'a>(&'a Cell<u64>);

impl AsyncTimer for Timer<'_> {
    async fn wait_until(&mut self, due: u64) {
        poll_fn(|_| {
            if self.0.get() >= due {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

struct LaggingTimer;

impl AsyncTimer for LaggingTimer {
    async fn wait_until(&mut self, _: u64) {
        pending().await
    }
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("expected an immediate result"),
    }
}

type TestApp<'a, S> = App<profiles::Default, Io<'a>, 8, false, S, 1, 1>;

fn handler(_: Request<'_>) -> Response<'static> {
    snapshot()
}

fn snapshot() -> Response<'static> {
    Response::content(b"data")
}

fn builder() -> AppBuilder<profiles::Default, Present, 8, false, 1, 1> {
    App::profile::<profiles::Default>()
        .block_wise::<false>()
        .client_calls::<1>()
        .deferred::<1>()
        .deterministic_for_tests()
        .allow_unprotected()
        .route("read", get(handler).observe(snapshot))
}

fn begin_server<S: AppStorage<Token = Token>>(app: &mut TestApp<'_, S>, mid: u16, now: u64) {
    let mut handle = None;
    app.transport_mut().request(mid);
    app.poll_with(now, |_, candidate| {
        handle = candidate;
        Response::deferred()
    })
    .unwrap();
    assert!(
        decode(app.transport().sent.last().unwrap())
            .unwrap()
            .is_empty_ack()
    );
    app.complete(handle.unwrap(), Response::content(b"data"), now)
        .unwrap();
    assert_eq!(
        decode(app.transport().sent.last().unwrap()).unwrap().ty(),
        Type::Confirmable
    );
}

fn sleeping_client<S: AppStorage<Token = Token>>(mut app: TestApp<'_, S>) {
    let call = app.get("read").to(PEER).send(START).unwrap();
    assert_eq!(app.transport().sent.len(), 1);
    app.poll(LAST + 1).unwrap();
    app.poll(LAST + 2).unwrap();
    assert_eq!(app.transport().sent.len(), 1, "stale client CON");
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    let fresh = app.get("read").to(PEER).send(LAST + 3).unwrap();
    assert!(app.cancel(fresh));
    assert_eq!(app.transport().sent.len(), 2);
}

fn sleeping_server<S: AppStorage<Token = Token>>(mut app: TestApp<'_, S>, clock: &Cell<u64>) {
    begin_server(&mut app, 17, START);
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(clock);
    for now in [LAST + 1, LAST + 2] {
        clock.set(now);
        ready(app.progress_async(now, &mut sample, &mut timer, now + 1000)).unwrap();
    }
    assert_eq!(app.transport().sent.len(), 2, "stale server CON");
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    begin_server(&mut app, 18, LAST + 3);
    assert_eq!(app.transport().sent.len(), 4);
}

#[test]
fn fixed_client_does_not_retransmit_after_sleep() {
    let clock = Cell::new(START);
    sleeping_client(builder().bind(Io::new(&clock)).unwrap());
}

#[test]
fn fixed_server_does_not_retransmit_after_sleep() {
    let clock = Cell::new(START);
    sleeping_server(builder().bind(Io::new(&clock)).unwrap(), &clock);
}

#[test]
fn exhausted_clock_retires_server_pending_without_polling_transport() {
    let clock = Cell::new(u64::MAX - 3_000);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    begin_server(&mut app, 17, clock.get());
    clock.set(u64::MAX);
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(&clock);
    for _ in 0..2 {
        ready(app.progress_async(u64::MAX, &mut sample, &mut timer, u64::MAX)).unwrap();
    }
    assert_eq!(app.transport().send_polls, 0);
    assert_eq!(app.transport().sent.len(), 2);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.metrics().give_up, 1);
}

#[cfg(feature = "alloc")]
fn allocated_capacities() -> coaptic::storage::Capacities {
    let mut capacities = coaptic::storage::Capacities::from_profile::<profiles::Default>();
    capacities.rx_body_slots = None;
    capacities.rx_body_bytes = None;
    capacities.tx_body_slots = None;
    capacities.tx_body_bytes = None;
    capacities
}

#[cfg(feature = "alloc")]
#[test]
fn allocated_client_does_not_retransmit_after_sleep() {
    let clock = Cell::new(START);
    sleeping_client(
        builder()
            .bind_alloc(Io::new(&clock), allocated_capacities())
            .unwrap(),
    );
}

#[cfg(feature = "alloc")]
#[test]
fn allocated_server_does_not_retransmit_after_sleep() {
    let clock = Cell::new(START);
    sleeping_server(
        builder()
            .bind_alloc(Io::new(&clock), allocated_capacities())
            .unwrap(),
        &clock,
    );
}

#[test]
fn retry_at_last_millisecond_is_permitted_but_cannot_extend_the_span() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    let call = app.get("read").to(PEER).send(START).unwrap();
    clock.set(LAST);
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(&clock);
    ready(app.progress_async(LAST, &mut sample, &mut timer, LAST + 1000)).unwrap();
    assert_eq!(app.transport().sent.len(), 2);
    assert_eq!(app.transport().sent[0], app.transport().sent[1]);
    assert_eq!(app.next_timeout(), Some(LAST + 1));
    app.poll(LAST + 1).unwrap();
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert_eq!(app.metrics().con_retransmit, 1);
    assert_eq!(app.metrics().give_up, 1);
}

#[test]
fn retry_wait_observes_earlier_pass_deadline_and_exclusive_span_cutoff() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    let call = app.get("read").to(PEER).send(START).unwrap();
    app.transport_mut().waiting = true;
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(&clock);
    let mut cx = Context::from_waker(Waker::noop());
    for (start, requested, expiry) in [(LAST - 6, LAST - 5, LAST - 5), (LAST, LAST + 50, LAST + 1)]
    {
        clock.set(start);
        let mut send = pin!(app.progress_async(start, &mut sample, &mut timer, requested));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        clock.set(expiry);
        assert!(matches!(
            send.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(AsyncIoError::Deadline))))
        ));
    }
    assert_eq!(app.transport().send_polls, 2);
    assert_eq!(app.transport().sent.len(), 1);
    assert_eq!(app.metrics().con_retransmit, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 1);
    app.poll(LAST + 1).unwrap();
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn resumed_retry_checks_the_clock_when_its_timer_stays_pending() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    let call = app.get("read").to(PEER).send(START).unwrap();
    app.transport_mut().waiting = true;
    let mut clock_sample = || Ok::<_, ()>(clock.get());
    let mut timer = LaggingTimer;
    let mut cx = Context::from_waker(Waker::noop());
    clock.set(LAST);
    {
        let mut send = pin!(app.progress_async(LAST, &mut clock_sample, &mut timer, LAST + 100));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        clock.set(LAST + 1);
        assert!(matches!(
            send.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::Io(DatagramIoError::Io(AsyncIoError::Deadline))))
        ));
    }
    assert_eq!(app.transport().send_polls, 1);
    assert_eq!(app.metrics().con_retransmit, 0);
    ready(app.progress_async(LAST + 1, &mut clock_sample, &mut timer, LAST + 100)).unwrap();
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn dropped_retry_and_acceptance_crossing_cutoff_settle_the_exact_client_owner() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    let call = app.get("read").to(PEER).send(START).unwrap();
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(&clock);
    clock.set(LAST - 1);
    app.transport_mut().waiting = true;
    {
        let mut send = pin!(app.progress_async(LAST - 1, &mut sample, &mut timer, LAST + 50));
        assert!(
            send.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(app.transport().sent.len(), 1);
    assert_eq!(app.metrics().con_retransmit, 0);
    assert_eq!(app.engine_mut().tx_occupied(), 1);

    clock.set(LAST);
    app.transport_mut().waiting = false;
    app.transport_mut().accept_at = Some(LAST + 1);
    assert!(matches!(
        ready(app.progress_async(LAST, &mut sample, &mut timer, LAST + 50)),
        Err(Error::CommitAfterSend)
    ));
    assert_eq!(app.transport().sent.len(), 2);
    assert_eq!(app.metrics().con_retransmit, 0);
    assert_eq!(app.metrics().give_up, 1);
    assert_eq!(app.engine_mut().tx_occupied(), 0);
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    app.poll(LAST + 2).unwrap();
    assert_eq!(app.transport().sent.len(), 2);
    assert!(app.get("read").to(PEER).send(LAST + 3).is_ok());
}

#[test]
fn native_async_initial_acceptance_is_the_transmit_span_epoch() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    app.transport_mut().accept_at = Some(START + 500);
    let mut timer = Timer(&clock);
    let call = ready(app.get("read").to(PEER).send_async(
        START,
        || Ok::<_, ()>(clock.get()),
        &mut timer,
    ))
    .unwrap();
    app.transport_mut().accept_at = None;
    let last = LAST + 500;
    let mut sample = || Ok::<_, ()>(clock.get());
    clock.set(last);
    ready(app.progress_async(last, &mut sample, &mut timer, last + 100)).unwrap();
    assert_eq!(app.transport().sent.len(), 2);
    clock.set(last + 1);
    ready(app.progress_async(last + 1, &mut sample, &mut timer, last + 100)).unwrap();
    assert!(matches!(
        app.take_response(call),
        Some(Err(CallFailure::TimedOut))
    ));
    assert_eq!(app.engine_mut().tx_occupied(), 0);
}

#[test]
fn retry_crossing_the_cutoff_releases_the_server_observe_owner() {
    let clock = Cell::new(0);
    let mut client = builder().bind(Io::new(&clock)).unwrap();
    let mut server = builder().bind(Io::new(&clock)).unwrap();
    let call = client.get("read").observe().to(PEER).send(0).unwrap();
    let key = ObserveKey::new(call.token(), PEER);
    let registration = client.transport().sent[0].clone();
    server.transport_mut().incoming = Some(registration.clone());
    server.poll(1).unwrap();
    assert!(server.engine().lookup_observe(key).is_some());
    clock.set(START);
    let mut timer = Timer(&clock);
    let mut samples = 0;
    let mut sample = || {
        samples += 1;
        Ok::<_, ()>(clock.get())
    };
    assert_eq!(
        ready(server.notify_confirmable_async(
            START,
            &["read"],
            snapshot(),
            &mut sample,
            &mut timer,
            LAST,
        ))
        .unwrap(),
        1
    );
    assert_eq!(
        samples, 2,
        "initial send samples only before and after acceptance"
    );
    assert_eq!(server.transport().sent.len(), 2);
    assert_eq!(server.engine_mut().tx_occupied(), 1);
    assert_eq!(
        decode(&server.transport().sent[1]).unwrap().ty(),
        Type::Confirmable
    );
    clock.set(LAST);
    server.transport_mut().accept_at = Some(LAST + 1);
    let mut sample = || Ok::<_, ()>(clock.get());
    assert!(matches!(
        ready(server.progress_async(LAST, &mut sample, &mut timer, LAST + 100)),
        Err(Error::CommitAfterSend)
    ));
    assert_eq!(server.transport().sent.len(), 3);
    assert!(server.engine().lookup_observe(key).is_none());
    assert_eq!(server.engine_mut().tx_occupied(), 0);
    assert_eq!(server.metrics().give_up, 1);
    assert_eq!(server.metrics().con_retransmit, 0);
    server.poll(LAST + 2).unwrap();
    assert_eq!(server.transport().sent.len(), 3);
    assert!(client.cancel(call));
    assert!(matches!(
        client.take_response(call),
        Some(Err(CallFailure::Cancelled))
    ));
    let new_call = client
        .get("read")
        .observe()
        .to(PEER)
        .send(LAST + 3)
        .unwrap();
    server.transport_mut().incoming = Some(client.transport().sent.last().unwrap().clone());
    server.poll(LAST + 3).unwrap();
    assert!(
        server
            .engine()
            .lookup_observe(ObserveKey::new(new_call.token(), PEER))
            .is_some()
    );
    assert_eq!(
        server
            .notify_confirmable(LAST + 4, &["read"], snapshot())
            .unwrap(),
        1
    );
}

#[test]
fn retransmit_metadata_layout_receipt() {
    let clock = Cell::new(START);
    let mut app = builder().bind(Io::new(&clock)).unwrap();
    let app_bytes = core::mem::size_of_val(&app);
    let engine_bytes = core::mem::size_of_val(app.engine());
    let mut sample = || Ok::<_, ()>(clock.get());
    let mut timer = Timer(&clock);
    let progress = app.progress_async(START, &mut sample, &mut timer, LAST + 100);
    let progress_bytes = core::mem::size_of_val(&progress);
    println!(
        "PendingRto={} PendingCon={} default_fixed_app={} engine={} progress_async_future={}",
        core::mem::size_of::<PendingRto>(),
        core::mem::size_of::<PendingCon>(),
        app_bytes,
        engine_bytes,
        progress_bytes
    );
    #[cfg(feature = "oscore")]
    const LIMIT: usize = 9_216;
    #[cfg(not(feature = "oscore"))]
    const LIMIT: usize = 8_704;
    assert!(
        progress_bytes <= LIMIT,
        "progress_async future regressed to {progress_bytes} bytes (limit {LIMIT})"
    );
}
