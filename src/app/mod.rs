//! Route inbound CoAP requests and drive outbound exchanges.
//!
//! ```text
//! RX slot (+ body) --view--> Request
//! handler(Request) -> Response
//! Response --encode--> TX slot (+ body)
//!
//! Outgoing (get/put) --encode--> TX slot
//! poll matches Token + endpoint
//! RX --copy--> Response::payload  (non-Block: min(len, INLINE_PAYLOAD) = 128)
//! Block2 / Q-Block2 --apply--> RX body --copy--> Response::body()
//! ```
//!
//! [`Request`] is a borrowed view for the handler call only. [`Response`] is
//! owned intent — the same type [`App::take_response`] yields for a
//! completed [`Call`]. Non-Block client payloads copy at most
//! [`INLINE_PAYLOAD`] (128) bytes; check
//! [`Response::payload_truncated`]. Assembled Block2 is
//! [`Response::body`]. The reactor owns per-slot state machines inside
//! [`App::poll`]. Applications own domain data that outlives a request.
//!
//! Bind requires a provisioned pairwise OSCORE context. The example's hidden
//! credentials are test fixtures; supply authenticated credentials and persist
//! sender-sequence reservations in production. Select unprotected traffic
//! explicitly with [`AppBuilder::allow_unprotected`].
//!
//! ```
//! # #[cfg(feature = "oscore")]
//! # {
//! use coaptic::storage::DatagramIo;
//! use coaptic::{
//!     App, ContentFormat, Endpoint, Request, Response, get, profiles,
//! };
//!
//! fn get_temp(_req: Request<'_>) -> Response<'static> {
//!     Response::content(b"21.5").content_format(ContentFormat::TEXT_PLAIN)
//! }
//!
//! fn get_led(_: Request<'_>) -> Response<'static> {
//!     // Demo payload. Real LED state is firmware-owned, not an App bag.
//!     Response::content(b"off")
//! }
//!
//! fn put_led(_req: Request<'_>) -> Response<'static> {
//!     Response::changed()
//! }
//!
//! # struct NullIo;
//! # impl coaptic::storage::DatagramTransport for NullIo {
//! #     type Error = &'static str;
//! # }
//! # impl DatagramIo for NullIo {
//! #     fn recv(&mut self, _: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
//! #         Ok(None)
//! #     }
//! #     fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> { Ok(bytes.len()) }
//! # }
//! # let provisioned_credentials = coaptic::oscore::DeriveParams {
//! #     master_secret: &[0x42; 16], master_salt: &[], sender_id: &[1],
//! #     recipient_id: &[2], id_context: &[],
//! # };
//! let context = coaptic::oscore::SecurityContext::derive(provisioned_credentials).unwrap();
//! let mut app = App::profile::<profiles::Default>()
//!     .randomness(|bytes| getrandom::fill(bytes).is_ok())
//!     .block_wise::<true>()
//!     .route("sensors/temp", get(get_temp))
//!     .route("leds/0", get(get_led).put(put_led))
//!     .well_known_core()
//!     .oscore(context)
//!     .bind(NullIo)
//!     .unwrap();
//! app.poll(0).unwrap();
//!
//! let peer = Endpoint::v4([192, 0, 2, 2], 5683);
//! let call = app.get("sensors/temp").to(peer).send(0).unwrap();
//! app.poll(0).unwrap();
//! let _ = app.take_response(call);
//! # }
//! ```
//!
//! [`App::builder`] starts with fixed default datagram storage. Adjust the
//! same builder with [`AppBuilder::block_wise`], [`AppBuilder::bind_storage`]
//! or `AppBuilder::bind_alloc` (`alloc` independently of `std`). No separate
//! advanced reactor is needed for custom storage. [`AppBuilder::full_responses`]
//! and [`App::take_response_into`] collect exact bytes into caller storage;
//! insufficient capacity leaves the complete reply available for retry.
//! [`App::take_response_with`] lends those same bytes directly to a callback.
//!
//! [`App::poll_with`] admits caller-owned asynchronous/durable work without
//! blocking the reactor. Return [`Response::deferred`] with a supplied
//! [`DeferredReply`], then [`App::complete`] with [`Response::payload_borrowed`].
//! A deferred Block2 reply retains one bounded snapshot and serves matching
//! follow-ups without dispatching the durable operation again.
//!
//! Site capacity defaults to [`DEFAULT_ROUTES`] (8); raise it with
//! [`.routes::<16>()`](AppBuilder::routes) before bind. Paths accept
//! `"sensors/temp"` or `&["sensors", "temp"]` ([`IntoPath`]).
//!
//! Observe: return [`.observe`](Response::observe) on a successful queryless GET, or
//! attach [`MethodRouter::observe`]; later representations are
//! [`App::notify`]. Server re-registration with the same peer, Token and route
//! advances the retained 24-bit sequence while replacing scheduling and OSCORE
//! request state. After that relation is removed, or when a new App is
//! constructed, the next registration starts at sequence 0. Notifications are
//! selected by exact path segments. [`MethodRouter::observe_selected`] retains
//! each GET/FETCH selection for notification callbacks. Requestless sources
//! decline FETCH and query-bearing GET registration with an ordinary response.
//! Client subscribe/refresh uses [`Outgoing::observe`] /
//! [`Outgoing::reregister_call`]; cancellation uses
//! [`Outgoing::deregister`] on the same [`Call`]. Echo verification
//! (RFC 9175 4.01) is caller-owned through [`AppBuilder::echo_policy`]. Pairwise OSCORE
//! (default feature `oscore`) is `AppBuilder::oscore` before bind.
//!
//! The happy path does not use [`Access`](crate::storage::Access) or
//! [`SlotId`]. Engine remains the advanced escape hatch
//! ([`App::engine_mut`]) for explicit slots, custom RST / remaining 4.xx,
//! and codecs not exposed by the App transfer API, such as BERT.
mod admission;
mod associations;
mod builder;
mod client;
pub mod diagnostics;
mod echo;
mod identity;
mod oscore;
mod q_repair;
mod request;
pub mod resources;
mod response;
mod routing;
mod send;
use async_server::{complete_deferred_observe_async, dispatch_rx_async, send_notification_async};
use send::finish_protocol as finish_send_async;

pub(crate) fn completion_time<T: crate::storage::DatagramTransport>(_io: &T, now_ms: u64) -> u64 {
    now_ms
}

fn commit_q_window_send<S: Storage + BodySlots, E>(
    engine: &mut Engine<S>,
    issued: OutgoingBlock,
) -> Result<(), Error<E>> {
    engine
        .commit_q_block2(issued)
        .map_err(|_| Error::CommitAfterSend)
}

fn send_may_have_reached_peer<T: crate::storage::DatagramTransport>(
    _io: &T,
    error: &Error<T::Error>,
) -> bool {
    matches!(
        error,
        Error::Io(DatagramIoError::Io(_) | DatagramIoError::SendLength { .. })
    )
}

fn send_retransmit_packet<S: AppStorage, T: DatagramIo, const C: usize, const R: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    _inbox: &mut client::ClientInbox<C, S::Token>,
    _lives: &mut client::ClientLives<C, S::Token>,
    _oscore: &mut oscore::Field<R, S::Token>,
    tx: SlotId,
) -> Result<(), Error<T::Error>> {
    engine.send_tx(io, tx)?;
    Ok(())
}
pub(crate) mod async_server;
pub use async_server::AsyncIoError;
mod site;
mod usage;
mod wake;

pub use usage::AppUsage;
pub use wake::AppWake;

#[cfg(test)]
mod custom_options_tests;
#[cfg(test)]
mod lifecycle_soak;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod notification_scratch_tests;

#[cfg(test)]
mod option_validation_tests;

#[cfg(test)]
mod capacity_tests;

#[cfg(test)]
mod reservation_tests;

#[cfg(all(test, feature = "oscore"))]
mod oscore_install_tests;

use core::marker::PhantomData;

use crate::error::{BlockTransferError, BuildError, EncodeError, SlotMessageError};
use crate::message::{
    BlockValue, Code, ContentFormat, Echo, EncodedUint, Message, MessageId, NoResponse, Opt,
    OptionsBuilder, OwnedToken, ParsedMessage, Transmission, Type, encode, encode_uint,
};
use crate::storage::{
    BlockKey, BlockRole, BodySlots, DatagramIo, DatagramIoError, DatagramSlots, DedupEntry,
    DedupKey, DedupSlots, Endpoint, Engine, EngineBuilder, Exchanges, MemoryLayout, MemoryProfile,
    Metrics, Missing, ObserveInterest, ObserveKey, ObserveResource, ObserveSlots, OutgoingBlock,
    PendingCon, PendingCons, Present, QBlockRecover, Retransmit, SlotError, SlotId, Storage,
};

/// RFC 7252 default Max-Age when a registration or notify omits it.
pub(crate) const DEFAULT_MAX_AGE_SECS: u32 = 60;

/// Default number of live client Calls and retained completions per App.
pub const DEFAULT_CLIENT_CALLS: usize = 4;

pub use associations::Association;
pub use client::{
    AsyncCallError, Call, CallFailure, OBSERVE_REQUEST_BYTES, Outgoing, RESPONSE_OPTION_BYTES,
    RESPONSE_OPTION_COUNT, ResponseBufferError, TokenProbe, TokenProbeCall, TokenSupport,
    TokenSupportLifetimeError, TokenSupportOutcome,
};
pub use echo::{EchoCheck, EchoDecision, EchoPolicy};
use identity::{AppIds, Source as IdentitySource};
pub use identity::{IdentityError, RandomSource};
pub use request::{IntoPath, MAX_PATH_SEGMENTS, PathError, Request, split_path};
pub use response::{
    AppAssembled, INLINE_PAYLOAD, IntoResponse, LOCATION_MAX, RESPONSE_BODY, Response,
    ResponseError,
};
pub use routing::{
    HandlerFn, Method, MethodRouter, ObserveSource, delete, fetch, get, ipatch, patch, post, put,
};
pub use site::{
    DEFAULT_ROUTES, LINK_FORMAT_PER_ROUTE, LinkFormatScratch, RouteError, Site,
    link_format_capacity,
};

/// Refusal to remove a route. No routes or protocol state are changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteRemovalError {
    /// The supplied path is invalid.
    Path(PathError),
    /// App-owned protocol work must drain before a route slot can be reused.
    Busy,
}

use response::AssembledField;

/// Refusal to install a staged OSCORE context. No key material is retained here.
#[cfg(feature = "oscore")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OscoreInstallError {
    /// The caller did not stage a replacement context.
    MissingCandidate,
    /// No free association slot; existing owners are never evicted.
    Capacity,
    /// Recipient routing or owner/epoch identity would be ambiguous.
    Ambiguous,
    /// Local routing generations cannot be reused. Recreate the drained App.
    GenerationExhausted,
    /// Handle is stale or was not issued by this App.
    UnknownAssociation,
    /// App-owned protocol state has not drained under the current context.
    Busy,
}

#[cfg(feature = "oscore")]
impl core::fmt::Display for OscoreInstallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::UnknownAssociation => "unknown security association",
            Self::Capacity => "association capacity exhausted",
            Self::Ambiguous => "ambiguous association recipient identity",
            Self::GenerationExhausted => "association generations exhausted",
            Self::MissingCandidate => "no OSCORE context was staged",
            Self::Busy => "OSCORE context replacement requires drained protocol state",
        })
    }
}

#[cfg(all(feature = "oscore", feature = "std"))]
impl std::error::Error for OscoreInstallError {}

/// Storage capabilities used by the single [`App`] interface.
///
/// Fixed [`crate::storage::Memory`] and allocator-backed `AllocMemory` (with
/// `alloc`) use the same routing, request builders and protocol reactor.
pub trait AppStorage:
    Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots
{
}
impl<S: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots>
    AppStorage for S
{
}

/// Opaque completion authority for work admitted by [`App::poll_with`].
///
/// Retain only with the originating App. Handles include a fresh random nonce
/// and monotonic generation; a removed/reused row never accepts an old handle.
/// This is local scheduling identity, not application durable idempotency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeferredReply {
    nonce: crate::message::Token,
    generation: u64,
}

type AppIngress<'a> = dyn FnMut(&[u8], Endpoint) -> bool + 'a;

type AppDispatch<'a, K> =
    dyn FnMut(Request<'_, K>, Option<DeferredReply>) -> Response<'static, K> + 'a;

struct DeferredRow<
    K: OwnedToken = crate::message::Token,
    Snap: response::DeferredSnapshotSlot = Option<response::DeferredSnapshot>,
> {
    handle: DeferredReply,
    meta: SendResponse<'static, K>,
    deadline_ms: u64,
    selection: DeferredSelection,
    q_selectors: DeferredQSelectors,
    snapshot: Snap,
    completed: bool,
    observe: Option<DeferredObserve>,
}

impl<K: OwnedToken, Snap: response::DeferredSnapshotSlot> DeferredRow<K, Snap> {
    // A peer may request missing blocks before the caller retries a
    // partially sent response. The snapshot and handle have separate lives.
    fn can_serve_followup(&self) -> bool {
        self.completed || (self.q_selectors.plain_stream && self.snapshot.is_some())
    }

    fn matches_followup(
        &self,
        parsed: &ParsedMessage<'_, K>,
        payload: &[u8],
        meta: &SendResponse<'_, K>,
    ) -> bool {
        let plain = self.q_selectors.plain_stream;
        if plain
            && (meta.q_request.is_none_or(|r| r.snapshot_request.is_none())
                || (parsed.code() != Code::FETCH && !payload.is_empty()))
        {
            return false;
        }
        #[cfg(feature = "oscore")]
        if self.meta.oscore.as_ref().map(|r| r.kid()) != meta.oscore.as_ref().map(|r| r.kid()) {
            return false;
        }
        DeferredSelection::matches_selection(
            self.selection.bytes.get(..usize::from(self.selection.len)),
            if plain {
                &[]
            } else {
                self.meta.token.as_bytes()
            },
            parsed,
            payload,
            if plain && self.meta.request == Code::GET && self.meta.token == meta.token {
                // An owner may update its GET cache validators. A fresh
                // token still has to match the complete retained key.
                |code, n| {
                    n != crate::message::OptionNumber::ETAG
                        && DeferredSelection::plain_q_option(code, n)
                }
            } else if plain {
                DeferredSelection::plain_q_option
            } else {
                DeferredSelection::selects
            },
        )
    }
}

#[derive(Clone, Copy)]
struct DeferredObserve {
    resource: ObserveResource,
    // Sequence and format of this handle's transport-ambiguous attempt.
    attempted: Option<(u32, Option<ContentFormat>)>,
    // Only the latest send that reached the transport grants empty-RST authority.
    failed_mid: Option<(MessageId, u64)>,
}
// Owned wire values only; the representation key retains its separate 512-byte bound.
#[derive(Clone, Copy)]
struct DeferredQSelectors {
    values: [u32; crate::storage::BlockTransfer::MAX_PAYLOADS as usize],
    len: u8,
    // Only a complete selection may identify an ordinary stream across tokens.
    plain_stream: bool,
}
impl DeferredQSelectors {
    fn from_request(request: Option<&QBlock2Request<'_>>) -> Option<Self> {
        let mut result = Self {
            values: [0; crate::storage::BlockTransfer::MAX_PAYLOADS as usize],
            len: 0,
            plain_stream: false,
        };
        for value in request.into_iter().flat_map(QBlock2Request::values) {
            let idx = usize::from(result.len);
            if idx == result.values.len() {
                return None;
            }
            result.values[idx] = value.as_uint();
            result.len += 1;
        }
        Some(result)
    }
    fn iter(&self) -> impl Iterator<Item = BlockValue> + '_ {
        self.values[..usize::from(self.len)]
            .iter()
            .map(|&value| BlockValue::from_uint(value).expect("validated selector"))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DeferredSelection {
    bytes: [u8; client::RESPONSE_OPTION_BYTES],
    len: u16,
}
impl DeferredSelection {
    #[cfg(test)]
    fn from_request(parsed: &ParsedMessage<'_, impl OwnedToken>) -> Result<Self, EncodeError> {
        Self::from_parts(parsed, parsed.payload())
    }
    fn stored(self) -> crate::storage::ObserveSelection {
        crate::storage::ObserveSelection {
            bytes: self.bytes,
            len: self.len,
        }
    }
    fn from_parts(
        parsed: &ParsedMessage<'_, impl OwnedToken>,
        payload: &[u8],
    ) -> Result<Self, EncodeError> {
        Self::encode_selection(
            parsed.code(),
            parsed.token(),
            parsed.options(),
            payload,
            Self::selects,
        )
    }

    fn encode_selection(
        code: Code,
        token: impl OwnedToken,
        incoming: crate::message::Options<'_>,
        payload: &[u8],
        selects: fn(Code, crate::message::OptionNumber) -> bool,
    ) -> Result<Self, EncodeError> {
        let mut options = OptionsBuilder::<{ client::RESPONSE_OPTION_COUNT }>::new();
        for option in incoming.filter(|option| selects(code, option.number())) {
            push_opt(&mut options, option)?;
        }
        let message = Message::new(Type::NonConfirmable, code, MessageId::new(0))
            .with_token(token)
            .with_options(options.as_slice())
            .with_payload(if code == Code::FETCH { payload } else { &[] });
        let mut selection = Self {
            bytes: [0; client::RESPONSE_OPTION_BYTES],
            len: 0,
        };
        selection.len = encode(&message, &mut selection.bytes)? as u16;
        Ok(selection)
    }

    fn selects(code: Code, number: crate::message::OptionNumber) -> bool {
        use crate::message::OptionNumber;
        (!number.is_known() && !number.is_no_cache_key())
            || (code == Code::FETCH && number == OptionNumber::ETAG)
            || matches!(
                number,
                OptionNumber::IF_MATCH
                    | OptionNumber::IF_NONE_MATCH
                    | OptionNumber::URI_PATH
                    | OptionNumber::URI_QUERY
                    | OptionNumber::CONTENT_FORMAT
                    | OptionNumber::ACCEPT
            )
    }

    // A repair selects reply bytes. It has no upload block or Size1.
    // Keep the method and every ordered Request-Tag, even empty tags.
    fn plain_q_option(code: Code, number: crate::message::OptionNumber) -> bool {
        use crate::message::OptionNumber as N;
        number != N::Q_BLOCK2 && (code.is_safe() || !matches!(number, N::Q_BLOCK1 | N::SIZE1))
    }

    // FNV-1a over the same ordered option numbers, lengths and values used
    // for exact matching. Only inequality is conclusive. A collision leaves
    // the owner unresolved and can never authorize a reply.
    fn plain_q_exclusion(
        code: Code,
        options: crate::message::Options<'_>,
        restore_if_none_match: bool,
    ) -> u32 {
        let mut hash = (0x811c_9dc5u32 ^ u32::from(code.as_raw())).wrapping_mul(0x0100_0193);
        for opt in Self::plain_q_selection(code, options, restore_if_none_match) {
            for byte in opt
                .number()
                .get()
                .to_be_bytes()
                .into_iter()
                .chain((opt.value().len() as u64).to_be_bytes())
                .chain(opt.value().iter().copied())
            {
                hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
            }
        }
        hash
    }

    // A busy one-off response cannot serve another request. Only a mismatch
    // rules it out. Equality may refuse work but never selects response bytes.
    fn selection_exclusion(parsed: &ParsedMessage<'_, impl OwnedToken>, payload: &[u8]) -> u32 {
        let mut hash = Self::plain_q_exclusion(parsed.code(), parsed.options(), false);
        if parsed.code() == Code::FETCH {
            for &byte in payload {
                hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
            }
        }
        hash
    }

    // The transfer owns the token. Only FETCH uses its payload as a selector.
    // Stream the ordered options directly, without a second option-count bound.
    fn plain_q_selection(
        code: Code,
        options: crate::message::Options<'_>,
        mut restore_if_none_match: bool,
    ) -> impl Iterator<Item = Opt<'_>> {
        // If another Q-Block1 fragment finishes assembly, its wire options
        // omit the precondition carried only by block zero. Insert that
        // retained option in order without allocating a second option list.
        let mut selected = options
            .filter(move |o| Self::plain_q_option(code, o.number()))
            .peekable();
        core::iter::from_fn(move || {
            if restore_if_none_match
                && selected.peek().is_none_or(|o| {
                    o.number().get() > crate::message::OptionNumber::IF_NONE_MATCH.get()
                })
            {
                restore_if_none_match = false;
                return Some(Opt::if_none_match());
            }
            selected.next()
        })
    }

    fn plain_q_key(
        request: crate::message::MessageSelection<'_>,
        restore_if_none_match: bool,
        out: &mut [u8],
    ) -> Option<u16> {
        let code = request.code;
        let n = crate::message::encode_iter(
            out,
            Type::NonConfirmable,
            code,
            MessageId::new(0),
            crate::message::Token::EMPTY,
            Self::plain_q_selection(code, request.options(), restore_if_none_match),
            if code == Code::FETCH {
                request.payload()
            } else {
                &[]
            },
        )
        .ok()?;
        u16::try_from(n).ok()
    }

    fn plain_q(
        request: crate::message::MessageSelection<'_>,
        restore_if_none_match: bool,
    ) -> Option<Self> {
        let mut bytes = [0; client::RESPONSE_OPTION_BYTES];
        let len = Self::plain_q_key(request, restore_if_none_match, &mut bytes)?;
        Some(Self { bytes, len })
    }

    fn omitted_key(request: crate::message::MessageSelection<'_>) -> Option<u32> {
        Self::plain_q(request, false)
            .is_none()
            .then(|| Self::plain_q_exclusion(request.code, request.options(), false))
    }

    fn for_plain_body(
        request: crate::message::MessageSelection<'_>,
        restore_if_none_match: bool,
        storage: &mut impl BodySlots,
        id: SlotId,
    ) -> Option<Self> {
        if let Some(key) = Self::plain_q(request, restore_if_none_match) {
            return Some(key);
        }
        // A complete datagram is never empty. Zero inline key length means
        // the whole key is length-prefixed in this slot's spare bytes and
        // all inline bytes are available to the bounded response header.
        let (size, spare) = storage
            .tx_body_spare_mut(id)?
            .split_first_chunk_mut::<2>()?;
        let len = Self::plain_q_key(request, restore_if_none_match, spare)?;
        size.copy_from_slice(&len.to_be_bytes());
        Some(Self {
            bytes: [0; client::RESPONSE_OPTION_BYTES],
            len: 0,
        })
    }

    // The transfer already stores the owner, ETag, code, format and Max-Age.
    // Keep only the ordered options that cannot be reconstructed from them.
    fn retain_header(
        &mut self,
        response: &Response<'_, impl OwnedToken>,
        storage: &mut impl BodySlots,
        body: SlotId,
    ) -> Option<u16> {
        let echo = response.echo_option();
        let options = response
            .location_paths()
            .iter()
            .map(|s| Opt::location_path(s))
            .chain(
                response
                    .location_queries()
                    .iter()
                    .map(|s| Opt::location_query(s)),
            )
            .chain(echo.as_ref().map(|value| Opt::echo(value.as_slice())));
        let mut encoded = [0; client::RESPONSE_OPTION_BYTES];
        let mut len = 0;
        let mut previous = 0;
        for option in options {
            let number = option.number().get();
            len = crate::message::write_option(
                &mut encoded,
                len,
                u32::from(number - previous),
                option.value(),
            )
            .ok()?;
            previous = number;
        }
        let bytes = &encoded[..len];
        let tail = &mut self.bytes[usize::from(self.len)..];
        let (inline, extra) = bytes.split_at(tail.len().min(bytes.len()));
        if !extra.is_empty() {
            storage
                .tx_body_spare_mut(body)?
                .get_mut(..extra.len())?
                .copy_from_slice(extra);
        }
        tail[..inline.len()].copy_from_slice(inline);
        Some(bytes.len() as u16)
    }

    #[cfg(test)]
    fn matches_parts(&self, parsed: &ParsedMessage<'_, impl OwnedToken>, payload: &[u8]) -> bool {
        Self::matches_encoded(self.bytes.get(..usize::from(self.len)), parsed, payload)
    }

    fn matches_encoded(
        bytes: Option<&[u8]>,
        parsed: &ParsedMessage<'_, impl OwnedToken>,
        payload: &[u8],
    ) -> bool {
        Self::matches_selection(
            bytes,
            parsed.token().as_bytes(),
            parsed,
            payload,
            Self::selects,
        )
    }

    fn matches_selection(
        bytes: Option<&[u8]>,
        owner: &[u8],
        parsed: &ParsedMessage<'_, impl OwnedToken>,
        payload: &[u8],
        selects: fn(Code, crate::message::OptionNumber) -> bool,
    ) -> bool {
        let Some(bytes) = bytes else {
            return false;
        };
        let Ok(stored) = crate::message::extended::decode(bytes) else {
            return false;
        };
        if stored.ty() != Type::NonConfirmable || stored.message_id() != MessageId::new(0) {
            return false;
        }
        // Admission already bounded and canonically encoded this prefix. Equal
        // method, token bytes, ordered selected options and FETCH payload imply
        // the same encoded length and option count, without rebuilding either
        // bounded scratch array. Incoming MID and type are not identity.
        stored.code() == parsed.code()
            && stored.token() == owner
            && stored.payload()
                == if parsed.code() == Code::FETCH {
                    payload
                } else {
                    &[]
                }
            && stored
                .options()
                .filter(|option| selects(stored.code(), option.number()))
                .eq(parsed
                    .options()
                    .filter(|option| selects(parsed.code(), option.number())))
    }
}

#[derive(Default)]
struct RequestSelection {
    // None has not been attempted; an encoding refusal must not be retried.
    encoded: Option<Result<DeferredSelection, EncodeError>>,
}

impl RequestSelection {
    fn get_or_encode<S: Storage + BodySlots>(
        &mut self,
        engine: &Engine<S>,
        parsed: &ParsedMessage<'_, S::Token>,
        assembled: InboundBody,
    ) -> Option<&DeferredSelection> {
        self.encoded
            .get_or_insert_with(|| {
                DeferredSelection::from_parts(parsed, assembled.payload(engine, parsed.payload()))
            })
            .as_ref()
            .ok()
    }
}

fn deferred_reply_metadata<K: OwnedToken>(
    response: &Response<'_, K>,
    meta: SendResponse<'_, K>,
    now_ms: u64,
) -> Result<client::ReplyHeader, ResponseError> {
    let mut options = OptionsBuilder::<{ client::RESPONSE_OPTION_COUNT }>::new();
    let cf = response.format().map(ContentFormat::encode);
    let age = response.max_age_secs().map(encode_uint);
    let echo = response.echo_option();
    let result = (|| -> Result<(), EncodeError> {
        if let Some(tag) = response.etag_bytes() {
            push_opt(&mut options, Opt::etag(tag))?;
        }
        for location in response.location_paths() {
            push_opt(&mut options, Opt::location_path(location))?;
        }
        if let Some(cf) = cf.as_ref() {
            push_opt(&mut options, Opt::content_format(cf))?;
        }
        if let Some(age) = age.as_ref() {
            push_opt(&mut options, Opt::max_age(age))?;
        }
        for query in response.location_queries() {
            push_opt(&mut options, Opt::location_query(query))?;
        }
        if let Some(echo) = echo.as_ref() {
            push_opt(&mut options, Opt::echo(echo.as_slice()))?;
        }
        Ok(())
    })();
    result.map_err(|_| ResponseError::DeferredMetadataBounds)?;
    let message = Message::new(Type::NonConfirmable, response.code(), meta.mid)
        .with_token(meta.token)
        .with_options(options.as_slice());
    client::ReplyHeader::deferred(&message, meta.dest, now_ms)
        .map_err(|_| ResponseError::DeferredMetadataBounds)
}

struct DeferredTable<
    const DEFERRED: usize,
    K: OwnedToken = crate::message::Token,
    Snap: response::DeferredSnapshotSlot = Option<response::DeferredSnapshot>,
> {
    present: [bool; DEFERRED],
    rows: [Option<DeferredRow<K, Snap>>; DEFERRED],
    generation: u64,
}
impl<const DEFERRED: usize, K: OwnedToken, Snap: response::DeferredSnapshotSlot>
    DeferredTable<DEFERRED, K, Snap>
{
    const fn new() -> Self {
        Self {
            present: [false; DEFERRED],
            rows: [const { None }; DEFERRED],
            generation: 0,
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        DEFERRED == 0 || !self.present.iter().any(|&used| used)
    }
    fn occupied_count(&self) -> usize {
        self.present.iter().filter(|&&used| used).count()
    }
    fn has_request(&self, peer: Endpoint, mid: MessageId) -> bool {
        if self.is_empty() {
            return false;
        }
        for index in 0..DEFERRED {
            if self.present[index]
                && self.rows[index]
                    .as_ref()
                    .is_some_and(|row| row.meta.dest == peer && row.meta.mid == mid)
            {
                return true;
            }
        }
        false
    }
    fn expire<S: AppStorage<Token = K>>(&mut self, engine: &mut Engine<S>, now_ms: u64) {
        if self.is_empty() {
            return;
        }
        for index in 0..DEFERRED {
            if !self.present[index] {
                continue;
            }
            let Some(value) = self.rows[index].as_ref() else {
                continue;
            };
            if !value.completed && now_ms < value.deadline_ms {
                continue;
            }
            let body = value.snapshot.as_ref().map(|snap| snap.0);
            let owns_observe = value
                .observe
                .is_none_or(|observe| observe.attempted.is_none())
                || deferred_observe_owner(engine, value).is_some();
            let body_live = owns_observe
                && body.is_some_and(|body| {
                    engine
                        .with_tx_body_transfer(body, |transfer| {
                            transfer.key().token() == value.meta.token
                                && transfer.key().endpoint() == value.meta.dest
                        })
                        .unwrap_or(false)
                });
            if now_ms >= value.deadline_ms || (value.completed && !body_live) {
                if value.completed
                    && body_live
                    && engine.tx_body_is_pinned(body.expect("live body"))
                {
                    continue;
                }
                if !value.completed && retire_deferred_observe(engine, value).is_err() {
                    continue;
                }
                if body_live {
                    let _ = engine.release_tx_body(body.expect("live body"));
                }
                self.rows[index] = None;
                self.present[index] = false;
            }
        }
    }
    fn blocks_observe(&self, key: ObserveKey<K>) -> bool {
        if self.is_empty() {
            return false;
        }
        for index in 0..DEFERRED {
            if self.present[index]
                && self.rows[index].as_ref().is_some_and(|row| {
                    row.observe.is_some() && ObserveKey::new(row.meta.token, row.meta.dest) == key
                })
            {
                return true;
            }
        }
        false
    }
    fn supersede_observe<S: AppStorage<Token = K>>(
        &mut self,
        engine: &mut Engine<S>,
        key: ObserveKey<K>,
    ) -> Result<(), crate::storage::SlotError> {
        if self.is_empty() {
            return Ok(());
        }
        for index in 0..DEFERRED {
            if self.present[index]
                && let Some(value) = self.rows[index].as_ref()
                && value.observe.is_some()
                && ObserveKey::new(value.meta.token, value.meta.dest) == key
            {
                retire_deferred_observe(engine, value)?;
                self.rows[index] = None;
                self.present[index] = false;
            }
        }
        Ok(())
    }
    fn reject_observe_attempt<S: AppStorage<Token = K>>(
        &mut self,
        engine: &mut Engine<S>,
        mid: MessageId,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Result<(), SlotError> {
        if self.is_empty() {
            return Ok(());
        }
        for index in 0..DEFERRED {
            if self.present[index]
                && let Some(value) = self.rows[index].as_ref()
                && value.meta.dest == endpoint
                && value.observe.is_some_and(|observe| {
                    observe
                        .failed_mid
                        .is_some_and(|(sent, expires)| sent == mid && now_ms < expires)
                })
                && deferred_observe_owner(engine, value).is_some()
            {
                retire_deferred_observe(engine, value)?;
                self.rows[index] = None;
                self.present[index] = false;
            }
        }
        Ok(())
    }
    fn candidate<T: crate::storage::DatagramTransport>(
        &mut self,
        ids: &mut AppIds,
        io: &mut T,
    ) -> Result<Option<(usize, DeferredReply)>, IdentityError> {
        let Some(index) = self.present.iter().position(|&used| !used) else {
            return Ok(None);
        };
        let Some(generation) = self.generation.checked_add(1) else {
            return Ok(None);
        };
        let nonce = ids.nonce(&mut |bytes| io.fill_random(bytes))?;
        self.generation = generation;
        Ok(Some((index, DeferredReply { nonce, generation })))
    }
    fn insert(
        &mut self,
        candidate: (usize, DeferredReply),
        meta: SendResponse<'static, K>,
        deadline_ms: u64,
        selection: DeferredSelection,
        q_selectors: DeferredQSelectors,
        observe: Option<DeferredObserve>,
    ) {
        let (index, handle) = candidate;
        self.present[index] = true;
        self.rows[index] = Some(DeferredRow {
            handle,
            meta,
            deadline_ms,
            selection,
            q_selectors,
            snapshot: Snap::EMPTY,
            completed: false,
            observe,
        });
    }
}

// Deferred authority is matched to its attempted relation, not a reused slot.
// Raw Engine replacement remains the advanced caller's ownership boundary.
fn deferred_observe_owner<S: AppStorage, Snap: response::DeferredSnapshotSlot>(
    engine: &Engine<S>,
    row: &DeferredRow<S::Token, Snap>,
) -> Option<ObserveInterest<S::Token>> {
    let observe = row.observe?;
    let (seq, format) = observe.attempted?;
    let interest = engine
        .lookup_observe(ObserveKey::new(row.meta.token, row.meta.dest))
        .and_then(|id| engine.observe_interest(id))?;
    if interest.resource() != observe.resource
        || interest.seq() != seq
        || interest.content_format() != format
    {
        return None;
    }
    #[cfg(feature = "oscore")]
    if oscore::request_from_interest(interest) != row.meta.oscore {
        return None;
    }
    Some(interest)
}
fn retire_deferred_observe<S: AppStorage, Snap: response::DeferredSnapshotSlot>(
    engine: &mut Engine<S>,
    row: &DeferredRow<S::Token, Snap>,
) -> Result<(), crate::storage::SlotError> {
    let Some(interest) = deferred_observe_owner(engine, row) else {
        // A prepared large response can fail before a relation is installed,
        // including the ordinary-response fallback when the Observe table is full.
        // This handle still owns its staged body, independently of any live observer.
        if row
            .observe
            .is_some_and(|observe| observe.attempted.is_none())
            && let Some(response::DeferredSnapshot(body, _)) = row.snapshot.get()
        {
            engine.release_tx_body(body)?;
        }
        return Ok(());
    };
    if let Some(body) =
        response_body_for(engine, BlockKey::new(interest.token(), interest.endpoint()))
        && engine.tx_body_is_pinned(body)
    {
        return Err(crate::storage::SlotError::Pinned);
    }
    if let Some(mid) = interest.notify_hold().and_then(|hold| hold.con_mid())
        && let Some(tx) = engine.lookup_owned_con(mid, interest.endpoint())
    {
        engine.release_tx(tx)?;
    }
    engine.take_observe(interest.key());
    release_observe_response_body(engine, interest);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(complete_deferred_observe_io_async, bound(crate::app::async_server::ProtocolIo), calls(complete_deferred_q_observe => complete_deferred_q_observe_async, completion_time => async_server::completion_time_async, send_may_have_reached_peer => async_server::send_may_have_reached_peer_async, finish_send => finish_send_async))]
fn complete_deferred_observe<
    S: AppStorage,
    T: DatagramIo,
    Snap: response::DeferredSnapshotSlot,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    now_ms: u64,
    row: &mut DeferredRow<S::Token, Snap>,
    response: &Response<'_, S::Token>,
) -> Result<(), Error<T::Error>> {
    if row.meta.no_response.suppresses(response.code()) {
        retire_deferred_observe(engine, row)?;
        row.completed = true;
        return Ok(());
    }
    let observe = row.observe.expect("Observe completion");
    let attempted_format = if observe.attempted.is_some() {
        let owner = deferred_observe_owner(engine, row).ok_or(Error::DeferredUnknown)?;
        if response.code().is_success()
            && !owner.content_format_matches(response.code(), response.format())
        {
            return Err(Error::Response(ResponseError::DeferredObserveFormat));
        }
        (!owner.format_unbound()).then_some(owner.content_format())
    } else {
        None
    };
    if row.meta.q_block2.is_some() && response.code().is_success() && response.code() != Code::VALID
    {
        return complete_deferred_q_observe(engine, io, ids, oscore, now_ms, row, response);
    }
    if observe_endpoint_held(engine, row.meta.dest, now_ms) {
        return Err(Error::Saturated);
    }
    let key = ObserveKey::new(row.meta.token, row.meta.dest);
    let previous_id = engine.lookup_observe(key);
    let previous = previous_id.and_then(|id| engine.observe_interest(id));
    let body = response_body_for(engine, BlockKey::new(row.meta.token, row.meta.dest));
    if body.is_some_and(|id| engine.tx_body_is_pinned(id)) {
        return Err(Error::Slot(crate::storage::SlotError::Pinned));
    }
    let room = previous_id.is_some()
        || (0..engine.capacities().observe_entries)
            .any(|index| engine.observe_interest(SlotId::from_index(index)).is_none());
    let register = response.code().is_success() && room;
    let sequence = previous
        .filter(|old| old.resource() == observe.resource)
        .map_or(0, |old| old.seq().wrapping_add(1) & 0x00ff_ffff);
    let response = if register {
        response.without_observe().observe(sequence)
    } else {
        response.without_observe()
    };
    let mid = ids.next_for(engine, io, now_ms)?;
    let ty = if row.meta.ty == Type::Confirmable {
        Type::Confirmable
    } else {
        Type::NonConfirmable
    };
    let tx = prepare_deferred_observe::<S, T, Snap, REQUESTS>(
        engine, oscore, row, &response, ty, mid, now_ms,
    )?;
    let mut installed = None;
    if register {
        let mut interest = ObserveInterest::new(row.meta.token, row.meta.dest)
            .with_resource(observe.resource)
            .with_seq(sequence)
            .with_block2_max_szx(row.meta.block2.or(row.meta.q_block2).map(|b| b.szx()))
            .with_q_block2(row.meta.q_block2.is_some())
            .with_no_response(row.meta.no_response)
            .with_selection(Some(row.selection.stored()));
        interest = initial_observe_format(interest, &response, attempted_format);
        #[cfg(feature = "oscore")]
        {
            interest = interest.with_oscore(row.meta.oscore);
        }
        if previous.is_some_and(|old| old.is_pending()) {
            interest.mark_due();
        }
        let result = match previous_id {
            Some(id) => engine
                .storage_mut()
                .set_observe_interest(id, interest)
                .map(|()| id),
            None => engine
                .insert_observe(interest)
                .ok_or(crate::storage::SlotError::NotOccupied),
        };
        let id = match result {
            Ok(id) => id,
            Err(error) => {
                let _ = engine.release_tx(tx);
                return Err(error.into());
            }
        };
        row.observe.as_mut().expect("Observe completion").attempted =
            Some((sequence, interest.content_format()));
        installed = Some((id, interest));
        if engine
            .record_observe_notify(key, now_ms, mid, ty == Type::Confirmable)
            .is_none()
        {
            let _ = engine.release_tx(tx);
            return Err(Error::Saturated);
        }
    }
    if let Some(body) = body.filter(|body| row.snapshot.as_ref().is_none_or(|snap| snap.0 != *body))
        && let Err(error) = engine.release_tx_body(body)
    {
        if let Some((id, interest)) = installed {
            let _ = engine.storage_mut().set_observe_interest(id, interest);
        }
        let _ = engine.release_tx(tx);
        return Err(error.into());
    }
    let pending = (ty == Type::Confirmable).then_some((now_ms, mid, ids.jitter()));
    if let Err(error) = finish_send(engine, io, tx, row.meta.dest, pending) {
        // Bytes may have reached the peer. Keep this sequence/format owner and
        // handle, but do not retain a hold for a TX that finish_send released.
        if let Some((id, interest)) = installed {
            let _ = engine.storage_mut().set_observe_interest(id, interest);
            if send_may_have_reached_peer(io, &error) {
                row.observe.as_mut().expect("Observe completion").failed_mid = Some((
                    mid,
                    now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
                ));
            }
        }
        return Err(error);
    }
    let now_ms = completion_time(io, now_ms);
    if register {
        if let Some((id, mut interest)) = installed {
            interest.record_notify(now_ms, mid, ty == Type::Confirmable);
            engine
                .storage_mut()
                .set_observe_interest(id, interest)
                .map_err(|_| Error::CommitAfterSend)?;
        }
        row.observe.as_mut().expect("registered Observe").failed_mid = None;
        if ty == Type::NonConfirmable {
            let _ = engine.refresh_observe_max_age(
                key,
                now_ms,
                response.max_age_secs().unwrap_or(DEFAULT_MAX_AGE_SECS),
                None,
            );
        }
    } else if let Some(previous) = previous {
        engine.take_observe(previous.key());
    }
    if !register {
        row.observe = None;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(complete_deferred_q_observe_async, bound(crate::app::async_server::ProtocolIo), calls(send_may_have_reached_peer => async_server::send_may_have_reached_peer_async, issue_deferred_q => issue_deferred_q_async, issue_q_window => issue_q_window_async, completion_time => async_server::completion_time_async))]
fn complete_deferred_q_observe<
    S: AppStorage,
    T: DatagramIo,
    Snap: response::DeferredSnapshotSlot,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    now_ms: u64,
    row: &mut DeferredRow<S::Token, Snap>,
    response: &Response<'_, S::Token>,
) -> Result<(), Error<T::Error>> {
    let observed = row.observe.expect("Observe completion");
    if observed.attempted.is_some() && deferred_observe_owner(engine, row).is_none() {
        return Err(Error::DeferredUnknown);
    }
    let key = ObserveKey::new(row.meta.token, row.meta.dest);
    let previous = engine.lookup_observe(key);
    let previous_body = response_body_for(engine, BlockKey::new(row.meta.token, row.meta.dest));
    if previous_body.is_some_and(|id| engine.tx_body_is_pinned(id)) {
        return Err(Error::Slot(crate::storage::SlotError::Pinned));
    }
    if observe_endpoint_held(engine, row.meta.dest, now_ms) {
        return Err(Error::Saturated);
    }
    let room = previous.is_some()
        || (0..engine.capacities().observe_entries)
            .any(|index| engine.observe_interest(SlotId::from_index(index)).is_none());
    if !room {
        return Err(Error::Saturated);
    }
    let sequence = observed.attempted.map_or_else(
        || {
            previous
                .and_then(|id| engine.observe_interest(id))
                .filter(|old| old.resource() == observed.resource)
                .map_or(0, |old| old.seq().wrapping_add(1) & 0x00ff_ffff)
        },
        |(sequence, _)| sequence,
    );
    let response = response.without_observe().observe(sequence);
    let mid = ids.next_for(engine, io, now_ms)?;
    // Stage and size-check before committing the relation. The actual sender
    // encodes again so each protected datagram consumes its own fresh nonce.
    let tx = prepare_deferred_observe::<S, T, Snap, REQUESTS>(
        engine,
        oscore,
        row,
        &response,
        Type::NonConfirmable,
        mid,
        now_ms,
    )?;
    engine.release_tx(tx)?;
    let body = row.snapshot.get().expect("Q snapshot staged").0;
    if let Some(old) = previous_body.filter(|old| *old != body) {
        engine.release_tx_body(old)?;
    }
    #[allow(unused_mut)]
    let mut interest = ObserveInterest::new(row.meta.token, row.meta.dest)
        .with_resource(observed.resource)
        .with_seq(sequence)
        .with_content_format(response.format())
        .with_block2_max_szx(row.meta.q_block2.map(|q| q.szx()))
        .with_q_block2(true)
        .with_no_response(row.meta.no_response)
        .with_selection(Some(row.selection.stored()));
    interest = initial_observe_format(interest, &response, None);
    #[cfg(feature = "oscore")]
    {
        interest = interest.with_oscore(row.meta.oscore);
    }
    match previous {
        Some(id) => engine.storage_mut().set_observe_interest(id, interest)?,
        None => {
            engine.insert_observe(interest).ok_or(Error::Saturated)?;
        }
    }
    row.observe.as_mut().expect("Observe completion").attempted =
        Some((sequence, interest.content_format()));
    let q = row.meta.q_block2.expect("Q completion");
    let szx = engine.tx_body_transfer(body).expect("Q snapshot").szx();
    let meta = SendResponse {
        ty: Type::NonConfirmable,
        mid,
        q_block2: Some(BlockValue::new(q.num(), q.more(), szx).expect("negotiated Q SZX")),
        ..row.meta
    };
    let result = if row.meta.q_block2.is_some_and(|q| !q.more() || q.num() != 0)
        || row.q_selectors.iter().nth(1).is_some()
    {
        issue_deferred_q(
            engine,
            io,
            ids,
            now_ms,
            meta,
            &response,
            Type::NonConfirmable,
            body,
            DeferredQIssue::Planned(
                plan_deferred_q(row.q_selectors.iter(), response.payload().len())
                    .map_err(Error::Block)?,
            ),
            oscore,
            &mut None,
        )
    } else {
        issue_q_window(
            engine,
            io,
            ids,
            now_ms,
            &meta,
            &response,
            Type::NonConfirmable,
            body,
            oscore,
            &mut None,
            None,
        )
    };
    let now_ms = completion_time(io, now_ms);
    // Keep a failed completion handle and immutable body retryable. The
    // installed relation owns the snapshot after successful completion.
    if result.is_ok() {
        record_q_observe_sent(engine, BlockKey::new(key.token(), key.endpoint()), now_ms);
        let _ = engine.refresh_observe_max_age(
            key,
            now_ms,
            response.max_age_secs().unwrap_or(DEFAULT_MAX_AGE_SECS),
            None,
        );
        row.snapshot.set(None);
    } else if let Err(error) = &result
        && send_may_have_reached_peer(io, error)
    {
        let sent = engine
            .tx_body_transfer(body)
            .and_then(|transfer| transfer.q_observe_last_mid())
            .unwrap_or(mid);
        row.observe.as_mut().expect("Q completion owner").failed_mid = Some((
            sent,
            now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
        ));
    }
    result
}

// Stage bytes and all bounded snapshot ownership before installing a relation or sending.
#[allow(clippy::too_many_arguments)]
fn prepare_deferred_observe<
    S: AppStorage,
    T: crate::storage::DatagramTransport,
    Snap: response::DeferredSnapshotSlot,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    row: &mut DeferredRow<S::Token, Snap>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    now_ms: u64,
) -> Result<SlotId, Error<T::Error>> {
    let metadata = deferred_reply_metadata(response, row.meta, now_ms).map_err(Error::Response)?;
    if let Some(q) = row
        .meta
        .q_block2
        .filter(|_| response.observe_seq().is_some() && response.code() != Code::VALID)
    {
        let existing = row.snapshot.as_ref().map(|snap| snap.0);
        let body = if let Some(response::DeferredSnapshot(body, retained)) = row.snapshot.as_ref() {
            if !retained.same_header(&metadata)
                || !retained_body_matches(engine, *body, response.payload())
            {
                return Err(Error::Block(BlockTransferError::IdentityMismatch));
            }
            *body
        } else {
            let key = response_block_key(row.meta.token, row.meta.dest, response)?;
            response
                .etag_bytes()
                .ok_or(Error::Block(BlockTransferError::MissingIdentity))?;
            start_response_q_block2(engine, key, response, q.szx()).map_err(Error::Block)?
        };
        let mut transfer = engine.tx_body_transfer(body).expect("Q body staged");
        transfer.remember_notification(response.code(), response.format(), response.max_age_secs());
        transfer.remember_q_observe(
            response.observe_seq().expect("Q observation"),
            row.deadline_ms,
        );
        transfer.retain_observe_selection(Some(row.selection.stored()));
        #[cfg(feature = "oscore")]
        {
            transfer.oscore_request = row.meta.oscore.map(|request| (row.meta.token, request));
        }
        engine.storage_mut().set_tx_body_transfer(body, transfer)?;
        let probe_meta = SendResponse {
            q_block2: row
                .q_selectors
                .iter()
                .find(|q| q.num() != 0)
                .or(row.meta.q_block2),
            ..row.meta
        };
        let encoded = encode_q_observe_first::<S, T, REQUESTS>(
            engine, probe_meta, response, ty, mid, body, oscore,
        );
        if encoded.is_ok() {
            row.snapshot
                .set(Some(response::DeferredSnapshot(body, metadata)));
        } else if existing.is_none() {
            let _ = engine.release_tx_body(body);
        }
        return encoded;
    }
    if let Some(response::DeferredSnapshot(body, retained)) = row.snapshot.as_ref() {
        if !retained.same_header(&metadata)
            || !retained_body_matches(engine, *body, response.payload())
        {
            return Err(Error::Block(BlockTransferError::IdentityMismatch));
        }
    } else {
        let tx = admission::ordinary_tx(engine).ok_or(Error::Saturated)?;
        let preference = row
            .meta
            .block2
            .filter(|_| response.code().is_success() && response.code() != Code::VALID);
        let too_large =
            preference.is_some_and(|b| response.payload().len() > usize::from(b.size()));
        let encoded = if too_large {
            Err(Error::Message(SlotMessageError::Encode(
                EncodeError::BufferTooSmall,
            )))
        } else {
            encode_response(
                engine,
                row.meta.dest,
                tx,
                ty,
                mid,
                row.meta.token,
                response,
                response.payload(),
                preference.map(|value| BlockOpt {
                    value,
                    q_block: false,
                    size2: Some(response.payload().len()),
                }),
                None,
                oscore,
                row.meta.oscore,
            )
        };
        match encoded {
            Ok(()) => return Ok(tx),
            Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall)))
                if response.code().is_success() && response.code() != Code::VALID =>
            {
                let _ = engine.release_tx(tx);
            }
            Err(error) => {
                let _ = engine.release_tx(tx);
                return Err(error);
            }
        }
    }
    let existing = row.snapshot.as_ref().map(|snap| snap.0);
    let body = match existing {
        Some(body) => body,
        None => {
            response
                .etag_bytes()
                .ok_or(Error::Block(BlockTransferError::MissingIdentity))?;
            let key = response_block_key(row.meta.token, row.meta.dest, response)?;
            start_response_block2(engine, key, response, 6).map_err(Error::Block)?
        }
    };
    let outcome = (|| {
        for szx in (0..=row.meta.block2.map_or(6, |b| b.szx())).rev() {
            let block = BlockValue::new(0, false, szx).expect("bounded SZX");
            let issued = engine.requested_block2(body, block).map_err(Error::Block)?;
            match encode_issued::<S, T, REQUESTS>(
                engine, &row.meta, response, ty, mid, issued, false, oscore,
            ) {
                Ok(tx) => return Ok(tx),
                Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall)))
                    if szx > 0 => {}
                Err(error) => return Err(error),
            }
        }
        unreachable!("finite SZX search returns at zero")
    })();
    if outcome.is_ok() {
        let retained = row.snapshot.get().map_or(metadata, |snap| snap.1);
        row.snapshot
            .set(Some(response::DeferredSnapshot(body, retained)));
    } else if existing.is_none() {
        let _ = engine.release_tx_body(body);
    }
    outcome
}

/// Engine storage selected by [`AppBuilder::block_wise`].
pub type AppStore<P, const BLOCK_WISE: bool> = <P as MemoryLayout<BLOCK_WISE>>::Store;

/// CoAP app: profile memory + transport + a bounded [`Site`].
///
/// Handlers see a borrowed [`Request`] and return an owned [`Response`].
/// Outbound work is [`Self::get`] / [`Self::put`] → [`Outgoing::send`] →
/// [`Self::take_response`]. Non-Block [`Response::payload`] copies at most
/// [`INLINE_PAYLOAD`] (128) bytes; [`Response::payload_truncated`] is
/// `true` when the datagram was longer. Assembled Block2 / Q-Block2 is
/// [`Response::body`]. The reactor owns per-slot state machines
/// inside [`Self::poll`]. `N` is the maximum number of routes (default 8);
/// raise it with [`AppBuilder::routes`]. `BLOCK_WISE` is
/// [`AppBuilder::block_wise`]: `false` stores only [`crate::storage::Memory<P>`] (no body
/// pool arrays and no client Block2 assembled hold). You do not need
/// [`crate::storage::Access`] on this path — [`Self::engine_mut`] is the
/// advanced escape hatch.
pub struct App<
    P: MemoryProfile = crate::profiles::Default,
    T = (),
    const N: usize = DEFAULT_ROUTES,
    const BLOCK_WISE: bool = false,
    S: AppStorage<Token = P::Token> = AppStore<P, BLOCK_WISE>,
    const DEFERRED: usize = 0,
    const CALLS: usize = { DEFAULT_CLIENT_CALLS },
    const REQUESTS: usize = 4,
    const ASSOCIATIONS: usize = 1,
> where
    P: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    engine: Engine<S>,
    io: T,
    site: Site<N, S::Token>,
    ids: AppIds,
    inbox: client::ClientInbox<CALLS, S::Token>,
    lives: client::ClientLives<CALLS, S::Token>,
    echo_policy: Option<EchoPolicy>,
    full_responses: bool,
    deferred_lifetime_ms: u64,
    /// Last POST/PATCH/FETCH whose Dedup insert failed. A CON retransmit
    /// of that Message ID + peer is ACKed without a handler re-run until
    /// `due_ms` (fail-closed).
    dedup_closed: Option<DedupClosed>,
    /// Caller-owned OSCORE context (`()` without the `oscore` feature).
    oscore: oscore::Store<REQUESTS, ASSOCIATIONS, S::Token>,
    oscore_checkpoint: oscore::CheckpointState,
    /// Reusable dispatch scratch; shares collected-body storage when blockwise.
    assembled: AssembledField<P, BLOCK_WISE, S>,
    deferred: DeferredTable<DEFERRED, S::Token, <P as AppAssembled<BLOCK_WISE>>::DeferredSnap>,
}

/// Builder: [`App::profile`] → [`block_wise`](Self::block_wise) →
/// [`route`](Self::route) → [`bind`](Self::bind).
///
/// [`Self::block_wise`] is required before bind (typestate).
/// `.block_wise::<true>()` enables body pools for Block / Q-Block and the
/// client assembled-body hold; `.block_wise::<false>()` keeps datagram
/// slots only and does not reserve body-pool or assembled-hold RAM on
/// [`App`].
pub struct AppBuilder<
    P: MemoryProfile,
    Block = Missing,
    const N: usize = DEFAULT_ROUTES,
    const BLOCK_WISE: bool = false,
    const DEFERRED: usize = 0,
    const CALLS: usize = { DEFAULT_CLIENT_CALLS },
    const REQUESTS: usize = 4,
    const ASSOCIATIONS: usize = 1,
> {
    site: Site<N, P::Token>,
    echo_policy: Option<EchoPolicy>,
    full_responses: bool,
    deferred_lifetime_ms: u64,
    identity: Option<IdentitySource>,
    token_length: Option<usize>,
    oscore: oscore::Store<REQUESTS, ASSOCIATIONS, P::Token>,
    oscore_checkpoint: oscore::CheckpointState,
    allow_unprotected: bool,
    _p: PhantomData<P>,
    _b: PhantomData<Block>,
}

impl<
    P: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
    T,
    const N: usize,
    const BLOCK_WISE: bool,
    S: AppStorage<Token = P::Token>,
    const DEFERRED: usize,
    const CALLS: usize,
    const REQUESTS: usize,
    const ASSOCIATIONS: usize,
> App<P, T, N, BLOCK_WISE, S, DEFERRED, CALLS, REQUESTS, ASSOCIATIONS>
{
    /// Selected OSCORE request-binding capacity, independent of Calls.
    /// The table is absent when the `oscore` feature is disabled.
    pub const fn security_request_capacity(&self) -> usize {
        REQUESTS
    }

    /// Number of context slots selected independently of shared packet pools.
    pub const fn association_capacity(&self) -> usize {
        ASSOCIATIONS
    }

    /// Installed identity at a bounded slot, including a revoked row awaiting unpinning.
    #[cfg(feature = "oscore")]
    pub fn association_at(&self, index: usize) -> Option<Association> {
        self.oscore.rows.get(index)?.as_ref()?.association
    }

    /// Whether an installed handle still permits traffic and effects.
    #[cfg(feature = "oscore")]
    pub fn association_is_active(&self, association: Association) -> bool {
        self.oscore
            .rows
            .iter()
            .flatten()
            .any(|row| !row.revoked && row.association == Some(association))
    }

    /// Borrow exact association state for durable sequence/replay management.
    #[cfg(feature = "oscore")]
    pub fn association_context(
        &self,
        association: Association,
    ) -> Option<&crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>> {
        self.oscore
            .rows
            .iter()
            .flatten()
            .find(|row| row.association == Some(association))
            .map(|row| &row.context)
    }

    /// Advance durable sender reservations or restore state before traffic begins.
    /// As with `oscore_mut`, replacing keys while protocol work is live is forbidden.
    #[cfg(feature = "oscore")]
    pub fn association_context_mut(
        &mut self,
        association: Association,
    ) -> Option<&mut crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>> {
        self.oscore_checkpoint.invalidate();
        self.oscore
            .rows
            .iter_mut()
            .flatten()
            .find(|row| !row.revoked && row.association == Some(association))
            .map(|row| &mut row.context)
    }

    /// Inline OSCORE field bytes, including keys, replay state, request bindings
    /// association identity, slot state and alignment. Zero without `oscore`. Excludes temporary stack and caller
    /// persistence/runtime storage; allocated packet pools do not move this field.
    pub const fn security_metadata_bytes(&self) -> usize {
        core::mem::size_of::<oscore::Store<REQUESTS, ASSOCIATIONS, S::Token>>()
    }

    /// Number of live client Calls/completions selected at build time.
    pub const fn client_capacity(&self) -> usize {
        CALLS
    }

    /// Inline client-table bytes, including retained response metadata.
    ///
    /// Excludes packet/body pools, security state, other App fields and
    /// temporary stack space. Allocator-backed packet storage does not move
    /// these tables to the heap.
    pub const fn client_metadata_bytes(&self) -> usize {
        core::mem::size_of::<client::ClientInbox<CALLS, S::Token>>()
            + core::mem::size_of::<client::ClientLives<CALLS, S::Token>>()
    }

    /// Bind `methods` on Uri-Path `path`.
    ///
    /// `path` is [`IntoPath`]: `&["sensors", "temp"]` or `"sensors/temp"`.
    /// Panics on invalid paths or a new path at capacity; use [`Self::try_route`]
    /// for recoverable refusal.
    pub fn route(&mut self, path: impl IntoPath, methods: MethodRouter<S::Token>) -> &mut Self {
        self.site.route(path, methods);
        self
    }

    /// Bind `methods` on a `'static` URI-Path (`"/leds/0"`).
    pub fn route_path(&mut self, path: &'static str, methods: MethodRouter<S::Token>) -> &mut Self {
        self.site.route_path(path, methods);
        self
    }

    /// Checked route registration; refusal preserves all existing routes.
    ///
    /// See [`Site::try_route`] for path and capacity rules. Replacement has the
    /// same semantics as [`Self::route`]; it does not cancel live observations.
    pub fn try_route(
        &mut self,
        path: impl IntoPath,
        methods: MethodRouter<S::Token>,
    ) -> Result<&mut Self, RouteError> {
        self.site.try_route(path, methods)?;
        Ok(self)
    }

    /// Checked registration of a static slash-separated path.
    pub fn try_route_path(
        &mut self,
        path: &'static str,
        methods: MethodRouter<S::Token>,
    ) -> Result<&mut Self, RouteError> {
        self.try_route(path, methods)
    }

    /// Remove a route only after all App-owned protocol work has drained.
    ///
    /// Returns `false` for an unknown path, even while busy. Invalid paths and
    /// busy refusal preserve routes, keys, checkpoints and protocol state and
    /// perform no I/O. Remaining route identities stay stable; freed capacity
    /// can be reused with [`Self::try_route`].
    ///
    /// Drain or cancel Calls, deferred work, Observe interests, packet/body
    /// slots, exchanges and cached/duplicate history first. This conservative
    /// check covers the whole App, including work for other paths. Collected
    /// response backing alone does not keep the App busy.
    ///
    /// This is local handler configuration, not policy revocation. External
    /// adapter queues, caller-held advanced resource identities and current
    /// policy are caller-owned; discard old identities before slot reuse.
    pub fn remove_route(&mut self, path: impl IntoPath) -> Result<bool, RouteRemovalError> {
        let path = request::path_from_into(path).map_err(RouteRemovalError::Path)?;
        let Some(index) = self.site.route_index(path.segments()) else {
            return Ok(false);
        };
        if self.has_protocol_state() {
            return Err(RouteRemovalError::Busy);
        }
        self.site.remove_at(index);
        Ok(true)
    }

    fn has_protocol_state(&mut self) -> bool {
        if self.inbox.has_protocol_state()
            || self.lives.has_protocol_state()
            || !self.deferred.is_empty()
            || self.dedup_closed.is_some()
            || oscore::has_live_requests(&self.oscore)
        {
            return true;
        }
        let storage = self.engine.storage_mut();
        !storage.rx_datagram().is_empty()
            || !storage.tx_datagram().is_empty()
            || !storage.dedup().is_empty()
            || !storage.observe().is_empty()
            || storage.rx_body().is_some_and(|pool| !pool.is_empty())
            || storage.tx_body().is_some_and(|pool| !pool.is_empty())
            || (0..storage.capacities().tx_datagram_slots)
                .any(|index| storage.exchange_entry(SlotId::from_index(index)).is_some())
    }

    /// Serve `/.well-known/core` from registered paths.
    ///
    /// See [`AppBuilder::well_known_core`].
    pub const fn well_known_core(&mut self) -> &mut Self {
        self.site.well_known_core();
        self
    }

    /// Install an explicit server Echo issuer/verifier. See [`EchoPolicy`].
    pub const fn echo_policy(&mut self, policy: EchoPolicy) -> &mut Self {
        self.echo_policy = Some(policy);
        self
    }

    /// Advanced mutable access to the site table.
    ///
    /// Direct Site mutation bypasses App lifecycle checks. Prefer
    /// [`Self::remove_route`] for removal and discard caller-held identities
    /// of removed routes before any slot reuse.
    pub fn site(&mut self) -> &mut Site<N, S::Token> {
        &mut self.site
    }

    /// Borrow the Engine (advanced path).
    ///
    /// The happy path is [`Self::poll`]. Use this when you need explicit
    /// slots or [`crate::storage::Access`].
    #[must_use]
    pub const fn engine(&self) -> &Engine<S> {
        &self.engine
    }

    /// Earliest armed protocol timeout in the caller's monotonic millisecond clock.
    ///
    /// Covers CON retransmissions, Call deadlines/lifetimes, overload cooldowns,
    /// Q-Block pacing/recovery, Observe lifetimes, deferred work and dedup expiry.
    /// Zero requests an immediate poll to arm a Q-Block receive wait. Past values
    /// remain past until polling processes them; this query never consumes work,
    /// advances a cursor, reads a clock, performs I/O or allocates memory.
    ///
    /// This is the timer input to an event loop, not a complete readiness test.
    /// Also poll for socket ingress, queued datagrams, signalled notifications,
    /// checkpoint retries and application state changes. `None` means no timed
    /// work, not that these other sources are idle. Pinned resources or failing
    /// I/O/checkpoints can prevent progress: wait for their owner or retry policy
    /// rather than busy-looping on an expired timeout. Recompute after mutations.
    ///
    /// Scans configured TX, Observe, RX-body, dedup, Call and deferred capacities.
    /// Each Call may additionally scan exchange and Observe tables. Uses constant
    /// scratch space and no additional stored timer metadata on either backend.
    #[must_use]
    pub fn next_timeout(&self) -> Option<u64> {
        self.next_timeout_after(None)
    }

    // Exclude work already being handled, while retaining every later candidate
    // rather than filtering only the final minimum (which can hide another Call).
    pub(crate) fn next_timeout_after(&self, after: Option<u64>) -> Option<u64> {
        let mut next = self
            .lives
            .next_timeout_after(&self.engine, &self.inbox, after);
        let mut consider = |due: u64| {
            if after.is_none_or(|after| due > after) {
                next = Some(next.map_or(due, |old| old.min(due)));
            }
        };
        let capacities = self.engine.capacities();
        if self.engine.has_pending_cons() {
            for index in 0..capacities.tx_datagram_slots {
                if let Some(due) = self
                    .engine
                    .pending_con(SlotId::from_index(index))
                    .and_then(|pending| pending.rto().next_timeout_ms())
                {
                    consider(due);
                }
            }
        }
        if self.engine.observe_occupied_hint() != Some(0) {
            let mut remaining = self.engine.observe_occupied_hint().unwrap_or(usize::MAX);
            for index in 0..capacities.observe_entries {
                let Some((hold, life)) = self
                    .engine
                    .with_observe_interest(SlotId::from_index(index), |row| {
                        (row.notify_hold(), row.lifetime())
                    })
                else {
                    continue;
                };
                if after.is_some()
                    && let Some(crate::storage::ObserveNotifyHold::Non { until_ms, .. }) = hold
                {
                    consider(until_ms);
                }
                if let Some(lifetime) = life {
                    consider(lifetime.due_ms());
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        if self.engine.rx_body_occupied_hint() != Some(0) {
            let mut remaining = self.engine.rx_body_occupied_hint().unwrap_or(usize::MAX);
            for index in 0..capacities.rx_body_slots.unwrap_or(0) {
                if let Some(q_due) =
                    self.engine
                        .with_rx_body_transfer(SlotId::from_index(index), |transfer| {
                            transfer.q_holes().map(|_| {
                                transfer
                                    .q_receive()
                                    .map_or(0, |wait| wait.next_timeout_ms())
                            })
                        })
                {
                    if let Some(due) = q_due {
                        consider(due);
                    }
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        if self.engine.tx_body_occupied_hint() != Some(0) {
            let mut remaining = self.engine.tx_body_occupied_hint().unwrap_or(usize::MAX);
            for index in 0..capacities.tx_body_slots.unwrap_or(0) {
                if let Some((deadline, repair)) = self
                    .engine
                    .with_tx_body_transfer(SlotId::from_index(index), |t| {
                        (t.terminal_deadline(), q_repair::due(t))
                    })
                {
                    if let Some(repair) = repair {
                        consider(repair);
                    }
                    if let Some(deadline) = deadline {
                        consider(deadline);
                    }
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        if self.engine.dedup_occupied_hint() != Some(0) {
            let mut remaining = self.engine.dedup_occupied_hint().unwrap_or(usize::MAX);
            for index in 0..capacities.dedup_entries {
                if let Some(entry) = self.engine.dedup_entry_ref(SlotId::from_index(index)) {
                    if entry.due_ms() != 0 {
                        consider(entry.due_ms());
                    }
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        if let Some(closed) = self.dedup_closed
            && closed.due_ms != 0
        {
            consider(closed.due_ms);
        }
        if !self.deferred.is_empty() {
            for row in self.deferred.rows.iter().flatten() {
                consider(row.deadline_ms);
            }
        }
        next
    }

    /// Next poll opportunity from retained ingress, notifications and protocol timers.
    ///
    /// Returns `Some(now_ms)` for ready work or elapsed timers, a later absolute
    /// time for scheduled work, or `None` when these sources have no opportunity.
    /// Held full responses and pinned RX slots are excluded. Deferred Observe
    /// work and endpoint NSTART holds suppress notification readiness; NON holds
    /// supply a wake time and CON holds use their retransmission timer.
    ///
    /// Recompute after polling or changing App state. Socket readiness, released
    /// pins, new application signals, checkpoint retries and policy changes must
    /// wake the event loop independently. A returned opportunity does not promise
    /// successful I/O or admission; back off failures in the caller's event loop.
    ///
    /// No I/O, allocation, cursor advancement or timer mutation occurs. The mutable
    /// borrow is required by the storage occupancy interface. In addition to
    /// [`Self::next_timeout`], scans RX slots and pending Observe interests.
    /// Each eligible interest checks its peer's congestion state. Consecutive
    /// eligible interests on the same physical peer share one such check. The
    /// Observe and pending-CON scans are bounded and use constant scratch space.
    #[must_use]
    pub fn next_poll_at(&mut self, now_ms: u64) -> Option<u64> {
        let pool = self.engine.storage_mut().rx_datagram();
        if !pool.is_empty()
            && (0..pool.slot_count()).any(|index| {
                let id = SlotId::from_index(index);
                pool.is_occupied(id) && !pool.is_pinned(id) && !self.inbox.holds_datagram(id)
            })
        {
            return Some(now_ms);
        }
        let mut next = None;
        for index in tx_body_slots_to_scan(&mut self.engine) {
            let id = SlotId::from_index(index);
            if let Some(transfer) = self.engine.tx_body_transfer(id)
                && transfer.q_observe_confirmable()
                && transfer.q_observe_pending_mid().is_none()
                && !transfer.is_complete()
                && !self.engine.tx_body_is_pinned(id)
                && oscore::route_allowed(&self.oscore, transfer.endpoint())
                && let Some(due) = notification_wakeup(&self.engine, transfer.endpoint(), now_ms)
            {
                if due == now_ms {
                    return Some(now_ms);
                }
                next = Some(next.map_or(due, |old: u64| old.min(due)));
            }
        }
        let observe = self.engine.storage_mut().observe();
        let n = if observe.is_empty() {
            0
        } else {
            observe.slot_count()
        };
        // Consecutive eligible interests on one physical peer share its
        // congestion result. The first one already contributed its wake time.
        let mut previous_peer = None;
        for index in 0..n {
            let endpoint = self
                .engine
                .with_observe_interest(SlotId::from_index(index), |row| {
                    (!row.key().is_client()
                        && row.is_pending()
                        && !self.deferred.blocks_observe(row.key())
                        && (row.is_deleted() || self.site.observe_source(row.resource()).is_some()))
                    .then(|| row.endpoint())
                })
                .flatten();
            let Some(physical) = endpoint.map(Endpoint::physical) else {
                continue;
            };
            if previous_peer == Some(physical) {
                continue;
            }
            previous_peer = Some(physical);
            if let Some(due) = notification_wakeup(&self.engine, physical, now_ms) {
                if due == now_ms {
                    return Some(now_ms);
                }
                next = Some(next.map_or(due, |old: u64| old.min(due)));
            }
        }
        next.into_iter()
            .chain(self.next_timeout().map(|due| due.max(now_ms)))
            .min()
    }

    /// Mutably borrow the Engine (advanced path).
    ///
    /// Escape hatch for explicit slots, [`crate::storage::Access`] /
    /// [`crate::storage::AccessMut`], custom RST / remaining 4.xx, and
    /// codecs not exposed by App, such as BERT. [`Self::poll`] already pins and
    /// releases; App handlers do not need this.
    pub const fn engine_mut(&mut self) -> &mut Engine<S> {
        &mut self.engine
    }

    /// Attach a caller-owned pairwise OSCORE context.
    ///
    /// Prefer `AppBuilder::oscore` for initial construction; ordinary bind
    /// requires a context. This setter retains explicit replacement support
    /// and never removes protection or enables unprotected fallback.
    ///
    /// This setter configures the single primary context, with `REQUESTS` live
    /// request bindings shared by Calls and Observe. It refuses once explicit
    /// associations have been installed. Replacing the primary context
    /// does not migrate live exchanges, tokens, replay state, or subscriptions.
    /// Drain, collect, cancel or expire work under the current context first,
    /// including cached replies and fail-closed dedup history. Busy refusal
    /// leaves both the App and the caller's staged candidate unchanged, performs
    /// no I/O, and preserves checkpoint status. Success takes the candidate and
    /// invalidates the durable checkpoint; protection is never removed.
    ///
    /// Stage rare replacements in a caller-owned `Option`, then call
    /// `app.set_oscore(&mut candidate)?`. An empty option returns
    /// [`OscoreInstallError::MissingCandidate`]; live App state returns
    /// [`OscoreInstallError::Busy`]. The compact error does not move or expose
    /// context secrets and requires no allocation. Already-collected reply
    /// backing is cleared on success and does not keep the App busy forever.
    ///
    /// This checks App-owned lifecycle state, not key freshness, safe same-key
    /// rollback, external adapter queues or revocation policy. `oscore_mut` and
    /// `engine_mut` remain advanced escape hatches, not context-rotation APIs.
    /// Use separate Apps for separate peers or simultaneous key epochs.
    /// Timed Q-Block2 recovery for a live client GET uses a fresh protected
    /// request and retains its path, queries and selection options. Only the
    /// latest request binding is retained; late responses to earlier requests
    /// are not qualified. Timed server Q-Block1 reports retain the Token and
    /// request reference with the highest authenticated request Partial IV in
    /// the body sidecar, so reordered older payloads cannot replace it. Each
    /// report uses a fresh response Partial IV; failed sends retain bounded
    /// retry state and never reuse that sequence. Body completion/expiry drops
    /// the reference. This adds 24 bytes per body sidecar on the 64-bit host
    /// (96 bytes across Default RX/TX body slots), only with OSCORE enabled.
    /// Advanced receive bodies without a retained authenticated request or a
    /// live client Call return [`crate::oscore::Error::Unsupported`] without
    /// sending unprotected while a context is attached.
    /// Ordinary Q-Block2 response batches use fresh response Partial IVs and
    /// retain the request binding through assembly until response collection
    /// or cancellation. Recipient replay checks use the context's bounded
    /// 32-sequence window; this does not qualify Q Observe.
    ///
    /// Protected responses must match the Call endpoint and any piggybacked
    /// ACK Message ID before request-binding or notification replay state is
    /// consumed. Established notifications match the client Observe relation;
    /// unrelated protected CON responses receive an empty matching Reset;
    /// unmatched ACK/NON responses are silently discarded. No payload is opened
    /// and no request binding or replay state is consumed by this rejection. Authentication
    /// alone does not retire an ordinary request binding: rejected responses
    /// and failed ACK sends leave pending Calls usable. Collection, cancellation
    /// and terminal local failure release the binding; continuation replaces it.
    /// Response replay bookkeeping commits after critical-option validation and
    /// successful CON acknowledgment. This is in-memory admission, not a durable
    /// replay checkpoint barrier for application effects.
    ///
    /// Requires the `oscore` crate feature. You derive
    /// [`crate::oscore::SecurityContext`] (Master Secret, Sender/Recipient
    /// IDs, replay window). Engine does not store keys. Protect happens
    /// when a datagram is encoded into a TX slot, so CON retransmit
    /// reuses the same ciphertext.
    ///
    /// This slice covers a pairwise context on the happy-path
    /// request/response, Observe register/notify, Inner Block-wise
    /// (Block1/Block2: fragment, then protect), and Dual-class
    /// Max-Age / No-Response / ETag placement. Outer Block-wise (proxy
    /// hop-by-hop), group OSCORE, and other ciphers are out.
    ///
    /// Fail-closed while a context is attached: a non-empty datagram
    /// without an OSCORE option is rejected (4.01 on a request; a plain
    /// 2.xx or plain Block completion does not complete a [`Call`]).
    /// Empty ACK/RST stay unprotected (RFC 7252 reliability). AEAD
    /// failure is a silent drop.
    #[cfg(feature = "oscore")]
    pub fn set_oscore(
        &mut self,
        candidate: &mut Option<crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>>,
    ) -> Result<&mut Self, OscoreInstallError> {
        if candidate.is_none() {
            return Err(OscoreInstallError::MissingCandidate);
        }
        if self.has_protocol_state() || self.oscore.generation != 0 {
            return Err(OscoreInstallError::Busy);
        }
        // Collected replies are only borrow backing, not outstanding work.
        self.inbox = client::ClientInbox::new();
        P::store::<S>(&mut self.assembled, &[]);
        self.lives = client::ClientLives::new();
        self.oscore
            .set_primary(candidate.take().expect("checked candidate"));
        self.oscore_checkpoint.invalidate();
        Ok(self)
    }

    #[cfg(feature = "oscore")]
    pub(crate) fn vacant_association<U: OwnedToken>(
        &mut self,
        endpoint: Endpoint,
        owner: [u8; 32],
        epoch: u64,
        context: &crate::oscore::BoundedSecurityContext<REQUESTS, U>,
    ) -> Result<associations::VacantAssociation<'_, REQUESTS, S::Token>, OscoreInstallError> {
        self.oscore
            .vacant(endpoint, owner, epoch, context, &mut self.oscore_checkpoint)
    }

    /// Install an independently owned context without reallocating shared pools.
    /// The caller must authenticate owner, epoch and endpoint before installation.
    /// Refusal leaves the candidate and existing associations unchanged.
    #[cfg(feature = "oscore")]
    pub fn install_association(
        &mut self,
        endpoint: Endpoint,
        owner: [u8; 32],
        epoch: u64,
        candidate: &mut Option<crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>>,
    ) -> Result<Association, OscoreInstallError> {
        let context = candidate
            .as_ref()
            .ok_or(OscoreInstallError::MissingCandidate)?;
        let slot = self.vacant_association(endpoint, owner, epoch, context)?;
        Ok(slot.insert(candidate.take().expect("checked candidate")))
    }

    /// Revoke all local work for this association and reclaim its context.
    /// An uncollected Call receives `AssociationRevoked`, including when a
    /// remote reply was already buffered. Its completion slot becomes reusable
    /// on collection. Removing a cooldown after collection produces no result.
    /// Revocation is immediate even when a pinned buffer prevents reclamation.
    /// `Busy` means the association stays disabled: release its pins and retry.
    /// Other associations keep their keys, retained work and capacity ownership.
    #[cfg(feature = "oscore")]
    pub fn remove_association(
        &mut self,
        association: Association,
    ) -> Result<crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>, OscoreInstallError> {
        let index = self
            .oscore
            .rows
            .iter()
            .position(|row| {
                row.as_ref()
                    .is_some_and(|row| row.association == Some(association))
            })
            .ok_or(OscoreInstallError::UnknownAssociation)?;
        let peer = association.route;
        client::revoke_association(
            &mut self.engine,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            peer,
        );
        self.oscore.rows[index]
            .as_mut()
            .expect("matched association")
            .revoked = true;
        if !self.deferred.is_empty() {
            for index in 0..DEFERRED {
                if self.deferred.present[index]
                    && self.deferred.rows[index]
                        .as_ref()
                        .is_some_and(|row| row.meta.dest == peer)
                {
                    self.deferred.rows[index] = None;
                    self.deferred.present[index] = false;
                }
            }
        }
        if self
            .dedup_closed
            .is_some_and(|row| row.key.endpoint() == peer)
        {
            self.dedup_closed = None;
        }
        let caps = self.engine.capacities();
        for i in 0..caps.dedup_entries {
            if let Some(row) = self
                .engine
                .dedup_entry(SlotId::from_index(i))
                .filter(|row| row.key().endpoint() == peer)
            {
                self.engine.remove_dedup(row.key());
            }
        }
        for i in 0..caps.observe_entries {
            if let Some(row) = self
                .engine
                .observe_interest(SlotId::from_index(i))
                .filter(|row| row.endpoint() == peer)
            {
                self.engine.remove_observe(row.key());
            }
        }
        let mut pinned = false;
        for i in 0..caps.tx_datagram_slots {
            let id = SlotId::from_index(i);
            if let Some(row) = self
                .engine
                .exchange_entry(id)
                .filter(|row| row.endpoint() == peer)
            {
                self.engine.take_exchange(row.key());
            }
            if let Some(row) = self
                .engine
                .pending_con(id)
                .filter(|row| row.endpoint() == peer)
            {
                self.engine.take_pending_con(row.message_id(), peer);
            }
            if self.engine.tx_endpoint(id) == Some(peer) {
                pinned |= self.engine.release_tx(id) == Err(SlotError::Pinned);
            }
        }
        for i in 0..caps.rx_datagram_slots {
            let id = SlotId::from_index(i);
            if self.engine.rx_endpoint(id) == Some(peer) {
                pinned |= self.engine.release_rx(id) == Err(SlotError::Pinned);
            }
        }
        for i in 0..caps.rx_body_slots.unwrap_or(0) {
            let id = SlotId::from_index(i);
            if self
                .engine
                .rx_body_transfer(id)
                .is_some_and(|row| row.key().endpoint() == peer)
            {
                pinned |= self.engine.release_rx_body(id) == Err(SlotError::Pinned);
            }
        }
        for i in 0..caps.tx_body_slots.unwrap_or(0) {
            let id = SlotId::from_index(i);
            if self
                .engine
                .tx_body_transfer(id)
                .is_some_and(|row| row.key().endpoint() == peer)
            {
                pinned |= self.engine.release_tx_body(id) == Err(SlotError::Pinned);
            }
        }
        if pinned {
            return Err(OscoreInstallError::Busy);
        }
        self.oscore_checkpoint.invalidate();
        Ok(self.oscore.rows[index]
            .take()
            .expect("matched association")
            .context)
    }

    /// Borrow the attached OSCORE context, if any.
    #[cfg(feature = "oscore")]
    #[must_use]
    pub fn oscore(&self) -> Option<&crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>> {
        self.oscore.as_ref()
    }

    /// Mutably borrow the attached OSCORE context.
    ///
    /// Advanced escape hatch: this bypasses the lifecycle checks in
    /// [`Self::set_oscore`]. Do not replace keys or reset sender/replay state
    /// while App-owned protocol work remains live.
    #[cfg(feature = "oscore")]
    pub fn oscore_mut(
        &mut self,
    ) -> Option<&mut crate::oscore::BoundedSecurityContext<REQUESTS, S::Token>> {
        self.oscore_checkpoint.invalidate();
        self.oscore.as_mut()
    }

    /// Copy of Engine reactor counters.
    ///
    /// Always-on wrapping `u32` fields at recv/send/`progress` sites. A
    /// `std` dogfood bin can print after a run:
    ///
    /// ```
    /// # use coaptic::storage::DatagramIo;
    /// # use coaptic::{App, Endpoint, profiles};
    /// # struct NullIo;
    /// # impl coaptic::storage::DatagramTransport for NullIo {
    /// #     type Error = &'static str;
    /// # }
    /// # impl DatagramIo for NullIo {
    /// #     fn recv(&mut self, _: &mut [u8]) -> Result<Option<(usize, Endpoint)>, Self::Error> {
    /// #         Ok(None)
    /// #     }
    /// #     fn send(&mut self, _: Endpoint, bytes: &[u8]) -> Result<usize, Self::Error> { Ok(bytes.len()) }
    /// # }
    /// let mut app = App::profile::<profiles::Default>()
    ///     .randomness(|bytes| getrandom::fill(bytes).is_ok())
    ///     .block_wise::<false>()
    ///     .allow_unprotected()
    ///     .bind(NullIo)
    ///     .unwrap();
    /// app.poll(0).unwrap();
    /// let snap = app.metrics();
    /// assert_eq!(snap.progress, 1);
    /// ```
    ///
    /// See [`crate::storage::Metrics`] and [`Engine::metrics`].
    #[must_use]
    pub const fn metrics(&self) -> Metrics {
        self.engine.metrics()
    }

    /// Zero Engine reactor counters.
    pub fn reset_metrics(&mut self) {
        self.engine.reset_metrics();
    }

    /// Snapshot the six core storage areas without allocation or retained state.
    ///
    /// See [`crate::storage::StorageUsage`] for scope and sampling limits.
    #[must_use]
    pub fn storage_usage(&mut self) -> crate::storage::StorageUsage {
        self.engine.storage_usage()
    }

    /// Snapshot App admission storage, including retained replies and cooldowns.
    ///
    /// Work is bounded by the configured Call, deferred and association counts.
    /// See [`AppUsage`] for scope and lifetime semantics.
    #[must_use]
    pub fn resource_usage(&mut self) -> AppUsage {
        use crate::storage::PoolUsage;
        let (requests, cooldowns) = self.lives.usage();
        let (replies, completed) = self.inbox.usage();
        #[cfg(feature = "oscore")]
        let (security, revoked) = (
            Some(PoolUsage {
                occupied: self.oscore.rows.iter().flatten().count(),
                capacity: ASSOCIATIONS,
            }),
            self.oscore
                .rows
                .iter()
                .flatten()
                .filter(|row| row.revoked)
                .count(),
        );
        #[cfg(not(feature = "oscore"))]
        let (security, revoked) = (None, 0);
        AppUsage {
            storage: self.engine.storage_usage(),
            ordinary_tx_capacity: self
                .engine
                .capacities()
                .tx_datagram_slots
                .saturating_sub(admission::TX_HEADROOM),
            full_response_capacity: self
                .engine
                .capacities()
                .rx_datagram_slots
                .saturating_sub(admission::RX_HEADROOM),
            routes: PoolUsage {
                occupied: self.site.len(),
                capacity: N,
            },
            client_requests: PoolUsage {
                occupied: requests,
                capacity: CALLS,
            },
            client_cooldowns: cooldowns,
            client_replies: PoolUsage {
                occupied: replies,
                capacity: CALLS,
            },
            completed_replies: completed,
            deferred: PoolUsage {
                occupied: self.deferred.occupied_count(),
                capacity: DEFERRED,
            },
            security,
            revoked_associations: revoked,
        }
    }

    /// Copy optional request-path work counters from the Engine.
    #[cfg(feature = "diagnostics")]
    #[must_use]
    pub const fn work_metrics(&self) -> crate::storage::WorkMetrics {
        self.engine.work_metrics()
    }

    /// Reset work counters independently of the always-on reactor counters.
    #[cfg(feature = "diagnostics")]
    pub fn reset_work_metrics(&mut self) {
        self.engine.reset_work_metrics();
    }

    /// Transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.io
    }

    /// Mutable transport.
    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.io
    }

    /// Drop the app and keep the transport.
    #[must_use]
    pub fn into_io(self) -> T {
        self.io
    }
}

impl<
    P,
    T,
    const N: usize,
    const BLOCK_WISE: bool,
    S: AppStorage<Token = P::Token>,
    const DEFERRED: usize,
    const CALLS: usize,
    const REQUESTS: usize,
    const ASSOCIATIONS: usize,
> App<P, T, N, BLOCK_WISE, S, DEFERRED, CALLS, REQUESTS, ASSOCIATIONS>
where
    P: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
    T: DatagramIo,
{
    /// One loop step: recv, progress, route, handler, send, release.
    ///
    /// `now_ms` is the caller clock (CON RTO, Observe Max-Age, Q-Block
    /// wait). No [`SlotId`] on this path.
    ///
    /// **Inbound.** Handlers see a borrowed [`Request`] and return an owned
    /// [`Response`]. Empty CON (code 0.00) is answered with empty RST
    /// (RFC 7252 ping). Incomplete Q-Block1 gets an empty ACK for CON;
    /// NON payloads get 2.31 only after a complete payload set, with the
    /// acknowledged Q-Block1 NUM. Successful Q-Block2 responses use all-NON
    /// payloads; a CON request receives a separate empty ACK before the set.
    /// A tagged NON write requesting a Q-Block2 response needs a free
    /// TX body slot before dispatch. Immediate Q-Block2 results
    /// retain that slot for `EXCHANGE_LIFETIME` after preparing the result
    /// or advancing a window, even if sending fails or is cancelled.
    /// Bodyless repairs keep the method, ordered tags
    /// and selection options. Use a new tag for a new write. A single
    /// block-zero selector without a retained match can start an empty write.
    /// Q recovery and partial-body expiry run after
    /// ingress; exhausted client Q downloads complete with [`CallFailure::TimedOut`].
    /// Incomplete classic Block1 is 2.31 (handler not
    /// run) and echoes the stored Block1 SZX; a complete body is [`Request::body`].
    /// The server does not advertise a smaller SZX: an accepted block already
    /// fits the fixed datagram and body slot. Unrecognized critical
    /// options (not in the implemented set) and an OSCORE option with no
    /// attached context are 4.02 before the handler. A large response ships
    /// as Block2 / Q-Block2 from the TX body. Site misses are 4.04 / 4.05
    /// with [`Response::problem`]. Apply-error 4.08 uses problem details;
    /// Q-Block1 holes after `NON_RECEIVE_TIMEOUT` use
    /// [`Response::missing_blocks`]. An installed [`Self::echo_policy`] can
    /// challenge or reject with 4.01 before processing. Location-Path /
    /// Location-Query on the [`Response`]
    /// are written on the wire. [`Response::separate`] is an empty ACK
    /// to a CON request, then the completed representation in a new CON in
    /// the same poll (NON request â†’ NON). Use [`Self::poll_with`] and
    /// [`Self::complete`] for work completed outside the reactor. A retransmitted CON request (same
    /// Message ID + peer) is answered from the Dedup Table without a
    /// second handler call while the row is live (`EXCHANGE_LIFETIME`):
    /// the cached ACK bytes, or a pinned TX slot when the ACK does not
    /// fit the compact sidecar. POST / PATCH / FETCH never re-run on a
    /// live row (empty ACK if there is nothing to replay). If Dedup insert
    /// fails after the first POST / PATCH / FETCH (table full of
    /// never-expire rows), a retransmit is still ACKed without a handler
    /// re-run until `EXCHANGE_LIFETIME` (fail-closed, not Miss). GET / PUT /
    /// DELETE / iPATCH replay when a cache exists; without one, re-run is
    /// allowed (RFC 7252 §4.5 MAY). After `EXCHANGE_LIFETIME` expiry,
    /// Dedup Miss is a new exchange (POST / PATCH / FETCH may re-run).
    /// Proxy-Uri or Proxy-Scheme on a request is 5.05 before the site
    /// (origin; this crate is not a forward-proxy).
    /// Accepted CON responses also retain an empty ACK in this bounded table,
    /// including protected responses after reply collection. Replay is keyed
    /// by peer and Outer MID, without redelivering the response. Failed initial
    /// ACK sends do not install a replay. Rows expire at `EXCHANGE_LIFETIME`;
    /// table pressure can evict older App rows, so callers must size the profile
    /// for their concurrent request/notification history. This adds no body pool.
    /// An OSCORE CON retransmit is keyed on the *outer* Message ID so the
    /// cached protected ACK is replayed without a second unprotect.
    /// Classic Block2 ACKs use the same bounded cache, including protected
    /// fragments. Large replies can pin TX datagrams until expiry or pressure
    /// eviction; callers must budget reply history as well as active work.
    /// Observe register / deregister and
    /// [`ObserveSource`] notify run here. Pending notification signals are
    /// claimed after ingress: cancellation/re-registration cannot transfer a
    /// signal to a replacement row, and an earlier send failure preserves it.
    /// Caller-built notifications use
    /// [`Self::notify`]. Empty RST matching a notification Message ID
    /// drops that observer (RFC 7641 §4.5; RST has no Token).
    /// Max-Age expiry only makes representation data stale; it does not
    /// remove client or server Observe relations. CON notification retry
    /// exhaustion removes the server relation independently of Max-Age.
    /// Successful DELETE queues a terminal 4.04 CON for each server observer,
    /// preserving notification holds and retrying local send failures. Poll
    /// delivers these without requiring an ObserveSource. Each observer is
    /// removed after sending; pending CON delivery remains until ACK/give-up.
    ///
    /// **Outbound.** Token + peer match a [`Call`]; [`Self::take_response`]
    /// is the [`Response`]. Non-Block [`Response::payload`] copies at most
    /// [`INLINE_PAYLOAD`] (128) bytes ([`Response::payload_truncated`] when
    /// the datagram was longer). [`Response::body`] is the assembled Block2
    /// / Q-Block2 representation. Continues reuse the path from
    /// [`Outgoing::send`]. Uri-Query,
    /// Accept, ETag, If-Match / If-None-Match, and early Block2 are set on
    /// [`Outgoing`]. An Observe subscribe ([`Outgoing::observe`]) uses the
    /// same [`Call`].
    ///
    /// Retained Q-Block2 representations support block-zero and repeated
    /// Continue reselection without acknowledging the current set again.
    /// Future Continue sets must follow the issued window. Missing-block
    /// reports are Non-confirmable, at most one per progress pass, and are
    /// not gated by endpoint NSTART or PROBING_RATE.
    ///
    /// **Retransmit.** Engine schedules CON RTO inside [`Engine::progress`]
    /// / [`Engine::poll_retransmit`] and does not send. This poll sends on
    /// [`Retransmit::Due`] and releases on [`Retransmit::GiveUp`]. A matching
    /// response (piggybacked ACK or separate CON/NON) clears that pending CON
    /// using the request Message ID. Empty RST matching a client outstanding
    /// request forgets the exchange. Empty ACK then silence, and lost NON,
    /// expire after RFC 7252 §4.8.2 `EXCHANGE_LIFETIME` / `NON_LIFETIME`.
    /// `now_ms` is the caller's monotonic clock sample. This synchronous pass
    /// uses that sample to check the transmit span before scheduling a retry.
    /// Production CON jitter comes from the configured [`RandomSource`].
    /// Receive errors, including refusal of oversized datagrams, still allow
    /// this bounded progress pass. If later dispatch or progress fails, that
    /// error takes precedence; otherwise the receive error is returned. An
    /// error therefore does not mean that no datagrams were sent or retained
    /// work was dispatched. Bound transport calls and callbacks separately
    /// when budgeting wall-clock polling latency.
    /// At most one eligible RX datagram is dispatched per poll. Queued unpinned
    /// datagrams take precedence over fresh ingress; retained full responses
    /// are excluded during selection. With successful dispatch opportunities,
    /// queued work progresses within the RX slot count. Pinned buffers, failing
    /// I/O and caller callback duration remain outside that selection bound.
    /// Advanced slots / [`Access`](crate::storage::Access) / remaining RST
    /// policy or BERT codecs: [`Self::engine_mut`].
    pub fn poll(&mut self, now_ms: u64) -> Result<(), Error<T::Error>> {
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            None,
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            None,
            now_ms,
            None,
        )
    }

    /// Poll with caller-owned stateful application dispatch and optional deferral.
    ///
    /// The callback replaces site handler dispatch, after protocol/option/body
    /// validation. It borrows the complete request only during the callback.
    /// Copy work into caller-owned bounded storage, retain the supplied handle,
    /// and return [`Response::deferred`] to finish through [`Self::complete`].
    /// Deferred rows selected by [`AppBuilder::deferred`] are bounded
    /// independently of client Calls (zero by default). A handle
    /// is `None` when full, selection metadata exceeds 512 bytes, lifetime is
    /// zero, or initial Q-Block2 has more than ten selectors. An observable
    /// GET registration or selected GET/FETCH source may defer with classic or
    /// Q-Block2 preferences. Classic registrations start at NUM0; Q registration
    /// retains its selected initial ranges. Returning deferred without a handle produces 5.03.
    /// Empty ACK/retransmission is protocol reception, never durable completion.
    pub fn poll_with(
        &mut self,
        now_ms: u64,
        mut dispatch: impl FnMut(
            Request<'_, S::Token>,
            Option<DeferredReply>,
        ) -> Response<'static, S::Token>,
    ) -> Result<(), Error<T::Error>> {
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            None,
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            Some(&mut dispatch),
            now_ms,
            None,
        )
    }

    /// Poll with a caller-owned durable checkpoint barrier for inbound OSCORE requests.
    ///
    /// This permanently requires checkpoint-aware polling on this App, including
    /// after [`Self::set_oscore`]. [`Self::poll`] and [`Self::poll_with`] then return
    /// [`Error::OscoreCheckpointRequired`] before I/O. To require this from bind,
    /// select [`AppBuilder::require_oscore_checkpoint`].
    ///
    /// The synchronous callback receives the current recipient replay window.
    /// Atomically persist it with the exact authenticated context/key epoch and
    /// rollback-protected freshness. Return `true` only when the commit is durable
    /// across power loss; retain any storage error in caller-owned state and
    /// return `false` to receive [`Error::OscoreCheckpointFailed`]. The callback
    /// may run twice: first for initial/dirty state before I/O, then for a newly
    /// authenticated request before body admission, Echo policy, handlers,
    /// deferral, response caching or acknowledgment. Clean idle polls and accepted
    /// cached retransmissions do not write. An authenticated malformed inner
    /// message that consumes replay state also crosses the barrier before drop.
    ///
    /// Failure retains consumed replay state in RAM, releases the received
    /// datagram and performs no effects or acceptance acknowledgment for that
    /// request. The next durable poll retries the dirty checkpoint before I/O.
    /// The original ciphertext remains a replay even after that retry; the peer
    /// must issue a fresh protected request. A crash after commit but before
    /// effects can similarly lose an operation. This is replay safety, not
    /// exactly-once application completion or a durable work queue.
    ///
    /// Before receiving with reused keys after restart, restore the latest
    /// authenticated recipient checkpoint and sender reservation. Discard prior
    /// Calls, Observe registrations, body assemblies and deferred handles; issue
    /// fresh protected requests/registrations. Client response admission and
    /// notification state are not made durable here. Shared replay-window changes
    /// from Q responses are checkpointed before subsequent polling traffic.
    /// Borrowing [`Self::oscore_mut`] or replacing the context invalidates the
    /// last commit and forces another checkpoint before I/O. No allocation or
    /// persistent backend is selected by this method.
    #[cfg(feature = "oscore")]
    pub fn poll_with_oscore_checkpoint(
        &mut self,
        now_ms: u64,
        mut checkpoint: impl FnMut(crate::oscore::ReplayCheckpoint) -> bool,
    ) -> Result<(), Error<T::Error>> {
        self.oscore_checkpoint.require();
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            Some(&mut |association, state| association.is_none() && checkpoint(state)),
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            None,
            now_ms,
            None,
        )
    }

    /// Durable request polling with caller-owned stateful application dispatch.
    ///
    /// Checkpoint ordering and failure semantics are those of
    /// [`Self::poll_with_oscore_checkpoint`]. Application dispatch and deferred
    /// handles follow [`Self::poll_with`]; the checkpoint succeeds before either
    /// can admit work or send its empty acknowledgment.
    #[cfg(feature = "oscore")]
    pub fn poll_with_oscore_checkpoint_and_dispatch(
        &mut self,
        now_ms: u64,
        mut checkpoint: impl FnMut(crate::oscore::ReplayCheckpoint) -> bool,
        mut dispatch: impl FnMut(
            Request<'_, S::Token>,
            Option<DeferredReply>,
        ) -> Response<'static, S::Token>,
    ) -> Result<(), Error<T::Error>> {
        self.oscore_checkpoint.require();
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            Some(&mut |association, state| association.is_none() && checkpoint(state)),
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            Some(&mut dispatch),
            now_ms,
            None,
        )
    }

    /// Poll with a durable barrier keyed by each installed association's owner and epoch.
    /// Returning false refuses effects and acknowledgments across this App until a
    /// later successful commit. The barrier is shared; persist all associations in
    /// one bounded transaction or remove a failed association before resuming.
    /// `None` identifies the primary context when using single-context configuration.
    #[cfg(feature = "oscore")]
    pub fn poll_with_association_checkpoint(
        &mut self,
        now_ms: u64,
        mut checkpoint: impl FnMut(Option<Association>, crate::oscore::ReplayCheckpoint) -> bool,
        mut dispatch: impl FnMut(
            Request<'_, S::Token>,
            Option<DeferredReply>,
        ) -> Response<'static, S::Token>,
    ) -> Result<(), Error<T::Error>> {
        self.oscore_checkpoint.require();
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            Some(&mut checkpoint),
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            Some(&mut dispatch),
            now_ms,
            None,
        )
    }

    /// Share ingress with a bounded protocol admission handler without another packet buffer.
    /// Returning true consumes that datagram before application routing. The callback
    /// borrows the RX pool only for this call; it must not retain or dispatch its bytes.
    /// Remaining application progress and one queued RX dispatch still run in this poll.
    #[cfg(feature = "oscore")]
    pub fn poll_with_association_ingress(
        &mut self,
        now_ms: u64,
        mut ingress: impl FnMut(&[u8], Endpoint) -> bool,
        mut checkpoint: impl FnMut(Option<Association>, crate::oscore::ReplayCheckpoint) -> bool,
        mut dispatch: impl FnMut(
            Request<'_, S::Token>,
            Option<DeferredReply>,
        ) -> Response<'static, S::Token>,
    ) -> Result<(), Error<T::Error>> {
        self.oscore_checkpoint.require();
        poll_engine(
            &mut self.engine,
            P::provider::<S>(&mut self.assembled),
            &mut self.io,
            &self.site,
            &mut self.ids,
            &mut self.inbox,
            &mut self.lives,
            &mut self.oscore,
            &mut self.oscore_checkpoint,
            Some(&mut checkpoint),
            self.echo_policy,
            &mut self.dedup_closed,
            self.full_responses,
            &mut self.deferred,
            self.deferred_lifetime_ms,
            Some(&mut dispatch),
            now_ms,
            Some(&mut ingress),
        )
    }

    /// Complete admitted work through the same separate-response/Block2 sender.
    ///
    /// The payload may borrow caller memory for this call; oversized bodies are
    /// copied into bounded TX body storage. Success retires the handle, retaining
    /// any pending CON retransmissions in App. A large response retains bounded
    /// header metadata and its TX-body snapshot until matching Block2 follow-ups
    /// finish or the original deferred deadline expires. A first nonzero classic
    /// selector can address the tail or miss the representation. Its snapshot
    /// remains available until a matching final block is sent or the deadline expires.
    /// Matching method/path/
    /// queries/selection never dispatch domain work again. FETCH selection includes
    /// the original request ETag options; changing, adding or omitting a validator
    /// cannot select the retained snapshot. An admitted Q-Block2 selector list retains
    /// its complete snapshot until the original deadline, including after the
    /// last block is sent. Follow-ups can reselect individual blocks or the
    /// remainder of a payload set, using a smaller block size if needed. Recovery
    /// may include ordered equal-size selectors; overlapping blocks are sent once.
    /// The entire union is validated before sending: at most ten unique NON
    /// payloads per call. A larger union or any invalid range refuses without sending a partial
    /// selection or changing the retained snapshot: completion returns
    /// `BlockTransferError::Gap`, while a follow-up receives Bad Request.
    /// A refused fresh-token Continue uses the follow-up token and OSCORE
    /// request binding. Accepted payloads resume on the original stream.
    /// Explicit Q responses require an ETag even when the body fits one datagram.
    /// Metadata is bounded
    /// to 24 options and 512 encoded bytes; overflow fails before sending.
    /// Failure leaves the handle available for
    /// retry until its deadline; remote effects can already have happened. Never
    /// re-run durable work on a send failure. OSCORE sequences are never rewound.
    /// A bodyless repair for a tagged NON write receives 5.03 while its
    /// deferred result is pending. Once a Q-Block2 snapshot exists for a
    /// tagged NON write or a whole-body GET or FETCH without Observe,
    /// matching repairs can use it before the caller retries completion.
    /// Serving those requests leaves the handle and its deadline unchanged.
    /// Retries must preserve the retained body, ETag, code and options;
    /// an error or Valid response cannot replace that attempted representation.
    /// Initial Q-Block2 deferral retains at most ten ordered, equal-size selectors.
    /// A larger selector list offers no deferred handle (5.03 if deferral is requested).
    /// Completion preflights every range before identity allocation or sending.
    /// An observable GET or selection-aware GET/FETCH registration can defer its
    /// initial response, including classic and Q-Block2 preferences. Classic
    /// initial NUM selects no separate subresource: notifications start at NUM0.
    /// With body storage enabled, an oversized successful
    /// completion requires an ETag and retains one immutable classic Block2
    /// snapshot. The first block is sized against actual datagram capacity,
    /// including OSCORE overhead, before registration or sending. Matching
    /// follow-ups carry no Observe option and do not redispatch the handler.
    /// A failed-send retry must preserve the body, ETag, code and response options.
    /// Notifications stay coalesced while this initial snapshot is retained;
    /// the final block or original deferred deadline releases that snapshot
    /// without removing its established relation. An unfinished handle's expiry
    /// still removes only its attempted relation. Body and datagram exhaustion
    /// refuse without sending and do not rewind OSCORE sequences.
    /// If the bounded Observe table is full, success is an ordinary response
    /// without Observe. Registration is installed before sending. An ambiguous
    /// transport failure retains the handle and attempted relation; retry uses
    /// a new Observe sequence and, when protected, a fresh Partial IV. Successful
    /// retries must preserve the initial Content-Format. An exact-peer empty RST
    /// for the latest transport-ambiguous attempt revokes that handle and relation;
    /// earlier failed-attempt MIDs are not retained. This reset authority expires
    /// after EXCHANGE_LIFETIME even if the deferred deadline is longer, so MID reuse
    /// cannot revoke an old handle. Preflight failures grant no new
    /// RST authority. Pending notifications
    /// remain coalesced but blocked until completion succeeds. Cancellation,
    /// expiry, or a newer same-peer/token registration or deregistration revokes
    /// the pending handle and removes only its attempted relation. A deferred
    /// registration that has not attempted output does not own an earlier live
    /// relation. Direct mutation through `engine_mut` remains an advanced caller
    /// ownership boundary: do not replace App-owned relations while a deferred
    /// handle is live. Selected FETCH and query-bearing GET Observe retain the
    /// complete bounded selection, including reassembled uploads. Nonzero initial
    /// Block2 and Q-Block2 deferred Observe remain unsupported. A requested
    /// classic block size is retained as a maximum for later notifications until
    /// re-registration. Encoding may select a smaller block. Ordinary
    /// deferred queries without Observe remain available.
    pub fn complete(
        &mut self,
        handle: DeferredReply,
        response: Response<'_, S::Token>,
        now_ms: u64,
    ) -> Result<(), Error<T::Error>> {
        complete_engine(
            &mut self.engine,
            &mut self.io,
            &mut self.ids,
            &mut self.oscore,
            &mut self.deferred,
            &mut self.dedup_closed,
            handle,
            response,
            now_ms,
        )
    }

    /// Send the current representation to server-side observers of `path`.
    /// Exact registered path segments select the route. Client subscriptions
    /// are separate, even when the peer and Token match an incoming observer.
    ///
    /// Honors notification NSTART. CON when the row
    /// [`ObserveInterest::must_confirm`]; otherwise NON. Use
    /// [`Self::notify_confirmable`] to request CON explicitly. Returns how many
    /// notifications were sent. Domain data stays in `response` — `App`
    /// does not hold it. Successful notifications must keep the initial
    /// Content-Format, including its absence. A mismatch sends 4.06 without
    /// Observe and ends that relation. Non-success responses also omit Observe
    /// and end the relation after successful transmission (RFC 7641 §4.2).
    /// With body pools enabled, oversized notifications start classic Block2;
    /// protected notification block zero uses a fresh OSCORE Partial IV. The
    /// route handler must serve the same payload and ETag on retained-body
    /// follow-ups. Changes return `BlockTransferError::IdentityMismatch` before
    /// body output or transfer advancement. Content-Format and Max-Age from
    /// that notification, including absence, are repeated on each follow-up
    /// through the final block.
    /// The body snapshot survives incomplete same-Token follow-up blocks,
    /// including send failure. Final-reply caching/completion, cancellation, replacement registration,
    /// matching notification RST or CON give-up releases it.
    /// This broadcasts the supplied response to every matching relation. For
    /// per-observer selections, use [`Self::signal`] with
    /// [`MethodRouter::observe_selected`] instead.
    /// Terminal responses use CON delivery. Pending CONs still count toward
    /// endpoint notification NSTART after the observer row has been removed.
    pub fn notify(
        &mut self,
        now_ms: u64,
        path: &[&str],
        response: Response<'static, S::Token>,
    ) -> Result<usize, Error<T::Error>> {
        let resource = self.site.observe_resource(path);
        notify_engine(
            &mut self.engine,
            &mut self.io,
            &mut self.ids,
            &mut self.oscore,
            now_ms,
            resource,
            &response,
            false,
            &self.deferred,
        )
    }

    /// Send the current representation using Confirmable notifications.
    ///
    /// Selects CON for this call without changing [`Self::notify`]'s adaptive
    /// default or bypassing per-endpoint NSTART. Returns the number sent;
    /// observers blocked by an outstanding notification are skipped, with no
    /// representation queued. Retry those observers after their hold clears.
    ///
    /// An admitted notification that fails to send retains its CON requirement
    /// when retried through [`Self::poll`] and the route's [`ObserveSource`].
    /// As with [`Self::notify`], the response itself is not retained; a retry
    /// samples the source's current representation. A successful CON send
    /// starts the normal 24-hour confirmation interval for later adaptive
    /// notifications. Matching ACK/RST and retransmission rules are unchanged.
    /// All other payload, Content-Format and terminal-response rules are those
    /// of [`Self::notify`].
    pub fn notify_confirmable(
        &mut self,
        now_ms: u64,
        path: &[&str],
        response: Response<'static, S::Token>,
    ) -> Result<usize, Error<T::Error>> {
        let resource = self.site.observe_resource(path);
        notify_engine(
            &mut self.engine,
            &mut self.io,
            &mut self.ids,
            &mut self.oscore,
            now_ms,
            resource,
            &response,
            true,
            &self.deferred,
        )
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(complete_engine_async, bound(crate::app::async_server::ProtocolIo), calls(complete_deferred_observe => complete_deferred_observe_async, complete_deferred_q => complete_deferred_q_async, send_separate => send_separate_async))]
fn complete_engine<
    S: AppStorage,
    T: DatagramIo,
    Snap: response::DeferredSnapshotSlot,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    deferred: &mut DeferredTable<DEFERRED, S::Token, Snap>,
    dedup_closed: &mut Option<DedupClosed>,
    handle: DeferredReply,
    response: Response<'_, S::Token>,
    now_ms: u64,
) -> Result<(), Error<T::Error>> {
    deferred.expire(engine, now_ms);
    let slot_index = if deferred.is_empty() {
        None
    } else {
        deferred.rows.iter().position(|row| {
            row.as_ref().is_some_and(|row| {
                row.handle == handle && !row.completed && now_ms < row.deadline_ms
            })
        })
    }
    .ok_or(Error::DeferredUnknown)?;
    response.validate().map_err(Error::Response)?;
    if response.is_deferred() {
        return Err(Error::DeferredUnknown);
    }
    let response = response.with_fresh_piv();
    let row = deferred.rows[slot_index].as_mut().expect("matched row");
    if row.observe.is_some() {
        complete_deferred_observe(engine, io, ids, oscore, now_ms, row, &response)?;
        if row.snapshot.is_some() {
            row.completed = true;
        } else {
            deferred.rows[slot_index] = None;
            deferred.present[slot_index] = false;
        }
        return Ok(());
    }
    if row.meta.q_block2.is_some()
        && row.snapshot.is_some()
        && (!response.code().is_success() || response.code() == Code::VALID)
    {
        // A partial representation may already be visible remotely. Keep
        // that snapshot retryable; an error or Valid response cannot turn
        // its old bytes into a different completed deferred response.
        return Err(Error::Block(BlockTransferError::IdentityMismatch));
    }
    // Deferred admission copies the selectors out of the borrowed request.
    let needs_q_transfer = row.meta.needs_q_transfer(&response) || row.q_selectors.len > 1;
    let may_send_body = response.code().is_success() && response.code() != Code::VALID;
    let tx_limit = engine
        .capacities()
        .tx_datagram_bytes
        .min(S::TX_DATAGRAM_BYTES);
    let may_retain_body = row.meta.q_block2.is_some()
        || row.meta.block2.is_some()
        || response.has_locations()
        || row.meta.token.len() > 8
        || (may_send_body && response.payload().len().saturating_add(160) >= tx_limit);
    let mut metadata = if may_retain_body {
        Some(deferred_reply_metadata(&response, row.meta, now_ms).map_err(Error::Response)?)
    } else {
        None
    };
    if row.meta.q_block2.is_some()
        && row.snapshot.as_ref().is_some_and(|snap| {
            !snap
                .1
                .same_header(metadata.as_ref().expect("Q deferred metadata"))
        })
    {
        return Err(Error::Block(BlockTransferError::IdentityMismatch));
    }
    let outcome = if may_send_body && needs_q_transfer {
        complete_deferred_q(
            engine,
            io,
            ids,
            now_ms,
            row.meta,
            &response,
            &row.q_selectors,
            &mut row.snapshot,
            metadata.expect("Q deferred metadata"),
            oscore,
            dedup_closed,
        )
    } else {
        send_separate(
            engine,
            io,
            ids,
            now_ms,
            SendResponse {
                // Keep the Q preference if the datagram encode needs blocks.
                q_block2: row.meta.q_block2.filter(|_| may_send_body),
                q_request: None,
                ..row.meta
            },
            &response,
            oscore,
            dedup_closed,
            true,
        )
    };
    let body = response_body_for(engine, BlockKey::new(row.meta.token, row.meta.dest));
    if let Some(body) = body {
        let computed = match metadata.take() {
            Some(m) => m,
            None => {
                deferred_reply_metadata(&response, row.meta, now_ms).map_err(Error::Response)?
            }
        };
        let retained = if row.meta.q_block2.is_some() {
            row.snapshot.get().map_or(computed, |snap| snap.1)
        } else {
            computed
        };
        row.snapshot
            .set(Some(response::DeferredSnapshot(body, retained)));
    }
    outcome?;
    if body.is_some() {
        row.completed = true;
    } else {
        deferred.rows[slot_index] = None;
        deferred.present[slot_index] = false;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(poll_engine_async, bound(crate::app::async_server::ProtocolIo), calls(progress_q_observe => progress_q_observe_async, refresh_progress_deadlines => async_server::refresh_progress_deadlines_async, send_retransmit_packet => async_server::send_retransmit_packet_async, send_qblock_recover => async_server::send_qblock_recover_async, dispatch_rx => dispatch_rx_async, send_notification => send_notification_async, client::pace_qblock1 => client::pace_qblock1_async), methods(recv_from => receive_retained_async), renames(progress_before_dispatch => progress_before_dispatch_async, next_qblock_recovery => next_qblock_recovery_async))]
fn poll_engine<
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const DEFERRED: usize,
    const CALLS: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    scratch: impl response::DispatchScratch,
    io: &mut T,
    site: &Site<N, Mem::Token>,
    ids: &mut AppIds,
    inbox: &mut client::ClientInbox<CALLS, Mem::Token>,
    lives: &mut client::ClientLives<CALLS, Mem::Token>,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    oscore_checkpoint: &mut oscore::CheckpointState,
    mut checkpoint_commit: Option<&mut oscore::CheckpointCommit<'_>>,
    echo_policy: Option<EchoPolicy>,
    dedup_closed: &mut Option<DedupClosed>,
    full_responses: bool,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    deferred_lifetime_ms: u64,
    mut dispatch: Option<&mut AppDispatch<'_, Mem::Token>>,
    now_ms: u64,
    mut ingress: Option<&mut AppIngress<'_>>,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: DatagramIo,
{
    oscore_checkpoint.flush(oscore, &mut checkpoint_commit)?;
    #[cfg(feature = "diagnostics")]
    crate::storage::WorkMetrics::add(&mut engine.work_metrics_mut().polls, 1);
    // RX saturation or transport refusal must not skip RTO / Observe /
    // Q-Block recovery. Return the receive error after progressing work.
    // Local deadlines must progress even if receiving the next packet fails.
    deferred.expire(engine, now_ms);
    if engine.tx_body_occupied_hint() != Some(0) {
        let mut remaining = engine.tx_body_occupied_hint().unwrap_or(usize::MAX);
        for index in 0..engine.capacities().tx_body_slots.unwrap_or(0) {
            let id = SlotId::from_index(index);
            if let Some(expired) = engine.with_tx_body_transfer(id, |t| {
                t.terminal_deadline().is_some_and(|due| now_ms >= due)
            }) {
                if expired {
                    if let Some(mut t) = engine.tx_body_transfer(id)
                        && t.selecting_q2()
                        && !t.temporary_q2()
                    {
                        t.finish_q2_selection();
                        engine.storage_mut().set_tx_body_transfer(id, t)?;
                    } else {
                        // Advanced caller pins defer reclamation until their release.
                        let _ = engine.release_tx_body(id);
                    }
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    expire_request_dedup(engine, dedup_closed, now_ms);
    client::expire_client_exchanges(engine, inbox, lives, oscore, now_ms);
    let (received, recv_error) = match engine.recv_from(io) {
        Ok(id) => (id, None),
        Err(e) => (None, Some(e)),
    };
    let progress = engine.progress_before_dispatch(now_ms, |rx| !inbox.holds_datagram(rx));
    let mut replacement_error = None;
    if let Some(retransmit) = progress.retransmit() {
        match retransmit {
            Retransmit::Due(pending) => {
                let replacement = supersede_notification(
                    engine, io, site, ids, oscore, deferred, now_ms, pending,
                );
                // Staging refusal still makes the due attempt with retained bytes;
                // no unprotected fallback and no retry-budget reset.
                if engine.pending_con(pending.tx_slot()).is_some() {
                    send_retransmit_packet(engine, io, inbox, lives, oscore, pending.tx_slot())?;
                }
                replacement_error = replacement.err();
            }
            Retransmit::GiveUp(pending) => {
                finish_retransmit(engine, inbox, lives, oscore, pending, CallFailure::TimedOut)?;
            }
        }
    }

    // Max-Age expires a representation, not an observation (RFC 7641
    // section 3.3.1). Only explicit CON-wait expiry terminates an interest.
    if let Some(crate::storage::ObserveExpiry::ClientOff(id)) = progress.observe_expired()
        && let Some(interest) = engine.observe_interest(id)
    {
        let _ = engine.take_observe(interest.key());
        release_observe_response_body(engine, interest);
    }

    // The rotating scan excluded held replies. Retry and expiry can relinquish
    // an inbox slot here, but only dispatch can give it a new datagram.
    if let Some(rx) = progress.rx_ready().or(received) {
        let consumed = if let Some(intercept) = ingress.as_mut() {
            let peer = engine
                .rx_endpoint(rx)
                .expect("retained endpoint")
                .physical();
            let bytes = engine.access_rx(rx)?;
            intercept(bytes.as_bytes(), peer)
        } else {
            false
        };
        if consumed {
            engine.release_rx(rx)?;
        } else {
            dispatch_rx(
                engine,
                scratch,
                io,
                site,
                inbox,
                lives,
                ids,
                oscore,
                oscore_checkpoint,
                &mut checkpoint_commit,
                echo_policy,
                dedup_closed,
                full_responses,
                deferred,
                deferred_lifetime_ms,
                dispatch
                    .as_mut()
                    .map(|dispatch| &mut **dispatch as &mut AppDispatch<'_, Mem::Token>),
                now_ms,
                rx,
            )?;
        }
    }

    progress_q_observe(engine, io, ids, oscore, deferred, now_ms)?;

    // Claim after ingress. Replacement registrations start with no pending
    // signal, so a reused slot cannot inherit the old relation's opportunity.
    if let Some(id) = progress.observe_notify()
        && let Some(Some(endpoint)) = engine.with_observe_interest(id, |row| {
            (!row.key().is_client() && row.is_pending() && !deferred.blocks_observe(row.key()))
                .then(|| row.endpoint())
        })
        && !observe_endpoint_held(engine, endpoint, now_ms)
        && let Some(Some(interest)) = engine
            .storage_mut()
            .update_observe_interest(id, |row| row.take_due().map(|_| *row))
    {
        let seq = interest.seq();
        let response = if interest.is_deleted() {
            Some(Response::not_found())
        } else {
            site.observe_source(interest.resource()).and_then(|source| {
                source.snapshot(&interest, oscore.association(interest.endpoint()))
            })
        };
        if let Some(response) = response {
            if let Err(e) =
                send_notification(engine, io, ids, oscore, now_ms, &interest, &response, seq)
            {
                let _ = engine.restore_observe_due(id, seq);
                return Err(e);
            }
        } else {
            let _ = engine.restore_observe_due(id, seq);
        }
    }

    // Process received payloads before advancing recovery or reclaiming an
    // exhausted partial body. No stale pre-dispatch opportunity is retained.
    let (recover, expired) = engine.next_qblock_recovery(now_ms);
    if let Some(key) = expired {
        client::fail_qblock_download(engine, inbox, lives, oscore, key, CallFailure::TimedOut);
    }
    if let Some(recover) =
        recover.filter(|recover| oscore::route_allowed(oscore, recover.key().endpoint()))
    {
        send_qblock_recover(
            engine,
            io,
            inbox,
            lives,
            ids,
            oscore,
            now_ms,
            recover,
            dedup_closed,
        )?;
    }
    refresh_progress_deadlines(engine, io);
    if let Some(upload) = lives.take_paced_upload(now_ms) {
        client::pace_qblock1(engine, io, inbox, lives, ids, oscore, now_ms, upload)?;
    }
    if let Some(error) = recv_error {
        return Err(error.into());
    }
    if let Some(error) = replacement_error {
        return Err(error);
    }
    Ok(())
}

fn finish_retransmit<S: AppStorage, const C: usize, const R: usize>(
    engine: &mut Engine<S>,
    inbox: &mut client::ClientInbox<C, S::Token>,
    lives: &mut client::ClientLives<C, S::Token>,
    oscore: &mut oscore::Field<R, S::Token>,
    pending: PendingCon,
    failure: CallFailure,
) -> Result<(), SlotError> {
    client::fail_pending_client(engine, inbox, lives, oscore, pending, failure);
    if let Some(interest) = engine.give_up_observe_con(pending.message_id(), pending.endpoint()) {
        release_observe_response_body(engine, interest);
    }
    let observe = control_q_observe(engine, pending.endpoint(), pending.message_id(), false);
    let released = engine.release_tx(pending.tx_slot());
    observe.and(released)
}

// Only an exact retained CON packet can advance a Q Observe representation.
// The body remains the owner when terminal delivery has removed its observer.
fn control_q_observe<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    mid: MessageId,
    acknowledged: bool,
) -> Result<(), SlotError> {
    if engine.tx_body_occupied_hint() == Some(0) {
        return Ok(());
    }
    let mut remaining = engine.tx_body_occupied_hint().unwrap_or(usize::MAX);
    for index in 0..engine.capacities().tx_body_slots.unwrap_or(0) {
        let id = SlotId::from_index(index);
        let Some(matched) = engine.with_tx_body_transfer(id, |transfer| {
            transfer.endpoint() == peer && transfer.q_observe_pending_mid() == Some(mid)
        }) else {
            continue;
        };
        if matched {
            if !acknowledged {
                if let Some(mut transfer) = engine.tx_body_transfer(id)
                    && transfer.q_observe_recovery()
                {
                    transfer.stop_q_observe_recovery();
                    engine.storage_mut().set_tx_body_transfer(id, transfer)?;
                } else {
                    engine.release_tx_body(id)?;
                }
            } else if let Some(mut transfer) = engine.tx_body_transfer(id) {
                transfer.set_q_observe_pending_mid(None);
                if !transfer.is_complete() {
                    let next = transfer.num() + 1;
                    if next.is_multiple_of(u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)) {
                        // Every earlier packet in the set was separately confirmed.
                        let _ = transfer.ack_q_window(next);
                    }
                } else if transfer.q_observe_recovery() {
                    transfer.stop_q_observe_recovery();
                }
                engine.storage_mut().set_tx_body_transfer(id, transfer)?;
            }
        }
        remaining -= 1;
        if remaining == 0 {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(progress_q_observe_async, bound(crate::app::async_server::ProtocolIo), calls(issue_q_window => issue_q_window_async, completion_time => async_server::completion_time_async, q_repair::resume => q_repair::resume_async, q_repair::resume_deferred => q_repair::resume_deferred_async))]
fn progress_q_observe<
    S,
    T,
    Snap: response::DeferredSnapshotSlot,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    deferred: &DeferredTable<DEFERRED, S::Token, Snap>,
    now_ms: u64,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots + ObserveSlots,
    T: DatagramIo,
{
    for index in tx_body_slots_to_scan(engine) {
        let id = SlotId::from_index(index);
        let Some(action) = engine.with_tx_body_transfer(id, |transfer| {
            let repair_due = q_repair::due(transfer).is_some_and(|due| now_ms >= due);
            let deferred_due = transfer.deferred_q2_due().is_some();
            let confirmable_due = transfer.q_observe_confirmable()
                && transfer.q_observe_pending_mid().is_none()
                && !transfer.is_complete();
            if !(confirmable_due || repair_due)
                || !oscore::route_allowed(oscore, transfer.endpoint())
            {
                return None;
            }
            if repair_due {
                return Some((true, deferred_due, None));
            }
            let endpoint = transfer.endpoint();
            if observe_endpoint_held(engine, endpoint, now_ms) {
                return None;
            }
            let (code, format, age) = transfer.notification_metadata()?;
            let mut response = Response::new(code).retain_max_age(age).with_fresh_piv();
            if let Some(format) = format {
                response = response.content_format(format);
            }
            if let Some(etag) = transfer.identity().as_slice() {
                response = response.etag(etag);
            }
            let recovery = transfer.q_observe_recovery();
            if code.is_success() && !recovery {
                response = response.observe(transfer.q_observe_sequence().expect("Q Observe"));
            }
            #[cfg(feature = "oscore")]
            let request = transfer.oscore_request.map(|(_, request)| request);
            #[cfg(not(feature = "oscore"))]
            let request = oscore::no_request();
            Some((
                false,
                false,
                Some((endpoint, transfer.token(), request, response, recovery)),
            ))
        }) else {
            continue;
        };
        let Some((repair_due, deferred_due, confirmable)) = action else {
            continue;
        };
        if repair_due {
            if deferred_due {
                q_repair::resume_deferred(engine, io, ids, now_ms, id, deferred, oscore)?;
            } else {
                q_repair::resume(engine, io, ids, now_ms, id, oscore)?;
            }
            continue;
        }
        let Some((dest, token, request, response, recovery)) = confirmable else {
            continue;
        };
        let mid = ids.next_for(engine, io, now_ms)?;
        let meta = SendResponse {
            dest,
            token,
            mid,
            ty: Type::Confirmable,
            no_response: NoResponse::DEFAULT,
            block2: None,
            q_block2: None,
            q_request: None,
            block1: None,
            oscore: request,
            request: Code::GET,
        };
        issue_q_window(
            engine,
            io,
            ids,
            now_ms,
            &meta,
            &response,
            Type::Confirmable,
            id,
            oscore,
            &mut None,
            None,
        )?;
        let now_ms = completion_time(io, now_ms);
        if !recovery {
            let _ = engine.record_observe_notify(ObserveKey::new(token, dest), now_ms, mid, true);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum InboundBody {
    None,
    Continue,
    QWait(Option<BlockValue>),
    Refused(Code, Option<u32>),
    Complete(SlotId),
}

impl InboundBody {
    fn payload<'a, S: Storage + BodySlots>(
        self,
        engine: &'a Engine<S>,
        packet: &'a [u8],
    ) -> &'a [u8] {
        match self {
            Self::Complete(id) => engine.rx_body_payload(id).unwrap_or(packet),
            _ => packet,
        }
    }
}

fn assemble_inbound_body<Mem>(
    engine: &mut Engine<Mem>,
    peer: Endpoint,
    now_ms: u64,
    parsed: &ParsedMessage<'_, Mem::Token>,
    oscore_request: oscore::Request,
    options: &RequestOptions<'_>,
) -> InboundBody
where
    Mem: Storage + DatagramSlots + BodySlots,
{
    use crate::storage::IncomingProgress;

    #[cfg(not(feature = "oscore"))]
    let _ = oscore_request;
    if let Some(block) = options.block1 {
        let incoming = crate::storage::RxBlockOpt::Block1.incoming_with_options(
            parsed,
            peer,
            block,
            options.size1,
            options.request_tag,
        );
        // An oversized request binding exhausts option storage before the
        // body reaches its slot. A smaller body cannot make it fit.
        if matches!(incoming, Err(BlockTransferError::Overflow)) {
            return InboundBody::Refused(Code::REQUEST_ENTITY_TOO_LARGE, None);
        }
        let progress = incoming.and_then(|block| engine.apply_incoming(block, parsed.payload()));
        return match progress {
            Ok(IncomingProgress::Written(progress)) if progress.complete() => {
                InboundBody::Complete(progress.id())
            }
            Ok(IncomingProgress::Written(_)) => InboundBody::Continue,
            // Retransmit of an already-acked NUM (RFC 7959): replay 2.31, not 4.08.
            Err(BlockTransferError::Overlap | BlockTransferError::AlreadyComplete) => {
                InboundBody::Continue
            }
            Err(BlockTransferError::MissingBlock) => InboundBody::None,
            Err(BlockTransferError::NoBodyPools) => InboundBody::Refused(Code::BAD_OPTION, None),
            // RFC 7252 §5.9.2.9. Only a fixed byte limit gives the sender
            // a useful maximum. A competing transfer can fill any slot.
            Err(BlockTransferError::Overflow) => InboundBody::Refused(
                Code::REQUEST_ENTITY_TOO_LARGE,
                engine
                    .capacities()
                    .rx_body_bytes
                    .and_then(|n| u32::try_from(n).ok()),
            ),
            // RFC 7959 §2.9.3 permits 4.13 when atomic storage is unavailable.
            Err(BlockTransferError::Saturated) => {
                InboundBody::Refused(Code::REQUEST_ENTITY_TOO_LARGE, None)
            }
            _ => InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None),
        };
    }
    if let Some(block) = options.q_block1 {
        let block = match block {
            Ok(block) => block,
            Err(_) => return InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None),
        };
        let incoming = crate::storage::RxBlockOpt::QBlock1.incoming_with_options(
            parsed,
            peer,
            block,
            options.size1,
            options.request_tag,
        );
        if matches!(incoming, Err(BlockTransferError::Overflow)) {
            return InboundBody::Refused(Code::REQUEST_ENTITY_TOO_LARGE, None);
        }
        let progress =
            incoming.and_then(|incoming| engine.apply_incoming(incoming, parsed.payload()));
        return match progress {
            Ok(IncomingProgress::Written(progress)) if progress.complete() => {
                let _ = engine.note_q_receive(progress.id(), now_ms);
                InboundBody::Complete(progress.id())
            }
            Ok(IncomingProgress::Written(progress)) => {
                #[cfg(feature = "oscore")]
                if let Some(request) = oscore_request {
                    engine.remember_qblock1_request(progress.id(), parsed.token(), request);
                }
                let transfer = engine
                    .note_q_receive(progress.id(), now_ms)
                    .or_else(|| engine.rx_body_transfer(progress.id()));
                qblock1_wait(transfer.as_ref(), parsed.ty(), block, false)
            }
            Ok(IncomingProgress::Duplicate(id)) => {
                #[cfg(feature = "oscore")]
                if let Some(request) = oscore_request {
                    engine.remember_qblock1_request(id, parsed.token(), request);
                }
                engine
                    .with_rx_body_transfer(id, |transfer| {
                        qblock1_wait(Some(transfer), parsed.ty(), block, true)
                    })
                    .unwrap_or(InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None))
            }
            Ok(IncomingProgress::OutsideWindow(id)) if parsed.ty() == Type::NonConfirmable => {
                let capacity = engine.capacities().rx_body_bytes.unwrap_or(0);
                let checked = engine.with_rx_body_transfer(id, |transfer| {
                    transfer.validate_q1_future(block, parsed.payload().len(), capacity)?;
                    Ok::<_, BlockTransferError>(transfer.q_receive().is_none())
                });
                match checked {
                    Some(Ok(arm)) => {
                        #[cfg(feature = "oscore")]
                        if let Some(request) = oscore_request {
                            engine.remember_qblock1_request(id, parsed.token(), request);
                        }
                        // Future traffic is not body progress and cannot reset
                        // an armed recovery's finite retry budget.
                        if arm {
                            let _ = engine.note_q_receive(id, now_ms);
                        }
                        InboundBody::QWait(None)
                    }
                    Some(Err(BlockTransferError::Overflow)) => {
                        InboundBody::Refused(Code::REQUEST_ENTITY_TOO_LARGE, None)
                    }
                    _ => InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None),
                }
            }
            Ok(IncomingProgress::OutsideWindow(_)) => {
                InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None)
            }
            Err(BlockTransferError::MissingBlock) => InboundBody::None,
            Err(BlockTransferError::NoBodyPools) => InboundBody::Refused(Code::BAD_OPTION, None),
            Err(BlockTransferError::Overflow) => InboundBody::Refused(
                Code::REQUEST_ENTITY_TOO_LARGE,
                engine
                    .capacities()
                    .rx_body_bytes
                    .and_then(|n| u32::try_from(n).ok()),
            ),
            Err(BlockTransferError::Saturated) => {
                InboundBody::Refused(Code::REQUEST_ENTITY_TOO_LARGE, None)
            }
            Err(_) => InboundBody::Refused(Code::REQUEST_ENTITY_INCOMPLETE, None),
        };
    }
    InboundBody::None
}

// An empty ACK acknowledges a CON payload without promising a complete
// body. NON Continue is only due after a whole MAX_PAYLOADS_SET is present.
// A duplicate repeats that Continue only for the block that completed the set.
fn qblock1_wait<K: OwnedToken>(
    transfer: Option<&crate::storage::BlockTransfer<K>>,
    ty: Type,
    block: BlockValue,
    duplicate: bool,
) -> InboundBody {
    let next = transfer
        .filter(|_| ty == Type::NonConfirmable)
        .and_then(|transfer| {
            let num = if duplicate {
                transfer.q_continue_for(block.num())?
            } else {
                if transfer.window_mask() != 0 {
                    return None;
                }
                transfer.window_base().checked_sub(1)?
            };
            BlockValue::new(num, true, transfer.szx()).ok()
        });
    InboundBody::QWait(next)
}

/// Admit the authenticated inner packet under both profile and runtime limits.
/// Only a client retaining full datagrams needs plaintext in the RX slot.
/// `received_len` is the occupied outer wire length validated at this slot.
pub(crate) fn admit_plaintext_rx<Mem, E>(
    engine: &mut Engine<Mem>,
    rx: SlotId,
    wire: &[u8],
    peer: Endpoint,
    received_len: usize,
    retain: bool,
) -> Result<(), Error<E>>
where
    Mem: Storage + DatagramSlots,
{
    if wire.len() > Mem::RX_DATAGRAM_BYTES {
        let _ = engine.release_rx(rx);
        return Err(Error::Message(SlotMessageError::Encode(
            EncodeError::BufferTooSmall,
        )));
    }
    let result = if retain {
        engine.write_rx(rx, wire, peer).map(|_| ())
    } else if wire.len() > received_len {
        // A shorter inner packet already fits wherever its outer packet fit.
        match engine.storage_mut().rx_payload_mut(rx) {
            Some(slot) if wire.len() <= slot.len() => Ok(()),
            Some(_) => Err(SlotError::LengthExceedsSlot),
            None => Err(SlotError::NotOccupied),
        }
    } else {
        Ok(())
    };
    if let Err(error) = result {
        let _ = engine.release_rx(rx);
        return Err(Error::Slot(error));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_qblock_recover_io_async, bound(crate::app::async_server::ProtocolIo), calls(completion_time => async_server::completion_time_async, admission::send_control_packet => admission::send_control_packet_async, client::recover_qblock2 => client::recover_qblock2_async, oscore::send_qblock1_recover => oscore::send_qblock1_recover_async), methods(send_owned_packet => send_owned_packet_async))]
fn send_qblock_recover<Mem, T, const CALLS: usize, const REQUESTS: usize>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    inbox: &mut client::ClientInbox<CALLS, Mem::Token>,
    lives: &mut client::ClientLives<CALLS, Mem::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    now_ms: u64,
    recover: QBlockRecover<Mem::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots + Exchanges + ObserveSlots,
    T: DatagramIo,
{
    if recover.role() == BlockRole::IncomingQBlock2
        && client::recover_qblock2(engine, io, inbox, lives, ids, oscore, now_ms, recover)?
    {
        return Ok(());
    }
    // Protected recovery requires an authenticated request binding. Advanced
    // body state without one must never fall back to unprotected traffic.
    #[cfg(feature = "oscore")]
    if oscore::is_active(oscore) {
        return oscore::send_qblock1_recover(engine, io, ids, oscore, now_ms, recover);
    }
    match recover.role() {
        BlockRole::IncomingQBlock2 => {
            let mid = ids.next_for(engine, io, now_ms)?;
            let Some(tx) = engine.acquire_tx() else {
                return Err(Error::Saturated);
            };
            if let Err(e) =
                engine.encode_q_block2_recover_tx(recover, tx, Type::NonConfirmable, Code::GET, mid)
            {
                let _ = engine.release_tx(tx);
                return Err(Error::Block(e));
            }
            engine.send_owned_packet(io, tx).map_err(Error::from)
        }
        BlockRole::IncomingQBlock1 => {
            let mut nums = [0u32; 16];
            let n = recover.copy_missing_nums(&mut nums);
            let meta = SendResponse {
                dest: recover.key().endpoint(),
                ty: Type::NonConfirmable,
                mid: ids.next_for(engine, io, now_ms)?,
                token: recover.key().token(),
                no_response: NoResponse::DEFAULT,
                block2: None,
                q_block2: None,
                q_request: None,
                block1: None,
                oscore: oscore::no_request(),
                request: Code::GET,
            };
            let mid = meta.mid;
            admission::send_control_packet(
                engine,
                io,
                now_ms,
                meta,
                &Response::missing_blocks(nums.into_iter().take(n)),
                oscore,
                dedup_closed,
            )?;
            let accepted_ms = completion_time(io, now_ms);
            let mut transfer = engine
                .rx_body_transfer(recover.id())
                .ok_or(Error::CommitAfterSend)?;
            transfer.remember_q1_report(mid, accepted_ms);
            engine
                .storage_mut()
                .set_rx_body_transfer(recover.id(), transfer)
                .map_err(|_| Error::CommitAfterSend)
        }
        _ => Ok(()),
    }
}

/// Facts from the authenticated inner request (or the unprotected datagram).
/// Keep wire presence separate from the method's Observe semantics.
#[derive(Default)]
struct RequestOptions<'a> {
    size1: Option<Result<u32, crate::error::ValueError>>,
    request_tag: Option<&'a [u8]>,
    block1: Option<BlockValue>,
    block2: Option<BlockValue>,
    q_block2: Option<BlockValue>,
    last_q_num: u32,
    additional_q: crate::message::OptionTail<'a>,
    q_block1: Option<Result<BlockValue, crate::error::ValueError>>,
    observe: Option<Result<u32, crate::error::ValueError>>,
    no_response: Option<NoResponse>,
    proxy: bool,
    bad_option: bool,
    critical_reject: bool,
    unknown_critical: Option<crate::message::OptionNumber>,
    missing_q1_metadata: bool,
    missing_fetch_format: bool,
    valid_q_selections: bool,
}

fn request_options<'a, K: OwnedToken, const REQUESTS: usize>(
    parsed: &ParsedMessage<'a, K>,
    oscore: &oscore::Field<REQUESTS, K>,
) -> (RequestOptions<'a>, request::RequestUri<'a>) {
    use crate::message::OptionNumber;
    const SEEN_URI_HOST: u16 = 1 << 0;
    const SEEN_IF_NONE_MATCH: u16 = 1 << 1;
    const SEEN_URI_PORT: u16 = 1 << 2;
    const SEEN_OSCORE: u16 = 1 << 3;
    const SEEN_ACCEPT: u16 = 1 << 4;
    const SEEN_BLOCK1: u16 = 1 << 5;
    const SEEN_BLOCK2: u16 = 1 << 6;
    const SEEN_PROXY_URI: u16 = 1 << 7;
    const SEEN_PROXY_SCHEME: u16 = 1 << 8;

    let fetch = parsed.code() == Code::FETCH;
    let mut uri = request::RequestUri::default();
    let mut result = RequestOptions {
        valid_q_selections: true,
        ..Default::default()
    };
    let mut seen = 0u16;
    let mut format = false;
    let mut q_start = false;
    for (tail, option) in parsed.options().positioned() {
        match option.number() {
            OptionNumber::IF_MATCH => {
                if option.value().len() > 8 {
                    result.bad_option = true;
                    result.critical_reject = true;
                }
            }
            OptionNumber::URI_HOST => {
                let bad = (seen & SEEN_URI_HOST) != 0
                    || option.value().is_empty()
                    || option.value().len() > 255
                    || option.as_str().is_err();
                seen |= SEEN_URI_HOST;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::IF_NONE_MATCH => {
                let bad = (seen & SEEN_IF_NONE_MATCH) != 0 || !option.value().is_empty();
                seen |= SEEN_IF_NONE_MATCH;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::URI_PORT => {
                let bad = (seen & SEEN_URI_PORT) != 0 || option.value().len() > 2;
                seen |= SEEN_URI_PORT;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::URI_PATH | OptionNumber::URI_QUERY => {
                if option.value().len() > 255 {
                    result.bad_option = true;
                    result.critical_reject = true;
                }
                uri.record(tail, option);
            }
            OptionNumber::ACCEPT => {
                let bad = (seen & SEEN_ACCEPT) != 0 || option.value().len() > 2;
                seen |= SEEN_ACCEPT;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::PROXY_URI => {
                let bad = (seen & SEEN_PROXY_URI) != 0
                    || option.value().is_empty()
                    || option.value().len() > 1034
                    || option.as_str().is_err();
                seen |= SEEN_PROXY_URI;
                result.proxy = true;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::PROXY_SCHEME => {
                let bad = (seen & SEEN_PROXY_SCHEME) != 0
                    || option.value().is_empty()
                    || option.value().len() > 255
                    || option.as_str().is_err();
                seen |= SEEN_PROXY_SCHEME;
                result.proxy = true;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::NO_RESPONSE if result.no_response.is_none() => {
                result.no_response =
                    Some(NoResponse::decode(option.value()).unwrap_or(NoResponse::DEFAULT));
            }
            OptionNumber::REQUEST_TAG => {
                // RFC 9175 permits proxies to append tags. The first is a
                // lookup hint. RequestBinding retains the complete list.
                result.bad_option |= option.value().len() > 8;
                result.request_tag.get_or_insert(option.value());
            }
            OptionNumber::CONTENT_FORMAT => {
                result.bad_option |= fetch && (format || option.as_uint16().is_err());
                format = true;
            }
            OptionNumber::SIZE1 if result.size1.is_none() => result.size1 = Some(option.as_uint()),
            OptionNumber::OBSERVE if result.observe.is_none() => {
                result.observe = Some(crate::message::decode_observe(option.value()));
            }
            OptionNumber::OSCORE => {
                let bad = (seen & SEEN_OSCORE) != 0
                    || option.value().len() > 255
                    || !oscore::is_active(oscore);
                seen |= SEEN_OSCORE;
                result.bad_option |= bad;
                result.critical_reject |= bad;
            }
            OptionNumber::BLOCK1 => {
                if (seen & SEEN_BLOCK1) != 0 {
                    result.bad_option = true;
                    result.critical_reject = true;
                } else {
                    seen |= SEEN_BLOCK1;
                    result.block1 = option.as_block().ok();
                    if result.block1.is_none() {
                        result.bad_option = true;
                        result.critical_reject = true;
                    }
                }
            }
            OptionNumber::BLOCK2 => {
                if (seen & SEEN_BLOCK2) != 0 {
                    result.bad_option = true;
                    result.critical_reject = true;
                } else {
                    seen |= SEEN_BLOCK2;
                    result.block2 = option.as_block().ok();
                    if result.block2.is_none() {
                        result.bad_option = true;
                        result.critical_reject = true;
                    }
                }
            }
            OptionNumber::Q_BLOCK1 => {
                let block = option.as_block();
                let bad = result.q_block1.is_some() || block.is_err();
                result.bad_option |= bad;
                result.critical_reject |= bad;
                result.q_block1.get_or_insert(block);
            }
            OptionNumber::Q_BLOCK2 => {
                let Ok(value) = option.as_block() else {
                    result.bad_option = true;
                    result.critical_reject = true;
                    continue;
                };
                result.bad_option |= value.is_bert();
                result.valid_q_selections &= result.q_block2.is_none_or(|first| {
                    value.num() > result.last_q_num && value.szx() == first.szx()
                });
                result.last_q_num = value.num();
                if result.q_block2.is_some() && result.additional_q.is_empty() {
                    result.additional_q = tail;
                }
                result.q_block2.get_or_insert(value);
                q_start |= value.more()
                    && value.num() % u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS) == 0;
            }
            number if number.is_critical() && !number.is_known() => {
                result.unknown_critical.get_or_insert(number);
                result.bad_option = true;
                result.critical_reject = true;
            }
            _ => {}
        }
    }
    result.bad_option |= ((result.block1.is_some() || result.block2.is_some())
        && (result.q_block1.is_some() || result.q_block2.is_some()))
        || (!result.additional_q.is_empty() && (result.observe.is_some() || q_start));
    result.missing_q1_metadata = result.q_block1.is_some()
        && (result.request_tag.is_none() || !result.size1.is_some_and(|value| value.is_ok()));
    result.missing_fetch_format = fetch && !format;
    (result, uri)
}

#[cfg(test)]
fn bad_option_request<K: OwnedToken, const REQUESTS: usize>(
    parsed: &ParsedMessage<'_, K>,
    oscore: &oscore::Field<REQUESTS, K>,
) -> bool {
    request_options(parsed, oscore).0.bad_option
}

// All Block and Q-Block option numbers follow OSCORE in wire order.
fn mixes_block_and_qblock(options: crate::message::Options<'_>) -> bool {
    use crate::message::OptionNumber as N;
    let (mut classic, mut q) = (false, false);
    for option in options {
        match option.number() {
            N::BLOCK1 | N::BLOCK2 => classic = true,
            N::Q_BLOCK1 | N::Q_BLOCK2 => q = true,
            number if number > N::Q_BLOCK2 => break,
            _ => {}
        }
        if classic && q {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn valid_q_selections(parsed: &ParsedMessage<'_, impl OwnedToken>) -> bool {
    let mut previous: Option<BlockValue> = None;
    for value in parsed.q_block2() {
        let Ok(value) = value else {
            return false;
        };
        if previous.is_some_and(|last| value.num() <= last.num() || value.szx() != last.szx()) {
            return false;
        }
        previous = Some(value);
    }
    true
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_token_capacity_async, bound(crate::app::async_server::ProtocolIo), calls(send_token_capacity_refusal => send_token_capacity_refusal_async, oscore::send_token_capacity_refusal => oscore::send_token_capacity_refusal_async))]
fn dispatch_token_capacity<Mem, T, const REQUESTS: usize>(
    engine: &mut Engine<Mem>,
    mut scratch: impl response::DispatchScratch,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    oscore_checkpoint: &mut oscore::CheckpointState,
    checkpoint_commit: &mut Option<&mut oscore::CheckpointCommit<'_>>,
    dedup_closed: &mut Option<DedupClosed>,
    now_ms: u64,
    peer: Endpoint,
    rx: SlotId,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    let mut scratch = scratch.packet();
    let n = match copy_rx(engine, rx, scratch.as_mut()) {
        Ok(n) => n,
        Err(e) => {
            let _ = engine.release_rx(rx);
            return Err(e);
        }
    };
    let request =
        crate::message::extended::decode(&scratch.as_ref()[..n]).expect("validated RX packet");
    // The validated view still borrows the entire original token.
    let protected = request
        .options()
        .any(|option| option.number() == crate::message::OptionNumber::OSCORE);
    let outcome = if protected {
        #[cfg(feature = "oscore")]
        {
            oscore::send_token_capacity_refusal(
                engine,
                io,
                ids,
                now_ms,
                peer,
                request,
                oscore,
                oscore_checkpoint,
                checkpoint_commit,
                dedup_closed,
            )
        }
        #[cfg(not(feature = "oscore"))]
        {
            let _ = (oscore_checkpoint, checkpoint_commit, dedup_closed);
            Ok(())
        }
    } else if oscore::is_active(oscore) {
        // Attached contexts and association-only policy reject application
        // traffic without OSCORE before any capacity response is emitted.
        Ok(())
    } else {
        send_token_capacity_refusal(engine, io, ids, request, peer, now_ms)
    };
    let _ = engine.release_rx(rx);
    outcome
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_rx_io_async, bound(crate::app::async_server::ProtocolIo), calls(dispatch_token_capacity => dispatch_token_capacity_async, oscore_inbound_error => oscore_inbound_error_async, send_empty_ack => send_empty_ack_async, send_empty_rst => send_empty_rst_async, send_empty => send_empty_async, replay_con_request => replay_con_request_async, client::complete_client => client::complete_client_async, client::continue_qblock1_ack => client::continue_qblock1_ack_async, dispatch_request => dispatch_request_async))]
fn dispatch_rx<
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const DEFERRED: usize,
    const CALLS: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    mut scratch: impl response::DispatchScratch,
    io: &mut T,
    site: &Site<N, Mem::Token>,
    inbox: &mut client::ClientInbox<CALLS, Mem::Token>,
    lives: &mut client::ClientLives<CALLS, Mem::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    oscore_checkpoint: &mut oscore::CheckpointState,
    checkpoint_commit: &mut Option<&mut oscore::CheckpointCommit<'_>>,
    echo_policy: Option<EchoPolicy>,
    dedup_closed: &mut Option<DedupClosed>,
    full_responses: bool,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    deferred_lifetime_ms: u64,
    dispatch: Option<&mut AppDispatch<'_, Mem::Token>>,
    now_ms: u64,
    rx: SlotId,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: DatagramIo,
{
    let Some(peer) = engine.rx_endpoint(rx) else {
        let _ = engine.release_rx(rx);
        return Ok(());
    };

    enum Ingress<K: OwnedToken> {
        AccessError(SlotError),
        Malformed,
        TooLarge,
        TokenCapacity,
        EmptyControl {
            is_ack: bool,
            mid: MessageId,
        },
        RouteReject,
        Packet {
            peer: Endpoint,
            layout: crate::message::MessageLayout<K>,
            n: usize,
            ty: Type,
            code: Code,
            mid: MessageId,
            token: K,
            is_empty: bool,
            has_oscore: bool,
            outer_mixed_block: bool,
        },
    }

    let ingress = match engine.access_rx(rx) {
        Err(e) => Ingress::AccessError(e),
        Ok(access) => {
            let bytes = access.as_bytes();
            let n = bytes.len();
            if n > Mem::RX_DATAGRAM_BYTES {
                Ingress::TooLarge
            } else {
                match crate::message::extended::decode(bytes) {
                    Err(_) => Ingress::Malformed,
                    Ok(request) => match request.retain_token::<Mem::Token>() {
                        Err(_) => Ingress::TokenCapacity,
                        Ok(parsed) => {
                            if parsed.is_empty_ack_or_rst() {
                                Ingress::EmptyControl {
                                    is_ack: parsed.is_empty_ack(),
                                    mid: parsed.message_id(),
                                }
                            } else {
                                #[cfg(feature = "oscore")]
                                let routed_peer = if parsed.is_empty() {
                                    Some(peer)
                                } else {
                                    oscore.inbound_route(peer, &parsed).ok()
                                };
                                #[cfg(not(feature = "oscore"))]
                                let routed_peer = Some(peer);
                                match routed_peer {
                                    Some(routed_peer) => {
                                        let mut outer_options = parsed.options();
                                        let has_oscore = outer_options
                                            .by_ref()
                                            .take_while(|option| {
                                                option.number()
                                                    <= crate::message::OptionNumber::OSCORE
                                            })
                                            .any(|option| {
                                                option.number()
                                                    == crate::message::OptionNumber::OSCORE
                                            });
                                        let outer_mixed_block =
                                            has_oscore && mixes_block_and_qblock(outer_options);
                                        Ingress::Packet {
                                            peer: routed_peer,
                                            layout: parsed.layout(n),
                                            n,
                                            ty: parsed.ty(),
                                            code: parsed.code(),
                                            mid: parsed.message_id(),
                                            token: parsed.token(),
                                            is_empty: parsed.is_empty(),
                                            has_oscore,
                                            outer_mixed_block,
                                        }
                                    }
                                    None => Ingress::RouteReject,
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    let (peer, layout, n, ty, code, mid, token, has_oscore, outer_mixed_block) = match ingress {
        Ingress::AccessError(e) => {
            let _ = engine.release_rx(rx);
            return Err(e.into());
        }
        Ingress::TooLarge => {
            let _ = engine.release_rx(rx);
            return Err(Error::Message(SlotMessageError::Slot(
                SlotError::LengthExceedsSlot,
            )));
        }
        Ingress::Malformed => {
            Metrics::inc(&mut engine.metrics_mut().rx_error);
            let _ = engine.release_rx(rx);
            return Ok(());
        }
        Ingress::RouteReject => {
            let _ = engine.release_rx(rx);
            return Ok(());
        }
        Ingress::TokenCapacity => {
            return dispatch_token_capacity(
                engine,
                scratch,
                io,
                ids,
                oscore,
                oscore_checkpoint,
                checkpoint_commit,
                dedup_closed,
                now_ms,
                peer,
                rx,
            );
        }
        Ingress::EmptyControl { is_ack, mid } => {
            let route = control_route(engine, deferred, peer, mid, now_ms);
            let ControlRoute::Delivery(peer, exchange, pending_tx, observation) = route else {
                if !is_ack && route == ControlRoute::Unclaimed {
                    let result = reject_retained_q_observe(engine, deferred, peer, mid, now_ms);
                    let result = match result {
                        Ok(false) => reject_q2_repair(engine, ids, peer, mid, now_ms),
                        other => other,
                    };
                    // RFC 9177 §4.3. Protected uploads retain their bounded
                    // retry timer on unauthenticated Reset.
                    if matches!(result, Ok(false)) && !oscore::is_active(oscore) {
                        engine.reject_q1_report(peer, mid, now_ms);
                    }
                    let _ = engine.release_rx(rx);
                    return result.map(|_| ()).map_err(Error::Slot);
                }
                let _ = engine.release_rx(rx);
                return Ok(());
            };
            engine.set_rx_endpoint(rx, peer)?;
            if !is_ack {
                if let Err(error) = deferred.reject_observe_attempt(engine, mid, peer, now_ms) {
                    let _ = engine.release_rx(rx);
                    return Err(error.into());
                }
                client::complete_client_rst(engine, inbox, lives, oscore, mid, peer);
            }
            if let Some(tx) = engine.match_empty_control(is_ack, mid, peer, pending_tx) {
                let _ = engine.release_tx(tx);
                if let Err(error) = control_q_observe(engine, peer, mid, is_ack) {
                    let _ = engine.release_rx(rx);
                    return Err(error.into());
                }
                if is_ack
                    && let Some(entry) = exchange.and_then(|slot| engine.exchange_entry(slot))
                    && let Err(error) = client::continue_qblock1_ack(
                        engine,
                        io,
                        inbox,
                        lives,
                        ids,
                        oscore,
                        now_ms,
                        &Call::new(entry.token(), peer),
                    )
                {
                    let _ = engine.release_rx(rx);
                    return Err(error);
                }
            }
            if is_ack {
                let _ = engine.ack_observe_con(mid, peer);
            } else if let Some(observation) = observation {
                // Delayed RST: retire the exact current packet before detaching its
                // relation. A pinned packet refuses with both owners intact.
                if let Some(interest) = engine.superseded_observe_notify(mid, peer)
                    && let Some(hold_mid) = interest.notify_hold().and_then(|hold| hold.con_mid())
                    && let Some(tx) = engine.lookup_owned_con(hold_mid, peer)
                    && let Err(error) = engine.release_tx(tx)
                {
                    let _ = engine.release_rx(rx);
                    return Err(error.into());
                }
                // RST identifies a server notification by MID and endpoint. Its
                // request reference belongs to the removed server interest;
                // outgoing client bindings may independently use the same Token.
                // Reuse the time-checked match. A new exchange may now
                // have the same MID as a long-lived relation's old NON.
                if let Some(key) = engine.with_observe_interest(observation, |row| row.key())
                    && let Some(interest) = engine.take_observe(key)
                {
                    release_observe_response_body(engine, interest);
                }
            }
            let _ = engine.release_rx(rx);
            return Ok(());
        }
        Ingress::Packet {
            peer,
            layout,
            n,
            ty,
            code,
            mid,
            token,
            is_empty,
            has_oscore,
            outer_mixed_block,
        } => {
            engine.set_rx_endpoint(rx, peer)?;
            if is_empty {
                let outcome = if ty == Type::Confirmable {
                    send_empty_rst(engine, io, peer, mid)
                } else {
                    Ok(())
                };
                let _ = engine.release_rx(rx);
                return outcome;
            }
            (
                peer,
                layout,
                n,
                ty,
                code,
                mid,
                token,
                has_oscore,
                outer_mixed_block,
            )
        }
    };

    // Keep accepted pending work independent of expiring ACK-cache rows.
    // Check the authenticated request's retained outer identity before OSCORE
    // replay rejection; duplicates never invoke application work again.
    if code.is_request() && deferred.has_request(peer, mid) {
        let outcome = if ty == Type::Confirmable {
            send_empty_ack(engine, io, peer, mid)
        } else {
            Ok(())
        };
        let _ = engine.release_rx(rx);
        return outcome;
    }

    // Dedup keys the *outer* Message ID + peer. OSCORE CON retransmit
    // must replay the cached protected ACK before unprotect, or the
    // replay window consumes the Partial IV and the client never ACKs.
    if (code.is_request() || code.is_response()) && ty == Type::Confirmable {
        match replay_con_request(engine, io, peer, mid, code, now_ms, dedup_closed) {
            Replay::Hit(outcome) => {
                let _ = engine.release_rx(rx);
                return outcome;
            }
            Replay::Miss => {}
        }
    }

    // Match the Outer routing identity before OSCORE consumes a binding or
    // advances recipient replay/notification state. Inner authentication cannot
    // replace the Call's endpoint and piggybacked-ACK matching rules.
    let outer_target = if oscore::is_active(oscore) && has_oscore && !code.is_request() {
        let Some(target) = client::response_target_parts(engine, token, ty, code, mid, peer) else {
            // An unmatched separate CON needs a reset so the sender can release NSTART.
            let outcome = if ty == Type::Confirmable {
                send_empty_rst(engine, io, peer, mid)
            } else {
                Ok(())
            };
            let _ = engine.release_rx(rx);
            return outcome;
        };
        Some(target)
    } else {
        None
    };

    // RFC 9177 §4.1: Block and Q-Block on the Outer side are 4.02 before
    // the ciphertext is treated as a body. Inner options are still sealed.
    if outer_mixed_block {
        // Plaintext 4.02: the ciphertext is not a request this response can
        // protect, and the outer options are already not one body.
        let outcome = send_empty(
            engine,
            io,
            peer,
            Message::new(Type::Acknowledgement, Code::BAD_OPTION, mid).with_token(token),
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }

    let mut scratch = scratch.packet();
    // The retained RX packet supplies ciphertext while dispatch scratch is
    // reused for plaintext. No second profile-sized buffer spans a send.
    #[cfg(feature = "oscore")]
    let (parsed, oscore_req, response_state, plaintext) = if has_oscore {
        let opened = {
            let access = engine.access_rx(rx)?;
            // RX bytes have not changed since full validation above.
            let outer = layout.bind(access.as_bytes()).expect("retained RX length");
            oscore::inbound(oscore, oscore_checkpoint, peer, &outer, || scratch.as_mut())
        };
        if let Err(error) = oscore_checkpoint.flush(oscore, checkpoint_commit) {
            let _ = engine.release_rx(rx);
            return Err(error);
        }
        match opened {
            Ok(Some((inner, wire, request, state))) => {
                let plaintext = if inner.code().is_request() {
                    admit_plaintext_rx(engine, rx, wire, peer, n, false)?;
                    None
                } else {
                    Some((wire, n))
                };
                (inner, Some(request), state, plaintext)
            }
            Ok(None) => {
                let copied = match copy_rx(engine, rx, scratch.as_mut()) {
                    Ok(copied) => copied,
                    Err(e) => {
                        let _ = engine.release_rx(rx);
                        return Err(e);
                    }
                };
                (
                    layout
                        .bind(&scratch.as_ref()[..copied])
                        .expect("unchanged RX length"),
                    oscore::no_request(),
                    oscore::ResponseState::None,
                    None,
                )
            }
            Err(_) => {
                // Protected processing failures are silent, including response
                // authentication and replay failures; never answer ciphertext.
                let _ = engine.release_rx(rx);
                return Ok(());
            }
        }
    } else {
        let copied = match copy_rx(engine, rx, scratch.as_mut()) {
            Ok(copied) => copied,
            Err(e) => {
                let _ = engine.release_rx(rx);
                return Err(e);
            }
        };
        let parsed = layout
            .bind(&scratch.as_ref()[..copied])
            .expect("unchanged RX length");
        // Without an OSCORE option inbound only checks the security policy;
        // its lazy output owner is never initialized.
        let opened = if oscore::is_active(oscore) {
            oscore::inbound(oscore, oscore_checkpoint, peer, &parsed, || &mut [])
        } else {
            Ok(None)
        };
        if let Err(error) = oscore_checkpoint.flush(oscore, checkpoint_commit) {
            let _ = engine.release_rx(rx);
            return Err(error);
        }
        if let Err(error) = opened {
            let outcome =
                oscore_inbound_error(engine, io, ids, &parsed, peer, now_ms, error, dedup_closed);
            let _ = engine.release_rx(rx);
            return outcome;
        }
        (
            parsed,
            oscore::no_request(),
            oscore::ResponseState::None,
            None,
        )
    };
    #[cfg(not(feature = "oscore"))]
    let (parsed, oscore_req, response_state, plaintext) = {
        let _ = (n, has_oscore);
        let copied = match copy_rx(engine, rx, scratch.as_mut()) {
            Ok(copied) => copied,
            Err(e) => {
                let _ = engine.release_rx(rx);
                return Err(e);
            }
        };
        let parsed = layout
            .bind(&scratch.as_ref()[..copied])
            .expect("unchanged RX length");
        if let Err(error) = oscore_checkpoint.flush(oscore, checkpoint_commit) {
            let _ = engine.release_rx(rx);
            return Err(error);
        }
        (
            parsed,
            oscore::no_request(),
            oscore::ResponseState::None,
            None,
        )
    };

    if !parsed.code().is_request() {
        // Opening a response preserves its type, MID and token. Dispatch still
        // holds the engine and has not changed its exchange or Observe rows.
        let target = outer_target
            .or_else(|| client::response_target(engine, &parsed, peer))
            .or_else(|| {
                if oscore::is_active(oscore) {
                    None
                } else {
                    client::q1_response_target(engine, lives, &parsed, peer)
                }
            });
        let matched = target.map(|target| {
            client::MatchedResponse::new(
                target,
                &parsed,
                lives,
                inbox,
                peer,
                now_ms,
                oscore::is_active(oscore),
            )
        });
        let mut cache_ack = false;
        let outcome = client::complete_client(
            engine,
            io,
            inbox,
            lives,
            ids,
            oscore,
            oscore_checkpoint,
            response_state,
            full_responses,
            now_ms,
            peer,
            &parsed,
            matched.as_ref(),
            plaintext,
            rx,
            &mut cache_ack,
        );
        // Only a successfully admitted response has earned an ACK replay.
        // A failed initial ACK must retry admission, not skip delivery.
        if outcome.is_ok() && cache_ack {
            remember_empty_ack(
                engine,
                peer,
                parsed.message_id(),
                now_ms,
                parsed.code(),
                dedup_closed,
            );
        }
        return outcome;
    }

    dispatch_request(
        engine,
        io,
        site,
        ids,
        oscore,
        echo_policy,
        dedup_closed,
        deferred,
        deferred_lifetime_ms,
        dispatch,
        now_ms,
        rx,
        peer,
        &parsed,
        oscore_req,
    )
}

#[derive(Clone, Copy)]
enum SimpleReply {
    BadOption(Option<crate::message::OptionNumber>),
    ProxyingNotSupported,
    BadRequest,
    ServiceUnavailable,
    Continue,
    Echo(EchoDecision),
    InboundRefused(Code),
}

enum StagedSimpleReply {
    None,
    EmptyAck,
    Pinned(SlotId),
    Finish(SlotId),
}

#[allow(clippy::too_many_arguments)]
fn stage_simple_reply<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    mut meta: SendResponse<'_, S::Token>,
    reply: SimpleReply,
    now_ms: u64,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<StagedSimpleReply, Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let response = match reply {
        SimpleReply::BadOption(unknown) => Response::bad_option(unknown),
        SimpleReply::ProxyingNotSupported => {
            Response::titled_problem(Code::PROXYING_NOT_SUPPORTED, "Proxying Not Supported")
        }
        SimpleReply::BadRequest => Response::bad_request(),
        SimpleReply::ServiceUnavailable => Response::service_unavailable(),
        SimpleReply::Continue => Response::new(Code::CONTINUE),
        SimpleReply::Echo(decision) => unauthorized_echo(decision),
        SimpleReply::InboundRefused(code) => Response::titled_problem(
            code,
            match code {
                Code::REQUEST_ENTITY_INCOMPLETE => "Request Entity Incomplete",
                Code::REQUEST_ENTITY_TOO_LARGE => "Request Entity Too Large",
                _ => "Block Transfer Rejected",
            },
        ),
    };
    response.validate().map_err(Error::Response)?;
    if meta.no_response.suppresses(response.code()) {
        return match meta.ty {
            Type::Confirmable => {
                remember_empty_ack(
                    engine,
                    meta.dest,
                    meta.mid,
                    now_ms,
                    meta.request,
                    dedup_closed,
                );
                Ok(StagedSimpleReply::EmptyAck)
            }
            Type::NonConfirmable | Type::Acknowledgement | Type::Reset => {
                Ok(StagedSimpleReply::None)
            }
        };
    }
    if response.code() == Code::CONTINUE || response.code() == Code::REQUEST_ENTITY_INCOMPLETE {
        if meta.ty == Type::NonConfirmable {
            meta.mid = ids.next_for(engine, io, now_ms)?;
        }
        return Ok(
            match admission::stage_control_packet::<S, T, REQUESTS>(
                engine,
                now_ms,
                meta,
                &response,
                oscore,
                dedup_closed,
            )? {
                Some(tx) => StagedSimpleReply::Finish(tx),
                None => StagedSimpleReply::None,
            },
        );
    }
    let ty = match meta.ty {
        Type::Confirmable => Type::Acknowledgement,
        Type::NonConfirmable => Type::NonConfirmable,
        Type::Acknowledgement | Type::Reset => return Ok(StagedSimpleReply::None),
    };
    if ty == Type::NonConfirmable {
        meta.mid = ids.next_for(engine, io, now_ms)?;
    }
    let stage_borrowed = |engine: &mut Engine<S>,
                          oscore: &mut oscore::Field<REQUESTS, S::Token>,
                          dedup_closed: &mut Option<DedupClosed>|
     -> Result<StagedSimpleReply, Error<T::Error>> {
        if meta.q_block2.is_some() {
            return Err(Error::Block(BlockTransferError::MissingIdentity));
        }
        let (tx, selected_block) =
            encode_borrowed_classic::<S, T, REQUESTS>(engine, &meta, &response, ty, oscore)?;
        let keep = if selected_block && ty == Type::Acknowledgement {
            remember_tx_reply(
                engine,
                tx,
                meta.dest,
                meta.mid,
                meta.ty,
                now_ms,
                meta.request,
                dedup_closed,
            )
        } else {
            KeepTx::No
        };
        Ok(match keep {
            KeepTx::Yes => StagedSimpleReply::Pinned(tx),
            KeepTx::No => StagedSimpleReply::Finish(tx),
        })
    };
    if response.payload().len() >= engine.capacities().tx_datagram_bytes
        && (!oscore::is_active(oscore)
            || (oscore::has_request(meta.oscore) && oscore::route_allowed(oscore, meta.dest)))
    {
        return stage_borrowed(engine, oscore, dedup_closed);
    }
    let Some(tx) = acquire_tx_or_evict(engine) else {
        return Err(Error::Saturated);
    };
    match encode_response(
        engine,
        meta.dest,
        tx,
        ty,
        meta.mid,
        meta.token,
        &response,
        response.payload(),
        None,
        meta.block1,
        oscore,
        meta.oscore,
    ) {
        Ok(()) => Ok(
            match remember_tx_reply(
                engine,
                tx,
                meta.dest,
                meta.mid,
                meta.ty,
                now_ms,
                meta.request,
                dedup_closed,
            ) {
                KeepTx::Yes => StagedSimpleReply::Pinned(tx),
                KeepTx::No => StagedSimpleReply::Finish(tx),
            },
        ),
        Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
            let _ = engine.release_tx(tx);
            stage_borrowed(engine, oscore, dedup_closed)
        }
        Err(error) => {
            let _ = engine.release_tx(tx);
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_simple_reply_async, bound(crate::app::async_server::ProtocolIo), calls(send_empty_ack => send_empty_ack_async, send_pinned_tx => send_pinned_tx_async, finish_send => finish_send_async))]
fn send_simple_reply<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    meta: SendResponse<'_, S::Token>,
    reply: SimpleReply,
    now_ms: u64,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    match stage_simple_reply(engine, io, ids, meta, reply, now_ms, oscore, dedup_closed)? {
        StagedSimpleReply::None => Ok(()),
        StagedSimpleReply::EmptyAck => send_empty_ack(engine, io, meta.dest, meta.mid),
        StagedSimpleReply::Pinned(tx) => send_pinned_tx(engine, io, tx, meta.dest),
        StagedSimpleReply::Finish(tx) => finish_send(engine, io, tx, meta.dest, None),
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_request_async, bound(crate::app::async_server::ProtocolIo), calls(admission::send_refusal => admission::send_refusal_async, send_simple_reply => send_simple_reply_async, send_empty_ack => send_empty_ack_async, send_empty_rst => send_empty_rst_async, dispatch_retained_followup => dispatch_retained_followup_async, dispatch_deferred_followup => dispatch_deferred_followup_async, dispatch_site_handler => dispatch_site_handler_async))]
fn dispatch_request<
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    site: &Site<N, Mem::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    echo_policy: Option<EchoPolicy>,
    dedup_closed: &mut Option<DedupClosed>,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    deferred_lifetime_ms: u64,
    dispatch: Option<&mut AppDispatch<'_, Mem::Token>>,
    now_ms: u64,
    rx: SlotId,
    peer: Endpoint,
    parsed: &ParsedMessage<'_, Mem::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: DatagramIo,
{
    let parsed = *parsed;
    let (options, uri) = request_options(&parsed, oscore);
    // RFC 7252 §§4.3, 5.4.1, 5.4.3 and 5.4.5. Reject an unrecognized,
    // out-of-range, or supernumerary critical option before proxy or
    // resource dispatch (Reset for NON, 4.02 Bad Option for CON).
    let no_response = options.no_response.unwrap_or(NoResponse::DEFAULT);
    if options.unknown_critical.is_some() || options.critical_reject {
        if parsed.ty() == Type::NonConfirmable {
            let outcome = send_empty_rst(engine, io, peer, parsed.message_id());
            let _ = engine.release_rx(rx);
            return outcome;
        }
        let meta = SendResponse {
            dest: peer,
            ty: parsed.ty(),
            mid: parsed.message_id(),
            token: parsed.token(),
            no_response,
            block2: None,
            q_block2: None,
            q_request: None,
            block1: None,
            oscore: oscore_req,
            request: parsed.code(),
        };
        let outcome = send_simple_reply(
            engine,
            io,
            ids,
            meta,
            SimpleReply::BadOption(options.unknown_critical),
            now_ms,
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }
    // Origin: Proxy-Uri / Proxy-Scheme MUST 5.05 (RFC 7252 §5.10.2).
    // Before the site so a missing Uri-Path is not 4.04.
    if options.proxy {
        let meta = SendResponse {
            dest: peer,
            ty: parsed.ty(),
            mid: parsed.message_id(),
            token: parsed.token(),
            no_response,
            block2: None,
            q_block2: None,
            q_request: None,
            block1: None,
            oscore: oscore_req,
            request: parsed.code(),
        };
        let outcome = send_simple_reply(
            engine,
            io,
            ids,
            meta,
            SimpleReply::ProxyingNotSupported,
            now_ms,
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }
    // Known-stack critical check and OSCORE-without-context run here,
    // before Site::dispatch. `knowledge/rfcs/rfc7252.txt` §5.4.1;
    // `knowledge/rfcs/rfc8613.txt` §8.2 (option 9 with no context).
    // Q-Block1 and Q-Block2 are a pair (RFC 9177 §4.1). Check configured
    // support before a side effect, independently of current pool occupancy.
    let unsupported_q = (options.q_block1.is_some() || options.q_block2.is_some()) && {
        let caps = engine.capacities();
        caps.tx_body_slots.unwrap_or(0) == 0 || caps.rx_body_slots.unwrap_or(0) == 0
    };
    if unsupported_q && parsed.ty() == Type::NonConfirmable {
        let _ = engine.release_rx(rx);
        return Ok(());
    }
    if options.bad_option || unsupported_q {
        let meta = SendResponse {
            dest: peer,
            ty: parsed.ty(),
            mid: parsed.message_id(),
            token: parsed.token(),
            no_response,
            block2: None,
            q_block2: None,
            q_request: None,
            block1: None,
            oscore: oscore_req,
            request: parsed.code(),
        };
        let outcome = send_simple_reply(
            engine,
            io,
            ids,
            meta,
            SimpleReply::BadOption(options.unknown_critical),
            now_ms,
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }
    // A bodyless request can select the result of an earlier tagged write.
    // Look up block zero too, including whole-body retries.
    let tagged_write = options.q_block2.is_some()
        && parsed.ty() == Type::NonConfirmable
        && matches!(
            parsed.code(),
            Code::POST | Code::PUT | Code::PATCH | Code::IPATCH
        )
        && options.request_tag.is_some()
        && options.observe.is_none()
        && options.block1.is_none();
    let write_lookup = tagged_write && options.q_block1.is_none() && parsed.payload().is_empty();
    let block2 = options.block2;
    let q_block2 = options.q_block2;
    let block1 = options.block1;
    let meta = SendResponse {
        dest: peer,
        ty: parsed.ty(),
        mid: parsed.message_id(),
        token: parsed.token(),
        no_response,
        block2,
        q_block2,
        q_request: None,
        block1: block1.map(UploadReply::Block1),
        oscore: oscore_req,
        request: parsed.code(),
    };

    // RFC 9177 section 4.3 requires 4.00 for missing Request-Tag or Size1.
    // Reject before admission/dispatch, preserving any existing partial body.
    // FETCH likewise requires Content-Format even for an empty selection
    // (RFC 8132 section 2.3.1). These remain later 4.00 decisions, not 4.02.
    if options.missing_q1_metadata
        || options.missing_fetch_format
        || !options.valid_q_selections
        || block2.is_some_and(BlockValue::is_bert)
        || options.block1.is_some_and(BlockValue::is_bert)
    {
        let outcome = send_simple_reply(
            engine,
            io,
            ids,
            SendResponse {
                block1: block1
                    .filter(|block| !block.is_bert())
                    .map(UploadReply::Block1),
                block2: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            SimpleReply::BadRequest,
            now_ms,
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }

    let admission = admission::admit_request(engine, &parsed, peer, &options);
    if matches!(admission, admission::RequestAdmission::Refused) {
        let outcome = admission::send_refusal(
            engine,
            io,
            ids,
            now_ms,
            SendResponse {
                block1: None,
                block2: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }

    if let Some(policy) = echo_policy {
        let decision = policy(EchoCheck {
            echo: Echo::from_message(&parsed),
            peer,
            now_ms,
            oscore_protected: oscore::is_active(oscore),
        });
        match decision {
            EchoDecision::Accept => {}
            EchoDecision::Challenge(_) | EchoDecision::Reject => {
                let outcome = send_simple_reply(
                    engine,
                    io,
                    ids,
                    meta,
                    SimpleReply::Echo(decision),
                    now_ms,
                    oscore,
                    dedup_closed,
                );
                let _ = engine.release_rx(rx);
                return outcome;
            }
        }
    }

    let assembled = assemble_inbound_body(engine, peer, now_ms, &parsed, oscore_req, &options);
    let body_owner;
    let engine = if let InboundBody::Complete(id) = assembled {
        body_owner = async_server::BodyOwner::incoming(engine, id);
        &mut *body_owner.engine
    } else {
        engine
    };

    match assembled {
        InboundBody::Continue => {
            let outcome = send_simple_reply(
                engine,
                io,
                ids,
                SendResponse {
                    block2: None,
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                SimpleReply::Continue,
                now_ms,
                oscore,
                dedup_closed,
            );
            let _ = engine.release_rx(rx);
            return outcome;
        }
        InboundBody::QWait(continue_block) => {
            let outcome = if let Some(value) = continue_block {
                send_simple_reply(
                    engine,
                    io,
                    ids,
                    SendResponse {
                        block2: None,
                        q_block2: None,
                        q_request: None,
                        block1: Some(UploadReply::QBlock1(value)),
                        ..meta
                    },
                    SimpleReply::Continue,
                    now_ms,
                    oscore,
                    dedup_closed,
                )
            } else if meta.ty == Type::Confirmable {
                // Body admission and authenticated replay state already advanced.
                // Retain the ACK before I/O so a failed send can be retried by
                // the peer without reopening the protected request.
                remember_empty_ack(
                    engine,
                    meta.dest,
                    meta.mid,
                    now_ms,
                    meta.request,
                    dedup_closed,
                );
                send_empty_ack(engine, io, meta.dest, meta.mid)
            } else {
                Ok(())
            };
            let _ = engine.release_rx(rx);
            return outcome;
        }
        InboundBody::Refused(code, limit) => {
            // Apply errors (gap, SZX mismatch, overflow, …).
            // Classic Overlap / AlreadyComplete replay 2.31 above.
            // Window holes use `send_qblock_recover` → `Response::missing_blocks`.
            // Rejecting storage is final. Echoing Block1 with M=1 would
            // signal continued collection (RFC 7959 §2.3). No smaller SZX
            // can supply a missing slot or enlarge a retained body.
            let mut meta = meta;
            if code == Code::REQUEST_ENTITY_TOO_LARGE {
                meta.block1 = limit.map(UploadReply::Size1);
            }
            let outcome = send_simple_reply(
                engine,
                io,
                ids,
                meta,
                SimpleReply::InboundRefused(code),
                now_ms,
                oscore,
                dedup_closed,
            );
            let _ = engine.release_rx(rx);
            return outcome;
        }
        InboundBody::None | InboundBody::Complete(_) => {}
    }

    let retained_condition = match assembled {
        InboundBody::Complete(id) => engine
            .with_rx_body_transfer(id, |t| t.if_none_match())
            .unwrap_or(false),
        _ => false,
    };
    let plain_read = parsed.code().is_safe()
        && (parsed.code() == Code::FETCH || parsed.payload().is_empty())
        && options.observe.is_none()
        && options.block1.is_none()
        && options.q_block1.is_none();
    let q_request = q_block2.map(|first| QBlock2Request {
        first,
        additional: options.additional_q,
        exclusion: if options.additional_q.is_empty() {
            0
        } else {
            DeferredSelection::selection_exclusion(
                &parsed,
                assembled.payload(engine, parsed.payload()),
            )
        },
        snapshot_request: (plain_read || tagged_write).then(|| parsed.selection()),
        restore_if_none_match: tagged_write
            && retained_condition
            && options
                .q_block1
                .is_some_and(|q| q.is_ok_and(|b| b.num() != 0)),
    });
    let meta = SendResponse {
        q_request: q_request.as_ref(),
        ..meta
    };

    // Follow-up blocks belong to the retained selection, not merely its Token.
    if (block2.is_some() || q_block2.is_some()) && options.observe.is_none() {
        let mismatch = engine
            .lookup_observe(ObserveKey::new(parsed.token(), peer))
            .and_then(|id| engine.observe_interest(id))
            .is_some_and(|row| {
                row.selection().is_some_and(|expected| {
                    !DeferredSelection::matches_encoded(
                        expected.bytes.get(..usize::from(expected.len)),
                        &parsed,
                        assembled.payload(engine, parsed.payload()),
                    )
                })
            });
        if mismatch {
            let outcome = send_simple_reply(
                engine,
                io,
                ids,
                SendResponse {
                    block2: None,
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                SimpleReply::BadRequest,
                now_ms,
                oscore,
                dedup_closed,
            );
            if let InboundBody::Complete(id) = assembled {
                let _ = engine.release_rx_body(id);
            }
            let _ = engine.release_rx(rx);
            return outcome;
        }
    }

    // RFC 7959 §3.4 and RFC 9177 §§4.4–4.5. A fresh token can select
    // only a unique matching representation at this peer. Q-Block2
    // NUM=0 with M clear can repair the first block, even in a list.
    let snapshot = if write_lookup
        && deferred.rows.iter().flatten().any(|row| {
            !row.completed
                && !row.snapshot.is_some()
                && row.meta.dest == peer
                && row.q_selectors.plain_stream
                && row.matches_followup(&parsed, &[], &meta)
        }) {
        // The application already owns this write, even before it has
        // produced a result. A block-zero retry must not start it again.
        RetainedSnapshot::Unavailable
    } else if write_lookup
        || (meta.block2.is_some_and(|block| block.num() > 0)
            || meta
                .q_block2
                .is_some_and(|block| block.num() > 0 || !block.more()))
            && options.observe.is_none()
            && matches!(parsed.code(), Code::GET | Code::FETCH)
            && (parsed.code() == Code::FETCH || parsed.payload().is_empty())
    {
        retained_snapshot(engine, deferred, &parsed, assembled, &meta)
    } else {
        RetainedSnapshot::NotSelected
    };
    let selects_body =
        (meta.block2.is_some() || meta.q_block2.is_some()) && options.observe.is_none();
    let owner = if matches!(snapshot, RetainedSnapshot::NotSelected) && selects_body {
        response_body_for(engine, BlockKey::new(meta.token, peer))
    } else {
        None
    };
    // A successful handler response also looks up outgoing bodies by
    // token. Omitting block options must not bypass a borrowed window.
    let busy = if selects_body {
        owner.is_some_and(|id| {
            engine
                .with_tx_body_transfer(id, |t| t.selecting_q2())
                .unwrap_or(false)
        })
    } else {
        tx_body_slots_to_scan(engine).any(|index| {
            engine
                .with_tx_body_transfer(SlotId::from_index(index), |t| {
                    t.endpoint() == peer
                        && t.token() == meta.token
                        && (t.selecting_q2() || t.temporary_q2())
                })
                .unwrap_or(false)
        })
    };
    // A repeated NON on the active selection's token must not terminate
    // the exchange with an error or postpone the remaining response sets.
    if meta.ty == Type::NonConfirmable && busy {
        if let InboundBody::Complete(id) = assembled {
            let _ = engine.release_rx_body(id);
        }
        let _ = engine.release_rx(rx);
        return Ok(());
    }
    // Even if the handler must reconstruct missing reply options, a known
    // selection mismatch must not consume or advance this token's body.
    let mut retry_plain = false;
    let owner_plain_no_meta = owner.is_some_and(|id| {
        engine
            .with_tx_body_transfer(id, |t| {
                t.plain_q_snapshot() && t.notification_metadata().is_none()
            })
            .unwrap_or(false)
    });
    let snapshot = if busy || (write_lookup && owner_plain_no_meta) {
        // A one-off selection borrows the window until its last send.
        RetainedSnapshot::Unavailable
    } else if let Some(id) = owner
        && owner_plain_no_meta
    {
        retry_plain = true;
        let transfer = engine.tx_body_transfer(id).expect("owner");
        let matches = if let Some(key) = transfer.observe_selection() {
            snapshot_matches(engine, id, &transfer, &key, &parsed, assembled, &meta)
        } else {
            meta.request == Code::GET
                && plain_q_request(&transfer, &meta)
                    .and_then(DeferredSelection::omitted_key)
                    .is_some_and(|value| Some(value) == transfer.plain_q_exclusion())
        };
        if matches {
            snapshot
        } else {
            RetainedSnapshot::WrongSelection
        }
    } else {
        snapshot
    };
    let selected_snapshot = match snapshot {
        RetainedSnapshot::Selected(id) => Some(id),
        RetainedSnapshot::NotSelected => None,
        RetainedSnapshot::Ambiguous
        | RetainedSnapshot::WrongSelection
        | RetainedSnapshot::Unavailable => {
            let reply = if matches!(snapshot, RetainedSnapshot::Unavailable) {
                SimpleReply::ServiceUnavailable
            } else {
                SimpleReply::BadRequest
            };
            let outcome = send_simple_reply(
                engine,
                io,
                ids,
                SendResponse {
                    block2: None,
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                reply,
                now_ms,
                oscore,
                dedup_closed,
            );
            if let InboundBody::Complete(id) = assembled {
                let _ = engine.release_rx_body(id);
            }
            let _ = engine.release_rx(rx);
            return outcome;
        }
    };
    // A terminal notification has no observer row, but its body still owns the
    // exact selection and response metadata until the last requested block.
    if let Some(body) = selected_snapshot.or(owner)
        && engine
            .with_tx_body_transfer(body, |transfer| {
                transfer.observe_selection().is_some() && transfer.notification_metadata().is_some()
            })
            .unwrap_or(false)
    {
        return dispatch_retained_followup(
            engine,
            io,
            ids,
            now_ms,
            rx,
            peer,
            &parsed,
            assembled,
            &options,
            meta,
            body,
            selected_snapshot,
            oscore,
            dedup_closed,
        );
    }

    // Deferred responses own a stable bounded TX snapshot. Authenticated
    // classic or bounded Q-Block2 follow-ups select it without re-running work.
    if !deferred.is_empty()
        && (meta.block2.is_some() || meta.q_block2.is_some())
        && let Some(index) = deferred.rows.iter().position(|row| {
            row.as_ref().is_some_and(|row| {
                row.can_serve_followup()
                    && row.meta.dest == peer
                    && (row.observe.is_none() || options.observe.is_none())
                    && match selected_snapshot {
                        Some(id) => row.snapshot.as_ref().is_some_and(|snap| snap.0 == id),
                        None => row.meta.token == meta.token,
                    }
            })
        })
    {
        return dispatch_deferred_followup(
            engine,
            io,
            ids,
            now_ms,
            rx,
            &parsed,
            assembled,
            meta,
            selected_snapshot,
            deferred,
            index,
            oscore,
            dedup_closed,
        );
    }

    // Without a matching owner a single block-zero selector can initiate
    // an empty write. Later ranges must not repeat an expired write.
    if write_lookup
        && options
            .q_block2
            .is_some_and(|q| q.num() != 0 || !options.additional_q.is_empty())
    {
        let outcome = send_simple_reply(
            engine,
            io,
            ids,
            SendResponse {
                q_block2: None,
                q_request: None,
                ..meta
            },
            SimpleReply::BadRequest,
            now_ms,
            oscore,
            dedup_closed,
        );
        let _ = engine.release_rx(rx);
        return outcome;
    }

    dispatch_site_handler(
        engine,
        io,
        site,
        ids,
        oscore,
        dedup_closed,
        deferred,
        deferred_lifetime_ms,
        dispatch,
        now_ms,
        rx,
        peer,
        &parsed,
        oscore_req,
        &options,
        &uri,
        no_response,
        assembled,
        admission,
        tagged_write,
        retained_condition,
        retry_plain,
        meta,
    )
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_deferred_followup_async, bound(crate::app::async_server::ProtocolIo), calls(send_simple_reply => send_simple_reply_async, issue_deferred_q => issue_deferred_q_async, issue_classic => issue_classic_async))]
fn dispatch_deferred_followup<
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    rx: SlotId,
    parsed: &ParsedMessage<'_, Mem::Token>,
    assembled: InboundBody,
    meta: SendResponse<'_, Mem::Token>,
    selected_snapshot: Option<SlotId>,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    index: usize,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: DatagramIo,
{
    // Validate against the table in place, then retain only the immutable
    // nongeneric reply metadata across sending. The table still owns the
    // snapshot on failure or cancellation; no copied row or payload is needed.
    let (body, retained, admissible) = {
        let row = deferred.rows[index].as_ref().expect("matched snapshot");
        let response::DeferredSnapshot(body, retained) =
            row.snapshot.as_ref().expect("prepared snapshot");
        let admissible = (selected_snapshot == Some(*body)
            || row.matches_followup(parsed, assembled.payload(engine, parsed.payload()), &meta))
            && (parsed.code() == Code::FETCH || parsed.payload().is_empty())
            && row.meta.q_block2.is_some() == meta.q_block2.is_some()
            && (row.observe.is_none()
                || meta
                    .block2
                    .is_none_or(|requested| engine.requested_block2(*body, requested).is_ok()));
        (*body, retained, admissible)
    };
    let outcome = 'reply: {
        if !admissible {
            send_simple_reply(
                engine,
                io,
                ids,
                meta,
                SimpleReply::BadRequest,
                now_ms,
                oscore,
                dedup_closed,
            )
        } else if meta.q_block2.is_some() {
            let response = retained.response();
            let row = deferred.rows[index].as_ref().expect("matched snapshot");
            let stream = (row.q_selectors.plain_stream && meta.q_continue()).then_some(&row.meta);
            let ty = if meta.ty == Type::Confirmable {
                Type::Acknowledgement
            } else {
                Type::NonConfirmable
            };
            match issue_deferred_q(
                engine,
                io,
                ids,
                now_ms,
                meta,
                &response,
                ty,
                body,
                DeferredQIssue::Followup(stream),
                oscore,
                dedup_closed,
            ) {
                Err(Error::Block(BlockTransferError::Gap)) => send_simple_reply(
                    engine,
                    io,
                    ids,
                    meta,
                    SimpleReply::BadRequest,
                    now_ms,
                    oscore,
                    dedup_closed,
                ),
                other => other,
            }
        } else {
            let response = retained.response();
            let ty = if meta.ty == Type::Confirmable {
                Type::Acknowledgement
            } else {
                Type::NonConfirmable
            };
            let mid = if ty == Type::Acknowledgement {
                meta.mid
            } else {
                match ids.next_for(engine, io, now_ms) {
                    Ok(mid) => mid,
                    Err(e) => break 'reply Err(e),
                }
            };
            issue_classic(
                engine,
                io,
                &meta,
                &response,
                ty,
                mid,
                body,
                None,
                true,
                Some((now_ms, dedup_closed)),
                oscore,
            )
        }
    };
    if let InboundBody::Complete(id) = assembled {
        let _ = engine.release_rx_body(id);
    }
    let _ = engine.release_rx(rx);
    deferred.expire(engine, now_ms);
    outcome
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_retained_followup_async, bound(crate::app::async_server::ProtocolIo), calls(send_simple_reply => send_simple_reply_async, issue_q_followup => issue_q_followup_async, issue_classic => issue_classic_async))]
fn dispatch_retained_followup<Mem, T, const REQUESTS: usize>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    rx: SlotId,
    peer: Endpoint,
    parsed: &ParsedMessage<'_, Mem::Token>,
    assembled: InboundBody,
    options: &RequestOptions<'_>,
    meta: SendResponse<'_, Mem::Token>,
    body: SlotId,
    selected_snapshot: Option<SlotId>,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + DedupSlots,
    T: DatagramIo,
{
    // Short-lived no_std stack dispatch enum; never stored across awaits.
    #[allow(clippy::large_enum_variant)]
    enum RetainedFollowup<'a, K: OwnedToken> {
        BadRequest,
        MetadataBounds,
        Serve {
            response: Response<'a, K>,
            q_body: bool,
            previous_mid: Option<MessageId>,
        },
    }
    let mut retained_expected;
    let retained_followup = {
        let transfer = engine
            .tx_body_transfer(body)
            .expect("matched retained body");
        let (expected, (code, format, age)) = (
            transfer.observe_selection().expect("retained selection"),
            transfer.notification_metadata().expect("retained metadata"),
        );
        retained_expected = expected;
        let matches = selected_snapshot == Some(body)
            || snapshot_matches(
                engine,
                body,
                &transfer,
                &retained_expected,
                parsed,
                assembled,
                &meta,
            );
        // Selectors are strictly increasing at one SZX. Check the largest
        // start before an ACK, payload or repair can change the live stream.
        // A fresh Continue on a retained read has its own refusal exchange.
        // The original token still uses the window acknowledgement rules.
        let past_end = meta.q_block2.is_some_and(|q| {
            q.szx() == transfer.szx()
                && (!meta.q_continue()
                    || (selected_snapshot.is_some()
                        && meta.request.is_safe()
                        && transfer.plain_q_snapshot()))
                && transfer.q2_repair().is_none()
                && !transfer.q_observe_confirmable()
                && matches!(
                    transfer.reissue_q_outgoing(options.last_q_num),
                    Err(BlockTransferError::Gap)
                )
        });
        let header_len = usize::from(transfer.plain_q_header_len());
        let header = if matches && !past_end && header_len != 0 {
            plain_q_header(
                &mut retained_expected,
                engine.storage_mut(),
                body,
                header_len,
            )
        } else {
            None
        };
        if !matches || past_end {
            RetainedFollowup::BadRequest
        } else if header_len != 0 && header.is_none() {
            RetainedFollowup::MetadataBounds
        } else {
            let response = Response::new(code)
                .retain_format(format)
                .retain_max_age(age);
            let response = match transfer.identity().as_slice() {
                Some(tag) => response.etag(tag),
                None => response,
            };
            let response = if let Some(header) = header {
                client::ReplyHeader::apply_options(response, header)
            } else {
                response
            };
            RetainedFollowup::Serve {
                response,
                q_body: meta.q_block2.is_some() && transfer.role() == BlockRole::OutgoingQBlock2,
                previous_mid: transfer.q_observe_last_mid(),
            }
        }
    };
    let outcome = match retained_followup {
        RetainedFollowup::BadRequest => send_simple_reply(
            engine,
            io,
            ids,
            SendResponse {
                block2: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            SimpleReply::BadRequest,
            now_ms,
            oscore,
            dedup_closed,
        ),
        RetainedFollowup::MetadataBounds => {
            Err(Error::Response(ResponseError::DeferredMetadataBounds))
        }
        RetainedFollowup::Serve {
            mut response,
            q_body,
            previous_mid,
        } => {
            let ty = if meta.ty == Type::Confirmable {
                Type::Acknowledgement
            } else {
                Type::NonConfirmable
            };
            let mid = if ty == Type::Acknowledgement {
                meta.mid
            } else {
                match ids.next_for(engine, io, now_ms) {
                    Ok(mid) => mid,
                    Err(error) => {
                        if let InboundBody::Complete(id) = assembled {
                            let _ = engine.release_rx_body(id);
                        }
                        let _ = engine.release_rx(rx);
                        return Err(error);
                    }
                }
            };
            let outcome = if q_body {
                let progress = NonObserveProgress {
                    engine,
                    body,
                    now_ms,
                    previous: previous_mid,
                };
                issue_q_followup(
                    progress.engine,
                    io,
                    ids,
                    now_ms,
                    SendResponse { mid, ..meta },
                    &mut response,
                    ty,
                    body,
                    oscore,
                    dedup_closed,
                )
            } else {
                issue_classic(
                    engine,
                    io,
                    &meta,
                    &response,
                    ty,
                    mid,
                    body,
                    None,
                    true,
                    Some((now_ms, dedup_closed)),
                    oscore,
                )
            };
            if outcome.is_ok()
                && engine
                    .with_tx_body_transfer(body, |current| {
                        current.q_observe_last_mid() != previous_mid
                    })
                    .unwrap_or(false)
            {
                let token = engine
                    .with_tx_body_transfer(body, |current| current.token())
                    .unwrap_or(meta.token);
                record_q_observe_sent(engine, BlockKey::new(token, peer), now_ms);
            }
            outcome
        }
    };
    if let InboundBody::Complete(id) = assembled {
        let _ = engine.release_rx_body(id);
    }
    let _ = engine.release_rx(rx);
    outcome
}

// Short-lived no_std stack dispatch enum; never stored across awaits.
#[allow(clippy::large_enum_variant)]
enum SitePrepared<'a, K: OwnedToken> {
    RefuseAdmission,
    DeferredAck {
        meta: SendResponse<'a, K>,
    },
    DeferredBusy {
        meta: SendResponse<'a, K>,
    },
    Send {
        meta: SendResponse<'a, K>,
        response: Response<'a, K>,
        has_plan: bool,
        plain_stream: bool,
    },
}

#[allow(clippy::too_many_arguments)]
fn prepare_site_handler<
    'a,
    'b,
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    site: &Site<N, Mem::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    deferred_lifetime_ms: u64,
    dispatch: Option<&mut AppDispatch<'_, Mem::Token>>,
    now_ms: u64,
    peer: Endpoint,
    parsed: ParsedMessage<'b, Mem::Token>,
    oscore_req: oscore::Request,
    options: &RequestOptions<'b>,
    uri: &request::RequestUri<'b>,
    no_response: NoResponse,
    assembled: InboundBody,
    admission: admission::RequestAdmission,
    tagged_write: bool,
    retained_condition: bool,
    meta: SendResponse<'b, Mem::Token>,
    catalog: &'a mut Option<site::LinkFormatScratch<N>>,
) -> Result<SitePrepared<'a, Mem::Token>, Error<T::Error>>
where
    'b: 'a,
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    // Validate the path once, without borrowing body storage across mutations.
    let observe_action = matches!(parsed.code(), Code::GET | Code::FETCH)
        .then_some(options.observe)
        .flatten()
        .and_then(Result::ok);
    let has_query = uri.has_query();
    let mut request = request::RequestParts::from_uri(parsed.code(), peer, *uri);
    // Body assembly changes body slots only. Packet headroom proven on entry
    // still holds here. A continuation admitted under pressure needs a fresh
    // representation only if it reaches the handler.
    // A tagged write can produce a multi-block result. Check after serving
    // existing owners, before applying a new effect that needs a reply slot.
    if (matches!(admission, admission::RequestAdmission::Continuation)
        && admission::refuse_dispatch(engine))
        || (tagged_write && !reply_body_available(engine))
    {
        // Authenticated cancellation can release its relation under pressure,
        // even when the accompanying fresh representation cannot be admitted.
        let cancel = request.is_ok() && observe_action == Some(1);
        if cancel {
            let key = ObserveKey::new(parsed.token(), peer);
            retire_terminal_response(engine, parsed.token(), peer)?;
            deferred.supersede_observe(engine, key)?;
            if let Some(interest) = engine
                .lookup_observe(key)
                .and_then(|id| engine.observe_interest(id))
            {
                retire_suppressed_observe(engine, interest)?;
            }
        }
        return Ok(SitePrepared::RefuseAdmission);
    }

    let mut selection = RequestSelection::default();
    let request_plan = request.as_ref().ok().map(|parts| {
        let selection_supported = observe_action == Some(0)
            && selection
                .get_or_encode(engine, &parsed, assembled)
                .is_some();
        ObservePlan::from_request(
            site,
            &parts.view(parsed),
            options,
            observe_action,
            has_query,
            selection_supported,
        )
    });
    // RFC 7959 section 2.6 observes the entire resource and starts every
    // notification at its first block. NUM is not an observed subresource.
    let meta = if request_plan
        .is_some_and(|plan| plan.register && plan.registration_supported && plan.has_source)
    {
        SendResponse {
            block2: meta
                .block2
                .map(|b| BlockValue::new(0, false, b.szx()).expect("validated Block2")),
            ..meta
        }
    } else {
        meta
    };
    if request_plan.is_some_and(|plan| plan.register || plan.deregister) {
        retire_terminal_response(engine, parsed.token(), peer)?;
        deferred.supersede_observe(engine, ObserveKey::new(parsed.token(), peer))?;
    }
    let deferred_observe = request_plan
        .filter(|plan| {
            plan.register
                && plan.has_source
                && !plan.resource.is_none()
                && plan.registration_supported
                && !no_response.suppresses(Code::CONTENT)
        })
        .map(|plan| DeferredObserve {
            resource: plan.resource,
            attempted: None,
            failed_mid: None,
        });
    let can_defer = DEFERRED != 0
        && dispatch.is_some()
        && deferred_lifetime_ms != 0
        && (options.observe.is_none() || deferred_observe.is_some());
    let plain_stream = if can_defer && let Some((request, restore)) = meta.plain_q_stream_request()
    {
        // An oversized plain key must not fall back to the narrower Observe
        // selection, which can omit a Request-Tag or validator.
        selection.encoded =
            Some(DeferredSelection::plain_q(request, restore).ok_or(EncodeError::BufferTooSmall));
        true
    } else {
        false
    };
    let selection_supported = can_defer
        && selection
            .get_or_encode(engine, &parsed, assembled)
            .is_some();
    let q_selectors = selection_supported
        .then(|| DeferredQSelectors::from_request(meta.q_request))
        .flatten()
        .map(|mut selectors| {
            selectors.plain_stream = plain_stream;
            selectors
        });
    let deferred_candidate = if selection_supported && q_selectors.is_some() {
        deferred.candidate(ids, io).map_err(Error::Identity)?
    } else {
        None
    };
    let plan = request_plan.unwrap_or_else(ObservePlan::idle);
    let mut response = {
        let body = match assembled {
            InboundBody::Complete(id) => engine.rx_body_payload(id),
            InboundBody::None
            | InboundBody::Continue
            | InboundBody::QWait(_)
            | InboundBody::Refused(..) => None,
        };
        match &mut request {
            Ok(parts) => {
                parts.set_handler_context(body, oscore.association(peer), retained_condition);
                let request = parts.view(parsed);
                match dispatch {
                    Some(dispatch) => {
                        dispatch(request, deferred_candidate.map(|(_, handle)| handle))
                    }
                    None => site.dispatch_with_catalog(request, || {
                        catalog
                            .get_or_insert_with(site::LinkFormatScratch::<N>::new)
                            .as_mut()
                    }),
                }
            }
            Err(
                request::PathError::BadUtf8
                | request::PathError::EmptySegment
                | request::PathError::DotSegment,
            ) => Response::titled_problem(Code::BAD_REQUEST, "Bad Request"),
            Err(request::PathError::TooLong) => {
                Response::titled_problem(Code::NOT_FOUND, "Not Found")
            }
        }
    };
    if response.is_deferred() {
        if let Some(candidate) = deferred_candidate {
            // Record before sending ACK: a failed send cannot cause durable work
            // to be dispatched twice when the request is retransmitted.
            deferred.insert(
                candidate,
                SendResponse {
                    dest: meta.dest,
                    ty: meta.ty,
                    mid: meta.mid,
                    token: meta.token,
                    no_response: meta.no_response,
                    block2: meta.block2,
                    q_block2: meta.q_block2,
                    q_request: None,
                    block1: meta.block1,
                    oscore: meta.oscore,
                    request: meta.request,
                },
                now_ms.saturating_add(deferred_lifetime_ms),
                *selection
                    .get_or_encode(engine, &parsed, assembled)
                    .expect("admitted selection"),
                q_selectors.expect("admitted selectors"),
                deferred_observe,
            );
            return Ok(SitePrepared::DeferredAck { meta });
        }
        return Ok(SitePrepared::DeferredBusy { meta });
    }
    response.validate().map_err(Error::Response)?;
    let observe_selection = if plan.register {
        selection.get_or_encode(engine, &parsed, assembled)
    } else {
        None
    };
    if plan.register || plan.deregister || plan.delete {
        apply_observe(
            engine,
            now_ms,
            peer,
            &mut response,
            plan,
            observe_selection,
            oscore_req,
        )?;
    } else {
        response.clear_observe();
    }
    Ok(SitePrepared::Send {
        meta,
        response,
        has_plan: request_plan.is_some(),
        plain_stream,
    })
}

fn retained_observe_selection<S: Storage + BodySlots>(
    engine: &Engine<S>,
    parsed: &ParsedMessage<'_, S::Token>,
    assembled: InboundBody,
    meta: &SendResponse<'_, S::Token>,
    has_plan: bool,
    plain_stream: bool,
) -> Option<crate::storage::ObserveSelection> {
    if !has_plan {
        return None;
    }
    if plain_stream {
        return meta
            .plain_q_stream_request()
            .and_then(|(request, restore)| DeferredSelection::plain_q(request, restore))
            .map(DeferredSelection::stored);
    }
    RequestSelection::default()
        .get_or_encode(engine, parsed, assembled)
        .copied()
        .map(DeferredSelection::stored)
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(dispatch_site_handler_async, bound(crate::app::async_server::ProtocolIo), calls(admission::send_refusal => admission::send_refusal_async, send_separate => send_separate_async, send_response => send_response_async, send_simple_reply => send_simple_reply_async, send_empty_ack => send_empty_ack_async))]
fn dispatch_site_handler<
    Mem,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<Mem>,
    io: &mut T,
    site: &Site<N, Mem::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, Mem::Token>,
    dedup_closed: &mut Option<DedupClosed>,
    deferred: &mut DeferredTable<DEFERRED, Mem::Token, Snap>,
    deferred_lifetime_ms: u64,
    dispatch: Option<&mut AppDispatch<'_, Mem::Token>>,
    now_ms: u64,
    rx: SlotId,
    peer: Endpoint,
    parsed: &ParsedMessage<'_, Mem::Token>,
    oscore_req: oscore::Request,
    options: &RequestOptions<'_>,
    uri: &request::RequestUri<'_>,
    no_response: NoResponse,
    assembled: InboundBody,
    admission: admission::RequestAdmission,
    tagged_write: bool,
    retained_condition: bool,
    retry_plain: bool,
    meta: SendResponse<'_, Mem::Token>,
) -> Result<(), Error<T::Error>>
where
    Mem: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + Exchanges + DedupSlots,
    T: DatagramIo,
{
    let parsed = *parsed;
    enum PostSend<K: OwnedToken> {
        Done,
        RefuseAdmission,
        DeferredAck {
            meta: SendResponse<'static, K>,
        },
        DeferredBusy {
            meta: SendResponse<'static, K>,
        },
        Saturated {
            has_plan: bool,
            plain_stream: bool,
            ty: Type,
            token: K,
            dest: Endpoint,
            mid: MessageId,
            no_response: NoResponse,
            oscore: oscore::Request,
            request: Code,
        },
        IdentityMismatch {
            has_plan: bool,
            plain_stream: bool,
            token: K,
            observed: bool,
            code: Code,
            format: Option<ContentFormat>,
            max_age: Option<u32>,
        },
        Sent {
            has_plan: bool,
            plain_stream: bool,
            token: K,
            observed: bool,
            code: Code,
            format: Option<ContentFormat>,
            max_age: Option<u32>,
        },
    }
    let mut err_outcome: Option<Error<T::Error>> = None;
    let post = {
        let mut catalog = None;
        match prepare_site_handler(
            engine,
            io,
            site,
            ids,
            oscore,
            deferred,
            deferred_lifetime_ms,
            dispatch,
            now_ms,
            peer,
            parsed,
            oscore_req,
            options,
            uri,
            no_response,
            assembled,
            admission,
            tagged_write,
            retained_condition,
            meta,
            &mut catalog,
        ) {
            Err(error) => {
                err_outcome = Some(error);
                PostSend::Done
            }
            Ok(SitePrepared::RefuseAdmission) => PostSend::RefuseAdmission,
            Ok(SitePrepared::DeferredAck { meta }) => PostSend::DeferredAck {
                meta: SendResponse {
                    q_request: None,
                    ..meta
                },
            },
            Ok(SitePrepared::DeferredBusy { meta }) => PostSend::DeferredBusy {
                meta: SendResponse {
                    q_request: None,
                    ..meta
                },
            },
            Ok(SitePrepared::Send {
                meta,
                response,
                has_plan,
                plain_stream,
            }) => {
                let outcome = if response.is_separate() {
                    send_separate(
                        engine,
                        io,
                        ids,
                        now_ms,
                        meta,
                        &response,
                        oscore,
                        dedup_closed,
                        false,
                    )
                } else {
                    send_response(
                        engine,
                        io,
                        ids,
                        meta,
                        &response,
                        now_ms,
                        oscore,
                        dedup_closed,
                    )
                };
                let code = response.code();
                let format = response.format();
                let max_age = response.max_age_secs();
                let observed = response.observe_seq().is_some();
                if matches!(&outcome, Err(Error::Block(BlockTransferError::Saturated)))
                    && matches!(meta.request, Code::GET | Code::FETCH)
                    && !observed
                    && code.is_success()
                {
                    let acknowledged = response.is_separate() && !meta.needs_q_transfer(&response);
                    PostSend::Saturated {
                        has_plan,
                        plain_stream,
                        ty: if acknowledged {
                            Type::NonConfirmable
                        } else {
                            meta.ty
                        },
                        token: meta.token,
                        dest: meta.dest,
                        mid: meta.mid,
                        no_response: meta.no_response,
                        oscore: meta.oscore,
                        request: meta.request,
                    }
                } else if matches!(
                    &outcome,
                    Err(Error::Block(BlockTransferError::IdentityMismatch))
                ) && code.is_success()
                    && retry_plain
                {
                    PostSend::IdentityMismatch {
                        has_plan,
                        plain_stream,
                        token: meta.token,
                        observed,
                        code,
                        format,
                        max_age,
                    }
                } else {
                    if let Err(error) = outcome {
                        err_outcome = Some(error);
                    }
                    PostSend::Sent {
                        has_plan,
                        plain_stream,
                        token: meta.token,
                        observed,
                        code,
                        format,
                        max_age,
                    }
                }
            }
        }
    };
    let outcome = match post {
        PostSend::Done => Err(err_outcome.expect("prepared error")),
        PostSend::RefuseAdmission => admission::send_refusal(
            engine,
            io,
            ids,
            now_ms,
            SendResponse {
                block1: None,
                block2: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            oscore,
            dedup_closed,
        ),
        PostSend::DeferredAck { meta } => {
            if meta.ty == Type::Confirmable {
                let outcome = send_empty_ack(engine, io, peer, meta.mid);
                if outcome.is_ok() {
                    remember_empty_ack(engine, peer, meta.mid, now_ms, meta.request, dedup_closed);
                }
                outcome
            } else {
                Ok(())
            }
        }
        PostSend::DeferredBusy { meta } => send_simple_reply(
            engine,
            io,
            ids,
            meta,
            SimpleReply::ServiceUnavailable,
            now_ms,
            oscore,
            dedup_closed,
        ),
        PostSend::Saturated {
            has_plan,
            plain_stream,
            ty,
            token,
            dest,
            mid,
            no_response,
            oscore: req_oscore,
            request,
        } => {
            let outcome = admission::send_refusal(
                engine,
                io,
                ids,
                now_ms,
                SendResponse {
                    dest,
                    ty,
                    mid,
                    token,
                    no_response,
                    block1: None,
                    block2: None,
                    q_block2: None,
                    q_request: None,
                    oscore: req_oscore,
                    request,
                },
                oscore,
                dedup_closed,
            );
            let retained =
                retain_q_observe_selection(engine, BlockKey::new(token, peer), |engine| {
                    retained_observe_selection(
                        engine,
                        &parsed,
                        assembled,
                        &meta,
                        has_plan,
                        plain_stream,
                    )
                })
                .map_err(Error::Slot);
            outcome.and(retained)
        }
        PostSend::IdentityMismatch {
            has_plan,
            plain_stream,
            token,
            observed,
            code,
            format,
            max_age,
        } => {
            let outcome = send_simple_reply(
                engine,
                io,
                ids,
                SendResponse {
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                SimpleReply::ServiceUnavailable,
                now_ms,
                oscore,
                dedup_closed,
            );
            let retained =
                retain_q_observe_selection(engine, BlockKey::new(token, peer), |engine| {
                    retained_observe_selection(
                        engine,
                        &parsed,
                        assembled,
                        &meta,
                        has_plan,
                        plain_stream,
                    )
                })
                .and_then(|()| {
                    retain_classic_observe_selection(
                        engine,
                        BlockKey::new(token, peer),
                        observed,
                        code,
                        format,
                        max_age,
                        |engine| {
                            retained_observe_selection(
                                engine,
                                &parsed,
                                assembled,
                                &meta,
                                has_plan,
                                plain_stream,
                            )
                        },
                    )
                })
                .map_err(Error::Slot);
            if outcome.is_ok() && observed {
                record_q_observe_sent(engine, BlockKey::new(token, peer), now_ms);
            }
            outcome.and(retained)
        }
        PostSend::Sent {
            has_plan,
            plain_stream,
            token,
            observed,
            code,
            format,
            max_age,
        } => {
            let outcome = match err_outcome {
                Some(error) => Err(error),
                None => Ok(()),
            };
            let retained =
                retain_q_observe_selection(engine, BlockKey::new(token, peer), |engine| {
                    // Terminal Q bodies can outlive the observer. Even a failed send must
                    // update their selection; invalid paths still clear it as before.
                    retained_observe_selection(
                        engine,
                        &parsed,
                        assembled,
                        &meta,
                        has_plan,
                        plain_stream,
                    )
                })
                .and_then(|()| {
                    retain_classic_observe_selection(
                        engine,
                        BlockKey::new(token, peer),
                        observed,
                        code,
                        format,
                        max_age,
                        |engine| {
                            retained_observe_selection(
                                engine,
                                &parsed,
                                assembled,
                                &meta,
                                has_plan,
                                plain_stream,
                            )
                        },
                    )
                })
                .map_err(Error::Slot);
            if outcome.is_ok() && observed {
                record_q_observe_sent(engine, BlockKey::new(token, peer), now_ms);
            }
            outcome.and(retained)
        }
    };
    if let InboundBody::Complete(id) = assembled {
        let _ = engine.release_rx_body(id);
    }
    let _ = engine.release_rx(rx);
    outcome
}

#[derive(Clone, Copy)]
struct ObservePlan<K: OwnedToken = crate::message::Token> {
    register: bool,
    registration_supported: bool,
    no_response: NoResponse,
    block2_max_szx: Option<u8>,
    q_block2: bool,
    deregister: bool,
    delete: bool,
    has_source: bool,
    token: K,
    resource: ObserveResource,
}

impl<K: OwnedToken> ObservePlan<K> {
    fn idle() -> Self {
        Self {
            register: false,
            registration_supported: false,
            no_response: NoResponse::DEFAULT,
            block2_max_szx: None,
            q_block2: false,
            deregister: false,
            delete: false,
            has_source: false,
            token: K::EMPTY,
            resource: ObserveResource::NONE,
        }
    }

    fn from_request<const N: usize>(
        site: &Site<N, K>,
        request: &Request<'_, K>,
        options: &RequestOptions<'_>,
        observe_action: Option<u32>,
        has_query: bool,
        selection_supported: bool,
    ) -> Self {
        if options.observe.is_none() && request.method() != Some(Method::Delete) {
            return Self {
                token: request.token(),
                ..Self::idle()
            };
        }
        let resource = site.observe_resource(request.path());
        let source = site.observe_source(resource);
        let selected = matches!(source, Some(routing::SnapshotSource::Selected(_)));
        Self {
            register: observe_action == Some(0),
            no_response: options.no_response.unwrap_or(NoResponse::DEFAULT),
            // Classic notifications start at NUM0. Q registration can select an initial range.
            registration_supported: selection_supported
                && options.block2.is_none_or(|b| !b.is_bert())
                && (selected || (request.method() == Some(Method::Get) && !has_query)),
            block2_max_szx: options
                .block2
                .or(options.q_block2)
                .filter(|b| !b.is_bert())
                .map(|b| b.szx()),
            q_block2: options.q_block2.is_some(),
            deregister: observe_action == Some(1),
            delete: request.method() == Some(Method::Delete),
            has_source: source.is_some(),
            token: request.token(),
            resource,
        }
    }
}

fn apply_observe<S: Storage + ObserveSlots + BodySlots + PendingCons>(
    engine: &mut Engine<S>,
    now_ms: u64,
    peer: Endpoint,
    response: &mut Response<'_, S::Token>,
    plan: ObservePlan<S::Token>,
    selection: Option<&DeferredSelection>,
    oscore_req: oscore::Request,
) -> Result<(), crate::storage::SlotError> {
    let key = ObserveKey::new(plan.token, peer);

    let opted = response.observe_seq().is_some() || plan.has_source;
    response.clear_observe();
    let previous = if plan.deregister || plan.register {
        // Retire only this relation's current notification before replacing its
        // row. A pinned TX refuses without detaching the old row or body.
        if let Some(interest) = engine
            .lookup_observe(key)
            .and_then(|id| engine.observe_interest(id))
            && let Some(mid) = interest.notify_hold().and_then(|hold| hold.con_mid())
            && let Some(tx) = engine.lookup_owned_con(mid, peer)
        {
            engine.release_tx(tx)?;
        }
        engine.take_observe(key)
    } else {
        None
    };
    if let Some(interest) = previous {
        release_observe_response_body(engine, interest);
    }
    if plan.register
        && plan.registration_supported
        && !plan.no_response.suppresses(Code::CONTENT)
        && response.code().is_success()
        && opted
    {
        // Re-registration replaces scheduling and protection state, but the
        // same Token/resource must retain ordering across that replacement.
        let sequence = previous
            .filter(|interest| interest.resource() == plan.resource)
            .map_or(0, |interest| interest.seq().wrapping_add(1) & 0x00ff_ffff);
        let interest = ObserveInterest::new(plan.token, peer)
            .with_seq(sequence)
            .with_resource(plan.resource)
            .with_block2_max_szx(plan.block2_max_szx)
            .with_q_block2(plan.q_block2)
            .with_no_response(plan.no_response)
            .with_selection(selection.copied().map(DeferredSelection::stored));
        let mut interest = initial_observe_format(interest, response, None);
        if let Some(crate::storage::ObserveNotifyHold::Non { until_ms, .. }) =
            previous.and_then(|row| row.notify_hold())
            && until_ms > now_ms
        {
            interest.retain_non_deadline(until_ms);
        }
        #[cfg(feature = "oscore")]
        let interest = interest.with_oscore(oscore_req);
        #[cfg(not(feature = "oscore"))]
        let _ = oscore_req;
        if engine.insert_observe(interest).is_some() {
            let max_age = response.max_age_secs().unwrap_or(DEFAULT_MAX_AGE_SECS);
            let _ = engine.refresh_observe_max_age(key, now_ms, max_age, None);
            response.set_observe(sequence);
        } else {
            response.clear_observe();
        }
    }
    if plan.delete && response.code().is_success() {
        let _ = engine.mark_observe_resource_deleted(plan.resource);
    }
    Ok(())
}

fn initial_observe_format<K: OwnedToken>(
    interest: ObserveInterest<K>,
    response: &Response<'_, K>,
    attempted_format: Option<Option<ContentFormat>>,
) -> ObserveInterest<K> {
    if response.code() != Code::VALID || response.format().is_some() {
        return interest.with_content_format(response.format());
    }
    if let Some(format) = attempted_format {
        return interest.with_content_format(format);
    }
    // A validation response need not repeat cached representation metadata.
    // Accept can bind its format; otherwise the resource must keep its cached
    // format invariant and the first Content supplies the observable binding.
    let accept = interest.selection().and_then(|selection| {
        crate::message::decode_with_token::<K>(&selection.bytes[..usize::from(selection.len)])
            .ok()?
            .accept()?
            .ok()
    });
    match accept {
        Some(format) => interest.with_content_format(Some(format)),
        None => interest.with_unbound_format(),
    }
}

fn bind_observe_format<S: Storage + ObserveSlots>(
    engine: &mut Engine<S>,
    interest: ObserveInterest<S::Token>,
    code: Code,
    format: Option<ContentFormat>,
) -> Result<(), crate::storage::SlotError> {
    if !interest.format_unbound() || !code.is_success() || (code == Code::VALID && format.is_none())
    {
        return Ok(());
    }
    let id = engine
        .lookup_observe(interest.key())
        .ok_or(crate::storage::SlotError::NotOccupied)?;
    let current = engine
        .observe_interest(id)
        .ok_or(crate::storage::SlotError::NotOccupied)?;
    let result = engine
        .storage_mut()
        .set_observe_interest(id, current.with_content_format(format));
    if result.is_err() {
        // A possibly visible representation must not leave an unbound relation
        // able to send another format after a failed metadata commit.
        engine.take_observe(interest.key());
    }
    result
}

// Cancellation can follow a committed Q packet while a later send is pending.
// Save the delivery before releasing the temporary response body.
type OutgoingVisibility<'a, S> = (&'a mut bool, fn(&mut Engine<S>, SlotId, u64));

fn release_interrupted_q_update<S: Storage + ObserveSlots + BodySlots>(
    engine: &mut Engine<S>,
    body: SlotId,
    accepted_at: u64,
) {
    retain_interrupted_q_update(engine, body, accepted_at);
    let _ = engine.release_tx_body(body);
}

fn retain_interrupted_q_update<S: Storage + ObserveSlots + BodySlots>(
    engine: &mut Engine<S>,
    body: SlotId,
    accepted_at: u64,
) {
    let Some(transfer) = engine.tx_body_transfer(body) else {
        return;
    };
    let Some(mid) = transfer.q_observe_last_mid() else {
        return;
    };
    let Some((code, format, _)) = transfer.notification_metadata() else {
        return;
    };
    let key = ObserveKey::new(transfer.key().token(), transfer.endpoint());
    let Some(interest) = engine
        .lookup_observe(key)
        .and_then(|id| engine.observe_interest(id))
    else {
        return;
    };
    if bind_observe_format(engine, interest, code, format).is_ok()
        && code.is_success()
        && !transfer.q_observe_confirmable()
        && engine
            .record_observe_notify(key, accepted_at, mid, false)
            .is_some()
    {
        // A visible serial cannot be rolled back to resend a different value.
        // Leave one pending update behind the accepted packet's pacing hold.
        engine.signal_observe(key);
    }
}

#[allow(clippy::too_many_arguments)]
fn supersede_notification<
    S,
    T,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
    const REQUESTS: usize,
    const DEFERRED: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    site: &Site<N, S::Token>,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    deferred: &DeferredTable<DEFERRED, S::Token, Snap>,
    now_ms: u64,
    pending: crate::storage::PendingCon,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots,
    T: crate::storage::DatagramTransport,
{
    let interest = (0..engine.capacities().observe_entries).find_map(|index| {
        let row = engine.observe_interest(SlotId::from_index(index))?;
        (!row.key().is_client()
            && row.is_pending()
            && row.endpoint() == pending.endpoint()
            && row.notify_hold().and_then(|hold| hold.con_mid()) == Some(pending.message_id()))
        .then_some(row)
    });
    let Some(interest) = interest else {
        return Ok(());
    };
    // Finish the immutable Q representation before replacing its epoch/type.
    if response_body_for(engine, BlockKey::new(interest.token(), interest.endpoint()))
        .and_then(|id| engine.tx_body_transfer(id))
        .is_some_and(|body| {
            body.q_observe_confirmable()
                && (!body.is_complete() || body.q_observe_pending_mid().is_some())
        })
    {
        return Ok(());
    }
    if deferred.blocks_observe(interest.key()) {
        return Ok(());
    }
    let mut response = if interest.is_deleted() {
        Response::not_found()
    } else {
        let Some(source) = site.observe_source(interest.resource()) else {
            return Ok(());
        };
        let Some(response) = source.snapshot(&interest, oscore.association(interest.endpoint()))
        else {
            return Ok(());
        };
        response
    };
    response.validate().map_err(Error::Response)?;
    if response.code().is_success()
        && !interest.content_format_matches(response.code(), response.format())
    {
        response = Response::new(Code::NOT_ACCEPTABLE);
    }
    if interest.suppresses(response.code()) {
        retire_suppressed_observe(engine, interest)?;
        return Ok(());
    }
    let terminal = !response.code().is_success();
    let previous_body =
        response_body_for(engine, BlockKey::new(interest.token(), interest.endpoint()));
    if interest.superseded_con_mids().len() == usize::from(Transmission::MAX_RETRANSMIT) {
        return Err(Error::Saturated);
    }
    let mid = ids.next_for(engine, io, now_ms)?;
    let mut replacement = interest
        .supersede_con(now_ms, mid)
        .ok_or(Error::Saturated)?;
    if interest.format_unbound()
        && response.code().is_success()
        && (response.code() != Code::VALID || response.format().is_some())
    {
        replacement = replacement.with_content_format(response.format());
    }
    response = if terminal {
        response.without_observe()
    } else {
        response.observe(replacement.seq())
    };
    let mut wire = S::TxScratch::default();
    let preferred = interest.block2_max_szx();
    let oversized =
        !terminal && preferred.is_some_and(|szx| response.payload().len() > (1usize << (szx + 4)));
    let staged = if oversized {
        Err(Error::Message(SlotMessageError::Encode(
            EncodeError::BufferTooSmall,
        )))
    } else {
        stage_observe_replacement(
            oscore,
            interest,
            mid,
            &response,
            None,
            response.payload(),
            wire.as_mut(),
        )
    };
    let mut body = None;
    let n = match staged {
        Ok(n) => n,
        Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
            let Some(capacity) = engine.capacities().tx_body_bytes else {
                return Err(Error::Message(SlotMessageError::Encode(
                    EncodeError::BufferTooSmall,
                )));
            };
            let key = response_block_key(interest.token(), interest.endpoint(), &response)?;
            let maximum = preferred.unwrap_or(BlockValue::SZX_MAX);
            let mut encoded = None;
            for szx in (0..=maximum).rev() {
                let mut transfer = crate::storage::BlockTransfer::outgoing(
                    key,
                    BlockRole::OutgoingBlock2,
                    response.payload().len(),
                    szx,
                    capacity,
                )
                .map_err(Error::Block)?;
                transfer.remember_notification(
                    response.code(),
                    response.format(),
                    response.max_age_secs(),
                );
                transfer.retain_observe_selection(interest.selection().copied());
                transfer.expire_terminal_at(
                    now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
                );
                let (block, offset, len) = transfer.issue_outgoing().map_err(Error::Block)?;
                match stage_observe_replacement(
                    oscore,
                    interest,
                    mid,
                    &response,
                    Some(block),
                    &response.payload()[offset..offset + len],
                    wire.as_mut(),
                ) {
                    Ok(n) => {
                        body = Some(transfer);
                        encoded = Some(n);
                        break;
                    }
                    Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall)))
                        if szx > 0 => {}
                    Err(error) => return Err(error),
                }
            }
            encoded.expect("finite SZX staging returns at zero")
        }
        Err(error) => return Err(error),
    };
    if body.is_none()
        && let Some(id) = previous_body
        && engine.tx_body_is_pinned(id)
    {
        return Err(Error::Slot(crate::storage::SlotError::Pinned));
    }
    let commit = if let Some(transfer) = body {
        engine.storage_mut().replace_observe_body(
            pending,
            interest,
            replacement,
            &wire.as_ref()[..n],
            previous_body,
            transfer,
            response.payload(),
            response.static_payload(),
        )
    } else {
        engine.supersede_observe_con(pending, interest, replacement, &wire.as_ref()[..n])
    };
    commit.map_err(|error| match error {
        crate::storage::PendingReplaceError::Slot(slot) => Error::Slot(slot),
        crate::storage::PendingReplaceError::Body(error) => Error::Block(error),
        crate::storage::PendingReplaceError::Unsupported => Error::ObserveSupersessionUnsupported,
        _ => Error::Saturated,
    })?;
    #[cfg(feature = "diagnostics")]
    if body.is_some() {
        crate::storage::WorkMetrics::add(&mut engine.work_metrics_mut().raw_tx_copied_bytes, n);
        crate::storage::WorkMetrics::add(
            &mut engine.work_metrics_mut().block_tx_staged_bytes,
            response.payload().len(),
        );
    }
    if body.is_none() {
        release_observe_response_body(engine, interest);
    }
    if terminal {
        // The pending packet retains delivery/retry ownership after the relation
        // ends. Old notification ACKs cannot acknowledge its new Message ID.
        let _ = engine.take_observe(interest.key());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stage_observe_replacement<K: OwnedToken, E, const REQUESTS: usize>(
    oscore: &mut oscore::Field<REQUESTS, K>,
    interest: ObserveInterest<K>,
    mid: MessageId,
    response: &Response<'_, K>,
    block: Option<BlockValue>,
    payload: &[u8],
    wire: &mut [u8],
) -> Result<usize, Error<E>> {
    let cf = response.format().map(crate::ContentFormat::encode);
    let age = response.max_age_secs().map(EncodedUint::new);
    let seq = response.observe_seq().map(encode_uint);
    let block = block.map(|block| block.encode());
    let mut options = OptionsBuilder::<5>::new();
    let filled = (|| -> Result<(), EncodeError> {
        if let Some(tag) = response.etag_bytes() {
            push_opt(&mut options, Opt::etag(tag))?;
        }
        if let Some(ref seq) = seq {
            push_opt(&mut options, Opt::observe(seq))?;
        }
        if let Some(ref cf) = cf {
            push_opt(&mut options, Opt::content_format(cf))?;
        }
        if let Some(ref age) = age {
            push_opt(&mut options, Opt::max_age(age))?;
        }
        if let Some(ref block) = block {
            push_opt(&mut options, Opt::block2(block))?;
        }
        Ok(())
    })();
    filled.map_err(|error| Error::Message(SlotMessageError::Encode(error)))?;
    let message = Message::new(Type::Confirmable, response.code(), mid)
        .with_token(interest.token())
        .with_options(options.as_slice())
        .with_payload(payload);
    oscore::stage_notification(
        oscore,
        interest.endpoint(),
        oscore::request_from_interest(interest),
        &message,
        wire,
    )
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(notify_engine_async, bound(crate::app::async_server::ProtocolIo), calls(send_notification => send_notification_async))]
fn notify_engine<
    S,
    T,
    Snap: response::DeferredSnapshotSlot,
    const REQUESTS: usize,
    const DEFERRED: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    now_ms: u64,
    resource: ObserveResource,
    response: &Response<'_, S::Token>,
    confirmable: bool,
    deferred: &DeferredTable<DEFERRED, S::Token, Snap>,
) -> Result<usize, Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + DedupSlots,
    T: DatagramIo,
{
    response.validate().map_err(Error::Response)?;
    if resource.is_none() {
        return Ok(0);
    }
    let n = engine.capacities().observe_entries;
    let mut held = NotifyHeldCache::from_engine(engine, now_ms);
    let mut sent = 0usize;
    for i in 0..n {
        let id = SlotId::from_index(i);
        let Some(endpoint) = engine
            .with_observe_interest(id, |row| {
                (!row.key().is_client()
                    && row.resource() == resource
                    && !deferred.blocks_observe(row.key()))
                .then(|| row.endpoint())
            })
            .flatten()
        else {
            continue;
        };
        if held.contains(engine, endpoint, now_ms) {
            Metrics::inc(&mut engine.metrics_mut().nstart_reject);
            continue;
        }
        let Some(Some(interest)) = engine
            .storage_mut()
            .update_observe_interest(id, |row| row.assign_sequence(confirmable).map(|_| *row))
        else {
            continue;
        };
        let seq = interest.seq();
        let dest = interest.endpoint();
        match send_notification(engine, io, ids, oscore, now_ms, &interest, response, seq) {
            Ok(true) => {
                held.add(dest);
                sent += 1;
            }
            Ok(false) => {}
            Err(e) => {
                let _ = engine.restore_observe_due(id, seq);
                return Err(e);
            }
        }
    }
    Ok(sent)
}

/// Physical endpoints using their single NSTART credit during a notification pass.
const NOTIFY_HELD_CACHE: usize = 8;

struct NotifyHeldCache {
    endpoints: [Option<Endpoint>; NOTIFY_HELD_CACHE],
    overflow: bool,
}

impl NotifyHeldCache {
    fn from_engine<S: Storage + ObserveSlots + PendingCons>(
        engine: &Engine<S>,
        now_ms: u64,
    ) -> Self {
        let mut cache = Self {
            endpoints: [None; NOTIFY_HELD_CACHE],
            overflow: false,
        };
        for index in 0..engine.capacities().observe_entries {
            if let Some(Some(endpoint)) =
                engine.with_observe_interest(SlotId::from_index(index), |row| {
                    (!row.key().is_client() && row.is_notify_held(now_ms)).then(|| row.endpoint())
                })
            {
                cache.add(endpoint);
            }
        }
        for index in 0..engine.capacities().tx_datagram_slots {
            if let Some(pending) = engine.pending_con(SlotId::from_index(index)) {
                cache.add(pending.endpoint());
            }
        }
        cache
    }

    fn add(&mut self, endpoint: Endpoint) {
        let physical = Some(endpoint.physical());
        for slot in &mut self.endpoints {
            if *slot == physical {
                return;
            }
            if slot.is_none() {
                *slot = physical;
                return;
            }
        }
        self.overflow = true;
    }

    fn contains<S: Storage + ObserveSlots + PendingCons>(
        &self,
        engine: &Engine<S>,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> bool {
        self.endpoints.contains(&Some(endpoint.physical()))
            || (self.overflow && observe_endpoint_held(engine, endpoint, now_ms))
    }
}

// A held CON wakes through its own protocol timer or ACK. Keep only future
// NON deadlines; a stale NON hold may coexist with a live unacked lifetime.
fn notification_wakeup<S: Storage + ObserveSlots + PendingCons>(
    engine: &Engine<S>,
    endpoint: Endpoint,
    now_ms: u64,
) -> Option<u64> {
    let physical = endpoint.physical();
    let mut held = false;
    let mut next = None;
    for index in 0..engine.capacities().observe_entries {
        if let Some(Some(hold)) = engine.with_observe_interest(SlotId::from_index(index), |row| {
            (!row.key().is_client()
                && row.endpoint().physical() == physical
                && row.is_notify_held(now_ms))
            .then(|| row.notify_hold())
        }) {
            held = true;
            if let Some(crate::storage::ObserveNotifyHold::Non { until_ms, .. }) = hold
                && until_ms > now_ms
            {
                next = Some(next.map_or(until_ms, |old: u64| old.min(until_ms)));
            }
        }
    }
    if held || pending_endpoint_held(engine, physical) {
        next
    } else {
        Some(now_ms)
    }
}

fn pending_endpoint_held<S: Storage + PendingCons>(engine: &Engine<S>, physical: Endpoint) -> bool {
    (0..engine.capacities().tx_datagram_slots).any(|i| {
        engine
            .pending_con(SlotId::from_index(i))
            .is_some_and(|pending| pending.endpoint().physical() == physical)
    })
}

fn observe_endpoint_held<S: Storage + ObserveSlots + PendingCons>(
    engine: &Engine<S>,
    endpoint: Endpoint,
    now_ms: u64,
) -> bool {
    engine.observe_endpoint_held(endpoint, now_ms)
        || pending_endpoint_held(engine, endpoint.physical())
}

#[derive(Debug, Eq, PartialEq)]
enum ControlRoute {
    Delivery(Endpoint, Option<SlotId>, Option<SlotId>, Option<SlotId>),
    Unclaimed,
    Unavailable,
}

// Empty control messages carry no protected recipient ID or Token. Resolve
// only a unique retained outgoing MID at the physical endpoint.
fn control_route<
    S: Storage + PendingCons + ObserveSlots + Exchanges,
    Snap: response::DeferredSnapshotSlot,
    const D: usize,
>(
    engine: &Engine<S>,
    deferred: &DeferredTable<D, S::Token, Snap>,
    peer: Endpoint,
    mid: MessageId,
    now_ms: u64,
) -> ControlRoute {
    let mut found = None;
    let mut ambiguous = false;
    let mut exchange = None;
    let mut pending_tx = None;
    let mut observation = None;
    let mut unsent_matched = false;
    let peer_physical = peer.physical();
    if engine.has_pending_cons() {
        let mut remaining = engine.pending_con_count_hint().unwrap_or(usize::MAX);
        for i in 0..engine.capacities().tx_datagram_slots {
            let slot = SlotId::from_index(i);
            if let Some(row) = engine.pending_con(slot) {
                if row.message_id() == mid && row.endpoint().physical() == peer_physical {
                    let route = row.endpoint();
                    if !row.rto().is_started() {
                        unsent_matched = true;
                    } else if !unsent_matched
                        || !engine
                            .lookup_owned_con(mid, route)
                            .and_then(|id| engine.pending_con(id))
                            .is_some_and(|pending| !pending.rto().is_started())
                    {
                        if found.is_some_and(|previous| previous != route) {
                            ambiguous = true;
                        }
                        found = Some(route);
                        pending_tx.get_or_insert(slot);
                    }
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    let mut accept = |route: Endpoint| {
        if route.physical() != peer_physical {
            return false;
        }
        // Observe and Exchange ownership can be prepared before transport
        // acceptance. Neither may turn an unsent reservation into wire authority.
        if unsent_matched
            && engine
                .lookup_owned_con(mid, route)
                .and_then(|id| engine.pending_con(id))
                .is_some_and(|pending| !pending.rto().is_started())
        {
            return false;
        }
        if found.is_some_and(|previous| previous != route) {
            ambiguous = true;
        }
        found = Some(route);
        true
    };
    if engine.exchange_occupied_hint() != Some(0) {
        let mut remaining = engine.exchange_occupied_hint().unwrap_or(usize::MAX);
        for i in 0..engine.capacities().tx_datagram_slots {
            let slot = SlotId::from_index(i);
            if let Some(row) = engine.exchange_entry(slot) {
                if row.message_id() == mid && accept(row.endpoint()) {
                    // Preserve the first exact match. Later rows can still make the route ambiguous.
                    exchange.get_or_insert(slot);
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    if engine.observe_occupied_hint() != Some(0) {
        let mut remaining = engine.observe_occupied_hint().unwrap_or(usize::MAX);
        for i in 0..engine.capacities().observe_entries {
            if let Some(endpoint) = engine.with_observe_interest(SlotId::from_index(i), |row| {
                (!row.key().is_client()
                    && (row.lifetime().and_then(|life| life.con_mid()) == Some(mid)
                        || row.control_mid(now_ms) == Some(mid)
                        || row.superseded_con_mids().contains(&mid)))
                .then(|| row.endpoint())
            }) {
                if let Some(endpoint) = endpoint
                    && accept(endpoint)
                {
                    observation.get_or_insert(SlotId::from_index(i));
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    if !deferred.is_empty() {
        for row in deferred.rows.iter().flatten() {
            if row.observe.is_some_and(|observe| {
                observe
                    .failed_mid
                    .is_some_and(|(sent, expires)| sent == mid && now_ms < expires)
            }) {
                accept(row.meta.dest);
            }
        }
    }
    if ambiguous {
        ControlRoute::Unavailable
    } else if let Some(peer) = found {
        ControlRoute::Delivery(peer, exchange, pending_tx, observation)
    } else if unsent_matched {
        ControlRoute::Unavailable
    } else {
        ControlRoute::Unclaimed
    }
}

// Only otherwise unclaimed Resets can refer to a retained NON block.
// Require a unique snapshot and agreement with the current interest.
// A pacing-only hold cannot inherit another relation's Reset history.
fn reject_retained_q_observe<
    S: AppStorage,
    Snap: response::DeferredSnapshotSlot,
    const D: usize,
>(
    engine: &mut Engine<S>,
    deferred: &mut DeferredTable<D, S::Token, Snap>,
    peer: Endpoint,
    mid: MessageId,
    now_ms: u64,
) -> Result<bool, crate::storage::SlotError> {
    if engine.observe_occupied_hint() == Some(0) {
        return Ok(false);
    }
    let mut owner = None;
    for index in tx_body_slots_to_scan(engine) {
        let body = SlotId::from_index(index);
        let Some(Some((key, latest))) = engine.with_tx_body_transfer(body, |transfer| {
            if transfer.endpoint().physical() != peer.physical() {
                return None;
            }
            let latest = transfer.matching_q_observe_mid(mid, now_ms)?;
            Some((
                ObserveKey::new(transfer.token(), transfer.endpoint()),
                latest,
            ))
        }) else {
            continue;
        };
        if owner.is_some() {
            // Ambiguity also precludes applying this Reset to an upload.
            return Ok(true);
        }
        owner = Some((body, key, latest));
    }
    let Some((body, key, latest)) = owner else {
        return Ok(false);
    };
    // A deferred completion installs its relation before sending. It may
    // be interrupted between accepted packets, before the final hold.
    if !deferred.is_empty() {
        for index in 0..D {
            if let Some(row) = deferred.rows[index].as_ref()
                && row
                    .snapshot
                    .as_ref()
                    .is_some_and(|snapshot| snapshot.0 == body)
                && deferred_observe_owner(engine, row).is_some_and(|owner| owner.key() == key)
            {
                retire_deferred_observe(engine, row)?;
                deferred.rows[index] = None;
                deferred.present[index] = false;
                return Ok(true);
            }
        }
    }
    let hold = engine
        .lookup_observe(key)
        .and_then(|id| engine.with_observe_interest(id, |row| row.notify_hold()))
        .flatten();
    if matches!(hold, Some(crate::storage::ObserveNotifyHold::Non { message_id: Some(sent), .. }) if sent == latest)
    {
        engine.release_tx_body(body)?;
        engine.take_observe(key);
        return Ok(true);
    }
    Ok(false)
}

// A Reset for a non-Observe Q-Block2 repair stops only that pending repair,
// leaving any live Observe registration and retained stream intact.
fn reject_q2_repair<S: AppStorage>(
    engine: &mut Engine<S>,
    ids: &mut AppIds,
    peer: Endpoint,
    mid: MessageId,
    now_ms: u64,
) -> Result<bool, crate::storage::SlotError> {
    if engine.tx_body_occupied_hint() == Some(0) {
        return Ok(false);
    }
    let mut owner = None;
    for index in tx_body_slots_to_scan(engine) {
        let body = SlotId::from_index(index);
        let Some(matched) = engine.with_tx_body_transfer(body, |transfer| {
            transfer.endpoint().physical() == peer.physical()
                && q_repair::matches_mid(transfer, mid)
        }) else {
            continue;
        };
        if !matched {
            continue;
        }
        if owner.is_some() {
            // Ambiguity fails closed without touching either body or upload.
            return Ok(true);
        }
        owner = Some(body);
    }
    let Some(body) = owner else {
        return Ok(false);
    };
    let Some(mut transfer) = engine.tx_body_transfer(body) else {
        return Ok(false);
    };
    if transfer.temporary_q2() {
        engine.release_tx_body(body)?;
    } else if transfer.selecting_q2() {
        transfer.finish_q2_selection();
        engine.storage_mut().set_tx_body_transfer(body, transfer)?;
    } else {
        transfer.set_q2_repair_len(0);
        transfer.arm_q2_repair(now_ms, ids.jitter());
        engine.storage_mut().set_tx_body_transfer(body, transfer)?;
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_notification_io_async, bound(crate::app::async_server::ProtocolIo), calls(completion_time => async_server::completion_time_async, send_may_have_reached_peer => async_server::send_may_have_reached_peer_async, start_outgoing => start_outgoing_async, start_notify_block2 => start_notify_block2_async, finish_send => finish_send_async))]
fn send_notification<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    now_ms: u64,
    interest: &ObserveInterest<S::Token>,
    response: &Response<'_, S::Token>,
    seq: u32,
) -> Result<bool, Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + ObserveSlots + BodySlots + DedupSlots,
    T: DatagramIo,
{
    response.validate().map_err(Error::Response)?;
    let mut notify = if interest.is_deleted() {
        Response::not_found()
    } else if response.code().is_success()
        && !interest.content_format_matches(response.code(), response.format())
    {
        Response::new(Code::NOT_ACCEPTABLE)
    } else {
        *response
    };
    if interest.suppresses(notify.code()) {
        retire_suppressed_observe(engine, *interest)?;
        return Ok(false);
    }
    // Terminal delivery remains tracked even after removing the observer row.
    let ty = if !notify.code().is_success() || interest.must_confirm(now_ms) {
        Type::Confirmable
    } else {
        Type::NonConfirmable
    };
    let mid = ids.next_for(engine, io, now_ms)?;
    if notify.code().is_success() {
        notify.set_observe(seq);
    } else {
        notify = notify.without_observe();
    }
    let dest = interest.endpoint();
    let token = interest.token();
    let key = BlockKey::new(token, dest);
    if let Some(body) = response_body_for(engine, key) {
        let _ = engine.release_tx_body(body);
    }

    let oscore_req = oscore::request_from_interest(*interest);
    let meta = SendResponse {
        dest,
        ty,
        mid,
        token,
        no_response: NoResponse::DEFAULT,
        block2: interest
            .block2_max_szx()
            .filter(|_| {
                !interest.q_block2()
                    || (!notify.code().is_success() && notify.etag_bytes().is_none())
            })
            .map(|szx| BlockValue::new(0, false, szx).expect("admitted SZX")),
        q_block2: interest
            .block2_max_szx()
            .filter(|_| {
                interest.q_block2() && (notify.code().is_success() || notify.etag_bytes().is_some())
            })
            .map(|szx| BlockValue::new(0, true, szx).expect("admitted SZX")),
        q_request: None,
        block1: None,
        oscore: oscore_req,
        request: interest
            .selection()
            .and_then(|selection| {
                crate::message::extended::decode(&selection.bytes[..usize::from(selection.len)])
                    .ok()
            })
            .map_or(Code::GET, |parsed| parsed.code()),
    };

    if meta.q_block2.is_some() {
        let mut visible = false;
        let outcome = start_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            &notify,
            ty,
            oscore,
            &mut None,
            false,
            Some((&mut visible, release_interrupted_q_update::<S>)),
        );
        let ambiguous = match &outcome {
            Err(error) => {
                matches!(error, Error::CommitAfterSend) || send_may_have_reached_peer(io, error)
            }
            Ok(()) => false,
        };
        if outcome.is_ok() || visible || ambiguous {
            bind_observe_format(engine, *interest, notify.code(), notify.format())
                .map_err(|_| Error::CommitAfterSend)?;
        }
        outcome?;
        retain_q_observe_selection(engine, key, |_| interest.selection().copied())?;
        let now_ms = completion_time(io, now_ms);
        if !notify.code().is_success() {
            engine.take_observe(interest.key());
            return Ok(true);
        }
        record_q_observe_sent(engine, key, now_ms);
        if ty == Type::NonConfirmable {
            let _ = engine.refresh_observe_max_age(
                interest.key(),
                now_ms,
                notify.max_age_secs().unwrap_or(DEFAULT_MAX_AGE_SECS),
                None,
            );
        }
        return Ok(true);
    }
    let Some(tx) = acquire_tx_or_evict(engine) else {
        return Err(Error::Saturated);
    };
    let pending = (ty == Type::Confirmable).then_some((now_ms, mid, ids.jitter()));
    let oversized = notify.code().is_success()
        && interest
            .block2_max_szx()
            .is_some_and(|szx| notify.payload().len() > (1usize << (szx + 4)));
    let encoded = if oversized {
        Err(Error::Message(SlotMessageError::Encode(
            EncodeError::BufferTooSmall,
        )))
    } else {
        encode_notification(
            engine,
            dest,
            tx,
            ty,
            mid,
            token,
            &notify,
            notify.payload(),
            oscore,
            oscore_req,
        )
    };
    let outcome = match encoded {
        Ok(()) => finish_send(engine, io, tx, dest, pending),
        Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
            let _ = engine.release_tx(tx);
            start_notify_block2(engine, io, meta, &notify, ty, pending, oscore)
        }
        Err(e) => {
            let _ = engine.release_tx(tx);
            Err(e)
        }
    };
    let ambiguous = match &outcome {
        Err(error) => {
            matches!(error, Error::CommitAfterSend) || send_may_have_reached_peer(io, error)
        }
        Ok(()) => false,
    };
    if outcome.is_ok() || ambiguous {
        bind_observe_format(engine, *interest, notify.code(), notify.format())
            .map_err(|_| Error::CommitAfterSend)?;
    }
    outcome?;
    let now_ms = completion_time(io, now_ms);
    if !notify.code().is_success() {
        let _ = engine.take_observe(interest.key());
        return Ok(true);
    }

    let confirmable = ty == Type::Confirmable;
    let _ = engine.record_observe_notify(interest.key(), now_ms, mid, confirmable);
    if !confirmable {
        let max_age = notify.max_age_secs().unwrap_or(DEFAULT_MAX_AGE_SECS);
        let _ = engine.refresh_observe_max_age(interest.key(), now_ms, max_age, None);
    }
    Ok(true)
}

#[coaptic_io::dual_io(start_notify_block2_async, bound(crate::app::async_server::ProtocolIo), calls(issue_observe_preferred => issue_observe_preferred_async, issue_classic => issue_classic_async))]
fn start_notify_block2<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    pending: Option<(u64, MessageId, u32)>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots + ObserveSlots,
    T: DatagramIo,
{
    let key = response_block_key(meta.token, meta.dest, response)?;
    let id = match start_response_block2(
        engine,
        key,
        response,
        meta.block2.map_or(BlockValue::SZX_MAX, |b| b.szx()),
    ) {
        Ok(id) => id,
        Err(BlockTransferError::NoBodyPools) => {
            return Err(Error::Message(SlotMessageError::Encode(
                EncodeError::BufferTooSmall,
            )));
        }
        Err(e) => return Err(Error::Block(e)),
    };
    let mut body_owner = async_server::BodyOwner::outgoing(engine, id);
    let engine = &mut *body_owner.engine;
    if let Some(mut transfer) = engine.tx_body_transfer(id) {
        transfer.remember_notification(response.code(), response.format(), response.max_age_secs());
        transfer.retain_observe_selection(
            engine
                .lookup_observe(ObserveKey::new(meta.token, meta.dest))
                .and_then(|id| engine.observe_interest(id))
                .and_then(|row| row.selection().copied()),
        );
        if let Some((now, _, _)) = pending {
            transfer.expire_terminal_at(
                now.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
            );
        }
        engine
            .storage_mut()
            .set_tx_body_transfer(id, transfer)
            .map_err(Error::Slot)?;
    }
    let outcome = if let Some(preferred) = meta.block2 {
        issue_observe_preferred(
            engine,
            io,
            meta,
            response,
            ty,
            id,
            pending,
            None,
            oscore_ctx,
            preferred.szx(),
        )
    } else {
        issue_classic(
            engine, io, &meta, response, ty, meta.mid, id, pending, true, None, oscore_ctx,
        )
    };
    if outcome.is_err() {
        let _ = engine.release_tx_body(id);
    }
    body_owner.disarm();
    outcome
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_separate_async, bound(crate::app::async_server::ProtocolIo), calls(send_response => send_response_async, start_outgoing => start_outgoing_async, continue_outgoing => continue_outgoing_async, send_empty_ack => send_empty_ack_async, finish_send => finish_send_async))]
fn send_separate<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
    acknowledged: bool,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    response.validate().map_err(Error::Response)?;
    if meta.needs_q_transfer(response) && response.code().is_success() {
        // Q bodies consistently use NON responses, including handlers that
        // request a separate response. The Q sender supplies the empty ACK.
        return send_response(
            engine,
            io,
            ids,
            meta,
            response,
            now_ms,
            oscore_ctx,
            dedup_closed,
        );
    }
    let key = BlockKey::new(meta.token, meta.dest);
    if response.code().is_success()
        && let Some(body) = ResponseContinuation::find(engine, key)
    {
        let ty = match meta.ty {
            Type::Confirmable if acknowledged => Type::Confirmable,
            Type::Confirmable => Type::Acknowledgement,
            Type::NonConfirmable => Type::NonConfirmable,
            Type::Acknowledgement | Type::Reset => return Ok(()),
        };
        let mut meta = meta;
        if ty != Type::Acknowledgement {
            meta.mid = ids.next_for(engine, io, now_ms)?;
        }
        return continue_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            body,
            oscore_ctx,
            dedup_closed,
        );
    }

    let ty = match meta.ty {
        Type::Confirmable => {
            if !acknowledged
                || engine
                    .lookup_dedup(DedupKey::new(meta.mid, meta.dest))
                    .is_none()
            {
                remember_empty_ack(
                    engine,
                    meta.dest,
                    meta.mid,
                    now_ms,
                    meta.request,
                    dedup_closed,
                );
            }
            if !acknowledged {
                send_empty_ack(engine, io, meta.dest, meta.mid)?;
            }
            Type::Confirmable
        }
        Type::NonConfirmable => Type::NonConfirmable,
        Type::Acknowledgement | Type::Reset => return Ok(()),
    };

    if meta.no_response.suppresses(response.code()) {
        return Ok(());
    }

    let mid = ids.next_for(engine, io, now_ms)?;
    let pending = (ty == Type::Confirmable).then_some((now_ms, mid, ids.jitter()));
    // A separate response can fit the TX datagram and still exceed the client's
    // block size. A nonzero NUM always selects a range, even for a short body.
    if meta.block2.is_some_and(|block| {
        response.observe_seq().is_some()
            || block.num() != 0
            || response.payload().len() > usize::from(block.size())
    }) && response.code().is_success()
        && response.code() != Code::VALID
    {
        let meta = SendResponse { mid, ..meta };
        // An ordinary datagram-sized representation has no snapshot owner.
        // Encode just this range, even when the application has no body pool.
        if !acknowledged
            && response.observe_seq().is_none()
            && !response.fresh_piv()
            && response.payload().len() <= engine.capacities().tx_datagram_bytes
        {
            let (tx, _) =
                encode_classic_slice::<S, T, REQUESTS>(engine, &meta, response, ty, oscore_ctx)?;
            return finish_send(engine, io, tx, meta.dest, pending);
        }
        return start_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            oscore_ctx,
            dedup_closed,
            false,
            None,
        );
    }
    if response.payload().len() >= engine.capacities().tx_datagram_bytes
        && (!oscore::is_active(oscore_ctx)
            || (oscore::has_request(meta.oscore) && oscore::route_allowed(oscore_ctx, meta.dest)))
    {
        let meta = SendResponse { mid, ..meta };
        return start_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            oscore_ctx,
            dedup_closed,
            false,
            None,
        );
    }
    let Some(tx) = acquire_tx_or_evict(engine) else {
        return Err(Error::Saturated);
    };

    match encode_response(
        engine,
        meta.dest,
        tx,
        ty,
        mid,
        meta.token,
        response,
        response.payload(),
        None,
        meta.block1,
        oscore_ctx,
        meta.oscore,
    ) {
        Ok(()) => finish_send(engine, io, tx, meta.dest, pending),
        Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
            // True size miss: Inner Block2 (also under OSCORE). Protocol
            // protect failures are `Error::Oscore`, not this arm.
            let _ = engine.release_tx(tx);
            let meta = SendResponse { mid, ..meta };
            start_outgoing(
                engine,
                io,
                ids,
                now_ms,
                meta,
                response,
                ty,
                oscore_ctx,
                dedup_closed,
                false,
                None,
            )
        }
        Err(e) => {
            let _ = engine.release_tx(tx);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_response_async, bound(crate::app::async_server::ProtocolIo), calls(admission::send_control_response => admission::send_control_response_async, start_outgoing => start_outgoing_async, continue_outgoing => continue_outgoing_async, send_pinned_tx => send_pinned_tx_async, send_empty_ack => send_empty_ack_async, finish_send => finish_send_async))]
fn send_response<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    now_ms: u64,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    response.validate().map_err(Error::Response)?;
    if meta.no_response.suppresses(response.code()) {
        return match meta.ty {
            Type::Confirmable => {
                remember_empty_ack(
                    engine,
                    meta.dest,
                    meta.mid,
                    now_ms,
                    meta.request,
                    dedup_closed,
                );
                send_empty_ack(engine, io, meta.dest, meta.mid)?;
                Ok(())
            }
            Type::NonConfirmable | Type::Acknowledgement | Type::Reset => Ok(()),
        };
    }

    if response.code() == Code::CONTINUE || response.code() == Code::REQUEST_ENTITY_INCOMPLETE {
        return admission::send_control_response(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            oscore_ctx,
            dedup_closed,
        );
    }

    let ty = match meta.ty {
        Type::Confirmable => Type::Acknowledgement,
        Type::NonConfirmable => Type::NonConfirmable,
        Type::Acknowledgement | Type::Reset => return Ok(()),
    };

    let mut meta = meta;
    if ty == Type::NonConfirmable {
        meta.mid = ids.next_for(engine, io, now_ms)?;
    }

    let key = BlockKey::new(meta.token, meta.dest);
    if response.code().is_success()
        && let Some(body) = ResponseContinuation::find(engine, key)
    {
        return continue_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            body,
            oscore_ctx,
            dedup_closed,
        );
    }

    if (meta.block2.is_some() || meta.needs_q_transfer(response))
        && response.code().is_success()
        && response.code() != Code::VALID
    {
        return start_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            oscore_ctx,
            dedup_closed,
            true,
            None,
        );
    }

    if response.payload().len() >= engine.capacities().tx_datagram_bytes
        && (!oscore::is_active(oscore_ctx)
            || (oscore::has_request(meta.oscore) && oscore::route_allowed(oscore_ctx, meta.dest)))
    {
        return start_outgoing(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            oscore_ctx,
            dedup_closed,
            true,
            None,
        );
    }

    let Some(tx) = acquire_tx_or_evict(engine) else {
        return Err(Error::Saturated);
    };

    match encode_response(
        engine,
        meta.dest,
        tx,
        ty,
        meta.mid,
        meta.token,
        response,
        response.payload(),
        None,
        meta.block1,
        oscore_ctx,
        meta.oscore,
    ) {
        Ok(()) => match remember_tx_reply(
            engine,
            tx,
            meta.dest,
            meta.mid,
            meta.ty,
            now_ms,
            meta.request,
            dedup_closed,
        ) {
            KeepTx::Yes => send_pinned_tx(engine, io, tx, meta.dest),
            KeepTx::No => finish_send(engine, io, tx, meta.dest, None),
        },
        Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
            // True size miss: Inner Block2 (also under OSCORE). Protocol
            // protect failures are `Error::Oscore`, not this arm.
            let _ = engine.release_tx(tx);
            start_outgoing(
                engine,
                io,
                ids,
                now_ms,
                meta,
                response,
                ty,
                oscore_ctx,
                dedup_closed,
                true,
                None,
            )
        }
        Err(e) => {
            let _ = engine.release_tx(tx);
            Err(e)
        }
    }
}

fn start_response_block2<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
    response: &Response<'_, S::Token>,
    szx: u8,
) -> Result<SlotId, BlockTransferError> {
    match response.static_payload() {
        Some(body) => engine.start_static_block2(key, body, szx),
        None => engine.start_block2(key, response.payload(), szx),
    }
}

fn start_response_q_block2<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
    response: &Response<'_, S::Token>,
    szx: u8,
) -> Result<SlotId, BlockTransferError> {
    match response.static_payload() {
        Some(body) => engine.start_static_q_block2(key, body, szx),
        None => engine.start_q_block2(key, response.payload(), szx),
    }
}

fn response_block_key<K: OwnedToken, E>(
    token: K,
    endpoint: Endpoint,
    response: &Response<'_, K>,
) -> Result<BlockKey<K>, Error<E>> {
    let key = BlockKey::new(token, endpoint);
    match response.etag_bytes() {
        Some(tag) => Ok(key.with_identity(
            crate::storage::BodyTag::new(tag)
                .map_err(BlockTransferError::from)
                .map_err(Error::Block)?,
        )),
        None => Ok(key),
    }
}

// A new same-token registration/deregistration replaces a completed relation's
// terminal transfer too. Preflight every owner before releasing any of them.
fn retire_terminal_response<S: Storage + BodySlots + PendingCons + DatagramSlots>(
    engine: &mut Engine<S>,
    token: S::Token,
    peer: Endpoint,
) -> Result<(), crate::storage::SlotError> {
    let Some(body) = response_body_for(engine, BlockKey::new(token, peer)) else {
        return Ok(());
    };
    if engine
        .tx_body_transfer(body)
        .and_then(|t| t.terminal_deadline())
        .is_none()
    {
        return Ok(());
    }
    if engine.tx_body_is_pinned(body) {
        return Err(crate::storage::SlotError::Pinned);
    }
    for commit in [false, true] {
        for index in 0..engine.capacities().tx_datagram_slots {
            let tx = SlotId::from_index(index);
            let belongs = engine
                .pending_con(tx)
                .is_some_and(|pending| pending.endpoint() == peer)
                && engine
                    .decode_tx(tx)
                    .is_ok_and(|packet| packet.token() == token && packet.code().is_response());
            if belongs {
                if commit {
                    engine.release_tx(tx)?;
                } else if engine.tx_is_pinned(tx) {
                    return Err(crate::storage::SlotError::Pinned);
                }
            }
        }
    }
    engine.release_tx_body(body)
}

// Suppressed terminal responses still end the relation and all owned retries.
fn retire_suppressed_observe<
    S: Storage + BodySlots + ObserveSlots + PendingCons + DatagramSlots,
>(
    engine: &mut Engine<S>,
    interest: ObserveInterest<S::Token>,
) -> Result<(), crate::storage::SlotError> {
    let body = response_body_for(engine, BlockKey::new(interest.token(), interest.endpoint()));
    if body.is_some_and(|id| engine.tx_body_is_pinned(id)) {
        return Err(crate::storage::SlotError::Pinned);
    }
    if let Some(mid) = interest.notify_hold().and_then(|hold| hold.con_mid())
        && let Some(tx) = engine.lookup_owned_con(mid, interest.endpoint())
    {
        engine.release_tx(tx)?;
    }
    if let Some(body) = body {
        engine.release_tx_body(body)?;
    }
    engine.take_observe(interest.key());
    Ok(())
}

fn release_observe_response_body<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    interest: ObserveInterest<S::Token>,
) {
    if !interest.key().is_client()
        && let Some(id) =
            response_body_for(engine, BlockKey::new(interest.token(), interest.endpoint()))
    {
        let _ = engine.release_tx_body(id);
    }
}

fn response_body_for<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
) -> Option<SlotId> {
    response_transfer_for(engine, key).map(|(id, _)| id)
}

fn tx_body_slots_to_scan<S: Storage>(engine: &mut Engine<S>) -> core::ops::Range<usize> {
    let count = engine
        .storage_mut()
        .tx_body()
        .filter(|pool| !pool.is_empty())
        .map_or(0, |pool| pool.slot_count());
    0..count
}

enum RetainedSnapshot {
    NotSelected,
    Selected(SlotId),
    WrongSelection,
    Unavailable,
    Ambiguous,
}

fn plain_q_header<'a, S: BodySlots>(
    selection: &'a mut crate::storage::ObserveSelection,
    storage: &mut S,
    body: SlotId,
    len: usize,
) -> Option<crate::message::Options<'a>> {
    let start = usize::from(selection.len);
    let bytes = &mut selection.bytes;
    let inline = bytes.len() - start;
    if len <= inline {
        return Some(crate::message::Options::new(&bytes[start..start + len]));
    }
    // Matching has finished. Reuse the local selection copy, leaving the
    // stored key intact and ending the borrow of storage before sending.
    let extra = storage.tx_body_spare_mut(body)?.get(..len - inline)?;
    bytes.copy_within(start.., 0);
    bytes.get_mut(inline..len)?.copy_from_slice(extra);
    Some(crate::message::Options::new(&bytes[..len]))
}

fn plain_q_request<'a, K: OwnedToken>(
    _transfer: &crate::storage::BlockTransfer<K>,
    meta: &SendResponse<'a, K>,
) -> Option<crate::message::MessageSelection<'a>> {
    #[cfg(feature = "oscore")]
    if _transfer.oscore_request.as_ref().map(|(_, req)| req.kid())
        != meta.oscore.as_ref().map(|req| req.kid())
    {
        return None;
    }
    meta.q_request?.snapshot_request
}

fn snapshot_matches<S: BodySlots>(
    engine: &mut Engine<S>,
    body: SlotId,
    transfer: &crate::storage::BlockTransfer<S::Token>,
    selection: &crate::storage::ObserveSelection,
    parsed: &ParsedMessage<'_, S::Token>,
    assembled: InboundBody,
    meta: &SendResponse<'_, S::Token>,
) -> bool {
    let q = transfer.role() == BlockRole::OutgoingQBlock2;
    if q != meta.q_block2.is_some() {
        return false;
    }
    let plain = q && transfer.q_observe_sequence().is_none();
    if plain
        && (plain_q_request(transfer, meta).is_none()
            || !matches!(assembled, InboundBody::None)
            || (parsed.code() != Code::FETCH && !parsed.payload().is_empty()))
    {
        return false;
    }
    let (encoded, payload) = if plain && selection.len == 0 {
        let Some((size, spare)) = engine
            .storage_mut()
            .tx_body_spare_mut(body)
            .and_then(|bytes| bytes.split_first_chunk::<2>())
        else {
            return false;
        };
        (
            spare.get(..usize::from(u16::from_be_bytes(*size))),
            parsed.payload(),
        )
    } else {
        (
            selection.bytes.get(..usize::from(selection.len)),
            assembled.payload(engine, parsed.payload()),
        )
    };
    let owner = transfer.token();
    DeferredSelection::matches_selection(
        encoded,
        if plain { &[] } else { owner.as_bytes() },
        parsed,
        payload,
        if plain {
            DeferredSelection::plain_q_option
        } else {
            DeferredSelection::selects
        },
    )
}

fn retained_snapshot<
    S: Storage + BodySlots,
    Snap: response::DeferredSnapshotSlot,
    const N: usize,
>(
    engine: &mut Engine<S>,
    deferred: &DeferredTable<N, S::Token, Snap>,
    parsed: &ParsedMessage<'_, S::Token>,
    assembled: InboundBody,
    meta: &SendResponse<'_, S::Token>,
) -> RetainedSnapshot {
    let peer = meta.dest;
    let range = tx_body_slots_to_scan(engine);
    let mut matching = RetainedSnapshot::NotSelected;
    let mut unresolved = false;
    let mut exclusion = None;
    let mut busy_key = None;
    let role = if meta.q_block2.is_some() {
        BlockRole::OutgoingQBlock2
    } else {
        BlockRole::OutgoingBlock2
    };
    for index in range {
        let id = SlotId::from_index(index);
        let Some(transfer) = engine.tx_body_transfer(id) else {
            continue;
        };
        if transfer.endpoint() != peer || transfer.role() != role {
            continue;
        }
        // Preserve the exact-token path, including its mismatch checks.
        if transfer.token() == parsed.token() {
            return RetainedSnapshot::NotSelected;
        }
        // After ambiguity is established, only an exact token can decide it.
        if matches!(matching, RetainedSnapshot::Ambiguous) {
            continue;
        }
        let candidate = if let Some(selection) = transfer.observe_selection() {
            if !snapshot_matches(engine, id, &transfer, &selection, parsed, assembled, meta) {
                continue;
            }
            if transfer.notification_metadata().is_some() {
                RetainedSnapshot::Selected(id)
            } else {
                RetainedSnapshot::Unavailable
            }
        } else if let Some(busy) = transfer.q2_selection_exclusion() {
            #[cfg(feature = "oscore")]
            if transfer.oscore_request.as_ref().map(|(_, r)| r.kid())
                != meta.oscore.as_ref().map(|r| r.kid())
            {
                continue;
            }
            let incoming = busy_key.get_or_insert_with(|| {
                meta.q_request.filter(|r| r.repeated()).map_or_else(
                    || {
                        DeferredSelection::selection_exclusion(
                            parsed,
                            assembled.payload(engine, parsed.payload()),
                        )
                    },
                    |r| r.exclusion,
                )
            });
            unresolved |= *incoming == busy;
            continue;
        } else if let Some(omitted) = transfer.plain_q_exclusion() {
            // Only an oversized request could have lost its key. Check once
            // per request, even when more than one owner lacks a complete key.
            if !unresolved && let Some(request) = plain_q_request(&transfer, meta) {
                let incoming =
                    exclusion.get_or_insert_with(|| DeferredSelection::omitted_key(request));
                unresolved = *incoming == Some(omitted);
            }
            continue;
        } else if deferred.rows.iter().flatten().any(|row| {
            row.can_serve_followup()
                && (row.observe.is_some() || row.q_selectors.plain_stream)
                && row.meta.dest == peer
                && row.meta.token == transfer.token()
                && row.snapshot.as_ref().is_some_and(|snap| snap.0 == id)
                && row.matches_followup(parsed, assembled.payload(engine, parsed.payload()), meta)
        }) {
            RetainedSnapshot::Selected(id)
        } else {
            continue;
        };
        matching = if matches!(matching, RetainedSnapshot::NotSelected) {
            candidate
        } else {
            RetainedSnapshot::Ambiguous
        };
    }
    if unresolved && !matches!(matching, RetainedSnapshot::Ambiguous) {
        RetainedSnapshot::Unavailable
    } else {
        matching
    }
}

fn response_transfer_for<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
) -> Option<(SlotId, crate::storage::BlockTransfer<S::Token>)> {
    tx_body_slots_to_scan(engine).find_map(|index| {
        let id = SlotId::from_index(index);
        let transfer = engine.tx_body_transfer(id)?;
        (transfer.token() == key.token()
            && transfer.endpoint() == key.endpoint()
            && matches!(
                transfer.role(),
                BlockRole::OutgoingBlock2 | BlockRole::OutgoingQBlock2
            ))
        .then_some((id, transfer))
    })
}

fn retain_q_observe_selection<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
    selection: impl FnOnce(&Engine<S>) -> Option<crate::storage::ObserveSelection>,
) -> Result<(), crate::storage::SlotError> {
    if let Some((id, mut transfer)) = response_transfer_for(engine, key)
        && transfer.q_observe_sequence().is_some()
    {
        transfer.retain_observe_selection(selection(engine));
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
    }
    Ok(())
}

fn retain_classic_observe_selection<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
    observed: bool,
    code: Code,
    format: Option<ContentFormat>,
    max_age: Option<u32>,
    selection: impl FnOnce(&Engine<S>) -> Option<crate::storage::ObserveSelection>,
) -> Result<(), crate::storage::SlotError> {
    // Distinct-token Block2 follow-ups (RFC 7959 §3.4) reuse this body only
    // when it owns the same selection and reply metadata as a notification.
    if !observed {
        return Ok(());
    }
    if let Some((id, mut transfer)) = response_transfer_for(engine, key)
        && transfer.role() == BlockRole::OutgoingBlock2
        && transfer.q_observe_sequence().is_none()
    {
        transfer.remember_notification(code, format, max_age);
        transfer.retain_observe_selection(selection(engine));
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
    }
    Ok(())
}

// A later send can suspend after one or more NON blocks have committed.
// Keep Reset authority on the last accepted MID even if the future is
// dropped, or if the original notification still holds the endpoint.
struct NonObserveProgress<'a, S: Storage + BodySlots + ObserveSlots> {
    engine: &'a mut Engine<S>,
    body: SlotId,
    now_ms: u64,
    previous: Option<MessageId>,
}

impl<S: Storage + BodySlots + ObserveSlots> Drop for NonObserveProgress<'_, S> {
    fn drop(&mut self) {
        let Some(previous) = self.previous else {
            return;
        };
        let Some(Some((key, mid))) = self.engine.with_tx_body_transfer(self.body, |body| {
            let mid = body.q_observe_last_mid()?;
            (mid != previous && !body.q_observe_confirmable())
                .then(|| (ObserveKey::new(body.token(), body.endpoint()), mid))
        }) else {
            return;
        };
        if let Some(id) = self.engine.lookup_observe(key) {
            self.engine
                .storage_mut()
                .update_observe_interest(id, |row| row.advance_non_mid(previous, mid, self.now_ms));
        }
    }
}

fn record_q_observe_sent<S: Storage + BodySlots + ObserveSlots>(
    engine: &mut Engine<S>,
    key: BlockKey<S::Token>,
    now_ms: u64,
) {
    if let Some((_, transfer)) = response_transfer_for(engine, key)
        && let Some(mid) = transfer.q_observe_last_mid()
    {
        let _ = engine.record_observe_notify(
            ObserveKey::new(key.token(), key.endpoint()),
            now_ms,
            mid,
            transfer.q_observe_confirmable(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_q_observe_first<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    body: SlotId,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<SlotId, Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    loop {
        let issued = if let Some(q) = meta.q_block2.filter(|q| q.num() != 0) {
            engine.reissue_q_block2(body, q.num())
        } else {
            engine.peek_q_block2(body)
        }
        .map_err(Error::Block)?;
        match encode_issued::<S, T, REQUESTS>(
            engine, &meta, response, ty, mid, issued, true, oscore,
        ) {
            Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall))) => {
                // NUM is expressed in the requested SZX. A selective offset
                // cannot be silently reinterpreted after size negotiation.
                if meta.q_block2.is_some_and(|q| q.num() != 0)
                    || meta.q_request.is_some_and(|request| request.repeated())
                {
                    return Err(Error::Message(SlotMessageError::Encode(
                        EncodeError::BufferTooSmall,
                    )));
                }
                let mut transfer = engine
                    .tx_body_transfer(body)
                    .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
                let Some(szx) = transfer.szx().checked_sub(1) else {
                    return Err(Error::Message(SlotMessageError::Encode(
                        EncodeError::BufferTooSmall,
                    )));
                };
                transfer
                    .negotiate_q_observe_szx(szx)
                    .map_err(Error::Block)?;
                engine.storage_mut().set_tx_body_transfer(body, transfer)?;
            }
            result => return result,
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_q_followup_async, bound(crate::app::async_server::ProtocolIo), calls(admission::send_refusal => admission::send_refusal_async, q_response_mid => q_response_mid_async, issue_q_window => issue_q_window_async, issue_q_selection => issue_q_selection_async, q_repair::start => q_repair::start_async))]
fn issue_q_followup<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &mut Response<'_, S::Token>,
    ty: Type,
    body: SlotId,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let q = meta
        .q_block2
        .ok_or(Error::Block(BlockTransferError::IdentityMismatch))?;
    let width = u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS);
    let (
        szx,
        confirmable,
        repair_active,
        temporary_q2,
        transfer_token,
        owns_repair,
        observe_seq,
        transfer_oscore,
        advances_observe,
        window_base,
        window_full,
        confirmable_busy,
    ) = engine
        .with_tx_body_transfer(body, |transfer| {
            #[cfg(feature = "oscore")]
            let transfer_oscore = transfer.oscore_request.map(|(_, request)| request);
            #[cfg(not(feature = "oscore"))]
            let transfer_oscore = oscore::no_request();
            let window_full = transfer.window_mask().count_ones() == width;
            let advances_observe = transfer.q2_window_due().is_some()
                && (q.num() == transfer.window_base()
                    || (q.num() == transfer.window_base() + width && window_full));
            (
                transfer.szx(),
                transfer.q_observe_confirmable(),
                transfer.q2_repair().is_some(),
                transfer.temporary_q2(),
                transfer.token(),
                q_repair::owns(transfer, meta.token),
                transfer.q_observe_sequence(),
                transfer_oscore,
                advances_observe,
                transfer.window_base(),
                window_full,
                transfer.q_observe_pending_mid().is_some() || !transfer.is_complete(),
            )
        })
        .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
    if q.szx() != szx {
        return Err(Error::Block(BlockTransferError::SzxMismatch));
    }
    let continuation = !confirmable && meta.q_continue();
    if repair_active && (!continuation || temporary_q2) {
        // Older NON feedback can cross the pending response. An error on
        // either active token would terminate that exchange at the client.
        if meta.ty == Type::NonConfirmable && (meta.token == transfer_token || owns_repair) {
            return Ok(());
        }
        return admission::send_refusal(
            engine,
            io,
            ids,
            now_ms,
            SendResponse {
                block1: None,
                block2: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            oscore,
            closed,
        );
    }
    if continuation
        && response.code().is_success()
        && let Some(sequence) = observe_seq
    {
        response.set_observe(sequence);
    } else {
        response.clear_observe();
    }
    // RFC 9177 §7.2 and Figure 8. Continue resumes the original stream.
    // Missing-block repair keeps the fresh request token and request binding.
    let meta = if continuation {
        SendResponse {
            token: transfer_token,
            oscore: transfer_oscore,
            ..meta
        }
    } else {
        meta
    };
    // A live notification also has a timer. An early Continue for its
    // next set advances the same cursor, so the timer cannot repeat it.
    // Selective and completed notifications remain independently readable.
    if continuation && (observe_seq.is_none() || advances_observe) && q.num() >= window_base {
        if q.num() > window_base {
            let transfer = engine
                .tx_body_transfer(body)
                .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
            advance_q_response(engine, body, transfer, q.num(), now_ms)?;
        } else if window_full {
            return issue_q_selection(
                engine, io, ids, now_ms, &meta, response, ty, body, oscore, closed,
            );
        }
        // A send can stop part way through the acknowledged window. Retry
        // from the first uncommitted payload without acknowledging twice.
        return issue_q_window(
            engine, io, ids, now_ms, &meta, response, ty, body, oscore, closed, None,
        );
    }
    if confirmable {
        if confirmable_busy {
            return admission::send_refusal(
                engine,
                io,
                ids,
                now_ms,
                SendResponse {
                    block1: None,
                    block2: None,
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                oscore,
                closed,
            );
        }
        let selection = {
            let mut retained = engine
                .tx_body_transfer(body)
                .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
            let selection = if let Some(request) = meta.q_request {
                retained.select_q_observe_recovery(request.values())
            } else {
                retained.select_q_observe_recovery(core::iter::once(q))
            };
            if selection.is_ok() {
                #[cfg(feature = "oscore")]
                {
                    retained.oscore_request = meta.oscore.map(|request| (meta.token, request));
                }
                engine.storage_mut().set_tx_body_transfer(body, retained)?;
            }
            selection
        };
        if let Err(error) = selection {
            if error == BlockTransferError::OutsideWindow {
                return admission::send_refusal(
                    engine,
                    io,
                    ids,
                    now_ms,
                    SendResponse {
                        block1: None,
                        block2: None,
                        q_block2: None,
                        q_request: None,
                        ..meta
                    },
                    oscore,
                    closed,
                );
            }
            return Err(Error::Block(error));
        }
        let mid = q_response_mid(engine, io, ids, now_ms, &meta, ty, closed)?;
        return issue_q_window(
            engine,
            io,
            ids,
            now_ms,
            &SendResponse { mid, ..meta },
            response,
            Type::Confirmable,
            body,
            oscore,
            closed,
            None,
        );
    }
    // The complete immutable snapshot already owns every range. A Continue
    // selects one bounded window, including after an initial M=0 selection;
    // it need not infer delivery from the server's local issue bitmap.
    if meta.paced_selection() {
        return q_repair::start(
            engine, io, ids, now_ms, meta, response, ty, false, body, oscore, closed,
        );
    }
    issue_q_selection(
        engine, io, ids, now_ms, &meta, response, ty, body, oscore, closed,
    )
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(start_outgoing_async, bound(crate::app::async_server::ProtocolIo), calls(issue_borrowed_classic => issue_borrowed_classic_async, issue_observe_preferred => issue_observe_preferred_async, issue_classic => issue_classic_async, issue_q_selection => issue_q_selection_async, issue_q_window => issue_q_window_async, q_repair::start => q_repair::start_async))]
fn start_outgoing<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
    allow_borrowed: bool,
    visible: Option<OutgoingVisibility<'_, S>>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    if allow_borrowed
        && meta.q_block2.is_none()
        && !response.fresh_piv()
        && response.observe_seq().is_none()
    {
        return issue_borrowed_classic(
            engine,
            io,
            meta,
            response,
            ty,
            now_ms,
            oscore_ctx,
            dedup_closed,
        );
    }
    let szx = szx_for(meta.block2, meta.q_block2);
    // A separate CON still owns a body slot while it is issued. That slot
    // can reference an immutable representation just like an ordinary Q body.
    // Deferred completion marks responses with a fresh PIV; static backing is
    // independent of that OSCORE flag and of Observe/Wait sidecar state.
    let started = if meta.q_block2.is_some() {
        let etag = response
            .etag_bytes()
            .ok_or(Error::Block(BlockTransferError::MissingIdentity))?;
        let key = BlockKey::new(meta.token, meta.dest).with_identity(
            crate::storage::BodyTag::new(etag)
                .map_err(BlockTransferError::from)
                .map_err(Error::Block)?,
        );
        start_response_q_block2(engine, key, response, szx)
    } else {
        let key = response_block_key(meta.token, meta.dest, response)?;
        start_response_block2(engine, key, response, szx)
    };
    let id = match started {
        Ok(id) => id,
        Err(BlockTransferError::NoBodyPools) => {
            return Err(Error::Message(SlotMessageError::Encode(
                EncodeError::BufferTooSmall,
            )));
        }
        Err(e) => return Err(Error::Block(e)),
    };
    let mut body_owner = async_server::BodyOwner::outgoing(engine, id);
    if let Some((_, release)) = &visible {
        body_owner.set_release(*release);
    }
    let engine = &mut *body_owner.engine;
    if meta.q_block2.is_some()
        && (response.observe_seq().is_some() || !response.code().is_success())
    {
        let sequence = response.observe_seq().unwrap_or(0);
        let mut transfer = engine.tx_body_transfer(id).expect("started body");
        transfer.remember_notification(response.code(), response.format(), response.max_age_secs());
        transfer.remember_q_observe(
            sequence,
            now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
        );
        #[cfg(feature = "oscore")]
        {
            transfer.oscore_request = meta.oscore.map(|request| (meta.token, request));
        }
        engine
            .storage_mut()
            .set_tx_body_transfer(id, transfer)
            .map_err(Error::Slot)?;
        let tx = encode_q_observe_first::<S, T, REQUESTS>(
            engine, meta, response, ty, meta.mid, id, oscore_ctx,
        )?;
        engine.release_tx(tx)?;
    }
    let selective = meta.q_block2.is_some_and(|q| !q.more() || q.num() != 0)
        || meta.q_request.is_some_and(QBlock2Request::repeated);
    let paced =
        meta.paced_selection() && response.observe_seq().is_none() && response.code().is_success();
    // A write cannot be replayed to reconstruct even one lost payload.
    // GET and FETCH only need a snapshot across payload-set boundaries.
    // A whole-body CON read also sends separate NON payloads after the
    // empty ACK. Keep the same selection and stream identity for both.
    let retained_write = if (meta.ty == Type::NonConfirmable
        || (meta.request.is_safe() && !selective))
        && let Some(request) = meta.q_request
        && let Some(snapshot) = request.snapshot_request
        && ((paced && meta.request == Code::GET)
            || !meta.request.is_safe()
            || (!selective
                && response.payload().len()
                    > usize::from(request.first.size())
                        * usize::from(crate::storage::BlockTransfer::MAX_PAYLOADS)))
        && response.observe_seq().is_none()
        && response.code().is_success()
    {
        let mut transfer = engine.tx_body_transfer(id).expect("started Q body");
        let mut header_len = 0;
        let mut exclusion = None;
        if let Some(mut selection) = DeferredSelection::for_plain_body(
            snapshot,
            request.restore_if_none_match,
            engine.storage_mut(),
            id,
        ) {
            // Retain the complete key even when only the original token can
            // use the handler and body-identity check to reconstruct a reply.
            let retained = if response.has_locations() || response.echo_option().is_some() {
                selection.retain_header(response, engine.storage_mut(), id)
            } else {
                Some(0)
            };
            if let Some(len) = retained {
                header_len = len;
                transfer.remember_notification(
                    response.code(),
                    response.format(),
                    response.max_age_secs(),
                );
            } else if meta.request == Code::FETCH {
                return Err(Error::Block(BlockTransferError::Saturated));
            }
            transfer.retain_observe_selection(Some(selection.stored()));
        } else if meta.request == Code::FETCH {
            // The complete query must fit before exposing the first set.
            // An option-only fingerprint cannot identify a FETCH payload.
            return Err(Error::Block(BlockTransferError::Saturated));
        } else {
            // A fresh-token block-zero repair can look like a new empty write.
            // Keep a possible owner visible even when its key did not fit.
            exclusion = Some(DeferredSelection::plain_q_exclusion(
                meta.request,
                snapshot.options(),
                request.restore_if_none_match,
            ));
        }
        #[cfg(feature = "oscore")]
        {
            transfer.oscore_request = meta.oscore.map(|request| (meta.token, request));
        }
        transfer.remember_plain_q(
            now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
            header_len,
            exclusion,
            paced && meta.request == Code::GET,
        );
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
        !meta.request.is_safe()
    } else {
        false
    };
    if retained_write {
        // The handler has already applied the write. Its result belongs to
        // the expiry timer before the first potentially pending send.
        body_owner.disarm();
    } else if visible.is_none() && !selective && meta.q_block2.is_some() && meta.request.is_safe() {
        // A failed or cancelled first set can already be visible to the
        // client. Keep only a resumable snapshot with an accepted payload.
        body_owner.set_release(|engine, id, last_send| {
            if let Some(mut transfer) = engine.tx_body_transfer(id)
                && transfer.plain_q_snapshot()
                && transfer.q2_window_due().is_some()
            {
                transfer.arm_q2_window(last_send, 0);
                let _ = engine.storage_mut().set_tx_body_transfer(id, transfer);
            } else {
                let _ = engine.release_tx_body(id);
            }
        });
    }
    let engine = &mut *body_owner.engine;
    let outcome = if paced {
        q_repair::start(
            engine,
            io,
            ids,
            now_ms,
            meta,
            response,
            ty,
            !retained_write,
            id,
            oscore_ctx,
            dedup_closed,
        )
    } else if selective {
        issue_q_selection(
            engine,
            io,
            ids,
            now_ms,
            &meta,
            response,
            ty,
            id,
            oscore_ctx,
            dedup_closed,
        )
    } else if meta.q_block2.is_some() {
        issue_q_window(
            engine,
            io,
            ids,
            now_ms,
            &meta,
            response,
            ty,
            id,
            oscore_ctx,
            dedup_closed,
            Some(&mut body_owner.accepted_at),
        )
    } else if response.observe_seq().is_some() && meta.block2.is_some_and(|b| b.num() == 0) {
        issue_observe_preferred(
            engine,
            io,
            meta,
            response,
            ty,
            id,
            (ty == Type::Confirmable).then_some((now_ms, meta.mid, ids.jitter())),
            Some((now_ms, dedup_closed)),
            oscore_ctx,
            szx,
        )
    } else {
        issue_classic(
            engine,
            io,
            &meta,
            response,
            ty,
            meta.mid,
            id,
            (ty == Type::Confirmable).then_some((now_ms, meta.mid, ids.jitter())),
            response.fresh_piv() || response.observe_seq().is_some(),
            Some((now_ms, dedup_closed)),
            oscore_ctx,
        )
    };
    // Preserve packet commitment before error cleanup releases its Q body.
    // This caller-owned witness is protocol state, independent of diagnostics.
    if let Some((visible, _)) = visible {
        *visible |= engine
            .tx_body_transfer(id)
            .is_some_and(|transfer| transfer.q_observe_last_mid().is_some());
    }
    // A selective GET only needs its temporary body until the final set.
    // On error the owner runs the same cleanup as a cancelled future.
    if outcome.is_ok()
        && !(selective
            && engine.tx_body_transfer(id).is_none_or(|body| {
                body.q_observe_sequence().is_none() && body.q2_repair().is_none()
            }))
    {
        body_owner.disarm();
    }
    outcome
}

/// Encodes an ordinary independently selected block from the handler's borrow.
///
/// Body capacity and pool admission retain the existing bounded policy. The
/// borrow ends during this call; only encoded TX bytes survive for replay.
/// Observe, deferred replies and Q-Block continue to own complete snapshots.
#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_borrowed_classic_async, bound(crate::app::async_server::ProtocolIo), calls(send_pinned_tx => send_pinned_tx_async, finish_send => finish_send_async))]
fn issue_borrowed_classic<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    now_ms: u64,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let (tx, selected_block) =
        encode_borrowed_classic::<S, T, REQUESTS>(engine, &meta, response, ty, oscore_ctx)?;
    let keep = if selected_block && ty == Type::Acknowledgement {
        remember_tx_reply(
            engine,
            tx,
            meta.dest,
            meta.mid,
            meta.ty,
            now_ms,
            meta.request,
            dedup_closed,
        )
    } else {
        KeepTx::No
    };
    match keep {
        KeepTx::Yes => send_pinned_tx(engine, io, tx, meta.dest),
        KeepTx::No => finish_send(engine, io, tx, meta.dest, None),
    }
}

// Packet selection and encoding finish before transport can suspend. In
// particular, the Gap error response must not become a send-future owner.
#[allow(clippy::too_many_arguments)]
fn encode_borrowed_classic<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(SlotId, bool), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let _ = response_block_key(meta.token, meta.dest, response)?;
    let capacity =
        engine
            .capacities()
            .tx_body_bytes
            .ok_or(Error::Message(SlotMessageError::Encode(
                EncodeError::BufferTooSmall,
            )))?;
    let _ = BlockValue::size_from_szx(szx_for(meta.block2, None))
        .map_err(BlockTransferError::from)
        .map_err(Error::Block)?;
    if response.payload().len() > capacity || u32::try_from(response.payload().len()).is_err() {
        return Err(Error::Block(BlockTransferError::Overflow));
    }
    if !reply_body_available(engine) {
        return Err(Error::Block(BlockTransferError::Saturated));
    }
    encode_classic_slice::<S, T, REQUESTS>(engine, meta, response, ty, oscore_ctx)
}

fn reply_body_available<S: Storage + BodySlots>(engine: &mut Engine<S>) -> bool {
    let tx_slots = engine.capacities().tx_body_slots.unwrap_or(0);
    if let Some(occupied) = engine.tx_body_occupied_hint() {
        if occupied >= tx_slots {
            Metrics::inc(&mut engine.metrics_mut().saturated);
            return false;
        }
        true
    } else {
        engine
            .acquire_tx_body()
            .is_some_and(|body| engine.release_tx_body(body).is_ok())
    }
}

fn encode_classic_slice<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(SlotId, bool), Error<T::Error>>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let requested = meta.block2.unwrap_or(
        BlockValue::new(0, false, BlockValue::SZX_MAX)
            .map_err(BlockTransferError::from)
            .map_err(Error::Block)?,
    );
    let gap_response;
    let (selected, payload, block) =
        match crate::storage::classic_block2_range(response.payload().len(), requested) {
            Ok((value, range)) => (
                response,
                &response.payload()[range],
                Some(BlockOpt {
                    value,
                    q_block: false,
                    size2: None,
                }),
            ),
            Err(BlockTransferError::Gap) => {
                gap_response = Response::bad_request();
                (&gap_response, &[][..], None)
            }
            Err(error) => return Err(Error::Block(error)),
        };
    let tx = if block.is_some() {
        acquire_tx_or_evict(engine)
    } else {
        admission::ordinary_tx(engine)
    }
    .ok_or(Error::Saturated)?;
    if let Err(error) = encode_response(
        engine,
        meta.dest,
        tx,
        ty,
        meta.mid,
        meta.token,
        selected,
        payload,
        block,
        meta.block1,
        oscore_ctx,
        meta.oscore,
    ) {
        let _ = engine.release_tx(tx);
        return Err(error);
    }
    Ok((tx, block.is_some()))
}

fn retained_body_matches<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    id: SlotId,
    payload: &[u8],
) -> bool {
    let body = engine.tx_body_payload(id);
    let same_storage = body.is_some_and(|body| core::ptr::eq(body, payload));
    // Equal slice addresses include length. Other storage requires exact bytes.
    let matches = same_storage || body == Some(payload);
    #[cfg(feature = "diagnostics")]
    {
        let candidates = body
            .filter(|body| !same_storage && body.len() == payload.len())
            .map_or(0, <[u8]>::len);
        let work = engine.work_metrics_mut();
        crate::storage::WorkMetrics::add(&mut work.body_compare_calls, 1);
        crate::storage::WorkMetrics::add(&mut work.body_compare_candidate_bytes, candidates);
    }
    matches
}

fn advance_q_response<S: Storage + BodySlots, E>(
    engine: &mut Engine<S>,
    id: SlotId,
    mut transfer: crate::storage::BlockTransfer<S::Token>,
    num: u32,
    now_ms: u64,
) -> Result<(), Error<E>> {
    if transfer.plain_q_snapshot() {
        transfer.ack_q_window(num).map_err(Error::Block)?;
        let paced = transfer.q2_window_due().is_some();
        transfer.remember_plain_q(
            now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS)),
            transfer.plain_q_header_len(),
            transfer.plain_q_exclusion(),
            false,
        );
        if paced {
            transfer.arm_q2_window(now_ms, 0);
        }
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
    } else {
        engine.ack_q_block2(id, num).map_err(Error::Block)?;
    }
    Ok(())
}

/// Keep only these fields from the selected body slot across a transport await.
struct ResponseContinuation {
    id: SlotId,
    identity: crate::storage::BodyTag,
    q_window: Option<(u32, u8)>,
    notification: Option<(Option<ContentFormat>, Option<u32>)>,
}

impl ResponseContinuation {
    fn find<S: Storage + BodySlots>(
        engine: &mut Engine<S>,
        key: BlockKey<S::Token>,
    ) -> Option<Self> {
        let (id, transfer) = response_transfer_for(engine, key)?;
        Some(Self {
            id,
            identity: transfer.identity(),
            q_window: (transfer.role() == BlockRole::OutgoingQBlock2)
                .then(|| (transfer.window_base(), transfer.szx())),
            notification: transfer
                .notification_metadata()
                .map(|(_, format, age)| (format, age)),
        })
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(continue_outgoing_async, bound(crate::app::async_server::ProtocolIo), calls(issue_classic => issue_classic_async, issue_q_selection => issue_q_selection_async, issue_q_window => issue_q_window_async, q_repair::start => q_repair::start_async))]
fn continue_outgoing<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    body: ResponseContinuation,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let id = body.id;
    if body.identity.as_slice() != response.etag_bytes()
        || !retained_body_matches(engine, id, response.payload())
    {
        return Err(Error::Block(BlockTransferError::IdentityMismatch));
    }
    match body.q_window {
        Some((window_base, szx)) => {
            if meta.q_block2.is_some_and(|q| q.szx() != szx) {
                return Err(Error::Block(BlockTransferError::SzxMismatch));
            }
            if meta.paced_selection() {
                return q_repair::start(
                    engine,
                    io,
                    ids,
                    now_ms,
                    meta,
                    response,
                    ty,
                    false,
                    id,
                    oscore_ctx,
                    dedup_closed,
                );
            }
            match meta.q_block2 {
                Some(q)
                    if !q.more()
                        // NUM=0 requests the body, never acknowledges a set.
                        // Repeated Continue requests reselect an already issued
                        // set without acknowledging or advancing it again.
                        || q.num() <= window_base
                        || meta
                            .q_request
                            .is_some_and(QBlock2Request::repeated)
                        || q.num() % u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)
                            != 0 =>
                {
                    issue_q_selection(
                        engine,
                        io,
                        ids,
                        now_ms,
                        &meta,
                        response,
                        ty,
                        id,
                        oscore_ctx,
                        dedup_closed,
                    )
                }
                Some(q) => {
                    let transfer = engine
                        .tx_body_transfer(id)
                        .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
                    advance_q_response(engine, id, transfer, q.num(), now_ms)?;
                    issue_q_window(
                        engine,
                        io,
                        ids,
                        now_ms,
                        &meta,
                        response,
                        ty,
                        id,
                        oscore_ctx,
                        dedup_closed,
                        None,
                    )
                }
                None => issue_q_window(
                    engine,
                    io,
                    ids,
                    now_ms,
                    &meta,
                    response,
                    ty,
                    id,
                    oscore_ctx,
                    dedup_closed,
                    None,
                ),
            }
        }
        None => {
            let retained = match body.notification {
                Some((format, max_age)) => response.retain_format(format).retain_max_age(max_age),
                None => *response,
            };
            issue_classic(
                engine,
                io,
                &meta,
                &retained,
                ty,
                meta.mid,
                id,
                None,
                true,
                Some((now_ms, dedup_closed)),
                oscore_ctx,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_observe_preferred_async, bound(crate::app::async_server::ProtocolIo), calls(issue_classic => issue_classic_async))]
fn issue_observe_preferred<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    id: SlotId,
    pending: Option<(u64, MessageId, u32)>,
    mut replay: Option<(u64, &mut Option<DedupClosed>)>,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    maximum: u8,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    for szx in (0..=maximum).rev() {
        let selected = SendResponse {
            block2: Some(BlockValue::new(0, false, szx).expect("bounded SZX")),
            ..meta
        };
        let result = issue_classic(
            engine,
            io,
            &selected,
            response,
            ty,
            meta.mid,
            id,
            pending,
            true,
            replay.as_mut().map(|(now, closed)| (*now, &mut **closed)),
            oscore,
        );
        match result {
            Err(Error::Message(SlotMessageError::Encode(EncodeError::BufferTooSmall)))
                if szx > 0 => {}
            other => return other,
        }
    }
    unreachable!("finite SZX search returns at zero")
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_classic_async, bound(crate::app::async_server::ProtocolIo), calls(send_pinned_tx => send_pinned_tx_async, finish_send => finish_send_async))]
fn issue_classic<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    id: SlotId,
    pending: Option<(u64, MessageId, u32)>,
    retain_incomplete: bool,
    replay: Option<(u64, &mut Option<DedupClosed>)>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let (tx, issued) = encode_classic::<S, T, REQUESTS>(
        engine,
        meta,
        response,
        ty,
        mid,
        id,
        retain_incomplete,
        oscore_ctx,
    )?;
    let keep = if let Some((now_ms, closed)) = replay.filter(|_| ty == Type::Acknowledgement) {
        remember_tx_reply(
            engine,
            tx,
            meta.dest,
            mid,
            meta.ty,
            now_ms,
            meta.request,
            closed,
        )
    } else {
        KeepTx::No
    };
    // A deferred completion starting in the middle serves a random-access
    // request. Keep its snapshot for matching follow-ups until their last block.
    let final_block = issued.is_some_and(OutgoingBlock::complete)
        && !(response.fresh_piv()
            && response.observe_seq().is_none()
            && meta.block2.is_some_and(|block| block.num() != 0));
    let released = final_block
        && engine
            .lookup_dedup(DedupKey::new(mid, meta.dest))
            .and_then(|row| engine.dedup_entry_ref(row))
            .is_some_and(|row| row.tx_pin() == Some(tx) || row.replay().is_some());
    // Once the final reply is retained, retry uses those exact wire bytes and
    // bypasses this body path. Reclaim now even if the first send fails.
    if released {
        let _ = engine.release_tx_body(id);
    }
    match keep {
        KeepTx::Yes => send_pinned_tx(engine, io, tx, meta.dest),
        KeepTx::No => finish_send(engine, io, tx, meta.dest, pending),
    }?;
    // Ordinary classic requests reconstruct independent snapshots. Observe
    // snapshots survive every incomplete follow-up, whose response correctly
    // omits Observe, until the last block is sent or lifecycle cleanup runs.
    if !released && (final_block || (issued.is_some() && !retain_incomplete)) {
        let _ = engine.release_tx_body(id);
    }
    Ok(())
}

// Range errors need an encoded packet, not a Response retained across I/O.
#[allow(clippy::too_many_arguments)]
fn encode_classic<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    id: SlotId,
    retain_on_gap: bool,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(SlotId, Option<OutgoingBlock>), Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let range = match meta.block2 {
        Some(requested) => engine.requested_block2(id, requested),
        None => engine.next_block2(id),
    };
    let issued = match range {
        Ok(issued) => issued,
        Err(BlockTransferError::Gap) => {
            if !retain_on_gap {
                let _ = engine.release_tx_body(id);
            }
            let tx = admission::ordinary_tx(engine).ok_or(Error::Saturated)?;
            let mut error = Response::bad_request();
            if response.fresh_piv() {
                error = error.with_fresh_piv();
            }
            if let Err(e) = encode_response(
                engine,
                meta.dest,
                tx,
                ty,
                mid,
                meta.token,
                &error,
                error.payload(),
                None,
                meta.block1,
                oscore_ctx,
                meta.oscore,
            ) {
                let _ = engine.release_tx(tx);
                return Err(e);
            }
            return Ok((tx, None));
        }
        Err(e) => return Err(Error::Block(e)),
    };
    let tx = encode_issued::<S, T, REQUESTS>(
        engine, meta, response, ty, mid, issued, false, oscore_ctx,
    )?;
    Ok((tx, Some(issued)))
}

// RFC 9177 section 4.4: M=0 asks for exactly NUM; a non-aligned
// M=1 asks for NUM through the end of its MAX_PAYLOADS_SET. Reissuing
// selections never advances or acknowledges a retained transfer's window.
#[coaptic_io::dual_io(q_response_mid_async, bound(crate::app::async_server::ProtocolIo), calls(send_empty_ack => send_empty_ack_async))]
fn q_response_mid<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: &SendResponse<'_, S::Token>,
    first_ty: Type,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<MessageId, Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    if first_ty == Type::Acknowledgement {
        // Preflight has succeeded. Cache before I/O so duplicate protected
        // requests can retry the ACK without re-entering the handler.
        remember_empty_ack(
            engine,
            meta.dest,
            meta.mid,
            now_ms,
            meta.request,
            dedup_closed,
        );
        send_empty_ack(engine, io, meta.dest, meta.mid)?;
        ids.next_for(engine, io, now_ms)
    } else {
        Ok(meta.mid)
    }
}

// Deferred Q responses retain an immutable full snapshot until their deadline.
// A requested SZX selects byte ranges; it never mutates a transfer window or
// releases the snapshot after a last block, so later recovery can reselect it.
#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(complete_deferred_q_async, bound(crate::app::async_server::ProtocolIo), calls(issue_deferred_q => issue_deferred_q_async))]
fn complete_deferred_q<S, T, Snap: response::DeferredSnapshotSlot, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    selectors: &DeferredQSelectors,
    snapshot: &mut Snap,
    metadata: client::ReplyHeader,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    if meta.no_response.suppresses(response.code()) {
        return Ok(());
    }
    let mut plan =
        plan_deferred_q(selectors.iter(), response.payload().len()).map_err(Error::Block)?;
    plan.stream = matches!(meta.request, Code::GET | Code::FETCH)
        && selectors.len == 1
        && meta.q_block2.is_some_and(|q| q.num() == 0 && q.more());
    let key = response_block_key(meta.token, meta.dest, response)?;
    if response.etag_bytes().is_none() {
        return Err(Error::Block(BlockTransferError::MissingIdentity));
    }
    let body = if let Some((body, transfer)) = response_transfer_for(engine, key) {
        if transfer.role() != BlockRole::OutgoingQBlock2
            || transfer.identity().as_slice() != response.etag_bytes()
            || !retained_body_matches(engine, body, response.payload())
        {
            return Err(Error::Block(BlockTransferError::IdentityMismatch));
        }
        body
    } else {
        start_response_q_block2(
            engine,
            key,
            response,
            meta.q_block2.expect("Q deferred request").szx(),
        )
        .map_err(Error::Block)?
    };
    // The deferred row owns the immutable representation before any send can
    // suspend. Cancellation after a partial window must retain those same bytes
    // and headers until retry, explicit cancellation, or deadline cleanup.
    let retained = snapshot.get().map_or(metadata, |snap| snap.1);
    snapshot.set(Some(response::DeferredSnapshot(body, retained)));
    let meta = SendResponse {
        mid: ids.next_for(engine, io, now_ms)?,
        ..meta
    };
    issue_deferred_q(
        engine,
        io,
        ids,
        now_ms,
        meta,
        response,
        Type::NonConfirmable,
        body,
        DeferredQIssue::Planned(plan),
        oscore,
        closed,
    )
}

enum DeferredQIssue<'a, K: OwnedToken> {
    Planned(DeferredQPlan),
    Followup(Option<&'a SendResponse<'static, K>>),
}

#[derive(Default)]
struct DeferredQPlan {
    selected: [u32; crate::storage::BlockTransfer::MAX_PAYLOADS as usize],
    used: usize,
    stream: bool,
}
fn plan_deferred_q(
    values: impl Iterator<Item = BlockValue>,
    length: usize,
) -> Result<DeferredQPlan, BlockTransferError> {
    let mut plan = DeferredQPlan::default();
    for value in values {
        let size = usize::from(value.size());
        let start = value.num() as usize * size;
        if start >= length && !(start == 0 && length == 0) {
            return Err(BlockTransferError::Gap);
        }
        let count = if value.more() {
            u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)
                - value.num() % u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)
        } else {
            1
        };
        for step in 0..count {
            let num = value.num() + step;
            if num as usize * size >= length && step != 0 {
                break;
            }
            if plan.used != 0 && num <= plan.selected[plan.used - 1] {
                continue;
            }
            if plan.used == plan.selected.len() {
                return Err(BlockTransferError::Gap);
            }
            plan.selected[plan.used] = num;
            plan.used += 1;
        }
    }
    Ok(plan)
}
#[allow(clippy::too_many_arguments)]
fn encode_deferred_q_block<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    mid: MessageId,
    body: SlotId,
    offset: usize,
    end: usize,
    length: usize,
    value: BlockValue,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<SlotId, Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let mut scratch = [0u8; 1024];
    scratch[..end - offset].copy_from_slice(
        &engine
            .tx_body_payload(body)
            .ok_or(Error::Block(BlockTransferError::NoTransfer))?[offset..end],
    );
    let tx = acquire_tx_or_evict(engine).ok_or(Error::Saturated)?;
    if let Err(error) = encode_response(
        engine,
        meta.dest,
        tx,
        Type::NonConfirmable,
        mid,
        meta.token,
        response,
        &scratch[..end - offset],
        Some(BlockOpt {
            value,
            q_block: true,
            size2: Some(length),
        }),
        meta.block1,
        oscore,
        meta.oscore,
    ) {
        let _ = engine.release_tx(tx);
        return Err(error);
    }
    Ok(tx)
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_deferred_q_async, bound(crate::app::async_server::ProtocolIo), calls(q_response_mid => q_response_mid_async, finish_send => finish_send_async, admission::send_refusal => admission::send_refusal_async, completion_time => async_server::completion_time_async))]
fn issue_deferred_q<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    first_ty: Type,
    body: SlotId,
    issue: DeferredQIssue<'_, S::Token>,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let q = meta.q_block2.expect("Q selection");
    let length = engine
        .tx_body_payload(body)
        .ok_or(Error::Block(BlockTransferError::NoTransfer))?
        .len();
    let size = usize::from(q.size());
    let followup = matches!(issue, DeferredQIssue::Followup(_));
    let (mut plan, stream) = match issue {
        DeferredQIssue::Planned(plan) => (plan, None),
        DeferredQIssue::Followup(stream) => {
            let plan = if let Some(request) = meta.q_request {
                plan_deferred_q(request.values(), length)
            } else {
                plan_deferred_q(core::iter::once(q), length)
            }
            .map_err(Error::Block)?;
            (plan, stream)
        }
    };
    let width = u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS);
    let first = plan.selected[..plan.used]
        .iter()
        .take_while(|&&num| num / width == plan.selected[0] / width)
        .count();
    // Short-lived no_std stack dispatch enum; never stored across awaits.
    #[allow(clippy::large_enum_variant)]
    enum DeferredPrep<K: OwnedToken> {
        Ignore,
        Refuse,
        Ready {
            transfer: crate::storage::BlockTransfer<K>,
            pace: bool,
            cursor: Option<BlockValue>,
            resume_at: Option<usize>,
            advance: bool,
        },
    }
    let prep = {
        let mut transfer = engine
            .tx_body_transfer(body)
            .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
        let active = transfer.deferred_q2_repair();
        if active && !followup {
            // A partially sent reply may still have a retryable handle.
            return Err(Error::Block(BlockTransferError::Saturated));
        }
        if active
            && meta.ty == Type::NonConfirmable
            && (meta.token == transfer.token() || transfer.deferred_q2_token() == Some(meta.token))
        {
            DeferredPrep::Ignore
        } else {
            // These separate payloads are NON even after an empty ACK to a CON
            // request. Pace the response sets according to their actual wire type.
            let pace = first < plan.used && transfer.q_observe_sequence().is_none();
            let cursor = transfer.deferred_q2_window();
            // A Continue can cross a partially sent timer window. Start at the
            // block containing the first unsent byte, even after a size change.
            // Repairs and entirely older sets leave the cursor alone.
            let resume_at = cursor
                .filter(|_| followup && meta.q_continue())
                .and_then(|next| {
                    let offset = next.num() as usize * usize::from(next.size());
                    (offset / size).checked_sub(q.num() as usize)
                })
                .filter(|&index| index < plan.used);
            let advance = plan.stream || resume_at.is_some();
            if active
                || (pace
                    && transfer
                        .stage_deferred_q2(
                            meta.token,
                            q.szx(),
                            meta.block1.is_some(),
                            &plan.selected[first..plan.used],
                        )
                        .is_none())
            {
                DeferredPrep::Refuse
            } else {
                if pace {
                    plan.used = first;
                    #[cfg(feature = "oscore")]
                    {
                        transfer.oscore_request = meta.oscore.map(|request| (meta.token, request));
                    }
                }
                DeferredPrep::Ready {
                    transfer,
                    pace,
                    cursor,
                    resume_at,
                    advance,
                }
            }
        }
    };
    let (mut transfer, pace, cursor, resume_at, advance) = match prep {
        DeferredPrep::Ignore => return Ok(()),
        DeferredPrep::Refuse => {
            return admission::send_refusal(
                engine,
                io,
                ids,
                now_ms,
                SendResponse {
                    block1: None,
                    q_block2: None,
                    q_request: None,
                    ..meta
                },
                oscore,
                closed,
            );
        }
        DeferredPrep::Ready {
            transfer,
            pace,
            cursor,
            resume_at,
            advance,
        } => (transfer, pace, cursor, resume_at, advance),
    };
    // Only accepted Continue payloads belong to the original stream.
    // A refusal answers the request with its own token and OSCORE binding.
    let mut meta = meta;
    if followup && first_ty == Type::NonConfirmable {
        meta.mid = ids.next_for(engine, io, now_ms)?;
    }
    if let Some(stream) = stream {
        meta.token = stream.token;
        meta.oscore = stream.oscore;
    }
    let selected = &plan.selected[resume_at.unwrap_or(0)..plan.used];
    for (step, &num) in selected.iter().enumerate() {
        let offset = num as usize * size;
        if offset >= length && step != 0 {
            break;
        }
        let end = (offset + size).min(length);
        let value = crate::message::BlockValue::new(num, end < length, q.szx())
            .map_err(|e| Error::Block(e.into()))?;
        let mid = if step == 0 {
            q_response_mid(engine, io, ids, now_ms, &meta, first_ty, closed)?
        } else {
            ids.next_for(engine, io, now_ms)?
        };
        let tx = encode_deferred_q_block::<S, T, REQUESTS>(
            engine, &meta, response, mid, body, offset, end, length, value, oscore,
        )?;
        finish_send(engine, io, tx, meta.dest, None)?;
        // Initial completion is retryable as a whole through its handle.
        // On later sets retain each accepted boundary so a failed send
        // resumes at the first unsent block. A repair pauses this cursor.
        if advance && (cursor.is_some() || step + 1 == selected.len()) {
            let next = if end == length {
                None
            } else {
                Some(BlockValue::new(num + 1, true, q.szx()).map_err(|_| Error::CommitAfterSend)?)
            };
            transfer.set_deferred_q2_window(next);
            if next.is_some() {
                transfer.arm_deferred_q2(completion_time(io, now_ms), ids.jitter());
            }
            engine
                .storage_mut()
                .set_tx_body_transfer(body, transfer)
                .map_err(|_| Error::CommitAfterSend)?;
        }
        if transfer.q_observe_sequence().is_some() && response.observe_seq().is_some() {
            transfer.record_q_observe_non(mid, now_ms);
            engine
                .storage_mut()
                .set_tx_body_transfer(body, transfer)
                .map_err(|_| Error::CommitAfterSend)?;
        }
        if end == length {
            break;
        }
    }
    if pace || (!advance && cursor.is_some()) {
        transfer.arm_deferred_q2(completion_time(io, now_ms), ids.jitter());
        engine
            .storage_mut()
            .set_tx_body_transfer(body, transfer)
            .map_err(|_| Error::CommitAfterSend)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_q_selection_async, bound(crate::app::async_server::ProtocolIo), calls(q_response_mid => q_response_mid_async, send_issued => send_issued_async, completion_time => async_server::completion_time_async))]
fn issue_q_selection<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    first_ty: Type,
    id: SlotId,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let selections = || meta.q_request.into_iter().flat_map(QBlock2Request::values);
    // Validate every requested starting range before the first send, so a
    // bad later option cannot turn a rejected request into partial output.
    for q in selections() {
        engine.reissue_q_block2(id, q.num()).map_err(Error::Block)?;
    }
    let mut last_sent = None;
    'ranges: for q in selections() {
        let count = if q.more() {
            u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)
                - q.num() % u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS)
        } else {
            1
        };
        for offset in 0..count {
            let num = q.num() + offset;
            if last_sent.is_some_and(|last| num <= last) {
                continue;
            }
            let issued = engine.reissue_q_block2(id, num).map_err(Error::Block)?;
            let mid = if last_sent.is_none() {
                q_response_mid(engine, io, ids, now_ms, meta, first_ty, dedup_closed)?
            } else {
                ids.next_for(engine, io, now_ms)?
            };
            let ty = Type::NonConfirmable;
            send_issued(
                engine, io, meta, response, ty, mid, issued, true, None, oscore_ctx,
            )?;
            if let Some(mut transfer) = engine.tx_body_transfer(id) {
                let changed = if transfer.q_observe_sequence().is_some()
                    && response.observe_seq().is_some()
                {
                    transfer.record_q_observe_non(mid, now_ms);
                    true
                } else {
                    transfer.record_q2_repair(issued.block())
                };
                if changed {
                    engine
                        .storage_mut()
                        .set_tx_body_transfer(id, transfer)
                        .map_err(|_| Error::CommitAfterSend)?;
                }
            }
            last_sent = Some(num);
            if !issued.block().more() {
                break 'ranges;
            }
        }
    }
    if let Some(mut transfer) = engine.tx_body_transfer(id)
        && transfer.q2_window_due().is_some()
    {
        transfer.arm_q2_window(completion_time(io, now_ms), ids.jitter());
        engine
            .storage_mut()
            .set_tx_body_transfer(id, transfer)
            .map_err(|_| Error::CommitAfterSend)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_q_window_async, bound(crate::app::async_server::ProtocolIo), calls(q_response_mid => q_response_mid_async, send_issued => send_issued_async, commit_q_window_send => async_server::commit_q_window_send_async, completion_time => async_server::completion_time_async))]
fn issue_q_window<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    first_ty: Type,
    id: SlotId,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    dedup_closed: &mut Option<DedupClosed>,
    mut accepted_at: Option<&mut u64>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let retained_observe = engine
        .tx_body_transfer(id)
        .is_some_and(|transfer| transfer.q_observe_sequence().is_some());
    let confirmable = retained_observe && first_ty == Type::Confirmable;
    if confirmable {
        let mut transfer = engine
            .tx_body_transfer(id)
            .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
        transfer.set_q_observe_confirmable();
        if transfer.q_observe_pending_mid().is_some() {
            return Ok(());
        }
        engine
            .storage_mut()
            .set_tx_body_transfer(id, transfer)
            .map_err(Error::Slot)?;
    }
    let mut extra = 0u16;
    loop {
        let issued = match engine.peek_q_block2(id) {
            Ok(issued) => issued,
            Err(BlockTransferError::OutsideWindow) => {
                if !confirmable
                    && (response.observe_seq().is_some()
                        || (meta.request.is_safe() && !retained_observe))
                {
                    let mut transfer = engine.tx_body_transfer(id).ok_or(Error::CommitAfterSend)?;
                    transfer.arm_q2_window(completion_time(io, now_ms), ids.jitter());
                    engine
                        .storage_mut()
                        .set_tx_body_transfer(id, transfer)
                        .map_err(|_| Error::CommitAfterSend)?;
                }
                return Ok(());
            }
            Err(e) => return Err(Error::Block(e)),
        };
        let mid = if extra == 0 {
            q_response_mid(engine, io, ids, now_ms, meta, first_ty, dedup_closed)?
        } else {
            ids.next_for(engine, io, now_ms)?
        };
        let ty = if confirmable {
            Type::Confirmable
        } else {
            Type::NonConfirmable
        };
        send_issued(
            engine,
            io,
            meta,
            response,
            ty,
            mid,
            issued,
            true,
            confirmable.then_some((now_ms, mid, ids.jitter())),
            oscore_ctx,
        )?;
        commit_q_window_send(engine, issued)?;
        if !retained_observe && let Some(last) = accepted_at.as_deref_mut() {
            *last = completion_time(io, now_ms);
            if issued.block().num() == 0
                && let Some(mut transfer) = engine.tx_body_transfer(id)
                && transfer.plain_q_snapshot()
                && meta.request.is_safe()
            {
                transfer.arm_q2_window(*last, ids.jitter());
                engine
                    .storage_mut()
                    .set_tx_body_transfer(id, transfer)
                    .map_err(|_| Error::CommitAfterSend)?;
            }
        }
        if retained_observe && !confirmable {
            let sent = completion_time(io, now_ms);
            if let Some(last) = accepted_at.as_deref_mut() {
                *last = sent;
            }
            if response.observe_seq().is_some() {
                let mut transfer = engine.tx_body_transfer(id).ok_or(Error::CommitAfterSend)?;
                transfer.record_q_observe_non(mid, sent);
                engine
                    .storage_mut()
                    .set_tx_body_transfer(id, transfer)
                    .map_err(|_| Error::CommitAfterSend)?;
            }
        }
        if confirmable {
            let mut transfer = engine.tx_body_transfer(id).ok_or(Error::CommitAfterSend)?;
            transfer.set_q_observe_pending_mid(Some(mid));
            engine
                .storage_mut()
                .set_tx_body_transfer(id, transfer)
                .map_err(|_| Error::CommitAfterSend)?;
            return Ok(());
        }
        extra = extra.saturating_add(1);
        if issued.complete() {
            // A lost fragment of a write result must be recoverable after
            // the last send. Its existing snapshot deadline frees the slot.
            let retained_write = !meta.request.is_safe()
                && engine
                    .with_tx_body_transfer(id, |t| t.plain_q_snapshot())
                    .unwrap_or(false);
            if !retained_observe && !retained_write {
                // A Continue may complete the original stream between two
                // repair sets. Its final block only releases its own claim.
                if let Some(mut transfer) = engine.tx_body_transfer(id)
                    && transfer.q2_repair().is_some()
                {
                    transfer.release_after_q2_repair();
                    engine.storage_mut().set_tx_body_transfer(id, transfer)?;
                } else {
                    let _ = engine.release_tx_body(id);
                }
            }
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(send_issued_async, bound(crate::app::async_server::ProtocolIo), calls(finish_send => finish_send_async))]
fn send_issued<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    issued: OutgoingBlock,
    q_block: bool,
    pending: Option<(u64, MessageId, u32)>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    let tx = encode_issued::<S, T, REQUESTS>(
        engine, meta, response, ty, mid, issued, q_block, oscore_ctx,
    )?;
    finish_send(engine, io, tx, meta.dest, pending)
}

#[allow(clippy::too_many_arguments)]
fn encode_issued<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    issued: OutgoingBlock,
    q_block: bool,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<SlotId, Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let size2 = if q_block {
        engine.with_tx_body_transfer(issued.id(), |t| t.filled())
    } else {
        None
    };
    let Some(tx) = acquire_tx_or_evict(engine) else {
        return Err(Error::Saturated);
    };
    let block = Some(BlockOpt {
        value: issued.block(),
        q_block,
        size2,
    });
    if let Some(result) = engine.encode_tx_from_body::<Error<T::Error>>(
        issued.id(),
        issued.offset(),
        issued.len(),
        tx,
        |payload, out| {
            let out = if oscore::is_active(oscore_ctx) {
                let limit = out.len().min(S::TX_DATAGRAM_BYTES);
                &mut out[..limit]
            } else {
                out
            };
            encode_response_into(
                meta.dest,
                ty,
                mid,
                meta.token,
                response,
                payload,
                block,
                meta.block1,
                oscore_ctx,
                meta.oscore,
                out,
            )
        },
    ) {
        return match result {
            Ok(_) => Ok(tx),
            Err(e) => {
                let _ = engine.release_tx(tx);
                Err(e)
            }
        };
    }
    encode_issued_staged::<S, T, REQUESTS>(
        engine, tx, meta, response, ty, mid, issued, block, oscore_ctx,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn encode_issued_staged<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    tx: SlotId,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    ty: Type,
    mid: MessageId,
    issued: OutgoingBlock,
    block: Option<BlockOpt>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<SlotId, Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + DedupSlots,
    T: crate::storage::DatagramTransport,
{
    let mut chunk = [0u8; 1024];
    let n = match copy_issued(engine, issued, &mut chunk) {
        Ok(n) => n,
        Err(e) => {
            let _ = engine.release_tx(tx);
            return Err(Error::Block(e));
        }
    };
    if let Err(e) = encode_response(
        engine,
        meta.dest,
        tx,
        ty,
        mid,
        meta.token,
        response,
        &chunk[..n],
        block,
        meta.block1,
        oscore_ctx,
        meta.oscore,
    ) {
        let _ = engine.release_tx(tx);
        return Err(e);
    }
    Ok(tx)
}

fn copy_issued<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    issued: OutgoingBlock,
    dest: &mut [u8],
) -> Result<usize, BlockTransferError> {
    let payload = engine
        .tx_body_payload(issued.id())
        .ok_or(BlockTransferError::NoTransfer)?;
    let end = issued
        .offset()
        .checked_add(issued.len())
        .ok_or(BlockTransferError::Overflow)?;
    if end > payload.len() || issued.len() > dest.len() {
        return Err(BlockTransferError::Overflow);
    }
    dest[..issued.len()].copy_from_slice(&payload[issued.offset()..end]);
    #[cfg(feature = "diagnostics")]
    crate::storage::WorkMetrics::add(
        &mut engine.work_metrics_mut().block_tx_staged_bytes,
        issued.len(),
    );
    Ok(issued.len())
}

#[allow(clippy::too_many_arguments)]
fn encode_response<S: Storage + DatagramSlots, E, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    response: &Response<'_, S::Token>,
    payload: &[u8],
    block: Option<BlockOpt>,
    block1: Option<UploadReply>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    if block.is_none()
        && block1.is_none()
        && response.has_only_etag_and_format()
        && !response.fresh_piv()
    {
        return encode_response_basic(
            engine, peer, tx, ty, mid, token, response, payload, oscore_ctx, oscore_req,
        );
    }
    // Without Location options at most eight entries are reachable: ETag,
    // Observe, Content-Format, Max-Age, Block2/Q-Block2, Size2, one upload option and Echo.
    // The full path preserves both eight-entry Location lists and all metadata.
    if !response.has_locations() {
        encode_response_options::<S, E, REQUESTS, 8>(
            engine, peer, tx, ty, mid, token, response, payload, block, block1, oscore_ctx,
            oscore_req,
        )
    } else {
        encode_response_locations(
            engine, peer, tx, ty, mid, token, response, payload, block, block1, oscore_ctx,
            oscore_req,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_response_basic<S: Storage + DatagramSlots, E, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    response: &Response<'_, S::Token>,
    payload: &[u8],
    oscore_ctx: &oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    response.validate().map_err(Error::Response)?;
    let etag = response.etag_bytes();
    let format = response.format();
    let encoded = format.unwrap_or(ContentFormat::TEXT_PLAIN).encode();
    // These two option numbers are already ordered. Select only present
    // values; the both-absent case is the empty slice 1..1. This avoids
    // initializing and moving general option scratch on ordinary replies.
    let options = [
        Opt::etag(etag.unwrap_or(&[])),
        Opt::content_format(&encoded),
    ];
    let start = usize::from(etag.is_none());
    let end = if format.is_some() { 2 } else { 1 };
    let msg = Message::new(ty, response.code(), mid)
        .with_token(token)
        .with_options(&options[start..end])
        .with_payload(payload);
    oscore::encode_message(oscore_ctx, peer, oscore_req, engine, tx, &msg)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn encode_response_locations<S: Storage + DatagramSlots, E, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    response: &Response<'_, S::Token>,
    payload: &[u8],
    block: Option<BlockOpt>,
    block1: Option<UploadReply>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    encode_response_options::<S, E, REQUESTS, { 8 + 2 * LOCATION_MAX }>(
        engine, peer, tx, ty, mid, token, response, payload, block, block1, oscore_ctx, oscore_req,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_response_options<
    S: Storage + DatagramSlots,
    E,
    const REQUESTS: usize,
    const OPTIONS: usize,
>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    response: &Response<'_, S::Token>,
    payload: &[u8],
    block: Option<BlockOpt>,
    block1: Option<UploadReply>,
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    response.validate().map_err(Error::Response)?;
    let cf = response.format().map(crate::ContentFormat::encode);
    let max_age = response.max_age_secs().map(EncodedUint::new);
    let observe = response
        .observe_seq()
        .map(|seq| encode_uint(seq & 0x00ff_ffff));
    let block_enc = block.map(|b| b.value.encode());
    let size2_enc = block
        .and_then(|b| b.size2)
        .map(|n| encode_uint(u32::try_from(n).unwrap_or(u32::MAX)));
    let upload = block1.map(|option| match option {
        UploadReply::Block1(value) | UploadReply::QBlock1(value) => value.encode(),
        UploadReply::Size1(bytes) => encode_uint(bytes),
    });
    let echo = response.echo_option();
    let mut opts = OptionsBuilder::<OPTIONS>::new();
    let filled = (|| -> Result<(), EncodeError> {
        if let Some(etag) = response.etag_bytes() {
            push_opt(&mut opts, Opt::etag(etag))?;
        }
        if let Some(ref encoded) = observe {
            push_opt(&mut opts, Opt::observe(encoded))?;
        }
        for segment in response.location_paths() {
            push_opt(&mut opts, Opt::location_path(segment))?;
        }
        if let Some(ref encoded) = cf {
            push_opt(&mut opts, Opt::content_format(encoded))?;
        }
        if let Some(ref encoded) = max_age {
            push_opt(&mut opts, Opt::max_age(encoded))?;
        }
        for query in response.location_queries() {
            push_opt(&mut opts, Opt::location_query(query))?;
        }
        if let Some(ref encoded) = block_enc {
            if block.is_some_and(|b| b.q_block) {
                if let Some(ref size2) = size2_enc {
                    push_opt(&mut opts, Opt::size2(size2))?;
                }
                push_opt(&mut opts, Opt::q_block2(encoded))?;
            } else {
                push_opt(&mut opts, Opt::block2(encoded))?;
            }
        }
        if let (Some(option), Some(encoded)) = (block1, upload.as_ref()) {
            push_opt(
                &mut opts,
                match option {
                    UploadReply::Block1(_) => Opt::block1(encoded),
                    UploadReply::QBlock1(_) => Opt::q_block1(encoded),
                    UploadReply::Size1(_) => Opt::size1(encoded),
                },
            )?;
        }
        if let Some(ref echo) = echo {
            push_opt(&mut opts, Opt::echo(echo.as_slice()))?;
        }
        Ok(())
    })();
    match filled {
        Ok(()) => {
            let msg = Message::new(ty, response.code(), mid)
                .with_token(token)
                .with_options(opts.as_slice())
                .with_payload(payload);
            if response.fresh_piv()
                || block.is_some_and(|b| b.q_block)
                || (response.observe_seq().is_some() && ty != Type::Acknowledgement)
            {
                oscore::encode_notification(oscore_ctx, peer, oscore_req, engine, tx, &msg)
            } else {
                oscore::encode_message(oscore_ctx, peer, oscore_req, engine, tx, &msg)
            }
        }
        Err(EncodeError::OptionsFull) => {
            encode_options_full_500(engine, peer, tx, ty, mid, token, oscore_ctx, oscore_req)
        }
        Err(e) => Err(Error::Message(SlotMessageError::Encode(e))),
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_response_into<K: OwnedToken, E, const REQUESTS: usize>(
    peer: Endpoint,
    ty: Type,
    mid: MessageId,
    token: K,
    response: &Response<'_, K>,
    payload: &[u8],
    block: Option<BlockOpt>,
    block1: Option<UploadReply>,
    oscore_ctx: &mut oscore::Field<REQUESTS, K>,
    oscore_req: oscore::Request,
    out: &mut [u8],
) -> Result<usize, Error<E>> {
    if !response.has_locations() {
        encode_response_options_into::<K, E, REQUESTS, 8>(
            peer, ty, mid, token, response, payload, block, block1, oscore_ctx, oscore_req, out,
        )
    } else {
        encode_response_options_into::<K, E, REQUESTS, { 8 + 2 * LOCATION_MAX }>(
            peer, ty, mid, token, response, payload, block, block1, oscore_ctx, oscore_req, out,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_response_options_into<K: OwnedToken, E, const REQUESTS: usize, const OPTIONS: usize>(
    peer: Endpoint,
    ty: Type,
    mid: MessageId,
    token: K,
    response: &Response<'_, K>,
    payload: &[u8],
    block: Option<BlockOpt>,
    block1: Option<UploadReply>,
    oscore_ctx: &mut oscore::Field<REQUESTS, K>,
    oscore_req: oscore::Request,
    out: &mut [u8],
) -> Result<usize, Error<E>> {
    response.validate().map_err(Error::Response)?;
    let cf = response.format().map(crate::ContentFormat::encode);
    let max_age = response.max_age_secs().map(EncodedUint::new);
    let observe = response
        .observe_seq()
        .map(|seq| encode_uint(seq & 0x00ff_ffff));
    let block_enc = block.map(|b| b.value.encode());
    let size2_enc = block
        .and_then(|b| b.size2)
        .map(|n| encode_uint(u32::try_from(n).unwrap_or(u32::MAX)));
    let upload = block1.map(|option| match option {
        UploadReply::Block1(value) | UploadReply::QBlock1(value) => value.encode(),
        UploadReply::Size1(bytes) => encode_uint(bytes),
    });
    let echo = response.echo_option();
    let mut opts = OptionsBuilder::<OPTIONS>::new();
    let filled = (|| -> Result<(), EncodeError> {
        if let Some(etag) = response.etag_bytes() {
            push_opt(&mut opts, Opt::etag(etag))?;
        }
        if let Some(ref encoded) = observe {
            push_opt(&mut opts, Opt::observe(encoded))?;
        }
        for segment in response.location_paths() {
            push_opt(&mut opts, Opt::location_path(segment))?;
        }
        if let Some(ref encoded) = cf {
            push_opt(&mut opts, Opt::content_format(encoded))?;
        }
        if let Some(ref encoded) = max_age {
            push_opt(&mut opts, Opt::max_age(encoded))?;
        }
        for query in response.location_queries() {
            push_opt(&mut opts, Opt::location_query(query))?;
        }
        if let Some(ref encoded) = block_enc {
            if block.is_some_and(|b| b.q_block) {
                if let Some(ref size2) = size2_enc {
                    push_opt(&mut opts, Opt::size2(size2))?;
                }
                push_opt(&mut opts, Opt::q_block2(encoded))?;
            } else {
                push_opt(&mut opts, Opt::block2(encoded))?;
            }
        }
        if let (Some(option), Some(encoded)) = (block1, upload.as_ref()) {
            push_opt(
                &mut opts,
                match option {
                    UploadReply::Block1(_) => Opt::block1(encoded),
                    UploadReply::QBlock1(_) => Opt::q_block1(encoded),
                    UploadReply::Size1(_) => Opt::size1(encoded),
                },
            )?;
        }
        if let Some(ref echo) = echo {
            push_opt(&mut opts, Opt::echo(echo.as_slice()))?;
        }
        Ok(())
    })();
    match filled {
        Ok(()) => {
            let msg = Message::new(ty, response.code(), mid)
                .with_token(token)
                .with_options(opts.as_slice())
                .with_payload(payload);
            if response.fresh_piv()
                || block.is_some_and(|b| b.q_block)
                || (response.observe_seq().is_some() && ty != Type::Acknowledgement)
            {
                oscore::stage_notification(oscore_ctx, peer, oscore_req, &msg, out)
            } else {
                oscore::stage_message(oscore_ctx, peer, oscore_req, &msg, out)
            }
        }
        Err(EncodeError::OptionsFull) => {
            let problem =
                Response::<K>::titled_problem(Code::INTERNAL_SERVER_ERROR, "Options full");
            let cf = problem.format().map(crate::ContentFormat::encode);
            let opts = cf.as_ref().map(Opt::content_format);
            let msg = Message::new(ty, problem.code(), mid)
                .with_token(token)
                .with_options(opts.as_slice())
                .with_payload(problem.payload());
            oscore::stage_message(oscore_ctx, peer, oscore_req, &msg, out)
        }
        Err(e) => Err(Error::Message(SlotMessageError::Encode(e))),
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_notification<S: Storage + DatagramSlots, E, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    response: &Response<'_, S::Token>,
    payload: &[u8],
    oscore_ctx: &mut oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    response.validate().map_err(Error::Response)?;
    let cf = response.format().map(crate::ContentFormat::encode);
    let max_age = response.max_age_secs().map(EncodedUint::new);
    let observe = response
        .observe_seq()
        .map(|seq| encode_uint(seq & 0x00ff_ffff));
    // Only ETag, Observe, Content-Format and Max-Age are reachable here.
    let mut opts = OptionsBuilder::<4>::new();
    let filled = (|| -> Result<(), EncodeError> {
        if let Some(etag) = response.etag_bytes() {
            push_opt(&mut opts, Opt::etag(etag))?;
        }
        if let Some(ref encoded) = observe {
            push_opt(&mut opts, Opt::observe(encoded))?;
        }
        if let Some(ref encoded) = cf {
            push_opt(&mut opts, Opt::content_format(encoded))?;
        }
        if let Some(ref encoded) = max_age {
            push_opt(&mut opts, Opt::max_age(encoded))?;
        }
        Ok(())
    })();
    match filled {
        Ok(()) => {
            let msg = Message::new(ty, response.code(), mid)
                .with_token(token)
                .with_options(opts.as_slice())
                .with_payload(payload);
            oscore::encode_notification(oscore_ctx, peer, oscore_req, engine, tx, &msg)
        }
        Err(EncodeError::OptionsFull) => {
            encode_options_full_500(engine, peer, tx, ty, mid, token, oscore_ctx, oscore_req)
        }
        Err(e) => Err(Error::Message(SlotMessageError::Encode(e))),
    }
}

pub(crate) fn push_opt<'a, const N: usize>(
    opts: &mut OptionsBuilder<'a, N>,
    opt: Opt<'a>,
) -> Result<(), EncodeError> {
    opts.push(opt)
        .map(|_| ())
        .map_err(|_| EncodeError::OptionsFull)
}

/// 5.00 when the response option list cannot be built.
///
/// Under attached OSCORE this is OSCORE-protected. It must not fall back
/// to unprotected traffic.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_options_full_500<S: Storage + DatagramSlots, E, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    peer: Endpoint,
    tx: SlotId,
    ty: Type,
    mid: MessageId,
    token: S::Token,
    oscore_ctx: &oscore::Field<REQUESTS, S::Token>,
    oscore_req: oscore::Request,
) -> Result<(), Error<E>> {
    let response: Response<'_, S::Token> =
        Response::titled_problem(Code::INTERNAL_SERVER_ERROR, "Options full");
    response.validate().map_err(Error::Response)?;
    let cf = response.format().map(crate::ContentFormat::encode);
    let mut opts = OptionsBuilder::<4>::new();
    if let Some(ref encoded) = cf {
        push_opt(&mut opts, Opt::content_format(encoded))
            .map_err(|e| Error::Message(SlotMessageError::Encode(e)))?;
    }
    let msg = Message::new(ty, response.code(), mid)
        .with_token(token)
        .with_options(opts.as_slice())
        .with_payload(response.payload());
    oscore::encode_message(oscore_ctx, peer, oscore_req, engine, tx, &msg)
}

enum Replay<E> {
    Hit(Result<(), Error<E>>),
    Miss,
}

enum KeepTx {
    Yes,
    No,
}

/// Last POST/PATCH/FETCH whose Dedup insert failed. Compact: one key.
#[derive(Clone, Copy)]
struct DedupClosed {
    key: DedupKey,
    due_ms: u64,
}

/// GET / PUT / DELETE / iPATCH may re-run when a live Dedup row has no
/// replay (RFC 7252 §4.5 MAY). POST / PATCH / FETCH never re-run.
fn request_may_rerun_on_duplicate(code: Code) -> bool {
    matches!(code, Code::GET | Code::PUT | Code::DELETE | Code::IPATCH)
}

#[coaptic_io::dual_io(replay_con_request_async, bound(crate::app::async_server::ProtocolIo), calls(replay_closed => replay_closed_async, send_replay_bytes => send_replay_bytes_async, send_empty_ack => send_empty_ack_async), methods(send_tx => send_tx_async))]
fn replay_con_request<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    peer: Endpoint,
    mid: MessageId,
    code: Code,
    now_ms: u64,
    dedup_closed: &mut Option<DedupClosed>,
) -> Replay<T::Error>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    let key = DedupKey::new(mid, peer);
    let Some(id) = engine.lookup_dedup(key) else {
        return replay_closed(engine, io, peer, mid, code, now_ms, dedup_closed);
    };
    let Some(entry) = engine.dedup_entry(id) else {
        return replay_closed(engine, io, peer, mid, code, now_ms, dedup_closed);
    };
    if entry.due_ms() != 0 && now_ms >= entry.due_ms() {
        release_dedup_row(engine, entry);
        return replay_closed(engine, io, peer, mid, code, now_ms, dedup_closed);
    }
    if let Some(bytes) = entry.replay() {
        return Replay::Hit(send_replay_bytes(engine, io, peer, bytes));
    }
    if let Some(tx) = entry.tx_pin() {
        return Replay::Hit(engine.send_tx(io, tx).map(|_| ()).map_err(Into::into));
    }
    if request_may_rerun_on_duplicate(code) {
        Replay::Miss
    } else {
        // Never silent: ACK the CON so the client stops RTO. Persist the
        // empty ACK so a later Miss-after-lifetime is the only re-run path.
        remember_empty_ack(engine, peer, mid, now_ms, code, dedup_closed);
        Replay::Hit(send_empty_ack(engine, io, peer, mid))
    }
}

/// POST / PATCH / FETCH: insert failure after the first response is
/// fail-closed (empty ACK), not Miss.
#[coaptic_io::dual_io(replay_closed_async, bound(crate::app::async_server::ProtocolIo), calls(send_empty_ack => send_empty_ack_async))]
fn replay_closed<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    peer: Endpoint,
    mid: MessageId,
    code: Code,
    now_ms: u64,
    dedup_closed: &mut Option<DedupClosed>,
) -> Replay<T::Error>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    if request_may_rerun_on_duplicate(code) {
        return Replay::Miss;
    }
    let Some(closed) = *dedup_closed else {
        return Replay::Miss;
    };
    if closed.key != DedupKey::new(mid, peer) {
        return Replay::Miss;
    }
    if closed.due_ms != 0 && now_ms >= closed.due_ms {
        *dedup_closed = None;
        return Replay::Miss;
    }
    remember_empty_ack(engine, peer, mid, now_ms, code, dedup_closed);
    Replay::Hit(send_empty_ack(engine, io, peer, mid))
}

#[coaptic_io::dual_io(send_replay_bytes_async, bound(crate::app::async_server::ProtocolIo), methods(send_owned_packet => send_owned_packet_async))]
fn send_replay_bytes<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    dest: Endpoint,
    bytes: &[u8],
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    let Some(tx) = admission::control_tx(engine) else {
        return Err(Error::Saturated);
    };
    if let Err(e) = engine.write_tx(tx, bytes, dest) {
        let _ = engine.release_tx(tx);
        return Err(Error::Slot(e));
    }
    engine.send_owned_packet(io, tx).map_err(Error::from)
}

#[coaptic_io::dual_io(send_pinned_tx_async, bound(crate::app::async_server::ProtocolIo), methods(send_tx => send_tx_async))]
fn send_pinned_tx<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    tx: SlotId,
    dest: Endpoint,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots,
    T: DatagramIo,
{
    if let Err(e) = engine.set_tx_endpoint(tx, dest) {
        let _ = engine.release_tx(tx);
        return Err(Error::Slot(e));
    }
    engine.send_tx(io, tx)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn remember_tx_reply<S: Storage + DatagramSlots + DedupSlots>(
    engine: &mut Engine<S>,
    tx: SlotId,
    dest: Endpoint,
    mid: MessageId,
    request_ty: Type,
    now_ms: u64,
    request: Code,
    dedup_closed: &mut Option<DedupClosed>,
) -> KeepTx {
    if request_ty != Type::Confirmable {
        return KeepTx::No;
    }
    let due = dedup_due_ms(now_ms);
    let key = DedupKey::new(mid, dest);
    if let Some((stored, pinned_tx)) = engine.storage_mut().try_store_app_dedup_tx(tx, key, due) {
        note_dedup_outcome(stored, key, due, request, dedup_closed);
        return if pinned_tx { KeepTx::Yes } else { KeepTx::No };
    }
    let mut entry = DedupEntry::new(mid, dest).with_due_ms(due);
    let inline = {
        let Ok(access) = engine.access_tx(tx) else {
            remember_empty_ack(engine, dest, mid, now_ms, request, dedup_closed);
            return KeepTx::No;
        };
        let slice = access.as_bytes();
        if slice.len() <= DedupEntry::REPLAY_MAX {
            entry = entry.with_replay(slice);
            true
        } else {
            entry = entry.with_tx_pin(tx);
            false
        }
    };
    if note_dedup_store(engine, entry, request, dedup_closed) && !inline {
        KeepTx::Yes
    } else {
        KeepTx::No
    }
}

fn remember_empty_ack<S: Storage + DedupSlots>(
    engine: &mut Engine<S>,
    dest: Endpoint,
    mid: MessageId,
    now_ms: u64,
    request: Code,
    dedup_closed: &mut Option<DedupClosed>,
) {
    let key = DedupKey::new(mid, dest);
    let due = dedup_due_ms(now_ms);
    let mut buf = [0u8; 16];
    let Ok(n) = encode(&Message::empty_ack(mid), &mut buf) else {
        note_dedup_outcome(false, key, due, request, dedup_closed);
        return;
    };
    if let Some(stored) =
        engine
            .storage_mut()
            .try_store_app_dedup_reply(key, due, Some(&buf[..n]), None)
    {
        note_dedup_outcome(stored, key, due, request, dedup_closed);
        return;
    }
    let _ = note_dedup_store(
        engine,
        DedupEntry::new(mid, dest)
            .with_due_ms(due)
            .with_replay(&buf[..n]),
        request,
        dedup_closed,
    );
}

fn note_dedup_outcome(
    stored: bool,
    key: DedupKey,
    due_ms: u64,
    request: Code,
    dedup_closed: &mut Option<DedupClosed>,
) -> bool {
    if stored {
        if dedup_closed.as_ref().is_some_and(|c| c.key == key) {
            *dedup_closed = None;
        }
        true
    } else {
        if !request_may_rerun_on_duplicate(request) {
            let already = dedup_closed.as_ref().is_some_and(|c| c.key == key);
            if !already {
                *dedup_closed = Some(DedupClosed { key, due_ms });
            }
        }
        false
    }
}

fn note_dedup_store<S: Storage + DedupSlots>(
    engine: &mut Engine<S>,
    entry: DedupEntry,
    request: Code,
    dedup_closed: &mut Option<DedupClosed>,
) -> bool {
    let key = entry.key();
    let due_ms = entry.due_ms();
    let stored = store_request_dedup(engine, entry);
    note_dedup_outcome(stored, key, due_ms, request, dedup_closed)
}

fn store_request_dedup<S: Storage + DedupSlots>(engine: &mut Engine<S>, entry: DedupEntry) -> bool {
    if !entry.has_usable_replay() {
        return false;
    }
    if let Some(stored) = engine.storage_mut().try_store_app_dedup(entry) {
        return stored;
    }
    release_existing_dedup(engine, entry.key());
    if engine.insert_dedup(entry).is_some() {
        return true;
    }
    evict_oldest_app_dedup(engine) && engine.insert_dedup(entry).is_some()
}

fn release_existing_dedup<S: Storage + DedupSlots>(engine: &mut Engine<S>, key: DedupKey) {
    let Some(id) = engine.lookup_dedup(key) else {
        return;
    };
    if let Some(old) = engine.dedup_entry(id) {
        release_dedup_row(engine, old);
    } else {
        let _ = engine.remove_dedup(key);
    }
}

fn release_dedup_row<S: Storage + DedupSlots>(engine: &mut Engine<S>, entry: DedupEntry) {
    if let Some(pin) = entry.tx_pin() {
        let _ = engine.release_tx(pin);
    }
    let _ = engine.remove_dedup(entry.key());
}

fn dedup_due_ms(now_ms: u64) -> u64 {
    now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS))
}

fn expire_request_dedup<S: Storage + DedupSlots>(
    engine: &mut Engine<S>,
    dedup_closed: &mut Option<DedupClosed>,
    now_ms: u64,
) {
    if let Some(closed) = *dedup_closed
        && closed.due_ms != 0
        && now_ms >= closed.due_ms
    {
        *dedup_closed = None;
    }
    if engine.storage_mut().dedup().is_empty() || engine.storage_mut().try_expire_dedup(now_ms) {
        return;
    }
    let refresh = match engine.storage().dedup_expiry_check(now_ms) {
        crate::storage::DedupExpiry::Skip => return,
        crate::storage::DedupExpiry::Scan => false,
        crate::storage::DedupExpiry::Refresh => true,
    };
    let mut lower_bound = 0;
    let n = engine.capacities().dedup_entries;
    for i in 0..n {
        let Some(entry) = engine.dedup_entry_ref(SlotId::from_index(i)) else {
            continue;
        };
        let due = entry.due_ms();
        // Include pre-removal observations. Removal is by key and need not
        // remove this exact slot in a backend that permits duplicate keys.
        if refresh && due != 0 && (lower_bound == 0 || due < lower_bound) {
            lower_bound = due;
        }
        if due != 0 && now_ms >= due {
            let entry = *entry;
            release_dedup_row(engine, entry);
        }
    }
    if refresh {
        engine.storage_mut().finish_dedup_expiry(lower_bound);
    }
}

use admission::acquire_tx_or_evict;

fn evict_one_dedup_pin<S: Storage + DedupSlots>(engine: &mut Engine<S>) -> bool {
    let n = engine.capacities().dedup_entries;
    let mut best: Option<&DedupEntry> = None;
    for i in 0..n {
        let Some(entry) = engine.dedup_entry_ref(SlotId::from_index(i)) else {
            continue;
        };
        if entry.tx_pin().is_none() || entry.due_ms() == 0 {
            continue;
        }
        match best {
            Some(cur) if entry.due_ms() >= cur.due_ms() => {}
            _ => best = Some(entry),
        }
    }
    let Some(&entry) = best else {
        return false;
    };
    if let Some(pin) = entry.tx_pin() {
        let _ = engine.release_tx(pin);
    }
    let _ = engine.remove_dedup(entry.key());
    let mut buf = [0u8; 16];
    if let Ok(n) = encode(&Message::empty_ack(entry.message_id()), &mut buf) {
        let row = DedupEntry::new(entry.message_id(), entry.endpoint())
            .with_due_ms(entry.due_ms())
            .with_replay(&buf[..n]);
        let _ = engine.insert_dedup(row);
    }
    true
}

fn evict_oldest_app_dedup<S: Storage + DedupSlots>(engine: &mut Engine<S>) -> bool {
    let n = engine.capacities().dedup_entries;
    let mut best: Option<&DedupEntry> = None;
    for i in 0..n {
        let Some(entry) = engine.dedup_entry_ref(SlotId::from_index(i)) else {
            continue;
        };
        if entry.due_ms() == 0 {
            continue;
        }
        match best {
            Some(cur) if entry.due_ms() >= cur.due_ms() => {}
            _ => best = Some(entry),
        }
    }
    let Some(&entry) = best else {
        return false;
    };
    release_dedup_row(engine, entry);
    true
}

/// Send occupied TX `tx` to `dest`.
///
/// When `pending` is `Some`, admit the CON into the pending table **before**
/// `send_tx` so a second CON to the same peer cannot occupy TX without RTO
/// ([`Transmission::NSTART`](crate::message::Transmission::NSTART)). `None`
/// from [`Engine::record_pending_con`](Engine::record_pending_con) releases
/// the slot and returns [`Error::Saturated`]. An IO failure after admit
/// takes the pending mark and releases TX.
pub(crate) fn finish_send<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    tx: SlotId,
    dest: Endpoint,
    pending: Option<(u64, MessageId, u32)>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons,
    T: DatagramIo,
{
    send::finish(engine, io, tx, dest, pending)
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "oscore")]
#[coaptic_io::dual_io(oscore_inbound_error_async, bound(crate::app::async_server::ProtocolIo), calls(send_response => send_response_async))]
fn oscore_inbound_error<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    parsed: &crate::message::ParsedMessage<'_, S::Token>,
    peer: Endpoint,
    now_ms: u64,
    err: oscore::InboundError,
    dedup_closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + BodySlots + DedupSlots,
    T: DatagramIo,
{
    #[cfg(feature = "oscore")]
    {
        // AEAD / replay / OSCORE-option processing: silent drop (no 4.00
        // decrypt oracle). A response is never answered. Only a *plain*
        // request (no OSCORE option) while a context is attached is 4.01.
        if !parsed.code().is_request() || parsed.oscore().is_some() {
            return Ok(());
        }
        let _ = err;
        let meta = SendResponse {
            dest: peer,
            ty: parsed.ty(),
            mid: parsed.message_id(),
            token: parsed.token(),
            no_response: NoResponse::DEFAULT,
            block2: None,
            q_block2: None,
            q_request: None,
            block1: None,
            oscore: oscore::no_request(),
            request: parsed.code(),
        };
        send_response(
            engine,
            io,
            ids,
            meta,
            // Unprotected OSCORE processing error: Max-Age 0 so a
            // cacheable 4.01 does not stick in intermediaries
            // (`knowledge/rfcs/rfc8613.txt` §8.2 / §4.1.3.1).
            &Response::titled_problem(Code::UNAUTHORIZED, "Unauthorized").max_age(0),
            now_ms,
            &mut oscore::empty_field::<4, S::Token>(),
            dedup_closed,
        )
    }
    #[cfg(not(feature = "oscore"))]
    {
        let _ = (engine, io, ids, parsed, peer, now_ms, err, dedup_closed);
        Ok(())
    }
}

fn unauthorized_echo<K: OwnedToken>(decision: EchoDecision) -> Response<'static, K> {
    let response = Response::titled_problem(Code::UNAUTHORIZED, "Unauthorized").max_age(0);
    match decision {
        EchoDecision::Challenge(challenge) => response.echo(challenge),
        EchoDecision::Reject | EchoDecision::Accept => response,
    }
}

fn szx_for(block2: Option<BlockValue>, q_block2: Option<BlockValue>) -> u8 {
    match q_block2.or(block2) {
        Some(block) if !block.is_bert() => block.szx(),
        _ => BlockValue::SZX_MAX,
    }
}

#[derive(Clone, Copy)]
struct BlockOpt {
    value: BlockValue,
    q_block: bool,
    size2: Option<usize>,
}

/// A fixed body limit replaces the upload acknowledgement on 4.13.
#[derive(Clone, Copy)]
enum UploadReply {
    Block1(BlockValue),
    QBlock1(BlockValue),
    Size1(u32),
}

/// The first selector is already decoded. Only repeated selectors need a cursor.
struct QBlock2Request<'a> {
    first: BlockValue,
    // Only repeated selectors can span sets and borrow the body.
    exclusion: u32,
    additional: crate::message::OptionTail<'a>,
    // Borrow the validated options and FETCH payload together until admission.
    snapshot_request: Option<crate::message::MessageSelection<'a>>,
    restore_if_none_match: bool,
}

impl QBlock2Request<'_> {
    fn repeated(&self) -> bool {
        !self.additional.is_empty()
    }

    fn values(&self) -> impl Iterator<Item = BlockValue> + '_ {
        core::iter::once(self.first).chain(
            crate::message::BlockOptions::q_block2_from(self.additional)
                .map(|value| value.expect("validated Q-Block2 selection")),
        )
    }
}

#[derive(Clone, Copy)]
struct SendResponse<'a, K: OwnedToken = crate::message::Token> {
    dest: Endpoint,
    ty: Type,
    mid: MessageId,
    token: K,
    no_response: NoResponse,
    block2: Option<BlockValue>,
    q_block2: Option<BlockValue>,
    q_request: Option<&'a QBlock2Request<'a>>,
    /// Upload acknowledgement or maximum accepted request size.
    block1: Option<UploadReply>,
    /// Request Partial IV when the inbound request was OSCORE-protected.
    oscore: oscore::Request,
    /// Inbound request code (Dedup fail-closed for POST / PATCH / FETCH).
    request: Code,
}

impl<K: OwnedToken> SendResponse<'_, K> {
    fn paced_selection(&self) -> bool {
        let width = u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS);
        self.q_request.is_some_and(|r| {
            r.repeated() && r.values().any(|v| v.num() / width != r.first.num() / width)
        })
    }

    fn plain_q_stream_request(&self) -> Option<(crate::message::MessageSelection<'_>, bool)> {
        let request = self.q_request?;
        if (!self.request.is_safe() && self.ty != Type::NonConfirmable)
            || (self.request.is_safe()
                && (request.first.num() != 0 || !request.first.more() || request.repeated()))
        {
            return None;
        }
        Some((request.snapshot_request?, request.restore_if_none_match))
    }

    fn q_continue(&self) -> bool {
        self.q_block2.is_some_and(|q| {
            q.more()
                && q.num() != 0
                && q.num()
                    .is_multiple_of(u32::from(crate::storage::BlockTransfer::MAX_PAYLOADS))
        }) && self.q_request.is_none_or(|request| !request.repeated())
    }

    // A single NUM=0, M=1 asks for the whole body (RFC 9177 §4.4).
    // An untagged result that fits can use an ordinary reply, including
    // an empty success after Q-Block1. Keep the preference on a size miss.
    fn needs_q_transfer(&self, response: &Response<'_, K>) -> bool {
        self.q_block2.is_some_and(|q| {
            q.num() != 0
                || !q.more()
                || self.q_request.is_some_and(QBlock2Request::repeated)
                || response.etag_bytes().is_some()
                || response.observe_seq().is_some()
                || response.payload().len() > usize::from(q.size())
        })
    }
}

fn copy_rx<S: Storage + DatagramSlots, E>(
    engine: &mut Engine<S>,
    rx: SlotId,
    dest: &mut [u8],
) -> Result<usize, Error<E>> {
    let access = engine.access_rx(rx)?;
    let src = access.as_bytes();
    if src.len() > dest.len() {
        return Err(Error::Message(SlotMessageError::Slot(
            SlotError::LengthExceedsSlot,
        )));
    }
    dest[..src.len()].copy_from_slice(src);
    let n = src.len();
    drop(access);
    #[cfg(feature = "diagnostics")]
    crate::storage::WorkMetrics::add(&mut engine.work_metrics_mut().app_rx_staged_bytes, n);
    Ok(n)
}

#[coaptic_io::dual_io(send_empty_ack_async, bound(crate::app::async_server::ProtocolIo), calls(send_empty => send_empty_async))]
pub(crate) fn send_empty_ack<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    dest: Endpoint,
    mid: crate::message::MessageId,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    send_empty(engine, io, dest, Message::empty_ack(mid))
}

#[coaptic_io::dual_io(send_empty_rst_async, bound(crate::app::async_server::ProtocolIo), calls(send_empty => send_empty_async))]
fn send_empty_rst<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    dest: Endpoint,
    mid: crate::message::MessageId,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    send_empty(engine, io, dest, Message::empty_rst(mid))
}

#[coaptic_io::dual_io(send_empty_async, bound(crate::app::async_server::ProtocolIo), methods(send_owned_packet => send_owned_packet_async))]
fn send_empty<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    dest: Endpoint,
    msg: Message<'static, impl OwnedToken>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + DedupSlots,
    T: DatagramIo,
{
    let Some(tx) = admission::control_tx(engine) else {
        return Err(Error::Saturated);
    };
    if let Err(e) = engine.encode_tx(tx, &msg) {
        let _ = engine.release_tx(tx);
        return Err(Error::Message(e));
    }
    if let Err(e) = engine.set_tx_endpoint(tx, dest) {
        let _ = engine.release_tx(tx);
        return Err(Error::Slot(e));
    }
    engine.send_owned_packet(io, tx).map_err(Error::from)
}

// RFC 8974 capacity refusal: called only after a syntactically valid request exceeds S::Token capacity.
#[coaptic_io::dual_io(send_token_capacity_refusal_async, bound(crate::app::async_server::ProtocolIo), methods(send_owned_packet => send_owned_packet_async), calls(send_empty_ack => send_empty_ack_async))]
fn send_token_capacity_refusal<S, T>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    request: crate::message::extended::Datagram<'_>,
    peer: Endpoint,
    now_ms: u64,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    if !request.code().is_request()
        || !matches!(request.ty(), Type::Confirmable | Type::NonConfirmable)
        || request
            .options()
            .any(|option| option.number() == crate::message::OptionNumber::OSCORE)
    {
        return Ok(());
    }
    // RFC 7967 error suppression remains effective even before token ownership.
    Metrics::inc(&mut engine.metrics_mut().token_capacity_refused);
    let suppressed = request.options().any(|option| {
        option.number() == crate::message::OptionNumber::NO_RESPONSE
            && option.value().len() == 1
            && option.value()[0] & 8 != 0
    });
    if suppressed {
        return if request.ty() == Type::Confirmable {
            send_empty_ack(engine, io, peer, request.message_id())
        } else {
            Ok(())
        };
    }
    let (ty, id) = if request.ty() == Type::Confirmable {
        (Type::Acknowledgement, request.message_id())
    } else {
        (Type::NonConfirmable, ids.next_for(engine, io, now_ms)?)
    };
    let tx = admission::control_tx(engine).ok_or(Error::Saturated)?;
    let encoded = engine
        .access_tx_mut(tx)
        .map_err(Error::Slot)
        .and_then(|mut access| {
            crate::message::extended::Message {
                ty,
                code: Code::BAD_REQUEST,
                id,
                token: request.token(),
                options: &[],
                payload: &[],
            }
            .encode(access.bytes_mut())
            .map_err(|error| Error::Message(error.into()))
        });
    let n = match encoded {
        Ok(n) => n,
        Err(error) => {
            let _ = engine.release_tx(tx);
            return Err(error);
        }
    };
    if let Err(error) = engine
        .storage_mut()
        .set_tx_len(tx, n)
        .and_then(|()| engine.set_tx_endpoint(tx, peer))
    {
        let _ = engine.release_tx(tx);
        return Err(Error::Slot(error));
    }
    engine.send_owned_packet(io, tx).map_err(Error::from)
}

/// Failure of [`App::poll`] or [`Outgoing::send`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// A complete datagram was accepted but its protocol state commit failed.
    /// Transmission occurred; do not automatically repeat application effects.
    CommitAfterSend,
    /// Fresh identity or randomized transmission schedule could not be obtained.
    Identity(IdentityError),
    /// Deferred handle is unknown, expired, already completed or invalid.
    DeferredUnknown,
    /// Handler/notification response contains an invalid bounded option.
    Response(ResponseError),
    /// Absolute caller deadline has already elapsed; no request was sent.
    DeadlineElapsed,
    /// A matched overload response defers this method and target. No I/O occurred.
    Backoff {
        /// Absolute monotonic millisecond time when a new request may be sent.
        until_ms: u64,
    },
    /// [`Engine::recv_from`] / [`Engine::send_tx`].
    Io(DatagramIoError<E>),
    /// Slot addressing or fill.
    Slot(SlotError),
    /// Decode / encode in a slot.
    Message(SlotMessageError),
    /// TX pool, client inbox, or outstanding Call table is full.
    Saturated,
    /// Block / Q-Block body start, issue, or recover encode failed.
    Block(BlockTransferError),
    /// Uri-Path has more than [`MAX_PATH_SEGMENTS`] segments.
    Path,
    /// The payload requires fragmentation with ETag outside classic/Q-Block1 FETCH.
    /// Nothing has been sent. Use a payload
    /// fitting one datagram or construct a conditional transfer with [`Engine`].
    ConditionalUploadUnsupported,
    /// The upload's No-Response mask is outside the supported App combinations.
    /// Classic Block1 permits zero and error-only masks 8, 16 and 24; Q-Block1
    /// permits zero and 16 (5.xx only), plus 2 and 18 for CON uploads. Nothing was
    /// sent. Other masks need a single datagram
    /// or a caller-managed Engine transfer.
    NoResponseUploadUnsupported,
    /// Observe registration requires interest in 2.xx. Error-only masks and
    /// deregistration suppression are supported; reserved bits do not refuse registration.
    NoResponseObserveUnsupported,
    /// No live subscription matches the cancellation's request identity/Call.
    ObserveCancellationMismatch,
    /// No live subscription matches the refresh request identity and Call.
    ObserveRefreshMismatch,
    /// Observe registration/cancellation is defined only for GET and FETCH.
    ObserveMethodUnsupported,
    /// The storage backend has not implemented the required atomic replacement.
    /// Original bytes and delivery budget remain.
    ObserveSupersessionUnsupported,
    /// Multiple subscriptions match; select one with `deregister_call`.
    ObserveCancellationAmbiguous,
    /// Observe request identity exceeds the App's 512 encoded-byte bound.
    ObserveRequestTooLarge,
    /// FETCH selection identity exceeds 512 encoded bytes. Nothing was sent;
    /// use a smaller selection or retain the request with the advanced Engine.
    FetchRequestTooLarge,
    /// A custom option has number zero, is critical or is managed by App.
    /// Nothing was sent. Use a typed setter or an application elective option.
    CustomOptionNotAllowed(crate::message::OptionNumber),
    /// Canonical request identity with custom options exceeds 512 encoded bytes.
    /// Nothing was sent. Reduce the options or FETCH/Observe selection body.
    CustomRequestTooLarge,
    /// RFC 8132 requires Content-Format on FETCH, even with an empty payload.
    /// Nothing was sent; select the format that describes the selection body.
    FetchContentFormatRequired,
    /// RFC 9177 requires a present Request-Tag for Q-Block1.
    RequestTagRequired,
    /// Another live operation at this peer already owns this Request-Tag.
    RequestTagInUse,
    /// Per-payload Q-Block1 Tokens require unprotected NON without Observe.
    DistinctQBlock1Unsupported,
    /// OSCORE protect / unprotect failed (feature `oscore`).
    #[cfg(feature = "oscore")]
    Oscore(crate::oscore::Error),
    /// Durable request policy requires a checkpoint callback; no I/O was attempted.
    #[cfg(feature = "oscore")]
    OscoreCheckpointRequired,
    /// Recipient request checkpoint did not confirm a durable commit.
    #[cfg(feature = "oscore")]
    OscoreCheckpointFailed,
}

impl<E> From<DatagramIoError<E>> for Error<E> {
    fn from(e: DatagramIoError<E>) -> Self {
        match e {
            DatagramIoError::Saturated => Self::Saturated,
            other => Self::Io(other),
        }
    }
}

impl<E> From<SlotError> for Error<E> {
    fn from(e: SlotError) -> Self {
        Self::Slot(e)
    }
}

impl<E> From<SlotMessageError> for Error<E> {
    fn from(e: SlotMessageError) -> Self {
        match e {
            SlotMessageError::Slot(slot) => Self::Slot(slot),
            other => Self::Message(other),
        }
    }
}

impl<E> core::fmt::Display for Error<E>
where
    E: core::fmt::Display,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CommitAfterSend => f.write_str("datagram accepted but protocol commit failed"),
            Self::Identity(error) => write!(f, "{error}"),
            Self::DeferredUnknown => f.write_str("deferred response handle is unavailable"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Slot(e) => write!(f, "{e}"),
            Self::Message(e) => write!(f, "{e}"),
            Self::Response(error) => write!(f, "{error}"),
            Self::DeadlineElapsed => f.write_str("call deadline already elapsed"),
            Self::Backoff { until_ms } => write!(f, "request backed off until {until_ms} ms"),
            Self::Saturated => f.write_str("a bounded table is saturated"),
            Self::Block(e) => write!(f, "{e}"),
            Self::Path => f.write_str("uri-path has too many segments"),
            Self::ObserveMethodUnsupported => f.write_str("Observe requires GET or FETCH"),
            Self::ObserveSupersessionUnsupported => {
                f.write_str("storage backend does not support this atomic Observe replacement")
            }
            Self::ObserveRefreshMismatch => {
                f.write_str("Observe refresh does not match a live subscription")
            }
            Self::ObserveCancellationMismatch => {
                f.write_str("Observe cancellation does not match a live request")
            }
            Self::ObserveCancellationAmbiguous => {
                f.write_str("Observe cancellation requires an explicit Call")
            }
            Self::ObserveRequestTooLarge => {
                f.write_str("Observe request identity exceeds 512 bytes")
            }
            Self::FetchContentFormatRequired => f.write_str("FETCH requires Content-Format"),
            Self::FetchRequestTooLarge => f.write_str("FETCH request identity exceeds 512 bytes"),
            Self::CustomOptionNotAllowed(number) => write!(
                f,
                "custom option {} is reserved, critical or managed by App",
                number.get()
            ),
            Self::CustomRequestTooLarge => f.write_str("custom request identity exceeds 512 bytes"),
            Self::RequestTagRequired => f.write_str("Q-Block1 requires a Request-Tag"),
            Self::RequestTagInUse => f.write_str("Request-Tag already in use at this peer"),
            Self::DistinctQBlock1Unsupported => {
                f.write_str("distinct Q-Block1 Tokens require unprotected NON without Observe")
            }
            Self::NoResponseUploadUnsupported => {
                f.write_str("No-Response mask is unsupported for this upload combination")
            }
            Self::NoResponseObserveUnsupported => {
                f.write_str("Observe registration requires interest in 2.xx responses")
            }
            Self::ConditionalUploadUnsupported => {
                f.write_str("conditional fragmented uploads are unsupported")
            }
            #[cfg(feature = "oscore")]
            Self::Oscore(e) => write!(f, "{e}"),
            #[cfg(feature = "oscore")]
            Self::OscoreCheckpointRequired => f.write_str("OSCORE checkpoint callback is required"),
            #[cfg(feature = "oscore")]
            Self::OscoreCheckpointFailed => f.write_str("OSCORE checkpoint commit failed"),
        }
    }
}

#[cfg(feature = "std")]
impl<E> std::error::Error for Error<E>
where
    E: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Identity(error) => Some(error),
            Self::Io(e) => Some(e),
            Self::Slot(e) => Some(e),
            Self::Message(e) => Some(e),
            Self::Saturated
            | Self::CommitAfterSend
            | Self::DeadlineElapsed
            | Self::DeferredUnknown
            | Self::Backoff { .. } => None,
            Self::Block(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Path
            | Self::ConditionalUploadUnsupported
            | Self::NoResponseUploadUnsupported
            | Self::NoResponseObserveUnsupported
            | Self::ObserveMethodUnsupported
            | Self::ObserveRefreshMismatch
            | Self::ObserveCancellationMismatch
            | Self::ObserveCancellationAmbiguous
            | Self::FetchContentFormatRequired
            | Self::FetchRequestTooLarge
            | Self::CustomRequestTooLarge
            | Self::CustomOptionNotAllowed(_)
            | Self::ObserveRequestTooLarge
            | Self::ObserveSupersessionUnsupported
            | Self::RequestTagRequired
            | Self::RequestTagInUse
            | Self::DistinctQBlock1Unsupported => None,
            #[cfg(feature = "oscore")]
            Self::Oscore(e) => Some(e),
            #[cfg(feature = "oscore")]
            Self::OscoreCheckpointRequired | Self::OscoreCheckpointFailed => None,
        }
    }
}

impl<
    P,
    T: crate::storage::DatagramTransport,
    const N: usize,
    const BLOCK_WISE: bool,
    S: AppStorage<Token = P::Token>,
    const DEFERRED: usize,
    const CALLS: usize,
    const REQUESTS: usize,
    const ASSOCIATIONS: usize,
> App<P, T, N, BLOCK_WISE, S, DEFERRED, CALLS, REQUESTS, ASSOCIATIONS>
where
    P: MemoryLayout<BLOCK_WISE> + AppAssembled<BLOCK_WISE>,
{
    /// Retire a deferred local handle without claiming remote cancellation.
    ///
    /// Caller owns accepted application work and must decide whether it can be
    /// cancelled. A previously sent empty ACK remains only proof of reception.
    pub fn cancel_deferred(&mut self, handle: DeferredReply) -> bool {
        if self.deferred.is_empty() {
            return false;
        }
        let Some(index) = (0..DEFERRED).find(|&index| {
            self.deferred.present[index]
                && self.deferred.rows[index]
                    .as_ref()
                    .is_some_and(|row| row.handle == handle && !row.completed)
        }) else {
            return false;
        };
        if retire_deferred_observe(
            &mut self.engine,
            self.deferred.rows[index].as_ref().expect("matched row"),
        )
        .is_err()
        {
            return false;
        }
        use response::DeferredSnapshotSlot as _;
        if let Some(body) = self.deferred.rows[index]
            .as_ref()
            .and_then(|row| row.snapshot.as_ref().map(|snap| snap.0))
        {
            let _ = self.engine.release_tx_body(body);
        }
        self.deferred.rows[index] = None;
        self.deferred.present[index] = false;
        true
    }

    #[cfg(feature = "edhoc")]
    pub(crate) fn deferred_pending(&self, handle: DeferredReply, now_ms: u64) -> bool {
        if self.deferred.is_empty() {
            return false;
        }
        self.deferred
            .rows
            .iter()
            .flatten()
            .any(|row| row.handle == handle && !row.completed && now_ms < row.deadline_ms)
    }

    /// Mark observers of `path` due. [`Self::poll`] encodes via
    /// [`ObserveSource`] when progress surfaces the row.
    ///
    /// Returns how many rows were marked. Use [`Self::notify`] when you
    /// already have the [`Response`].
    ///
    /// For an outstanding CON notification, signals coalesce until its next
    /// retransmission deadline. A new source response replaces that packet with a fresh MID (and OSCORE Partial IV), retaining
    /// the same TX slot, retry count and backoff. Without a signal, retries use
    /// identical bytes. Terminal responses end the relation while retaining CON
    /// delivery; a Content-Format change terminates it with 4.06.
    /// Block2 replacements reuse the retained body slot and stage a new first block.
    /// Terminal bodies retain their error and selection after the row ends, until
    /// completion, replacement registration or EXCHANGE_LIFETIME expiry.
    /// Staging refusal does not consume the signal or extend the retry budget.
    ///
    /// Superseded ACKs do not complete or prolong the current chain. Up to four
    /// superseded MIDs remain on the Observe row so an exact-peer RST can cancel
    /// that chain. Current ACK, cancellation, re-registration or final timeout
    /// clears this history; it is not a history across registrations. The row's
    /// storage is included in fixed profiles and allocated heap-budget checks.
    pub fn signal(&mut self, path: &[&str]) -> usize {
        let resource = self.site.observe_resource(path);
        self.engine.signal_observe_resource(resource)
    }
}

fn refresh_progress_deadlines<S: Storage, T>(_: &Engine<S>, _: &mut T) {}
