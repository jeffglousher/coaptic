//! [`DedupTable`] and [`ObserveTable`]: fixed entry slots plus rotating occupancy.

use super::SlotPool;
use super::endpoint::Endpoint;
use super::occupancy::Occupancy;
use super::slot::{SlotError, SlotId};
use crate::message::{MessageId, OBSERVE_SEQUENCE_MASK, ObserveTransmission, OwnedToken, Token};

/// Lookup identity for one Dedup Table row.
///
/// Compact duplicate history is Message ID plus remote [`Endpoint`]. Token
/// matching is not this table. See `knowledge/rfcs/rfc7252.txt` §4.5.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DedupKey {
    message_id: MessageId,
    endpoint: Endpoint,
}

impl DedupKey {
    /// Identity for one remote Message ID.
    #[must_use]
    pub const fn new(message_id: MessageId, endpoint: Endpoint) -> Self {
        Self {
            message_id,
            endpoint,
        }
    }

    /// Message ID.
    #[must_use]
    pub const fn message_id(self) -> MessageId {
        self.message_id
    }

    /// Remote endpoint that sent the message.
    #[must_use]
    pub const fn endpoint(self) -> Endpoint {
        self.endpoint
    }
}

#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant)] // Inline no_std Dedup replay buffer; TxPin and Inline are mutually exclusive.
enum DedupReply {
    None,
    TxPin(SlotId),
    Inline {
        len: u16,
        bytes: [u8; DedupEntry::REPLAY_MAX],
    },
}

impl core::fmt::Debug for DedupReply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::TxPin(id) => f.debug_tuple("TxPin").field(id).finish(),
            Self::Inline { len, bytes } => f
                .debug_tuple("Inline")
                .field(&&bytes[..usize::from(*len)])
                .finish(),
        }
    }
}

impl PartialEq for DedupReply {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, Self::None) => true,
            (Self::TxPin(a), Self::TxPin(b)) => a == b,
            (Self::Inline { len: la, bytes: ba }, Self::Inline { len: lb, bytes: bb }) => {
                la == lb && ba[..usize::from(*la)] == bb[..usize::from(*lb)]
            }
            _ => false,
        }
    }
}

impl Eq for DedupReply {}

impl core::hash::Hash for DedupReply {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        core::mem::discriminant(self).hash(state);
        match self {
            Self::None => {}
            Self::TxPin(id) => id.hash(state),
            Self::Inline { len, bytes } => {
                len.hash(state);
                bytes[..usize::from(*len)].hash(state);
            }
        }
    }
}

/// Occupied Dedup Table payload.
///
/// Stored in the table slot itself. [`Self::due_ms`] `0` means the row does
/// not expire (Engine-pair / manual insert). App caches the encoded ACK so a
/// CON retransmit can be answered without a second handler call: compact
/// [`Self::replay`] when the datagram fits, otherwise a TX pin for
/// `EXCHANGE_LIFETIME`. See `knowledge/rfcs/rfc7252.txt` §4.5.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DedupEntry {
    key: DedupKey,
    due_ms: u64,
    reply: DedupReply,
}

impl DedupEntry {
    /// Bytes of encoded ACK cached inline on this row.
    ///
    /// Larger piggybacked ACKs use [`Self::tx_pin`] (Default TX slot) so
    /// replay is still the same bytes. This is not a seventh memory area.
    pub const REPLAY_MAX: usize = 256;

    pub(crate) const EMPTY: Self = Self {
        key: DedupKey::new(MessageId::new(0), Endpoint::v4([0, 0, 0, 0], 0)),
        due_ms: 0,
        reply: DedupReply::None,
    };

    /// History row for `message_id` from `endpoint`.
    ///
    /// No expiry (`due_ms == 0`), no replay, no TX pin.
    #[must_use]
    pub const fn new(message_id: MessageId, endpoint: Endpoint) -> Self {
        Self {
            key: DedupKey::new(message_id, endpoint),
            due_ms: 0,
            reply: DedupReply::None,
        }
    }

    /// Absolute expiry on the caller clock. `0` is never.
    #[must_use]
    pub const fn with_due_ms(mut self, due_ms: u64) -> Self {
        self.due_ms = due_ms;
        self
    }

    /// Cache encoded reply bytes when they fit [`Self::REPLAY_MAX`].
    ///
    /// Larger datagrams are not truncated: replay stays empty so a later
    /// duplicate cannot send a lie. The caller may [`Self::with_tx_pin`]
    /// instead.
    #[must_use]
    pub fn with_replay(mut self, bytes: &[u8]) -> Self {
        if bytes.len() > Self::REPLAY_MAX {
            return self;
        }
        if bytes.is_empty() {
            self.reply = DedupReply::None;
            return self;
        }
        let mut buf = [0u8; Self::REPLAY_MAX];
        buf[..bytes.len()].copy_from_slice(bytes);
        self.reply = DedupReply::Inline {
            len: bytes.len() as u16,
            bytes: buf,
        };
        self
    }

    /// Hold occupied TX `id` so App can resend the same ACK bytes.
    ///
    /// Clears inline replay. The caller must not release that TX slot
    /// until this row expires or is replaced.
    #[must_use]
    pub const fn with_tx_pin(mut self, id: SlotId) -> Self {
        self.reply = DedupReply::TxPin(id);
        self
    }

    /// Update this slot in place without zero-initializing or moving a 256-byte buffer.
    pub(crate) fn write_app(
        &mut self,
        key: DedupKey,
        due_ms: u64,
        replay: Option<&[u8]>,
        tx_pin: Option<SlotId>,
    ) {
        self.key = key;
        self.due_ms = due_ms;
        if let Some(src) = replay.filter(|b| !b.is_empty() && b.len() <= Self::REPLAY_MAX) {
            if let DedupReply::Inline { len, bytes } = &mut self.reply {
                bytes[..src.len()].copy_from_slice(src);
                *len = src.len() as u16;
            } else {
                let mut bytes = [0u8; Self::REPLAY_MAX];
                bytes[..src.len()].copy_from_slice(src);
                self.reply = DedupReply::Inline {
                    len: src.len() as u16,
                    bytes,
                };
            }
        } else if let Some(pin) = tx_pin {
            self.reply = DedupReply::TxPin(pin);
        } else {
            self.reply = DedupReply::None;
        }
    }

    /// Lookup identity.
    #[must_use]
    pub const fn key(&self) -> DedupKey {
        self.key
    }

    /// Message ID.
    #[must_use]
    pub const fn message_id(self) -> MessageId {
        self.key.message_id()
    }

    /// Remote endpoint.
    #[must_use]
    pub const fn endpoint(self) -> Endpoint {
        self.key.endpoint()
    }

    /// Absolute expiry (`0` = never).
    #[must_use]
    pub const fn due_ms(&self) -> u64 {
        self.due_ms
    }

    /// Cached piggybacked / empty-ACK bytes, if stored inline.
    #[must_use]
    pub fn replay(&self) -> Option<&[u8]> {
        match &self.reply {
            DedupReply::Inline { len, bytes } if *len != 0 => Some(&bytes[..usize::from(*len)]),
            _ => None,
        }
    }

    /// Occupied TX slot holding the encoded ACK, if pinned.
    #[must_use]
    pub const fn tx_pin(self) -> Option<SlotId> {
        match self.reply {
            DedupReply::TxPin(id) => Some(id),
            DedupReply::None | DedupReply::Inline { .. } => None,
        }
    }

    /// Whether this row can answer a CON retransmit (`replay` or `tx_pin`).
    ///
    /// App never stores a timed row without one of these. Engine-pair
    /// inserts may still be metadata-only (`due_ms == 0`).
    #[must_use]
    pub fn has_usable_replay(&self) -> bool {
        self.replay().is_some() || self.tx_pin().is_some()
    }
}

impl From<DedupKey> for DedupEntry {
    fn from(key: DedupKey) -> Self {
        Self::new(key.message_id(), key.endpoint())
    }
}

/// Typed insert / lookup / remove on a Dedup Table.
///
/// Each operation scans the configured entry count (O(n) in capacity). Capacity
/// is fixed at construction.
pub(crate) trait DedupStore {
    fn try_store_app(
        &mut self,
        _entry: DedupEntry,
        _release_tx: impl FnMut(SlotId),
    ) -> Option<bool> {
        None
    }
    fn try_store_app_reply(
        &mut self,
        _key: DedupKey,
        _due_ms: u64,
        _replay: Option<&[u8]>,
        _tx_pin: Option<SlotId>,
        _release_tx: impl FnMut(SlotId),
    ) -> Option<bool> {
        None
    }
    fn try_store_app_from_tx<Tx: super::pool::DatagramBytes + SlotPool>(
        &mut self,
        _key: DedupKey,
        _due_ms: u64,
        _inline: bool,
        _tx_slot: SlotId,
        _tx: &mut Tx,
    ) -> Option<(bool, bool)> {
        None
    }
    fn try_expire(&mut self, _now_ms: u64, _release_tx: impl FnMut(SlotId)) -> bool {
        false
    }
    fn expiry_check(&self, _now_ms: u64) -> super::DedupExpiry {
        super::DedupExpiry::Scan
    }
    fn finish_expiry(&mut self, _lower_bound_ms: u64) {}
    fn insert(&mut self, entry: DedupEntry) -> Option<SlotId>;
    fn lookup(&self, key: DedupKey) -> Option<SlotId>;
    fn remove(&mut self, key: DedupKey) -> bool;
    fn entry_ref(&self, id: SlotId) -> Option<&DedupEntry>;
}

/// Lookup identity for one Observe Interest Table row.
///
/// RFC 7641 keys the observer list by client endpoint and Token. The local
/// client/server role separates independent observer lists in a dual-role App.
/// Resource
/// path is not part of that key. This is not Dedup (Message ID + Endpoint),
/// not pending CON, and not [`super::ExchangeKey`] (same Token + Endpoint
/// pair, different table). See `knowledge/rfcs/rfc7641.txt`.
///
/// [`ObserveResource`] is an optional sidecar on the same row so App can
/// notify by Uri-Path without a second table.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObserveKey<T: OwnedToken = Token> {
    token: T,
    endpoint: Endpoint,
    client: bool,
}

impl<T: OwnedToken> ObserveKey<T> {
    /// Server-side observer identity for one Token at client `endpoint`.
    #[must_use]
    pub const fn new(token: T, endpoint: Endpoint) -> Self {
        Self {
            token,
            endpoint,
            client: false,
        }
    }

    /// Client-side subscription identity at server `endpoint`.
    /// The opposite direction may independently use the same Token/endpoint.
    #[must_use]
    pub const fn new_client(token: T, endpoint: Endpoint) -> Self {
        Self {
            token,
            endpoint,
            client: true,
        }
    }

    /// Whether this row receives notifications instead of serving an observer.
    #[must_use]
    pub const fn is_client(self) -> bool {
        self.client
    }

    /// Client Token.
    #[must_use]
    pub const fn token(self) -> T {
        self.token
    }

    /// Client endpoint.
    #[must_use]
    pub const fn endpoint(self) -> Endpoint {
        self.endpoint
    }
}

/// Compact resource identity on an [`ObserveInterest`] row.
///
/// Advanced Engine path helpers use a non-cryptographic hash. It is not an
/// exact or adversarial resource identity. App instead assigns opaque route
/// identities after exact path-segment comparison; those identities are local
/// to its site slots. Remaining identities survive route removal; copies of a
/// removed route identity become invalid and must be discarded before slot reuse.
/// Do not construct an Engine path hash to address an
/// App route. [`Self::NONE`] means no resource was recorded.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ObserveResource {
    hash: u64,
}

impl ObserveResource {
    /// No Uri-Path recorded (Engine insert without a path).
    pub const NONE: Self = Self { hash: 0 };

    pub(crate) fn app_route(index: usize) -> Self {
        Self {
            hash: index as u64 + 1,
        }
    }

    pub(crate) fn app_route_index(self) -> Option<usize> {
        usize::try_from(self.hash.checked_sub(1)?).ok()
    }

    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    /// Hash of Uri-Path `segments` (wire order, no leading slash).
    #[must_use]
    pub fn from_path(segments: &[&str]) -> Self {
        let mut hash = Self::FNV_OFFSET;
        // Length-prefix each segment: a literal slash is data, not a separator.
        for segment in segments {
            for byte in (segment.len() as u64).to_be_bytes() {
                hash = Self::fnv_byte(hash, byte);
            }
            for byte in segment.as_bytes() {
                hash = Self::fnv_byte(hash, *byte);
            }
        }
        Self { hash }
    }

    /// Whether this key was produced by [`Self::from_path`] for `segments`.
    #[must_use]
    pub fn matches(self, segments: &[&str]) -> bool {
        self != Self::NONE && self == Self::from_path(segments)
    }

    /// Whether this is [`Self::NONE`].
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.hash == 0
    }

    const fn fnv_byte(hash: u64, byte: u8) -> u64 {
        (hash ^ byte as u64).wrapping_mul(Self::FNV_PRIME)
    }
}

/// Colocated Max-Age / CON-wait deadline on an [`ObserveInterest`] row.
///
/// Absolute `due_ms` in the caller `now_ms` domain (same posture as
/// [`super::PendingRto`]). The core has no OS clock. See
/// `knowledge/rfcs/rfc7641.txt` and Max-Age in `knowledge/rfcs/rfc7252.txt`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ObserveLifetime {
    /// Freshness deadline from a caller-supplied Max-Age (typically client).
    MaxAge {
        /// Absolute millisecond time when this deadline fires.
        due_ms: u64,
    },
    /// CON notification waiting for an empty ACK (server client-OFF).
    Unacked {
        /// Absolute millisecond time when this deadline fires.
        due_ms: u64,
        /// Message ID of the outstanding CON notification.
        message_id: MessageId,
    },
}

impl ObserveLifetime {
    /// [`Self::MaxAge`] due at `now_ms + max_age_secs * 1000`.
    #[must_use]
    pub const fn max_age(now_ms: u64, max_age_secs: u32) -> Self {
        Self::MaxAge {
            due_ms: max_age_due_ms(now_ms, max_age_secs),
        }
    }

    /// [`Self::Unacked`] due at `now_ms + max_age_secs * 1000`.
    #[must_use]
    pub const fn unacked(now_ms: u64, max_age_secs: u32, message_id: MessageId) -> Self {
        Self::Unacked {
            due_ms: max_age_due_ms(now_ms, max_age_secs),
            message_id,
        }
    }

    /// Absolute millisecond time when this deadline fires (`now_ms` domain).
    #[must_use]
    pub const fn due_ms(self) -> u64 {
        match self {
            Self::MaxAge { due_ms } | Self::Unacked { due_ms, .. } => due_ms,
        }
    }

    /// Outstanding CON Message ID, if this is [`Self::Unacked`].
    #[must_use]
    pub const fn con_mid(self) -> Option<MessageId> {
        match self {
            Self::MaxAge { .. } => None,
            Self::Unacked { message_id, .. } => Some(message_id),
        }
    }

    /// Whether `now_ms` is at or past [`Self::due_ms`].
    #[must_use]
    pub const fn is_due(self, now_ms: u64) -> bool {
        now_ms >= self.due_ms()
    }
}

const fn max_age_due_ms(now_ms: u64, max_age_secs: u32) -> u64 {
    now_ms.saturating_add((max_age_secs as u64).saturating_mul(1_000))
}

/// One Observe interest whose colocated lifetime is due.
///
/// The row stays occupied. The caller drops it or stops notifying. The core
/// does not send RST or invent 4.02. See `knowledge/rfcs/rfc7641.txt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserveExpiry {
    /// [`ObserveLifetime::MaxAge`] elapsed.
    MaxAge(SlotId),
    /// [`ObserveLifetime::Unacked`] elapsed (CON notify without ACK).
    ClientOff(SlotId),
}

impl ObserveExpiry {
    /// Observe table slot that is due.
    #[must_use]
    pub const fn slot(self) -> SlotId {
        match self {
            Self::MaxAge(id) | Self::ClientOff(id) => id,
        }
    }
}

/// Colocated RFC 7641 §4.5.1 outstanding-notification hold.
///
/// NSTART counts these per remote [`Endpoint`]. CON is outstanding until
/// empty ACK or give-up; NON until [`ObserveTransmission::NON_TIMEOUT_MS`].
/// Only the original sender owns a Message ID for RST matching. A
/// surviving relation can retain a peer's deadline without its MID. See
/// `knowledge/rfcs/rfc7641.txt` §4.5 / §4.5.1.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ObserveNotifyHold {
    /// NON notification; outstanding until `until_ms` (`now_ms` domain).
    Non {
        /// Absolute millisecond time when this NON hold ends.
        until_ms: u64,
        /// This relation's own NON Message ID, absent for pacing alone.
        message_id: Option<MessageId>,
    },
    /// CON notification; outstanding until ACK or give-up.
    Con {
        /// Message ID of the outstanding CON notification.
        message_id: MessageId,
    },
}

impl ObserveNotifyHold {
    /// [`Self::Non`] until `now_ms + ObserveTransmission::NON_TIMEOUT_MS`.
    #[must_use]
    pub const fn non(now_ms: u64, message_id: MessageId) -> Self {
        Self::Non {
            until_ms: now_ms.saturating_add(ObserveTransmission::NON_TIMEOUT_MS as u64),
            message_id: Some(message_id),
        }
    }

    /// [`Self::Con`] for `message_id`.
    #[must_use]
    pub const fn con(message_id: MessageId) -> Self {
        Self::Con { message_id }
    }

    /// Whether this hold is still outstanding at `now_ms`.
    #[must_use]
    pub const fn is_held(self, now_ms: u64) -> bool {
        match self {
            Self::Non { until_ms, .. } => now_ms < until_ms,
            Self::Con { .. } => true,
        }
    }

    /// Outstanding CON Message ID, if this is [`Self::Con`].
    #[must_use]
    pub const fn con_mid(self) -> Option<MessageId> {
        match self {
            Self::Non { .. } => None,
            Self::Con { message_id } => Some(message_id),
        }
    }

    /// Owned notification Message ID, if any.
    ///
    /// Empty RST is matched by this ID plus endpoint, not by Token.
    #[must_use]
    pub const fn message_id(self) -> Option<MessageId> {
        match self {
            Self::Non { message_id, .. } => message_id,
            Self::Con { message_id } => Some(message_id),
        }
    }
}

// A NON hold may inherit pacing from another observer, but the Reset
// deadline belongs only to the packet. CON uses the same space for
// the current supersession chain.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Delivery {
    Non {
        until_ms: u64,
        reset_until: u64,
        message_id: Option<MessageId>,
    },
    Con {
        message_id: MessageId,
        superseded: [MessageId; crate::message::Transmission::MAX_RETRANSMIT as usize],
        len: u8,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ObserveSelection {
    pub bytes: [u8; super::BlockTransfer::REQUEST_IDENTITY_BYTES],
    pub len: u16,
}

/// Occupied Observe Interest Table payload.
///
/// Relation identity plus small pending/coalescing state, the last
/// library-assigned 24-bit notification sequence, optional Max-Age /
/// CON-wait lifetime, RFC 7641 §4.5 / §4.5.1 confirm / NSTART hold, and
/// an optional [`ObserveResource`] path key and bounded request selection. Notification bodies are not
/// stored here. See `knowledge/rfcs/rfc7641.txt`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObserveInterest<T: OwnedToken = Token> {
    selection: Option<ObserveSelection>,
    key: ObserveKey<T>,
    resource: ObserveResource,
    content_format: Option<crate::message::ContentFormat>,
    // SZX in bits 0..2, presence in bit 7, Q mode in bit 6;
    // No-Response error bits in 3..4, unbound initial Valid format in bit 5.
    response_policy: u8,
    seq: u32,
    pending: bool,
    deleted: bool,
    lifetime: Option<ObserveLifetime>,
    confirm_due_ms: Option<u64>,
    delivery: Option<Delivery>,
    #[cfg(feature = "oscore")]
    oscore: Option<crate::oscore::RequestRef>,
}

impl<T: OwnedToken> ObserveInterest<T> {
    pub(crate) fn with_selection(mut self, selection: Option<ObserveSelection>) -> Self {
        self.selection = selection;
        self
    }

    pub(crate) fn selection(&self) -> Option<&ObserveSelection> {
        self.selection.as_ref()
    }

    /// Interest row for `token` at `endpoint`.
    ///
    /// Sequence starts at 0, is not pending, and has no lifetime or hold.
    #[must_use]
    pub const fn new(token: T, endpoint: Endpoint) -> Self {
        Self {
            key: ObserveKey::new(token, endpoint),
            selection: None,
            resource: ObserveResource::NONE,
            content_format: None,
            response_policy: 0,
            seq: 0,
            pending: false,
            deleted: false,
            lifetime: None,
            confirm_due_ms: None,
            delivery: None,
            #[cfg(feature = "oscore")]
            oscore: None,
        }
    }

    /// Client-side subscription. It is never a server notification target.
    #[must_use]
    pub const fn new_client(token: T, endpoint: Endpoint) -> Self {
        Self {
            key: ObserveKey::new_client(token, endpoint),
            ..Self::new(token, endpoint)
        }
    }

    /// Lookup identity.
    #[must_use]
    pub const fn key(&self) -> ObserveKey<T> {
        self.key
    }

    /// Client Token.
    #[must_use]
    pub const fn token(&self) -> T {
        self.key.token()
    }

    /// Client endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> Endpoint {
        self.key.endpoint()
    }

    /// Uri-Path resource key, if recorded.
    #[must_use]
    pub const fn resource(&self) -> ObserveResource {
        self.resource
    }

    /// Set the Uri-Path resource key (or [`ObserveResource::NONE`]).
    #[must_use]
    pub const fn with_resource(self, resource: ObserveResource) -> Self {
        Self { resource, ..self }
    }

    /// Content-Format retained for notifications. `None` also covers an unknown
    /// cached representation format after an initial Valid response.
    #[must_use]
    pub const fn content_format(&self) -> Option<crate::message::ContentFormat> {
        self.content_format
    }

    /// Retain the initial representation's Content-Format, including absence.
    #[must_use]
    pub const fn with_content_format(
        self,
        content_format: Option<crate::message::ContentFormat>,
    ) -> Self {
        Self {
            content_format,
            response_policy: self.response_policy & !0x20,
            ..self
        }
    }

    pub(crate) const fn format_unbound(&self) -> bool {
        self.response_policy & 0x20 != 0
    }

    pub(crate) const fn with_unbound_format(mut self) -> Self {
        self.content_format = None;
        self.response_policy |= 0x20;
        self
    }

    pub(crate) fn content_format_matches(
        self,
        code: crate::message::Code,
        format: Option<crate::message::ContentFormat>,
    ) -> bool {
        self.format_unbound()
            || (code == crate::message::Code::VALID && format.is_none())
            || self.content_format == format
    }

    /// App-owned early Block2 negotiation; raw Engine interests default to none.
    pub(crate) const fn block2_max_szx(&self) -> Option<u8> {
        if self.response_policy & 0x80 != 0 {
            Some(self.response_policy & 7)
        } else {
            None
        }
    }

    pub(crate) const fn with_block2_max_szx(mut self, szx: Option<u8>) -> Self {
        self.response_policy = (self.response_policy & (24 | 0x20))
            | match szx {
                Some(value) => 0x80 | (value & 7),
                None => 0,
            };
        self
    }

    pub(crate) const fn with_q_block2(mut self, enabled: bool) -> Self {
        self.response_policy = (self.response_policy & !0x40) | if enabled { 0x40 } else { 0 };
        self
    }

    pub(crate) const fn q_block2(&self) -> bool {
        self.response_policy & 0x40 != 0
    }

    pub(crate) const fn with_no_response(mut self, mask: crate::message::NoResponse) -> Self {
        self.response_policy = (self.response_policy & !24) | (mask.get() & 24);
        self
    }

    pub(crate) const fn suppresses(&self, code: crate::message::Code) -> bool {
        crate::message::NoResponse::new(self.response_policy & 24).suppresses(code)
    }

    /// OSCORE request binding for protected notifications, if any.
    #[cfg(feature = "oscore")]
    #[must_use]
    pub const fn oscore(&self) -> Option<crate::oscore::RequestRef> {
        self.oscore
    }

    /// Bind the registration Partial IV so later notifies can protect.
    #[cfg(feature = "oscore")]
    #[must_use]
    pub const fn with_oscore(self, request: Option<crate::oscore::RequestRef>) -> Self {
        Self {
            oscore: request,
            ..self
        }
    }

    pub(crate) const fn is_deleted(&self) -> bool {
        self.deleted
    }

    pub(crate) fn mark_deleted(&mut self) {
        if !self.key.is_client() {
            self.deleted = true;
            self.pending = true;
        }
    }

    /// Last library-assigned notification sequence (24-bit).
    ///
    /// Zero for a new registration; App re-registration continues the previous
    /// sequence for the same peer, Token and route. See
    /// `knowledge/rfcs/rfc7641.txt`.
    #[must_use]
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// Whether a notification is waiting to be surfaced by progress.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.pending
    }

    /// Set the last-assigned sequence (masked to 24 bits).
    #[must_use]
    pub const fn with_seq(self, seq: u32) -> Self {
        Self {
            seq: seq & OBSERVE_SEQUENCE_MASK,
            ..self
        }
    }

    /// Colocated Max-Age / CON-wait lifetime, if set.
    #[must_use]
    pub const fn lifetime(&self) -> Option<ObserveLifetime> {
        self.lifetime
    }

    pub(crate) fn set_lifetime(&mut self, lifetime: Option<ObserveLifetime>) {
        self.lifetime = lifetime;
    }

    /// Replace the colocated lifetime (or clear it with `None`).
    #[must_use]
    pub const fn with_lifetime(self, lifetime: Option<ObserveLifetime>) -> Self {
        Self { lifetime, ..self }
    }

    /// Whether `now_ms` is at or past a colocated lifetime deadline.
    #[must_use]
    pub const fn is_lifetime_due(&self, now_ms: u64) -> bool {
        match self.lifetime {
            Some(life) => life.is_due(now_ms),
            None => false,
        }
    }

    /// Absolute millisecond time when a CON notify becomes mandatory, if any.
    ///
    /// Set when the first NON is recorded, reset by each CON, or zero when
    /// the caller explicitly requires the next notification to use CON. See
    /// `knowledge/rfcs/rfc7641.txt` §4.5.
    #[must_use]
    pub const fn confirm_due_ms(&self) -> Option<u64> {
        self.confirm_due_ms
    }

    /// Whether confirmation is due by time or explicitly required by the caller.
    #[must_use]
    pub const fn must_confirm(&self, now_ms: u64) -> bool {
        match self.confirm_due_ms {
            Some(due) => now_ms >= due,
            None => false,
        }
    }

    /// Keep an explicit CON choice until a successful CON resets its deadline.
    /// Zero is due even at the first caller clock tick; no arithmetic can wrap.
    pub(crate) fn require_confirmation(&mut self) {
        self.confirm_due_ms = Some(0);
    }

    /// Colocated NSTART / NON-rate hold, if set.
    #[must_use]
    pub const fn notify_hold(&self) -> Option<ObserveNotifyHold> {
        match self.delivery {
            Some(Delivery::Non {
                until_ms,
                message_id,
                ..
            }) => Some(ObserveNotifyHold::Non {
                until_ms,
                message_id,
            }),
            Some(Delivery::Con { message_id, .. }) => Some(ObserveNotifyHold::con(message_id)),
            None => None,
        }
    }

    pub(crate) fn control_mid(&self, now_ms: u64) -> Option<MessageId> {
        match self.delivery? {
            Delivery::Non {
                message_id,
                reset_until,
                ..
            } if now_ms < reset_until => message_id,
            Delivery::Non { .. } => None,
            Delivery::Con { message_id, .. } => Some(message_id),
        }
    }

    // More blocks of the same notification do not acquire another NSTART
    // credit. A pacing-only hold cannot acquire a Reset owner this way.
    pub(crate) fn advance_non_mid(&mut self, previous: MessageId, latest: MessageId, now_ms: u64) {
        if let Some(Delivery::Non {
            message_id: Some(mid),
            reset_until,
            ..
        }) = &mut self.delivery
            && *mid == previous
        {
            *mid = latest;
            *reset_until =
                now_ms.saturating_add(u64::from(crate::message::Transmission::NON_LIFETIME_MS));
        }
    }

    // A late RST must still identify only this relation's own notification.
    pub(crate) fn retain_non_deadline(&mut self, deadline: u64) {
        match &mut self.delivery {
            Some(Delivery::Non { until_ms, .. }) => *until_ms = (*until_ms).max(deadline),
            Some(Delivery::Con { .. }) => {}
            None => {
                self.delivery = Some(Delivery::Non {
                    until_ms: deadline,
                    reset_until: 0,
                    message_id: None,
                })
            }
        }
    }

    /// Whether this row still counts toward per-endpoint notification NSTART.
    ///
    /// True while [`ObserveLifetime::Unacked`] is set, or while
    /// [`Self::notify_hold`] is outstanding at `now_ms`.
    #[must_use]
    pub const fn is_notify_held(&self, now_ms: u64) -> bool {
        if matches!(self.lifetime, Some(ObserveLifetime::Unacked { .. })) {
            return true;
        }
        match self.notify_hold() {
            Some(hold) => hold.is_held(now_ms),
            None => false,
        }
    }

    /// Record a sent notification: 24-hour confirm clock and NSTART hold.
    ///
    /// `confirmable` is a CON notify (resets the 24-hour clock; hold until
    /// ACK). Otherwise NON (starts the 24-hour clock if unset; hold for
    /// [`ObserveTransmission::NON_TIMEOUT_MS`]). `message_id` is stored on
    /// either hold so an empty RST can drop this row. Does not encode or
    /// send. See `knowledge/rfcs/rfc7641.txt` §4.5 / §4.5.1.
    pub fn record_notify(&mut self, now_ms: u64, message_id: MessageId, confirmable: bool) {
        if self.key.is_client() {
            return;
        }
        if confirmable {
            // A previous representation's Max-Age must not end CON delivery.
            self.lifetime = None;
            self.confirm_due_ms =
                Some(now_ms.saturating_add(ObserveTransmission::CONFIRM_INTERVAL_MS));
            self.delivery = Some(Delivery::Con {
                message_id,
                superseded: [MessageId::new(0);
                    crate::message::Transmission::MAX_RETRANSMIT as usize],
                len: 0,
            });
        } else {
            if self.confirm_due_ms.is_none() {
                self.confirm_due_ms =
                    Some(now_ms.saturating_add(ObserveTransmission::CONFIRM_INTERVAL_MS));
            }
            self.delivery = Some(Delivery::Non {
                until_ms: now_ms.saturating_add(u64::from(ObserveTransmission::NON_TIMEOUT_MS)),
                reset_until: now_ms
                    .saturating_add(u64::from(crate::message::Transmission::NON_LIFETIME_MS)),
                message_id: Some(message_id),
            });
        }
    }

    /// Clear the NSTART / NON-rate hold. Does not drop the row.
    pub fn clear_notify_hold(&mut self) {
        self.delivery = None;
    }

    /// Prior CON MIDs retained only during the current supersession chain.
    /// Old ACKs do not complete or extend the current delivery. Exact-endpoint
    /// RSTs can cancel it until current ACK, cancellation, or give-up.
    #[must_use]
    pub fn superseded_con_mids(&self) -> &[MessageId] {
        match &self.delivery {
            Some(Delivery::Con {
                superseded, len, ..
            }) => &superseded[..usize::from(*len)],
            _ => &[],
        }
    }

    pub(crate) fn supersede_con(mut self, now_ms: u64, mid: MessageId) -> Option<Self> {
        if self.key.is_client() {
            return None;
        }
        self.take_due()?;
        let Delivery::Con {
            message_id,
            superseded,
            len,
        } = self.delivery.as_mut()?
        else {
            return None;
        };
        let index = usize::from(*len);
        if mid == *message_id || superseded[..index].contains(&mid) {
            return None;
        }
        *superseded.get_mut(index)? = *message_id;
        *len += 1;
        *message_id = mid;
        self.lifetime = None;
        self.confirm_due_ms = Some(now_ms.saturating_add(ObserveTransmission::CONFIRM_INTERVAL_MS));
        Some(self)
    }

    /// Surface and clear a due lifetime. Only CON-wait expiry clears pending
    /// work and notification hold; stale representation data does not cancel
    /// a notification or relax its congestion-control hold.
    ///
    /// Surfaces once. The row stays occupied. See
    /// `knowledge/rfcs/rfc7641.txt`.
    pub fn take_expired(&mut self, now_ms: u64) -> Option<ObserveLifetime> {
        let life = self.lifetime?;
        if !life.is_due(now_ms) {
            return None;
        }
        self.lifetime = None;
        if matches!(life, ObserveLifetime::Unacked { .. }) {
            self.pending = false;
            self.clear_notify_hold();
        }
        Some(life)
    }

    /// Mark this row as needing one notification.
    ///
    /// A second mark before [`Self::take_due`] still yields one work item.
    /// Client-side subscriptions do not produce server notifications.
    pub fn mark_due(&mut self) {
        if !self.key.is_client() {
            self.pending = true;
        }
    }

    pub(crate) fn assign_sequence(&mut self, confirmable: bool) -> Option<u32> {
        if confirmable && !self.key().is_client() {
            self.require_confirmation();
        }
        self.mark_due();
        self.take_due()
    }

    /// If pending, assign the next 24-bit sequence, clear pending, return it.
    ///
    /// Wraps through [`OBSERVE_SEQUENCE_MASK`]. See
    /// `knowledge/rfcs/rfc7641.txt`.
    pub fn take_due(&mut self) -> Option<u32> {
        if !self.pending {
            return None;
        }
        self.pending = false;
        self.seq = self.seq.wrapping_add(1) & OBSERVE_SEQUENCE_MASK;
        Some(self.seq)
    }

    /// Undo [`Self::take_due`] when the notification was not sent.
    ///
    /// No-op unless this row still holds `assigned_seq` and is not pending
    /// (already restored, or a later `take_due`, leaves the row alone).
    pub fn restore_due(&mut self, assigned_seq: u32) {
        if self.pending || self.seq != assigned_seq {
            return;
        }
        self.pending = true;
        self.seq = assigned_seq.wrapping_sub(1) & OBSERVE_SEQUENCE_MASK;
    }
}

impl<T: OwnedToken> From<ObserveKey<T>> for ObserveInterest<T> {
    fn from(key: ObserveKey<T>) -> Self {
        Self {
            key,
            ..Self::new(key.token(), key.endpoint())
        }
    }
}

pub(crate) fn validate_observe_replacement<S: super::ObserveSlots>(
    storage: &S,
    pending: super::PendingCon,
    original: ObserveInterest<S::Token>,
    replacement: ObserveInterest<S::Token>,
    bytes: &[u8],
) -> Result<SlotId, super::PendingReplaceError> {
    use super::PendingReplaceError;
    let id = storage
        .lookup_observe(original.key())
        .ok_or(PendingReplaceError::Stale)?;
    if storage.observe_interest(id) != Some(original)
        || original.endpoint() != pending.endpoint()
        || original.notify_hold().and_then(|h| h.con_mid()) != Some(pending.message_id())
        || replacement.key() != original.key()
    {
        return Err(PendingReplaceError::Stale);
    }
    let parsed = crate::message::decode_with_token::<S::Token>(bytes)
        .map_err(|_| PendingReplaceError::InvalidMessage)?;
    if replacement.notify_hold().and_then(|h| h.con_mid()) != Some(parsed.message_id())
        || parsed.token() != original.token()
    {
        return Err(PendingReplaceError::InvalidMessage);
    }
    Ok(id)
}

/// Typed insert / lookup / remove / take on an Observe Interest Table.
///
/// Each operation scans the configured entry count (O(n) in capacity).
pub(crate) trait ObserveStore<T: OwnedToken = Token> {
    fn insert(&mut self, interest: ObserveInterest<T>) -> Option<SlotId>;
    fn lookup(&self, key: ObserveKey<T>) -> Option<SlotId>;
    fn remove(&mut self, key: ObserveKey<T>) -> bool;
    fn take(&mut self, key: ObserveKey<T>) -> Option<ObserveInterest<T>>;
    fn entry_ref(&self, id: SlotId) -> Option<&ObserveInterest<T>>;
    fn entry_mut(&mut self, id: SlotId) -> Option<&mut ObserveInterest<T>>;

    fn set_entry(&mut self, id: SlotId, interest: ObserveInterest<T>) -> Result<(), SlotError>;
}

/// Dedup table: compact duplicate history slots.
///
/// Insert, lookup, and remove scan every configured entry (O(n) in capacity).
/// Saturation returns `None` from insert; this type does not evict. [`Self::rotate`]
/// still advances the occupancy cursor used by acquire.
pub struct DedupTable<const ENTRIES: usize> {
    entries: [DedupEntry; ENTRIES],
    has_payload: [bool; ENTRIES],
    occ: Occupancy<ENTRIES, 0>,
    next_due_ms: u64,
    manual_set: bool,
}

impl<const ENTRIES: usize> DedupTable<ENTRIES> {
    /// Empty table. Cursor starts at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [DedupEntry::EMPTY; ENTRIES],
            has_payload: [false; ENTRIES],
            occ: Occupancy::new(),
            next_due_ms: 0,
            manual_set: false,
        }
    }

    fn note_due(&mut self, due_ms: u64) {
        if due_ms != 0 && (self.next_due_ms == 0 || due_ms < self.next_due_ms) {
            self.next_due_ms = due_ms;
        }
    }

    fn may_expire(&self, now_ms: u64) -> bool {
        self.next_due_ms != 0 && now_ms >= self.next_due_ms
    }

    /// Insert `entry`, or return the existing slot if the key is already present.
    ///
    /// Returns `None` when the table is full and the key is not already stored.
    /// Scans the configured capacity (O(n)).
    pub fn insert(&mut self, entry: DedupEntry) -> Option<SlotId> {
        if let Some(id) = self.lookup(entry.key()) {
            return Some(id);
        }
        let id = self.occ.acquire()?;
        self.note_due(entry.due_ms());
        self.entries[id.index()] = entry;
        self.has_payload[id.index()] = true;
        Some(id)
    }

    /// Slot whose occupied payload matches `key`, if any.
    ///
    /// Scans the configured capacity (O(n)).
    #[must_use]
    pub fn lookup(&self, key: DedupKey) -> Option<SlotId> {
        let mut remaining = self.occ.occupied_count();
        if remaining == 0 {
            return None;
        }
        for i in 0..ENTRIES {
            let id = SlotId::from_index(i);
            if !self.occ.is_occupied(id) {
                continue;
            }
            if self.has_payload[i] && self.entries[i].key() == key {
                return Some(id);
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        None
    }

    /// Release the slot matching `key`, if occupied.
    ///
    /// Scans the configured capacity (O(n)).
    pub fn remove(&mut self, key: DedupKey) -> bool {
        match self.lookup(key) {
            Some(id) => self.release(id).is_ok(),
            None => false,
        }
    }

    /// Occupied payload at `id`.
    #[must_use]
    pub fn entry(&self, id: SlotId) -> Option<DedupEntry> {
        self.entry_ref(id).copied()
    }

    /// Borrow an occupied payload without copying its replay buffer.
    #[must_use]
    pub fn entry_ref(&self, id: SlotId) -> Option<&DedupEntry> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        let idx = id.index();
        if self.has_payload.get(idx).copied().unwrap_or(false) {
            self.entries.get(idx)
        } else {
            None
        }
    }

    /// Write payload into an already-acquired slot.
    pub fn set_entry(&mut self, id: SlotId, entry: DedupEntry) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < ENTRIES {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.manual_set = true;
        self.note_due(entry.due_ms());
        self.entries[id.index()] = entry;
        self.has_payload[id.index()] = true;
        Ok(())
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(flag) = self.has_payload.get_mut(id.index()) {
            *flag = false;
        }
    }

    fn prepare_app_slot(
        &mut self,
        key: DedupKey,
        mut release_tx: impl FnMut(SlotId),
    ) -> Result<Option<SlotId>, bool> {
        let mut remaining = self.occ.occupied_count();
        if remaining == 0 {
            return Ok(self.occ.acquire());
        }
        let mut existing = None;
        let mut oldest: Option<(SlotId, u64)> = None;
        for i in 0..ENTRIES {
            let id = SlotId::from_index(i);
            if !self.occ.is_occupied(id) {
                continue;
            }
            remaining -= 1;
            if self.has_payload[i] {
                let row = &self.entries[i];
                if row.key() == key {
                    existing = Some(id);
                    break;
                }
                let due = row.due_ms();
                if due != 0 && oldest.is_none_or(|(_, old_due)| due < old_due) {
                    oldest = Some((id, due));
                }
            }
            if remaining == 0 {
                break;
            }
        }
        if let Some(id) = existing {
            let pin = self.entries[id.index()].tx_pin();
            let old_key = self.entries[id.index()].key();
            if let Some(pin) = pin {
                release_tx(pin);
            }
            if self.manual_set {
                let _ = self.remove(old_key);
                // set_entry permits duplicate keys. Preserve the second matching
                // row and the original insertion cursor rather than overwriting.
                if self.lookup(key).is_some() {
                    return Err(true);
                }
            } else {
                let _ = self.release(id);
            }
        }
        if let Some(id) = self.occ.acquire() {
            return Ok(Some(id));
        }
        let Some((victim, _)) = oldest else {
            return Err(false);
        };
        let pin = self.entries[victim.index()].tx_pin();
        let old_key = self.entries[victim.index()].key();
        if let Some(pin) = pin {
            release_tx(pin);
        }
        if self.manual_set {
            // Removal by key can select an earlier duplicate of the
            // victim. Keep that ordering, including its pin semantics.
            let _ = self.remove(old_key);
        } else {
            let _ = self.release(victim);
        }
        Ok(self.occ.acquire())
    }
}

impl<const ENTRIES: usize> Default for DedupTable<ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ENTRIES: usize> DedupStore for DedupTable<ENTRIES> {
    fn try_store_app(&mut self, entry: DedupEntry, release_tx: impl FnMut(SlotId)) -> Option<bool> {
        let id = match self.prepare_app_slot(entry.key(), release_tx) {
            Ok(Some(id)) => id,
            Ok(None) => return Some(false),
            Err(stored) => return Some(stored),
        };
        self.note_due(entry.due_ms());
        self.entries[id.index()] = entry;
        self.has_payload[id.index()] = true;
        Some(true)
    }

    fn try_store_app_reply(
        &mut self,
        key: DedupKey,
        due_ms: u64,
        replay: Option<&[u8]>,
        tx_pin: Option<SlotId>,
        release_tx: impl FnMut(SlotId),
    ) -> Option<bool> {
        let id = match self.prepare_app_slot(key, release_tx) {
            Ok(Some(id)) => id,
            Ok(None) => return Some(false),
            Err(stored) => return Some(stored),
        };
        self.note_due(due_ms);
        self.entries[id.index()].write_app(key, due_ms, replay, tx_pin);
        self.has_payload[id.index()] = true;
        Some(true)
    }

    fn try_store_app_from_tx<Tx: super::pool::DatagramBytes + SlotPool>(
        &mut self,
        key: DedupKey,
        due_ms: u64,
        inline: bool,
        tx_slot: SlotId,
        tx: &mut Tx,
    ) -> Option<(bool, bool)> {
        let id = match self.prepare_app_slot(key, |pin| {
            if pin != tx_slot {
                let _ = tx.release(pin);
            }
        }) {
            Ok(Some(id)) => id,
            Ok(None) => return Some((false, false)),
            Err(stored) => return Some((stored, false)),
        };
        let replay = if inline {
            let Some(bytes) = tx.payload(tx_slot) else {
                let _ = self.release(id);
                return Some((false, false));
            };
            Some(bytes)
        } else {
            None
        };
        let tx_pin = (!inline).then_some(tx_slot);
        self.note_due(due_ms);
        self.entries[id.index()].write_app(key, due_ms, replay, tx_pin);
        self.has_payload[id.index()] = true;
        Some((true, !inline))
    }

    fn try_expire(&mut self, now_ms: u64, mut release_tx: impl FnMut(SlotId)) -> bool {
        if !self.may_expire(now_ms) {
            return true;
        }
        if self.manual_set {
            return false;
        }
        let mut remaining = self.occ.occupied_count();
        let mut next_due = 0u64;
        for i in 0..ENTRIES {
            if remaining == 0 {
                break;
            }
            let id = SlotId::from_index(i);
            if !self.occ.is_occupied(id) {
                continue;
            }
            remaining -= 1;
            if !self.has_payload[i] {
                continue;
            }
            let due = self.entries[i].due_ms();
            if due != 0 && now_ms >= due {
                if let Some(pin) = self.entries[i].tx_pin() {
                    release_tx(pin);
                }
                if self.occ.release(id).is_ok() {
                    self.has_payload[i] = false;
                    continue;
                }
            }
            if due != 0 && (next_due == 0 || due < next_due) {
                next_due = due;
            }
        }
        self.next_due_ms = next_due;
        true
    }

    fn expiry_check(&self, now_ms: u64) -> super::DedupExpiry {
        if self.may_expire(now_ms) {
            super::DedupExpiry::Refresh
        } else {
            super::DedupExpiry::Skip
        }
    }

    fn finish_expiry(&mut self, lower_bound_ms: u64) {
        self.next_due_ms = lower_bound_ms;
    }

    fn insert(&mut self, entry: DedupEntry) -> Option<SlotId> {
        DedupTable::insert(self, entry)
    }

    fn lookup(&self, key: DedupKey) -> Option<SlotId> {
        DedupTable::lookup(self, key)
    }

    fn remove(&mut self, key: DedupKey) -> bool {
        DedupTable::remove(self, key)
    }

    fn entry_ref(&self, id: SlotId) -> Option<&DedupEntry> {
        DedupTable::entry_ref(self, id)
    }
}

impl<const ENTRIES: usize> SlotPool for DedupTable<ENTRIES> {
    fn acquire(&mut self) -> Option<SlotId> {
        let id = self.occ.acquire()?;
        self.reset(id);
        Some(id)
    }

    fn release(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.occ.release(id)?;
        self.reset(id);
        Ok(())
    }

    fn advance(&mut self, steps: usize) {
        self.occ.advance(steps);
    }

    fn slot_count(&self) -> usize {
        self.occ.slot_count()
    }

    fn occupied_count(&self) -> usize {
        self.occ.occupied_count()
    }

    fn is_occupied(&self, id: SlotId) -> bool {
        self.occ.is_occupied(id)
    }

    fn cursor(&self) -> usize {
        self.occ.cursor()
    }
}

/// Observe interest table: long-lived relation slots, not notification bodies.
///
/// Insert, lookup, remove, and take scan every configured entry (O(n) in
/// capacity). Saturation returns `None` from insert; this type does not evict.
/// [`Self::rotate`] still advances the occupancy cursor used by acquire.
pub struct ObserveTable<const ENTRIES: usize, T: OwnedToken = Token> {
    entries: [Option<ObserveInterest<T>>; ENTRIES],
    occ: Occupancy<ENTRIES, 0>,
}

impl<const ENTRIES: usize, T: OwnedToken> ObserveTable<ENTRIES, T> {
    /// Empty table. Cursor starts at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; ENTRIES],
            occ: Occupancy::new(),
        }
    }

    /// Insert `interest`, or return the existing slot if the key is already present.
    ///
    /// Returns `None` when the table is full and the key is not already stored.
    /// Scans the configured capacity (O(n)).
    pub fn insert(&mut self, interest: ObserveInterest<T>) -> Option<SlotId> {
        if let Some(id) = self.lookup(interest.key()) {
            return Some(id);
        }
        let id = self.occ.acquire()?;
        self.entries[id.index()] = Some(interest);
        Some(id)
    }

    /// Slot whose occupied payload matches `key`, if any.
    ///
    /// Scans the configured capacity (O(n)).
    #[must_use]
    pub fn lookup(&self, key: ObserveKey<T>) -> Option<SlotId> {
        let mut remaining = self.occ.occupied_count();
        if remaining == 0 {
            return None;
        }
        for i in 0..ENTRIES {
            let id = SlotId::from_index(i);
            if !self.occ.is_occupied(id) {
                continue;
            }
            if let Some(interest) = self.entries[i].as_ref()
                && interest.key() == key
            {
                return Some(id);
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        None
    }

    /// Release the slot matching `key`, if occupied.
    ///
    /// Scans the configured capacity (O(n)).
    pub fn remove(&mut self, key: ObserveKey<T>) -> bool {
        match self.lookup(key) {
            Some(id) => self.release(id).is_ok(),
            None => false,
        }
    }

    /// Remove and return the occupied payload matching `key`, if any.
    ///
    /// Scans the configured capacity (O(n)).
    pub fn take(&mut self, key: ObserveKey<T>) -> Option<ObserveInterest<T>> {
        let id = self.lookup(key)?;
        let interest = self.entry(id)?;
        let _ = self.release(id);
        Some(interest)
    }

    /// Occupied payload at `id`.
    #[must_use]
    pub fn entry(&self, id: SlotId) -> Option<ObserveInterest<T>> {
        self.entry_ref(id).copied()
    }

    fn entry_ref(&self, id: SlotId) -> Option<&ObserveInterest<T>> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.entries.get(id.index())?.as_ref()
    }

    fn entry_mut(&mut self, id: SlotId) -> Option<&mut ObserveInterest<T>> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.entries.get_mut(id.index())?.as_mut()
    }

    /// Write payload into an already-acquired slot.
    pub fn set_entry(&mut self, id: SlotId, interest: ObserveInterest<T>) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < ENTRIES {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.entries[id.index()] = Some(interest);
        Ok(())
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.entries.get_mut(id.index()) {
            *slot = None;
        }
    }
}

impl<const ENTRIES: usize, T: OwnedToken> Default for ObserveTable<ENTRIES, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ENTRIES: usize, T: OwnedToken> ObserveStore<T> for ObserveTable<ENTRIES, T> {
    fn insert(&mut self, interest: ObserveInterest<T>) -> Option<SlotId> {
        ObserveTable::insert(self, interest)
    }

    fn lookup(&self, key: ObserveKey<T>) -> Option<SlotId> {
        ObserveTable::lookup(self, key)
    }

    fn remove(&mut self, key: ObserveKey<T>) -> bool {
        ObserveTable::remove(self, key)
    }

    fn take(&mut self, key: ObserveKey<T>) -> Option<ObserveInterest<T>> {
        ObserveTable::take(self, key)
    }

    fn entry_ref(&self, id: SlotId) -> Option<&ObserveInterest<T>> {
        ObserveTable::entry_ref(self, id)
    }

    fn entry_mut(&mut self, id: SlotId) -> Option<&mut ObserveInterest<T>> {
        ObserveTable::entry_mut(self, id)
    }

    fn set_entry(&mut self, id: SlotId, interest: ObserveInterest<T>) -> Result<(), SlotError> {
        ObserveTable::set_entry(self, id, interest)
    }
}

impl<const ENTRIES: usize, T: OwnedToken> SlotPool for ObserveTable<ENTRIES, T> {
    fn acquire(&mut self) -> Option<SlotId> {
        let id = self.occ.acquire()?;
        self.reset(id);
        Some(id)
    }

    fn release(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.occ.release(id)?;
        self.reset(id);
        Ok(())
    }

    fn advance(&mut self, steps: usize) {
        self.occ.advance(steps);
    }

    fn slot_count(&self) -> usize {
        self.occ.slot_count()
    }

    fn occupied_count(&self) -> usize {
        self.occ.occupied_count()
    }

    fn is_occupied(&self, id: SlotId) -> bool {
        self.occ.is_occupied(id)
    }

    fn cursor(&self) -> usize {
        self.occ.cursor()
    }
}

// Only the owned backends call this helper: after preflight, their exclusive
// borrow guarantees that body writes and occupied-row updates cannot fail.
#[allow(clippy::too_many_arguments)]
pub(crate) fn replace_owned_observe_body<S>(
    storage: &mut S,
    pending: super::PendingCon,
    original: ObserveInterest<S::Token>,
    replacement: ObserveInterest<S::Token>,
    bytes: &[u8],
    previous: Option<SlotId>,
    transfer: super::BlockTransfer<S::Token>,
    payload: &[u8],
    static_payload: Option<&'static [u8]>,
) -> Result<(), super::PendingReplaceError>
where
    S: super::Storage + super::PendingCons + super::ObserveSlots + super::BodySlots,
{
    use super::PendingReplaceError as E;
    let row = validate_observe_replacement(storage, pending, original, replacement, bytes)?;
    if transfer.role() != super::BlockRole::OutgoingBlock2
        || transfer.endpoint() != original.endpoint()
        || transfer.key().token() != original.token()
        || transfer.filled() != payload.len()
        || static_payload.is_some_and(|body| body != payload)
    {
        return Err(E::InvalidMessage);
    }
    let retained = (0..storage.capacities().tx_body_slots.unwrap_or(0)).find_map(|index| {
        let id = SlotId::from_index(index);
        let old = storage.tx_body_transfer(id)?;
        (old.role() == super::BlockRole::OutgoingBlock2
            && old.endpoint() == original.endpoint()
            && old.key().token() == original.token())
        .then_some(id)
    });
    if retained != previous {
        return Err(E::Stale);
    }
    let id = if let Some(id) = previous {
        let old = storage.tx_body_transfer(id).ok_or(E::Stale)?;
        if old.role() != super::BlockRole::OutgoingBlock2
            || old.endpoint() != original.endpoint()
            || old.key().token() != original.token()
        {
            return Err(E::Stale);
        }
        if storage.tx_body().is_some_and(|pool| pool.is_pinned(id)) {
            return Err(E::Slot(SlotError::Pinned));
        }
        if static_payload.is_some() {
            if payload.len() > storage.capacities().tx_body_bytes.unwrap_or(0) {
                return Err(E::Slot(SlotError::LengthExceedsSlot));
            }
        } else {
            let guard = storage.access_tx_body_mut(id).map_err(E::Slot)?;
            if payload.len() > guard.capacity() {
                return Err(E::Slot(SlotError::LengthExceedsSlot));
            }
        }
        id
    } else if let Some(body) = static_payload {
        storage
            .start_static_block2(transfer.key(), body, transfer.szx())
            .map_err(E::Body)?
    } else {
        storage
            .start_block2(transfer.key(), payload, transfer.szx())
            .map_err(E::Body)?
    };
    if let Err(error) = storage.replace_pending_con(pending, bytes) {
        if previous.is_none() {
            storage
                .tx_body()
                .unwrap()
                .release(id)
                .expect("new unpinned body");
        }
        return Err(error);
    }
    if previous.is_some() {
        if let Some(body) = static_payload {
            if storage.restage_tx_static_body(id, body).is_err() {
                let mut guard = storage
                    .access_tx_body_mut(id)
                    .expect("preflighted owned body");
                guard.bytes_mut()[..payload.len()].copy_from_slice(payload);
                guard
                    .set_len(payload.len())
                    .expect("preflighted body capacity");
            }
        } else {
            let mut guard = storage
                .access_tx_body_mut(id)
                .expect("preflighted owned body");
            guard.bytes_mut()[..payload.len()].copy_from_slice(payload);
            guard
                .set_len(payload.len())
                .expect("preflighted body capacity");
        }
    }
    storage
        .set_tx_body_transfer(id, transfer)
        .expect("occupied owned body");
    storage
        .set_observe_interest(row, replacement)
        .expect("occupied owned row");
    if transfer.is_complete() {
        storage
            .tx_body()
            .unwrap()
            .release(id)
            .expect("committed unpinned body");
    }
    Ok(())
}

#[cfg(test)]
mod format_tests {
    use super::*;
    use crate::message::{Code, ContentFormat, NoResponse};

    fn interest() -> ObserveInterest {
        ObserveInterest::new(Token::EMPTY, Endpoint::v4([127, 0, 0, 1], 5683))
    }

    #[test]
    fn initial_valid_format_binding_preserves_other_policies() {
        let row = interest()
            .with_unbound_format()
            .with_no_response(NoResponse::new(24))
            .with_block2_max_szx(Some(2))
            .with_q_block2(true);
        assert!(row.format_unbound());
        assert!(row.content_format_matches(Code::CONTENT, Some(ContentFormat::TEXT_PLAIN)));
        assert_eq!(row.block2_max_szx(), Some(2));
        assert!(row.q_block2());
        assert!(row.suppresses(Code::NOT_FOUND));

        let known = row.with_content_format(Some(ContentFormat::TEXT_PLAIN));
        assert!(!known.format_unbound());
        assert!(known.q_block2());
        assert_eq!(known.block2_max_szx(), Some(2));
        assert!(known.suppresses(Code::NOT_FOUND));
        assert!(known.content_format_matches(Code::VALID, None));
        assert!(known.content_format_matches(Code::CONTENT, Some(ContentFormat::TEXT_PLAIN)));
        assert!(!known.content_format_matches(Code::CONTENT, None));
        assert!(!known.content_format_matches(Code::VALID, Some(ContentFormat::new(42))));

        let unbound = row.with_block2_max_szx(None);
        assert!(unbound.format_unbound());
        assert_eq!(unbound.block2_max_szx(), None);
        assert!(unbound.suppresses(Code::NOT_FOUND));
    }

    #[test]
    fn known_absent_format_is_not_initial_valid_unknown_format() {
        let row = interest().with_unbound_format().with_content_format(None);
        assert!(!row.format_unbound());
        assert_eq!(row.content_format(), None);
        assert!(row.content_format_matches(Code::VALID, None));
        assert!(row.content_format_matches(Code::CONTENT, None));
        assert!(!row.content_format_matches(Code::CONTENT, Some(ContentFormat::TEXT_PLAIN)));
    }
}

#[cfg(test)]
mod app_store_tests {
    use super::*;

    fn reference<const N: usize>(
        table: &mut DedupTable<N>,
        entry: DedupEntry,
        pin: &mut Option<SlotId>,
    ) -> bool {
        if let Some(id) = table.lookup(entry.key()) {
            let old = table.entry(id).unwrap();
            *pin = old.tx_pin();
            let _ = table.remove(old.key());
        }
        if table.insert(entry).is_some() {
            return true;
        }
        let mut oldest: Option<DedupEntry> = None;
        for i in 0..N {
            let Some(row) = table.entry(SlotId::from_index(i)) else {
                continue;
            };
            if row.due_ms() != 0 && oldest.is_none_or(|old| row.due_ms() < old.due_ms()) {
                oldest = Some(row);
            }
        }
        let Some(old) = oldest else { return false };
        *pin = old.tx_pin();
        let _ = table.remove(old.key());
        table.insert(entry).is_some()
    }

    fn compare<const N: usize>() {
        let mut actual = DedupTable::<N>::new();
        let mut original = DedupTable::<N>::new();
        let peer = Endpoint::v4([192, 0, 2, 71], 5683);
        for step in 0..900usize {
            let row = DedupEntry::new(MessageId::new((step % 5) as u16), peer)
                .with_due_ms([0, 1, 10, u64::MAX][(step / 5) % 4])
                .with_replay(&[step as u8; 32])
                .with_tx_pin(SlotId::from_index(step % 4));
            match step % 5 {
                0 => {
                    assert_eq!(actual.acquire(), original.acquire());
                }
                1 if N > 0 => {
                    let id = SlotId::from_index((step / 5) % N);
                    assert_eq!(actual.set_entry(id, row), original.set_entry(id, row));
                }
                2 => {
                    assert_eq!(actual.remove(row.key()), original.remove(row.key()));
                }
                _ => {
                    let mut released = None;
                    let mut expected = None;
                    assert_eq!(
                        actual.try_store_app(row, |pin| {
                            assert!(released.is_none());
                            released = Some(pin);
                        }),
                        Some(reference(&mut original, row, &mut expected))
                    );
                    assert_eq!(released, expected);
                }
            }
            assert_eq!(actual.cursor(), original.cursor());
            assert_eq!(actual.occupied_count(), original.occupied_count());
            for i in 0..N {
                let id = SlotId::from_index(i);
                assert_eq!(actual.is_occupied(id), original.is_occupied(id));
                assert_eq!(actual.entry(id), original.entry(id));
            }
        }
    }

    #[test]
    fn fixed_app_store_preserves_duplicate_victims_replay_pins_and_cursor() {
        compare::<0>();
        compare::<1>();
        compare::<4>();
        compare::<8>();
        compare::<64>();
    }
}
