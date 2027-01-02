//! Block / Q-Block transfer sidecar for a body slot.
//!
//! Each occupied Incoming / Outgoing Body Slot holds one contiguous body and
//! the Block or Q-Block state for that body. Individual CoAP
//! messages stay in ordinary datagram slots. Incoming and outgoing Q-Block1 /
//! Q-Block2 use a fixed `MAX_PAYLOADS` window (RFC 9177 §7.2 default 10).
//! Incoming window holes surface as [`QBlockRecover`] when
//! [`QBlockReceiveWait`] is due; outgoing reissue reads the complete body
//! without changing window state. BERT (SZX 7) packs multiple 1024-byte
//! ranges into one payload. Request-Tag / ETag body identity lives on
//! [`BlockKey`]. CON RTO lives on [`super::PendingCon`], not on this sidecar.
//! Q-Block `NON_RECEIVE_TIMEOUT` lives on [`QBlockReceiveWait`] here. See
//! `knowledge/rfcs/rfc7959.txt`,
//! `knowledge/rfcs/rfc9175.txt`, `knowledge/rfcs/rfc9177.txt`, and
//! `knowledge/rfcs/rfc8323.txt`.

use super::Access;
use super::AccessMut;
use super::endpoint::Endpoint;
use super::slot::{SlotError, SlotId};
use crate::error::{BlockTransferError, ValueError};
use crate::message::{BlockValue, OwnedToken, QBlockTransmission, Token};

pub(crate) fn classic_block2_range(
    total: usize,
    requested: BlockValue,
) -> Result<(BlockValue, core::ops::Range<usize>), BlockTransferError> {
    if requested.is_bert() {
        return Err(BlockTransferError::IdentityMismatch);
    }
    let size = usize::from(requested.size());
    let offset = usize::try_from(requested.num())
        .ok()
        .and_then(|n| n.checked_mul(size))
        .ok_or(BlockTransferError::Overflow)?;
    if offset > total || (offset == total && total > 0) {
        return Err(BlockTransferError::Gap);
    }
    let end = offset + (total - offset).min(size);
    let block = BlockValue::new(requested.num(), end < total, requested.szx())?;
    Ok((block, offset..end))
}

/// Request-Tag or ETag body identity (opaque, 0..=8 bytes).
///
/// [`Self::ABSENT`] is distinct from a present empty Request-Tag
/// (`knowledge/rfcs/rfc9175.txt`). ETag uses the same storage (1..=8 on the
/// wire). Not a seventh core area; sidecar on [`BlockKey`] / [`BlockTransfer`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BodyTag {
    bytes: [u8; 8],
    /// `0xff` = absent. `0..=8` = present with that length.
    n: u8,
}

impl BodyTag {
    /// No Request-Tag / ETag on the wire.
    pub const ABSENT: Self = Self {
        bytes: [0; 8],
        n: 0xff,
    };

    /// Present empty Request-Tag (zero-length option).
    pub const EMPTY: Self = Self {
        bytes: [0; 8],
        n: 0,
    };

    /// Present tag from `bytes` (0..=8).
    pub fn new(bytes: &[u8]) -> Result<Self, ValueError> {
        if bytes.len() > 8 {
            return Err(ValueError::OpaqueLength);
        }
        let mut tag = Self::EMPTY;
        tag.n = bytes.len() as u8;
        tag.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(tag)
    }

    /// First Request-Tag or ETag value, or [`Self::ABSENT`].
    pub fn from_first(bytes: Option<&[u8]>) -> Result<Self, ValueError> {
        match bytes {
            None => Ok(Self::ABSENT),
            Some(b) => Self::new(b),
        }
    }

    /// Whether this is the absent option (not a present empty value).
    #[must_use]
    pub const fn is_absent(self) -> bool {
        self.n == 0xff
    }

    /// Present value bytes, or `None` when absent.
    #[must_use]
    pub fn as_slice(&self) -> Option<&[u8]> {
        if self.n > 8 {
            None
        } else {
            Some(&self.bytes[..self.n as usize])
        }
    }
}

/// Lookup identity for one block-wise body.
///
/// Token plus the remote [`Endpoint`] is the RFC 7252 match. [`BodyTag`] is
/// Request-Tag (request body) or ETag (response body). This is not a Dedup
/// key (Message ID) and not a seventh core area; it is sidecar on the body
/// slot. Request/response transfer roles are matched separately; identical
/// keys can coexist in opposite directions. See `knowledge/rfcs/rfc9175.txt`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BlockKey<T: OwnedToken = Token> {
    token: T,
    endpoint: Endpoint,
    identity: BodyTag,
}

impl<T: OwnedToken> BlockKey<T> {
    /// Identity for one Token at `endpoint` with absent Request-Tag / ETag.
    #[must_use]
    pub const fn new(token: T, endpoint: Endpoint) -> Self {
        Self {
            token,
            endpoint,
            identity: BodyTag::ABSENT,
        }
    }

    /// Same Token and endpoint with `identity` (Request-Tag or ETag).
    #[must_use]
    pub const fn with_identity(self, identity: BodyTag) -> Self {
        Self { identity, ..self }
    }

    /// Token of the block-wise exchange.
    #[must_use]
    pub const fn token(self) -> T {
        self.token
    }

    /// Remote endpoint of the block-wise exchange.
    #[must_use]
    pub const fn endpoint(self) -> Endpoint {
        self.endpoint
    }

    /// Request-Tag or ETag stored for this body. Absent is a distinct value.
    #[must_use]
    pub const fn identity(self) -> BodyTag {
        self.identity
    }
}

/// Which body-pool direction this sidecar describes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BlockRole {
    /// Incoming Block1: client → server request body.
    IncomingBlock1,
    /// Incoming Block2: server → client response body.
    IncomingBlock2,
    /// Incoming Q-Block1: client → server request body (RFC 9177 window).
    IncomingQBlock1,
    /// Incoming Q-Block2: server → client response body (RFC 9177 window).
    IncomingQBlock2,
    /// Outgoing Block1: client → server request body.
    OutgoingBlock1,
    /// Outgoing Block2: server → client response body.
    OutgoingBlock2,
    /// Outgoing Q-Block1: client → server request body (RFC 9177 window).
    OutgoingQBlock1,
    /// Outgoing Q-Block2: server → client response body (RFC 9177 window).
    OutgoingQBlock2,
}

impl BlockRole {
    /// Incoming Block1 / Block2 / Q-Block1 / Q-Block2 (RX body pool).
    #[must_use]
    pub const fn is_incoming(self) -> bool {
        matches!(
            self,
            Self::IncomingBlock1
                | Self::IncomingBlock2
                | Self::IncomingQBlock1
                | Self::IncomingQBlock2
        )
    }

    /// Outgoing Block1 / Block2 / Q-Block1 / Q-Block2 (TX body pool).
    #[must_use]
    pub const fn is_outgoing(self) -> bool {
        matches!(
            self,
            Self::OutgoingBlock1
                | Self::OutgoingBlock2
                | Self::OutgoingQBlock1
                | Self::OutgoingQBlock2
        )
    }

    /// Incoming or outgoing Q-Block1 / Q-Block2.
    #[must_use]
    pub const fn is_q_block(self) -> bool {
        matches!(
            self,
            Self::IncomingQBlock1
                | Self::IncomingQBlock2
                | Self::OutgoingQBlock1
                | Self::OutgoingQBlock2
        )
    }
}

/// Result of writing one incoming Block1 / Block2 range into a body slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockProgress {
    id: SlotId,
    filled: usize,
    complete: bool,
}

impl BlockProgress {
    pub(crate) const fn new(id: SlotId, filled: usize, complete: bool) -> Self {
        Self {
            id,
            filled,
            complete,
        }
    }

    /// Body slot that holds this transfer.
    #[must_use]
    pub const fn id(self) -> SlotId {
        self.id
    }

    /// Bytes assembled so far (complete-body length when [`Self::complete`]).
    #[must_use]
    pub const fn filled(self) -> usize {
        self.filled
    }

    /// Whether M=0 was accepted and the length is consistent.
    #[must_use]
    pub const fn complete(self) -> bool {
        self.complete
    }
}

/// One issued outgoing Block / Q-Block range. Bytes live in the body slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutgoingBlock {
    id: SlotId,
    block: BlockValue,
    offset: usize,
    len: usize,
    complete: bool,
}

impl OutgoingBlock {
    pub(crate) const fn new(
        id: SlotId,
        block: BlockValue,
        offset: usize,
        len: usize,
        complete: bool,
    ) -> Self {
        Self {
            id,
            block,
            offset,
            len,
            complete,
        }
    }

    /// Body slot that holds the complete body.
    #[must_use]
    pub const fn id(self) -> SlotId {
        self.id
    }

    /// NUM / M / SZX for this issued block.
    #[must_use]
    pub const fn block(self) -> BlockValue {
        self.block
    }

    /// Byte offset of this block in the complete body.
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Payload length of this block.
    #[must_use]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Whether this issued block has no payload bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Whether this was the last block (M=0).
    #[must_use]
    pub const fn complete(self) -> bool {
        self.complete
    }
}

/// One incoming Q-Block missing-block recover opportunity.
///
/// Gaps are unset bits in the current `MAX_PAYLOADS` window that are already
/// known missing: below the highest received NUM in that window, or at/before
/// the M=0 NUM. An admitted NON Q1 request also uses exact Size1 to identify
/// missing suffixes or empty next sets. [`hole_mask`](Self::hole_mask) bit `i` is window-relative
/// (`window_base + i`). The core does not send and does not invent 4.08 /
/// 2.31 / RST. [`Engine::progress`](super::Engine::progress) surfaces this
/// only when [`QBlockReceiveWait`] is due (caller `now_ms`). Incoming Q-Block2
/// recover uses repeatable Q-Block2 options (RFC 9177 §4.4); incoming
/// Q-Block1 4.08 encoding stays with the caller (App uses missing-blocks).
///
/// See `knowledge/rfcs/rfc9177.txt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QBlockRecover<T: OwnedToken = Token> {
    id: SlotId,
    key: BlockKey<T>,
    role: BlockRole,
    missing_num: u32,
    hole_mask: u16,
    window_base: u32,
    szx: u8,
}

impl<T: OwnedToken> QBlockRecover<T> {
    pub(crate) const fn new(
        id: SlotId,
        key: BlockKey<T>,
        role: BlockRole,
        missing_num: u32,
        hole_mask: u16,
        window_base: u32,
        szx: u8,
    ) -> Self {
        Self {
            id,
            key,
            role,
            missing_num,
            hole_mask,
            window_base,
            szx,
        }
    }

    /// Incoming body slot that holds this transfer.
    #[must_use]
    pub const fn id(self) -> SlotId {
        self.id
    }

    /// Token + endpoint identity of the transfer.
    #[must_use]
    pub const fn key(self) -> BlockKey<T> {
        self.key
    }

    /// Incoming Q-Block1 or Q-Block2 role.
    #[must_use]
    pub const fn role(self) -> BlockRole {
        self.role
    }

    /// First known missing NUM (ascending).
    #[must_use]
    pub const fn missing_num(self) -> u32 {
        self.missing_num
    }

    /// Known holes in the current window (`bit i` is `window_base + i`).
    #[must_use]
    pub const fn hole_mask(self) -> u16 {
        self.hole_mask
    }

    /// First NUM of the current Q-Block window.
    #[must_use]
    pub const fn window_base(self) -> u32 {
        self.window_base
    }

    /// SZX locked for this transfer (used when encoding recover options).
    #[must_use]
    pub const fn szx(self) -> u8 {
        self.szx
    }

    /// How many known missing NUMs are in [`Self::hole_mask`].
    #[must_use]
    pub const fn missing_count(self) -> u8 {
        self.hole_mask.count_ones() as u8
    }

    /// Whether `num` is a known hole in this window.
    #[must_use]
    pub const fn contains(self, num: u32) -> bool {
        if num < self.window_base {
            return false;
        }
        let idx = num - self.window_base;
        if idx >= BlockTransfer::MAX_PAYLOADS as u32 {
            return false;
        }
        self.hole_mask & (1u16 << idx) != 0
    }

    /// Copy known missing NUMs (ascending) into `out`. Returns how many written.
    pub fn copy_missing_nums(self, out: &mut [u32]) -> usize {
        let mut n = 0usize;
        let mut i = 0u32;
        while i < u32::from(BlockTransfer::MAX_PAYLOADS) && n < out.len() {
            if self.hole_mask & (1u16 << i) != 0 {
                out[n] = self.window_base + i;
                n += 1;
            }
            i += 1;
        }
        n
    }
}

/// Incoming Q-Block `NON_RECEIVE_TIMEOUT` wait (RFC 9177 §7.2).
///
/// The caller owns the clock. [`Self::new`] arms from `now_ms` +
/// [`QBlockTransmission::NON_RECEIVE_TIMEOUT_MS`]. [`Engine::progress`](super::Engine::progress)
/// fires [`QBlockRecover`] when [`Self::is_due`]; each fire doubles the wait
/// (same posture as [`super::PendingRto`]). After
/// [`QBlockTransmission::NON_MAX_RETRANSMIT`] recovers without a filling
/// receive, progress releases the partial body. See
/// `knowledge/rfcs/rfc9177.txt` §7.2.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct QBlockReceiveWait {
    attempts: u8,
    next_timeout_ms: u64,
    timeout_ms: u32,
}

impl QBlockReceiveWait {
    // Only receive waits use the bounded exponential backoff. This also
    // lets a report retain both absolute deadlines in the existing slot.
    const fn backoff_ms(attempts: u8) -> u32 {
        const { assert!(QBlockTransmission::NON_MAX_RETRANSMIT < 32) };
        QBlockTransmission::NON_RECEIVE_TIMEOUT_MS.saturating_mul(1 << attempts)
    }

    /// Initial wait: recover counter 0, due at `now_ms + NON_RECEIVE_TIMEOUT`.
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        let timeout_ms = QBlockTransmission::NON_RECEIVE_TIMEOUT_MS;
        Self {
            attempts: 0,
            timeout_ms,
            next_timeout_ms: now_ms.saturating_add(timeout_ms as u64),
        }
    }

    /// Recover requests already sent for this wait (0 after arm / last receive).
    #[must_use]
    pub const fn attempts(self) -> u8 {
        self.attempts
    }

    /// Absolute millisecond time when this wait fires (`now_ms` domain).
    #[must_use]
    pub const fn next_timeout_ms(self) -> u64 {
        self.next_timeout_ms
    }

    /// Current wait duration in milliseconds.
    #[must_use]
    pub const fn timeout_ms(self) -> u32 {
        self.timeout_ms
    }

    /// Whether `now_ms` is at or past [`Self::next_timeout_ms`].
    #[must_use]
    pub const fn is_due(self, now_ms: u64) -> bool {
        now_ms >= self.next_timeout_ms
    }

    /// After a due recover: doubled wait and incremented counter, or `None`
    /// when [`QBlockTransmission::NON_MAX_RETRANSMIT`] is already reached.
    ///
    /// Next due is `now_ms` plus the doubled timeout (late polls shift the
    /// schedule; the core does not burst catch-up).
    #[must_use]
    pub const fn next_attempt(self, now_ms: u64) -> Option<Self> {
        if self.attempts >= QBlockTransmission::NON_MAX_RETRANSMIT {
            return None;
        }
        let timeout_ms = Self::backoff_ms(self.attempts + 1);
        Some(Self {
            attempts: self.attempts.saturating_add(1),
            timeout_ms,
            next_timeout_ms: now_ms.saturating_add(timeout_ms as u64),
        })
    }
}

/// Current Q-Block `MAX_PAYLOADS_SET` (RFC 9177 §2 / §7.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QWindow {
    base: u32,
    mask: u16,
    tail: QTail,
    control: QControl,
}

// Only incoming windows need final-block metadata. A retained outgoing
// snapshot uses the same space for the size of its pending repair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QTail {
    Open,
    Received { num: u32, len: u16 },
    Sending { repair_len: u16, interval_ms: u32 },
}

// Receive feedback, upload pacing and response retention are mutually
// exclusive. Static backing stays independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QControl {
    None,
    Continue {
        trigger: u32,
        ack: u32,
    },
    Upload {
        interval_ms: u32,
        reports: [crate::message::MessageId; Q1_INLINE_REPORTS],
        used: u8,
    },
    Notification {
        mid: crate::message::MessageId,
        // Consecutive accepted NON Observe MIDs ending at mid. Non-Observe
        // repairs never enter this history. Earlier runs use spare key bytes.
        run: u16,
        saved: u8,
        // A NON notification keeps its Reset owner while waiting for
        // Continue. Zero leaves CON and single-set responses unscheduled.
        due: u64,
    },
    // One selection without a reusable App request key. A preloaded
    // Engine window belongs to its caller even after the last set.
    Selection {
        deadline: u64,
        exclusion: u32,
        header_len: u16,
        temporary: bool,
    },
    Deferred {
        due: u64,
        // The next stream range fits the three-octet Block option.
        // Zero means no stream. A repair can pause it without replacing it.
        next: [u8; 3],
        count: u8,
        szx: u8,
        owner_token: bool,
        upload_reply: bool,
    },
    Plain {
        deadline: u64,
        // Zero means no automatic next set. Reuse padding by storing
        // the distance back from this body's fixed inactivity deadline.
        pace_before_expiry: u32,
        header_len: u16,
        temporary: bool,
    },
    // The full request could not be retained. A different check value
    // rules out this owner, but equality cannot identify a representation.
    Unkeyed {
        deadline: u64,
        exclusion: u32,
    },
}

// Leave space for one report and all retries even with full upload controls.
const Q1_INLINE_REPORTS: usize = 1 + QBlockTransmission::NON_MAX_RETRANSMIT as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NotificationSnapshot {
    code: crate::message::Code,
    format: Option<crate::message::ContentFormat>,
    max_age: Option<u32>,
}

// An upload has no receive timer. Reuse that space to hold all nine
// remaining NUMs of a ten-block repair report without reducing MID history.
// Each NUM uses 16 low bits and one upper nibble. The last spare nibble
// holds the count. If later reports fill an entire set, store just its
// first NUM and the count instead of storing each consecutive NUM.
const Q1_DEFERRED: usize = BlockTransfer::MAX_PAYLOADS as usize - 1;
const _: () = assert!(Q1_DEFERRED == 9);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Q1Repairs {
    low: [[u8; 2]; Q1_DEFERRED],
    high: [u8; 5],
}

impl Q1Repairs {
    fn pack(nums: &[u32]) -> Result<Self, BlockTransferError> {
        let len = nums.len();
        let nums = if len <= Q1_DEFERRED {
            nums
        } else if len == usize::from(BlockTransfer::MAX_PAYLOADS) && first_repair_set(nums) == len {
            // Input is sorted and unique. A full set has no gaps.
            &nums[..1]
        } else {
            return Err(BlockTransferError::Overflow);
        };
        let mut out = Self {
            low: [[0; 2]; Q1_DEFERRED],
            high: [0; 5],
        };
        for (i, &num) in nums.iter().enumerate() {
            if num > 0xfffff {
                return Err(BlockTransferError::Overflow);
            }
            let [lo, mid, hi, _] = num.to_le_bytes();
            out.low[i] = [lo, mid];
            out.high[i / 2] |= hi << (4 * (i % 2));
        }
        out.high[4] |= (len as u8) << 4;
        Ok(out)
    }

    fn unpack(self, nums: &mut [u32; BlockTransfer::MAX_PAYLOADS as usize]) -> usize {
        let len = usize::from(self.high[4] >> 4);
        let stored = if len > Q1_DEFERRED { 1 } else { len };
        for (i, num) in nums[..stored].iter_mut().enumerate() {
            let hi = (self.high[i / 2] >> (4 * (i % 2))) & 0xf;
            let [lo, mid] = self.low[i];
            *num = u32::from_le_bytes([lo, mid, hi, 0]);
        }
        if len > Q1_DEFERRED {
            for i in 1..len {
                nums[i] = nums[0] + i as u32;
            }
        }
        len
    }
}

fn first_repair_set(nums: &[u32]) -> usize {
    let width = u32::from(BlockTransfer::MAX_PAYLOADS);
    nums.iter()
        .take_while(|&&num| num / width == nums[0] / width)
        .count()
}

// Ordinary outgoing response bodies do not use a receive/retention timer.
// Keep their immutable backing in that same role-exclusive owner.
// Incoming Q2 keeps its first response mode in this discriminant, including
// between waits, so mode tracking needs no additional per-body field.
#[derive(Clone, Copy, Eq, PartialEq)]
enum BodyRetention {
    None,
    Q1Repairs(Q1Repairs),
    Wait(QBlockReceiveWait),
    Notification {
        deadline: u64,
        reset_until: u64,
        sequence: u32,
        confirmable: bool,
        recovery: bool,
    },
    Q1Report {
        next_timeout_ms: u64,
        expires_ms: u64,
        mid: crate::message::MessageId,
        attempts: u8,
    },
    Q2Non,
    Q2NonWait(QBlockReceiveWait),
    Q2Con,
    Q2ConWait(QBlockReceiveWait),
    Static(&'static [u8]),
}

impl BodyRetention {
    const fn wait(self) -> Option<QBlockReceiveWait> {
        match self {
            Self::Wait(wait) | Self::Q2NonWait(wait) | Self::Q2ConWait(wait) => Some(wait),
            Self::Q1Report {
                next_timeout_ms,
                attempts,
                ..
            } => Some(QBlockReceiveWait {
                next_timeout_ms,
                attempts,
                timeout_ms: QBlockReceiveWait::backoff_ms(attempts),
            }),
            Self::None
            | Self::Notification { .. }
            | Self::Q1Repairs(_)
            | Self::Q2Non
            | Self::Q2Con
            | Self::Static(_) => None,
        }
    }

    fn with_wait(self, wait: Option<QBlockReceiveWait>) -> Self {
        match self {
            Self::Q2Non | Self::Q2NonWait(_) => wait.map_or(Self::Q2Non, Self::Q2NonWait),
            Self::Q2Con | Self::Q2ConWait(_) => wait.map_or(Self::Q2Con, Self::Q2ConWait),
            _ => wait.map_or(Self::None, Self::Wait),
        }
    }
}

impl core::fmt::Debug for BodyRetention {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Q1Repairs(queue) => queue.fmt(f),
            Self::Wait(wait) => wait.fmt(f),
            Self::Notification {
                deadline,
                reset_until,
                sequence,
                ..
            } => f
                .debug_struct("Notification")
                .field("deadline", deadline)
                .field("reset_until", reset_until)
                .field("sequence", sequence)
                .finish(),
            Self::Q1Report {
                mid, expires_ms, ..
            } => f
                .debug_struct("Q1Report")
                .field("wait", &self.wait())
                .field("mid", mid)
                .field("expires_ms", expires_ms)
                .finish(),
            Self::Q2Non => f.write_str("Q2Non"),
            Self::Q2Con => f.write_str("Q2Con"),
            Self::Q2NonWait(wait) => f.debug_tuple("Q2NonWait").field(wait).finish(),
            Self::Q2ConWait(wait) => f.debug_tuple("Q2ConWait").field(wait).finish(),
            Self::Static(bytes) => f
                .debug_struct("StaticBody")
                .field("len", &bytes.len())
                .finish(),
        }
    }
}

/// Exact bounded request matchability context, not a hash. Token/MID and block
/// control options may change, but method and cache-key options may not.
/// Block1/Q-Block1 retain the NUM0-only If-None-Match separately from the
/// options repeated on later blocks; the receive path checks that transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RequestBinding {
    bytes: [u8; BlockTransfer::REQUEST_IDENTITY_BYTES],
    len: u16,
    // None: NUM0 unseen; Some(false/true): its validated immutable condition.
    if_none_match: Option<bool>,
    // Admission mode is immutable; later CON/NON retries do not switch timers.
    non_confirmable: bool,
}
impl RequestBinding {
    fn empty_upload() -> Self {
        Self {
            bytes: [0; BlockTransfer::REQUEST_IDENTITY_BYTES],
            len: 0,
            if_none_match: None,
            non_confirmable: false,
        }
    }

    pub(crate) fn from_message(
        message: &crate::message::ParsedMessage<'_, impl OwnedToken>,
        num: u32,
    ) -> Result<Self, BlockTransferError> {
        use crate::message::{OptionNumber as N, OptionValueFormat};
        let mut binding = Self {
            bytes: [0; BlockTransfer::REQUEST_IDENTITY_BYTES],
            len: 1,
            if_none_match: None,
            non_confirmable: message.ty() == crate::message::Type::NonConfirmable,
        };
        binding.bytes[0] = message.code().as_raw();
        let mut saw_if_none_match = false;
        for option in message.options() {
            let number = option.number();
            if number == N::IF_NONE_MATCH {
                if num != 0 || saw_if_none_match || !option.value().is_empty() {
                    return Err(BlockTransferError::IdentityMismatch);
                }
                saw_if_none_match = true;
                continue;
            }
            if number.is_no_cache_key()
                || matches!(number, N::BLOCK1 | N::BLOCK2 | N::Q_BLOCK1 | N::Q_BLOCK2)
            {
                continue;
            }
            let mut value = option.value();
            if number == N::REQUEST_TAG && value.len() > 8 {
                return Err(BlockTransferError::IdentityMismatch);
            }
            if option.value_format() == Some(OptionValueFormat::Uint) {
                // RFC 7252 uint encodings with leading zeros have equal values.
                while value.first() == Some(&0) {
                    value = &value[1..];
                }
            }
            let start = usize::from(binding.len);
            let end = start
                .checked_add(4)
                .and_then(|n| n.checked_add(value.len()))
                .ok_or(BlockTransferError::Overflow)?;
            if end > binding.bytes.len() {
                return Err(BlockTransferError::Overflow);
            }
            binding.bytes[start..start + 2].copy_from_slice(&number.get().to_be_bytes());
            binding.bytes[start + 2..start + 4]
                .copy_from_slice(&(value.len() as u16).to_be_bytes());
            binding.bytes[start + 4..end].copy_from_slice(value);
            binding.len = end as u16;
        }
        binding.if_none_match = (num == 0).then_some(saw_if_none_match);
        Ok(binding)
    }
    pub(crate) fn same_options(&self, other: &Self) -> bool {
        let n = usize::from(self.len);
        self.len == other.len && self.bytes[..n] == other.bytes[..n]
    }
    // Only needed on a first-tag collision with different option bytes.
    // Preserve occurrence boundaries, order and empty values (RFC 9175 §3.3).
    pub(crate) fn request_tags(&self) -> impl Iterator<Item = &[u8]> {
        let mut options = &self.bytes[1..usize::from(self.len)];
        core::iter::from_fn(move || {
            while let Some((&[hi, lo, a, b], rest)) = options.split_first_chunk::<4>() {
                let number = u16::from_be_bytes([hi, lo]);
                let (value, tail) =
                    rest.split_at_checked(usize::from(u16::from_be_bytes([a, b])))?;
                options = tail;
                if number == crate::message::OptionNumber::REQUEST_TAG.get() {
                    return Some(value);
                }
            }
            None
        })
    }
    pub(crate) const fn if_none_match(&self) -> bool {
        matches!(self.if_none_match, Some(true))
    }
    /// Both packets may bind NUM0, even when Q delivers it last.
    pub(crate) fn check_condition(&self, candidate: &Self) -> Result<(), BlockTransferError> {
        if matches!((self.if_none_match, candidate.if_none_match), (Some(a), Some(b)) if a != b) {
            return Err(BlockTransferError::IdentityMismatch);
        }
        Ok(())
    }

    /// The candidate already contains the same operation bytes. Retain it
    /// only when NUM0 supplies a previously unknown condition, preserving
    /// the transport mode from the packet that admitted the transfer.
    pub(crate) fn supplies_condition(&mut self, stored: &Self) -> bool {
        self.non_confirmable = stored.non_confirmable;
        self.if_none_match.is_some() && stored.if_none_match.is_none()
    }
}

/// Block transfer sidecar stored next to one body-slot buffer.
///
/// Classic Block is in-order: the next NUM must be [`Self::next_num`]. Incoming
/// Q-Block tracks a [`BlockTransfer::MAX_PAYLOADS`]-wide bitmap on the current window
/// and allows out-of-order NUMs inside that window. Outgoing Q-Block issues
/// unsent NUMs in that same window (increasing NUM; RFC 9177 §4.3) and
/// advances on a peer window ACK. BERT (SZX 7) is classic Block with
/// multi-block payloads. See `knowledge/rfcs/rfc7959.txt`,
/// `knowledge/rfcs/rfc9177.txt`, and `knowledge/rfcs/rfc8323.txt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockTransfer<T: OwnedToken = Token> {
    key: BlockKey<T>,
    role: BlockRole,
    num: u32,
    szx: u8,
    more: bool,
    next_num: u32,
    filled: usize,
    complete: bool,
    expected_len: Option<u32>,
    q: Option<QWindow>,
    q_receive: BodyRetention,
    pub(crate) request_binding: Option<RequestBinding>,
    // Highest authenticated request PIV and its Token for timed Q-Block1 reports.
    #[cfg(feature = "oscore")]
    pub(crate) oscore_request: Option<(T, crate::oscore::RequestRef)>,
    notification: Option<NotificationSnapshot>,
}

impl BlockTransfer {
    /// RFC 9177 §7.2 default `MAX_PAYLOADS`; this crate's Q-Block window size.
    pub const MAX_PAYLOADS: u8 = 10;

    /// Maximum retained method/cache-key bytes for datagram request assembly.
    /// Each option uses four framing bytes plus its value. Larger identities
    /// are refused before body mutation. Direct range APIs leave matching to
    /// their caller; RX-datagram APIs retain this context in the body sidecar.
    pub const REQUEST_IDENTITY_BYTES: usize = 512;
}

/// Only the fields an outgoing issue may change; retained request bytes stay
/// in the body slot when a combined issue/encode operation needs rollback.
#[derive(Clone, Copy)]
pub(crate) struct IssueCheckpoint {
    num: u32,
    next_num: u32,
    more: bool,
    complete: bool,
    q_mask: Option<u16>,
}

const _: () = assert!(core::mem::size_of::<IssueCheckpoint>() <= 16);

impl<T: OwnedToken> BlockTransfer<T> {
    pub(crate) fn retain_static_body(&mut self, body: &'static [u8]) {
        debug_assert!(matches!(
            self.role,
            BlockRole::OutgoingBlock2 | BlockRole::OutgoingQBlock2
        ));
        debug_assert!(matches!(self.q_receive, BodyRetention::None));
        self.q_receive = BodyRetention::Static(body);
    }

    pub(crate) const fn static_body(&self) -> Option<&'static [u8]> {
        match self.q_receive {
            BodyRetention::Static(body) => Some(body),
            _ => None,
        }
    }

    // Body backing belongs to the pool, not a copied protocol sidecar. Removing
    // it from snapshots prevents stale set_transfer calls from reviving it.
    pub(crate) fn without_static_body(mut self) -> Self {
        self.clear_static_body();
        self
    }

    pub(crate) fn clear_static_body(&mut self) {
        if matches!(self.q_receive, BodyRetention::Static(_)) {
            self.q_receive = BodyRetention::None;
        }
    }

    /// Outgoing uploads reuse the incoming request-binding area for the control
    /// options that must survive fragmentation. `role` distinguishes the layouts.
    pub(crate) fn retain_upload_controls(
        &mut self,
        options: &[crate::message::Opt<'_>],
    ) -> Result<(), BlockTransferError> {
        use crate::message::{Code, Message, MessageId, OptionNumber as N, OptionsBuilder, Type};
        if !matches!(
            self.role,
            BlockRole::OutgoingBlock1 | BlockRole::OutgoingQBlock1
        ) {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let mut selected = OptionsBuilder::<{ BlockTransfer::MAX_PAYLOADS as usize + 2 }>::new();
        for option in options.iter().filter(|o| {
            !o.number().is_known() || matches!(o.number(), N::OBSERVE | N::BLOCK2 | N::Q_BLOCK2)
        }) {
            selected
                .push(*option)
                .map_err(|_| BlockTransferError::Overflow)?;
        }
        if selected.as_slice().is_empty() {
            return Ok(());
        }
        let mut binding = RequestBinding::empty_upload();
        let message = Message::new(Type::Confirmable, Code::FETCH, MessageId::new(0))
            .with_options(selected.as_slice());
        binding.len = crate::message::encode(&message, &mut binding.bytes)? as u16;
        self.request_binding = Some(binding);
        Ok(())
    }

    pub(crate) fn upload_controls(&self) -> Option<crate::message::ParsedMessage<'_>> {
        if !matches!(
            self.role,
            BlockRole::OutgoingBlock1 | BlockRole::OutgoingQBlock1
        ) {
            return None;
        }
        let binding = self.request_binding.as_ref()?;
        if binding.len == 0 {
            return None;
        }
        crate::message::decode(&binding.bytes[..usize::from(binding.len)]).ok()
    }

    pub(crate) fn if_none_match(&self) -> bool {
        matches!(
            self.role,
            BlockRole::IncomingBlock1 | BlockRole::IncomingQBlock1
        ) && self
            .request_binding
            .as_ref()
            .is_some_and(RequestBinding::if_none_match)
    }
    pub(crate) fn issue_checkpoint(&self) -> IssueCheckpoint {
        IssueCheckpoint {
            num: self.num,
            next_num: self.next_num,
            more: self.more,
            complete: self.complete,
            q_mask: self.q.map(|q| q.mask),
        }
    }

    pub(crate) fn restore_issue(&mut self, checkpoint: IssueCheckpoint) {
        self.num = checkpoint.num;
        self.next_num = checkpoint.next_num;
        self.more = checkpoint.more;
        self.complete = checkpoint.complete;
        if let (Some(q), Some(mask)) = (self.q.as_mut(), checkpoint.q_mask) {
            q.mask = mask;
        }
    }

    /// Incoming sidecar after the first accepted block.
    ///
    /// `role` must be [`BlockRole::IncomingBlock1`] or
    /// [`BlockRole::IncomingBlock2`]. Classic Block starts at NUM 0.
    pub fn incoming(
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        if !role.is_incoming() || role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if block.num() != 0 {
            return Err(BlockTransferError::Gap);
        }
        let mut transfer = Self {
            key,
            role,
            num: 0,
            szx: block.szx(),
            more: block.more(),
            next_num: 0,
            filled: 0,
            complete: false,
            expected_len,
            q: None,
            q_receive: BodyRetention::None,
            request_binding: None,
            #[cfg(feature = "oscore")]
            oscore_request: None,
            notification: None,
        };
        transfer.accept_incoming(block, payload_len, capacity)?;
        Ok(transfer)
    }

    /// Incoming Block1 sidecar after the first accepted block.
    pub fn incoming_block1(
        key: BlockKey<T>,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        Self::incoming(
            key,
            BlockRole::IncomingBlock1,
            block,
            payload_len,
            capacity,
            expected_len,
        )
    }

    /// Incoming Block2 sidecar after the first accepted block.
    pub fn incoming_block2(
        key: BlockKey<T>,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        Self::incoming(
            key,
            BlockRole::IncomingBlock2,
            block,
            payload_len,
            capacity,
            expected_len,
        )
    }

    /// Incoming Q-Block sidecar after the first accepted block.
    ///
    /// `role` must be [`BlockRole::IncomingQBlock1`] or
    /// [`BlockRole::IncomingQBlock2`]. The first datagram may be any NUM in
    /// window 0 (`0..MAX_PAYLOADS`). See `knowledge/rfcs/rfc9177.txt`.
    pub fn incoming_q(
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        if !role.is_incoming() || !role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if block.is_bert() {
            return Err(BlockTransferError::Value(ValueError::IllegalSzx));
        }
        let mut transfer = Self {
            key,
            role,
            num: 0,
            szx: block.szx(),
            more: block.more(),
            next_num: 0,
            filled: 0,
            complete: false,
            expected_len,
            q: Some(QWindow {
                base: 0,
                mask: 0,
                tail: QTail::Open,
                control: QControl::None,
            }),
            q_receive: BodyRetention::None,
            request_binding: None,
            #[cfg(feature = "oscore")]
            oscore_request: None,
            notification: None,
        };
        transfer.accept_q_incoming(block, payload_len, capacity)?;
        Ok(transfer)
    }

    /// Incoming Q-Block1 sidecar after the first accepted block.
    pub fn incoming_q_block1(
        key: BlockKey<T>,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        Self::incoming_q(
            key,
            BlockRole::IncomingQBlock1,
            block,
            payload_len,
            capacity,
            expected_len,
        )
    }

    /// Incoming Q-Block2 sidecar after the first accepted block.
    pub fn incoming_q_block2(
        key: BlockKey<T>,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
        expected_len: Option<u32>,
    ) -> Result<Self, BlockTransferError> {
        Self::incoming_q(
            key,
            BlockRole::IncomingQBlock2,
            block,
            payload_len,
            capacity,
            expected_len,
        )
    }

    /// Outgoing sidecar for a complete body already in the slot.
    ///
    /// `role` must be [`BlockRole::OutgoingBlock1`] or
    /// [`BlockRole::OutgoingBlock2`].
    pub fn outgoing(
        key: BlockKey<T>,
        role: BlockRole,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        if !role.is_outgoing() || role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        Self::outgoing_common(key, role, body_len, szx, capacity, None)
    }

    /// Outgoing Q-Block sidecar for a complete body already in the slot.
    ///
    /// `role` must be [`BlockRole::OutgoingQBlock1`] or
    /// [`BlockRole::OutgoingQBlock2`]. Issues stay inside the current
    /// `MAX_PAYLOADS` window until [`Self::ack_q_window`]. See
    /// `knowledge/rfcs/rfc9177.txt`.
    pub fn outgoing_q(
        key: BlockKey<T>,
        role: BlockRole,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        if !role.is_outgoing() || !role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if szx == BlockValue::SZX_BERT {
            return Err(BlockTransferError::Value(ValueError::IllegalSzx));
        }
        Self::outgoing_common(
            key,
            role,
            body_len,
            szx,
            capacity,
            Some(QWindow {
                base: 0,
                mask: 0,
                tail: QTail::Sending {
                    repair_len: 0,
                    interval_ms: 0,
                },
                control: QControl::None,
            }),
        )
    }

    fn outgoing_common(
        key: BlockKey<T>,
        role: BlockRole,
        body_len: usize,
        szx: u8,
        capacity: usize,
        q: Option<QWindow>,
    ) -> Result<Self, BlockTransferError> {
        let _ = BlockValue::size_from_szx(szx)?;
        if body_len > capacity {
            return Err(BlockTransferError::Overflow);
        }
        if let Ok(len) = u32::try_from(body_len) {
            Ok(Self {
                key,
                role,
                num: 0,
                szx,
                more: false,
                next_num: 0,
                filled: body_len,
                complete: false,
                expected_len: Some(len),
                q,
                q_receive: BodyRetention::None,
                request_binding: None,
                #[cfg(feature = "oscore")]
                oscore_request: None,
                notification: None,
            })
        } else {
            Err(BlockTransferError::Overflow)
        }
    }

    /// Outgoing Block1 sidecar for a complete body already in the slot.
    pub fn outgoing_block1(
        key: BlockKey<T>,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        Self::outgoing(key, BlockRole::OutgoingBlock1, body_len, szx, capacity)
    }

    /// Outgoing Block2 sidecar for a complete body already in the slot.
    pub fn outgoing_block2(
        key: BlockKey<T>,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        Self::outgoing(key, BlockRole::OutgoingBlock2, body_len, szx, capacity)
    }

    /// Outgoing Q-Block1 sidecar for a complete body already in the slot.
    pub fn outgoing_q_block1(
        key: BlockKey<T>,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        Self::outgoing_q(key, BlockRole::OutgoingQBlock1, body_len, szx, capacity)
    }

    /// Outgoing Q-Block2 sidecar for a complete body already in the slot.
    pub fn outgoing_q_block2(
        key: BlockKey<T>,
        body_len: usize,
        szx: u8,
        capacity: usize,
    ) -> Result<Self, BlockTransferError> {
        Self::outgoing_q(key, BlockRole::OutgoingQBlock2, body_len, szx, capacity)
    }

    /// Lookup identity.
    #[must_use]
    pub const fn key(&self) -> BlockKey<T> {
        self.key
    }

    /// Token of the transfer.
    #[must_use]
    pub const fn token(&self) -> T {
        self.key.token()
    }

    /// Remote endpoint of the transfer.
    #[must_use]
    pub const fn endpoint(&self) -> Endpoint {
        self.key.endpoint()
    }

    /// Request-Tag or ETag stored on this transfer.
    #[must_use]
    pub const fn identity(&self) -> BodyTag {
        self.key.identity()
    }

    /// Incoming or outgoing Block / Q-Block role.
    #[must_use]
    pub const fn role(&self) -> BlockRole {
        self.role
    }

    /// Whether this transfer is locked to BERT (SZX 7).
    #[must_use]
    pub const fn is_bert(&self) -> bool {
        self.szx == BlockValue::SZX_BERT
    }

    /// Whether this sidecar is a Q-Block window (incoming or outgoing).
    #[must_use]
    pub const fn is_q_block(&self) -> bool {
        self.role.is_q_block()
    }

    /// Last accepted (incoming) or last issued (outgoing) NUM.
    #[must_use]
    pub const fn num(&self) -> u32 {
        self.num
    }

    /// SZX locked for this transfer.
    #[must_use]
    pub const fn szx(&self) -> u8 {
        self.szx
    }

    /// M flag of the last accepted or issued block.
    #[must_use]
    pub const fn more(&self) -> bool {
        self.more
    }

    /// Next NUM classic Block will accept or issue.
    #[must_use]
    pub const fn next_num(&self) -> u32 {
        self.next_num
    }

    /// Bytes assembled (incoming) or complete-body length (outgoing).
    #[must_use]
    pub const fn filled(&self) -> usize {
        self.filled
    }

    /// Whether the transfer has accepted M=0 or issued the last outgoing block.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Initial Size1 / Size2 indication, or the outgoing body length.
    ///
    /// Classic Block (including BERT) treats this as an estimate; completion
    /// follows M=0 and actual bytes remain bounded by the body slot. Q-Block
    /// requires an exact body length.
    #[must_use]
    pub const fn expected_len(&self) -> Option<u32> {
        self.expected_len
    }

    /// First NUM of the current Q-Block window (`MAX_PAYLOADS_SET`).
    #[must_use]
    pub const fn window_base(&self) -> u32 {
        match self.q {
            Some(q) => q.base,
            None => 0,
        }
    }

    /// Bitmask of received NUMs in the current window (`bit i` is `base + i`).
    #[must_use]
    pub const fn window_mask(&self) -> u16 {
        match self.q {
            Some(q) => q.mask,
            None => 0,
        }
    }

    /// Acknowledged NUM when `num` is the block that completed the latest set.
    pub(crate) fn q_continue_for(&self, num: u32) -> Option<u32> {
        match self.q?.control {
            QControl::Continue { trigger, ack } if trigger == num => Some(ack),
            _ => None,
        }
    }

    // RFC 9177 §7.2 uses one NON_TIMEOUT_RANDOM for the entire upload.
    pub(crate) fn set_q1_pacing(&mut self, interval_ms: u32) {
        debug_assert_eq!(self.role, BlockRole::OutgoingQBlock1);
        self.q.as_mut().expect("outgoing Q window").control = QControl::Upload {
            interval_ms,
            reports: [crate::message::MessageId::new(0); Q1_INLINE_REPORTS],
            used: 0,
        };
    }

    pub(crate) fn q1_pacing_interval(&self) -> Option<u32> {
        let q = self.q.as_ref()?;
        if !self.has_q1_repairs()
            && (self.complete || q.mask != (1u16 << BlockTransfer::MAX_PAYLOADS) - 1)
        {
            return None;
        }
        match q.control {
            QControl::Upload { interval_ms, .. } => Some(interval_ms),
            _ => None,
        }
    }

    pub(crate) fn has_q1_repairs(&self) -> bool {
        matches!(self.q_receive, BodyRetention::Q1Repairs(_))
    }

    // Only the first set can be sent immediately (RFC 9177 §7.2).
    // Merge fresh reports into a pending wait without postponing its expiry.
    // Return the immediate prefix length and total outstanding repair count.
    pub(crate) fn plan_q1_repairs(
        &mut self,
        nums: &[u32],
    ) -> Result<(usize, usize), BlockTransferError> {
        if let BodyRetention::Q1Repairs(queue) = self.q_receive {
            let mut pending = [0; BlockTransfer::MAX_PAYLOADS as usize];
            let mut len = queue.unpack(&mut pending);
            for &num in nums {
                if let Err(i) = pending[..len].binary_search(&num) {
                    if len == pending.len() {
                        return Err(BlockTransferError::Overflow);
                    }
                    pending.copy_within(i..len, i + 1);
                    pending[i] = num;
                    len += 1;
                }
            }
            self.q_receive = BodyRetention::Q1Repairs(Q1Repairs::pack(&pending[..len])?);
            return Ok((0, len));
        }
        let send = first_repair_set(nums);
        if send < nums.len() {
            self.q_receive = BodyRetention::Q1Repairs(Q1Repairs::pack(&nums[send..])?);
        }
        Ok((send, nums.len()))
    }

    pub(crate) fn take_q1_repairs(
        &mut self,
        nums: &mut [u32; BlockTransfer::MAX_PAYLOADS as usize],
    ) -> Result<usize, BlockTransferError> {
        let BodyRetention::Q1Repairs(queue) = self.q_receive else {
            return Err(BlockTransferError::IdentityMismatch);
        };
        let len = queue.unpack(nums);
        let send = first_repair_set(&nums[..len]);
        self.q_receive = if send < len {
            BodyRetention::Q1Repairs(Q1Repairs::pack(&nums[send..len])?)
        } else {
            BodyRetention::None
        };
        Ok(send)
    }

    // Keep exact MIDs for the life of this NON upload. Never evict a live
    // report or displace a CON replay entry to admit another repair.
    pub(crate) fn admit_q1_repair(
        &mut self,
        mid: crate::message::MessageId,
    ) -> Result<bool, BlockTransferError> {
        let Some(QWindow {
            control: QControl::Upload { reports, used, .. },
            ..
        }) = self.q.as_mut()
        else {
            return Err(BlockTransferError::IdentityMismatch);
        };
        let count = usize::from(*used);
        if reports[..count.min(reports.len())].contains(&mid) {
            return Ok(false);
        }
        if let Some(slot) = reports.get_mut(count) {
            *slot = mid;
            *used += 1;
            return Ok(true);
        }

        // The encoded controls form an immutable prefix. Additional MIDs
        // occupy the unused suffix and never enter the option decoder.
        let binding = self
            .request_binding
            .get_or_insert_with(RequestBinding::empty_upload);
        let (slots, _) = binding.bytes[usize::from(binding.len)..].as_chunks_mut::<2>();
        let (seen, free) = slots.split_at_mut(count - reports.len());
        let bytes = mid.get().to_be_bytes();
        if seen.contains(&bytes) {
            return Ok(false);
        }
        let slot = free.first_mut().ok_or(BlockTransferError::Overflow)?;
        *used = used.checked_add(1).ok_or(BlockTransferError::Overflow)?;
        *slot = bytes;
        Ok(true)
    }

    /// Retain code, Content-Format and Max-Age for a response snapshot.
    pub(crate) fn remember_notification(
        &mut self,
        code: crate::message::Code,
        format: Option<crate::message::ContentFormat>,
        max_age: Option<u32>,
    ) {
        self.notification = Some(NotificationSnapshot {
            code,
            format,
            max_age,
        });
    }

    /// Notification code, Content-Format and Max-Age, including absent options.
    pub(crate) const fn notification_metadata(
        self,
    ) -> Option<(
        crate::message::Code,
        Option<crate::message::ContentFormat>,
        Option<u32>,
    )> {
        match self.notification {
            Some(snapshot) => Some((snapshot.code, snapshot.format, snapshot.max_age)),
            None => None,
        }
    }

    /// Classic terminal bodies reuse the inactive Q receive timer for cleanup.
    pub(crate) fn expire_terminal_at(&mut self, deadline: u64) {
        if self.role == BlockRole::OutgoingBlock2
            && self.notification.is_some_and(|n| !n.code.is_success())
        {
            self.q_receive = BodyRetention::Wait(QBlockReceiveWait {
                attempts: 0,
                timeout_ms: 0,
                next_timeout_ms: deadline,
            });
        }
    }

    // A stalled ordinary NON response must also return its slot. Keep this
    // deadline distinct from a notification's sequence and retry state.
    pub(crate) fn remember_plain_q(
        &mut self,
        deadline: u64,
        header_len: u16,
        exclusion: Option<u32>,
        temporary: bool,
    ) {
        debug_assert_eq!(self.role, BlockRole::OutgoingQBlock2);
        debug_assert!(self.q_observe_sequence().is_none());
        self.q.as_mut().expect("outgoing Q window").control = match exclusion {
            Some(exclusion) => QControl::Unkeyed {
                deadline,
                exclusion,
            },
            None => QControl::Plain {
                deadline,
                pace_before_expiry: 0,
                header_len,
                temporary,
            },
        };
    }

    pub(crate) fn temporary_q2(&self) -> bool {
        matches!(
            self.q.as_ref().map(|q| &q.control),
            Some(
                QControl::Plain {
                    temporary: true,
                    ..
                } | QControl::Selection {
                    temporary: true,
                    ..
                }
            )
        )
    }

    pub(crate) fn begin_q2_selection(
        &mut self,
        header_len: u16,
        temporary: bool,
        deadline: u64,
        exclusion: u32,
    ) -> Option<()> {
        if self.role != BlockRole::OutgoingQBlock2
            || !matches!(self.q?.control, QControl::None)
            || self.notification.is_some()
            || self.request_binding.is_some()
            || self.q_observe_sequence().is_some()
        {
            return None;
        }
        #[cfg(feature = "oscore")]
        if self.oscore_request.is_some() {
            return None;
        }
        self.q.as_mut()?.control = QControl::Selection {
            deadline,
            exclusion,
            header_len,
            temporary,
        };
        Some(())
    }

    pub(crate) fn selecting_q2(&self) -> bool {
        self.q2_selection_exclusion().is_some()
    }

    pub(crate) fn q2_selection_exclusion(&self) -> Option<u32> {
        match self.q?.control {
            QControl::Selection { exclusion, .. } => Some(exclusion),
            _ => None,
        }
    }

    // Clear only the sidecar borrowed by an independent selection. Preserve
    // the original window, delivery bitmap, payload backing and owner.
    pub(crate) fn finish_q2_selection(&mut self) {
        if !self.selecting_q2() {
            return;
        }
        let q = self.q.as_mut().expect("outgoing Q selection");
        q.control = QControl::None;
        q.tail = QTail::Sending {
            repair_len: 0,
            interval_ms: 0,
        };
        self.request_binding = None;
        self.notification = None;
        #[cfg(feature = "oscore")]
        {
            self.oscore_request = None;
        }
    }

    pub(crate) fn release_after_q2_repair(&mut self) {
        if let Some(QWindow {
            control: QControl::Plain { temporary, .. },
            ..
        }) = &mut self.q
        {
            *temporary = true;
        }
    }

    pub(crate) fn plain_q_exclusion(&self) -> Option<u32> {
        match self.q?.control {
            QControl::Unkeyed { exclusion, .. } => Some(exclusion),
            _ => None,
        }
    }

    pub(crate) fn plain_q_header_len(&self) -> u16 {
        match self.q {
            Some(QWindow {
                control: QControl::Plain { header_len, .. } | QControl::Selection { header_len, .. },
                ..
            }) => header_len,
            _ => 0,
        }
    }

    pub(crate) fn plain_q_snapshot(&self) -> bool {
        // Borrowed pool entries expose static backing while copied transfer
        // metadata omits it. Both views identify the same retained response.
        matches!(
            self.q,
            Some(QWindow {
                control: QControl::Plain { .. } | QControl::Unkeyed { .. },
                ..
            })
        ) && matches!(
            self.q_receive,
            BodyRetention::None | BodyRetention::Static(_)
        )
    }

    pub(crate) const fn terminal_deadline(&self) -> Option<u64> {
        if let BodyRetention::Notification { deadline, .. } = self.q_receive {
            return Some(deadline);
        }
        if let Some(QWindow {
            control:
                QControl::Plain { deadline: due, .. }
                | QControl::Unkeyed { deadline: due, .. }
                | QControl::Selection { deadline: due, .. },
            ..
        }) = self.q
        {
            return Some(due);
        }
        if matches!(
            self.role,
            BlockRole::OutgoingBlock2 | BlockRole::OutgoingQBlock2
        ) {
            match self.q_receive.wait() {
                Some(wait) => Some(wait.next_timeout_ms),
                None => None,
            }
        } else {
            None
        }
    }

    // A deferred representation can live longer than the Message ID reuse
    // interval. Retrying completion must not renew old Reset identifiers.
    pub(crate) fn remember_q_observe(&mut self, sequence: u32, deadline: u64) {
        debug_assert_eq!(self.role, BlockRole::OutgoingQBlock2);
        let reset_until = match self.q_receive {
            BodyRetention::Notification { reset_until, .. } => reset_until,
            _ => 0,
        };
        self.q_receive = BodyRetention::Notification {
            deadline,
            reset_until,
            sequence,
            confirmable: false,
            recovery: false,
        };
    }

    pub(crate) const fn q_observe_sequence(&self) -> Option<u32> {
        match self.q_receive {
            BodyRetention::Notification { sequence, .. } => Some(sequence),
            _ => None,
        }
    }

    pub(crate) fn negotiate_q_observe_szx(&mut self, szx: u8) -> Result<(), BlockTransferError> {
        if self.q_observe_sequence().is_none()
            || szx > self.szx
            || self.next_num != 0
            || self.q.is_none_or(|window| window.mask != 0)
        {
            return Err(BlockTransferError::SzxMismatch);
        }
        self.szx = szx;
        Ok(())
    }

    pub(crate) fn set_q_observe_confirmable(&mut self) {
        debug_assert!(self.q_observe_sequence().is_some());
        if let BodyRetention::Notification { confirmable, .. } = &mut self.q_receive {
            *confirmable = true;
        }
    }

    pub(crate) fn q_observe_confirmable(&self) -> bool {
        matches!(
            self.q_receive,
            BodyRetention::Notification {
                confirmable: true,
                ..
            }
        )
    }

    pub(crate) fn q_observe_recovery(&self) -> bool {
        matches!(
            self.q_receive,
            BodyRetention::Notification { recovery: true, .. }
        )
    }

    // After the original CON stream completes, its existing window bitmap can
    // retain one recovery set. Bits outside the requested selection are marked
    // issued; no second cursor or payload storage is allocated.
    pub(crate) fn select_q_observe_recovery(
        &mut self,
        mut selected: impl Iterator<Item = BlockValue>,
    ) -> Result<(), BlockTransferError> {
        if !self.q_observe_confirmable() || !self.complete || self.q_observe_pending_mid().is_some()
        {
            return Err(BlockTransferError::OutsideWindow);
        }
        let first = selected.next().ok_or(BlockTransferError::Gap)?;
        let width = u32::from(BlockTransfer::MAX_PAYLOADS);
        let base = first.num() / width * width;
        let mut mask = (1u16 << BlockTransfer::MAX_PAYLOADS) - 1;
        for value in core::iter::once(first).chain(selected) {
            if value.num() < base || value.num() >= base + width {
                return Err(BlockTransferError::OutsideWindow);
            }
            let count = if value.more() {
                width - value.num() % width
            } else {
                1
            };
            for num in value.num()..value.num() + count {
                let (block, _, _) = self.outgoing_range(num)?;
                mask &= !(1u16 << (num - base));
                if !block.more() {
                    break;
                }
            }
        }
        let window = self
            .q
            .as_mut()
            .ok_or(BlockTransferError::IdentityMismatch)?;
        window.base = base;
        window.mask = mask;
        self.complete = false;
        if let BodyRetention::Notification { recovery, .. } = &mut self.q_receive {
            *recovery = true;
        }
        Ok(())
    }

    // Outgoing Q bodies do not use the incoming Continue-response cache.
    pub(crate) fn q_observe_pending_mid(&self) -> Option<crate::message::MessageId> {
        self.q_observe_confirmable().then_some(())?;
        match self.q?.control {
            QControl::Notification { mid, .. } => Some(mid),
            _ => None,
        }
    }

    pub(crate) fn q_observe_last_mid(&self) -> Option<crate::message::MessageId> {
        self.q_observe_sequence()?;
        if self.q_observe_recovery() {
            return None;
        }
        match self.q?.control {
            QControl::Notification { mid, .. } => Some(mid),
            _ => None,
        }
    }

    pub(crate) fn stop_q_observe_recovery(&mut self) {
        debug_assert!(self.q_observe_recovery());
        self.set_q_observe_pending_mid(None);
        self.complete = true;
        if let BodyRetention::Notification { recovery, .. } = &mut self.q_receive {
            *recovery = false;
        }
    }

    pub(crate) fn set_q_observe_pending_mid(&mut self, mid: Option<crate::message::MessageId>) {
        debug_assert!(self.q_observe_confirmable());
        if let Some(window) = self.q.as_mut() {
            window.control = mid.map_or(QControl::None, |mid| QControl::Notification {
                mid,
                run: 0,
                saved: 0,
                due: 0,
            });
        }
    }

    pub(crate) fn record_q_observe_non(&mut self, mid: crate::message::MessageId, now_ms: u64) {
        let due = self.q2_window_due().unwrap_or(0);
        let (Some(window), BodyRetention::Notification { reset_until, .. }) =
            (self.q.as_mut(), &mut self.q_receive)
        else {
            return;
        };
        let mut run = 1u16;
        let mut saved = 0;
        if let QControl::Notification {
            mid: last,
            run: count,
            saved: prior,
            ..
        } = window.control
            && now_ms < *reset_until
        {
            saved = prior;
            if mid == last.wrapping_add(1) {
                run = count.saturating_add(1);
            } else if count != 0
                && let Some(key) = self.request_binding.as_mut()
                && let QTail::Sending { repair_len, .. } = window.tail
            {
                // Grow from the end. Never crowd out a selection or repair.
                let start = usize::from(key.len) + usize::from(repair_len);
                if let Some(slot) = key
                    .bytes
                    .get_mut(start..)
                    .and_then(|space| space.rchunks_exact_mut(4).nth(usize::from(saved)))
                {
                    slot[..2].copy_from_slice(&last.get().to_be_bytes());
                    slot[2..].copy_from_slice(&count.to_be_bytes());
                    saved += 1;
                }
            }
        }
        if now_ms >= *reset_until {
            *reset_until =
                now_ms.saturating_add(u64::from(crate::message::Transmission::NON_LIFETIME_MS));
        }
        window.control = QControl::Notification {
            mid,
            run,
            saved,
            due,
        };
    }

    // An interrupted deferred send can have committed packets before an
    // interest acquires its hold. Include the latest committed Observe MID.
    pub(crate) fn matching_q_observe_mid(
        &self,
        rejected: crate::message::MessageId,
        now_ms: u64,
    ) -> Option<crate::message::MessageId> {
        let QControl::Notification {
            mid, run, saved, ..
        } = self.q?.control
        else {
            return None;
        };
        let BodyRetention::Notification {
            deadline,
            reset_until,
            confirmable,
            ..
        } = self.q_receive
        else {
            return None;
        };
        if confirmable || now_ms >= deadline.min(reset_until) {
            return None;
        }
        let contains = |end: u16, count: u16| end.wrapping_sub(rejected.get()) < count;
        if contains(mid.get(), run) {
            return Some(mid);
        }
        self.request_binding
            .as_ref()?
            .bytes
            .rchunks_exact(4)
            .take(usize::from(saved))
            .any(|slot| {
                contains(
                    u16::from_be_bytes([slot[0], slot[1]]),
                    u16::from_be_bytes([slot[2], slot[3]]),
                )
            })
            .then_some(mid)
    }

    /// Outgoing response snapshots reuse the inactive upload-binding area.
    pub(crate) fn retain_observe_selection(&mut self, selection: Option<super::ObserveSelection>) {
        if let Some(QWindow {
            control: QControl::Notification { saved, .. },
            ..
        }) = self.q.as_mut()
        {
            // The new selection replaces the entire buffer.
            *saved = 0;
        }
        self.request_binding = selection.map(|selection| RequestBinding {
            bytes: selection.bytes,
            len: selection.len,
            if_none_match: None,
            non_confirmable: false,
        });
    }

    pub(crate) fn observe_selection(&self) -> Option<super::ObserveSelection> {
        // A plain stream can own a complete selection even when its reply
        // metadata did not fit. It still counts during ambiguity checks.
        if self.selecting_q2()
            || (self.notification.is_none() && !self.plain_q_snapshot())
            || !matches!(
                self.role,
                BlockRole::OutgoingBlock2 | BlockRole::OutgoingQBlock2
            )
        {
            return None;
        }
        self.q2_reply_binding()
    }

    pub(crate) fn q2_reply_binding(&self) -> Option<super::ObserveSelection> {
        self.request_binding.map(|binding| super::ObserveSelection {
            bytes: binding.bytes,
            len: binding.len,
        })
    }

    // Snapshot selection and any inline reply options always take priority.
    // Releasing or replacing the body also releases its scheduled work.
    pub(crate) fn q2_repair_space(&mut self) -> Option<&mut [u8]> {
        let header = usize::from(self.plain_q_header_len());
        let key = self.request_binding.as_mut()?;
        key.bytes.get_mut(usize::from(key.len) + header..)
    }

    pub(crate) fn q2_repair(&self) -> Option<&[u8]> {
        let QTail::Sending {
            repair_len: len, ..
        } = self.q.as_ref()?.tail
        else {
            return None;
        };
        if len == 0 {
            return None;
        }
        let key = self.request_binding.as_ref()?;
        let start = usize::from(key.len) + usize::from(self.plain_q_header_len());
        key.bytes.get(start..start + usize::from(len))
    }

    pub(crate) fn set_q2_repair_len(&mut self, len: u16) {
        debug_assert_eq!(self.role, BlockRole::OutgoingQBlock2);
        let window = self.q.as_mut().expect("outgoing Q2");
        let QTail::Sending { repair_len, .. } = &mut window.tail else {
            unreachable!("outgoing Q2")
        };
        *repair_len = len;
        if let QControl::Notification { saved, .. } = &mut window.control
            && let Some(key) = self.request_binding.as_ref()
        {
            // Repair bytes take precedence. Shrinking a plan must never
            // resurrect an overwritten run as a valid Reset identifier.
            let used = usize::from(key.len) + usize::from(len);
            *saved = (*saved).min((key.bytes.len().saturating_sub(used) / 4) as u8);
        }
    }

    // MID generation samples fresh jitter, but RFC 9177 §7.2 uses one
    // NON_TIMEOUT_RANDOM for successive sets of the same response body.
    fn q2_next_send(&mut self, now_ms: u64, jitter_ms: u32) -> u64 {
        let tail = &mut self.q.as_mut().expect("outgoing Q2").tail;
        let QTail::Sending { interval_ms, .. } = tail else {
            unreachable!("outgoing Q2")
        };
        if *interval_ms == 0 {
            *interval_ms = QBlockTransmission::NON_TIMEOUT_MS + jitter_ms;
        }
        now_ms.saturating_add(u64::from(*interval_ms))
    }

    pub(crate) fn arm_q2_repair(&mut self, now_ms: u64, jitter_ms: u32) {
        if self.q2_repair().is_none() {
            // A live stream paused for repairs gets one full interval
            // after the last repaired set before it can send again.
            if self.q2_window_due().is_some() {
                self.arm_q2_window(now_ms, jitter_ms);
            }
            return;
        }
        let due = self.q2_next_send(now_ms, jitter_ms);
        self.q2_repair_space().expect("prepared repair")[..8].copy_from_slice(&due.to_be_bytes());
    }

    // A deferred row keeps the selection, response header and lifetime.
    // Its outgoing body can use the inactive upload binding for the repair
    // token and the remaining ordered NUMs, even with a full static payload.
    pub(crate) fn stage_deferred_q2(
        &mut self,
        token: T,
        szx: u8,
        upload_reply: bool,
        nums: &[u32],
    ) -> Option<()> {
        if self.role != BlockRole::OutgoingQBlock2
            || !matches!(
                self.q?.control,
                QControl::None | QControl::Deferred { count: 0, .. }
            )
            || self.notification.is_some()
            || nums.is_empty()
            || nums.len() >= BlockTransfer::MAX_PAYLOADS as usize
        {
            return None;
        }
        let owner_token = token == self.token();
        let bytes = if owner_token {
            &[][..]
        } else {
            token.as_bytes()
        };
        let mut binding = RequestBinding::empty_upload();
        let (dest, tail) = binding.bytes.split_at_mut_checked(bytes.len())?;
        let tail = tail.get_mut(..core::mem::size_of_val(nums))?;
        dest.copy_from_slice(bytes);
        binding.len = bytes.len() as u16;
        for (chunk, num) in tail.as_chunks_mut::<4>().0.iter_mut().zip(nums) {
            *chunk = num.to_be_bytes();
        }
        self.request_binding = Some(binding);
        let next = match self.q?.control {
            QControl::Deferred { next, .. } => next,
            _ => [0; 3],
        };
        self.q.as_mut()?.control = QControl::Deferred {
            due: 0,
            next,
            count: nums.len() as u8,
            szx,
            owner_token,
            upload_reply,
        };
        Some(())
    }

    pub(crate) fn arm_deferred_q2(&mut self, now_ms: u64, jitter_ms: u32) {
        let next = self.q2_next_send(now_ms, jitter_ms);
        let QControl::Deferred { due, .. } = &mut self.q.as_mut().expect("staged Q2").control
        else {
            unreachable!("staged Q2")
        };
        *due = next;
    }

    pub(crate) fn deferred_q2_due(&self) -> Option<u64> {
        match self.q?.control {
            QControl::Deferred { due, .. } => Some(due),
            _ => None,
        }
    }

    pub(crate) fn deferred_q2_window(&self) -> Option<BlockValue> {
        let QControl::Deferred {
            next: [a, b, c], ..
        } = self.q?.control
        else {
            return None;
        };
        let encoded = u32::from_be_bytes([0, a, b, c]);
        (encoded != 0).then(|| BlockValue::from_uint(encoded).expect("stored stream cursor"))
    }

    // A count of zero leaves the timer exclusively with the original
    // stream. Its token, header and request binding live in the deferred row.
    pub(crate) fn set_deferred_q2_window(&mut self, cursor: Option<BlockValue>) {
        let q = self.q.as_mut().expect("outgoing Q2");
        debug_assert!(matches!(
            q.control,
            QControl::None | QControl::Deferred { count: 0, .. }
        ));
        q.control = match cursor {
            Some(value) => {
                let [_, a, b, c] = value.as_uint().to_be_bytes();
                QControl::Deferred {
                    due: 0,
                    next: [a, b, c],
                    count: 0,
                    szx: 0,
                    owner_token: true,
                    upload_reply: false,
                }
            }
            None => QControl::None,
        };
    }

    pub(crate) fn deferred_q2_repair(&self) -> bool {
        matches!(
            self.q.as_ref().map(|q| &q.control),
            Some(QControl::Deferred { count: 1.., .. })
        )
    }

    pub(crate) fn deferred_q2_token(&self) -> Option<T> {
        let QControl::Deferred { owner_token, .. } = self.q?.control else {
            return None;
        };
        if owner_token {
            return Some(self.token());
        }
        let binding = self.request_binding.as_ref()?;
        T::try_from_bytes(&binding.bytes[..usize::from(binding.len)]).ok()
    }

    pub(crate) fn take_deferred_q2(
        &mut self,
        nums: &mut [u32; BlockTransfer::MAX_PAYLOADS as usize],
    ) -> Option<(T, u8, bool, usize)> {
        let QControl::Deferred {
            count,
            szx,
            upload_reply,
            ..
        } = self.q?.control
        else {
            return None;
        };
        let token = self.deferred_q2_token()?;
        let binding = self.request_binding.as_ref()?;
        let tail = &binding.bytes[usize::from(binding.len)..];
        let used = usize::from(count);
        for (num, chunk) in nums[..used].iter_mut().zip(tail.as_chunks::<4>().0) {
            *num = u32::from_be_bytes(*chunk);
        }
        let cursor = self.deferred_q2_window();
        self.q.as_mut()?.control = QControl::None;
        self.set_deferred_q2_window(cursor);
        self.request_binding = None;
        Some((token, szx, upload_reply, used))
    }

    pub(crate) fn q2_window_due(&self) -> Option<u64> {
        match self.q?.control {
            QControl::Notification { due, .. } if due != 0 && !self.complete => Some(due),
            QControl::Plain {
                deadline,
                pace_before_expiry,
                temporary: false,
                ..
            } => (pace_before_expiry != 0).then(|| deadline - u64::from(pace_before_expiry)),
            _ => None,
        }
    }

    pub(crate) fn arm_q2_window(&mut self, now_ms: u64, jitter_ms: u32) {
        if self.notification.is_none()
            || self.complete
            || !(self.plain_q_snapshot() || self.q_observe_sequence().is_some())
            || self.q_observe_confirmable()
            || self.temporary_q2()
        {
            return;
        }
        let due = self.q2_next_send(now_ms, jitter_ms);
        match &mut self.q.as_mut().expect("outgoing Q2").control {
            QControl::Notification { due: next, .. } => *next = due,
            QControl::Plain {
                deadline,
                pace_before_expiry,
                ..
            } => *pace_before_expiry = deadline.saturating_sub(due).try_into().unwrap_or(0),
            _ => {}
        }
    }

    // Only local issue progress changes. No peer activity was received,
    // so this cannot extend the snapshot's inactivity deadline.
    pub(crate) fn open_due_q2_window(&mut self, now_ms: u64) -> Result<(), BlockTransferError> {
        let width = u32::from(BlockTransfer::MAX_PAYLOADS);
        if self.window_mask().count_ones() == width {
            self.ack_q_window(self.window_base() + width)?;
        }
        // Keep the existing interval as a fallback before sending can
        // suspend. A partial set resumes at its first uncommitted NUM.
        self.arm_q2_window(now_ms, 0);
        Ok(())
    }

    /// Known incoming Q-Block holes in the current window, if any.
    ///
    /// Returns `(first_missing_num, hole_mask)` when the transfer is
    /// incomplete and at least one unset bit sits below the highest received
    /// NUM, or at/before the M=0 NUM. Admitted NON Q1 with an exact Size1 also
    /// identifies missing suffixes and entirely empty next sets. The receive
    /// timer governs report emission, not this query. Q2 with a remembered NON
    /// receive mode and exact Size2 also identifies suffixes and empty next sets.
    /// Other Q2 and unknown-size calls retain the observed-hole rule. Classic
    /// Block and outgoing Q-Block return `None`.
    ///
    /// See `knowledge/rfcs/rfc9177.txt`.
    #[must_use]
    pub const fn q_holes(&self) -> Option<(u32, u16)> {
        if !self.role.is_incoming() || !self.role.is_q_block() || self.complete {
            return None;
        }
        let Some(q) = self.q else {
            return None;
        };
        let max = BlockTransfer::MAX_PAYLOADS as u32;
        // RFC 9177 sections 4.6 and 7.2: exact size also identifies an
        // entirely missing next set after Continue. No future payload bitmap
        // is retained, and reporting stays bounded to the current ten blocks.
        let known_end = if (matches!(self.role, BlockRole::IncomingQBlock1)
            && matches!(self.request_binding, Some(binding) if binding.non_confirmable))
            || (matches!(self.role, BlockRole::IncomingQBlock2)
                && matches!(
                    self.q_receive,
                    BodyRetention::Q2Non | BodyRetention::Q2NonWait(_)
                )) {
            match self.expected_len {
                Some(length) => {
                    let size = 1u32 << (self.szx + 4);
                    Some((length / size + ((length % size != 0) as u32)).saturating_sub(q.base))
                }
                None => None,
            }
        } else {
            None
        };
        let end = if let Some(end) = known_end {
            if end < max { end } else { max }
        } else if let QTail::Received { num: final_num, .. } = q.tail {
            let idx = final_num - q.base;
            if idx >= max { max } else { idx + 1 }
        } else if q.mask != 0 {
            15 - q.mask.leading_zeros()
        } else {
            return None;
        };
        let mut holes = 0u16;
        let mut i = 0u32;
        while i < end {
            let bit = 1u16 << i;
            if q.mask & bit == 0 {
                holes |= bit;
            }
            i += 1;
        }
        if holes == 0 {
            None
        } else {
            Some((q.base + holes.trailing_zeros(), holes))
        }
    }

    /// Armed [`QBlockReceiveWait`] for incoming Q-Block holes, if any.
    #[must_use]
    pub const fn q_receive(&self) -> Option<QBlockReceiveWait> {
        if matches!(self.role, BlockRole::OutgoingBlock2) {
            None
        } else {
            self.q_receive.wait()
        }
    }

    pub(crate) fn remember_q2_receive_mode(&mut self, non_confirmable: bool) {
        if self.role == BlockRole::IncomingQBlock2 {
            self.q_receive = match (self.q_receive, non_confirmable) {
                (BodyRetention::None, true) => BodyRetention::Q2Non,
                (BodyRetention::None, false) => BodyRetention::Q2Con,
                (BodyRetention::Wait(wait), true) => BodyRetention::Q2NonWait(wait),
                (BodyRetention::Wait(wait), false) => BodyRetention::Q2ConWait(wait),
                (retained, _) => retained,
            };
        }
    }

    /// Arm or clear [`QBlockReceiveWait`] from caller `now_ms`.
    ///
    /// Holes reset the wait to [`QBlockReceiveWait::new`]. Without admitted
    /// NON Q1/Q2 size knowledge, a complete window or contiguous prefix clears it.
    /// Known-size NON transfers also wait for suffixes or an empty next set.
    /// No-op for classic Block and outgoing Q-Block. Does not send.
    pub fn note_q_receive(&mut self, now_ms: u64) {
        if !self.role.is_incoming() || !self.role.is_q_block() {
            return;
        }
        let wait = self.q_holes().map(|_| QBlockReceiveWait::new(now_ms));
        self.q_receive = self.q_receive.with_wait(wait);
    }

    // Remember only the accepted, unprotected NON report. Any new body
    // progress replaces this state in note_q_receive. A delayed Reset must
    // not cancel a subsequent repair or a new occupant of the same slot.
    pub(crate) fn remember_q1_report(&mut self, mid: crate::message::MessageId, now_ms: u64) {
        if self.role == BlockRole::IncomingQBlock1
            && let Some(wait) = self.q_receive()
        {
            self.q_receive = BodyRetention::Q1Report {
                next_timeout_ms: wait.next_timeout_ms,
                attempts: wait.attempts,
                mid,
                expires_ms: now_ms
                    .saturating_add(u64::from(crate::message::Transmission::NON_LIFETIME_MS)),
            };
        }
    }

    pub(crate) fn matches_q1_report(&self, mid: crate::message::MessageId, now_ms: u64) -> bool {
        matches!(self.q_receive, BodyRetention::Q1Report { mid: sent, expires_ms, .. }
            if mid == sent && now_ms < expires_ms)
    }

    /// Record a due recover: doubled wait, or `None` when max retransmit is
    /// already reached (caller should drop the partial body).
    pub fn note_q_recover(&mut self, now_ms: u64) -> Option<QBlockReceiveWait> {
        let next = self
            .q_receive
            .wait()
            .and_then(|wait| wait.next_attempt(now_ms))?;
        // A due retry is not a new report until the transport accepts it.
        // Keep the last sent MID and its original NON lifetime on refusal.
        if let BodyRetention::Q1Report {
            next_timeout_ms,
            attempts,
            ..
        } = &mut self.q_receive
        {
            *next_timeout_ms = next.next_timeout_ms;
            *attempts = next.attempts;
        } else {
            self.q_receive = self.q_receive.with_wait(Some(next));
        }
        Some(next)
    }

    /// Accept one in-order incoming block. Returns the write offset.
    pub fn accept_incoming(
        &mut self,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
    ) -> Result<usize, BlockTransferError> {
        if !self.role.is_incoming() || self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        // RFC 7959 Figure 9: a smaller power-of-two size is the next block
        // only when its number addresses the first byte not yet received.
        // A larger size, or a smaller size at any other offset, is not that
        // exchange. Q-Block keeps the size it started with.
        let size = usize::from(block.size());
        if block.szx() == self.szx {
            if block.num() < self.next_num {
                return Err(BlockTransferError::Overlap);
            }
            if block.num() > self.next_num {
                return Err(BlockTransferError::Gap);
            }
            if block.is_bert() {
                return self.accept_bert_incoming(block, payload_len, capacity);
            }
        } else {
            if self.is_bert() || block.is_bert() || block.szx() > self.szx {
                return Err(BlockTransferError::SzxMismatch);
            }
            if block_offset(block.num(), size)? != self.filled {
                return Err(BlockTransferError::Gap);
            }
        }
        let offset = self.filled;

        if block.more() {
            if payload_len != size {
                return Err(BlockTransferError::PayloadLength);
            }
        } else if payload_len > size {
            return Err(BlockTransferError::PayloadLength);
        }

        let end = offset
            .checked_add(payload_len)
            .ok_or(BlockTransferError::Overflow)?;
        if end > capacity {
            return Err(BlockTransferError::Overflow);
        }

        self.szx = block.szx();
        self.num = block.num();
        self.more = block.more();
        self.filled = end;
        self.next_num = block
            .num()
            .checked_add(1)
            .ok_or(BlockTransferError::Overflow)?;
        self.complete = !block.more();
        Ok(offset)
    }

    fn accept_bert_incoming(
        &mut self,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
    ) -> Result<usize, BlockTransferError> {
        if !block.is_bert() {
            return Err(BlockTransferError::SzxMismatch);
        }
        let size = usize::from(BlockValue::SIZE_MAX);
        if block.more() && (payload_len == 0 || !payload_len.is_multiple_of(size)) {
            return Err(BlockTransferError::PayloadLength);
        }
        let offset = block_offset(block.num(), size)?;
        let end = offset
            .checked_add(payload_len)
            .ok_or(BlockTransferError::Overflow)?;
        if end > capacity {
            return Err(BlockTransferError::Overflow);
        }

        let nblocks =
            u32::try_from(payload_len / size).map_err(|_| BlockTransferError::Overflow)?;
        self.num = block.num();
        self.more = block.more();
        self.filled = end;
        self.next_num = block
            .num()
            .checked_add(nblocks)
            .ok_or(BlockTransferError::Overflow)?;
        self.complete = !block.more();
        Ok(offset)
    }

    /// Accept one incoming Q-Block in the current window. Returns the write offset.
    ///
    /// Out-of-order NUMs inside `[window_base, window_base + MAX_PAYLOADS)` are
    /// stored. Duplicates and NUMs outside that window are rejected. The window
    /// advances when every slot in the current `MAX_PAYLOADS_SET` is filled.
    /// The body completes when the M=0 block is stored and the prefix has no
    /// gaps. Outgoing and classic transfers return
    /// [`BlockTransferError::IdentityMismatch`] without changing the window.
    /// See `knowledge/rfcs/rfc9177.txt`.
    pub fn accept_q_incoming(
        &mut self,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
    ) -> Result<usize, BlockTransferError> {
        if !self.role.is_incoming() || !self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if block.is_bert() {
            return Err(BlockTransferError::Value(ValueError::IllegalSzx));
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        if block.szx() != self.szx {
            return Err(BlockTransferError::SzxMismatch);
        }

        let expected_len = self.expected_len;
        let q = self
            .q
            .as_mut()
            .ok_or(BlockTransferError::IdentityMismatch)?;
        if block.num() < q.base {
            return Err(BlockTransferError::Duplicate);
        }
        let idx = block.num() - q.base;
        if idx >= u32::from(BlockTransfer::MAX_PAYLOADS) {
            return Err(BlockTransferError::OutsideWindow);
        }
        let bit = 1u16 << idx;
        if q.mask & bit != 0 {
            return Err(BlockTransferError::Duplicate);
        }
        if let QTail::Received { num: final_num, .. } = q.tail
            && block.num() > final_num
        {
            return Err(BlockTransferError::LengthInconsistent);
        }
        if !block.more() {
            let after = idx.saturating_add(1);
            if after < u32::from(BlockTransfer::MAX_PAYLOADS) && (q.mask >> after) != 0 {
                return Err(BlockTransferError::LengthInconsistent);
            }
        }

        let size = usize::from(block.size());
        let (offset, final_payload_len) =
            q_incoming_range(block, payload_len, capacity, expected_len)?;

        q.mask |= bit;
        if !block.more() {
            q.tail = QTail::Received {
                num: block.num(),
                len: final_payload_len,
            };
        }

        let window_full = (1u16 << BlockTransfer::MAX_PAYLOADS) - 1;
        while q.mask == window_full && matches!(q.tail, QTail::Open) {
            let ack = q
                .base
                .checked_add(u32::from(BlockTransfer::MAX_PAYLOADS) - 1)
                .ok_or(BlockTransferError::Overflow)?;
            q.control = QControl::Continue {
                trigger: block.num(),
                ack,
            };
            q.base = q
                .base
                .checked_add(u32::from(BlockTransfer::MAX_PAYLOADS))
                .ok_or(BlockTransferError::Overflow)?;
            q.mask = 0;
        }

        let contig = q
            .base
            .checked_add(q.mask.trailing_ones())
            .ok_or(BlockTransferError::Overflow)?;
        if let QTail::Received {
            num: final_num,
            len: final_payload_len,
        } = q.tail
        {
            if contig > final_num {
                self.filled = block_offset(final_num, size)?
                    .checked_add(usize::from(final_payload_len))
                    .ok_or(BlockTransferError::Overflow)?;
                self.complete = true;
                self.next_num = final_num
                    .checked_add(1)
                    .ok_or(BlockTransferError::Overflow)?;
            } else {
                self.filled = block_offset(contig, size)?;
                self.complete = false;
                self.next_num = contig;
            }
        } else {
            self.filled = block_offset(contig, size)?;
            self.complete = false;
            self.next_num = contig;
        }

        self.num = block.num();
        self.more = block.more();
        Ok(offset)
    }

    /// Check the range of a future payload after matching the upload's
    /// complete binding, precondition and Size1. Do not advance its window.
    pub(crate) fn validate_q1_future(
        &self,
        block: BlockValue,
        payload_len: usize,
        capacity: usize,
    ) -> Result<(), BlockTransferError> {
        let expected = self.expected_len().ok_or(BlockTransferError::MissingSize)?;
        let stored = self
            .request_binding
            .as_ref()
            .ok_or(BlockTransferError::IdentityMismatch)?;
        if self.role != BlockRole::IncomingQBlock1 || self.complete || !stored.non_confirmable {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if block.is_bert() || block.szx() != self.szx {
            return Err(BlockTransferError::SzxMismatch);
        }
        let q = self.q.ok_or(BlockTransferError::IdentityMismatch)?;
        if block.num().saturating_sub(q.base) < u32::from(BlockTransfer::MAX_PAYLOADS)
            || !matches!(q.tail, QTail::Open)
        {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (offset, _) = q_incoming_range(block, payload_len, capacity, self.expected_len)?;
        if offset >= expected as usize
            || (block.more() && offset + payload_len >= expected as usize)
        {
            return Err(BlockTransferError::LengthInconsistent);
        }
        Ok(())
    }

    /// Issue the next in-order outgoing classic block. Returns `(block, offset, len)`.
    ///
    /// BERT (SZX 7) issues the remaining body as one multi-block payload.
    /// Use [`Self::issue_bert_outgoing`] to cap the datagram payload.
    pub fn issue_outgoing(&mut self) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        if !self.role.is_outgoing() || self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        if self.is_bert() {
            return self.issue_bert_outgoing(self.filled);
        }
        self.issue_range(self.next_num)
    }

    /// Continue an outgoing classic transfer at a smaller power-of-two size.
    ///
    /// The next block number counts bytes already issued in the new size.
    /// Q-Block and a larger size are refused. See `knowledge/rfcs/rfc7959.txt`.
    pub fn adopt_smaller_szx(&mut self, szx: u8) -> Result<(), BlockTransferError> {
        if !self.role.is_outgoing() || self.role.is_q_block() || self.is_bert() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        if szx >= self.szx {
            return Err(BlockTransferError::SzxMismatch);
        }
        let old = usize::from(
            BlockValue::size_from_szx(self.szx).map_err(|_| BlockTransferError::SzxMismatch)?,
        );
        let new = usize::from(
            BlockValue::size_from_szx(szx).map_err(|_| BlockTransferError::SzxMismatch)?,
        );
        let issued = usize::try_from(self.next_num)
            .ok()
            .and_then(|count| count.checked_mul(old))
            .ok_or(BlockTransferError::Overflow)?;
        if issued % new != 0 {
            return Err(BlockTransferError::Gap);
        }
        self.szx = szx;
        self.next_num = u32::try_from(issued / new).map_err(|_| BlockTransferError::Overflow)?;
        Ok(())
    }

    /// Issue one BERT payload of at most `max_payload` bytes.
    ///
    /// Non-final payloads are a positive multiple of 1024. NUM advances by
    /// `payload_len / 1024`. Q-Block is rejected. See
    /// `knowledge/rfcs/rfc8323.txt`.
    pub fn issue_bert_outgoing(
        &mut self,
        max_payload: usize,
    ) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        if !self.role.is_outgoing() || self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if !self.is_bert() {
            return Err(BlockTransferError::SzxMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        let size = usize::from(BlockValue::SIZE_MAX);
        let offset = block_offset(self.next_num, size)?;
        if offset > self.filled || (offset == self.filled && self.filled > 0) {
            return Err(BlockTransferError::Gap);
        }
        let remaining = self.filled - offset;
        let len = if remaining <= max_payload {
            remaining
        } else {
            (max_payload / size) * size
        };
        if remaining > 0 && len == 0 {
            return Err(BlockTransferError::PayloadLength);
        }
        if remaining > len && (len == 0 || len % size != 0) {
            return Err(BlockTransferError::PayloadLength);
        }
        let more = remaining > len;
        let block = BlockValue::bert(self.next_num, more)?;
        let nblocks = u32::try_from(len / size).map_err(|_| BlockTransferError::Overflow)?;
        self.num = self.next_num;
        self.more = more;
        self.next_num = self
            .next_num
            .checked_add(nblocks)
            .ok_or(BlockTransferError::Overflow)?;
        self.complete = !more;
        Ok((block, offset, len))
    }

    /// Issue the next unsent NUM in the current Q-Block window.
    ///
    /// Sends in increasing NUM order inside `[window_base, window_base +
    /// MAX_PAYLOADS)` (RFC 9177 §4.3). A full window with more body remaining
    /// returns [`BlockTransferError::OutsideWindow`] until [`Self::ack_q_window`].
    pub fn issue_q_outgoing(&mut self) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        if !self.role.is_outgoing() || !self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        let q = self.q.ok_or(BlockTransferError::IdentityMismatch)?;
        let idx = q.mask.trailing_ones();
        if idx >= u32::from(BlockTransfer::MAX_PAYLOADS) {
            return Err(BlockTransferError::OutsideWindow);
        }
        let num = q
            .base
            .checked_add(idx)
            .ok_or(BlockTransferError::Overflow)?;
        self.issue_range(num)
    }

    /// Reissue one Q-Block payload from the complete body already in the slot.
    ///
    /// RFC 9177 §4.3 / §4.4: the sender retransmits a missing payload using
    /// the same NUM, SZX, and M as originally sent. The complete body remains
    /// the cached copy, so `num` may be in the current window or a previous
    /// one. Does not change window state. Does not invent 4.08 / 2.31.
    pub fn reissue_q_outgoing(
        &self,
        num: u32,
    ) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        if !self.role.is_outgoing() || !self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        self.outgoing_range(num)
    }

    // A repair can be the first successful send of a payload after an
    // interrupted set. Count it for Continue without moving the cursor or
    // marking peer receipt. A final set has no following window to open.
    pub(crate) fn record_q2_repair(&mut self, block: BlockValue) -> bool {
        if !self.plain_q_snapshot() || self.temporary_q2() || self.complete {
            return false;
        }
        let Some(q) = self.q.as_mut() else {
            return false;
        };
        let width = u32::from(BlockTransfer::MAX_PAYLOADS);
        let index = block.num().wrapping_sub(q.base);
        if index >= width
            || !block_offset(q.base + width, usize::from(block.size()))
                .is_ok_and(|offset| offset < self.filled)
        {
            return false;
        }
        let bit = 1u16 << index;
        let changed = q.mask & bit == 0;
        q.mask |= bit;
        changed
    }

    /// Open the next NON Q-Block1 payload set after caller-enforced pacing.
    ///
    /// This records no peer acknowledgement. The complete outgoing body stays
    /// available for missing-block reissues. The caller enforces RFC 9177
    /// section 7.2's delay; only a fully issued, non-final set can advance.
    pub fn pace_q_block1(&mut self) -> Result<(), BlockTransferError> {
        if self.role != BlockRole::OutgoingQBlock1 {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        let q = self
            .q
            .as_mut()
            .ok_or(BlockTransferError::IdentityMismatch)?;
        if q.mask != (1u16 << BlockTransfer::MAX_PAYLOADS) - 1 {
            return Err(BlockTransferError::Gap);
        }
        q.base = q
            .base
            .checked_add(u32::from(BlockTransfer::MAX_PAYLOADS))
            .ok_or(BlockTransferError::Overflow)?;
        q.mask = 0;
        Ok(())
    }

    /// Advance the outgoing Q-Block window after a peer window ACK.
    ///
    /// An individual empty ACK (code 0.00) is not a window ACK. A caller
    /// tracking every CON payload may advance once the whole set is confirmed.
    /// This method does not inspect response codes; otherwise the caller supplies
    /// the RFC 9177 NUM:
    ///
    /// - [`BlockRole::OutgoingQBlock1`]: `num` is the Q-Block1 NUM from a
    ///   Continue (RFC 9177 §4.3: all blocks through `num` received). Advances
    ///   when that NUM is the last of the current `MAX_PAYLOADS_SET`.
    /// - [`BlockRole::OutgoingQBlock2`]: `num` is the Continue Q-Block2 NUM
    ///   (RFC 9177 §4.4: `num % MAX_PAYLOADS == 0` and `num != 0`). Confirms
    ///   the previous set (through `num - 1`) and opens the window at `num`.
    ///
    /// Returns the body length and whether the last block has already been
    /// issued. Does not invent 2.31 / 4.08 policy.
    pub fn ack_q_window(&mut self, num: u32) -> Result<(usize, bool), BlockTransferError> {
        if !self.role.is_outgoing() || !self.role.is_q_block() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        if self.complete {
            return Err(BlockTransferError::AlreadyComplete);
        }
        let max = u32::from(BlockTransfer::MAX_PAYLOADS);
        let window_full = (1u16 << BlockTransfer::MAX_PAYLOADS) - 1;
        match self.role {
            BlockRole::OutgoingQBlock1 => {
                let q = self
                    .q
                    .as_mut()
                    .ok_or(BlockTransferError::IdentityMismatch)?;
                if num < q.base {
                    return Err(BlockTransferError::Duplicate);
                }
                let idx = num - q.base;
                if idx >= max {
                    return Err(BlockTransferError::OutsideWindow);
                }
                if idx != max - 1 {
                    return Err(BlockTransferError::Gap);
                }
                let needed = (1u16 << (idx + 1)) - 1;
                if q.mask & needed != needed {
                    return Err(BlockTransferError::Gap);
                }
                q.base = num.checked_add(1).ok_or(BlockTransferError::Overflow)?;
                q.mask = 0;
            }
            BlockRole::OutgoingQBlock2 => {
                if num == 0 || !num.is_multiple_of(max) {
                    return Err(BlockTransferError::Gap);
                }
                let q = self
                    .q
                    .as_mut()
                    .ok_or(BlockTransferError::IdentityMismatch)?;
                let next = q
                    .base
                    .checked_add(max)
                    .ok_or(BlockTransferError::Overflow)?;
                if num < next {
                    return Err(BlockTransferError::Duplicate);
                }
                if num > next {
                    return Err(BlockTransferError::OutsideWindow);
                }
                if q.mask != window_full {
                    return Err(BlockTransferError::Gap);
                }
                q.base = num;
                q.mask = 0;
            }
            _ => return Err(BlockTransferError::IdentityMismatch),
        }
        Ok((self.filled, self.complete))
    }

    fn outgoing_range(&self, num: u32) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        let size = usize::from(BlockValue::size_from_szx(self.szx)?);
        let offset = block_offset(num, size)?;
        if offset > self.filled || (offset == self.filled && self.filled > 0) {
            return Err(BlockTransferError::Gap);
        }
        let remaining = self.filled - offset;
        let len = remaining.min(size);
        let more = remaining > size;
        let block = BlockValue::new(num, more, self.szx)?;
        Ok((block, offset, len))
    }

    fn issue_range(&mut self, num: u32) -> Result<(BlockValue, usize, usize), BlockTransferError> {
        if let Some(q) = self.q.as_ref() {
            if num < q.base {
                return Err(BlockTransferError::Duplicate);
            }
            let idx = num - q.base;
            if idx >= u32::from(BlockTransfer::MAX_PAYLOADS) {
                return Err(BlockTransferError::OutsideWindow);
            }
            let bit = 1u16 << idx;
            if q.mask & bit != 0 {
                return Err(BlockTransferError::Duplicate);
            }
        }

        let (block, offset, len) = self.outgoing_range(num)?;

        if let Some(q) = self.q.as_mut() {
            let idx = num - q.base;
            q.mask |= 1u16 << idx;
        }

        self.num = num;
        self.more = block.more();
        self.next_num = num.checked_add(1).ok_or(BlockTransferError::Overflow)?;
        self.complete = !block.more()
            || (self.q_observe_recovery()
                && self
                    .q
                    .is_some_and(|q| q.mask == (1u16 << BlockTransfer::MAX_PAYLOADS) - 1));
        Ok((block, offset, len))
    }
}

// Immutable range checks shared by accepted and observed future Q payloads.
fn q_incoming_range(
    block: BlockValue,
    payload_len: usize,
    capacity: usize,
    expected_len: Option<u32>,
) -> Result<(usize, u16), BlockTransferError> {
    let size = usize::from(block.size());
    if block.more() {
        if payload_len != size {
            return Err(BlockTransferError::PayloadLength);
        }
    } else if payload_len > size {
        return Err(BlockTransferError::PayloadLength);
    }
    let final_payload_len = u16::try_from(payload_len).map_err(|_| BlockTransferError::Overflow)?;

    let offset = block_offset(block.num(), size)?;
    let end = offset
        .checked_add(payload_len)
        .ok_or(BlockTransferError::Overflow)?;
    if end > capacity {
        return Err(BlockTransferError::Overflow);
    }
    if let Some(expected) = expected_len {
        let expected = usize::try_from(expected).map_err(|_| BlockTransferError::Overflow)?;
        if end > expected || (!block.more() && end != expected) {
            return Err(BlockTransferError::LengthInconsistent);
        }
    }

    Ok((offset, final_payload_len))
}

pub(crate) fn block_offset(num: u32, size: usize) -> Result<usize, BlockTransferError> {
    usize::try_from(num)
        .ok()
        .and_then(|n| n.checked_mul(size))
        .ok_or(BlockTransferError::Overflow)
}

/// Same Request-Tag / ETag and endpoint, possibly a different Token.
///
/// Used when Q-Block datagrams of one body carry distinct Tokens
/// (`knowledge/rfcs/rfc9177.txt`). Absent identity is not a unique key.
#[must_use]
pub(crate) fn same_body_identity<T: OwnedToken>(
    transfer: &BlockTransfer<T>,
    key: BlockKey<T>,
    role: BlockRole,
) -> bool {
    !key.identity().is_absent()
        && transfer.role() == role
        && transfer.endpoint() == key.endpoint()
        && transfer.identity() == key.identity()
}

/// Start a classic or Q-Block incoming sidecar from `role`.
pub(crate) fn start_incoming<T: OwnedToken>(
    key: BlockKey<T>,
    role: BlockRole,
    block: BlockValue,
    payload_len: usize,
    capacity: usize,
    expected_len: Option<u32>,
) -> Result<BlockTransfer<T>, BlockTransferError> {
    if role.is_q_block() {
        BlockTransfer::incoming_q(key, role, block, payload_len, capacity, expected_len)
    } else {
        BlockTransfer::incoming(key, role, block, payload_len, capacity, expected_len)
    }
}

/// Accept the next classic or Q-Block incoming range from `transfer.role()`.
pub(crate) fn accept_incoming_role<T: OwnedToken>(
    transfer: &mut BlockTransfer<T>,
    block: BlockValue,
    payload_len: usize,
    capacity: usize,
) -> Result<usize, BlockTransferError> {
    if transfer.role().is_q_block() {
        transfer.accept_q_incoming(block, payload_len, capacity)
    } else {
        transfer.accept_incoming(block, payload_len, capacity)
    }
}

/// Write `payload` at `offset`. `contiguous` is the visible prefix (Q-Block holes).
///
/// When `contiguous` is `None`, the filled length becomes `offset + payload.len()`
/// (classic in-order).
pub(crate) fn store_incoming(
    buf: &mut [u8],
    filled: &mut usize,
    offset: usize,
    payload: &[u8],
    contiguous: Option<usize>,
) -> Result<(), BlockTransferError> {
    let end = offset
        .checked_add(payload.len())
        .ok_or(BlockTransferError::Overflow)?;
    if end > buf.len() {
        return Err(BlockTransferError::Overflow);
    }
    buf[offset..end].copy_from_slice(payload);
    *filled = contiguous.unwrap_or(end);
    Ok(())
}

/// Byte and transfer access shared by [`super::BodyPool`] and the alloc body pool.
pub(crate) trait BodyOps<T: OwnedToken = Token> {
    fn payload(&self, id: SlotId) -> Option<&[u8]>;
    fn spare_mut(&mut self, id: SlotId) -> Option<&mut [u8]>;
    fn transfer(&self, id: SlotId) -> Option<BlockTransfer<T>>;
    fn transfer_ref(&self, id: SlotId) -> Option<&BlockTransfer<T>>;
    fn set_transfer(&mut self, id: SlotId, transfer: BlockTransfer<T>) -> Result<(), SlotError>;
    fn lookup(&self, key: BlockKey<T>) -> Option<SlotId>;
    fn admit_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<SlotId, BlockTransferError>;
    fn write_incoming(
        &mut self,
        id: SlotId,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError>;
    fn apply_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError>;
    fn start_outgoing(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError>;
    fn start_outgoing_static(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError>;
    fn next_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
    ) -> Result<OutgoingBlock, BlockTransferError>;
    fn adopt_smaller_outgoing_szx(
        &mut self,
        id: SlotId,
        role: BlockRole,
        szx: u8,
    ) -> Result<(), BlockTransferError>;
    fn next_bert_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError>;
    /// Open a fully issued NON Q1 set without acknowledging it.
    fn pace_q_block1(&mut self, id: SlotId) -> Result<(), BlockTransferError> {
        let mut transfer = self.transfer(id).ok_or(BlockTransferError::NoTransfer)?;
        transfer.pace_q_block1()?;
        self.set_transfer(id, transfer)?;
        Ok(())
    }

    fn ack_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        num: u32,
    ) -> Result<BlockProgress, BlockTransferError>;
    fn access(&mut self, id: SlotId) -> Result<Access<'_>, SlotError>;
    fn access_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError>;
}

/// Copy `payload` into `buf` at `offset` and record the filled length.
pub(crate) fn write_range(
    buf: &mut [u8],
    filled: &mut usize,
    offset: usize,
    payload: &[u8],
) -> Result<(), BlockTransferError> {
    let end = offset
        .checked_add(payload.len())
        .ok_or(BlockTransferError::Overflow)?;
    if end > buf.len() {
        return Err(BlockTransferError::Overflow);
    }
    buf[offset..end].copy_from_slice(payload);
    *filled = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BlockKey, BlockRole, BlockTransfer, BodyTag};
    use crate::error::{BlockTransferError, ValueError};
    use crate::message::{BlockValue, QBlockTransmission, Token};
    use crate::storage::Endpoint;

    fn key() -> BlockKey {
        BlockKey::new(
            Token::new(&[0xaa, 0xbb]).expect("token"),
            Endpoint::v4([192, 0, 2, 1], 5683),
        )
    }

    fn szx16(num: u32, more: bool) -> BlockValue {
        BlockValue::from_size(num, more, 16).expect("szx 0")
    }

    #[test]
    fn incoming_single_block_completes() {
        let t =
            BlockTransfer::incoming_block1(key(), szx16(0, false), 8, 4096, None).expect("admit");
        assert_eq!(t.role(), BlockRole::IncomingBlock1);
        assert_eq!(t.num(), 0);
        assert!(!t.more());
        assert_eq!(t.filled(), 8);
        assert!(t.is_complete());
        assert_eq!(t.next_num(), 1);
    }

    #[test]
    fn incoming_multi_block_in_order() {
        let mut t = BlockTransfer::incoming_block1(key(), szx16(0, true), 16, 4096, Some(40))
            .expect("first");
        assert!(!t.is_complete());
        assert_eq!(t.filled(), 16);
        assert_eq!(t.accept_incoming(szx16(1, true), 16, 4096).expect("2"), 16);
        assert_eq!(
            t.accept_incoming(szx16(2, false), 8, 4096).expect("last"),
            32
        );
        assert!(t.is_complete());
        assert_eq!(t.filled(), 40);
    }

    #[test]
    fn incoming_rejects_gap_overlap_szx_overflow() {
        assert_eq!(
            BlockTransfer::incoming_block1(key(), szx16(1, false), 8, 4096, None)
                .expect_err("num 1"),
            BlockTransferError::Gap
        );

        let mut t =
            BlockTransfer::incoming_block1(key(), szx16(0, true), 16, 4096, None).expect("first");
        assert_eq!(
            t.accept_incoming(szx16(2, true), 16, 4096)
                .expect_err("gap"),
            BlockTransferError::Gap
        );
        assert_eq!(
            t.accept_incoming(szx16(0, true), 16, 4096)
                .expect_err("overlap"),
            BlockTransferError::Overlap
        );
        let szx1024 = BlockValue::from_size(1, true, 1024).expect("1024");
        assert_eq!(
            t.accept_incoming(szx1024, 1024, 4096).expect_err("szx"),
            BlockTransferError::SzxMismatch
        );

        let big = BlockValue::from_size(0, true, 1024).expect("1024");
        let mut full = BlockTransfer::incoming_block1(key(), big, 1024, 4096, None).expect("b0");
        for n in 1..4 {
            let b = BlockValue::from_size(n, true, 1024).expect("blk");
            full.accept_incoming(b, 1024, 4096).expect("fit");
        }
        let extra = BlockValue::from_size(4, false, 1024).expect("overflow");
        assert_eq!(
            full.accept_incoming(extra, 1, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
    }

    #[test]
    fn incoming_smaller_szx_continues_only_at_the_filled_byte() {
        let mut transfer = BlockTransfer::incoming_block1(
            key(),
            BlockValue::from_size(0, true, 64).unwrap(),
            64,
            4096,
            None,
        )
        .unwrap();
        assert_eq!(
            transfer
                .accept_incoming(BlockValue::from_size(1, true, 16).unwrap(), 16, 4096)
                .unwrap_err(),
            BlockTransferError::Gap
        );
        assert_eq!(
            transfer
                .accept_incoming(BlockValue::from_size(4, false, 16).unwrap(), 16, 4096)
                .unwrap(),
            64
        );
        assert!(transfer.is_complete());
        assert_eq!(transfer.filled(), 80);
        assert_eq!(transfer.szx(), 0);

        let mut q =
            BlockTransfer::incoming_q_block1(key(), szx16(0, true), 16, 4096, Some(32)).unwrap();
        assert_eq!(
            q.accept_q_incoming(BlockValue::from_size(1, false, 32).unwrap(), 1, 4096)
                .unwrap_err(),
            BlockTransferError::SzxMismatch
        );
    }

    #[test]
    fn refused_downshift_preserves_original_size_for_retry() {
        let mut transfer = BlockTransfer::incoming_block1(
            key(),
            BlockValue::from_size(0, true, 64).unwrap(),
            64,
            128,
            None,
        )
        .unwrap();
        let original = transfer;
        let smaller = BlockValue::from_size(4, true, 16).unwrap();
        assert_eq!(
            transfer.accept_incoming(smaller, 15, 128),
            Err(BlockTransferError::PayloadLength)
        );
        assert_eq!(transfer, original);
        assert_eq!(
            transfer.accept_incoming(smaller, 16, 79),
            Err(BlockTransferError::Overflow)
        );
        assert_eq!(transfer, original);
        assert_eq!(
            transfer.accept_incoming(BlockValue::from_size(1, false, 64).unwrap(), 64, 128),
            Ok(64)
        );
        assert!(transfer.is_complete());
        assert_eq!(transfer.filled(), 128);
    }

    #[test]
    fn outgoing_adopts_smaller_szx_at_the_issued_byte() {
        let mut transfer =
            BlockTransfer::outgoing(key(), BlockRole::OutgoingBlock1, 2000, 6, 4096).unwrap();
        let (block, _, len) = transfer.issue_outgoing().unwrap();
        assert_eq!((block.num(), len), (0, 1024));
        transfer.adopt_smaller_szx(2).unwrap();
        let (block, offset, len) = transfer.issue_outgoing().unwrap();
        assert_eq!((block.num(), block.szx(), offset, len), (16, 2, 1024, 64));
        assert!(transfer.adopt_smaller_szx(6).is_err());
    }

    #[test]
    fn classic_size_estimates_do_not_control_completion_or_capacity() {
        for role in [BlockRole::IncomingBlock1, BlockRole::IncomingBlock2] {
            for hint in [
                None,
                Some(0),
                Some(1),
                Some(16),
                Some(24),
                Some(25),
                Some(u32::MAX),
            ] {
                for bert in [false, true] {
                    let first_len = if bert { 1024 } else { 16 };
                    let block = |num, more| {
                        if bert {
                            BlockValue::bert(num, more).expect("bert")
                        } else {
                            szx16(num, more)
                        }
                    };
                    let mut t = BlockTransfer::incoming(
                        key(),
                        role,
                        block(0, true),
                        first_len,
                        first_len + 8,
                        hint,
                    )
                    .expect("estimate does not limit bytes");
                    assert!(!t.is_complete(), "M=1 even when estimate is exhausted");
                    assert_eq!(t.expected_len(), hint);
                    let before = t;
                    assert_eq!(
                        t.accept_incoming(block(1, false), 9, first_len + 8),
                        Err(BlockTransferError::Overflow)
                    );
                    assert_eq!(t, before, "refusal preserves transfer");
                    assert_eq!(
                        t.accept_incoming(block(1, false), 8, first_len + 8),
                        Ok(first_len)
                    );
                    assert!(t.is_complete(), "M=0 despite inaccurate estimate");
                    assert_eq!(t.filled(), first_len + 8);
                }
            }
        }
    }

    #[test]
    fn q_size_indications_still_require_exact_length() {
        for role in [BlockRole::IncomingQBlock1, BlockRole::IncomingQBlock2] {
            for hint in [0, 7, 9, u32::MAX] {
                assert_eq!(
                    BlockTransfer::incoming_q(key(), role, szx16(0, false), 8, 4096, Some(hint)),
                    Err(BlockTransferError::LengthInconsistent)
                );
            }
            let t = BlockTransfer::incoming_q(key(), role, szx16(0, false), 8, 4096, Some(8))
                .expect("exact");
            assert!(t.is_complete());
            assert_eq!(t.filled(), 8);
        }
    }

    #[test]
    fn outgoing_issues_in_order() {
        let mut t = BlockTransfer::outgoing_block2(key(), 40, 0, 4096).expect("start");
        assert_eq!(t.role(), BlockRole::OutgoingBlock2);
        let (b0, off0, len0) = t.issue_outgoing().expect("b0");
        assert_eq!((b0.num(), b0.more(), off0, len0), (0, true, 0, 16));
        let (b1, off1, len1) = t.issue_outgoing().expect("b1");
        assert_eq!((b1.num(), b1.more(), off1, len1), (1, true, 16, 16));
        let (b2, off2, len2) = t.issue_outgoing().expect("b2");
        assert_eq!((b2.num(), b2.more(), off2, len2), (2, false, 32, 8));
        assert!(t.is_complete());
        assert_eq!(
            t.issue_outgoing().expect_err("done"),
            BlockTransferError::AlreadyComplete
        );
    }

    #[test]
    fn outgoing_rejects_body_past_capacity() {
        assert_eq!(
            BlockTransfer::outgoing_block2(key(), 4097, 6, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
    }

    #[test]
    fn incoming_block2_single_and_multi() {
        let t =
            BlockTransfer::incoming_block2(key(), szx16(0, false), 8, 4096, None).expect("admit");
        assert_eq!(t.role(), BlockRole::IncomingBlock2);
        assert!(t.role().is_incoming());
        assert!(!t.role().is_outgoing());
        assert_eq!(t.num(), 0);
        assert!(!t.more());
        assert_eq!(t.filled(), 8);
        assert!(t.is_complete());

        let mut multi = BlockTransfer::incoming_block2(key(), szx16(0, true), 16, 4096, Some(40))
            .expect("first");
        assert_eq!(
            multi.accept_incoming(szx16(1, true), 16, 4096).expect("2"),
            16
        );
        assert_eq!(
            multi
                .accept_incoming(szx16(2, false), 8, 4096)
                .expect("last"),
            32
        );
        assert!(multi.is_complete());
        assert_eq!(multi.filled(), 40);
    }

    #[test]
    fn incoming_block2_rejects_gap_overlap_szx_overflow() {
        assert_eq!(
            BlockTransfer::incoming_block2(key(), szx16(1, false), 8, 4096, None)
                .expect_err("num 1"),
            BlockTransferError::Gap
        );

        let mut t =
            BlockTransfer::incoming_block2(key(), szx16(0, true), 16, 4096, None).expect("first");
        assert_eq!(
            t.accept_incoming(szx16(2, true), 16, 4096)
                .expect_err("gap"),
            BlockTransferError::Gap
        );
        assert_eq!(
            t.accept_incoming(szx16(0, true), 16, 4096)
                .expect_err("overlap"),
            BlockTransferError::Overlap
        );
        let szx1024 = BlockValue::from_size(1, true, 1024).expect("1024");
        assert_eq!(
            t.accept_incoming(szx1024, 1024, 4096).expect_err("szx"),
            BlockTransferError::SzxMismatch
        );

        let big = BlockValue::from_size(0, true, 1024).expect("1024");
        let mut full = BlockTransfer::incoming_block2(key(), big, 1024, 4096, None).expect("b0");
        for n in 1..4 {
            let b = BlockValue::from_size(n, true, 1024).expect("blk");
            full.accept_incoming(b, 1024, 4096).expect("fit");
        }
        let extra = BlockValue::from_size(4, false, 1024).expect("overflow");
        assert_eq!(
            full.accept_incoming(extra, 1, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
    }

    #[test]
    fn outgoing_block1_issues_in_order() {
        let mut t = BlockTransfer::outgoing_block1(key(), 40, 0, 4096).expect("start");
        assert_eq!(t.role(), BlockRole::OutgoingBlock1);
        assert!(t.role().is_outgoing());
        assert!(!t.role().is_incoming());
        let (b0, off0, len0) = t.issue_outgoing().expect("b0");
        assert_eq!((b0.num(), b0.more(), off0, len0), (0, true, 0, 16));
        let (b1, off1, len1) = t.issue_outgoing().expect("b1");
        assert_eq!((b1.num(), b1.more(), off1, len1), (1, true, 16, 16));
        let (b2, off2, len2) = t.issue_outgoing().expect("b2");
        assert_eq!((b2.num(), b2.more(), off2, len2), (2, false, 32, 8));
        assert!(t.is_complete());
        assert_eq!(
            t.issue_outgoing().expect_err("done"),
            BlockTransferError::AlreadyComplete
        );
    }

    #[test]
    fn outgoing_block1_rejects_body_past_capacity() {
        assert_eq!(
            BlockTransfer::outgoing_block1(key(), 4097, 6, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
    }

    #[test]
    fn constructors_reject_wrong_direction_role() {
        assert_eq!(
            BlockTransfer::incoming(
                key(),
                BlockRole::OutgoingBlock1,
                szx16(0, false),
                8,
                4096,
                None
            )
            .expect_err("out as in"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::outgoing(key(), BlockRole::IncomingBlock2, 8, 0, 4096)
                .expect_err("in as out"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::incoming(
                key(),
                BlockRole::IncomingQBlock1,
                szx16(0, false),
                8,
                4096,
                None
            )
            .expect_err("q as classic"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::incoming_q(
                key(),
                BlockRole::IncomingBlock1,
                szx16(0, false),
                8,
                4096,
                None
            )
            .expect_err("classic as q"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::outgoing(key(), BlockRole::OutgoingQBlock1, 8, 0, 4096)
                .expect_err("q as classic"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::outgoing_q(key(), BlockRole::OutgoingBlock2, 8, 0, 4096)
                .expect_err("classic as q out"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            BlockTransfer::incoming_q(
                key(),
                BlockRole::OutgoingQBlock1,
                szx16(0, false),
                8,
                4096,
                None
            )
            .expect_err("out q as in q"),
            BlockTransferError::IdentityMismatch
        );
    }

    #[test]
    fn incoming_cannot_issue_outgoing_and_vice_versa() {
        let mut incoming =
            BlockTransfer::incoming_block2(key(), szx16(0, true), 16, 4096, None).expect("in");
        assert_eq!(
            incoming.issue_outgoing().expect_err("in"),
            BlockTransferError::IdentityMismatch
        );
        let mut outgoing = BlockTransfer::outgoing_block1(key(), 16, 0, 4096).expect("out");
        assert_eq!(
            outgoing
                .accept_incoming(szx16(0, false), 8, 4096)
                .expect_err("out"),
            BlockTransferError::IdentityMismatch
        );
        let mut q_out = BlockTransfer::outgoing_q_block1(key(), 16, 0, 4096).expect("q out");
        assert_eq!(
            q_out.issue_outgoing().expect_err("q via classic"),
            BlockTransferError::IdentityMismatch
        );
        assert_eq!(
            outgoing.issue_q_outgoing().expect_err("classic via q"),
            BlockTransferError::IdentityMismatch
        );
    }

    #[test]
    fn q_block_out_of_order_within_window() {
        let mut t = BlockTransfer::incoming_q_block1(key(), szx16(2, false), 8, 4096, Some(40))
            .expect("num 2 first");
        assert_eq!(t.role(), BlockRole::IncomingQBlock1);
        assert!(t.is_q_block());
        assert_eq!(t.window_base(), 0);
        assert_eq!(t.filled(), 0);
        assert!(!t.is_complete());
        assert_eq!(t.accept_q_incoming(szx16(0, true), 16, 4096).expect("0"), 0);
        assert_eq!(t.filled(), 16);
        assert_eq!(t.next_num(), 1);
        assert_eq!(
            t.accept_q_incoming(szx16(1, true), 16, 4096).expect("1"),
            16
        );
        assert!(t.is_complete());
        assert_eq!(t.filled(), 40);
    }

    #[test]
    fn q_block_duplicate_and_outside_window() {
        let mut t =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, None).expect("0");
        assert_eq!(t.role(), BlockRole::IncomingQBlock2);
        assert_eq!(
            t.accept_q_incoming(szx16(0, true), 16, 4096)
                .expect_err("dup"),
            BlockTransferError::Duplicate
        );
        assert_eq!(
            t.accept_q_incoming(
                szx16(u32::from(BlockTransfer::MAX_PAYLOADS), true),
                16,
                4096
            )
            .expect_err("next window"),
            BlockTransferError::OutsideWindow
        );
    }

    #[test]
    fn q_block_advances_window_then_completes() {
        let last = u32::from(BlockTransfer::MAX_PAYLOADS) + 1;
        let expected = (last as usize) * 16 + 8;
        let mut t = BlockTransfer::incoming_q_block1(
            key(),
            szx16(0, true),
            16,
            4096,
            Some(expected as u32),
        )
        .expect("0");
        for n in 1..BlockTransfer::MAX_PAYLOADS {
            t.accept_q_incoming(szx16(u32::from(n), true), 16, 4096)
                .expect("window 0");
        }
        assert_eq!(t.window_base(), u32::from(BlockTransfer::MAX_PAYLOADS));
        assert_eq!(t.window_mask(), 0);
        assert!(!t.is_complete());
        t.accept_q_incoming(szx16(last, false), 8, 4096)
            .expect("final first");
        assert!(!t.is_complete());
        t.accept_q_incoming(
            szx16(u32::from(BlockTransfer::MAX_PAYLOADS), true),
            16,
            4096,
        )
        .expect("gap fill");
        assert!(t.is_complete());
        assert_eq!(t.filled(), expected);
    }

    #[test]
    fn deferred_q2_token_and_pending_numbers_share_the_binding_limit() {
        type Wide = crate::message::extended::Token<520>;
        let owner = Wide::new(&[0x41; 520]).unwrap();
        let key = BlockKey::new(owner, Endpoint::v4([192, 0, 2, 1], 5683));
        let mut transfer = BlockTransfer::outgoing_q_block2(key, 1024, 1, 1024).unwrap();
        let nums = [10, 11, 12, 13, 14, 15, 16, 17, 20];
        let exact = Wide::new(&[0x42; 512 - 36]).unwrap();
        let too_long = Wide::new(&[0x42; 512 - 36 + 1]).unwrap();
        let before = transfer;
        assert_eq!(transfer.stage_deferred_q2(too_long, 0, false, &nums), None);
        assert_eq!(transfer, before);
        for (token, jitter) in [(exact, 350), (owner, 900), (Wide::default(), 0)] {
            transfer.stage_deferred_q2(token, 0, true, &nums).unwrap();
            transfer.arm_deferred_q2(100, jitter);
            assert_eq!(transfer.deferred_q2_due(), Some(2450));
            assert_eq!(transfer.deferred_q2_token(), Some(token));
            let mut out = [0; 10];
            assert_eq!(
                transfer.take_deferred_q2(&mut out),
                Some((token, 0, true, 9))
            );
            assert_eq!(&out[..9], &nums);
            assert_eq!(transfer.deferred_q2_due(), None);
            assert_eq!(transfer.token(), owner);
            assert_eq!(transfer.szx(), 1);
        }
    }

    #[test]
    fn q1_deferred_repairs_preserve_the_full_num_range_and_capacity() {
        let source = [
            0, 1, 0xffff, 0x10000, 0x2ff01, 0x45678, 0xab123, 0xefedc, 0xfffff,
        ];
        for len in 1..=source.len() {
            let mut out = [0; BlockTransfer::MAX_PAYLOADS as usize];
            let packed = super::Q1Repairs::pack(&source[..len]).unwrap();
            assert_eq!(packed.unpack(&mut out), len);
            assert_eq!(out[..len], source[..len]);
        }
        assert_eq!(
            super::Q1Repairs::pack(&[0x100000]),
            Err(BlockTransferError::Overflow)
        );
        let mut t = BlockTransfer::outgoing_q_block1(key(), 480, 0, 4096).unwrap();
        t.set_q1_pacing(2345);
        assert_eq!(
            t.plan_q1_repairs(&[9, 11, 12, 13, 14, 15, 16, 17, 18, 20]),
            Ok((1, 10))
        );
        assert_eq!(t.plan_q1_repairs(&[11, 12]), Ok((0, 9)));
        let before = t;
        assert_eq!(t.plan_q1_repairs(&[19]), Err(BlockTransferError::Overflow));
        assert_eq!(t, before);
        assert_eq!(t.q_receive(), None);
        assert_eq!(t.q1_pacing_interval(), Some(2345));
        let mut out = [0; 10];
        assert_eq!(t.take_q1_repairs(&mut out), Ok(8));
        assert_eq!(out[..8], [11, 12, 13, 14, 15, 16, 17, 18]);
        assert_eq!(t.take_q1_repairs(&mut out), Ok(1));
        assert_eq!(out[0], 20);
        assert!(!t.has_q1_repairs());
        assert_eq!(t.q1_pacing_interval(), None);
    }

    #[test]
    fn outgoing_q_block1_pacing_preserves_unacknowledged_reissues() {
        let mut t = BlockTransfer::outgoing_q_block1(key(), 168, 0, 4096).unwrap();
        assert_eq!(t.pace_q_block1(), Err(BlockTransferError::Gap));
        for _ in 0..BlockTransfer::MAX_PAYLOADS {
            t.issue_q_outgoing().unwrap();
        }
        let before = t;
        t.pace_q_block1().unwrap();
        assert_eq!(t.window_base(), 10);
        assert_eq!(t.next_num(), before.next_num());
        assert_eq!(t.filled(), before.filled());
        assert!(!t.is_complete());
        assert_eq!(
            t.reissue_q_outgoing(0).unwrap(),
            before.reissue_q_outgoing(0).unwrap()
        );
        assert_eq!(t.pace_q_block1(), Err(BlockTransferError::Gap));
        assert_eq!(t.issue_q_outgoing().unwrap().0.num(), 10);
        assert_eq!(t.pace_q_block1(), Err(BlockTransferError::AlreadyComplete));
        assert!(t.reissue_q_outgoing(0).is_ok());
    }

    #[test]
    fn outgoing_q_block1_full_window_then_advance() {
        let body_len = usize::from(BlockTransfer::MAX_PAYLOADS) * 16 + 8;
        let mut t = BlockTransfer::outgoing_q_block1(key(), body_len, 0, 4096).expect("start");
        assert_eq!(t.role(), BlockRole::OutgoingQBlock1);
        assert!(t.role().is_outgoing());
        assert!(t.is_q_block());
        assert_eq!(t.window_base(), 0);
        assert_eq!(t.window_mask(), 0);

        for n in 0..BlockTransfer::MAX_PAYLOADS {
            let (b, off, len) = t.issue_q_outgoing().expect("window");
            assert_eq!(b.num(), u32::from(n));
            assert!(b.more());
            assert_eq!(off, usize::from(n) * 16);
            assert_eq!(len, 16);
        }
        assert_eq!(t.window_mask(), (1u16 << BlockTransfer::MAX_PAYLOADS) - 1);
        assert!(!t.is_complete());
        assert_eq!(
            t.issue_q_outgoing().expect_err("need ack"),
            BlockTransferError::OutsideWindow
        );

        let last = u32::from(BlockTransfer::MAX_PAYLOADS) - 1;
        t.ack_q_window(last).expect("continue");
        assert_eq!(t.window_base(), u32::from(BlockTransfer::MAX_PAYLOADS));
        assert_eq!(t.window_mask(), 0);

        let (last_b, last_off, last_len) = t.issue_q_outgoing().expect("final");
        assert_eq!(last_b.num(), u32::from(BlockTransfer::MAX_PAYLOADS));
        assert!(!last_b.more());
        assert_eq!(last_off, usize::from(BlockTransfer::MAX_PAYLOADS) * 16);
        assert_eq!(last_len, 8);
        assert!(t.is_complete());
        assert_eq!(
            t.issue_q_outgoing().expect_err("done"),
            BlockTransferError::AlreadyComplete
        );
    }

    #[test]
    fn outgoing_q_block2_continue_advances() {
        let body_len = usize::from(BlockTransfer::MAX_PAYLOADS) * 16 + 8;
        let mut t = BlockTransfer::outgoing_q_block2(key(), body_len, 0, 4096).expect("start");
        assert_eq!(t.role(), BlockRole::OutgoingQBlock2);
        for _ in 0..BlockTransfer::MAX_PAYLOADS {
            t.issue_q_outgoing().expect("window");
        }
        assert_eq!(
            t.ack_q_window(0).expect_err("not continue"),
            BlockTransferError::Gap
        );
        assert_eq!(
            t.ack_q_window(9).expect_err("q1-shaped"),
            BlockTransferError::Gap
        );
        t.ack_q_window(u32::from(BlockTransfer::MAX_PAYLOADS))
            .expect("continue");
        assert_eq!(t.window_base(), u32::from(BlockTransfer::MAX_PAYLOADS));
        let (last, _, len) = t.issue_q_outgoing().expect("final");
        assert_eq!(last.num(), u32::from(BlockTransfer::MAX_PAYLOADS));
        assert!(!last.more());
        assert_eq!(len, 8);
        assert!(t.is_complete());
    }

    #[test]
    fn outgoing_q_complete_body_szx16_and_szx1024() {
        let mut t16 = BlockTransfer::outgoing_q_block1(key(), 40, 0, 4096).expect("16");
        let (b0, _, _) = t16.issue_q_outgoing().expect("0");
        assert_eq!((b0.num(), b0.more(), b0.szx()), (0, true, 0));
        let (b1, _, _) = t16.issue_q_outgoing().expect("1");
        assert_eq!((b1.num(), b1.more()), (1, true));
        let (b2, off, len) = t16.issue_q_outgoing().expect("2");
        assert_eq!((b2.num(), b2.more(), off, len), (2, false, 32, 8));
        assert!(t16.is_complete());

        let mut t1024 = BlockTransfer::outgoing_q_block2(key(), 2048, 6, 4096).expect("1024");
        let (c0, _, len0) = t1024.issue_q_outgoing().expect("0");
        assert_eq!((c0.num(), c0.more(), c0.szx(), len0), (0, true, 6, 1024));
        let (c1, off1, len1) = t1024.issue_q_outgoing().expect("1");
        assert_eq!((c1.num(), c1.more(), off1, len1), (1, false, 1024, 1024));
        assert!(t1024.is_complete());
    }

    #[test]
    fn outgoing_q_rejects_body_past_capacity() {
        assert_eq!(
            BlockTransfer::outgoing_q_block1(key(), 4097, 6, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
        assert_eq!(
            BlockTransfer::outgoing_q_block2(key(), 4097, 6, 4096).expect_err("cap"),
            BlockTransferError::Overflow
        );
    }

    #[test]
    fn incoming_q1_known_size_mode_is_bounded_and_binding_layout_unchanged() {
        use super::RequestBinding;
        // Same fields as the previous binding: the new admission bit uses padding.
        #[allow(dead_code)]
        struct PreviousBinding {
            bytes: [u8; BlockTransfer::REQUEST_IDENTITY_BYTES],
            len: u16,
            if_none_match: Option<bool>,
        }
        assert_eq!(
            core::mem::size_of::<RequestBinding>(),
            core::mem::size_of::<PreviousBinding>()
        );
        assert_eq!(
            core::mem::align_of::<RequestBinding>(),
            core::mem::align_of::<PreviousBinding>()
        );
        for (ty, known) in [
            (crate::message::Type::Confirmable, false),
            (crate::message::Type::NonConfirmable, true),
        ] {
            let mut t =
                BlockTransfer::incoming_q_block1(key(), szx16(0, true), 16, 1024, Some(512))
                    .unwrap();
            // Low-level Q1 without a retained wire admission remains unchanged.
            assert_eq!(t.q_holes(), None);
            let mut wire = [0; 32];
            let n = crate::message::encode(
                &crate::message::Message::new(
                    ty,
                    crate::Code::PUT,
                    crate::message::MessageId::new(1),
                ),
                &mut wire,
            )
            .unwrap();
            t.request_binding = Some(
                RequestBinding::from_message(&crate::message::decode(&wire[..n]).unwrap(), 0)
                    .unwrap(),
            );
            assert_eq!(t.q_holes(), known.then_some((1, 0b11_1111_1110)));
            for num in 1..30 {
                t.accept_q_incoming(szx16(num, true), 16, 1024).unwrap();
            }
            assert_eq!(t.window_base(), 30);
            assert_eq!(t.q_holes(), known.then_some((30, 0b11)));
            t.accept_q_incoming(szx16(30, true), 16, 1024).unwrap();
            assert_eq!(t.q_holes(), known.then_some((31, 0b10)));
            t.accept_q_incoming(szx16(31, false), 16, 1024).unwrap();
            assert_eq!(t.q_holes(), None);
        }
    }

    #[test]
    fn incoming_q2_known_suffix_after_contiguous_prefix_needs_recovery() {
        let mut transfer =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, Some(40))
                .expect("first of three Q2 blocks");
        transfer.remember_q2_receive_mode(true);
        #[cfg(feature = "std")]
        std::println!(
            "native BlockTransfer bytes={}",
            core::mem::size_of_val(&transfer)
        );
        assert_eq!(
            transfer.q_holes(),
            Some((1, 0b0110)),
            "exact Q Size2 identifies the two missing suffix blocks"
        );
    }

    #[test]
    fn incoming_q2_suffix_mode_is_first_receive_and_unknown_mode_is_unchanged() {
        let initial =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, Some(40)).unwrap();
        assert_eq!(initial.q_holes(), None);
        let mut con = initial;
        con.remember_q2_receive_mode(false);
        con.remember_q2_receive_mode(true);
        con.note_q_receive(1);
        assert_eq!(con.q_holes(), None);
        assert_eq!(con.q_receive(), None);
        let mut non = initial;
        non.remember_q2_receive_mode(true);
        non.remember_q2_receive_mode(false);
        non.note_q_receive(1);
        assert_eq!(non.q_holes(), Some((1, 0b0110)));
        assert_eq!(non.q_receive().unwrap().next_timeout_ms(), 4001);
    }

    #[test]
    fn incoming_q2_suffix_work_stays_in_current_ten_payload_window() {
        let mut transfer =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, Some(512)).unwrap();
        transfer.remember_q2_receive_mode(true);
        assert_eq!(transfer.q_holes(), Some((1, 0b11_1111_1110)));
        for num in 1..30 {
            transfer
                .accept_q_incoming(szx16(num, true), 16, 4096)
                .unwrap();
        }
        assert_eq!(transfer.window_base(), 30);
        assert_eq!(transfer.window_mask(), 0);
        assert_eq!(transfer.q_holes(), Some((30, 0b0011)));
        transfer
            .accept_q_incoming(szx16(30, true), 16, 4096)
            .unwrap();
        assert_eq!(transfer.q_holes(), Some((31, 0b0010)));
        transfer
            .accept_q_incoming(szx16(31, false), 16, 4096)
            .unwrap();
        transfer.note_q_receive(5);
        assert!(transfer.is_complete());
        assert_eq!(transfer.q_holes(), None);
        assert_eq!(transfer.q_receive(), None);
    }

    #[test]
    fn incoming_q_holes_below_highest_and_before_m0() {
        let mut t =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, None).expect("0");
        assert_eq!(t.q_holes(), None);

        t.accept_q_incoming(szx16(2, true), 16, 4096).expect("2");
        let (first, mask) = t.q_holes().expect("gap");
        assert_eq!(first, 1);
        assert_eq!(mask, 0b0010);

        t.accept_q_incoming(szx16(1, true), 16, 4096).expect("fill");
        assert_eq!(t.q_holes(), None);

        let mut m0 = BlockTransfer::incoming_q_block1(key(), szx16(2, false), 8, 4096, Some(40))
            .expect("m0 first");
        let (first, mask) = m0.q_holes().expect("holes before m0");
        assert_eq!(first, 0);
        assert_eq!(mask, 0b0011);
        m0.accept_q_incoming(szx16(0, true), 16, 4096).expect("0");
        m0.accept_q_incoming(szx16(1, true), 16, 4096).expect("1");
        assert!(m0.is_complete());
        assert_eq!(m0.q_holes(), None);
    }

    #[test]
    fn incoming_q_receive_wait_arms_and_doubles() {
        let mut t =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, None).expect("0");
        t.note_q_receive(10);
        assert!(t.q_receive().is_none());
        t.accept_q_incoming(szx16(2, false), 8, 4096).expect("2");
        t.note_q_receive(10);
        let wait = t.q_receive().expect("armed");
        assert_eq!(wait.attempts(), 0);
        assert_eq!(
            wait.next_timeout_ms(),
            10 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS)
        );
        assert!(!wait.is_due(10));
        assert!(wait.is_due(10 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS)));
        let next = t
            .note_q_recover(10 + u64::from(QBlockTransmission::NON_RECEIVE_TIMEOUT_MS))
            .expect("double");
        assert_eq!(next.attempts(), 1);
        assert_eq!(
            next.timeout_ms(),
            QBlockTransmission::NON_RECEIVE_TIMEOUT_MS.saturating_mul(2)
        );
        t.accept_q_incoming(szx16(1, true), 16, 4096).expect("fill");
        t.note_q_receive(100);
        assert!(t.q_receive().is_none());
    }

    #[test]
    fn q_observe_reset_history_ages_independently_of_body_and_retries() {
        use crate::message::{MessageId, Transmission};
        let mut transfer = BlockTransfer::outgoing_q_block2(key(), 40, 0, 4096).unwrap();
        let life = u64::from(Transmission::NON_LIFETIME_MS);
        let old = MessageId::new(14);
        let last = MessageId::new(15);
        transfer.remember_q_observe(1, life * 3);
        transfer.record_q_observe_non(old, 0);
        transfer.remember_q_observe(1, life * 3);
        transfer.record_q_observe_non(last, 1);
        assert_eq!(transfer.matching_q_observe_mid(old, life - 1), Some(last));
        assert_eq!(transfer.matching_q_observe_mid(old, life), None);
        let fresh = MessageId::new(16);
        transfer.record_q_observe_non(fresh, life);
        assert_eq!(transfer.matching_q_observe_mid(last, life), None);
        assert_eq!(transfer.matching_q_observe_mid(fresh, life), Some(fresh));
        assert_eq!(transfer.terminal_deadline(), Some(life * 3));
    }

    #[test]
    fn q_observe_reset_history_preserves_gaps_wrap_and_expiry() {
        use crate::message::MessageId;
        let mut transfer = BlockTransfer::outgoing_q_block2(key(), 40, 0, 4096).unwrap();
        transfer.remember_q_observe(1, 100);
        transfer.request_binding = Some(super::RequestBinding::empty_upload());
        let id = MessageId::new;
        transfer.record_q_observe_non(id(65534), 0);
        transfer.record_q_observe_non(id(65535), 0);
        transfer.record_q_observe_non(id(0), 0);
        // MIDs 1 and 2 belong to another exchange and a non-Observe repair,
        // neither of which enters Observe Reset history.
        assert_eq!(transfer.q_observe_last_mid(), Some(id(0)));
        transfer.record_q_observe_non(id(64), 0);
        for sent in [65534, 65535, 0, 64] {
            assert_eq!(transfer.matching_q_observe_mid(id(sent), 99), Some(id(64)));
            assert_eq!(transfer.matching_q_observe_mid(id(sent), 100), None);
        }
        for unknown in [65533, 1, 2, 3, 63, 65] {
            assert_eq!(transfer.matching_q_observe_mid(id(unknown), 99), None);
        }
        let space = transfer.q2_repair_space().unwrap();
        space.fill(0xff);
        let len = space.len() as u16;
        transfer.set_q2_repair_len(len);
        transfer.record_q_observe_non(id(80), 0);
        assert!(
            transfer
                .q2_repair()
                .unwrap()
                .iter()
                .all(|byte| *byte == 0xff)
        );
        transfer.set_q2_repair_len(0);
        assert_eq!(transfer.matching_q_observe_mid(id(65534), 99), None);
        assert_eq!(transfer.matching_q_observe_mid(id(64), 99), None);
        assert_eq!(transfer.matching_q_observe_mid(id(80), 99), Some(id(80)));
    }

    #[test]
    fn outgoing_q_reissue_reads_body_without_window_change() {
        let mut t = BlockTransfer::outgoing_q_block2(key(), 40, 0, 4096).expect("start");
        t.issue_q_outgoing().expect("0");
        t.issue_q_outgoing().expect("1");
        t.issue_q_outgoing().expect("2");
        assert!(t.is_complete());
        let mask = t.window_mask();
        let (b, off, len) = t.reissue_q_outgoing(1).expect("reissue");
        assert_eq!((b.num(), b.more(), b.szx(), off, len), (1, true, 0, 16, 16));
        assert_eq!(t.window_mask(), mask);
        assert_eq!(
            t.reissue_q_outgoing(3).expect_err("past body"),
            BlockTransferError::Gap
        );
        let incoming =
            BlockTransfer::incoming_q_block2(key(), szx16(0, true), 16, 4096, None).expect("in");
        assert_eq!(
            incoming.reissue_q_outgoing(0).expect_err("in"),
            BlockTransferError::IdentityMismatch
        );
    }

    #[test]
    fn body_tag_absent_empty_and_present() {
        assert!(BodyTag::ABSENT.is_absent());
        assert_eq!(BodyTag::ABSENT.as_slice(), None);
        assert!(!BodyTag::EMPTY.is_absent());
        assert_eq!(BodyTag::EMPTY.as_slice(), Some(&b""[..]));
        let tag = BodyTag::new(b"etag12").expect("tag");
        assert_eq!(tag.as_slice(), Some(&b"etag12"[..]));
        assert_eq!(BodyTag::new(&[0; 9]), Err(ValueError::OpaqueLength));
        assert_eq!(BodyTag::from_first(None).expect("absent"), BodyTag::ABSENT);
        assert_eq!(
            BodyTag::from_first(Some(b"ab")).expect("first").as_slice(),
            Some(&b"ab"[..])
        );
        let a = BlockKey::new(key().token(), key().endpoint());
        let b = a.with_identity(tag);
        assert_ne!(a, b);
        assert_eq!(b.identity(), tag);
        assert!(a.identity().is_absent());
    }

    #[test]
    fn bert_incoming_multi_block_then_final() {
        let expected = 3072 + 5120 + 4711;
        let mut t = BlockTransfer::incoming_block1(
            key(),
            BlockValue::bert(0, true).expect("bert"),
            3072,
            16384,
            Some(expected as u32),
        )
        .expect("3072");
        assert!(t.is_bert());
        assert_eq!(t.szx(), BlockValue::SZX_BERT);
        assert_eq!(t.filled(), 3072);
        assert_eq!(t.next_num(), 3);
        assert!(!t.is_complete());
        assert_eq!(
            t.accept_incoming(BlockValue::bert(3, true).expect("bert"), 5120, 16384)
                .expect("5120"),
            3072
        );
        assert_eq!(t.next_num(), 8);
        assert_eq!(
            t.accept_incoming(BlockValue::bert(8, false).expect("bert"), 4711, 16384)
                .expect("final"),
            8192
        );
        assert!(t.is_complete());
        assert_eq!(t.filled(), expected);
    }

    #[test]
    fn bert_incoming_rejects_non_multiple_and_szx_mix() {
        assert_eq!(
            BlockTransfer::incoming_block1(
                key(),
                BlockValue::bert(0, true).expect("bert"),
                2048 + 1,
                8192,
                None
            )
            .expect_err("not multiple"),
            BlockTransferError::PayloadLength
        );
        let mut t = BlockTransfer::incoming_block1(
            key(),
            BlockValue::bert(0, true).expect("bert"),
            1024,
            4096,
            None,
        )
        .expect("first");
        let classic = BlockValue::from_size(1, false, 1024).expect("szx6");
        assert_eq!(
            t.accept_incoming(classic, 1024, 4096).expect_err("mix"),
            BlockTransferError::SzxMismatch
        );
        assert_eq!(
            BlockTransfer::incoming_q_block1(
                key(),
                BlockValue::bert(0, true).expect("bert"),
                1024,
                4096,
                None
            )
            .expect_err("q bert"),
            BlockTransferError::Value(ValueError::IllegalSzx)
        );
    }

    #[test]
    fn bert_outgoing_caps_payload_and_advances_num() {
        let mut t =
            BlockTransfer::outgoing_block2(key(), 8192 + 16384 + 5683, 7, 32768).expect("start");
        assert!(t.is_bert());
        let (b0, off0, len0) = t.issue_bert_outgoing(8192).expect("first");
        assert!(b0.is_bert());
        assert_eq!((b0.num(), b0.more(), off0, len0), (0, true, 0, 8192));
        assert_eq!(t.next_num(), 8);
        let (b1, off1, len1) = t.issue_bert_outgoing(16384).expect("16384");
        assert_eq!((b1.num(), b1.more(), off1, len1), (8, true, 8192, 16384));
        assert_eq!(t.next_num(), 24);
        let (b2, off2, len2) = t.issue_bert_outgoing(8192).expect("final");
        assert_eq!((b2.num(), b2.more(), off2, len2), (24, false, 24576, 5683));
        assert!(t.is_complete());
        assert_eq!(
            t.issue_bert_outgoing(1024).expect_err("done"),
            BlockTransferError::AlreadyComplete
        );
    }

    #[test]
    fn bert_outgoing_rejects_q_and_too_small_max() {
        assert_eq!(
            BlockTransfer::outgoing_q_block1(key(), 2048, 7, 4096).expect_err("q"),
            BlockTransferError::Value(ValueError::IllegalSzx)
        );
        let mut t = BlockTransfer::outgoing_block1(key(), 4096, 7, 4096).expect("bert");
        assert_eq!(
            t.issue_bert_outgoing(500).expect_err("tiny"),
            BlockTransferError::PayloadLength
        );
        let (b, _, len) = t.issue_outgoing().expect("whole remaining");
        assert!(b.is_bert());
        assert!(!b.more());
        assert_eq!(len, 4096);
    }

    #[test]
    fn q_set_completion_remembers_only_the_finishing_block() {
        let mut transfer =
            BlockTransfer::incoming_q_block1(key(), szx16(9, true), 16, 4096, Some(176))
                .expect("first");
        for num in (0..9).rev() {
            transfer
                .accept_q_incoming(szx16(num, true), 16, 4096)
                .expect("fill");
        }
        assert_eq!(transfer.window_base(), 10);
        assert_eq!(transfer.window_mask(), 0);
        assert_eq!(transfer.q_continue_for(0), Some(9));
        assert_eq!(transfer.q_continue_for(9), None);
        assert_eq!(
            transfer.accept_q_incoming(szx16(0, true), 16, 4096),
            Err(BlockTransferError::Duplicate)
        );
    }
}
