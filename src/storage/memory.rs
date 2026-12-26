//! `no_std` [`Memory`] backend: typed arrays sized by [`MemoryProfile`].

use super::Access;
use super::AccessMut;
use super::BodySlots;
use super::DatagramSlots;
use super::DedupEntry;
use super::DedupKey;
use super::DedupSlots;
use super::Endpoint;
use super::ExchangeEntry;
use super::ExchangeKey;
use super::Exchanges;
use super::ObserveInterest;
use super::ObserveKey;
use super::ObserveSlots;
use super::PendingCon;
use super::PendingCons;
use super::Retransmit;
use super::SlotError;
use super::SlotId;
use super::SlotPool;
use super::Storage;
use super::block::{BlockKey, BlockProgress, BlockRole, BlockTransfer, BodyOps, OutgoingBlock};
use super::capacities::{Capacities, bytes_ok};
use super::exchange::ExchangeStore;
use super::pending::{PendingRto, next_due_slot, peer_at_nstart, record_admission};
use super::pool::DatagramBytes;
use super::table::{DedupStore, ObserveStore};
use crate::error::BlockTransferError;
use crate::message::{BlockValue, MessageId};

/// Named associated constants for the areas present in [`Memory`].
///
/// Not positional const generics on [`Memory`]. Body constants and body array
/// types are used only when block-wise is enabled
/// ([`Memory<P, WithBodies<P>>`]). `.block_wise(false)` does not allocate body
/// arrays; do not use `0` as “disabled.”
///
/// Concrete array types (`RxDatagram`, …) carry the same numbers as the
/// constants. That is how `Memory<P>` owns `[T; N]` on stable Rust without
/// positional const generics on the engine type.
///
/// Numbers for the shipped profiles: [`crate::profiles`].
pub trait MemoryProfile {
    /// Owned token representation used by every token-bearing pool.
    type Token: crate::message::OwnedToken;
    /// Incoming Datagram Pool occupancy.
    const RX_DATAGRAM_SLOTS: usize;
    /// Bytes in each RX datagram slot.
    const RX_DATAGRAM_BYTES: usize;
    /// Outgoing Datagram Pool occupancy.
    const TX_DATAGRAM_SLOTS: usize;
    /// Bytes in each TX datagram slot.
    const TX_DATAGRAM_BYTES: usize;
    /// Dedup table occupancy.
    const DEDUP_ENTRIES: usize;
    /// Observe interest table occupancy.
    const OBSERVE_ENTRIES: usize;
    /// Incoming Body Pool occupancy. Used only when block-wise is enabled.
    const RX_BODY_SLOTS: usize;
    /// Complete-body bytes in each RX body slot (multiple of 1024 when enabled).
    const RX_BODY_BYTES: usize;
    /// Outgoing Body Pool occupancy. Used only when block-wise is enabled.
    const TX_BODY_SLOTS: usize;
    /// Complete-body bytes in each TX body slot (multiple of 1024 when enabled).
    const TX_BODY_BYTES: usize;

    /// Incoming Datagram Pool array type (`DatagramPool<SLOTS, BYTES>`).
    type RxDatagram: SlotPool + Default;
    /// Outgoing Datagram Pool array type.
    type TxDatagram: SlotPool + Default;
    /// Incoming Body Pool array type. Instantiated only with [`WithBodies`].
    type RxBody: SlotPool + Default;
    /// Outgoing Body Pool array type. Instantiated only with [`WithBodies`].
    type TxBody: SlotPool + Default;
    /// Dedup table array type.
    type Dedup: SlotPool + Default;
    /// Observe interest table array type.
    type Observe: SlotPool + Default;
    /// Outstanding-request table. Sized from [`Self::TX_DATAGRAM_SLOTS`].
    type Exchange: SlotPool + Default;
    /// Stack scratch for one RX datagram copy ([`crate::storage::DatagramScratch`]
    /// of [`Self::RX_DATAGRAM_BYTES`]).
    type RxScratch: Default + AsRef<[u8]> + AsMut<[u8]>;
    /// Resident initialized byte backing for reusable App dispatch scratch.
    /// Independent of temporary scratch auto-traits; validate both slice capacities.
    type ResidentRxScratch: super::ResidentScratch;
    /// Stack scratch for one TX datagram copy ([`crate::storage::DatagramScratch`]
    /// of [`Self::TX_DATAGRAM_BYTES`]).
    type TxScratch: Default + AsRef<[u8]> + AsMut<[u8]>;
}

/// Selects [`Memory`] vs [`Memory<P, WithBodies<P>>`] from a const `block_wise` flag.
///
/// [`crate::App`] uses this so `.block_wise::<false>()` stores only
/// [`Memory<P>`] — not an enum padded to the WithBodies layout.
pub trait MemoryLayout<const BLOCK_WISE: bool>: MemoryProfile {
    /// Engine storage for this `block_wise` flag.
    type Store: Storage<Token = Self::Token>
        + DatagramSlots
        + PendingCons
        + ObserveSlots
        + BodySlots
        + Exchanges
        + DedupSlots
        + Default;
}

impl<P> MemoryLayout<false> for P
where
    P: MemoryProfile,
    Memory<P>: Storage<Token = P::Token>
        + DatagramSlots
        + PendingCons
        + ObserveSlots
        + BodySlots
        + Exchanges
        + DedupSlots,
{
    type Store = Memory<P>;
}

impl<P> MemoryLayout<true> for P
where
    P: MemoryProfile,
    Memory<P, WithBodies<P>>: Storage<Token = P::Token>
        + DatagramSlots
        + PendingCons
        + ObserveSlots
        + BodySlots
        + Exchanges
        + DedupSlots,
{
    type Store = Memory<P, WithBodies<P>>;
}

/// Marker: [`Memory`] has no body pools.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NoBodies;

/// RX/TX body arrays owned by [`Memory<P, WithBodies<P>>`].
pub struct WithBodies<P: MemoryProfile> {
    rx: P::RxBody,
    tx: P::TxBody,
}

impl<P: MemoryProfile> WithBodies<P> {
    fn new() -> Self {
        debug_assert!(P::RX_BODY_SLOTS > 0 && P::TX_BODY_SLOTS > 0);
        debug_assert!(P::RX_BODY_BYTES > 0 && P::TX_BODY_BYTES > 0);
        debug_assert!(bytes_ok(P::RX_BODY_BYTES) && bytes_ok(P::TX_BODY_BYTES));
        Self {
            rx: P::RxBody::default(),
            tx: P::TxBody::default(),
        }
    }
}

/// `no_std` backend: typed arrays for the areas present in Storage.
///
/// `Memory<P>` has datagram pools and tables only. `Memory<P, WithBodies<P>>`
/// also owns RX/TX body pools. This is not a carved byte slab.
///
/// Body accessors exist only on the [`WithBodies`] variant:
///
/// ```compile_fail
/// fn no_body_method(m: &coaptic::storage::Memory<coaptic::profiles::Default>) {
///     let _ = m.rx_body();
/// }
/// ```
///
/// Includes one inline `usize` cursor for due-CON selection, independent of
/// each pool's acquisition cursor. It adds no per-slot or heap storage.
pub struct Memory<P: MemoryProfile, B = NoBodies> {
    retransmit_cursor: usize,
    rx: P::RxDatagram,
    tx: P::TxDatagram,
    dedup: P::Dedup,
    observe: P::Observe,
    exchange: P::Exchange,
    #[allow(dead_code)]
    bodies: B,
}

impl<P: MemoryProfile> Memory<P> {
    /// Datagram pools and tables only. No body RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            retransmit_cursor: 0,
            rx: P::RxDatagram::default(),
            tx: P::TxDatagram::default(),
            dedup: P::Dedup::default(),
            observe: P::Observe::default(),
            exchange: P::Exchange::default(),
            bodies: NoBodies,
        }
    }

    /// Construct [`Memory<P, WithBodies<P>>`] using the profile’s body types.
    #[must_use]
    pub fn with_block_wise() -> Memory<P, WithBodies<P>> {
        Memory::<P, WithBodies<P>>::new()
    }
}

impl<P: MemoryProfile> Memory<P, WithBodies<P>> {
    /// Datagram pools, tables, and RX/TX body pools from the profile.
    #[must_use]
    pub fn new() -> Self {
        Self {
            retransmit_cursor: 0,
            rx: P::RxDatagram::default(),
            tx: P::TxDatagram::default(),
            dedup: P::Dedup::default(),
            observe: P::Observe::default(),
            exchange: P::Exchange::default(),
            bodies: WithBodies::new(),
        }
    }
}

impl<P: MemoryProfile> Default for Memory<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: MemoryProfile> Default for Memory<P, WithBodies<P>> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: MemoryProfile, B> Memory<P, B> {
    /// Incoming Datagram Pool.
    #[must_use]
    pub fn rx_datagram(&self) -> &P::RxDatagram {
        &self.rx
    }

    /// Incoming Datagram Pool (mutable).
    pub fn rx_datagram_mut(&mut self) -> &mut P::RxDatagram {
        &mut self.rx
    }

    /// Outgoing Datagram Pool.
    #[must_use]
    pub fn tx_datagram(&self) -> &P::TxDatagram {
        &self.tx
    }

    /// Outgoing Datagram Pool (mutable).
    pub fn tx_datagram_mut(&mut self) -> &mut P::TxDatagram {
        &mut self.tx
    }

    /// Dedup table.
    #[must_use]
    pub fn dedup(&self) -> &P::Dedup {
        &self.dedup
    }

    /// Dedup table (mutable).
    pub fn dedup_mut(&mut self) -> &mut P::Dedup {
        &mut self.dedup
    }

    /// Observe interest table.
    #[must_use]
    pub fn observe(&self) -> &P::Observe {
        &self.observe
    }

    /// Observe interest table (mutable).
    pub fn observe_mut(&mut self) -> &mut P::Observe {
        &mut self.observe
    }

    /// Outstanding-request table (Token + remote [`Endpoint`]).
    #[must_use]
    pub fn exchange(&self) -> &P::Exchange {
        &self.exchange
    }

    /// Outstanding-request table (mutable).
    pub fn exchange_mut(&mut self) -> &mut P::Exchange {
        &mut self.exchange
    }
}

impl<P: MemoryProfile> Memory<P, WithBodies<P>> {
    /// Incoming Body Pool. Present only on [`WithBodies`] storage.
    #[must_use]
    pub fn rx_body(&self) -> &P::RxBody {
        &self.bodies.rx
    }

    /// Incoming Body Pool (mutable).
    pub fn rx_body_mut(&mut self) -> &mut P::RxBody {
        &mut self.bodies.rx
    }

    /// Outgoing Body Pool. Present only on [`WithBodies`] storage.
    #[must_use]
    pub fn tx_body(&self) -> &P::TxBody {
        &self.bodies.tx
    }

    /// Outgoing Body Pool (mutable).
    pub fn tx_body_mut(&mut self) -> &mut P::TxBody {
        &mut self.bodies.tx
    }
}

macro_rules! impl_common_storage {
    () => {
        fn rx_datagram(&mut self) -> &mut dyn SlotPool {
            &mut self.rx
        }

        fn tx_datagram(&mut self) -> &mut dyn SlotPool {
            &mut self.tx
        }

        fn dedup(&mut self) -> &mut dyn SlotPool {
            &mut self.dedup
        }

        fn observe(&mut self) -> &mut dyn SlotPool {
            &mut self.observe
        }
    };
}

impl<P: MemoryProfile> Storage for Memory<P> {
    type Token = P::Token;
    fn capacities(&self) -> Capacities {
        Capacities::from_profile::<P>()
    }

    impl_common_storage!();

    fn rx_body(&mut self) -> Option<&mut dyn SlotPool> {
        None
    }

    fn tx_body(&mut self) -> Option<&mut dyn SlotPool> {
        None
    }
}

impl<P: MemoryProfile> Storage for Memory<P, WithBodies<P>> {
    type Token = P::Token;
    fn capacities(&self) -> Capacities {
        Capacities::from_profile::<P>().with_block_wise::<P>()
    }

    impl_common_storage!();

    fn rx_body(&mut self) -> Option<&mut dyn SlotPool> {
        Some(&mut self.bodies.rx)
    }

    fn tx_body(&mut self) -> Option<&mut dyn SlotPool> {
        Some(&mut self.bodies.tx)
    }
}

impl<P: MemoryProfile, B> DatagramSlots for Memory<P, B>
where
    P::RxDatagram: DatagramBytes,
    P::TxDatagram: DatagramBytes,
{
    const RX_DATAGRAM_BYTES: usize = P::RX_DATAGRAM_BYTES;
    const TX_DATAGRAM_BYTES: usize = P::TX_DATAGRAM_BYTES;
    type RxScratch = P::RxScratch;
    type ResidentRxScratch = P::ResidentRxScratch;
    type TxScratch = P::TxScratch;

    fn rx_payload(&self, id: SlotId) -> Option<&[u8]> {
        DatagramBytes::payload(&self.rx, id)
    }

    fn tx_payload(&self, id: SlotId) -> Option<&[u8]> {
        DatagramBytes::payload(&self.tx, id)
    }

    fn rx_payload_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        DatagramBytes::payload_mut(&mut self.rx, id)
    }

    fn tx_payload_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        DatagramBytes::payload_mut(&mut self.tx, id)
    }

    fn set_rx_len(&mut self, id: SlotId, len: usize) -> Result<(), SlotError> {
        DatagramBytes::set_len(&mut self.rx, id, len)
    }

    fn set_tx_len(&mut self, id: SlotId, len: usize) -> Result<(), SlotError> {
        DatagramBytes::set_len(&mut self.tx, id, len)
    }

    fn rx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        DatagramBytes::endpoint(&self.rx, id)
    }

    fn tx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        DatagramBytes::endpoint(&self.tx, id)
    }

    fn set_rx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        DatagramBytes::set_endpoint(&mut self.rx, id, endpoint)
    }

    fn set_tx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        DatagramBytes::set_endpoint(&mut self.tx, id, endpoint)
    }

    fn tx_pending_mid(&self, id: SlotId) -> Option<MessageId> {
        DatagramBytes::pending_mid(&self.tx, id)
    }

    fn tx_con_started(&self, id: SlotId) -> Option<bool> {
        self.tx.pending_rto(id).map(PendingRto::is_started)
    }

    fn set_tx_pending(&mut self, id: SlotId, message_id: MessageId) -> Result<(), SlotError> {
        DatagramBytes::set_pending_mid(&mut self.tx, id, message_id)
    }

    fn clear_tx_pending(&mut self, id: SlotId) -> Result<(), SlotError> {
        DatagramBytes::clear_pending_mid(&mut self.tx, id)
    }

    fn lookup_tx_pending(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        DatagramBytes::lookup_pending(&self.tx, message_id, endpoint)
    }

    fn access_rx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        DatagramBytes::access(&mut self.rx, id)
    }

    fn access_tx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        DatagramBytes::access(&mut self.tx, id)
    }

    fn access_tx_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        DatagramBytes::access_mut(&mut self.tx, id)
    }
}

const _: () = {
    assert!(<Memory<super::profiles::Default> as DatagramSlots>::RX_DATAGRAM_BYTES == 1472);
    assert!(<Memory<super::profiles::Constrained> as DatagramSlots>::RX_DATAGRAM_BYTES == 1152);
    assert!(<Memory<super::profiles::Constrained> as DatagramSlots>::TX_DATAGRAM_BYTES == 1152);
};

impl<P: MemoryProfile, B> PendingCons for Memory<P, B>
where
    P::TxDatagram: DatagramBytes + SlotPool,
{
    fn replace_pending_con(
        &mut self,
        expected: PendingCon,
        bytes: &[u8],
    ) -> Result<PendingCon, super::PendingReplaceError> {
        self.tx.replace_pending(expected, bytes)
    }

    fn reserve_pending_con(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
        message_id: MessageId,
    ) -> Option<PendingCon> {
        if !self.tx.is_occupied(id) {
            return None;
        }
        if let Some(current) = self.pending_con(id) {
            return (!current.rto().is_started()
                && current.message_id() == message_id
                && current.endpoint() == endpoint)
                .then_some(current);
        }
        if self.tx.has_pending()
            && peer_at_nstart(self.tx.slot_count(), endpoint, |sid| {
                self.pending_con(sid).map(PendingCon::endpoint)
            })
        {
            return None;
        }
        DatagramBytes::set_endpoint(&mut self.tx, id, endpoint).ok()?;
        DatagramBytes::set_pending(&mut self.tx, id, message_id, PendingRto::reserved()).ok()?;
        self.pending_con(id)
    }

    fn commit_pending_con(
        &mut self,
        expected: PendingCon,
        now_ms: u64,
        jitter_ms: u32,
    ) -> Option<PendingCon> {
        if expected.rto().is_started() || self.pending_con(expected.tx_slot()) != Some(expected) {
            return None;
        }
        DatagramBytes::set_pending(
            &mut self.tx,
            expected.tx_slot(),
            expected.message_id(),
            PendingRto::new(now_ms, jitter_ms),
        )
        .ok()?;
        self.pending_con(expected.tx_slot())
    }

    fn cancel_pending_con(&mut self, expected: PendingCon) -> bool {
        if expected.rto().is_started() || self.pending_con(expected.tx_slot()) != Some(expected) {
            return false;
        }
        DatagramBytes::clear_pending_mid(&mut self.tx, expected.tx_slot()).is_ok()
    }

    fn record_pending_con(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
        message_id: MessageId,
        now_ms: u64,
        jitter_ms: u32,
    ) -> Option<SlotId> {
        if !self.tx.is_occupied(id) {
            return None;
        }
        let existing = self.pending_con(id);
        if existing.is_some_and(|pending| !pending.rto().is_started()) {
            return None;
        }
        if !record_admission(existing, message_id, endpoint, || {
            self.tx.has_pending()
                && peer_at_nstart(self.tx.slot_count(), endpoint, |sid| {
                    self.pending_con(sid).map(PendingCon::endpoint)
                })
        })? {
            return Some(id);
        }
        DatagramBytes::set_endpoint(&mut self.tx, id, endpoint).ok()?;
        DatagramBytes::set_pending(
            &mut self.tx,
            id,
            message_id,
            PendingRto::new(now_ms, jitter_ms),
        )
        .ok()?;
        Some(id)
    }

    fn lookup_pending_con(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        DatagramBytes::lookup_pending(&self.tx, message_id, endpoint)
    }

    fn take_pending_con(&mut self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        let id = DatagramBytes::lookup_pending(&self.tx, message_id, endpoint)?;
        DatagramBytes::clear_pending_mid(&mut self.tx, id).ok()?;
        Some(id)
    }

    fn take_pending_con_at(
        &mut self,
        id: SlotId,
        message_id: MessageId,
        endpoint: Endpoint,
    ) -> Option<SlotId> {
        if self.pending_con(id).is_some_and(|p| {
            p.message_id() == message_id && p.endpoint() == endpoint && p.rto().is_started()
        }) && DatagramBytes::clear_pending_mid(&mut self.tx, id).is_ok()
        {
            return Some(id);
        }
        self.take_pending_con(message_id, endpoint)
    }

    fn pending_con(&self, id: SlotId) -> Option<PendingCon> {
        let message_id = DatagramBytes::pending_mid(&self.tx, id)?;
        let endpoint = DatagramBytes::endpoint(&self.tx, id)?;
        let rto = DatagramBytes::pending_rto(&self.tx, id)?;
        Some(PendingCon::new(message_id, endpoint, id).with_rto(rto))
    }

    fn has_pending_cons(&self) -> bool {
        DatagramBytes::has_pending(&self.tx)
    }

    fn pending_con_count(&self) -> Option<usize> {
        Some(DatagramBytes::pending_count(&self.tx))
    }

    fn peek_retransmit(&self, now_ms: u64) -> Option<PendingCon> {
        if !DatagramBytes::has_pending(&self.tx) {
            return None;
        }
        let due = next_due_slot(self.tx.slot_count(), self.retransmit_cursor, now_ms, |id| {
            self.pending_con(id)
        })?;
        self.pending_con(due.id)
    }

    fn commit_retransmit(&mut self, expected: PendingCon, now_ms: u64) -> Option<Retransmit> {
        if self.pending_con(expected.tx_slot()) != Some(expected) {
            return None;
        }
        let due = super::pending::due_snapshot(expected, now_ms)?;
        match due.mark {
            Some(mark) => {
                DatagramBytes::set_pending(&mut self.tx, due.id, mark.message_id, mark.rto).ok()?;
            }
            None => {
                DatagramBytes::clear_pending_mid(&mut self.tx, due.id).ok()?;
            }
        }
        self.retransmit_cursor = due.id.index() + 1;
        Some(due.event)
    }

    fn poll_retransmit(&mut self, now_ms: u64) -> Option<Retransmit> {
        let expected = self.peek_retransmit(now_ms)?;
        self.commit_retransmit(expected, now_ms)
    }
}

impl<P: MemoryProfile, B> DedupSlots for Memory<P, B>
where
    P::Dedup: DedupStore,
    P::TxDatagram: DatagramBytes,
{
    fn try_store_app_dedup(&mut self, entry: DedupEntry) -> Option<bool> {
        let tx = &mut self.tx;
        let skip = entry.tx_pin();
        self.dedup.try_store_app(entry, |pin| {
            if Some(pin) != skip {
                let _ = tx.release(pin);
            }
        })
    }

    fn try_store_app_dedup_reply(
        &mut self,
        key: DedupKey,
        due_ms: u64,
        replay: Option<&[u8]>,
        tx_pin: Option<SlotId>,
    ) -> Option<bool> {
        let tx = &mut self.tx;
        self.dedup
            .try_store_app_reply(key, due_ms, replay, tx_pin, |pin| {
                if Some(pin) != tx_pin {
                    let _ = tx.release(pin);
                }
            })
    }

    fn try_store_app_dedup_tx(
        &mut self,
        tx_slot: SlotId,
        key: DedupKey,
        due_ms: u64,
    ) -> Option<(bool, bool)> {
        if !self.tx.is_occupied(tx_slot) || self.tx.is_pinned(tx_slot) {
            return None;
        }
        let len = self.tx.payload(tx_slot)?.len();
        if len == 0 {
            return Some((false, false));
        }
        let inline = len <= DedupEntry::REPLAY_MAX;
        self.dedup
            .try_store_app_from_tx(key, due_ms, inline, tx_slot, &mut self.tx)
    }

    fn try_expire_dedup(&mut self, now_ms: u64) -> bool {
        let tx = &mut self.tx;
        self.dedup.try_expire(now_ms, |pin| {
            let _ = tx.release(pin);
        })
    }

    fn dedup_expiry_check(&self, now_ms: u64) -> super::DedupExpiry {
        self.dedup.expiry_check(now_ms)
    }

    fn finish_dedup_expiry(&mut self, lower_bound_ms: u64) {
        self.dedup.finish_expiry(lower_bound_ms);
    }

    fn insert_dedup(&mut self, entry: DedupEntry) -> Option<SlotId> {
        self.dedup.insert(entry)
    }

    fn lookup_dedup(&self, key: DedupKey) -> Option<SlotId> {
        self.dedup.lookup(key)
    }

    fn remove_dedup(&mut self, key: DedupKey) -> bool {
        self.dedup.remove(key)
    }

    fn dedup_entry_ref(&self, id: SlotId) -> Option<&DedupEntry> {
        self.dedup.entry_ref(id)
    }

    fn dedup_occupied_count(&self) -> Option<usize> {
        Some(self.dedup.occupied_count())
    }
}

impl<P: MemoryProfile, B> Exchanges for Memory<P, B>
where
    P::Exchange: ExchangeStore<P::Token>,
    Self: Storage<Token = P::Token>,
{
    fn insert_exchange(&mut self, entry: ExchangeEntry<P::Token>) -> Option<SlotId> {
        self.exchange.insert(entry)
    }

    fn lookup_exchange(&self, key: ExchangeKey<P::Token>) -> Option<SlotId> {
        self.exchange.lookup(key)
    }

    fn take_exchange(&mut self, key: ExchangeKey<P::Token>) -> Option<ExchangeEntry<P::Token>> {
        self.exchange.take(key)
    }

    fn exchange_entry(&self, id: SlotId) -> Option<ExchangeEntry<P::Token>> {
        self.exchange.entry(id)
    }

    fn exchange_occupied_count(&self) -> Option<usize> {
        Some(self.exchange.exchange_count())
    }
}

impl<P: MemoryProfile, B> ObserveSlots for Memory<P, B>
where
    P::Observe: ObserveStore<P::Token>,
    Self: Storage<Token = P::Token>,
{
    fn replace_observe_con(
        &mut self,
        pending: PendingCon,
        original: ObserveInterest<P::Token>,
        replacement: ObserveInterest<P::Token>,
        bytes: &[u8],
    ) -> Result<(), super::PendingReplaceError>
    where
        Self: PendingCons,
    {
        let id = super::table::validate_observe_replacement(
            self,
            pending,
            original,
            replacement,
            bytes,
        )?;
        self.replace_pending_con(pending, bytes)?;
        // ObserveStore is private: the owned table cannot fail an occupied-row
        // write while this exclusive borrow retains the validated row.
        self.observe
            .set_entry(id, replacement)
            .expect("validated occupied Observe row");
        Ok(())
    }
    fn insert_observe(&mut self, interest: ObserveInterest<P::Token>) -> Option<SlotId> {
        self.observe.insert(interest)
    }

    fn lookup_observe(&self, key: ObserveKey<P::Token>) -> Option<SlotId> {
        self.observe.lookup(key)
    }

    fn observe_occupied_count(&self) -> Option<usize> {
        Some(self.observe.occupied_count())
    }

    fn remove_observe(&mut self, key: ObserveKey<P::Token>) -> bool {
        self.observe.remove(key)
    }

    fn take_observe(&mut self, key: ObserveKey<P::Token>) -> Option<ObserveInterest<P::Token>> {
        self.observe.take(key)
    }

    fn observe_interest(&self, id: SlotId) -> Option<ObserveInterest<P::Token>> {
        self.observe.entry_ref(id).copied()
    }

    fn with_observe_interest<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&ObserveInterest<P::Token>) -> R,
    ) -> Option<R> {
        self.observe.entry_ref(id).map(read)
    }

    fn signal_observe(&mut self, key: ObserveKey<P::Token>) -> Option<SlotId> {
        let id = self.observe.lookup(key)?;
        self.observe.entry_mut(id)?.mark_due();
        Some(id)
    }

    fn update_observe_interest<R>(
        &mut self,
        id: SlotId,
        edit: impl FnOnce(&mut ObserveInterest<P::Token>) -> R,
    ) -> Option<R> {
        self.observe.entry_mut(id).map(edit)
    }

    fn set_observe_interest(
        &mut self,
        id: SlotId,
        interest: ObserveInterest<P::Token>,
    ) -> Result<(), SlotError> {
        self.observe.set_entry(id, interest)
    }
}

impl<P: MemoryProfile> BodySlots for Memory<P> {
    fn rx_body_payload(&self, _id: SlotId) -> Option<&[u8]> {
        None
    }

    fn tx_body_payload(&self, _id: SlotId) -> Option<&[u8]> {
        None
    }

    fn rx_body_transfer(&self, _id: SlotId) -> Option<BlockTransfer<P::Token>> {
        None
    }

    fn set_rx_body_transfer(
        &mut self,
        _id: SlotId,
        _transfer: BlockTransfer<P::Token>,
    ) -> Result<(), SlotError> {
        Err(SlotError::InvalidSlot)
    }

    fn tx_body_transfer(&self, _id: SlotId) -> Option<BlockTransfer<P::Token>> {
        None
    }

    fn rx_body_occupied_count(&self) -> Option<usize> {
        Some(0)
    }

    fn tx_body_occupied_count(&self) -> Option<usize> {
        Some(0)
    }

    fn lookup_rx_body(&self, _key: BlockKey<P::Token>) -> Option<SlotId> {
        None
    }

    fn lookup_tx_body(&self, _key: BlockKey<P::Token>) -> Option<SlotId> {
        None
    }

    fn admit_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn write_block1(
        &mut self,
        _id: SlotId,
        _block: BlockValue,
        _payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn apply_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn admit_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn write_block2(
        &mut self,
        _id: SlotId,
        _block: BlockValue,
        _payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn apply_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn admit_q_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn write_q_block1(
        &mut self,
        _id: SlotId,
        _block: BlockValue,
        _payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn apply_q_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn admit_q_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn write_q_block2(
        &mut self,
        _id: SlotId,
        _block: BlockValue,
        _payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn apply_q_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _block: BlockValue,
        _payload: &[u8],
        _size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &[u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_block1(&mut self, _id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn adopt_smaller_block1(&mut self, _id: SlotId, _szx: u8) -> Result<(), BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_bert1(
        &mut self,
        _id: SlotId,
        _max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &[u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_block2(&mut self, _id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_static_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &'static [u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_bert2(
        &mut self,
        _id: SlotId,
        _max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_q_block1(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &[u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_q_block1(&mut self, _id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn ack_q_block1(
        &mut self,
        _id: SlotId,
        _num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_q_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &[u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn next_q_block2(&mut self, _id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn start_static_q_block2(
        &mut self,
        _key: BlockKey<P::Token>,
        _body: &'static [u8],
        _szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn ack_q_block2(
        &mut self,
        _id: SlotId,
        _num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        Err(BlockTransferError::NoBodyPools)
    }

    fn access_rx_body(&mut self, _id: SlotId) -> Result<Access<'_>, SlotError> {
        Err(SlotError::InvalidSlot)
    }

    fn access_tx_body_mut(&mut self, _id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        Err(SlotError::InvalidSlot)
    }
}

impl<P: MemoryProfile> BodySlots for Memory<P, WithBodies<P>>
where
    P::RxBody: BodyOps<P::Token>,
    P::TxBody: BodyOps<P::Token>,
    P::TxDatagram: DatagramBytes,
{
    #[allow(clippy::too_many_arguments)]
    fn replace_observe_body(
        &mut self,
        pending: super::PendingCon,
        original: ObserveInterest<Self::Token>,
        replacement: ObserveInterest<Self::Token>,
        bytes: &[u8],
        previous: Option<SlotId>,
        transfer: BlockTransfer<Self::Token>,
        payload: &[u8],
        static_payload: Option<&'static [u8]>,
    ) -> Result<(), super::PendingReplaceError>
    where
        Self: Storage + PendingCons + ObserveSlots,
    {
        super::table::replace_owned_observe_body(
            self,
            pending,
            original,
            replacement,
            bytes,
            previous,
            transfer,
            payload,
            static_payload,
        )
    }

    fn rx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.bodies.rx.payload(id)
    }

    fn tx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.bodies.tx.payload(id)
    }

    fn tx_body_spare_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        self.bodies.tx.spare_mut(id)
    }

    fn rx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<P::Token>> {
        self.bodies.rx.transfer(id)
    }

    fn with_rx_body_transfer<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&BlockTransfer<P::Token>) -> R,
    ) -> Option<R> {
        self.bodies.rx.transfer_ref(id).map(read)
    }

    fn set_rx_body_transfer(
        &mut self,
        id: SlotId,
        transfer: BlockTransfer<P::Token>,
    ) -> Result<(), SlotError> {
        self.bodies.rx.set_transfer(id, transfer)
    }

    fn tx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<P::Token>> {
        self.bodies.tx.transfer(id)
    }

    fn with_tx_body_transfer<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&BlockTransfer<P::Token>) -> R,
    ) -> Option<R> {
        self.bodies.tx.transfer_ref(id).map(read)
    }

    fn rx_body_occupied_count(&self) -> Option<usize> {
        Some(self.bodies.rx.occupied_count())
    }

    fn tx_body_occupied_count(&self) -> Option<usize> {
        Some(self.bodies.tx.occupied_count())
    }

    fn with_tx_body_slice_and_tx_buf<R>(
        &mut self,
        body: SlotId,
        range: core::ops::Range<usize>,
        tx: SlotId,
        f: impl FnOnce(&[u8], &mut [u8]) -> R,
    ) -> Option<R>
    where
        Self: DatagramSlots,
    {
        let slice = self.bodies.tx.payload(body)?.get(range)?;
        let buf = DatagramBytes::payload_mut(&mut self.tx, tx)?;
        Some(f(slice, buf))
    }

    fn set_tx_body_transfer(
        &mut self,
        id: SlotId,
        transfer: BlockTransfer<P::Token>,
    ) -> Result<(), SlotError> {
        self.bodies.tx.set_transfer(id, transfer)
    }

    fn lookup_rx_body(&self, key: BlockKey<P::Token>) -> Option<SlotId> {
        self.bodies.rx.lookup(key)
    }

    fn lookup_tx_body(&self, key: BlockKey<P::Token>) -> Option<SlotId> {
        self.bodies.tx.lookup(key)
    }

    fn admit_block1(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .rx
            .admit_incoming(key, BlockRole::IncomingBlock1, block, payload, size1)
    }

    fn write_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .write_incoming(id, BlockRole::IncomingBlock1, block, payload)
    }

    fn apply_block1(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .apply_incoming(key, BlockRole::IncomingBlock1, block, payload, size1)
    }

    fn admit_block2(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .rx
            .admit_incoming(key, BlockRole::IncomingBlock2, block, payload, size2)
    }

    fn write_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .write_incoming(id, BlockRole::IncomingBlock2, block, payload)
    }

    fn apply_block2(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .apply_incoming(key, BlockRole::IncomingBlock2, block, payload, size2)
    }

    fn admit_q_block1(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .rx
            .admit_incoming(key, BlockRole::IncomingQBlock1, block, payload, size1)
    }

    fn write_q_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .write_incoming(id, BlockRole::IncomingQBlock1, block, payload)
    }

    fn apply_q_block1(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .apply_incoming(key, BlockRole::IncomingQBlock1, block, payload, size1)
    }

    fn admit_q_block2(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .rx
            .admit_incoming(key, BlockRole::IncomingQBlock2, block, payload, size2)
    }

    fn write_q_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .write_incoming(id, BlockRole::IncomingQBlock2, block, payload)
    }

    fn apply_q_block2(
        &mut self,
        key: BlockKey<P::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .rx
            .apply_incoming(key, BlockRole::IncomingQBlock2, block, payload, size2)
    }

    fn start_block1(
        &mut self,
        key: BlockKey<P::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing(key, BlockRole::OutgoingBlock1, body, szx)
    }

    fn next_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies.tx.next_outgoing(id, BlockRole::OutgoingBlock1)
    }

    fn adopt_smaller_block1(&mut self, id: SlotId, szx: u8) -> Result<(), BlockTransferError> {
        self.bodies
            .tx
            .adopt_smaller_outgoing_szx(id, BlockRole::OutgoingBlock1, szx)
    }

    fn next_bert1(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies
            .tx
            .next_bert_outgoing(id, BlockRole::OutgoingBlock1, max_payload)
    }

    fn start_block2(
        &mut self,
        key: BlockKey<P::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing(key, BlockRole::OutgoingBlock2, body, szx)
    }

    fn next_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies.tx.next_outgoing(id, BlockRole::OutgoingBlock2)
    }

    fn start_static_block2(
        &mut self,
        key: BlockKey<P::Token>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing_static(key, BlockRole::OutgoingBlock2, body, szx)
    }

    fn next_bert2(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies
            .tx
            .next_bert_outgoing(id, BlockRole::OutgoingBlock2, max_payload)
    }

    fn start_q_block1(
        &mut self,
        key: BlockKey<P::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing(key, BlockRole::OutgoingQBlock1, body, szx)
    }

    fn next_q_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies.tx.next_outgoing(id, BlockRole::OutgoingQBlock1)
    }

    fn pace_q_block1(&mut self, id: SlotId) -> Result<(), BlockTransferError> {
        self.bodies.tx.pace_q_block1(id)
    }

    fn ack_q_block1(&mut self, id: SlotId, num: u32) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .tx
            .ack_outgoing(id, BlockRole::OutgoingQBlock1, num)
    }

    fn start_q_block2(
        &mut self,
        key: BlockKey<P::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing(key, BlockRole::OutgoingQBlock2, body, szx)
    }

    fn next_q_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.bodies.tx.next_outgoing(id, BlockRole::OutgoingQBlock2)
    }

    fn start_static_q_block2(
        &mut self,
        key: BlockKey<P::Token>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.bodies
            .tx
            .start_outgoing_static(key, BlockRole::OutgoingQBlock2, body, szx)
    }

    fn ack_q_block2(&mut self, id: SlotId, num: u32) -> Result<BlockProgress, BlockTransferError> {
        self.bodies
            .tx
            .ack_outgoing(id, BlockRole::OutgoingQBlock2, num)
    }

    fn access_rx_body(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.bodies.rx.access(id)
    }

    fn access_tx_body_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.bodies.tx.access_mut(id)
    }
}

impl<P: MemoryProfile> core::fmt::Debug for Memory<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Memory")
            .field("capacities", &self.capacities())
            .finish_non_exhaustive()
    }
}

impl<P: MemoryProfile> core::fmt::Debug for Memory<P, WithBodies<P>> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Memory")
            .field("capacities", &self.capacities())
            .finish_non_exhaustive()
    }
}
