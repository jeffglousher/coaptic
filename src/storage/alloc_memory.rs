//! [`AllocMemory`]: runtime-sized Storage, allocated once, then no growth.

use crate::message::{OwnedToken, Token};
use alloc::vec::Vec;

use super::Access;
use super::AccessMut;
use super::BodySlots;
use super::Capacities;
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
use super::SlotPool;
use super::Storage;
use super::block::{
    BlockKey, BlockProgress, BlockRole, BlockTransfer, BodyOps, OutgoingBlock,
    accept_incoming_role, block_offset, same_body_identity, start_incoming, store_incoming,
    write_range,
};
use super::exchange::ExchangeStore;
use super::memory::MemoryProfile;
use super::occupancy::HeapOccupancy;
use super::pending::{
    PendingMark, PendingRto, next_due_slot, outstanding_pending, record_admission,
};
use super::slot::{SlotError, SlotId};
use super::table::{DedupStore, ObserveStore};
use crate::error::{BlockTransferError, BuildError};
use crate::message::{BlockValue, MessageId};

/// `alloc` backend: runtime [`Capacities`], typed heap arrays, no later growth.
///
/// Each area is a private, fallibly reserved `Vec<T>` created at init. Lengths
/// never change after construction. This is not a carved byte slab. Use
/// [`Self::try_new`] to enforce an aggregate heap request budget.
/// Q-Block assembly retains its total length across payloads. A changed size
/// is refused before modifying bytes or progress, matching fixed body pools.
/// Due-CON selection uses one inline `usize` cursor, with no additional heap
/// array or change to [`Self::required_heap_bytes`].
pub struct AllocMemory<T: OwnedToken = Token> {
    retransmit_cursor: usize,
    rx: AllocDatagramPool<()>,
    tx: AllocDatagramPool<Option<PendingMark>>,
    dedup: AllocDedupTable,
    observe: AllocObserveTable<T>,
    exchange: AllocExchangeTable<T>,
    rx_body: Option<AllocBodyPool<T>>,
    tx_body: Option<AllocBodyPool<T>>,
}

impl<T: OwnedToken> AllocMemory<T> {
    /// Checked sum of heap array layout sizes on this target, without allocating.
    ///
    /// Includes both payloads and metadata. See [`Self::try_new`] for exclusions.
    pub fn required_heap_bytes(c: Capacities) -> Result<usize, BuildError> {
        c.validate_for_build(c.has_body_pools())?;
        let mut bytes = HeapSize(0);
        bytes.pool::<AllocSlot<()>>(c.rx_datagram_slots, c.rx_datagram_bytes)?;
        bytes.pool::<AllocSlot<Option<PendingMark>>>(c.tx_datagram_slots, c.tx_datagram_bytes)?;
        bytes.table::<Option<DedupEntry>>(c.dedup_entries)?;
        bytes.table::<Option<ObserveInterest<T>>>(c.observe_entries)?;
        bytes.table::<Option<ExchangeEntry<T>>>(c.tx_datagram_slots)?;
        if let Some((rx_slots, rx_bytes, tx_slots, tx_bytes)) = c.body_dims() {
            bytes.pool::<AllocBodySlot<T>>(rx_slots, rx_bytes)?;
            bytes.pool::<AllocBodySlot<T>>(tx_slots, tx_bytes)?;
        }
        Ok(bytes.0)
    }
    pub(crate) fn from_capacities(
        capacities: Capacities,
        block_wise: bool,
    ) -> Result<Self, BuildError> {
        capacities.validate_for_build(block_wise)?;
        Self::try_new(capacities, usize::MAX)
    }

    /// Allocate fixed-length pools after checking every array and the heap budget.
    ///
    /// `heap_limit` bounds the sum of requested array layouts, including payloads,
    /// slot metadata, protocol tables and occupancy flags. It excludes inline App
    /// state, stack/scratch, allocator bookkeeping/rounding, transport and application
    /// memory. Allocator refusal returns an error and drops all partial storage.
    /// No pool grows after construction. Body pools are selected by `capacities`.
    ///
    /// ```
    /// use coaptic::{profiles, storage::{AllocMemory, Capacities}};
    /// let capacities = Capacities::from_profile::<profiles::Constrained>();
    /// let storage = AllocMemory::<coaptic::message::Token>::try_new(capacities, 64 * 1024)?;
    /// // Pass storage to AppBuilder::bind_storage with the platform transport.
    /// # Ok::<(), coaptic::BuildError>(())
    /// ```
    pub fn try_new(capacities: Capacities, heap_limit: usize) -> Result<Self, BuildError> {
        let required = Self::required_heap_bytes(capacities)?;
        if required > heap_limit {
            return Err(BuildError::HeapBudgetExceeded {
                required,
                limit: heap_limit,
            });
        }
        let block_wise = capacities.has_body_pools();
        let (rx_body, tx_body) = if block_wise {
            let Some((rx_slots, rx_bytes, tx_slots, tx_bytes)) = capacities.body_dims() else {
                return Err(BuildError::MissingBodyPools);
            };
            (
                Some(AllocBodyPool::new(rx_slots, rx_bytes)?),
                Some(AllocBodyPool::new(tx_slots, tx_bytes)?),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            retransmit_cursor: 0,
            rx: AllocDatagramPool::new(capacities.rx_datagram_slots, capacities.rx_datagram_bytes)?,
            tx: AllocDatagramPool::new(capacities.tx_datagram_slots, capacities.tx_datagram_bytes)?,
            dedup: AllocDedupTable::new(capacities.dedup_entries)?,
            observe: AllocObserveTable::new(capacities.observe_entries)?,
            exchange: AllocExchangeTable::new(capacities.tx_datagram_slots)?,
            rx_body,
            tx_body,
        })
    }

    /// Configured sizes of this allocation.
    #[must_use]
    pub fn capacities(&self) -> Capacities {
        Capacities {
            rx_datagram_slots: self.rx.occ.slot_count(),
            rx_datagram_bytes: self.rx.slot_bytes,
            tx_datagram_slots: self.tx.occ.slot_count(),
            tx_datagram_bytes: self.tx.slot_bytes,
            dedup_entries: self.dedup.occ.slot_count(),
            observe_entries: self.observe.occ.slot_count(),
            rx_body_slots: self.rx_body.as_ref().map(|p| p.occ.slot_count()),
            rx_body_bytes: self.rx_body.as_ref().map(|p| p.slot_bytes),
            tx_body_slots: self.tx_body.as_ref().map(|p| p.occ.slot_count()),
            tx_body_bytes: self.tx_body.as_ref().map(|p| p.slot_bytes),
        }
    }
}

// Use Layout rather than unchecked multiplication: each allocation must fit
// isize::MAX after alignment, even when its product fits usize.
struct HeapSize(usize);

impl HeapSize {
    fn array<T>(&mut self, count: usize, copies: usize) -> Result<(), BuildError> {
        let size = core::alloc::Layout::array::<T>(count)
            .map_err(|_| BuildError::CapacityOverflow)?
            .size();
        self.0 = size
            .checked_mul(copies)
            .and_then(|bytes| self.0.checked_add(bytes))
            .ok_or(BuildError::CapacityOverflow)?;
        Ok(())
    }

    fn table<T>(&mut self, count: usize) -> Result<(), BuildError> {
        self.array::<T>(count, 1)?;
        self.array::<bool>(count, 1)
    }

    fn pool<T>(&mut self, count: usize, bytes: usize) -> Result<(), BuildError> {
        self.array::<T>(count, 1)?;
        self.array::<bool>(count, 2)?;
        self.array::<u8>(bytes, count)
    }
}

// Retain Vec storage: converting to Box<[T]> can perform an infallible shrink
// allocation. Reserve once, then initialize without exceeding the reservation.
pub(super) fn try_array<T>(
    count: usize,
    mut init: impl FnMut() -> Result<T, BuildError>,
) -> Result<Vec<T>, BuildError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| BuildError::AllocationFailed)?;
    for _ in 0..count {
        values.push(init()?);
    }
    Ok(values)
}

impl<T: OwnedToken> core::fmt::Debug for AllocMemory<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AllocMemory<T>")
            .field("capacities", &self.capacities())
            .finish_non_exhaustive()
    }
}

impl<T: OwnedToken> Storage for AllocMemory<T> {
    type Token = T;
    fn capacities(&self) -> Capacities {
        self.capacities()
    }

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

    fn rx_body(&mut self) -> Option<&mut dyn SlotPool> {
        self.rx_body.as_mut().map(|p| p as &mut dyn SlotPool)
    }

    fn tx_body(&mut self) -> Option<&mut dyn SlotPool> {
        self.tx_body.as_mut().map(|p| p as &mut dyn SlotPool)
    }
}

struct AllocSlot<P> {
    buf: Vec<u8>,
    len: usize,
    endpoint: Option<Endpoint>,
    pending: P,
}

struct AllocDatagramPool<P> {
    slots: Vec<AllocSlot<P>>,
    slot_bytes: usize,
    occ: HeapOccupancy,
}

impl<P: Default> AllocDatagramPool<P> {
    fn new(slots: usize, bytes: usize) -> Result<Self, BuildError> {
        let slots_storage = try_array(slots, || {
            Ok(AllocSlot {
                buf: try_array(bytes, || Ok(0))?,
                len: 0,
                endpoint: None,
                pending: P::default(),
            })
        })?;
        Ok(Self {
            slots: slots_storage,
            slot_bytes: bytes,
            occ: HeapOccupancy::new(slots)?,
        })
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.slots.get_mut(id.index()) {
            slot.len = 0;
            slot.endpoint = None;
            slot.pending = P::default();
        }
    }

    fn payload(&self, id: SlotId) -> Option<&[u8]> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        let slot = self.slots.get(id.index())?;
        Some(&slot.buf[..slot.len])
    }

    fn payload_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        Some(self.slots.get_mut(id.index())?.buf.as_mut())
    }

    fn set_len(&mut self, id: SlotId, len: usize) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        if len > self.slot_bytes {
            return Err(SlotError::LengthExceedsSlot);
        }
        self.slots[id.index()].len = len;
        Ok(())
    }

    fn endpoint(&self, id: SlotId) -> Option<Endpoint> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.slots.get(id.index())?.endpoint
    }

    fn set_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.slots[id.index()].endpoint = Some(endpoint);
        Ok(())
    }

    fn access(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.occ.try_pin(id)?;
        let idx = id.index();
        let pin = self.occ.pin_flag_mut(id).ok_or(SlotError::InvalidSlot)?;
        let slot = self.slots.get(idx).ok_or(SlotError::InvalidSlot)?;
        let bytes = &slot.buf[..slot.len];
        Ok(Access::new(id, bytes, pin))
    }

    fn access_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.occ.try_pin(id)?;
        let idx = id.index();
        let pin = self.occ.pin_flag_mut(id).ok_or(SlotError::InvalidSlot)?;
        let slot = self.slots.get_mut(idx).ok_or(SlotError::InvalidSlot)?;
        Ok(AccessMut::new(id, slot.buf.as_mut(), &mut slot.len, pin))
    }
}

impl AllocDatagramPool<Option<PendingMark>> {
    fn pending_mid(&self, id: SlotId) -> Option<MessageId> {
        self.pending_mark(id).map(|m| m.message_id)
    }

    fn pending_rto(&self, id: SlotId) -> Option<PendingRto> {
        self.pending_mark(id).map(PendingMark::rto)
    }

    fn pending_mark(&self, id: SlotId) -> Option<PendingMark> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.slots.get(id.index())?.pending
    }

    fn set_pending_mid(&mut self, id: SlotId, message_id: MessageId) -> Result<(), SlotError> {
        self.set_pending(id, message_id, PendingRto::new(0, 0))
    }

    fn set_pending(
        &mut self,
        id: SlotId,
        message_id: MessageId,
        rto: PendingRto,
    ) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.slots[id.index()].pending = Some(PendingMark::new(message_id, rto));
        Ok(())
    }

    fn clear_pending_mid(&mut self, id: SlotId) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.slots[id.index()].pending = None;
        Ok(())
    }

    fn lookup_pending(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            if self.pending_mid(id) == Some(message_id)
                && self.endpoint(id) == Some(endpoint)
                && self.pending_rto(id).is_some_and(PendingRto::is_started)
            {
                Some(id)
            } else {
                None
            }
        })
    }
}

impl<P: Default> SlotPool for AllocDatagramPool<P> {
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

    fn is_pinned(&self, id: SlotId) -> bool {
        self.occ.is_pinned(id)
    }

    fn cursor(&self) -> usize {
        self.occ.cursor()
    }
}

impl<T: OwnedToken> DatagramSlots for AllocMemory<T> {
    type RxScratch = super::DatagramScratch<{ super::profiles::Default::RX_DATAGRAM_BYTES }>;
    type ResidentRxScratch =
        super::DatagramScratch<{ super::profiles::Default::RX_DATAGRAM_BYTES }>;
    type TxScratch = super::DatagramScratch<{ super::profiles::Default::TX_DATAGRAM_BYTES }>;

    fn rx_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.rx.payload(id)
    }

    fn tx_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.tx.payload(id)
    }

    fn rx_payload_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        self.rx.payload_mut(id)
    }

    fn tx_payload_mut(&mut self, id: SlotId) -> Option<&mut [u8]> {
        self.tx.payload_mut(id)
    }

    fn set_rx_len(&mut self, id: SlotId, len: usize) -> Result<(), SlotError> {
        self.rx.set_len(id, len)
    }

    fn set_tx_len(&mut self, id: SlotId, len: usize) -> Result<(), SlotError> {
        self.tx.set_len(id, len)
    }

    fn rx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        self.rx.endpoint(id)
    }

    fn tx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        self.tx.endpoint(id)
    }

    fn set_rx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        self.rx.set_endpoint(id, endpoint)
    }

    fn set_tx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        self.tx.set_endpoint(id, endpoint)
    }

    fn tx_pending_mid(&self, id: SlotId) -> Option<MessageId> {
        self.tx.pending_mid(id)
    }

    fn set_tx_pending(&mut self, id: SlotId, message_id: MessageId) -> Result<(), SlotError> {
        self.tx.set_pending_mid(id, message_id)
    }

    fn clear_tx_pending(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.tx.clear_pending_mid(id)
    }

    fn lookup_tx_pending(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        self.tx.lookup_pending(message_id, endpoint)
    }

    fn access_rx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.rx.access(id)
    }

    fn access_tx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.tx.access(id)
    }

    fn access_tx_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.tx.access_mut(id)
    }
}

impl<T: OwnedToken> PendingCons for AllocMemory<T> {
    fn replace_pending_con(
        &mut self,
        expected: PendingCon,
        bytes: &[u8],
    ) -> Result<PendingCon, super::PendingReplaceError> {
        let id = expected.tx_slot();
        let replacement = super::pending::validate_replacement(
            expected,
            self.pending_con(id),
            self.tx.payload(id),
            bytes,
            self.tx.slot_bytes,
            self.tx.occ.is_pinned(id),
        )?;
        // Validation proves this slot exists and all lengths fit; commit cannot fail.
        let slot = &mut self.tx.slots[id.index()];
        slot.buf[..bytes.len()].copy_from_slice(bytes);
        slot.len = bytes.len();
        slot.pending = Some(PendingMark::new(
            replacement.message_id(),
            replacement.rto(),
        ));
        Ok(replacement)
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
        let outstanding =
            outstanding_pending(self.tx.slot_count(), endpoint, |sid| self.pending_con(sid));
        record_admission(None, message_id, endpoint, outstanding)?;
        self.tx.set_endpoint(id, endpoint).ok()?;
        self.tx
            .set_pending(id, message_id, PendingRto::reserved())
            .ok()?;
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
        self.tx
            .set_pending(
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
        self.tx.clear_pending_mid(expected.tx_slot()).is_ok()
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
        let outstanding =
            outstanding_pending(self.tx.slot_count(), endpoint, |sid| self.pending_con(sid));
        if !record_admission(existing, message_id, endpoint, outstanding)? {
            return Some(id);
        }
        self.tx.set_endpoint(id, endpoint).ok()?;
        self.tx
            .set_pending(id, message_id, PendingRto::new(now_ms, jitter_ms))
            .ok()?;
        Some(id)
    }

    fn lookup_pending_con(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        self.tx.lookup_pending(message_id, endpoint)
    }

    fn take_pending_con(&mut self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        let id = self.tx.lookup_pending(message_id, endpoint)?;
        self.tx.clear_pending_mid(id).ok()?;
        Some(id)
    }

    fn pending_con(&self, id: SlotId) -> Option<PendingCon> {
        let message_id = self.tx.pending_mid(id)?;
        let endpoint = self.tx.endpoint(id)?;
        let rto = self.tx.pending_rto(id)?;
        Some(PendingCon::new(message_id, endpoint, id).with_rto(rto))
    }

    fn peek_retransmit(&self, now_ms: u64) -> Option<PendingCon> {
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
                self.tx
                    .set_pending(due.id, mark.message_id, mark.rto())
                    .ok()?;
            }
            None => {
                self.tx.clear_pending_mid(due.id).ok()?;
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

impl<T: OwnedToken> Exchanges for AllocMemory<T> {
    fn insert_exchange(&mut self, entry: ExchangeEntry<T>) -> Option<SlotId> {
        self.exchange.insert(entry)
    }

    fn lookup_exchange(&self, key: ExchangeKey<T>) -> Option<SlotId> {
        self.exchange.lookup(key)
    }

    fn take_exchange(&mut self, key: ExchangeKey<T>) -> Option<ExchangeEntry<T>> {
        self.exchange.take(key)
    }

    fn exchange_entry(&self, id: SlotId) -> Option<ExchangeEntry<T>> {
        self.exchange.entry(id)
    }
}

impl<T: OwnedToken> DedupSlots for AllocMemory<T> {
    fn try_store_app_dedup(&mut self, entry: DedupEntry) -> Option<bool> {
        // The private table guarantees unique keys. One walk can therefore
        // establish absence and select the same first oldest eviction victim.
        let mut existing = None;
        let mut oldest = None;
        let mut oldest_due = u64::MAX;
        for i in 0..self.dedup.occ.slot_count() {
            let id = SlotId::from_index(i);
            let Some(row) = self.dedup.entry_ref(id) else {
                continue;
            };
            if row.key() == entry.key() {
                existing = Some(id);
                break;
            }
            let due = row.due_ms();
            if due != 0 && (oldest.is_none() || due < oldest_due) {
                oldest = Some(id);
                oldest_due = due;
            }
        }
        if let Some(id) = existing {
            if let Some(pin) = self.dedup.entry_ref(id).and_then(|row| row.tx_pin()) {
                let _ = self.tx.release(pin);
            }
            if self.dedup.release(id).is_err() {
                // Ordinary insertion would rediscover the surviving unique row.
                return Some(true);
            }
        }
        let id = match self.dedup.occ.acquire() {
            Some(id) => id,
            None => {
                let Some(victim) = oldest else {
                    return Some(false);
                };
                if let Some(pin) = self.dedup.entry_ref(victim).and_then(|row| row.tx_pin()) {
                    let _ = self.tx.release(pin);
                }
                let _ = self.dedup.release(victim);
                let Some(id) = self.dedup.occ.acquire() else {
                    return Some(false);
                };
                id
            }
        };
        self.dedup.expiry.note(&entry);
        self.dedup.entries[id.index()] = Some(entry);
        Some(true)
    }

    fn try_expire_dedup(&mut self, now_ms: u64) -> bool {
        if !self.dedup.expiry.may_expire(now_ms) {
            return true;
        }
        // Split existing owners: no callback, payload copy or second key search.
        // This private table's sole insertion path enforces unique keys.
        let AllocDedupTable {
            entries,
            occ,
            expiry,
        } = &mut self.dedup;
        let mut remaining = occ.occupied_count();
        let mut next_due = 0;
        for (i, payload) in entries.iter_mut().enumerate() {
            if remaining == 0 {
                break;
            }
            let id = SlotId::from_index(i);
            if !occ.is_occupied(id) {
                continue;
            }
            remaining -= 1; // Includes acquired slots with no payload.
            let Some(row) = payload.as_ref() else {
                continue;
            };
            let due = row.due_ms();
            if due != 0 && now_ms >= due {
                if let Some(pin) = row.tx_pin() {
                    let _ = self.tx.release(pin);
                }
                if occ.release(id).is_ok() {
                    *payload = None;
                    continue;
                }
            }
            if due != 0 && (next_due == 0 || due < next_due) {
                next_due = due;
            }
        }
        // Exact remaining-row minimum is safe here: private unique-key release
        // cannot remove an earlier duplicate instead of the selected slot.
        expiry.next_due_ms = next_due;
        true
    }

    fn dedup_expiry_check(&self, now_ms: u64) -> super::DedupExpiry {
        if self.dedup.expiry.may_expire(now_ms) {
            super::DedupExpiry::Refresh
        } else {
            super::DedupExpiry::Skip
        }
    }

    fn finish_dedup_expiry(&mut self, lower_bound_ms: u64) {
        self.dedup.expiry.next_due_ms = lower_bound_ms;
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
}

impl<T: OwnedToken> BodySlots for AllocMemory<T> {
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
        )
    }

    fn rx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.rx_body.as_ref()?.payload(id)
    }

    fn tx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.tx_body.as_ref()?.payload(id)
    }

    fn rx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<T>> {
        self.rx_body.as_ref()?.transfer(id)
    }

    fn with_rx_body_transfer<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&BlockTransfer<T>) -> R,
    ) -> Option<R> {
        self.rx_body.as_ref()?.transfer_ref(id).map(read)
    }

    fn set_rx_body_transfer(
        &mut self,
        id: SlotId,
        transfer: BlockTransfer<T>,
    ) -> Result<(), SlotError> {
        self.rx_body
            .as_mut()
            .ok_or(SlotError::InvalidSlot)?
            .set_transfer(id, transfer)
    }

    fn tx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<T>> {
        self.tx_body.as_ref()?.transfer(id)
    }

    fn set_tx_body_transfer(
        &mut self,
        id: SlotId,
        transfer: BlockTransfer<T>,
    ) -> Result<(), SlotError> {
        self.tx_body
            .as_mut()
            .ok_or(SlotError::InvalidSlot)?
            .set_transfer(id, transfer)
    }

    fn lookup_rx_body(&self, key: BlockKey<T>) -> Option<SlotId> {
        self.rx_body.as_ref()?.lookup(key)
    }

    fn lookup_tx_body(&self, key: BlockKey<T>) -> Option<SlotId> {
        self.tx_body.as_ref()?.lookup(key)
    }

    fn admit_block1(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .admit_incoming(key, BlockRole::IncomingBlock1, block, payload, size1)
    }

    fn write_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .write_incoming(id, BlockRole::IncomingBlock1, block, payload)
    }

    fn apply_block1(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .apply_incoming(key, BlockRole::IncomingBlock1, block, payload, size1)
    }

    fn admit_block2(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .admit_incoming(key, BlockRole::IncomingBlock2, block, payload, size2)
    }

    fn write_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .write_incoming(id, BlockRole::IncomingBlock2, block, payload)
    }

    fn apply_block2(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .apply_incoming(key, BlockRole::IncomingBlock2, block, payload, size2)
    }

    fn admit_q_block1(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .admit_incoming(key, BlockRole::IncomingQBlock1, block, payload, size1)
    }

    fn write_q_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .write_incoming(id, BlockRole::IncomingQBlock1, block, payload)
    }

    fn apply_q_block1(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .apply_incoming(key, BlockRole::IncomingQBlock1, block, payload, size1)
    }

    fn admit_q_block2(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .admit_incoming(key, BlockRole::IncomingQBlock2, block, payload, size2)
    }

    fn write_q_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .write_incoming(id, BlockRole::IncomingQBlock2, block, payload)
    }

    fn apply_q_block2(
        &mut self,
        key: BlockKey<T>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.rx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .apply_incoming(key, BlockRole::IncomingQBlock2, block, payload, size2)
    }

    fn start_block1(
        &mut self,
        key: BlockKey<T>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing(key, BlockRole::OutgoingBlock1, body, szx)
    }

    fn next_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_outgoing(id, BlockRole::OutgoingBlock1)
    }

    fn adopt_smaller_block1(&mut self, id: SlotId, szx: u8) -> Result<(), BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .adopt_smaller_outgoing_szx(id, BlockRole::OutgoingBlock1, szx)
    }

    fn next_bert1(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_bert_outgoing(id, BlockRole::OutgoingBlock1, max_payload)
    }

    fn start_block2(
        &mut self,
        key: BlockKey<T>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing(key, BlockRole::OutgoingBlock2, body, szx)
    }

    fn start_static_block2(
        &mut self,
        key: BlockKey<T>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing_static(key, BlockRole::OutgoingBlock2, body, szx)
    }

    fn next_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_outgoing(id, BlockRole::OutgoingBlock2)
    }

    fn next_bert2(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_bert_outgoing(id, BlockRole::OutgoingBlock2, max_payload)
    }

    fn start_q_block1(
        &mut self,
        key: BlockKey<T>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing(key, BlockRole::OutgoingQBlock1, body, szx)
    }

    fn next_q_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_outgoing(id, BlockRole::OutgoingQBlock1)
    }

    fn pace_q_block1(&mut self, id: SlotId) -> Result<(), BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .pace_q_block1(id)
    }

    fn ack_q_block1(&mut self, id: SlotId, num: u32) -> Result<BlockProgress, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .ack_outgoing(id, BlockRole::OutgoingQBlock1, num)
    }

    fn start_q_block2(
        &mut self,
        key: BlockKey<T>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing(key, BlockRole::OutgoingQBlock2, body, szx)
    }

    fn start_static_q_block2(
        &mut self,
        key: BlockKey<T>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .start_outgoing_static(key, BlockRole::OutgoingQBlock2, body, szx)
    }

    fn next_q_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .next_outgoing(id, BlockRole::OutgoingQBlock2)
    }

    fn ack_q_block2(&mut self, id: SlotId, num: u32) -> Result<BlockProgress, BlockTransferError> {
        self.tx_body
            .as_mut()
            .ok_or(BlockTransferError::NoBodyPools)?
            .ack_outgoing(id, BlockRole::OutgoingQBlock2, num)
    }

    fn access_rx_body(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.rx_body
            .as_mut()
            .ok_or(SlotError::InvalidSlot)?
            .access(id)
    }

    fn access_tx_body_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.tx_body
            .as_mut()
            .ok_or(SlotError::InvalidSlot)?
            .access_mut(id)
    }
}

impl<T: OwnedToken> ObserveSlots for AllocMemory<T> {
    fn replace_observe_con(
        &mut self,
        pending: PendingCon,
        original: ObserveInterest<T>,
        replacement: ObserveInterest<T>,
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
    fn insert_observe(&mut self, interest: ObserveInterest<T>) -> Option<SlotId> {
        self.observe.insert(interest)
    }

    fn lookup_observe(&self, key: ObserveKey<T>) -> Option<SlotId> {
        self.observe.lookup(key)
    }

    fn remove_observe(&mut self, key: ObserveKey<T>) -> bool {
        self.observe.remove(key)
    }

    fn take_observe(&mut self, key: ObserveKey<T>) -> Option<ObserveInterest<T>> {
        self.observe.take(key)
    }

    fn observe_interest(&self, id: SlotId) -> Option<ObserveInterest<T>> {
        self.observe.entry_ref(id).copied()
    }

    fn with_observe_interest<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&ObserveInterest<T>) -> R,
    ) -> Option<R> {
        self.observe.entry_ref(id).map(read)
    }

    fn signal_observe(&mut self, key: ObserveKey<T>) -> Option<SlotId> {
        let id = self.observe.lookup(key)?;
        self.observe.entry_mut(id)?.mark_due();
        Some(id)
    }

    fn update_observe_interest<R>(
        &mut self,
        id: SlotId,
        edit: impl FnOnce(&mut ObserveInterest<T>) -> R,
    ) -> Option<R> {
        self.observe.entry_mut(id).map(edit)
    }

    fn set_observe_interest(
        &mut self,
        id: SlotId,
        interest: ObserveInterest<T>,
    ) -> Result<(), SlotError> {
        self.observe.set_entry(id, interest)
    }
}

struct AllocBodySlot<T: OwnedToken = Token> {
    buf: Vec<u8>,
    len: usize,
    transfer: Option<BlockTransfer<T>>,
}

impl<T: OwnedToken> AllocBodySlot<T> {
    fn payload(&self) -> &[u8] {
        let bytes = match self.transfer.as_ref().and_then(BlockTransfer::static_body) {
            Some(body) => body,
            None => &self.buf,
        };
        &bytes[..self.len]
    }

    fn materialize(&mut self) {
        if let Some(body) = self.transfer.as_ref().and_then(BlockTransfer::static_body) {
            self.buf[..body.len()].copy_from_slice(body);
            self.transfer
                .as_mut()
                .expect("static body owner")
                .clear_static_body();
        }
    }
}

struct AllocBodyPool<T: OwnedToken = Token> {
    slots: Vec<AllocBodySlot<T>>,
    slot_bytes: usize,
    occ: HeapOccupancy,
}

impl<T: OwnedToken> AllocBodyPool<T> {
    fn new(slots: usize, bytes: usize) -> Result<Self, BuildError> {
        let slots_storage = try_array(slots, || {
            Ok(AllocBodySlot {
                buf: try_array(bytes, || Ok(0))?,
                len: 0,
                transfer: None,
            })
        })?;
        Ok(Self {
            slots: slots_storage,
            slot_bytes: bytes,
            occ: HeapOccupancy::new(slots)?,
        })
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.slots.get_mut(id.index()) {
            slot.len = 0;
            slot.transfer = None;
        }
    }

    fn payload(&self, id: SlotId) -> Option<&[u8]> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        let slot = self.slots.get(id.index())?;
        Some(slot.payload())
    }

    fn access(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.occ.try_pin(id)?;
        let idx = id.index();
        let pin = self.occ.pin_flag_mut(id).ok_or(SlotError::InvalidSlot)?;
        let slot = self.slots.get(idx).ok_or(SlotError::InvalidSlot)?;
        let bytes = slot.payload();
        Ok(Access::new(id, bytes, pin))
    }

    fn access_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.occ.try_pin(id)?;
        let idx = id.index();
        let pin = self.occ.pin_flag_mut(id).ok_or(SlotError::InvalidSlot)?;
        let slot = self.slots.get_mut(idx).ok_or(SlotError::InvalidSlot)?;
        slot.materialize();
        Ok(AccessMut::new(id, slot.buf.as_mut(), &mut slot.len, pin))
    }

    fn transfer(&self, id: SlotId) -> Option<BlockTransfer<T>> {
        self.transfer_ref(id)
            .copied()
            .map(BlockTransfer::without_static_body)
    }

    fn transfer_ref(&self, id: SlotId) -> Option<&BlockTransfer<T>> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.slots.get(id.index())?.transfer.as_ref()
    }

    fn set_transfer(&mut self, id: SlotId, transfer: BlockTransfer<T>) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        let slot = self
            .slots
            .get_mut(id.index())
            .ok_or(SlotError::InvalidSlot)?;
        slot.materialize();
        slot.transfer = Some(transfer.without_static_body());
        Ok(())
    }

    fn lookup(&self, key: BlockKey<T>) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            match self.transfer_ref(id) {
                Some(t) if t.key() == key => Some(id),
                _ => None,
            }
        })
    }

    /// Occupied body with the exact key and transfer role.
    #[must_use]
    fn lookup_role(&self, key: BlockKey<T>, role: BlockRole) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            self.transfer_ref(id)
                .filter(|transfer| transfer.key() == key && transfer.role() == role)
                .map(|_| id)
        })
    }

    fn lookup_identity(&self, key: BlockKey<T>, role: BlockRole) -> Option<SlotId> {
        if key.identity().is_absent() {
            return None;
        }
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            match self.transfer_ref(id) {
                Some(t) if same_body_identity(t, key, role) => Some(id),
                _ => None,
            }
        })
    }

    fn admit_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        let transfer = start_incoming(
            key,
            role,
            block,
            payload.len(),
            self.slot_bytes,
            expected_len,
        )?;
        let id = self.acquire().ok_or(BlockTransferError::Saturated)?;
        let offset = if role.is_q_block() {
            block_offset(block.num(), usize::from(block.size()))?
        } else {
            0
        };
        let contiguous = role.is_q_block().then_some(transfer.filled());
        let write_err = {
            let slot = &mut self.slots[id.index()];
            store_incoming(&mut slot.buf, &mut slot.len, offset, payload, contiguous).err()
        };
        if let Some(e) = write_err {
            let _ = self.release(id);
            return Err(e);
        }
        self.slots[id.index()].transfer = Some(transfer);
        Ok(id)
    }

    fn write_incoming(
        &mut self,
        id: SlotId,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied.into()
            } else {
                SlotError::InvalidSlot.into()
            });
        }
        let slot = &mut self.slots[id.index()];
        let transfer = slot
            .transfer
            .as_mut()
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let offset = accept_incoming_role(transfer, block, payload.len(), self.slot_bytes)?;
        let contiguous = role.is_q_block().then_some(transfer.filled());
        store_incoming(&mut slot.buf, &mut slot.len, offset, payload, contiguous)?;
        Ok(BlockProgress::new(
            id,
            transfer.filled(),
            transfer.is_complete(),
        ))
    }

    fn apply_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        if let Some(id) = self
            .lookup_role(key, role)
            .or_else(|| self.lookup_identity(key, role))
        {
            let transfer = self
                .transfer_ref(id)
                .ok_or(BlockTransferError::NoTransfer)?;
            if role.is_q_block() && transfer.expected_len() != expected_len {
                return Err(BlockTransferError::LengthInconsistent);
            }
            return self.write_incoming(id, role, block, payload);
        }
        let id = self.admit_incoming(key, role, block, payload, expected_len)?;
        let transfer = self
            .transfer_ref(id)
            .ok_or(BlockTransferError::NoTransfer)?;
        Ok(BlockProgress::new(
            id,
            transfer.filled(),
            transfer.is_complete(),
        ))
    }

    fn start_outgoing(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        let transfer = if role.is_q_block() {
            BlockTransfer::outgoing_q(key, role, body.len(), szx, self.slot_bytes)?
        } else {
            BlockTransfer::outgoing(key, role, body.len(), szx, self.slot_bytes)?
        };
        let id = self.acquire().ok_or(BlockTransferError::Saturated)?;
        let write_err = {
            let slot = &mut self.slots[id.index()];
            write_range(&mut slot.buf, &mut slot.len, 0, body).err()
        };
        if let Some(e) = write_err {
            let _ = self.release(id);
            return Err(e);
        }
        self.slots[id.index()].transfer = Some(transfer);
        Ok(id)
    }

    fn start_outgoing_static(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        if !matches!(role, BlockRole::OutgoingBlock2 | BlockRole::OutgoingQBlock2) {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let mut transfer = if role.is_q_block() {
            BlockTransfer::outgoing_q(key, role, body.len(), szx, self.slot_bytes)?
        } else {
            BlockTransfer::outgoing(key, role, body.len(), szx, self.slot_bytes)?
        };
        let id = self.acquire().ok_or(BlockTransferError::Saturated)?;
        transfer.retain_static_body(body);
        let slot = &mut self.slots[id.index()];
        slot.len = body.len();
        slot.transfer = Some(transfer);
        Ok(id)
    }

    fn next_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied.into()
            } else {
                SlotError::InvalidSlot.into()
            });
        }
        let transfer = self.slots[id.index()]
            .transfer
            .as_mut()
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (block, offset, len) = if role.is_q_block() {
            transfer.issue_q_outgoing()?
        } else {
            transfer.issue_outgoing()?
        };
        Ok(OutgoingBlock::new(
            id,
            block,
            offset,
            len,
            transfer.is_complete(),
        ))
    }

    fn adopt_smaller_outgoing_szx(
        &mut self,
        id: SlotId,
        role: BlockRole,
        szx: u8,
    ) -> Result<(), BlockTransferError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied.into()
            } else {
                SlotError::InvalidSlot.into()
            });
        }
        let transfer = self.slots[id.index()]
            .transfer
            .as_mut()
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        transfer.adopt_smaller_szx(szx)
    }

    fn next_bert_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied.into()
            } else {
                SlotError::InvalidSlot.into()
            });
        }
        let transfer = self.slots[id.index()]
            .transfer
            .as_mut()
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (block, offset, len) = transfer.issue_bert_outgoing(max_payload)?;
        Ok(OutgoingBlock::new(
            id,
            block,
            offset,
            len,
            transfer.is_complete(),
        ))
    }

    fn ack_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied.into()
            } else {
                SlotError::InvalidSlot.into()
            });
        }
        let transfer = self.slots[id.index()]
            .transfer
            .as_mut()
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (filled, complete) = transfer.ack_q_window(num)?;
        Ok(BlockProgress::new(id, filled, complete))
    }
}

impl<T: OwnedToken> BodyOps<T> for AllocBodyPool<T> {
    fn payload(&self, id: SlotId) -> Option<&[u8]> {
        AllocBodyPool::payload(self, id)
    }

    fn transfer(&self, id: SlotId) -> Option<BlockTransfer<T>> {
        AllocBodyPool::transfer(self, id)
    }

    fn transfer_ref(&self, id: SlotId) -> Option<&BlockTransfer<T>> {
        AllocBodyPool::transfer_ref(self, id)
    }

    fn set_transfer(&mut self, id: SlotId, transfer: BlockTransfer<T>) -> Result<(), SlotError> {
        AllocBodyPool::set_transfer(self, id, transfer)
    }

    fn lookup(&self, key: BlockKey<T>) -> Option<SlotId> {
        AllocBodyPool::lookup(self, key)
    }

    fn admit_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        AllocBodyPool::admit_incoming(self, key, role, block, payload, expected_len)
    }

    fn write_incoming(
        &mut self,
        id: SlotId,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        AllocBodyPool::write_incoming(self, id, role, block, payload)
    }

    fn apply_incoming(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        block: BlockValue,
        payload: &[u8],
        expected_len: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        AllocBodyPool::apply_incoming(self, key, role, block, payload, expected_len)
    }

    fn start_outgoing(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        AllocBodyPool::start_outgoing(self, key, role, body, szx)
    }

    fn start_outgoing_static(
        &mut self,
        key: BlockKey<T>,
        role: BlockRole,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        AllocBodyPool::start_outgoing_static(self, key, role, body, szx)
    }

    fn next_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        AllocBodyPool::next_outgoing(self, id, role)
    }

    fn adopt_smaller_outgoing_szx(
        &mut self,
        id: SlotId,
        role: BlockRole,
        szx: u8,
    ) -> Result<(), BlockTransferError> {
        AllocBodyPool::adopt_smaller_outgoing_szx(self, id, role, szx)
    }

    fn next_bert_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        AllocBodyPool::next_bert_outgoing(self, id, role, max_payload)
    }

    fn ack_outgoing(
        &mut self,
        id: SlotId,
        role: BlockRole,
        num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        AllocBodyPool::ack_outgoing(self, id, role, num)
    }

    fn access(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        AllocBodyPool::access(self, id)
    }

    fn access_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        AllocBodyPool::access_mut(self, id)
    }
}

impl<T: OwnedToken> SlotPool for AllocBodyPool<T> {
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

    fn is_pinned(&self, id: SlotId) -> bool {
        self.occ.is_pinned(id)
    }

    fn cursor(&self) -> usize {
        self.occ.cursor()
    }
}

// A lower bound on all nonzero deadlines; zero means none are stored.
// Removal can leave this bound too early, which only causes a rescan. Insertion
// must lower it before a later query can skip any rows.
#[derive(Default)]
struct DedupExpiry {
    next_due_ms: u64,
}

impl DedupExpiry {
    const fn new() -> Self {
        Self { next_due_ms: 0 }
    }

    fn note(&mut self, entry: &DedupEntry) {
        let due = entry.due_ms();
        if due != 0 && (self.next_due_ms == 0 || due < self.next_due_ms) {
            self.next_due_ms = due;
        }
    }

    fn may_expire(&self, now_ms: u64) -> bool {
        self.next_due_ms != 0 && now_ms >= self.next_due_ms
    }
}

struct AllocDedupTable {
    entries: Vec<Option<DedupEntry>>,
    occ: HeapOccupancy,
    expiry: DedupExpiry,
}

impl AllocDedupTable {
    fn new(entries: usize) -> Result<Self, BuildError> {
        Ok(Self {
            entries: try_array(entries, || Ok(None))?,
            occ: HeapOccupancy::new_unpinned(entries)?,
            expiry: DedupExpiry::new(),
        })
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.entries.get_mut(id.index()) {
            *slot = None;
        }
    }
}

impl DedupStore for AllocDedupTable {
    fn insert(&mut self, entry: DedupEntry) -> Option<SlotId> {
        if let Some(id) = self.lookup(entry.key()) {
            return Some(id);
        }
        let id = self.occ.acquire()?;
        self.expiry.note(&entry);
        self.entries[id.index()] = Some(entry);
        Some(id)
    }

    fn lookup(&self, key: DedupKey) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            match self.entry_ref(id) {
                Some(entry) if entry.key() == key => Some(id),
                _ => None,
            }
        })
    }

    fn remove(&mut self, key: DedupKey) -> bool {
        match self.lookup(key) {
            Some(id) => self.release(id).is_ok(),
            None => false,
        }
    }

    fn entry_ref(&self, id: SlotId) -> Option<&DedupEntry> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.entries.get(id.index()).and_then(Option::as_ref)
    }
}

struct AllocExchangeTable<T: OwnedToken = Token> {
    entries: Vec<Option<ExchangeEntry<T>>>,
    occ: HeapOccupancy,
}

impl<T: OwnedToken> AllocExchangeTable<T> {
    fn new(entries: usize) -> Result<Self, BuildError> {
        Ok(Self {
            entries: try_array(entries, || Ok(None))?,
            occ: HeapOccupancy::new_unpinned(entries)?,
        })
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.entries.get_mut(id.index()) {
            *slot = None;
        }
    }
}

impl<T: OwnedToken> ExchangeStore<T> for AllocExchangeTable<T> {
    fn insert(&mut self, entry: ExchangeEntry<T>) -> Option<SlotId> {
        if let Some(id) = self.lookup(entry.key()) {
            return Some(id);
        }
        let id = self.occ.acquire()?;
        self.entries[id.index()] = Some(entry);
        Some(id)
    }

    fn lookup(&self, key: ExchangeKey<T>) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            match self.entry(id) {
                Some(entry) if entry.key() == key => Some(id),
                _ => None,
            }
        })
    }

    fn take(&mut self, key: ExchangeKey<T>) -> Option<ExchangeEntry<T>> {
        let id = self.lookup(key)?;
        let entry = self.entry(id)?;
        let _ = self.release(id);
        Some(entry)
    }

    fn entry(&self, id: SlotId) -> Option<ExchangeEntry<T>> {
        if !self.occ.is_occupied(id) {
            return None;
        }
        self.entries.get(id.index()).copied().flatten()
    }
}

impl<T: OwnedToken> SlotPool for AllocExchangeTable<T> {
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

impl SlotPool for AllocDedupTable {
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

struct AllocObserveTable<T: OwnedToken = Token> {
    entries: Vec<Option<ObserveInterest<T>>>,
    occ: HeapOccupancy,
}

impl<T: OwnedToken> AllocObserveTable<T> {
    fn new(entries: usize) -> Result<Self, BuildError> {
        Ok(Self {
            entries: try_array(entries, || Ok(None))?,
            occ: HeapOccupancy::new_unpinned(entries)?,
        })
    }

    fn reset(&mut self, id: SlotId) {
        if let Some(slot) = self.entries.get_mut(id.index()) {
            *slot = None;
        }
    }
}

impl<T: OwnedToken> ObserveStore<T> for AllocObserveTable<T> {
    fn insert(&mut self, interest: ObserveInterest<T>) -> Option<SlotId> {
        if let Some(id) = self.lookup(interest.key()) {
            return Some(id);
        }
        let id = self.occ.acquire()?;
        self.entries[id.index()] = Some(interest);
        Some(id)
    }

    fn lookup(&self, key: ObserveKey<T>) -> Option<SlotId> {
        (0..self.occ.slot_count()).find_map(|i| {
            let id = SlotId::from_index(i);
            match self.entry_ref(id) {
                Some(interest) if interest.key() == key => Some(id),
                _ => None,
            }
        })
    }

    fn remove(&mut self, key: ObserveKey<T>) -> bool {
        match self.lookup(key) {
            Some(id) => self.release(id).is_ok(),
            None => false,
        }
    }

    fn take(&mut self, key: ObserveKey<T>) -> Option<ObserveInterest<T>> {
        let id = self.lookup(key)?;
        let interest = *self.entry_ref(id)?;
        let _ = self.release(id);
        Some(interest)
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

    fn set_entry(&mut self, id: SlotId, interest: ObserveInterest<T>) -> Result<(), SlotError> {
        if !self.occ.is_occupied(id) {
            return Err(if id.index() < self.occ.slot_count() {
                SlotError::NotOccupied
            } else {
                SlotError::InvalidSlot
            });
        }
        self.entries[id.index()] = Some(interest);
        Ok(())
    }
}

impl<T: OwnedToken> SlotPool for AllocObserveTable<T> {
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

#[cfg(test)]
mod tests {
    #[test]
    fn allocated_static_body_preserves_progress_capacity_and_copy_on_write() {
        crate::storage::tests::static_body_pool_contract(|| {
            super::AllocBodyPool::<crate::message::Token>::new(1, 1024).unwrap()
        });
    }

    use super::*;

    #[test]
    fn allocated_rx_layout_is_charged_to_the_exact_heap_budget() {
        use super::super::profiles::Constrained;
        use core::mem::size_of;

        let base = Capacities {
            rx_datagram_slots: 1,
            tx_datagram_slots: 4,
            ..Capacities::from_profile::<Constrained>()
        };
        for mut c in [base, base.with_block_wise::<Constrained>()] {
            let four = AllocMemory::<Token>::required_heap_bytes(c).unwrap();
            c.tx_datagram_slots = 5;
            let five = AllocMemory::<Token>::required_heap_bytes(c).unwrap();
            assert_eq!(
                five - four,
                c.tx_datagram_bytes
                    + size_of::<AllocSlot<Option<PendingMark>>>()
                    + size_of::<Option<ExchangeEntry<Token>>>()
                    + 3 * size_of::<bool>()
            );

            c.rx_datagram_slots += 1;
            let required = AllocMemory::<Token>::required_heap_bytes(c).unwrap();
            assert_eq!(
                required - five,
                c.rx_datagram_bytes + size_of::<AllocSlot<()>>() + 2 * size_of::<bool>()
            );
            let limit = required - 1;
            assert!(matches!(
                AllocMemory::<Token>::try_new(c, limit),
                Err(BuildError::HeapBudgetExceeded { required: actual, limit: actual_limit })
                    if actual == required && actual_limit == limit
            ));
            assert_eq!(
                AllocMemory::<Token>::try_new(c, required)
                    .unwrap()
                    .capacities(),
                c
            );
        }
    }

    #[test]
    fn allocated_rx_and_tx_reuse_independent_slot_metadata() {
        let mut c = Capacities::from_profile::<super::super::profiles::Constrained>();
        c.rx_datagram_slots = 1;
        c.tx_datagram_slots = 1;
        let mut storage = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
        let rx = storage.rx_datagram().acquire().unwrap();
        let tx = storage.tx_datagram().acquire().unwrap();
        assert_eq!(rx, tx);
        let sender = Endpoint::v4([192, 0, 2, 1], 5683);
        let peer = Endpoint::v4([192, 0, 2, 2], 5683);
        let mid = MessageId::new(7);

        let rx_bytes = storage.rx_payload_mut(rx).unwrap();
        assert_eq!(rx_bytes.len(), c.rx_datagram_bytes);
        assert_eq!(rx_bytes[c.rx_datagram_bytes - 1], 0);
        rx_bytes[c.rx_datagram_bytes - 1] = 29;
        storage.set_rx_len(rx, c.rx_datagram_bytes).unwrap();
        assert_eq!(
            storage.set_rx_len(rx, c.rx_datagram_bytes + 1),
            Err(SlotError::LengthExceedsSlot)
        );
        storage.set_rx_endpoint(rx, sender).unwrap();
        assert_eq!(storage.rx_endpoint(rx), Some(sender));
        assert_eq!(storage.access_rx(rx).unwrap().as_bytes().last(), Some(&29));
        storage.tx_payload_mut(tx).unwrap()[0] = 17;
        storage.set_tx_len(tx, 1).unwrap();
        assert_eq!(storage.record_pending_con(tx, peer, mid, 100, 25), Some(tx));
        let pending = storage.pending_con(tx).unwrap();
        assert_eq!(pending.rto(), PendingRto::new(100, 25));

        storage.rx_datagram().release(rx).unwrap();
        assert_eq!(storage.rx_datagram().acquire(), Some(rx));
        assert_eq!(storage.rx_payload(rx), Some(&[][..]));
        assert_eq!(storage.rx_endpoint(rx), None);
        assert_eq!(storage.tx_payload(tx), Some(&[17][..]));
        assert_eq!(storage.tx_endpoint(tx), Some(peer));
        assert_eq!(storage.pending_con(tx), Some(pending));
        assert_eq!(storage.lookup_tx_pending(mid, peer), Some(tx));
        assert_eq!(storage.lookup_tx_pending(mid, sender), None);

        storage.tx_datagram().release(tx).unwrap();
        assert_eq!(storage.tx_datagram().acquire(), Some(tx));
        assert_eq!(storage.tx_payload(tx), Some(&[][..]));
        assert_eq!(storage.tx_endpoint(tx), None);
        assert_eq!(storage.pending_con(tx), None);
    }

    // Compare the accelerator against the public row view after mixed mutations.
    // Queries deliberately jump backward as well as forward; no monotonic clock
    // assumption may turn an occupied expired row into a false negative.
    fn check_dedup_expiry_mutations(mut table: AllocDedupTable) {
        let ep = Endpoint::v4([192, 0, 2, 42], 5683);
        let deadlines = [0, 1, 17, 900, u64::MAX];
        let n = table.slot_count();
        for step in 0..500usize {
            let key = DedupKey::new(MessageId::new((step % 11) as u16), ep);
            match step % 5 {
                0 | 1 => {
                    let _ =
                        table.insert(DedupEntry::from(key).with_due_ms(deadlines[(step / 5) % 5]));
                }
                2 => {
                    let _ = table.remove(key);
                }
                3 => {
                    let _ = table.acquire();
                }
                _ if n != 0 => {
                    let _ = table.release(SlotId::from_index((step / 5) % n));
                }
                _ => {}
            }
            let cursor = table.cursor();
            let occupied = table.occupied_count();
            for now in [0, 16, u64::MAX, 1, 901, 17] {
                let expected = (0..n).any(|i| {
                    table
                        .entry_ref(SlotId::from_index(i))
                        .is_some_and(|row| row.due_ms() != 0 && row.due_ms() <= now)
                });
                if table.expiry.may_expire(now) {
                    let bound = (0..n)
                        .filter_map(|i| table.entry_ref(SlotId::from_index(i)))
                        .map(DedupEntry::due_ms)
                        .filter(|&due| due != 0)
                        .min()
                        .unwrap_or(0);
                    table.expiry.next_due_ms = bound;
                }
                assert_eq!(
                    table.expiry.may_expire(now),
                    expected,
                    "step {step}, now {now}"
                );
                assert_eq!(table.cursor(), cursor);
                assert_eq!(table.occupied_count(), occupied);
            }
        }
    }

    #[test]
    fn stale_expiry_bound_requests_one_caller_walk_without_scanning_payloads() {
        let mut table = AllocDedupTable::new(64).unwrap();
        let row = DedupEntry::new(MessageId::new(1), Endpoint::v4([192, 0, 2, 1], 5683));
        table.insert(row.with_due_ms(10)).unwrap();
        assert!(table.remove(row.key()));
        table.insert(row.with_due_ms(100)).unwrap();
        assert!(!table.expiry.may_expire(9));
        // No row is actually due, but the predicate must retain the stale
        // lower bound for App's single walk rather than scan here too.
        assert!(table.expiry.may_expire(10));
        assert_eq!(table.expiry.next_due_ms, 10);
        table.expiry.next_due_ms = 100;
        assert!(!table.expiry.may_expire(10));
        assert!(table.expiry.may_expire(100));
    }

    #[test]
    fn allocated_dedup_expiry_matches_rows_through_mutation_and_clock_reversal() {
        for capacity in [0, 1, 64] {
            check_dedup_expiry_mutations(AllocDedupTable::new(capacity).unwrap());
        }
    }

    fn reference_expire(memory: &mut AllocMemory<Token>, now: u64) {
        for i in 0..memory.dedup.slot_count() {
            let Some(row) = memory
                .dedup
                .entry_ref(SlotId::from_index(i))
                .filter(|row| row.due_ms() != 0 && now >= row.due_ms())
                .copied()
            else {
                continue;
            };
            if let Some(pin) = row.tx_pin() {
                let _ = memory.tx.release(pin);
            }
            let _ = memory.dedup.remove(row.key());
        }
    }

    fn reference_store(memory: &mut AllocMemory<Token>, row: DedupEntry) -> bool {
        if let Some(id) = memory.lookup_dedup(row.key()) {
            let old = *memory.dedup.entry_ref(id).unwrap();
            if let Some(pin) = old.tx_pin() {
                let _ = memory.tx.release(pin);
            }
            let _ = memory.remove_dedup(old.key());
        }
        if memory.insert_dedup(row).is_some() {
            return true;
        }
        let mut oldest: Option<DedupEntry> = None;
        for i in 0..memory.dedup.slot_count() {
            let Some(entry) = memory.dedup.entry_ref(SlotId::from_index(i)) else {
                continue;
            };
            if entry.due_ms() != 0 && oldest.is_none_or(|old| entry.due_ms() < old.due_ms()) {
                oldest = Some(*entry);
            }
        }
        let Some(old) = oldest else {
            return false;
        };
        if let Some(pin) = old.tx_pin() {
            let _ = memory.tx.release(pin);
        }
        let _ = memory.remove_dedup(old.key());
        memory.insert_dedup(row).is_some()
    }

    #[test]
    fn combined_reply_store_matches_original_replacement_eviction_and_pin_ownership() {
        let peer = Endpoint::v4([192, 0, 2, 69], 5683);
        for n in [0, 1, 8, 64] {
            let mut c = Capacities::from_profile::<super::super::profiles::Default>();
            c.dedup_entries = n;
            let mut actual = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
            let mut reference = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
            for step in 0..900usize {
                let key = DedupKey::new(MessageId::new((step % (n + 3)) as u16), peer);
                match step % 7 {
                    0 => {
                        assert_eq!(actual.dedup.acquire(), reference.dedup.acquire());
                    }
                    1 => {
                        assert_eq!(actual.remove_dedup(key), reference.remove_dedup(key));
                    }
                    2 => {
                        let now = [0, 1, 499, 500, u64::MAX][(step / 7) % 5];
                        assert!(actual.try_expire_dedup(now));
                        reference_expire(&mut reference, now);
                    }
                    _ => {
                        let mut row = DedupEntry::from(key)
                            .with_due_ms([0, 1, 500, u64::MAX][(step / 7) % 4])
                            .with_replay(&[step as u8; 32]);
                        if step % 3 == 0 {
                            let pin = actual.tx.acquire();
                            assert_eq!(pin, reference.tx.acquire());
                            if let Some(pin) = pin {
                                actual.tx.payload_mut(pin).unwrap()[0] = step as u8;
                                reference.tx.payload_mut(pin).unwrap()[0] = step as u8;
                                actual.tx.set_len(pin, 1).unwrap();
                                reference.tx.set_len(pin, 1).unwrap();
                                if step % 9 == 0 {
                                    actual.tx.occ.try_pin(pin).unwrap();
                                    reference.tx.occ.try_pin(pin).unwrap();
                                }
                                row = row.with_tx_pin(pin);
                            }
                        }
                        if step % 7 == 3 {
                            // Ordinary duplicate insertion keeps the prior row.
                            assert_eq!(actual.insert_dedup(row), reference.insert_dedup(row));
                        } else {
                            assert_eq!(
                                actual.try_store_app_dedup(row),
                                Some(reference_store(&mut reference, row))
                            );
                        }
                    }
                }
                assert_eq!(actual.dedup.cursor(), reference.dedup.cursor());
                assert_eq!(
                    actual.dedup.occupied_count(),
                    reference.dedup.occupied_count()
                );
                for i in 0..n {
                    let id = SlotId::from_index(i);
                    assert_eq!(
                        actual.dedup.is_occupied(id),
                        reference.dedup.is_occupied(id)
                    );
                    assert_eq!(actual.dedup.entry_ref(id), reference.dedup.entry_ref(id));
                }
                assert_eq!(actual.tx.cursor(), reference.tx.cursor());
                for i in 0..c.tx_datagram_slots {
                    let id = SlotId::from_index(i);
                    assert_eq!(actual.tx.is_occupied(id), reference.tx.is_occupied(id));
                    assert_eq!(actual.tx.is_pinned(id), reference.tx.is_pinned(id));
                    assert_eq!(actual.tx.payload(id), reference.tx.payload(id));
                }
                for now in [0, 1, 500, u64::MAX] {
                    if !actual.dedup.expiry.may_expire(now) {
                        assert!(
                            (0..n)
                                .filter_map(|i| actual.dedup.entry_ref(SlotId::from_index(i)))
                                .all(|row| row.due_ms() == 0 || row.due_ms() > now)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bulk_expiry_matches_original_rows_pins_cursors_and_failed_tx_release() {
        let peer = Endpoint::v4([192, 0, 2, 68], 5683);
        for n in [0, 1, 8, 64] {
            let mut c = Capacities::from_profile::<super::super::profiles::Default>();
            c.dedup_entries = n;
            let mut actual = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
            let mut reference = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
            for i in 0..n {
                let mut a = DedupEntry::new(MessageId::new(i as u16), peer)
                    .with_due_ms(if i % 3 == 0 { 1 } else { u64::MAX })
                    .with_replay(&[i as u8; 32]);
                let mut b = a;
                if i < 2 {
                    let tx = actual.tx.acquire().unwrap();
                    assert_eq!(reference.tx.acquire(), Some(tx));
                    actual.tx.payload_mut(tx).unwrap()[0] = i as u8;
                    reference.tx.payload_mut(tx).unwrap()[0] = i as u8;
                    actual.tx.set_len(tx, 1).unwrap();
                    reference.tx.set_len(tx, 1).unwrap();
                    if i == 1 {
                        actual.tx.occ.try_pin(tx).unwrap();
                        reference.tx.occ.try_pin(tx).unwrap();
                    }
                    a = a.with_tx_pin(tx);
                    b = b.with_tx_pin(tx);
                }
                assert_eq!(actual.insert_dedup(a), reference.insert_dedup(b));
            }
            for step in 0..300usize {
                let key = DedupKey::new(MessageId::new((step % (n + 1)) as u16), peer);
                match step % 4 {
                    0 => {
                        let row = DedupEntry::from(key)
                            .with_due_ms([0, 1, 500, u64::MAX][(step / 4) % 4])
                            .with_replay(&[step as u8; 16]);
                        assert_eq!(actual.insert_dedup(row), reference.insert_dedup(row));
                    }
                    1 => {
                        assert_eq!(actual.remove_dedup(key), reference.remove_dedup(key));
                    }
                    2 => {
                        assert_eq!(actual.dedup.acquire(), reference.dedup.acquire());
                    }
                    _ => {
                        let now = [0, 1, 499, 500, u64::MAX][(step / 4) % 5];
                        assert!(actual.try_expire_dedup(now));
                        reference_expire(&mut reference, now);
                    }
                }
                assert_eq!(actual.dedup.cursor(), reference.dedup.cursor());
                assert_eq!(
                    actual.dedup.occupied_count(),
                    reference.dedup.occupied_count()
                );
                for i in 0..n {
                    let id = SlotId::from_index(i);
                    assert_eq!(
                        actual.dedup.is_occupied(id),
                        reference.dedup.is_occupied(id)
                    );
                    assert_eq!(actual.dedup.entry_ref(id), reference.dedup.entry_ref(id));
                }
                assert_eq!(actual.tx.cursor(), reference.tx.cursor());
                for i in 0..c.tx_datagram_slots {
                    let id = SlotId::from_index(i);
                    assert_eq!(actual.tx.is_occupied(id), reference.tx.is_occupied(id));
                    assert_eq!(actual.tx.is_pinned(id), reference.tx.is_pinned(id));
                    assert_eq!(actual.tx.payload(id), reference.tx.payload(id));
                }
            }
        }
    }

    #[test]
    fn allocated_tables_saturate_rotate_and_reset_without_pins() {
        let ep = Endpoint::v4([192, 0, 2, 1], 5683);
        for n in [0, 1, 3] {
            let mut dedup = AllocDedupTable::new(n).unwrap();
            let mut observe = AllocObserveTable::<Token>::new(n).unwrap();
            let mut exchange = AllocExchangeTable::<Token>::new(n).unwrap();
            let row = |i| DedupEntry::new(MessageId::new(i as u16), ep).with_replay(&[7]);
            let interest = |i| ObserveInterest::new(Token::new(&[i as u8]).unwrap(), ep);
            let request = |i| {
                ExchangeEntry::new(
                    Token::new(&[i as u8]).unwrap(),
                    ep,
                    MessageId::new(i as u16),
                    SlotId::from_index(i),
                )
            };
            // Move each independent cursor before filling and refilling.
            for round in 0..3 {
                dedup.advance(2);
                observe.advance(2);
                exchange.advance(2);
                let start = dedup.cursor();
                for i in 0..n {
                    let id = SlotId::from_index((start + i) % n);
                    assert_eq!(dedup.insert(row(i)), Some(id));
                    assert_eq!(observe.insert(interest(i)), Some(id));
                    assert_eq!(exchange.insert(request(i)), Some(id));
                    assert_eq!(dedup.insert(row(i).with_due_ms(99)), Some(id));
                    assert_eq!(observe.insert(interest(i)), Some(id));
                    assert_eq!(exchange.insert(request(i)), Some(id));
                    assert_eq!(dedup.entry_ref(id), Some(&row(i)));
                    assert_eq!(observe.entry_ref(id).copied(), Some(interest(i)));
                    assert_eq!(exchange.entry(id), Some(request(i)));
                    assert!(!dedup.is_pinned(id));
                    assert!(!observe.is_pinned(id));
                    assert!(!exchange.is_pinned(id));
                }
                assert_eq!(dedup.occupied_count(), n);
                assert_eq!(observe.occupied_count(), n);
                assert_eq!(exchange.occupied_count(), n);
                assert_eq!(dedup.insert(row(n)), None);
                assert_eq!(observe.insert(interest(n)), None);
                assert_eq!(exchange.insert(request(n)), None);
                assert_eq!(dedup.cursor(), start);
                assert_eq!(observe.cursor(), start);
                assert_eq!(exchange.cursor(), start);
                for i in 0..n {
                    assert!(dedup.remove(row(i).key()));
                    assert!(!dedup.remove(row(i).key()));
                    if round == 1 {
                        assert!(observe.remove(interest(i).key()));
                    } else {
                        assert_eq!(observe.take(interest(i).key()), Some(interest(i)));
                    }
                    assert_eq!(observe.take(interest(i).key()), None);
                    assert_eq!(exchange.take(request(i).key()), Some(request(i)));
                    assert_eq!(exchange.take(request(i).key()), None);
                }
                assert_eq!(dedup.occupied_count(), 0);
                assert_eq!(observe.occupied_count(), 0);
                assert_eq!(exchange.occupied_count(), 0);
                // Raw acquire/release must also clear payload before reuse.
                for _ in 0..n {
                    let d = dedup.acquire().unwrap();
                    let o = observe.acquire().unwrap();
                    let x = exchange.acquire().unwrap();
                    assert_eq!(dedup.entry_ref(d), None);
                    assert_eq!(observe.entry_ref(o).copied(), None);
                    assert_eq!(exchange.entry(x), None);
                    dedup.release(d).unwrap();
                    observe.release(o).unwrap();
                    exchange.release(x).unwrap();
                }
            }
        }
    }

    #[test]
    fn allocated_pool_access_keeps_real_pins_and_drop_releases_them() {
        // Both real pool owners expose Access; the tables never do.
        macro_rules! check_pool {
            ($pool:expr) => {{
                let mut pool = $pool;
                let id = pool.acquire().unwrap();
                {
                    let mut access = pool.access_mut(id).unwrap();
                    assert!(access.is_pinned());
                    access.bytes_mut()[0] = 7;
                    access.set_len(1).unwrap();
                }
                assert!(!pool.is_pinned(id));
                {
                    let access = pool.access(id).unwrap();
                    assert!(access.is_pinned());
                    assert_eq!(access.as_bytes(), &[7]);
                }
                assert!(!pool.is_pinned(id));
                // Forget only to end the borrow while leaving the real pin set.
                for mutable in [false, true] {
                    if mutable {
                        core::mem::forget(pool.access_mut(id).unwrap());
                    } else {
                        core::mem::forget(pool.access(id).unwrap());
                    }
                    assert!(pool.is_pinned(id));
                    assert_eq!(pool.release(id), Err(SlotError::Pinned));
                    assert_eq!(pool.occupied_count(), 1);
                    assert!(matches!(pool.access(id), Err(SlotError::Pinned)));
                    assert!(matches!(pool.access_mut(id), Err(SlotError::Pinned)));
                    // Test-only recovery of the deliberately forgotten guard.
                    *pool.occ.pin_flag_mut(id).unwrap() = false;
                }
                pool.release(id).unwrap();
                assert_eq!(pool.acquire(), Some(id));
                assert_eq!(pool.payload(id), Some(&[][..]));
                pool.release(id).unwrap();
            }};
        }
        check_pool!(AllocDatagramPool::<()>::new(1, 16).unwrap());
        check_pool!(AllocDatagramPool::<Option<PendingMark>>::new(1, 16).unwrap());
        check_pool!(AllocBodyPool::<Token>::new(1, 1024).unwrap());
    }

    #[test]
    fn allocated_exchange_survives_tx_release_and_reuse() {
        let c = Capacities::from_profile::<crate::storage::profiles::Constrained>();
        let mut memory = AllocMemory::<Token>::try_new(c, usize::MAX).unwrap();
        let tx = memory.tx.acquire().unwrap();
        let row = ExchangeEntry::new(
            Token::EMPTY,
            Endpoint::v4([192, 0, 2, 1], 5683),
            MessageId::new(1),
            tx,
        );
        let id = memory.exchange.insert(row).unwrap();
        memory.tx.release(tx).unwrap();
        for _ in 0..c.tx_datagram_slots {
            let reused = memory.tx.acquire().unwrap();
            assert_eq!(memory.exchange.entry(id), Some(row));
            memory.tx.release(reused).unwrap();
        }
        assert_eq!(memory.exchange.take(row.key()), Some(row));
        assert_eq!(memory.exchange.occupied_count(), 0);
    }
}
