//! [`Engine`]: acquire / release / rotate against [`Storage`].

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
use super::Metrics;
use super::ObserveExpiry;
use super::ObserveInterest;
use super::ObserveKey;
use super::ObserveLifetime;
use super::ObserveResource;
use super::ObserveSlots;
use super::PendingCon;
use super::PendingCons;
use super::Retransmit;
use super::SlotError;
use super::SlotId;
use super::Storage;
use super::block::{
    BlockKey, BlockProgress, BlockRole, BlockTransfer, BodyTag, OutgoingBlock, QBlockRecover,
    RequestBinding, same_body_identity,
};
use super::pending::peer_at_nstart;
use crate::error::{BlockTransferError, SlotMessageError, ValueError};
use crate::message::{
    BlockValue, Code, Echo, EchoFreshness, EncodedUint, Message, MessageId, Opt, OptionsBuilder,
    OwnedToken, ParsedMessage, Type, encode_uint,
};

/// Protocol engine over bounded [`Storage`].
///
/// This is the **advanced path**. [`crate::App`] already runs
/// [`Self::progress`], routing, Observe, and Block/Q-Block inside
/// [`crate::App::poll`]. Reach here via [`crate::App::engine_mut`] only
/// when you need explicit slots, [`Access`] / [`AccessMut`], or policy
/// App does not apply. Engine BERT (SZX 7) codecs exist; App does not
/// expose them.
///
/// One [`Self::progress`] pass: CON retransmit, one unpinned RX step, one
/// Observe notify (skips an endpoint at notification NSTART), at most one
/// Observe expiry, at most one due Q-Block recover. The caller owns
/// clock, socket ([`super::DatagramIo`]), and RST / remaining 4.xx
/// policy. [`Self::echo_freshness`] classifies timestamp age only; App uses
/// caller-owned [`crate::app::EchoPolicy`] verification. This type does not invent 4.02 / 4.08 / 2.31 / RST policy.
///
/// Wrapping [`Metrics`] sit on this type. Copy with [`Self::metrics`];
/// [`crate::App::metrics`] is the same snapshot from the happy path.
#[derive(Debug)]
pub struct Engine<S: Storage> {
    storage: S,
    metrics: Metrics,
    #[cfg(feature = "diagnostics")]
    work_metrics: super::WorkMetrics,
}

impl<S: Storage> Engine<S> {
    pub(crate) fn from_storage(storage: S) -> Self {
        Self {
            storage,
            metrics: Metrics::ZERO,
            #[cfg(feature = "diagnostics")]
            work_metrics: super::WorkMetrics::ZERO,
        }
    }

    /// Copy of wrapping reactor counters.
    ///
    /// Always-on `u32` fields (64 bytes). A `std` dogfood bin can print
    /// after a run (`format!("{}", engine.metrics())` or `"{snap:?}"`).
    /// [`crate::App::metrics`] forwards here. Reset with
    /// [`Self::reset_metrics`].
    #[must_use]
    pub const fn metrics(&self) -> Metrics {
        self.metrics
    }

    /// Zero all reactor counters.
    pub fn reset_metrics(&mut self) {
        self.metrics = Metrics::ZERO;
    }

    #[inline]
    pub(crate) fn metrics_mut(&mut self) -> &mut Metrics {
        &mut self.metrics
    }

    /// Copy optional request-path work counters without clocks or allocation.
    #[cfg(feature = "diagnostics")]
    #[must_use]
    pub const fn work_metrics(&self) -> super::WorkMetrics {
        self.work_metrics
    }

    /// Reset work counters independently of the always-on reactor counters.
    #[cfg(feature = "diagnostics")]
    pub fn reset_work_metrics(&mut self) {
        self.work_metrics = super::WorkMetrics::ZERO;
    }

    #[cfg(feature = "diagnostics")]
    pub(crate) fn work_metrics_mut(&mut self) -> &mut super::WorkMetrics {
        &mut self.work_metrics
    }

    /// Borrow the backing store.
    #[must_use]
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Borrow the backing store mutably.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Configured sizes of the backing store.
    #[must_use]
    pub fn capacities(&self) -> Capacities {
        self.storage.capacities()
    }

    /// Snapshot occupancy and capacity without changing storage or counters.
    ///
    /// Requires exclusive access because [`Storage`] exposes mutable pool views.
    /// Work is constant: six existing occupancy counters, without scanning slots.
    #[must_use]
    pub fn storage_usage(&mut self) -> super::StorageUsage {
        use super::PoolUsage;
        super::StorageUsage {
            rx_datagram: PoolUsage::read(self.storage.rx_datagram()),
            tx_datagram: PoolUsage::read(self.storage.tx_datagram()),
            dedup: PoolUsage::read(self.storage.dedup()),
            observe: PoolUsage::read(self.storage.observe()),
            rx_body: self.storage.rx_body().map(|pool| PoolUsage::read(pool)),
            tx_body: self.storage.tx_body().map(|pool| PoolUsage::read(pool)),
        }
    }

    /// Echo option on `parsed`. `Ok(None)` if absent.
    pub fn echo(parsed: &ParsedMessage<'_, S::Token>) -> Result<Option<Echo>, ValueError> {
        Echo::from_message(parsed)
    }

    /// Time-based freshness of a mint-shaped Echo on `parsed`.
    ///
    /// This does not verify issuance, a MAC, or endpoint/security binding.
    /// Event-based freshness is equality against a caller-owned [`Echo`].
    /// Does not invent 4.01 / RST policy. See `knowledge/rfcs/rfc9175.txt`.
    #[must_use]
    pub fn echo_freshness(
        parsed: &ParsedMessage<'_, S::Token>,
        now_ms: u64,
        fresh_ms: u64,
    ) -> EchoFreshness {
        EchoFreshness::of(parsed, now_ms, fresh_ms)
    }

    /// Whether this engine’s Storage includes body pools.
    #[must_use]
    pub fn has_body_pools(&self) -> bool {
        self.storage.capacities().has_body_pools()
    }

    /// Acquire one RX datagram slot, or `None` if the pool is saturated.
    pub fn acquire_rx(&mut self) -> Option<SlotId> {
        match self.storage.rx_datagram().acquire() {
            Some(id) => Some(id),
            None => {
                Metrics::inc(&mut self.metrics.hard_rx_exhausted);
                Metrics::inc(&mut self.metrics.saturated);
                None
            }
        }
    }

    /// Release an RX datagram slot.
    pub fn release_rx(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.storage.rx_datagram().release(id)
    }

    /// Advance the RX datagram rotating cursor.
    pub fn rotate_rx(&mut self) {
        self.advance_rx(1);
    }

    /// Jump the RX datagram rotating cursor by `steps` slots.
    pub fn advance_rx(&mut self, steps: usize) {
        self.storage.rx_datagram().advance(steps);
    }

    /// Acquire one TX datagram slot, or `None` if the pool is saturated.
    pub fn acquire_tx(&mut self) -> Option<SlotId> {
        match self.storage.tx_datagram().acquire() {
            Some(id) => Some(id),
            None => {
                Metrics::inc(&mut self.metrics.hard_tx_exhausted);
                Metrics::inc(&mut self.metrics.saturated);
                None
            }
        }
    }

    /// Release a TX datagram slot.
    pub fn release_tx(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.storage.tx_datagram().release(id)
    }

    /// Advance the TX datagram rotating cursor.
    pub fn rotate_tx(&mut self) {
        self.storage.tx_datagram().rotate();
    }

    /// Acquire one RX body slot. `None` if body pools are absent or saturated.
    pub fn acquire_rx_body(&mut self) -> Option<SlotId> {
        let id = self.storage.rx_body()?.acquire();
        if id.is_none() {
            Metrics::inc(&mut self.metrics.saturated);
        }
        id
    }

    /// Release an RX body slot.
    pub fn release_rx_body(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.storage
            .rx_body()
            .ok_or(SlotError::InvalidSlot)?
            .release(id)
    }

    /// Advance the RX body rotating cursor. No-op when body pools are absent.
    pub fn rotate_rx_body(&mut self) {
        self.advance_rx_body(1);
    }

    /// Jump the RX body rotating cursor by `steps` slots. No-op when body pools are absent.
    pub fn advance_rx_body(&mut self, steps: usize) {
        if let Some(pool) = self.storage.rx_body() {
            pool.advance(steps);
        }
    }

    /// Acquire one TX body slot. `None` if body pools are absent or saturated.
    pub fn acquire_tx_body(&mut self) -> Option<SlotId> {
        let id = self.storage.tx_body()?.acquire();
        if id.is_none() {
            Metrics::inc(&mut self.metrics.saturated);
        }
        id
    }

    /// Release a TX body slot.
    pub fn release_tx_body(&mut self, id: SlotId) -> Result<(), SlotError> {
        self.storage
            .tx_body()
            .ok_or(SlotError::InvalidSlot)?
            .release(id)
    }

    /// Advance the TX body rotating cursor. No-op when body pools are absent.
    pub fn rotate_tx_body(&mut self) {
        if let Some(pool) = self.storage.tx_body() {
            pool.rotate();
        }
    }

    /// Jump the Observe table rotating cursor by `steps` slots.
    pub(crate) fn advance_observe(&mut self, steps: usize) {
        self.storage.observe().advance(steps);
    }

    /// Occupied RX datagram slots.
    pub fn rx_occupied(&mut self) -> usize {
        self.storage.rx_datagram().occupied_count()
    }

    /// Occupied TX datagram slots.
    pub fn tx_occupied(&mut self) -> usize {
        self.storage.tx_datagram().occupied_count()
    }

    /// RX datagram cursor (next acquire search start).
    pub fn rx_cursor(&mut self) -> usize {
        self.storage.rx_datagram().cursor()
    }

    /// TX datagram cursor (next acquire search start).
    pub fn tx_cursor(&mut self) -> usize {
        self.storage.tx_datagram().cursor()
    }

    /// RX body cursor, if body pools exist.
    pub fn rx_body_cursor(&mut self) -> Option<usize> {
        self.storage.rx_body().map(|pool| pool.cursor())
    }

    /// Whether RX datagram `id` is pinned by a live [`Access`].
    #[must_use]
    pub fn rx_is_pinned(&mut self, id: SlotId) -> bool {
        self.storage.rx_datagram().is_pinned(id)
    }

    /// Whether TX datagram `id` is pinned by a live [`Access`] or [`AccessMut`].
    #[must_use]
    pub fn tx_is_pinned(&mut self, id: SlotId) -> bool {
        self.storage.tx_datagram().is_pinned(id)
    }

    /// Whether RX body `id` is pinned. `false` when body pools are absent.
    #[must_use]
    pub fn rx_body_is_pinned(&mut self, id: SlotId) -> bool {
        self.storage
            .rx_body()
            .map(|pool| pool.is_pinned(id))
            .unwrap_or(false)
    }

    /// Whether TX body `id` is pinned. `false` when body pools are absent.
    #[must_use]
    pub fn tx_body_is_pinned(&mut self, id: SlotId) -> bool {
        self.storage
            .tx_body()
            .map(|pool| pool.is_pinned(id))
            .unwrap_or(false)
    }
}

impl<S: Storage + DatagramSlots> Engine<S> {
    /// Decode the occupied RX datagram with [`crate::message::decode`].
    ///
    /// Does not run [`ParsedMessage::check_rfc7252_options`] or
    /// [`ParsedMessage::check_rfc7252_formats`].
    pub fn decode_rx(&self, id: SlotId) -> Result<ParsedMessage<'_, S::Token>, SlotMessageError> {
        decode_occupied::<S::Token>(self.storage.rx_payload(id))
    }

    /// Decode the occupied TX datagram with [`crate::message::decode`].
    pub fn decode_tx(&self, id: SlotId) -> Result<ParsedMessage<'_, S::Token>, SlotMessageError> {
        decode_occupied::<S::Token>(self.storage.tx_payload(id))
    }

    /// Encode `msg` into an acquired RX slot and [`DatagramSlots::set_rx_len`].
    pub fn encode_rx(
        &mut self,
        id: SlotId,
        msg: &Message<'_, impl OwnedToken>,
    ) -> Result<usize, SlotMessageError> {
        let n = encode_occupied(self.storage.rx_payload_mut(id), msg)?;
        self.storage.set_rx_len(id, n)?;
        Ok(n)
    }

    /// Encode `msg` into an acquired TX slot and [`DatagramSlots::set_tx_len`].
    pub fn encode_tx(
        &mut self,
        id: SlotId,
        msg: &Message<'_, impl OwnedToken>,
    ) -> Result<usize, SlotMessageError> {
        let n = encode_occupied(self.storage.tx_payload_mut(id), msg)?;
        self.storage.set_tx_len(id, n)?;
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(
            &mut self.work_metrics.tx_payload_encoded_bytes,
            msg.payload().len(),
        );
        Ok(n)
    }

    /// Copy `bytes` into an acquired RX slot, record length, and set sidecar [`Endpoint`].
    pub fn write_rx(
        &mut self,
        id: SlotId,
        bytes: &[u8],
        endpoint: Endpoint,
    ) -> Result<usize, SlotError> {
        copy_into_slot(self.storage.rx_payload_mut(id), bytes)?;
        self.storage.set_rx_len(id, bytes.len())?;
        self.storage.set_rx_endpoint(id, endpoint)?;
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.raw_rx_copied_bytes, bytes.len());
        Ok(bytes.len())
    }

    /// Copy `bytes` into an acquired TX slot, record length, and set sidecar [`Endpoint`].
    pub fn write_tx(
        &mut self,
        id: SlotId,
        bytes: &[u8],
        endpoint: Endpoint,
    ) -> Result<usize, SlotError> {
        self.check_tx_destination(id, endpoint, |mid| matches_reserved_con(bytes, mid))?;
        copy_into_slot(self.storage.tx_payload_mut(id), bytes)?;
        self.storage.set_tx_len(id, bytes.len())?;
        self.storage.set_tx_endpoint(id, endpoint)?;
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.raw_tx_copied_bytes, bytes.len());
        Ok(bytes.len())
    }

    /// Sidecar [`Endpoint`] for an occupied RX slot.
    #[must_use]
    pub fn rx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        self.storage.rx_endpoint(id)
    }

    /// Sidecar [`Endpoint`] for an occupied TX slot.
    #[must_use]
    pub fn tx_endpoint(&self, id: SlotId) -> Option<Endpoint> {
        self.storage.tx_endpoint(id)
    }

    /// Set RX sidecar [`Endpoint`]. Not written into the byte buffer.
    pub fn set_rx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        self.storage.set_rx_endpoint(id, endpoint)
    }

    /// Set the destination of an occupied TX slot without changing its bytes.
    ///
    /// An unsent CON reservation may move if the new physical peer has NSTART
    /// credit. After moving it, use the updated [`PendingCon`] snapshot to
    /// commit or cancel. The caller supplies bytes and a Message ID appropriate
    /// for the new peer (RFC 7252 §4.4). An empty slot can be filled after
    /// the move. An encoded CON must match the reservation's MID. Call,
    /// security and exchange state are caller-owned.
    /// A transmitted CON keeps its destination for ACK/RST and retries. A
    /// refused move returns [`SlotError::PendingDestination`] before mutation.
    pub fn set_tx_endpoint(&mut self, id: SlotId, endpoint: Endpoint) -> Result<(), SlotError> {
        self.check_tx_destination(id, endpoint, |mid| {
            self.storage
                .tx_payload(id)
                .is_some_and(|bytes| bytes.is_empty() || matches_reserved_con(bytes, mid))
        })?;
        self.storage.set_tx_endpoint(id, endpoint)
    }

    fn check_tx_destination(
        &self,
        id: SlotId,
        dest: Endpoint,
        matches_wire: impl FnOnce(MessageId) -> bool,
    ) -> Result<(), SlotError> {
        let Some(started) = self.storage.tx_con_started(id) else {
            return Ok(());
        };
        let original = self.storage.tx_endpoint(id);
        if original == Some(dest) {
            return Ok(());
        }
        if started || !self.storage.tx_pending_mid(id).is_some_and(matches_wire) {
            return Err(SlotError::PendingDestination);
        }
        if original.map(Endpoint::physical) != Some(dest.physical())
            && peer_at_nstart(self.capacities().tx_datagram_slots, dest, |slot| {
                self.storage.tx_pending_mid(slot)?;
                self.storage.tx_endpoint(slot)
            })
        {
            return Err(SlotError::PendingDestination);
        }
        Ok(())
    }

    /// Read access to an occupied RX datagram. Pins `id` until dropped.
    ///
    /// Release of `id` returns [`SlotError::Pinned`] while the guard is
    /// live. The [`crate::App`] happy path does not need this; see
    /// [`Access`].
    pub fn access_rx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.storage.access_rx(id)
    }

    /// Read access to an occupied TX datagram. Pins `id` until dropped.
    ///
    /// See [`Access`]. The [`crate::App`] happy path does not need this.
    pub fn access_tx(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.storage.access_tx(id)
    }

    /// Write access to an occupied TX datagram buffer. Pins `id` until dropped.
    ///
    /// See [`AccessMut`]. The [`crate::App`] happy path does not need this.
    pub fn access_tx_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.storage.access_tx_mut(id)
    }
}

impl<S: Storage + DedupSlots> Engine<S> {
    /// Insert a Dedup Table row, or return the existing slot if the key is present.
    ///
    /// `None` when the table is full and the key is not already stored. Scans
    /// the configured capacity (O(n)).
    pub fn insert_dedup(&mut self, entry: DedupEntry) -> Option<SlotId> {
        self.storage.insert_dedup(entry)
    }

    /// Occupied Dedup Table slot matching `key`, if any. O(n) in capacity.
    #[must_use]
    pub fn lookup_dedup(&self, key: DedupKey) -> Option<SlotId> {
        self.storage.lookup_dedup(key)
    }

    /// Release the Dedup Table slot matching `key`, if occupied. O(n) in capacity.
    pub fn remove_dedup(&mut self, key: DedupKey) -> bool {
        self.storage.remove_dedup(key)
    }

    /// Borrow the occupied Dedup Table payload without copying its replay buffer.
    #[must_use]
    pub fn dedup_entry_ref(&self, id: SlotId) -> Option<&DedupEntry> {
        self.storage.dedup_entry_ref(id)
    }

    pub(crate) fn dedup_occupied_hint(&self) -> Option<usize> {
        self.storage.dedup_occupied_count()
    }

    /// Copy the occupied Dedup Table payload at `id`, including its replay buffer.
    #[must_use]
    pub fn dedup_entry(&self, id: SlotId) -> Option<DedupEntry> {
        self.storage.dedup_entry(id)
    }
}

impl<S: Storage + PendingCons> Engine<S> {
    /// Reserve NSTART capacity for an initial CON before transport acceptance.
    ///
    /// No timer starts and ACK/RST cannot match this reservation. The occupied
    /// packet remains caller-owned. Commit after acceptance or cancel on refusal
    /// or cancellation; both operations require the exact returned snapshot.
    pub fn reserve_pending_con(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
        message_id: MessageId,
    ) -> Option<PendingCon> {
        let reserved = self.storage.reserve_pending_con(id, endpoint, message_id);
        if reserved.is_none() {
            let n = self.storage.capacities().tx_datagram_slots;
            if peer_at_nstart(n, endpoint, |sid| {
                self.storage.pending_con(sid).map(PendingCon::endpoint)
            }) {
                Metrics::inc(&mut self.metrics.nstart_reject);
            }
        }
        reserved
    }

    /// Start an initial CON's RTO after complete transport acceptance.
    ///
    /// `now_ms` is the completion timestamp in the same monotonic clock domain
    /// as subsequent polling. This does not send. Refusal preserves the packet
    /// and sidecar; it does not imply that a preceding transport send failed.
    pub fn commit_pending_con(
        &mut self,
        expected: PendingCon,
        now_ms: u64,
        jitter_ms: u32,
    ) -> Option<PendingCon> {
        self.storage.commit_pending_con(expected, now_ms, jitter_ms)
    }

    /// Cancel an exact untransmitted reservation without releasing packet bytes.
    /// Sent, stale or absent reservations refuse. This is local cancellation,
    /// distinct from wire ACK/RST matching through [`Self::take_pending_con`].
    pub fn cancel_pending_con(&mut self, expected: PendingCon) -> bool {
        self.storage.cancel_pending_con(expected)
    }

    /// Atomically replace one exact pending CON, retaining its slot and RTO.
    ///
    /// See [`PendingCons::replace_pending_con`] for staging, MID selection,
    /// refusal guarantees and higher-layer ownership responsibilities.
    pub fn replace_pending_con(
        &mut self,
        expected: PendingCon,
        bytes: &[u8],
    ) -> Result<PendingCon, super::PendingReplaceError> {
        let replacement = self.storage.replace_pending_con(expected, bytes)?;
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.raw_tx_copied_bytes, bytes.len());
        Ok(replacement)
    }

    /// Record occupied TX `id` as a pending CON (`message_id` + `endpoint`).
    ///
    /// Initializes RTO from [`crate::message::Transmission`] using caller `now_ms`
    /// and `jitter_ms` (no OS clock; `0` jitter is the ACK_TIMEOUT floor).
    /// Sets the TX sidecar endpoint. `None` when the slot is free or out of
    /// range, or when outstanding pending CONs to `endpoint` already equal
    /// [`crate::message::Transmission::NSTART`]. Idempotent for the same MID and
    /// endpoint on `id` (RTO is not reset). A recorded owner keeps its destination.
    pub fn record_pending_con(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
        message_id: MessageId,
        now_ms: u64,
        jitter_ms: u32,
    ) -> Option<SlotId> {
        let recorded = self
            .storage
            .record_pending_con(id, endpoint, message_id, now_ms, jitter_ms);
        if recorded.is_none() {
            let n = self.storage.capacities().tx_datagram_slots;
            if peer_at_nstart(n, endpoint, |sid| {
                self.storage.pending_con(sid).map(PendingCon::endpoint)
            }) {
                Metrics::inc(&mut self.metrics.nstart_reject);
            }
        }
        recorded
    }

    /// Occupied TX slot pending for `message_id` and `endpoint`, if any. O(n).
    #[must_use]
    pub fn lookup_pending_con(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        self.storage.lookup_pending_con(message_id, endpoint)
    }

    /// Find local ownership of a CON, including an unsent reservation.
    ///
    /// Use for local cancellation or replacement only. Unlike
    /// [`Self::lookup_pending_con`], this is not evidence that a packet has
    /// reached the transport and must not authorize an ACK, RST or response.
    #[must_use]
    pub fn lookup_owned_con(&self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        (0..self.capacities().tx_datagram_slots)
            .map(SlotId::from_index)
            .find(|&id| {
                self.pending_con(id)
                    .is_some_and(|row| row.message_id() == message_id && row.endpoint() == endpoint)
            })
    }

    /// Clear pending and RTO for the matching TX slot. The slot stays occupied.
    ///
    /// The caller releases the returned slot. `None` on miss.
    pub fn take_pending_con(
        &mut self,
        message_id: MessageId,
        endpoint: Endpoint,
    ) -> Option<SlotId> {
        self.storage.take_pending_con(message_id, endpoint)
    }

    /// Pending CON view at TX `id`, if that slot is marked pending.
    #[must_use]
    pub fn pending_con(&self, id: SlotId) -> Option<PendingCon> {
        self.storage.pending_con(id)
    }

    #[inline]
    #[must_use]
    pub(crate) fn has_pending_cons(&self) -> bool {
        self.storage.has_pending_cons()
    }

    pub(crate) fn pending_con_count_hint(&self) -> Option<usize> {
        self.storage.pending_con_count()
    }

    /// If `parsed` is an empty ACK or RST, take the matching pending CON.
    ///
    /// Match is Message ID plus `endpoint`. Clears pending and RTO. Returns
    /// the TX slot id; the caller releases it. `None` when the datagram is
    /// not an empty ACK/RST or no pending CON matches. Does not consult the
    /// Dedup Table.
    pub fn match_empty_ack_rst(
        &mut self,
        parsed: &ParsedMessage<'_, impl crate::message::OwnedToken>,
        endpoint: Endpoint,
    ) -> Option<SlotId> {
        if !parsed.is_empty_ack_or_rst() {
            return None;
        }
        self.match_empty_control(parsed.is_empty_ack(), parsed.message_id(), endpoint, None)
    }

    pub(crate) fn match_empty_control(
        &mut self,
        is_ack: bool,
        message_id: MessageId,
        endpoint: Endpoint,
        pending_hint: Option<SlotId>,
    ) -> Option<SlotId> {
        if is_ack {
            Metrics::inc(&mut self.metrics.empty_ack);
        } else {
            Metrics::inc(&mut self.metrics.empty_rst);
        }
        if !self.storage.has_pending_cons() {
            return None;
        }
        match pending_hint {
            Some(tx) => self.storage.take_pending_con_at(tx, message_id, endpoint),
            None => self.storage.take_pending_con(message_id, endpoint),
        }
    }

    /// Decode occupied RX `id` and [`Self::match_empty_ack_rst`] using its sidecar endpoint.
    pub fn match_empty_ack_rst_rx(&mut self, id: SlotId) -> Result<Option<SlotId>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        let endpoint = self.storage.rx_endpoint(id).ok_or(SlotError::NotOccupied)?;
        let (message_id, is_empty, is_ack) = {
            let parsed = decode_occupied::<S::Token>(self.storage.rx_payload(id))?;
            (
                parsed.message_id(),
                parsed.is_empty_ack_or_rst(),
                parsed.is_empty_ack(),
            )
        };
        if !is_empty {
            return Ok(None);
        }
        if is_ack {
            Metrics::inc(&mut self.metrics.empty_ack);
        } else {
            Metrics::inc(&mut self.metrics.empty_rst);
        }
        Ok(self.storage.take_pending_con(message_id, endpoint))
    }

    /// Select a due pending CON without consuming its retry or changing timers.
    ///
    /// Use this before an awaitable send, then [`Self::commit_retransmit`] after
    /// transport acceptance. Dropping a pending send leaves this view unchanged.
    /// Check [`super::PendingRto::next_attempt`] at the current time before sending,
    /// and cap a pending send at [`super::PendingRto::retry_cutoff_ms`].
    /// The returned snapshot follows [`PendingCons::peek_retransmit`].
    pub fn peek_retransmit(&self, now_ms: u64) -> Option<PendingCon> {
        self.storage.peek_retransmit(now_ms)
    }

    /// Commit one selected retry or give-up at the current completion timestamp.
    ///
    /// An ACK, cancellation or other state change makes the snapshot stale and
    /// returns `None` without changing counters or timers. A successful Due
    /// commit starts the next RTO here, not at the start of an asynchronous wait.
    /// Commit a GiveUp without sending when the RTO has already exhausted its
    /// count or transmit span. Acceptance sampled past the cutoff also yields
    /// GiveUp, so finish the owner without scheduling another retry.
    pub fn commit_retransmit(&mut self, expected: PendingCon, now_ms: u64) -> Option<Retransmit> {
        let event = self.storage.commit_retransmit(expected, now_ms);
        match event {
            Some(Retransmit::Due(_)) => Metrics::inc(&mut self.metrics.con_retransmit),
            Some(Retransmit::GiveUp(_)) => Metrics::inc(&mut self.metrics.give_up),
            None => {}
        }
        event
    }

    /// Next pending CON whose timeout is due at caller `now_ms`, if any.
    ///
    /// The owned fixed and allocated backends scan pending TX slots round-robin
    /// (O(n)), independently of slot acquisition order. A continuously due owner
    /// receives an event within TX-slot-count committed event opportunities.
    /// Empty/not-yet-due scans leave the cursor unchanged; a committed event
    /// advances it even if a later send fails. Pinned bytes do not prevent
    /// pending-sidecar progress. This bounds event selection, not wire delivery
    /// or progress without caller polling. Custom backends define their policy.
    /// Skips the scan when
    /// the TX pool is empty. On [`Retransmit::Due`], doubles the timeout
    /// and increments attempts. On [`Retransmit::GiveUp`], clears pending.
    /// Does not send — [`crate::App::poll`] sends Due and releases GiveUp.
    /// See `knowledge/rfcs/rfc7252.txt` §4.2.
    pub fn poll_retransmit(&mut self, now_ms: u64) -> Option<Retransmit> {
        if !self.storage.has_pending_cons() || self.storage.tx_datagram().is_empty() {
            return None;
        }
        let event = self.storage.poll_retransmit(now_ms);
        match event {
            Some(Retransmit::Due(_)) => Metrics::inc(&mut self.metrics.con_retransmit),
            Some(Retransmit::GiveUp(_)) => Metrics::inc(&mut self.metrics.give_up),
            None => {}
        }
        event
    }
}

impl<S: Storage + Exchanges> Engine<S> {
    /// Insert an outstanding request, or return the existing slot if the key is present.
    ///
    /// `None` when the table is full and the key is not already stored. Scans
    /// the TX-derived capacity (O(n)). Does not use Dedup or pending CON.
    pub fn insert_exchange(&mut self, entry: ExchangeEntry<S::Token>) -> Option<SlotId> {
        self.storage.insert_exchange(entry)
    }

    /// Occupied exchange slot matching `key`, if any. O(n) in capacity.
    #[must_use]
    pub fn lookup_exchange(&self, key: ExchangeKey<S::Token>) -> Option<SlotId> {
        self.storage.lookup_exchange(key)
    }

    /// Remove and return the outstanding request matching `key`, if any.
    ///
    /// The caller releases [`ExchangeEntry::tx_slot`] when it still holds that
    /// TX datagram. `None` on miss.
    pub fn take_exchange(&mut self, key: ExchangeKey<S::Token>) -> Option<ExchangeEntry<S::Token>> {
        self.storage.take_exchange(key)
    }

    /// Occupied exchange payload at `id`.
    #[must_use]
    pub fn exchange_entry(&self, id: SlotId) -> Option<ExchangeEntry<S::Token>> {
        self.storage.exchange_entry(id)
    }

    pub(crate) fn exchange_occupied_hint(&self) -> Option<usize> {
        self.storage.exchange_occupied_count()
    }

    /// Record an outstanding CON/NON request from occupied TX `id`.
    ///
    /// Sets the TX sidecar endpoint. Captures a well-formed Echo on the
    /// request ([`ExchangeEntry::echo`]). `Ok(None)` when the datagram is
    /// not a CON/NON request, or the table is full. Idempotent for the same
    /// Token and endpoint. Does not mark pending CON and does not use Dedup.
    pub fn record_request(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
    ) -> Result<Option<ExchangeEntry<S::Token>>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        let (token, message_id, is_request, ty, echo) = {
            let parsed = decode_occupied::<S::Token>(self.storage.tx_payload(id))?;
            (
                parsed.token(),
                parsed.message_id(),
                super::exchange::is_con_or_non_request(&parsed),
                parsed.ty(),
                Echo::from_option(parsed.echo()),
            )
        };
        if !is_request {
            return Ok(None);
        }
        self.record_request_parts(id, endpoint, token, message_id, ty, echo)
    }

    /// Record an already-known CON/NON request without re-decoding occupied TX `id`.
    pub(crate) fn record_request_parts(
        &mut self,
        id: SlotId,
        endpoint: Endpoint,
        token: S::Token,
        message_id: MessageId,
        ty: Type,
        echo: Option<Echo>,
    ) -> Result<Option<ExchangeEntry<S::Token>>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        if !matches!(ty, Type::Confirmable | Type::NonConfirmable) {
            return Ok(None);
        }
        self.check_tx_destination(id, endpoint, |mid| {
            ty == Type::Confirmable && mid == message_id
        })?;
        self.storage.set_tx_endpoint(id, endpoint)?;
        let mut entry = ExchangeEntry::new(token, endpoint, message_id, id);
        if let Some(echo) = echo {
            entry = entry.with_echo(echo);
        }
        let table_id = self.storage.insert_exchange(entry);
        Ok(table_id.and_then(|tid| self.storage.exchange_entry(tid)))
    }

    /// If `parsed` is a response for `endpoint`, take the matching exchange.
    ///
    /// Match is Token plus `endpoint` ([`ExchangeKey`]). A piggybacked ACK
    /// also requires the request Message ID. Empty ACK/RST are not responses.
    /// Returns the entry; a well-formed response Echo is
    /// [`ExchangeEntry::challenge`]. The caller releases the TX slot.
    /// `None` on miss. Does not consult Dedup or pending CON.
    pub fn match_response(
        &mut self,
        parsed: &ParsedMessage<'_, S::Token>,
        endpoint: Endpoint,
    ) -> Option<ExchangeEntry<S::Token>> {
        self.take_matching_response(
            parsed.token(),
            parsed.ty(),
            parsed.code(),
            parsed.message_id(),
            endpoint,
            Echo::from_option(parsed.echo()),
        )
    }

    /// Decode occupied RX `id` and [`Self::match_response`] using its sidecar endpoint.
    pub fn match_response_rx(
        &mut self,
        id: SlotId,
    ) -> Result<Option<ExchangeEntry<S::Token>>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        let endpoint = self.storage.rx_endpoint(id).ok_or(SlotError::NotOccupied)?;
        let (token, ty, code, message_id, echo) = {
            let parsed = decode_occupied::<S::Token>(self.storage.rx_payload(id))?;
            (
                parsed.token(),
                parsed.ty(),
                parsed.code(),
                parsed.message_id(),
                Echo::from_option(parsed.echo()),
            )
        };
        Ok(self.take_matching_response(token, ty, code, message_id, endpoint, echo))
    }

    fn take_matching_response(
        &mut self,
        token: S::Token,
        ty: crate::message::Type,
        code: crate::message::Code,
        message_id: MessageId,
        endpoint: Endpoint,
        challenge: Option<Echo>,
    ) -> Option<ExchangeEntry<S::Token>> {
        if !code.is_response()
            || !matches!(
                ty,
                crate::message::Type::Confirmable
                    | crate::message::Type::NonConfirmable
                    | crate::message::Type::Acknowledgement
            )
        {
            return None;
        }
        let key = ExchangeKey::new(token, endpoint);
        let id = self.storage.lookup_exchange(key)?;
        let entry = self.storage.exchange_entry(id)?;
        let mid_ok = match ty {
            crate::message::Type::Acknowledgement => message_id == entry.message_id(),
            crate::message::Type::Confirmable | crate::message::Type::NonConfirmable => true,
            crate::message::Type::Reset => false,
        };
        if !mid_ok {
            return None;
        }
        let entry = self.storage.take_exchange(key)?;
        Some(match challenge {
            Some(echo) => entry.with_challenge(echo),
            None => entry,
        })
    }
}

impl<S: Storage + ObserveSlots> Engine<S> {
    /// Insert an Observe interest, or return the existing slot if the key is present.
    ///
    /// `None` when the table is full and the key is not already stored. Scans
    /// the configured capacity (O(n)). Does not use Dedup, pending CON, or
    /// exchange matching.
    pub fn insert_observe(&mut self, interest: ObserveInterest<S::Token>) -> Option<SlotId> {
        match self.storage.insert_observe(interest) {
            Some(id) => {
                Metrics::inc(&mut self.metrics.observe_register);
                Some(id)
            }
            None => {
                Metrics::inc(&mut self.metrics.saturated);
                None
            }
        }
    }

    /// Occupied Observe slot matching `key`, if any. O(n) in capacity.
    #[must_use]
    pub fn lookup_observe(&self, key: ObserveKey<S::Token>) -> Option<SlotId> {
        self.storage.lookup_observe(key)
    }

    /// Release the Observe slot matching `key`, if occupied. O(n) in capacity.
    pub fn remove_observe(&mut self, key: ObserveKey<S::Token>) -> bool {
        self.take_observe(key).is_some()
    }

    /// Remove and return the Observe interest matching `key`, if any.
    /// In the built-in stores a surviving server relation at the same physical
    /// endpoint retains the NON deadline without acquiring the token or MID.
    /// Custom stores must permit in-place updates for this guarantee. No
    /// deadline is retained once the last server relation leaves the table.
    pub fn take_observe(&mut self, key: ObserveKey<S::Token>) -> Option<ObserveInterest<S::Token>> {
        let taken = self.storage.take_observe(key)?;
        Metrics::inc(&mut self.metrics.observe_cancel);
        if let Some(super::ObserveNotifyHold::Non { until_ms, .. }) = taken.notify_hold() {
            let peer = key.endpoint().physical();
            for index in 0..self.capacities().observe_entries {
                let id = SlotId::from_index(index);
                if self.storage.with_observe_interest(id, |row| {
                    !row.key().is_client() && row.endpoint().physical() == peer
                }) == Some(true)
                    && self
                        .storage
                        .update_observe_interest(id, |row| row.retain_non_deadline(until_ms))
                        .is_some()
                {
                    break;
                }
            }
        }
        Some(taken)
    }

    /// Occupied Observe payload at `id`.
    #[must_use]
    pub fn observe_interest(&self, id: SlotId) -> Option<ObserveInterest<S::Token>> {
        self.storage.observe_interest(id)
    }

    pub(crate) fn observe_endpoint_held(&self, endpoint: Endpoint, now_ms: u64) -> bool {
        endpoint_notify_held(&self.storage, endpoint, now_ms)
    }

    pub(crate) fn with_observe_interest<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&ObserveInterest<S::Token>) -> R,
    ) -> Option<R> {
        self.storage.with_observe_interest(id, read)
    }

    pub(crate) fn observe_occupied_hint(&self) -> Option<usize> {
        self.storage.observe_occupied_count()
    }

    /// Mark the interest matching `key` as due for one notification.
    ///
    /// Coalesces: a second signal before [`Self::progress`] surfaces the row
    /// still yields one work item. `None` for client-side subscriptions or
    /// when no row matches. Does not
    /// encode a payload, acquire a TX slot, or invent 4.02 / RST policy.
    pub fn signal_observe(&mut self, key: ObserveKey<S::Token>) -> Option<SlotId> {
        if key.is_client() {
            return None;
        }
        self.storage.signal_observe(key)
    }

    /// Set or refresh Max-Age / observer lifetime on the row matching `key`.
    ///
    /// `max_age_secs` is the resource Max-Age. Due is `now_ms + max_age_secs
    /// * 1000` (caller clock; no OS time). `con_mid` `Some` records a CON
    /// notification waiting for ACK ([`ObserveLifetime::Unacked`]); `None`
    /// is freshness ([`ObserveLifetime::MaxAge`]). `None` return when no
    /// row matches. Does not encode, send, or invent 4.02 / RST policy.
    /// See `knowledge/rfcs/rfc7641.txt` and Max-Age in
    /// `knowledge/rfcs/rfc7252.txt`.
    pub fn refresh_observe_max_age(
        &mut self,
        key: ObserveKey<S::Token>,
        now_ms: u64,
        max_age_secs: u32,
        con_mid: Option<MessageId>,
    ) -> Option<SlotId> {
        let id = self.storage.lookup_observe(key)?;
        let lifetime = match con_mid {
            Some(message_id) => ObserveLifetime::unacked(now_ms, max_age_secs, message_id),
            None => ObserveLifetime::max_age(now_ms, max_age_secs),
        };
        self.refresh_observe_lifetime_at(id, lifetime)
    }

    pub(crate) fn refresh_observe_lifetime_at(
        &mut self,
        id: SlotId,
        lifetime: ObserveLifetime,
    ) -> Option<SlotId> {
        self.storage
            .update_observe_interest(id, |row| row.set_lifetime(Some(lifetime)))?;
        Some(id)
    }

    /// Clear CON-wait and NSTART hold on the interest that recorded `message_id`.
    ///
    /// Used after an empty ACK matches a pending CON notify. Does not drop
    /// the row and does not invent RST policy. `None` when no row matches.
    pub fn ack_observe_con(&mut self, message_id: MessageId, endpoint: Endpoint) -> Option<SlotId> {
        if self.storage.observe().is_empty() {
            return None;
        }
        let id = lookup_observe_delivery(&self.storage, message_id, endpoint, None)?;
        self.storage.update_observe_interest(id, |row| {
            row.set_lifetime(None);
            row.clear_notify_hold();
        })?;
        Some(id)
    }

    /// Record a sent notification on the row matching `key` (RFC 7641 §4.5).
    ///
    /// `confirmable` is CON (resets the 24-hour confirm clock; NSTART hold
    /// until [`Self::ack_observe_con`]). Otherwise NON (starts the 24-hour
    /// clock if unset; NSTART hold for
    /// [`crate::message::ObserveTransmission::NON_TIMEOUT_MS`]).
    /// `message_id` is stored on either hold so [`Self::reject_observe_notify`]
    /// can drop the row on empty RST. `None` return when no row matches, or
    /// when the endpoint already has NSTART outstanding notifications and
    /// this row is not the holder. Idempotent when this row already holds
    /// the same CON Message ID. Does not encode, send, or invent 4.02 / RST
    /// policy.
    pub fn record_observe_notify(
        &mut self,
        key: ObserveKey<S::Token>,
        now_ms: u64,
        message_id: MessageId,
        confirmable: bool,
    ) -> Option<SlotId> {
        let id = self.storage.lookup_observe(key)?;
        let (client, hold, owns_credit) = self.with_observe_interest(id, |row| {
            (
                row.key().is_client(),
                row.notify_hold(),
                row.is_notify_held(now_ms),
            )
        })?;
        if client {
            return None;
        }
        if let Some(existing) = hold
            && existing.is_held(now_ms)
        {
            if confirmable && existing.con_mid() == Some(message_id) {
                return Some(id);
            }
            return None;
        }
        if !owns_credit && endpoint_notify_held(&self.storage, key.endpoint(), now_ms) {
            Metrics::inc(&mut self.metrics.nstart_reject);
            return None;
        }
        self.storage.update_observe_interest(id, |row| {
            row.record_notify(now_ms, message_id, confirmable)
        })?;
        Metrics::inc(&mut self.metrics.observe_notify);
        Some(id)
    }

    /// Remove the interest after the final retransmission timeout of its
    /// current CON notification. Pass the MID and endpoint from
    /// [`Retransmit::GiveUp`]. A superseded delivery cannot retire a newer one.
    /// The caller still owns the timed-out TX slot.
    pub fn give_up_observe_con(
        &mut self,
        message_id: MessageId,
        endpoint: Endpoint,
    ) -> Option<ObserveInterest<S::Token>> {
        let id = lookup_observe_delivery(&self.storage, message_id, endpoint, None)?;
        let key = self.with_observe_interest(id, |row| row.key())?;
        self.take_observe(key)
    }

    /// Drop the interest whose outstanding notification used `message_id`.
    ///
    /// Empty RST has no Token. Match the Message ID and endpoint against
    /// outstanding CON deliveries or a NON notification within its lifetime.
    /// Pass the receive time on the same clock as [`Self::record_observe_notify`].
    /// Returns `None` if no delivery matches. Does not send (RFC 7641 §4.5).
    pub fn reject_observe_notify(
        &mut self,
        message_id: MessageId,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Option<ObserveInterest<S::Token>> {
        if self.storage.observe().is_empty() {
            return None;
        }
        let id = lookup_observe_delivery(&self.storage, message_id, endpoint, Some(now_ms))
            .or_else(|| {
                self.superseded_observe_notify(message_id, endpoint)
                    .and_then(|row| self.lookup_observe(row.key()))
            })?;
        let interest = self.storage.observe_interest(id)?;
        self.take_observe(interest.key())
    }

    pub(crate) fn superseded_observe_notify(
        &self,
        message_id: MessageId,
        endpoint: Endpoint,
    ) -> Option<ObserveInterest<S::Token>> {
        (0..self.storage.capacities().observe_entries).find_map(|index| {
            let row = self.storage.observe_interest(SlotId::from_index(index))?;
            (!row.key().is_client()
                && row.endpoint() == endpoint
                && row.superseded_con_mids().contains(&message_id))
            .then_some(row)
        })
    }

    /// First interest whose colocated lifetime is due at `now_ms`, if any.
    ///
    /// Rotating and fair. Surfaces at most one row, clears that lifetime
    /// and pending, leaves the row occupied. The caller drops it or stops
    /// notifying. Does not send RST. See `knowledge/rfcs/rfc7641.txt`.
    pub fn poll_observe_lifetime(&mut self, now_ms: u64) -> Option<ObserveExpiry> {
        poll_observe_lifetime(self, now_ms)
    }

    /// If `parsed` is a GET with Observe 0 (register), insert Token + Endpoint.
    ///
    /// Records [`ObserveResource`] from Uri-Path on the same row. Idempotent
    /// for the same Token and endpoint. `None` when the datagram is not a
    /// register GET, or the table is full. Does not invent 4.02 / RST policy.
    pub fn register_observe(
        &mut self,
        parsed: &ParsedMessage<'_, S::Token>,
        endpoint: Endpoint,
    ) -> Option<SlotId> {
        if !parsed.is_observe_register() {
            return None;
        }
        self.insert_observe(
            ObserveInterest::new(parsed.token(), endpoint)
                .with_resource(observe_resource_from_message(parsed)),
        )
    }

    /// If `parsed` is a GET with Observe 1 (deregister), take Token + Endpoint.
    ///
    /// `None` when the datagram is not a deregister GET, or no row matches.
    pub fn deregister_observe(
        &mut self,
        parsed: &ParsedMessage<'_, S::Token>,
        endpoint: Endpoint,
    ) -> Option<ObserveInterest<S::Token>> {
        if !parsed.is_observe_deregister() {
            return None;
        }
        self.take_observe(ObserveKey::new(parsed.token(), endpoint))
    }

    /// Decode occupied RX `id` and [`Self::register_observe`] using its sidecar endpoint.
    pub fn register_observe_rx(&mut self, id: SlotId) -> Result<Option<SlotId>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        let endpoint = self.storage.rx_endpoint(id).ok_or(SlotError::NotOccupied)?;
        let (token, is_register, resource) = {
            let parsed = decode_occupied::<S::Token>(self.storage.rx_payload(id))?;
            (
                parsed.token(),
                parsed.is_observe_register(),
                observe_resource_from_message(&parsed),
            )
        };
        if !is_register {
            return Ok(None);
        }
        Ok(self.insert_observe(ObserveInterest::new(token, endpoint).with_resource(resource)))
    }

    /// Decode occupied RX `id` and [`Self::deregister_observe`] using its sidecar endpoint.
    pub fn deregister_observe_rx(
        &mut self,
        id: SlotId,
    ) -> Result<Option<ObserveInterest<S::Token>>, SlotMessageError>
    where
        S: DatagramSlots,
    {
        let endpoint = self.storage.rx_endpoint(id).ok_or(SlotError::NotOccupied)?;
        let (token, is_deregister) = {
            let parsed = decode_occupied::<S::Token>(self.storage.rx_payload(id))?;
            (parsed.token(), parsed.is_observe_deregister())
        };
        if !is_deregister {
            return Ok(None);
        }
        Ok(self.take_observe(ObserveKey::new(token, endpoint)))
    }

    /// Assign the next 24-bit notification sequence on `id` (same as progress).
    ///
    /// Marks the row due, then [`ObserveInterest::take_due`]. `None` when
    /// the slot is free. Does not encode or send.
    pub fn next_observe_seq(&mut self, id: SlotId) -> Option<u32> {
        self.storage
            .update_observe_interest(id, |row| row.assign_sequence(false))?
    }

    /// Undo [`Self::next_observe_seq`] / progress `take_due` after a send miss.
    ///
    /// Re-pends the row and rewinds the 24-bit sequence so a later poll can
    /// send the same seq. No-op if the slot is free or no longer holds
    /// `assigned_seq`.
    pub fn restore_observe_due(&mut self, id: SlotId, assigned_seq: u32) -> bool {
        self.storage
            .update_observe_interest(id, |row| row.restore_due(assigned_seq))
            .is_some()
    }

    /// Mark every interest whose [`ObserveResource`] equals `resource` as due.
    ///
    /// Coalesces like [`Self::signal_observe`]. Returns how many rows were
    /// marked. [`ObserveResource::NONE`] matches nothing.
    pub fn signal_observe_resource(&mut self, resource: ObserveResource) -> usize {
        if resource.is_none() {
            return 0;
        }
        let n = self.storage.capacities().observe_entries;
        let mut marked = 0usize;
        for i in 0..n {
            let id = SlotId::from_index(i);
            if self.storage.with_observe_interest(id, |row| {
                !row.key().is_client() && row.resource() == resource
            }) == Some(true)
                && self
                    .storage
                    .update_observe_interest(id, ObserveInterest::mark_due)
                    .is_some()
            {
                marked += 1;
            }
        }
        marked
    }

    /// Queue a terminal App notification without losing congestion-control state.
    pub(crate) fn mark_observe_resource_deleted(&mut self, resource: ObserveResource) -> usize {
        if resource.is_none() {
            return 0;
        }
        let mut marked = 0;
        for i in 0..self.storage.capacities().observe_entries {
            let id = SlotId::from_index(i);
            if self.storage.with_observe_interest(id, |row| {
                !row.key().is_client() && row.resource() == resource
            }) == Some(true)
                && self
                    .storage
                    .update_observe_interest(id, ObserveInterest::mark_deleted)
                    .is_some()
            {
                marked += 1;
            }
        }
        marked
    }

    /// Drop every interest whose [`ObserveResource`] equals `resource`.
    ///
    /// Returns how many rows were removed. This is immediate removal with no
    /// notification; App DELETE instead queues terminal delivery.
    /// [`ObserveResource::NONE`] matches nothing.
    pub fn take_observe_resource(&mut self, resource: ObserveResource) -> usize {
        if resource.is_none() {
            return 0;
        }
        let n = self.storage.capacities().observe_entries;
        let mut dropped = 0usize;
        for i in 0..n {
            let id = SlotId::from_index(i);
            let Some(interest) = self.storage.observe_interest(id) else {
                continue;
            };
            if interest.key().is_client() || interest.resource() != resource {
                continue;
            }
            if self.take_observe(interest.key()).is_some() {
                dropped += 1;
            }
        }
        dropped
    }

    /// If a CON notify with `message_id` is still waiting, make it due now.
    ///
    /// Used when [`Retransmit::GiveUp`] matches that CON. Does not drop the
    /// row. `None` when no row matches.
    pub(crate) fn mark_observe_unacked_due(
        &mut self,
        message_id: MessageId,
        endpoint: Endpoint,
        now_ms: u64,
    ) -> Option<SlotId> {
        let id = lookup_observe_delivery(&self.storage, message_id, endpoint, None)?;
        let interest = self.storage.observe_interest(id)?;
        self.storage
            .set_observe_interest(
                id,
                interest.with_lifetime(Some(ObserveLifetime::unacked(now_ms, 0, message_id))),
            )
            .ok()?;
        Some(id)
    }
}

impl<S: Storage + PendingCons + ObserveSlots> Engine<S> {
    pub(crate) fn supersede_observe_con(
        &mut self,
        pending: PendingCon,
        original: ObserveInterest<S::Token>,
        replacement: ObserveInterest<S::Token>,
        bytes: &[u8],
    ) -> Result<(), super::PendingReplaceError> {
        self.storage
            .replace_observe_con(pending, original, replacement, bytes)?;
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.raw_tx_copied_bytes, bytes.len());
        Ok(())
    }
}

fn observe_resource_from_message(parsed: &ParsedMessage<'_, impl OwnedToken>) -> ObserveResource {
    let mut segs = [""; 8];
    let mut n = 0usize;
    for item in parsed.uri_path() {
        let Ok(seg) = item else {
            return ObserveResource::NONE;
        };
        if n >= segs.len() {
            break;
        }
        segs[n] = seg;
        n += 1;
    }
    ObserveResource::from_path(&segs[..n])
}

// A single outstanding transmission occupies the physical endpoint's credit.
const _: () = assert!(crate::message::Transmission::NSTART == 1);

pub(crate) fn endpoint_notify_held<S: Storage + ObserveSlots>(
    storage: &S,
    endpoint: Endpoint,
    now_ms: u64,
) -> bool {
    let physical = endpoint.physical();
    (0..storage.capacities().observe_entries).any(|i| {
        storage.with_observe_interest(SlotId::from_index(i), |row| {
            !row.key().is_client()
                && row.endpoint().physical() == physical
                && row.is_notify_held(now_ms)
        }) == Some(true)
    })
}

fn lookup_observe_delivery<S: Storage + ObserveSlots>(
    storage: &S,
    message_id: MessageId,
    endpoint: Endpoint,
    reset_at_ms: Option<u64>,
) -> Option<SlotId> {
    let n = storage.capacities().observe_entries;
    for i in 0..n {
        let id = SlotId::from_index(i);
        if storage.with_observe_interest(id, |row| {
            !row.key().is_client()
                && row.endpoint() == endpoint
                && (row.lifetime().and_then(ObserveLifetime::con_mid) == Some(message_id)
                    || match reset_at_ms {
                        Some(now_ms) => row.control_mid(now_ms),
                        None => row.notify_hold().and_then(|hold| hold.con_mid()),
                    } == Some(message_id))
        }) == Some(true)
        {
            return Some(id);
        }
    }
    None
}

fn poll_observe_lifetime<S: Storage + ObserveSlots>(
    engine: &mut Engine<S>,
    now_ms: u64,
) -> Option<ObserveExpiry> {
    if engine.storage_mut().observe().is_empty() {
        return None;
    }
    let n = engine.storage_mut().observe().slot_count();
    if n == 0 {
        return None;
    }
    let start = engine.storage_mut().observe().cursor();
    for offset in 0..n {
        let id = SlotId::from_index((start + offset) % n);
        if engine.with_observe_interest(id, |row| row.is_lifetime_due(now_ms)) == Some(true) {
            let life = engine
                .storage_mut()
                .update_observe_interest(id, |row| row.take_expired(now_ms))??;
            engine.advance_observe(offset + 1);
            return Some(match life {
                ObserveLifetime::MaxAge { .. } => ObserveExpiry::MaxAge(id),
                ObserveLifetime::Unacked { .. } => ObserveExpiry::ClientOff(id),
            });
        }
    }
    None
}

impl<S: Storage + BodySlots> Engine<S> {
    /// Read access to an occupied incoming body. Pins `id` until dropped.
    ///
    /// See [`Access`]. The [`crate::App`] happy path does not need this.
    #[inline]
    pub fn access_rx_body(&mut self, id: SlotId) -> Result<Access<'_>, SlotError> {
        self.storage.access_rx_body(id)
    }

    /// Write access to an occupied outgoing body buffer. Pins `id` until dropped.
    ///
    /// See [`AccessMut`]. The [`crate::App`] happy path does not need this.
    #[inline]
    pub fn access_tx_body_mut(&mut self, id: SlotId) -> Result<AccessMut<'_>, SlotError> {
        self.storage.access_tx_body_mut(id)
    }

    /// Filled incoming body bytes, if `id` is occupied.
    #[inline]
    #[must_use]
    pub fn rx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.storage.rx_body_payload(id)
    }

    /// Filled outgoing body bytes, if `id` is occupied.
    #[inline]
    #[must_use]
    pub fn tx_body_payload(&self, id: SlotId) -> Option<&[u8]> {
        self.storage.tx_body_payload(id)
    }

    /// Incoming Block1 / Block2 sidecar on `id`.
    #[inline]
    #[must_use]
    pub fn rx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<S::Token>> {
        self.storage.rx_body_transfer(id)
    }

    #[cfg(feature = "oscore")]
    pub(crate) fn remember_qblock1_request(
        &mut self,
        id: SlotId,
        token: S::Token,
        request: crate::oscore::RequestRef,
    ) {
        let Some(mut transfer) = self.storage.rx_body_transfer(id) else {
            return;
        };
        if transfer.role() != BlockRole::IncomingQBlock1 {
            return;
        }
        if transfer
            .oscore_request
            .is_none_or(|(_, old)| request.piv().seq() > old.piv().seq())
        {
            transfer.oscore_request = Some((token, request));
            let _ = self.storage.set_rx_body_transfer(id, transfer);
        }
    }

    /// Arm or clear incoming Q-Block [`super::QBlockReceiveWait`] from caller `now_ms`.
    ///
    /// [`Self::apply_q_block1`] / [`Self::apply_q_block2`] do not take a clock.
    /// App::poll calls this after apply so the wait starts at receive time.
    /// [`Self::progress`] lazy-arms when holes exist and no wait is stored.
    /// `None` when `id` has no incoming transfer.
    pub fn note_q_receive(&mut self, id: SlotId, now_ms: u64) -> Option<BlockTransfer<S::Token>> {
        let mut transfer = self.storage.rx_body_transfer(id)?;
        transfer.note_q_receive(now_ms);
        self.storage.set_rx_body_transfer(id, transfer).ok()?;
        Some(transfer)
    }

    pub(crate) fn reject_q1_report(&mut self, peer: Endpoint, mid: MessageId, now_ms: u64) {
        if self.rx_body_occupied_hint() == Some(0) {
            return;
        }
        let mut owner = None;
        for index in 0..self.capacities().rx_body_slots.unwrap_or(0) {
            let id = SlotId::from_index(index);
            if self.with_rx_body_transfer(id, |transfer| {
                transfer.endpoint() == peer && transfer.matches_q1_report(mid, now_ms)
            }) == Some(true)
            {
                if owner.is_some() {
                    return;
                }
                owner = Some(id);
            }
        }
        if let Some(id) = owner {
            let _ = self.release_rx_body(id);
        }
    }

    /// Remember the first accepted Q-Block2 response's transport mode and arm
    /// its receive wait. Known-size NON responses recover missing suffixes;
    /// CON and unspecified modes retain observed-hole recovery. Later packets
    /// cannot change the mode. Call only after validating and applying the packet.
    /// Returns `None` when the transfer is absent, is not incoming Q-Block2,
    /// or cannot be updated.
    pub fn note_q2_receive(
        &mut self,
        id: SlotId,
        now_ms: u64,
        ty: crate::message::Type,
    ) -> Option<BlockTransfer<S::Token>> {
        let mut transfer = self.storage.rx_body_transfer(id)?;
        if transfer.role() != BlockRole::IncomingQBlock2 {
            return None;
        }
        transfer.remember_q2_receive_mode(ty == crate::message::Type::NonConfirmable);
        transfer.note_q_receive(now_ms);
        self.storage.set_rx_body_transfer(id, transfer).ok()?;
        Some(transfer)
    }

    /// Outgoing Block1 / Block2 sidecar on `id`.
    #[inline]
    #[must_use]
    pub fn tx_body_transfer(&self, id: SlotId) -> Option<BlockTransfer<S::Token>> {
        self.storage.tx_body_transfer(id)
    }

    #[inline]
    pub(crate) fn with_rx_body_transfer<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&BlockTransfer<S::Token>) -> R,
    ) -> Option<R> {
        self.storage.with_rx_body_transfer(id, read)
    }

    pub(crate) fn rx_body_occupied_hint(&self) -> Option<usize> {
        self.storage.rx_body_occupied_count()
    }

    pub(crate) fn tx_body_occupied_hint(&self) -> Option<usize> {
        self.storage.tx_body_occupied_count()
    }

    pub(crate) fn with_tx_body_transfer<R>(
        &self,
        id: SlotId,
        read: impl FnOnce(&BlockTransfer<S::Token>) -> R,
    ) -> Option<R> {
        self.storage.with_tx_body_transfer(id, read)
    }

    /// Encode directly from an occupied TX body slice into a fresh TX datagram
    /// slot when the backend supports simultaneous borrows. Returns `None` if
    /// the backend does not expose direct split borrows or a slot/range is unavailable.
    pub(crate) fn encode_tx_from_body<E>(
        &mut self,
        body_id: SlotId,
        offset: usize,
        len: usize,
        tx_id: SlotId,
        encode: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, E>,
    ) -> Option<Result<usize, E>>
    where
        S: DatagramSlots,
        E: From<SlotError>,
    {
        let end = offset.checked_add(len)?;
        let result = self.storage.with_tx_body_slice_and_tx_buf(
            body_id,
            offset..end,
            tx_id,
            |slice, tx_buf| encode(slice, tx_buf),
        )?;
        match result {
            Ok(n) => {
                if let Err(err) = self.storage.set_tx_len(tx_id, n) {
                    return Some(Err(E::from(err)));
                }
                #[cfg(feature = "diagnostics")]
                super::WorkMetrics::add(&mut self.work_metrics.tx_payload_encoded_bytes, len);
                Some(Ok(n))
            }
            Err(err) => Some(Err(err)),
        }
    }

    /// First incoming body matching `key` across roles; see [`Self::lookup_rx_body_role`].
    #[inline]
    #[must_use]
    pub fn lookup_rx_body(&self, key: BlockKey<S::Token>) -> Option<SlotId> {
        self.storage.lookup_rx_body(key)
    }

    /// First outgoing body matching `key` across roles; see [`Self::lookup_tx_body_role`].
    #[inline]
    #[must_use]
    pub fn lookup_tx_body(&self, key: BlockKey<S::Token>) -> Option<SlotId> {
        self.storage.lookup_tx_body(key)
    }

    /// Incoming body matching both key and role. Use this when acting as
    /// both client and server: opposite directions may use identical Tokens
    /// and tags at the same endpoint. This scans the configured slot bound.
    #[must_use]
    pub fn lookup_rx_body_role(&self, key: BlockKey<S::Token>, role: BlockRole) -> Option<SlotId> {
        (0..self.capacities().rx_body_slots.unwrap_or(0)).find_map(|index| {
            let id = SlotId::from_index(index);
            self.storage
                .with_rx_body_transfer(id, |transfer| {
                    transfer.key() == key && transfer.role() == role
                })
                .unwrap_or(false)
                .then_some(id)
        })
    }

    /// Outgoing body matching both key and role, without selecting a body
    /// owned by the opposite client/server direction.
    #[must_use]
    pub fn lookup_tx_body_role(&self, key: BlockKey<S::Token>, role: BlockRole) -> Option<SlotId> {
        (0..self.capacities().tx_body_slots.unwrap_or(0)).find_map(|index| {
            let id = SlotId::from_index(index);
            self.storage
                .with_tx_body_transfer(id, |transfer| {
                    transfer.key() == key && transfer.role() == role
                })
                .unwrap_or(false)
                .then_some(id)
        })
    }

    /// Admit a new incoming Block1 body when the first block arrives.
    ///
    /// Acquires one Incoming Body Slot. Classic Block starts at NUM 0.
    /// `size1` is the Size1 hint when present. See
    /// `knowledge/rfcs/rfc7959.txt`.
    #[inline]
    pub fn admit_block1(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.admit_block1(key, block, payload, size1)
    }

    /// Write the next in-order incoming Block1 range into `id`.
    ///
    /// Rejects overlap, gap, SZX mismatch, and actual byte overflow. Size1
    /// is an estimate and does not determine completion. Does not invent 4.08 policy.
    #[inline]
    pub fn write_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.write_block1(id, block, payload)
    }

    /// Admit or continue incoming Block1 for `key`.
    #[inline]
    pub fn apply_block1(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        let result = self.storage.apply_block1(key, block, payload, size1);
        self.metrics.tally_block(result.as_ref().map(|_| ()), true);
        result
    }

    /// Decode occupied RX `id` and apply the matching Block1 request body.
    ///
    /// Copies the datagram payload into the body slot (datagram RX stays
    /// separate). Request-Tag, when present, is stored on the body sidecar.
    /// Missing Block1 is [`BlockTransferError::MissingBlock`]. Method and
    /// cache-key options are retained exactly, bounded by
    /// [`BlockTransfer::REQUEST_IDENTITY_BYTES`]. A changed operation is refused
    /// before body mutation; integer leading-zero encodings compare equally.
    /// Direct range APIs require the caller to enforce operation matchability.
    /// The slot API reserves one upload per peer and first Request-Tag.
    /// Subsequent tags must match that upload. App distinguishes parallel
    /// uploads by the complete ordered list of Request-Tag options.
    /// Untagged classic continuations match the endpoint, method and cache-key
    /// options even when Tokens change. A new block zero with a different Token
    /// replaces only that operation's retained partial body. Tagged and Q-Block
    /// transfers retain their explicit identity requirements.
    pub fn apply_block1_rx(&mut self, id: SlotId) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.apply_incoming_rx(id, RxBlockOpt::Block1)
    }

    /// Admit a new incoming Block2 body when the first block arrives.
    ///
    /// Acquires one Incoming Body Slot. Classic Block starts at NUM 0.
    /// `size2` is the Size2 hint when present. See
    /// `knowledge/rfcs/rfc7959.txt`.
    #[inline]
    pub fn admit_block2(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.admit_block2(key, block, payload, size2)
    }

    /// Write the next in-order incoming Block2 range into `id`.
    ///
    /// Rejects overlap, gap, SZX mismatch, and actual byte overflow. Size2
    /// is an estimate and does not determine completion. Does not invent 4.08 policy.
    #[inline]
    pub fn write_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.write_block2(id, block, payload)
    }

    /// Admit or continue incoming Block2 for `key`.
    #[inline]
    pub fn apply_block2(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        let result = self.storage.apply_block2(key, block, payload, size2);
        self.metrics.tally_block(result.as_ref().map(|_| ()), false);
        result
    }

    /// Decode occupied RX `id` and [`Self::apply_block2`] using Block2 + Token + endpoint.
    ///
    /// Copies the datagram payload into the body slot (datagram RX stays
    /// separate). Missing Block2 is [`BlockTransferError::MissingBlock`].
    pub fn apply_block2_rx(&mut self, id: SlotId) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.apply_incoming_rx(id, RxBlockOpt::Block2)
    }

    /// Admit a new incoming Q-Block1 body when the first window-0 block arrives.
    ///
    /// The first datagram may be any NUM in `0..MAX_PAYLOADS`. `size1` is the
    /// Size1 hint when present. See `knowledge/rfcs/rfc9177.txt`.
    #[inline]
    pub fn admit_q_block1(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.admit_q_block1(key, block, payload, size1)
    }

    /// Write one incoming Q-Block1 range into `id`.
    ///
    /// Accepts out-of-order NUMs in the current window. Rejects duplicates
    /// and NUMs outside the window. Does not invent 4.08 policy.
    #[inline]
    pub fn write_q_block1(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.write_q_block1(id, block, payload)
    }

    /// Admit or continue incoming Q-Block1 for `key`.
    #[inline]
    pub fn apply_q_block1(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size1: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        let result = self.storage.apply_q_block1(key, block, payload, size1);
        self.metrics.tally_block(result.as_ref().map(|_| ()), true);
        result
    }

    /// Decode occupied RX `id` and [`Self::apply_q_block1`] using Q-Block1 + Token + endpoint.
    ///
    /// Identity is Token + Endpoint plus Request-Tag when present (RFC 9175 /
    /// RFC 9177). Missing Q-Block1 is [`BlockTransferError::MissingBlock`].
    ///
    /// Retains the same bounded request matchability context as
    /// [`Self::apply_block1_rx`]; a mismatching continuation cannot mutate it.
    ///
    /// Every payload must carry Size1 and Request-Tag (which may be empty).
    /// Missing identity or missing/changed sizes are rejected before modifying
    /// the body.
    pub fn apply_q_block1_rx(&mut self, id: SlotId) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.apply_incoming_rx(id, RxBlockOpt::QBlock1)
    }

    /// Admit a new incoming Q-Block2 body when the first window-0 block arrives.
    ///
    /// The first datagram may be any NUM in `0..MAX_PAYLOADS`. `size2` is the
    /// Size2 hint when present. See `knowledge/rfcs/rfc9177.txt`.
    #[inline]
    pub fn admit_q_block2(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.admit_q_block2(key, block, payload, size2)
    }

    /// Write one incoming Q-Block2 range into `id`.
    ///
    /// Accepts out-of-order NUMs in the current window. Rejects duplicates
    /// and NUMs outside the window. Does not invent 4.08 policy.
    #[inline]
    pub fn write_q_block2(
        &mut self,
        id: SlotId,
        block: BlockValue,
        payload: &[u8],
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.write_q_block2(id, block, payload)
    }

    /// Admit or continue incoming Q-Block2 for `key`.
    #[inline]
    pub fn apply_q_block2(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        size2: Option<u32>,
    ) -> Result<BlockProgress, BlockTransferError> {
        let result = self.storage.apply_q_block2(key, block, payload, size2);
        self.metrics.tally_block(result.as_ref().map(|_| ()), false);
        result
    }

    /// Decode occupied RX `id` and [`Self::apply_q_block2`] using Q-Block2 + Token + endpoint.
    ///
    /// Uses the first Q-Block2 option. Repeatable recover-request options
    /// are for the outgoing reissue hook, not this assemble path. Missing
    /// Q-Block2 is [`BlockTransferError::MissingBlock`]. Every payload must carry
    /// Size2 and a nonempty ETag; missing identity or missing/changed sizes
    /// are rejected before modifying the body.
    pub fn apply_q_block2_rx(&mut self, id: SlotId) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.apply_incoming_rx(id, RxBlockOpt::QBlock2)
    }

    /// Copy a complete body into an Outgoing Body Slot and start Block1.
    #[inline]
    pub fn start_block1(
        &mut self,
        key: BlockKey<S::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        let result = self.storage.start_block1(key, body, szx);
        #[cfg(feature = "diagnostics")]
        if result.is_ok() {
            super::WorkMetrics::add(&mut self.work_metrics.body_snapshot_bytes, body.len());
        }
        result
    }

    /// Issue the next in-order outgoing Block1 range. Bytes stay in the body slot.
    #[inline]
    pub fn next_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_block1(id)
    }

    /// Continue an outgoing Block1 body at a smaller power-of-two size.
    #[inline]
    pub fn adopt_smaller_block1(&mut self, id: SlotId, szx: u8) -> Result<(), BlockTransferError> {
        self.storage.adopt_smaller_block1(id, szx)
    }

    /// Issue the next Block1 and encode it into occupied TX `tx_id`.
    ///
    /// Token and remote endpoint come from the body-slot sidecar. The caller
    /// supplies type, code, and Message ID. Does not invent 2.31 / 4.08.
    ///
    /// A refused issue or encode preserves outgoing transfer progress and body
    /// bytes, so another TX slot or a smaller range can retry the same NUM.
    /// Encoding may modify TX bytes before failing; do not send a refused TX.
    pub fn encode_block1_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::Block1,
            None,
            |storage| storage.next_block1(body_id),
        )
    }

    /// Issue one outgoing Block1 BERT payload of at most `max_payload` bytes.
    #[inline]
    pub fn next_bert1(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_bert1(id, max_payload)
    }

    /// Issue the next Block1 BERT range and encode it into occupied TX `tx_id`.
    ///
    /// Request-Tag comes from the body sidecar when present. Does not invent
    /// 2.31 / 4.08. See `knowledge/rfcs/rfc8323.txt`.
    /// `max_payload` is also bounded by the storage's TX scratch and TX slot,
    /// including encoded headers/options. Larger body capacity does not enlarge
    /// that scratch; a refused range can be retried with a smaller payload.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_bert1_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::Block1,
            None,
            |storage| storage.next_bert1(body_id, max_payload),
        )
    }

    /// Copy a complete body into an Outgoing Body Slot and start Block2.
    #[inline]
    pub fn start_block2(
        &mut self,
        key: BlockKey<S::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        let result = self.storage.start_block2(key, body, szx);
        #[cfg(feature = "diagnostics")]
        if result.is_ok() {
            super::WorkMetrics::add(&mut self.work_metrics.body_snapshot_bytes, body.len());
        }
        result
    }

    /// Reserve an outgoing Block2 slot backed by immutable static bytes.
    ///
    /// Capacity and occupied-slot admission are the same as [`Self::start_block2`].
    /// Existing body backing remains reserved; writable access or sidecar
    /// replacement materializes the bytes there. Read-only progress does not copy.
    #[inline]
    pub fn start_static_block2(
        &mut self,
        key: BlockKey<S::Token>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.start_static_block2(key, body, szx)
    }

    /// Select a classic Block2 response range without advancing a transfer cursor.
    /// Used by App for independently tokened RFC 7959 requests.
    pub(crate) fn requested_block2(
        &self,
        id: SlotId,
        requested: BlockValue,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        let (role, filled) = self
            .storage
            .with_tx_body_transfer(id, |t| (t.role(), t.filled()))
            .ok_or(BlockTransferError::NoTransfer)?;
        if role != BlockRole::OutgoingBlock2 || requested.is_bert() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (block, range) = super::classic_block2_range(filled, requested)?;
        Ok(OutgoingBlock::new(
            id,
            block,
            range.start,
            range.len(),
            !block.more(),
        ))
    }

    /// Issue the next in-order outgoing Block2 range. Bytes stay in the body slot.
    #[inline]
    pub fn next_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_block2(id)
    }

    /// Issue the next Block2 and encode it into occupied TX `tx_id`.
    ///
    /// Token and remote endpoint come from the body-slot sidecar. The caller
    /// supplies type, code, and Message ID. Does not invent 2.31 / 4.08.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_block2_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::Block2,
            None,
            |storage| storage.next_block2(body_id),
        )
    }

    /// [`Self::encode_block2_tx`] plus Observe (RFC 7641) on this block.
    ///
    /// Use on the first block of a block-wise notification. A continuation
    /// returns [`BlockTransferError::ObserveContinuation`] without consuming
    /// the block. For subsequent GETs use [`Self::next_block2`] and encode
    /// the response with the requesting exchange's token and the same ETag
    /// (RFC 7959 §§2.6 and 3.4). Only 2.xx notifications may carry Observe.
    /// See `knowledge/rfcs/rfc7641.txt` and `knowledge/rfcs/rfc7959.txt`.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_block2_observe_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
        observe_seq: u32,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        if !code.is_success() {
            return Err(BlockTransferError::ObserveResponseCode);
        }
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::Block2,
            Some(observe_seq),
            |storage| storage.next_block2(body_id),
        )
    }

    /// Issue one outgoing Block2 BERT payload of at most `max_payload` bytes.
    #[inline]
    pub fn next_bert2(
        &mut self,
        id: SlotId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_bert2(id, max_payload)
    }

    /// Issue the next Block2 BERT range and encode it into occupied TX `tx_id`.
    /// `max_payload` is also bounded by the storage's TX scratch and TX slot,
    /// including encoded headers/options. Larger body capacity does not enlarge
    /// that scratch; a refused range can be retried with a smaller payload.
    ///
    /// ETag comes from the body sidecar when present. Does not invent 2.31 /
    /// 4.08. See `knowledge/rfcs/rfc8323.txt`.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_bert2_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
        max_payload: usize,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::Block2,
            None,
            |storage| storage.next_bert2(body_id, max_payload),
        )
    }

    /// Copy a complete body into an Outgoing Body Slot and start Q-Block1.
    #[inline]
    pub fn start_q_block1(
        &mut self,
        key: BlockKey<S::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        let result = self.storage.start_q_block1(key, body, szx);
        #[cfg(feature = "diagnostics")]
        if result.is_ok() {
            super::WorkMetrics::add(&mut self.work_metrics.body_snapshot_bytes, body.len());
        }
        result
    }

    /// Issue the next unsent outgoing Q-Block1 range in the current window.
    #[inline]
    pub fn next_q_block1(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_q_block1(id)
    }

    /// Open a fully issued NON Q-Block1 set after caller-enforced pacing.
    /// This is not an acknowledgement; body bytes remain available for recovery.
    #[inline]
    pub fn pace_q_block1(&mut self, id: SlotId) -> Result<(), BlockTransferError> {
        self.storage.pace_q_block1(id)
    }

    /// Advance an outgoing Q-Block1 window using the peer Continue NUM.
    ///
    /// `num` is the Q-Block1 NUM from the peer (RFC 9177 §4.3: all blocks
    /// through `num` received). Empty ACK is not a window ACK. Does not invent
    /// 2.31 / 4.08 policy.
    #[inline]
    pub fn ack_q_block1(
        &mut self,
        id: SlotId,
        num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.ack_q_block1(id, num)
    }

    /// Issue the next Q-Block1 and encode it into occupied TX `tx_id`.
    ///
    /// Token and remote endpoint come from the body-slot sidecar. Size1 is
    /// encoded (RFC 9177 §4.6). The sidecar must have a Request-Tag (empty
    /// is valid). Missing identity is refused before advancing the window.
    /// The caller owns uniqueness across bodies and supplies type, code, and Message ID.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_q_block1_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.require_q_identity(body_id, BlockRole::OutgoingQBlock1)?;
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::QBlock1,
            None,
            |storage| storage.next_q_block1(body_id),
        )
    }

    /// Decode occupied RX `id` and [`Self::ack_q_block1`] using Q-Block1 NUM.
    ///
    /// Empty ACK (code 0.00) has no Q-Block1 and is [`BlockTransferError::MissingBlock`].
    /// Token need not match (RFC 9177 §6 may use a new Token per request);
    /// endpoint must match the body slot. Does not inspect the response code.
    pub fn ack_q_block1_rx(
        &mut self,
        body_id: SlotId,
        rx_id: SlotId,
    ) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.ack_outgoing_rx(body_id, rx_id, RxBlockOpt::QBlock1)
    }

    /// Copy a complete body into an Outgoing Body Slot and start Q-Block2.
    #[inline]
    pub fn start_q_block2(
        &mut self,
        key: BlockKey<S::Token>,
        body: &[u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        let result = self.storage.start_q_block2(key, body, szx);
        #[cfg(feature = "diagnostics")]
        if result.is_ok() {
            super::WorkMetrics::add(&mut self.work_metrics.body_snapshot_bytes, body.len());
        }
        result
    }

    /// Reserve an outgoing Q-Block2 slot backed by immutable static bytes.
    /// Same capacity, reservation and materialization contract as
    /// [`Self::start_static_block2`]; Q-Block validation is unchanged.
    #[inline]
    pub fn start_static_q_block2(
        &mut self,
        key: BlockKey<S::Token>,
        body: &'static [u8],
        szx: u8,
    ) -> Result<SlotId, BlockTransferError> {
        self.storage.start_static_q_block2(key, body, szx)
    }

    /// Issue the next unsent outgoing Q-Block2 range in the current window.
    #[inline]
    pub fn next_q_block2(&mut self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        self.storage.next_q_block2(id)
    }

    // The async App retains exclusive Engine ownership between this selection
    // and commit. Only compact range metadata crosses the transport await.
    pub(crate) fn peek_q_block2(&self, id: SlotId) -> Result<OutgoingBlock, BlockTransferError> {
        let mut transfer = self
            .storage
            .tx_body_transfer(id)
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != BlockRole::OutgoingQBlock2 {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (block, offset, len) = transfer.issue_q_outgoing()?;
        Ok(OutgoingBlock::new(
            id,
            block,
            offset,
            len,
            transfer.is_complete(),
        ))
    }

    pub(crate) fn commit_q_block2(
        &mut self,
        expected: OutgoingBlock,
    ) -> Result<(), BlockTransferError> {
        if self.peek_q_block2(expected.id())? != expected {
            return Err(BlockTransferError::IdentityMismatch);
        }
        self.storage.next_q_block2(expected.id())?;
        Ok(())
    }

    /// Advance an outgoing Q-Block2 window using the peer Continue NUM.
    ///
    /// `num` is the Continue Q-Block2 NUM (RFC 9177 §4.4: `num % MAX_PAYLOADS
    /// == 0` and `num != 0`). Empty ACK is not a window ACK. Does not invent
    /// 2.31 / 4.08 policy.
    #[inline]
    pub fn ack_q_block2(
        &mut self,
        id: SlotId,
        num: u32,
    ) -> Result<BlockProgress, BlockTransferError> {
        self.storage.ack_q_block2(id, num)
    }

    /// Issue the next Q-Block2 and encode it into occupied TX `tx_id`.
    ///
    /// Token and remote endpoint come from the body-slot sidecar. Size2 is
    /// encoded (RFC 9177 §4.6). The sidecar must have a nonempty ETag. Missing
    /// identity is refused before advancing the window; callers own ETag uniqueness.
    /// The caller supplies type, code, and Message ID.
    /// Errors preserve outgoing progress and body bytes, as with [`Self::encode_block1_tx`].
    pub fn encode_q_block2_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.require_q_identity(body_id, BlockRole::OutgoingQBlock2)?;
        self.issue_and_encode_tx(
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::QBlock2,
            None,
            |storage| storage.next_q_block2(body_id),
        )
    }

    /// Decode occupied RX `id` and [`Self::ack_q_block2`] using Q-Block2 NUM.
    ///
    /// Empty ACK (code 0.00) has no Q-Block2 and is [`BlockTransferError::MissingBlock`].
    /// A Continue request must have M set. Token need not match; endpoint must
    /// match the body slot. Does not invent 2.31 policy.
    pub fn ack_q_block2_rx(
        &mut self,
        body_id: SlotId,
        rx_id: SlotId,
    ) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.ack_outgoing_rx(body_id, rx_id, RxBlockOpt::QBlock2)
    }

    /// Reissue one Q-Block1 payload from outgoing body `id`.
    ///
    /// RFC 9177 §4.3: the client retransmits a missing payload using the same
    /// NUM, SZX, and M. Does not change window state. Does not invent 4.08.
    pub fn reissue_q_block1(
        &self,
        id: SlotId,
        num: u32,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.reissue_q_outgoing(id, BlockRole::OutgoingQBlock1, num)
    }

    /// Reissue one Q-Block2 payload from outgoing body `id`.
    ///
    /// RFC 9177 §4.4: the server retransmits a missing payload from the
    /// complete body still in the slot. Does not change window state. The
    /// caller walks repeatable Q-Block2 recover options (or a 4.08 NUM list)
    /// and calls this once per NUM. Does not invent 4.08 / 2.31.
    pub fn reissue_q_block2(
        &self,
        id: SlotId,
        num: u32,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        self.reissue_q_outgoing(id, BlockRole::OutgoingQBlock2, num)
    }

    /// Reissue one Q-Block1 payload and encode it into occupied TX `tx_id`.
    ///
    /// Token, Size1, and endpoint come from the body sidecar. Request-Tag is
    /// required in the sidecar. The caller supplies type, code, and
    /// Message ID.
    pub fn encode_q_block1_reissue_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
        num: u32,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.require_q_identity(body_id, BlockRole::OutgoingQBlock1)?;
        let issued = self.reissue_q_block1(body_id, num)?;
        self.finish_outgoing_tx(
            issued,
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::QBlock1,
        )
    }

    /// Reissue one Q-Block2 payload and encode it into occupied TX `tx_id`.
    ///
    /// Token, Size2, and endpoint come from the body sidecar. ETag is
    /// required in the sidecar. The caller supplies type, code, and
    /// Message ID.
    pub fn encode_q_block2_reissue_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
        num: u32,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.require_q_identity(body_id, BlockRole::OutgoingQBlock2)?;
        let issued = self.reissue_q_block2(body_id, num)?;
        self.finish_outgoing_tx(
            issued,
            body_id,
            tx_id,
            (ty, code, message_id),
            OutgoingBlockOpt::QBlock2,
        )
    }

    /// Encode an incoming Q-Block2 recover request into occupied TX `tx_id`.
    ///
    /// Writes one Q-Block2 option per known hole (ascending NUM, M unset;
    /// RFC 9177 §4.1 / §4.4 repeatable recover). Token and endpoint come from
    /// the incoming body sidecar. The caller supplies type, code, and Message
    /// ID (typically GET / FETCH). Does not include Observe (RFC 9177 §4.5).
    /// Incoming Q-Block1 recover is not encoded here — the caller owns any
    /// 4.08. Does not invent response codes.
    pub fn encode_q_block2_recover_tx(
        &mut self,
        recover: QBlockRecover<S::Token>,
        tx_id: SlotId,
        ty: Type,
        code: Code,
        message_id: MessageId,
    ) -> Result<usize, BlockTransferError>
    where
        S: DatagramSlots,
    {
        if recover.role() != BlockRole::IncomingQBlock2 {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let transfer = self
            .storage
            .rx_body_transfer(recover.id())
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.key() != recover.key() {
            return Err(BlockTransferError::IdentityMismatch);
        }
        const N: usize = BlockTransfer::MAX_PAYLOADS as usize;
        let mut encoded = [EncodedUint::new(0); N];
        let mut count = 0usize;
        let mut i = 0u32;
        while i < u32::from(BlockTransfer::MAX_PAYLOADS) {
            if recover.hole_mask() & (1u16 << i) != 0 {
                let num = recover.window_base() + i;
                encoded[count] = BlockValue::new(num, false, recover.szx())?.encode();
                count += 1;
            }
            i += 1;
        }
        if count == 0 {
            return Err(BlockTransferError::Gap);
        }
        let mut opts = OptionsBuilder::<N>::new();
        for item in encoded.iter().take(count) {
            opts.push(Opt::q_block2(item))
                .map_err(|_| BlockTransferError::Overflow)?;
        }
        let msg = Message::new(ty, code, message_id)
            .with_token(transfer.token())
            .with_options(opts.as_slice());
        self.check_tx_destination(tx_id, transfer.endpoint(), |mid| {
            ty == Type::Confirmable && mid == message_id
        })?;
        let n = encode_occupied(self.storage.tx_payload_mut(tx_id), &msg).map_err(|e| match e {
            SlotMessageError::Slot(s) => BlockTransferError::Slot(s),
            SlotMessageError::Parse(p) => BlockTransferError::Parse(p),
            SlotMessageError::TokenCapacity(e) => BlockTransferError::TokenCapacity(e),
            SlotMessageError::Encode(enc) => BlockTransferError::Encode(enc),
        })?;
        self.storage.set_tx_len(tx_id, n)?;
        self.storage.set_tx_endpoint(tx_id, transfer.endpoint())?;
        Ok(n)
    }

    fn reissue_q_outgoing(
        &self,
        id: SlotId,
        role: BlockRole,
        num: u32,
    ) -> Result<OutgoingBlock, BlockTransferError> {
        let transfer = self
            .storage
            .tx_body_transfer(id)
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let (block, offset, len) = transfer.reissue_q_outgoing(num)?;
        Ok(OutgoingBlock::new(
            id,
            block,
            offset,
            len,
            transfer.is_complete(),
        ))
    }

    fn require_q_identity(&self, id: SlotId, role: BlockRole) -> Result<(), BlockTransferError> {
        let transfer = self
            .storage
            .tx_body_transfer(id)
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.role() != role {
            return Err(BlockTransferError::IdentityMismatch);
        }
        let identity = transfer.identity();
        if identity.is_absent()
            || (role == BlockRole::OutgoingQBlock2
                && identity.as_slice().is_some_and(|tag| tag.is_empty()))
        {
            return Err(BlockTransferError::MissingIdentity);
        }
        Ok(())
    }

    fn apply_incoming_rx(
        &mut self,
        id: SlotId,
        which: RxBlockOpt,
    ) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        let endpoint = self.storage.rx_endpoint(id).ok_or(SlotError::NotOccupied)?;
        // The public slot API borrows the same storage it will mutate. Detach
        // its payload here. App owns a separate validated packet and borrows it.
        let mut tmp = S::RxScratch::default();
        let (incoming, n) = {
            let parsed = crate::message::decode_with_token::<S::Token>(
                self.storage.rx_payload(id).ok_or(SlotError::NotOccupied)?,
            )?;
            let block = which
                .read_block(&parsed)
                .ok_or(BlockTransferError::MissingBlock)??;
            let incoming = which.incoming(&parsed, endpoint, block)?;
            let payload = parsed.payload();
            let dest = tmp
                .as_mut()
                .get_mut(..payload.len())
                .ok_or(BlockTransferError::PayloadLength)?;
            dest.copy_from_slice(payload);
            (incoming, payload.len())
        };
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.block_rx_staged_bytes, n);
        match self.apply_incoming_inner(incoming, &tmp.as_ref()[..n], UploadPolicy::Slot)? {
            IncomingProgress::Written(progress) => Ok(progress),
            IncomingProgress::Duplicate(_) => Err(BlockTransferError::Duplicate),
            IncomingProgress::OutsideWindow(_) => Err(BlockTransferError::OutsideWindow),
        }
    }

    fn upload_slot(
        &self,
        key: BlockKey<S::Token>,
        role: BlockRole,
        candidate: &RequestBinding,
        untagged_classic: bool,
        slots: usize,
        policy: UploadPolicy,
    ) -> Result<Option<SlotId>, BlockTransferError> {
        // Exact token wins over a tagged match on another token, including
        // when the latter is in an earlier slot. Untagged Block1 is selected
        // by operation and endpoint so a new NUM0 can restart that operation.
        let mut tagged = None;
        let exact = (0..slots).find_map(|index| {
            let id = SlotId::from_index(index);
            self.storage
                .with_rx_body_transfer(id, |transfer| {
                    if transfer.role() != role || transfer.endpoint() != key.endpoint() {
                        return None;
                    }
                    if untagged_classic {
                        return (transfer.identity().is_absent()
                            && transfer
                                .request_binding
                                .as_ref()
                                .is_some_and(|b| b.same_options(candidate)))
                        .then_some(Ok(id));
                    }
                    if transfer.identity() != key.identity() {
                        return None;
                    }
                    let matched = match transfer.request_binding.as_ref() {
                        Some(stored) if stored.same_options(candidate) => Ok(id),
                        // App can distinguish uploads that a proxy labels
                        // with different suffixes. The raw slot API retains
                        // its single BlockKey reservation and refuses a change.
                        Some(stored)
                            if policy == UploadPolicy::App
                                && stored.request_tags().ne(candidate.request_tags()) =>
                        {
                            return None;
                        }
                        _ => Err(BlockTransferError::IdentityMismatch),
                    };
                    if transfer.key() == key {
                        return Some(matched);
                    }
                    if tagged.is_none() {
                        tagged = Some(matched);
                    }
                    None
                })
                .flatten()
        });
        exact.or(tagged).transpose()
    }

    pub(crate) fn apply_incoming(
        &mut self,
        incoming: IncomingBlock<S::Token>,
        payload: &[u8],
    ) -> Result<IncomingProgress, BlockTransferError> {
        self.apply_incoming_inner(incoming, payload, UploadPolicy::App)
    }

    fn apply_incoming_inner(
        &mut self,
        incoming: IncomingBlock<S::Token>,
        payload: &[u8],
        policy: UploadPolicy,
    ) -> Result<IncomingProgress, BlockTransferError> {
        let IncomingBlock {
            which,
            key,
            block,
            expected,
            mut binding,
        } = incoming;
        // Block2 has no upload binding. Its pool owns lookup and admission.
        let Some(candidate) = binding.as_mut() else {
            return match which {
                RxBlockOpt::Block2 => self.apply_block2(key, block, payload, expected),
                RxBlockOpt::QBlock2 => self.apply_q_block2(key, block, payload, expected),
                _ => unreachable!("upload requires a binding"),
            }
            .map(IncomingProgress::Written);
        };
        let role = if matches!(which, RxBlockOpt::Block1) {
            BlockRole::IncomingBlock1
        } else {
            BlockRole::IncomingQBlock1
        };
        let capacity = self.capacities();
        let untagged_classic = role == BlockRole::IncomingBlock1 && key.identity().is_absent();
        let owner = self.upload_slot(
            key,
            role,
            candidate,
            untagged_classic,
            capacity.rx_body_slots.unwrap_or(0),
            policy,
        )?;
        let mut existing = None;
        if let Some(id) = owner {
            let (restart, keep_binding, prior_size) = self
                .storage
                .with_rx_body_transfer(id, |transfer| {
                    let stored = transfer
                        .request_binding
                        .as_ref()
                        .ok_or(BlockTransferError::IdentityMismatch)?;
                    let restart = untagged_classic && block.num() == 0 && key != transfer.key();
                    let keep_binding = if restart {
                        true
                    } else {
                        stored.check_condition(candidate)?;
                        candidate.supplies_condition(stored)
                    };
                    Ok::<_, BlockTransferError>((restart, keep_binding, transfer.expected_len()))
                })
                .ok_or(BlockTransferError::NoTransfer)??;
            if restart {
                BlockTransfer::incoming_block1(
                    key,
                    block,
                    payload.len(),
                    capacity.rx_body_bytes.unwrap_or(0),
                    expected,
                )?;
                self.release_rx_body(id)?;
            } else {
                if !keep_binding {
                    binding = None;
                }
                existing = Some((id, prior_size));
            }
        }
        let result = match existing {
            Some((_, previous)) if role.is_q_block() && previous != expected => {
                Err(BlockTransferError::LengthInconsistent)
            }
            Some((id, _)) if role.is_q_block() => self.write_q_block1(id, block, payload),
            Some((id, _)) => {
                let result = self.write_block1(id, block, payload);
                // App ends a classic upload with 4.13 on actual byte overflow.
                // Only this already matched continuation owns the partial body.
                // Raw slot callers decide their own response and retention.
                if policy == UploadPolicy::App
                    && matches!(result, Err(BlockTransferError::Overflow))
                {
                    self.release_rx_body(id)?;
                }
                result
            }
            // RFC 9177 §4.6 requires an exact Size1. An oversized new upload
            // cannot complete in this pool, so it never needs to own a slot.
            None if policy == UploadPolicy::App
                && role.is_q_block()
                && expected
                    .zip(capacity.rx_body_bytes)
                    .is_some_and(|(size, limit)| {
                        u32::try_from(limit).is_ok_and(|limit| size > limit)
                    }) =>
            {
                Err(BlockTransferError::Overflow)
            }
            None => {
                let admitted = if role.is_q_block() {
                    self.admit_q_block1(key, block, payload, expected)
                } else {
                    self.admit_block1(key, block, payload, expected)
                };
                admitted.and_then(|id| {
                    self.storage
                        .with_rx_body_transfer(id, |transfer| {
                            BlockProgress::new(id, transfer.filled(), transfer.is_complete())
                        })
                        .ok_or(BlockTransferError::NoTransfer)
                })
            }
        };
        self.metrics.tally_block(result.as_ref().map(|_| ()), true);
        if let Some((id, _)) = existing
            && role == BlockRole::IncomingQBlock1
        {
            match result {
                Err(BlockTransferError::Duplicate) => return Ok(IncomingProgress::Duplicate(id)),
                Err(BlockTransferError::OutsideWindow) => {
                    return Ok(IncomingProgress::OutsideWindow(id));
                }
                _ => {}
            }
        }
        let progress = result?;
        if let Some(binding) = binding {
            let mut transfer = self
                .storage
                .rx_body_transfer(progress.id())
                .ok_or(BlockTransferError::NoTransfer)?;
            transfer.request_binding = Some(binding);
            if let Err(error) = self.storage.set_rx_body_transfer(progress.id(), transfer) {
                let _ = self.release_rx_body(progress.id());
                return Err(error.into());
            }
        }
        Ok(IncomingProgress::Written(progress))
    }

    pub(crate) fn apply_call_block2(
        &mut self,
        key: BlockKey<S::Token>,
        block: BlockValue,
        payload: &[u8],
        expected: Option<u32>,
        q_block: bool,
    ) -> Result<BlockProgress, BlockTransferError> {
        let role = if q_block {
            BlockRole::IncomingQBlock2
        } else {
            BlockRole::IncomingBlock2
        };
        let result = (|| {
            if let Some(id) = self.lookup_rx_body_role(key, role) {
                if q_block
                    && self
                        .storage
                        .with_rx_body_transfer(id, |t| t.expected_len() != expected)
                        == Some(true)
                {
                    return Err(BlockTransferError::LengthInconsistent);
                }
                return if q_block {
                    self.write_q_block2(id, block, payload)
                } else {
                    self.write_block2(id, block, payload)
                };
            }
            let id = if q_block {
                self.admit_q_block2(key, block, payload, expected)?
            } else {
                self.admit_block2(key, block, payload, expected)?
            };
            let (filled, complete) = self
                .storage
                .with_rx_body_transfer(id, |t| (t.filled(), t.is_complete()))
                .ok_or(BlockTransferError::NoTransfer)?;
            Ok(BlockProgress::new(id, filled, complete))
        })();
        self.metrics.tally_block(result.as_ref().map(|_| ()), false);
        result
    }

    fn issue_and_encode_tx(
        &mut self,
        body_id: SlotId,
        tx_id: SlotId,
        header: (Type, Code, MessageId),
        which: OutgoingBlockOpt,
        observe_seq: Option<u32>,
        issue: impl FnOnce(&mut S) -> Result<OutgoingBlock, BlockTransferError>,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        let checkpoint = self
            .storage
            .tx_body_transfer(body_id)
            .map(|transfer| transfer.issue_checkpoint());
        let result = match issue(&mut self.storage) {
            Ok(issued) if observe_seq.is_some() && issued.block().num() != 0 => {
                Err(BlockTransferError::ObserveContinuation)
            }
            Ok(issued) => {
                self.finish_outgoing_tx_observe(issued, body_id, tx_id, header, which, observe_seq)
            }
            Err(error) => Err(error),
        };
        if result.is_err()
            && let Some(checkpoint) = checkpoint
        {
            let mut transfer = self
                .storage
                .tx_body_transfer(body_id)
                .ok_or(BlockTransferError::NoTransfer)?;
            transfer.restore_issue(checkpoint);
            self.storage.set_tx_body_transfer(body_id, transfer)?;
        }
        result
    }

    fn finish_outgoing_tx(
        &mut self,
        issued: OutgoingBlock,
        body_id: SlotId,
        tx_id: SlotId,
        header: (Type, Code, MessageId),
        which: OutgoingBlockOpt,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        self.finish_outgoing_tx_observe(issued, body_id, tx_id, header, which, None)
    }

    fn finish_outgoing_tx_observe(
        &mut self,
        issued: OutgoingBlock,
        body_id: SlotId,
        tx_id: SlotId,
        header: (Type, Code, MessageId),
        which: OutgoingBlockOpt,
        observe_seq: Option<u32>,
    ) -> Result<OutgoingBlock, BlockTransferError>
    where
        S: DatagramSlots,
    {
        let (ty, code, message_id) = header;
        let transfer = self
            .storage
            .tx_body_transfer(body_id)
            .ok_or(BlockTransferError::NoTransfer)?;
        let mut tmp = S::TxScratch::default();
        let payload = self
            .storage
            .tx_body_payload(body_id)
            .ok_or(SlotError::NotOccupied)?;
        let end = issued
            .offset()
            .checked_add(issued.len())
            .ok_or(BlockTransferError::Overflow)?;
        if end > payload.len() || issued.len() > tmp.as_ref().len() {
            return Err(BlockTransferError::Overflow);
        }
        tmp.as_mut()[..issued.len()].copy_from_slice(&payload[issued.offset()..end]);
        #[cfg(feature = "diagnostics")]
        super::WorkMetrics::add(&mut self.work_metrics.block_tx_staged_bytes, issued.len());
        let encoded = issued.block().encode();
        let size_n = u32::try_from(transfer.filled()).map_err(|_| BlockTransferError::Overflow)?;
        let size = encode_uint(size_n);
        let identity = transfer.identity();
        let tag = identity.as_slice();
        let observe = observe_seq.map(crate::message::encode_observe);
        let mut opts = OptionsBuilder::<5>::new();
        if let Some(tag) = tag {
            match which {
                OutgoingBlockOpt::Block1 | OutgoingBlockOpt::QBlock1 => {
                    opts.push(Opt::request_tag(tag))
                        .map_err(|_| BlockTransferError::Overflow)?;
                }
                OutgoingBlockOpt::Block2 | OutgoingBlockOpt::QBlock2 => {
                    opts.push(Opt::etag(tag))
                        .map_err(|_| BlockTransferError::Overflow)?;
                }
            }
        }
        if let Some(ref obs) = observe {
            opts.push(Opt::observe(obs))
                .map_err(|_| BlockTransferError::Overflow)?;
        }
        match which {
            OutgoingBlockOpt::Block1 => {
                opts.push(Opt::block1(&encoded))
                    .map_err(|_| BlockTransferError::Overflow)?;
            }
            OutgoingBlockOpt::Block2 => {
                opts.push(Opt::block2(&encoded))
                    .map_err(|_| BlockTransferError::Overflow)?;
            }
            OutgoingBlockOpt::QBlock1 => {
                opts.push(Opt::q_block1(&encoded))
                    .map_err(|_| BlockTransferError::Overflow)?;
                opts.push(Opt::size1(&size))
                    .map_err(|_| BlockTransferError::Overflow)?;
            }
            OutgoingBlockOpt::QBlock2 => {
                opts.push(Opt::size2(&size))
                    .map_err(|_| BlockTransferError::Overflow)?;
                opts.push(Opt::q_block2(&encoded))
                    .map_err(|_| BlockTransferError::Overflow)?;
            }
        }
        let msg = Message::new(ty, code, message_id)
            .with_token(transfer.token())
            .with_options(opts.as_slice())
            .with_payload(&tmp.as_ref()[..issued.len()]);
        self.check_tx_destination(tx_id, transfer.endpoint(), |mid| {
            ty == Type::Confirmable && mid == message_id
        })?;
        let n = encode_occupied(self.storage.tx_payload_mut(tx_id), &msg).map_err(|e| match e {
            SlotMessageError::Slot(s) => BlockTransferError::Slot(s),
            SlotMessageError::Parse(p) => BlockTransferError::Parse(p),
            SlotMessageError::TokenCapacity(e) => BlockTransferError::TokenCapacity(e),
            SlotMessageError::Encode(enc) => BlockTransferError::Encode(enc),
        })?;
        self.storage.set_tx_len(tx_id, n)?;
        self.storage.set_tx_endpoint(tx_id, transfer.endpoint())?;
        Ok(issued)
    }

    fn ack_outgoing_rx(
        &mut self,
        body_id: SlotId,
        rx_id: SlotId,
        which: RxBlockOpt,
    ) -> Result<BlockProgress, BlockTransferError>
    where
        S: DatagramSlots,
    {
        let endpoint = self
            .storage
            .rx_endpoint(rx_id)
            .ok_or(SlotError::NotOccupied)?;
        let num = {
            let parsed = crate::message::decode_with_token::<S::Token>(
                self.storage
                    .rx_payload(rx_id)
                    .ok_or(SlotError::NotOccupied)?,
            )?;
            if parsed.is_empty() {
                return Err(BlockTransferError::MissingBlock);
            }
            let block = match which.read_block(&parsed) {
                Some(Ok(b)) => b,
                Some(Err(e)) => return Err(e.into()),
                None => return Err(BlockTransferError::MissingBlock),
            };
            if matches!(which, RxBlockOpt::QBlock2) && !block.more() {
                return Err(BlockTransferError::Gap);
            }
            block.num()
        };
        let transfer = self
            .storage
            .tx_body_transfer(body_id)
            .ok_or(BlockTransferError::NoTransfer)?;
        if transfer.endpoint() != endpoint {
            return Err(BlockTransferError::IdentityMismatch);
        }
        match which {
            RxBlockOpt::QBlock1 => self.ack_q_block1(body_id, num),
            RxBlockOpt::QBlock2 => self.ack_q_block2(body_id, num),
            RxBlockOpt::Block1 | RxBlockOpt::Block2 => Err(BlockTransferError::IdentityMismatch),
        }
    }
}

#[derive(Clone, Copy)]
enum OutgoingBlockOpt {
    Block1,
    Block2,
    QBlock1,
    QBlock2,
}

#[derive(Clone, Copy)]
pub(crate) enum RxBlockOpt {
    Block1,
    Block2,
    QBlock1,
    QBlock2,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum UploadPolicy {
    App,
    Slot,
}

// Q-Block1 recovery must use the same owner selected for the write.
// A fresh lookup by token or the first Request-Tag can select another upload.
pub(crate) enum IncomingProgress {
    Written(BlockProgress),
    Duplicate(SlotId),
    OutsideWindow(SlotId),
}

pub(crate) struct IncomingBlock<T: OwnedToken> {
    which: RxBlockOpt,
    key: BlockKey<T>,
    block: BlockValue,
    expected: Option<u32>,
    binding: Option<RequestBinding>,
}

impl RxBlockOpt {
    pub(crate) fn incoming<T: OwnedToken>(
        self,
        parsed: &ParsedMessage<'_, T>,
        peer: Endpoint,
        block: BlockValue,
    ) -> Result<IncomingBlock<T>, BlockTransferError> {
        let (size, tag) = if self.uses_size1() {
            (parsed.size1(), parsed.request_tag().next())
        } else {
            (parsed.size2(), parsed.etag().next())
        };
        self.incoming_with_options(parsed, peer, block, size, tag)
    }

    pub(crate) fn incoming_with_options<T: OwnedToken>(
        self,
        parsed: &ParsedMessage<'_, T>,
        peer: Endpoint,
        block: BlockValue,
        size: Option<Result<u32, ValueError>>,
        tag: Option<&[u8]>,
    ) -> Result<IncomingBlock<T>, BlockTransferError> {
        let which = self;
        let (key, expected) = which.body_key(parsed.token(), peer, size, tag)?;
        let binding = if which.uses_size1() {
            Some(RequestBinding::from_message(parsed, block.num())?)
        } else {
            None
        };
        Ok(IncomingBlock {
            which,
            key,
            block,
            expected,
            binding,
        })
    }

    pub(crate) fn body_key<T: OwnedToken>(
        self,
        token: T,
        peer: Endpoint,
        size: Option<Result<u32, ValueError>>,
        tag: Option<&[u8]>,
    ) -> Result<(BlockKey<T>, Option<u32>), BlockTransferError> {
        let expected = size.transpose()?;
        if matches!(self, Self::QBlock1 | Self::QBlock2) && expected.is_none() {
            return Err(BlockTransferError::MissingSize);
        }
        let identity = BodyTag::from_first(tag)?;
        if matches!(self, Self::QBlock1) && identity.is_absent()
            || matches!(self, Self::QBlock2) && tag.is_none_or(<[u8]>::is_empty)
        {
            return Err(BlockTransferError::MissingIdentity);
        }
        Ok((BlockKey::new(token, peer).with_identity(identity), expected))
    }

    fn uses_size1(self) -> bool {
        matches!(self, Self::Block1 | Self::QBlock1)
    }

    fn read_block(
        self,
        parsed: &ParsedMessage<'_, impl OwnedToken>,
    ) -> Option<Result<BlockValue, crate::error::ValueError>> {
        match self {
            Self::Block1 => parsed.block1(),
            Self::Block2 => parsed.block2(),
            Self::QBlock1 => parsed.q_block1(),
            Self::QBlock2 => parsed.q_block2().next(),
        }
    }

    fn read_identity(
        self,
        parsed: &ParsedMessage<'_, impl OwnedToken>,
    ) -> Result<BodyTag, BlockTransferError> {
        let first = match self {
            Self::Block1 | Self::QBlock1 => parsed.request_tag().next(),
            Self::Block2 | Self::QBlock2 => parsed.etag().next(),
        };
        BodyTag::from_first(first).map_err(BlockTransferError::from)
    }
}

impl<S: Storage + BodySlots> Engine<S> {
    /// Recognize an already admitted upload without changing its bytes or binding.
    /// Admission may let this packet advance existing work, but the ordinary
    /// receive path still validates its range and payload before applying it.
    pub(crate) fn admitted_upload(
        &self,
        parsed: &ParsedMessage<'_, S::Token>,
        peer: Endpoint,
    ) -> bool {
        let (which, role, block) = if let Some(block) = parsed.q_block1() {
            (RxBlockOpt::QBlock1, BlockRole::IncomingQBlock1, block)
        } else if let Some(block) = parsed.block1() {
            (RxBlockOpt::Block1, BlockRole::IncomingBlock1, block)
        } else {
            return false;
        };
        let Ok(block) = block else { return false };
        let Ok(identity) = which.read_identity(parsed) else {
            return false;
        };
        let Ok(candidate) = RequestBinding::from_message(parsed, block.num()) else {
            return false;
        };
        let key = BlockKey::new(parsed.token(), peer).with_identity(identity);
        let untagged_classic = matches!(which, RxBlockOpt::Block1) && identity.is_absent();
        (0..self.capacities().rx_body_slots.unwrap_or(0)).any(|index| {
            self.storage
                .with_rx_body_transfer(SlotId::from_index(index), |transfer| {
                    let Some(stored) = transfer.request_binding.as_ref() else {
                        return false;
                    };
                    let matches = if untagged_classic {
                        transfer.role() == role
                            && transfer.endpoint() == peer
                            && transfer.identity().is_absent()
                            && !(block.num() == 0 && key != transfer.key())
                    } else {
                        same_body_identity(transfer, key, role)
                    };
                    matches
                        && stored.same_options(&candidate)
                        && stored.check_condition(&candidate).is_ok()
                })
                .unwrap_or(false)
        })
    }
}

#[inline]
fn decode_occupied<T: OwnedToken>(
    bytes: Option<&[u8]>,
) -> Result<ParsedMessage<'_, T>, SlotMessageError> {
    crate::message::decode_with_token::<T>(bytes.ok_or(SlotError::NotOccupied)?).map_err(Into::into)
}

#[inline]
fn encode_occupied(
    buf: Option<&mut [u8]>,
    msg: &Message<'_, impl OwnedToken>,
) -> Result<usize, SlotMessageError> {
    crate::message::encode(msg, buf.ok_or(SlotError::NotOccupied)?)
        .map_err(SlotMessageError::Encode)
}

fn matches_reserved_con(bytes: &[u8], mid: MessageId) -> bool {
    crate::message::extended::decode(bytes)
        .is_ok_and(|msg| msg.ty() == Type::Confirmable && msg.message_id() == mid)
}

fn copy_into_slot(buf: Option<&mut [u8]>, bytes: &[u8]) -> Result<(), SlotError> {
    let buf = buf.ok_or(SlotError::NotOccupied)?;
    if bytes.len() > buf.len() {
        return Err(SlotError::LengthExceedsSlot);
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}
