//! Runtime capacity description shared by the builder and both backends.

use super::memory::MemoryProfile;
use crate::error::BuildError;

/// Byte multiple required for enabled body slots (max Block/Q-Block SZX).
///
/// Same quantum as [`crate::message::BlockValue::SIZE_MAX`].
pub(crate) const BODY_BYTE_QUANTUM: usize = 1024;

/// Runtime sizes for `AllocMemory` / `EngineBuilder::build_alloc` (with `alloc`).
///
/// Also the size report from [`Storage::capacities`](crate::storage::Storage::capacities).
/// Body fields are `None` when Storage has no body pools.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacities {
    /// Incoming Datagram Pool slot count.
    pub rx_datagram_slots: usize,
    /// Bytes in each RX datagram slot.
    pub rx_datagram_bytes: usize,
    /// Outgoing Datagram Pool slot count.
    pub tx_datagram_slots: usize,
    /// Bytes in each TX datagram slot.
    pub tx_datagram_bytes: usize,
    /// Dedup table entries.
    pub dedup_entries: usize,
    /// Observe interest table entries.
    pub observe_entries: usize,
    /// Incoming Body Pool slot count. `None` when body pools are absent.
    pub rx_body_slots: Option<usize>,
    /// Complete-body bytes in each RX body slot. `None` when body pools are absent.
    pub rx_body_bytes: Option<usize>,
    /// Outgoing Body Pool slot count. `None` when body pools are absent.
    pub tx_body_slots: Option<usize>,
    /// Complete-body bytes in each TX body slot. `None` when body pools are absent.
    pub tx_body_bytes: Option<usize>,
}

impl Capacities {
    /// Datagram and table sizes from `P`. Body fields are absent.
    #[must_use]
    pub const fn from_profile<P: MemoryProfile>() -> Self {
        Self {
            rx_datagram_slots: P::RX_DATAGRAM_SLOTS,
            rx_datagram_bytes: P::RX_DATAGRAM_BYTES,
            tx_datagram_slots: P::TX_DATAGRAM_SLOTS,
            tx_datagram_bytes: P::TX_DATAGRAM_BYTES,
            dedup_entries: P::DEDUP_ENTRIES,
            observe_entries: P::OBSERVE_ENTRIES,
            rx_body_slots: None,
            rx_body_bytes: None,
            tx_body_slots: None,
            tx_body_bytes: None,
        }
    }

    /// Add body sizes from `P`. Used with `.block_wise(true)`.
    #[must_use]
    pub const fn with_block_wise<P: MemoryProfile>(self) -> Self {
        Self {
            rx_body_slots: Some(P::RX_BODY_SLOTS),
            rx_body_bytes: Some(P::RX_BODY_BYTES),
            tx_body_slots: Some(P::TX_BODY_SLOTS),
            tx_body_bytes: Some(P::TX_BODY_BYTES),
            ..self
        }
    }

    /// Configure only the incoming (RX) body pool dimensions.
    #[must_use]
    pub const fn with_rx_bodies(self, slots: usize, bytes: usize) -> Self {
        Self {
            rx_body_slots: Some(slots),
            rx_body_bytes: Some(bytes),
            ..self
        }
    }

    /// Configure only the outgoing (TX) body pool dimensions.
    #[must_use]
    pub const fn with_tx_bodies(self, slots: usize, bytes: usize) -> Self {
        Self {
            tx_body_slots: Some(slots),
            tx_body_bytes: Some(bytes),
            ..self
        }
    }

    /// Omit the incoming (RX) body pool (for example on a Block2 GET server).
    #[must_use]
    pub const fn without_rx_bodies(self) -> Self {
        Self {
            rx_body_slots: None,
            rx_body_bytes: None,
            ..self
        }
    }

    /// Omit the outgoing (TX) body pool (for example on a Block1 upload server or Block2 client).
    #[must_use]
    pub const fn without_tx_bodies(self) -> Self {
        Self {
            tx_body_slots: None,
            tx_body_bytes: None,
            ..self
        }
    }

    /// Incoming body `(slots, bytes)` when enabled.
    #[must_use]
    pub(crate) const fn rx_body_dims(self) -> Option<(usize, usize)> {
        match (self.rx_body_slots, self.rx_body_bytes) {
            (Some(slots), Some(bytes)) => Some((slots, bytes)),
            _ => None,
        }
    }

    /// Outgoing body `(slots, bytes)` when enabled.
    #[must_use]
    pub(crate) const fn tx_body_dims(self) -> Option<(usize, usize)> {
        match (self.tx_body_slots, self.tx_body_bytes) {
            (Some(slots), Some(bytes)) => Some((slots, bytes)),
            _ => None,
        }
    }

    /// Whether at least one body pool direction is enabled.
    #[must_use]
    pub const fn has_body_pools(&self) -> bool {
        self.rx_body_dims().is_some() || self.tx_body_dims().is_some()
    }

    pub(crate) const fn body_fields_consistent(&self) -> bool {
        (self.rx_body_slots.is_some() == self.rx_body_bytes.is_some())
            && (self.tx_body_slots.is_some() == self.tx_body_bytes.is_some())
    }

    pub(crate) fn validate_for_build(&self, block_wise: bool) -> Result<(), BuildError> {
        if !self.body_fields_consistent() {
            return Err(BuildError::IncompleteBodyCapacities);
        }
        if block_wise {
            if !self.has_body_pools() {
                return Err(BuildError::MissingBodyPools);
            }
            for (slots, bytes) in [self.rx_body_dims(), self.tx_body_dims()]
                .into_iter()
                .flatten()
            {
                if slots == 0 || bytes == 0 {
                    return Err(BuildError::ZeroBodyCapacity);
                }
                if !bytes_ok(bytes) {
                    return Err(BuildError::BodyBytesNotMultipleOf1024);
                }
            }
        } else if self.has_body_pools() {
            return Err(BuildError::UnexpectedBodyPools);
        }
        Ok(())
    }
}

pub(crate) const fn bytes_ok(bytes: usize) -> bool {
    bytes.is_multiple_of(BODY_BYTE_QUANTUM)
}
