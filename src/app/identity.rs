//! Bounded App identity allocation and retransmission jitter.
use crate::error::BuildError;
use crate::message::{MessageId, OwnedToken, Token, Transmission};

const _: () = assert!(Transmission::ACK_RANDOM_SPAN_MS <= u16::MAX as u32);

/// Fill every requested byte from a cryptographically secure source.
/// Return false on failure; App never substitutes predictable bytes.
/// The caller owns entropy quality, initialization and platform integration.
/// Calls must finish in bounded time and must not re-enter App.
pub type RandomSource = fn(&mut [u8]) -> bool;

/// Failure to obtain a fresh identity or retransmission schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    /// Entropy source failed, or bounded unbiased sampling could not finish.
    RandomnessUnavailable,
    /// The source repeatedly produced an active Token, or test Tokens exhausted.
    TokenExhausted,
    /// The MID space cannot yet be reused within EXCHANGE_LIFETIME.
    MessageIdExhausted,
}
impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::RandomnessUnavailable => "randomness unavailable",
            Self::TokenExhausted => "fresh Token unavailable",
            Self::MessageIdExhausted => "Message ID reuse interval has not elapsed",
        })
    }
}
#[cfg(feature = "std")]
impl std::error::Error for IdentityError {}

#[derive(Clone, Copy)]
pub(super) enum Source {
    Random(RandomSource),
    Io { initial_mid: u16 },
    Test,
}

const MID_BUCKETS: usize = 8;
const MID_BUCKET_SHIFT: u32 = 13;
const MID_BUCKET_MASK: u16 = (1 << MID_BUCKET_SHIFT) - 1;
const _: () = assert!(MID_BUCKETS <= u8::BITS as usize);
const _: () = assert!((MID_BUCKETS << MID_BUCKET_SHIFT) == 65_536);

pub(super) struct AppIds {
    source: Source,
    base_mid: u16,
    next_mid: u16,
    used_buckets: u8,
    max_now_ms: u64,
    bucket_end_ms: [u64; MID_BUCKETS],
    jitter: u16,
    test_token: u32,
    token_length: u32,
}
impl AppIds {
    pub(super) fn new(
        source: Option<Source>,
        token_length: Option<usize>,
    ) -> Result<Self, BuildError> {
        let source = source.ok_or(BuildError::RandomnessRequired)?;
        let next_mid = match source {
            Source::Test => 1,
            Source::Io { initial_mid } => initial_mid,
            Source::Random(fill) => {
                let mut bytes = [0; 2];
                if !fill(&mut bytes) {
                    return Err(BuildError::RandomnessUnavailable);
                }
                u16::from_be_bytes(bytes)
            }
        };
        Ok(Self {
            source,
            base_mid: next_mid,
            next_mid,
            used_buckets: 0,
            max_now_ms: 0,
            bucket_end_ms: [0; MID_BUCKETS],
            jitter: 0,
            test_token: 0,
            token_length: token_length
                .unwrap_or(if matches!(source, Source::Test) { 4 } else { 8 })
                .try_into()
                .map_err(|_| BuildError::TokenLength)?,
        })
    }

    pub(super) fn token<K: OwnedToken>(
        &mut self,
        io_random: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<K, IdentityError> {
        self.token_with_length(self.token_length as usize, io_random)
    }

    pub(super) fn nonce(
        &mut self,
        io_random: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<Token, IdentityError> {
        self.token_with_length(
            if matches!(self.source, Source::Test) {
                4
            } else {
                8
            },
            io_random,
        )
    }

    fn token_with_length<K: OwnedToken>(
        &mut self,
        len: usize,
        io_random: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<K, IdentityError> {
        let mut token = K::try_zeroed(len).map_err(|_| IdentityError::TokenExhausted)?;
        match self.source {
            Source::Test => {
                if len < 4 {
                    return Err(IdentityError::TokenExhausted);
                }
                self.test_token = self
                    .test_token
                    .checked_add(1)
                    .ok_or(IdentityError::TokenExhausted)?;
                token.as_bytes_mut()[len - 4..].copy_from_slice(&self.test_token.to_be_bytes());
            }
            Source::Random(_) | Source::Io { .. } => {
                if !self.fill(token.as_bytes_mut(), io_random) {
                    return Err(IdentityError::RandomnessUnavailable);
                }
            }
        }
        Ok(token)
    }

    const fn current_offset(&self) -> u16 {
        self.next_mid.wrapping_sub(self.base_mid)
    }

    const fn bucket_of(&self, mid: MessageId) -> usize {
        (mid.get().wrapping_sub(self.base_mid) >> MID_BUCKET_SHIFT) as usize
    }

    const fn bucket_needs_reuse_check(&self) -> bool {
        let offset = self.current_offset();
        let bucket = (offset >> MID_BUCKET_SHIFT) as usize;
        (offset & MID_BUCKET_MASK) == 0 && (self.used_buckets & (1u8 << bucket)) != 0
    }

    pub(super) fn next_for<E, S, T: crate::storage::DatagramTransport>(
        &mut self,
        engine: &crate::storage::Engine<S>,
        io: &mut T,
        now_ms: u64,
    ) -> Result<MessageId, super::Error<E>>
    where
        S: crate::storage::Storage + crate::storage::PendingCons,
    {
        if self.bucket_needs_reuse_check() {
            let target_bucket = (self.current_offset() >> MID_BUCKET_SHIFT) as usize;
            if (0..engine.capacities().tx_datagram_slots).any(|i| {
                engine
                    .pending_con(crate::storage::SlotId::from_index(i))
                    .is_some_and(|pending| self.bucket_of(pending.message_id()) == target_bucket)
            }) {
                return Err(super::Error::Identity(IdentityError::MessageIdExhausted));
            }
        }
        self.next(now_ms, &mut |bytes| io.fill_random(bytes))
    }

    fn next<E>(
        &mut self,
        now_ms: u64,
        io_random: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<MessageId, super::Error<E>> {
        let offset = self.current_offset();
        let bucket = (offset >> MID_BUCKET_SHIFT) as usize;
        let at_start = (offset & MID_BUCKET_MASK) == 0;
        let bit = 1u8 << bucket;
        if at_start
            && (self.used_buckets & bit) != 0
            && now_ms.saturating_sub(self.bucket_end_ms[bucket])
                < u64::from(Transmission::EXCHANGE_LIFETIME_MS)
        {
            return Err(super::Error::Identity(IdentityError::MessageIdExhausted));
        }
        let jitter = self
            .sample_jitter(io_random)
            .map_err(super::Error::Identity)?;
        let effective_now = self.max_now_ms.max(now_ms);
        self.max_now_ms = effective_now;
        if at_start {
            self.used_buckets &= !bit;
        }
        self.bucket_end_ms[bucket] = effective_now;
        if (offset & MID_BUCKET_MASK) == MID_BUCKET_MASK {
            self.used_buckets |= bit;
        }
        let mid = MessageId::new(self.next_mid);
        self.next_mid = self.next_mid.wrapping_add(1);
        // The protocol's jitter interval is at most 1000 milliseconds.
        self.jitter = jitter as u16;
        Ok(mid)
    }

    pub(super) const fn jitter(&self) -> u32 {
        self.jitter as u32
    }

    fn fill(&self, bytes: &mut [u8], io_random: &mut impl FnMut(&mut [u8]) -> bool) -> bool {
        match self.source {
            Source::Random(fill) => fill(bytes),
            Source::Io { .. } => io_random(bytes),
            Source::Test => false,
        }
    }

    fn sample_jitter(
        &self,
        io_random: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<u32, IdentityError> {
        if matches!(self.source, Source::Test) {
            return Ok(0);
        }
        let width = Transmission::ACK_RANDOM_SPAN_MS + 1;
        let limit = u32::MAX - (u32::MAX % width);
        for _ in 0..8 {
            let mut bytes = [0; 4];
            if !self.fill(&mut bytes, io_random) {
                return Err(IdentityError::RandomnessUnavailable);
            }
            let value = u32::from_be_bytes(bytes);
            if value < limit {
                return Ok(value % width);
            }
        }
        Err(IdentityError::RandomnessUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    #[test]
    fn jitter_covers_closed_rfc_interval_and_bounds_rejection_work() {
        static VALUE: AtomicU32 = AtomicU32::new(0);
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn fill(bytes: &mut [u8]) -> bool {
            if bytes.len() == 4 {
                CALLS.fetch_add(1, Ordering::SeqCst);
                bytes.copy_from_slice(&VALUE.load(Ordering::SeqCst).to_be_bytes());
            } else {
                bytes.fill(0);
            }
            true
        }
        let mut ids = AppIds::new(Some(Source::Random(fill)), None).unwrap();
        for value in 0..=1000 {
            VALUE.store(value, Ordering::SeqCst);
            ids.next::<()>(0, &mut |_| false).unwrap();
            assert_eq!(ids.jitter(), value);
            assert_eq!(Transmission::initial_timeout_ms(ids.jitter()), 2000 + value);
        }
        VALUE.store(u32::MAX, Ordering::SeqCst);
        CALLS.store(0, Ordering::SeqCst);
        let next_mid = ids.next_mid;
        let used_buckets = ids.used_buckets;
        assert_eq!(
            ids.next::<()>(0, &mut |_| false),
            Err(super::super::Error::Identity(
                IdentityError::RandomnessUnavailable
            ))
        );
        assert_eq!(CALLS.load(Ordering::SeqCst), 8);
        assert_eq!(ids.next_mid, next_mid);
        assert_eq!(ids.used_buckets, used_buckets);
    }

    #[test]
    fn mid_wrap_waits_from_bucket_end_and_clock_rollback_cannot_shorten_wait() {
        let mut ids = AppIds::new(Some(Source::Test), None).unwrap();
        let mut seen = [false; 65536];
        for i in 0..65536 {
            // Clock jumps to 5000 inside bucket 0, then rolls back to 1000.
            let now = if i == 8190 { 5000 } else { 1000 };
            let mid = ids.next::<()>(now, &mut |_| false).unwrap().get() as usize;
            assert!(!seen[mid]);
            seen[mid] = true;
        }
        assert_eq!(
            ids.next::<()>(251_999, &mut |_| false),
            Err(super::super::Error::Identity(
                IdentityError::MessageIdExhausted
            ))
        );
        // Rolling the clock back below bucket_end_ms must still refuse.
        assert_eq!(
            ids.next::<()>(500, &mut |_| false),
            Err(super::super::Error::Identity(
                IdentityError::MessageIdExhausted
            ))
        );
        assert_eq!(ids.next::<()>(252_000, &mut |_| false).unwrap().get(), 1);
    }

    #[test]
    fn mid_bucket_reuse_sustains_200_per_second_without_exhaustion_or_early_reuse() {
        let mut ids = AppIds::new(Some(Source::Test), None).unwrap();
        let mut last_used = [u32::MAX; 65536];
        let mut now_ms = 0u32;
        // 200 MIDs/s (5 ms spacing) for 180,000 MIDs (~15 minutes, nearly 3 full wraps).
        for _ in 0..180_000 {
            let mid = ids
                .next::<()>(u64::from(now_ms), &mut |_| false)
                .unwrap()
                .get() as usize;
            let prev = last_used[mid];
            if prev != u32::MAX {
                assert!(
                    now_ms - prev >= Transmission::EXCHANGE_LIFETIME_MS,
                    "MID {mid} reused after {} ms (< {})",
                    now_ms - prev,
                    Transmission::EXCHANGE_LIFETIME_MS
                );
            }
            last_used[mid] = now_ms;
            now_ms += 5;
        }
    }

    #[test]
    fn mid_bucket_reuse_handles_nonzero_wrap_clock_saturation_and_jitter_failure() {
        let mut ok_rng = |bytes: &mut [u8]| {
            bytes.fill(0);
            true
        };
        let mut fail_rng = |_bytes: &mut [u8]| false;

        // Non-zero base_mid wraps 65535 -> 0 mid-bucket (offset 5536 inside bucket 0).
        let mut ids = AppIds::new(
            Some(Source::Io {
                initial_mid: 60_000,
            }),
            None,
        )
        .unwrap();
        for i in 0..65536 {
            let now = if i == 65535 { 500_000 } else { 1_000 };
            let mid = ids.next::<()>(now, &mut ok_rng).unwrap();
            assert_eq!(mid.get(), 60_000u16.wrapping_add(i as u16));
        }
        // Bucket 0 ended at 1_000 ms, bucket 7 jumped to 500_000 ms.
        // Rolling raw now_ms back below bucket_end_ms[0] + 247_000 still refuses.
        assert_eq!(
            ids.next::<()>(247_999, &mut ok_rng),
            Err(super::super::Error::Identity(
                IdentityError::MessageIdExhausted
            ))
        );
        // Randomness failure at bucket entry (at_start == true) leaves all state untouched.
        let before = (
            ids.next_mid,
            ids.used_buckets,
            ids.bucket_end_ms,
            ids.max_now_ms,
        );
        assert_eq!(
            ids.next::<()>(248_000, &mut fail_rng),
            Err(super::super::Error::Identity(
                IdentityError::RandomnessUnavailable
            ))
        );
        assert_eq!(
            (
                ids.next_mid,
                ids.used_buckets,
                ids.bucket_end_ms,
                ids.max_now_ms
            ),
            before
        );
        // Succeeding at bucket entry reuses initial_mid (60_000) and latches max_now_ms.
        assert_eq!(ids.next::<()>(248_000, &mut ok_rng).unwrap().get(), 60_000);
        assert_eq!(ids.bucket_end_ms[0], 500_000);

        // Randomness failure at bucket end leaves used_buckets bit clear.
        for _ in 1..8191 {
            ids.next::<()>(500_000, &mut ok_rng).unwrap();
        }
        assert_eq!(ids.used_buckets & 1, 0);
        assert_eq!(
            ids.next::<()>(500_000, &mut fail_rng),
            Err(super::super::Error::Identity(
                IdentityError::RandomnessUnavailable
            ))
        );
        assert_eq!(ids.used_buckets & 1, 0);
        assert_eq!(
            ids.next::<()>(u64::MAX, &mut ok_rng).unwrap().get(),
            60_000u16.wrapping_add(8191)
        );
        assert_eq!(ids.used_buckets & 1, 1);
        assert_eq!(ids.bucket_end_ms[0], u64::MAX);

        // Saturated clock fails closed on next wrap without overflow.
        for _ in 8192..65536 {
            ids.next::<()>(u64::MAX, &mut ok_rng).unwrap();
        }
        assert_eq!(
            ids.next::<()>(u64::MAX, &mut ok_rng),
            Err(super::super::Error::Identity(
                IdentityError::MessageIdExhausted
            ))
        );
    }

    #[test]
    fn mid_bucket_reuse_blocks_only_pending_con_in_target_bucket() {
        use crate::message::{Code, Message, Type};
        use crate::storage::{Endpoint, EngineBuilder, Memory, profiles};

        struct DummyIo;
        impl crate::storage::DatagramTransport for DummyIo {
            type Error = ();
        }

        let mut engine = EngineBuilder::new()
            .profile::<profiles::Constrained>()
            .block_wise(false)
            .build(Memory::<profiles::Constrained>::new())
            .unwrap();
        let mut io = DummyIo;
        let peer7 = Endpoint::v4([192, 0, 2, 1], 5683);
        let peer0 = Endpoint::v4([192, 0, 2, 2], 5683);

        let mut ids = AppIds::new(Some(Source::Test), None).unwrap();
        let mut last_bucket0 = MessageId::new(0);
        let mut last_bucket7 = MessageId::new(0);
        for i in 0..65536 {
            let now_ms = (i as u64) * 5;
            let mid = ids.next_for::<(), _, _>(&engine, &mut io, now_ms).unwrap();
            if i == 8191 {
                last_bucket0 = mid;
            }
            if i == 65535 {
                last_bucket7 = mid;
            }
        }
        // Bucket 0 ended at t = 8191 * 5 = 40,955 ms; at t = 327,680 ms it is > 286 s old.
        let wrap_ms = 65536 * 5;

        // A live PendingCon in bucket 7 must NOT block reusing expired bucket 0.
        let tx7 = engine.acquire_tx().unwrap();
        engine
            .encode_tx(
                tx7,
                &Message::new(Type::Confirmable, Code::GET, last_bucket7),
            )
            .unwrap();
        engine
            .record_pending_con(tx7, peer7, last_bucket7, wrap_ms - 5, 0)
            .unwrap();

        // A live PendingCon in bucket 0 MUST block reusing bucket 0 until retired.
        let tx0 = engine.acquire_tx().unwrap();
        engine
            .encode_tx(
                tx0,
                &Message::new(Type::Confirmable, Code::GET, last_bucket0),
            )
            .unwrap();
        engine
            .record_pending_con(tx0, peer0, last_bucket0, 40_955, 0)
            .unwrap();
        assert_eq!(
            ids.next_for::<(), _, _>(&engine, &mut io, wrap_ms),
            Err(super::super::Error::Identity(
                IdentityError::MessageIdExhausted
            ))
        );

        // Retiring the bucket-0 PendingCon unblocks bucket 0 while bucket-7 PendingCon stays live.
        let retired = engine.take_pending_con(last_bucket0, peer0).unwrap();
        engine.release_tx(retired).unwrap();
        assert_eq!(
            ids.next_for::<(), _, _>(&engine, &mut io, wrap_ms)
                .unwrap()
                .get(),
            1
        );
        assert!(engine.pending_con(tx7).is_some());
    }
}
