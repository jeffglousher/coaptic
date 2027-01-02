//! Pacing for NON Q-Block2 response sets (RFC 9177 §7.2).
use super::*;
use crate::storage::BlockTransfer;

const WIDTH: u32 = BlockTransfer::MAX_PAYLOADS as u32;

#[derive(Clone, Copy)]
struct Set {
    base: u32,
    mask: u16,
}

impl Set {
    fn for_num(num: u32) -> Self {
        Self {
            base: num - num % WIDTH,
            mask: 0,
        }
    }

    fn include(&mut self, block: BlockValue) {
        let bit = 1u16 << (block.num() - self.base);
        self.mask |= if block.more() {
            (1 << WIDTH) - bit
        } else {
            bit
        };
    }
}

pub(super) fn due<K: OwnedToken>(transfer: &BlockTransfer<K>) -> Option<u64> {
    // Send the missing sets before advancing the original window.
    match transfer.q2_repair() {
        Some(bytes) => Some(u64::from_be_bytes(*bytes.first_chunk()?)),
        None => transfer
            .deferred_q2_due()
            .or_else(|| transfer.q2_window_due()),
    }
}

fn binding(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.get(9..)?.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}

pub(super) fn owns<K: OwnedToken>(transfer: &BlockTransfer<K>, token: K) -> bool {
    transfer
        .q2_repair()
        .and_then(binding)
        .is_some_and(|(owner, _)| owner == token.as_bytes())
}

pub(super) fn matches_mid<K: OwnedToken>(transfer: &BlockTransfer<K>, rejected: MessageId) -> bool {
    let Some(bytes) = transfer.q2_repair() else {
        return false;
    };
    let Some(&runs) = bytes.get(8) else {
        return false;
    };
    let Some(tail_len) = usize::from(runs).checked_mul(4) else {
        return false;
    };
    let Some(start) = bytes.len().checked_sub(tail_len) else {
        return false;
    };
    bytes[start..].as_chunks::<4>().0.iter().any(|slot| {
        let end = u16::from_be_bytes([slot[0], slot[1]]);
        let count = u16::from_be_bytes([slot[2], slot[3]]);
        end.wrapping_sub(rejected.get()) < count
    })
}

fn record_mid<K: OwnedToken>(transfer: &mut BlockTransfer<K>, mid: MessageId) {
    let Some(total) = transfer.q2_repair().map(<[u8]>::len) else {
        return;
    };
    if total < 9 {
        return;
    }
    let Some(space) = transfer.q2_repair_space() else {
        return;
    };
    let Some(&runs) = space.get(8) else {
        return;
    };
    let runs = usize::from(runs);
    if runs != 0
        && let Some(tail) = total
            .checked_sub(4)
            .and_then(|start| space.get_mut(start..total))
    {
        let last = MessageId::new(u16::from_be_bytes([tail[0], tail[1]]));
        let count = u16::from_be_bytes([tail[2], tail[3]]);
        if mid == last.wrapping_add(1) && count < u16::MAX {
            tail[..2].copy_from_slice(&mid.get().to_be_bytes());
            tail[2..].copy_from_slice(&(count + 1).to_be_bytes());
            return;
        }
    }
    let mid_bytes = mid.get().to_be_bytes();
    let entry = [mid_bytes[0], mid_bytes[1], 0, 1];
    if runs < usize::from(u8::MAX) && total + 4 <= space.len() {
        space[total..total + 4].copy_from_slice(&entry);
        space[8] = (runs + 1) as u8;
        transfer.set_q2_repair_len((total + 4) as u16);
    } else if runs != 0
        && let Some(runs_start) = total.checked_sub(runs * 4)
    {
        space.copy_within(runs_start + 4..total, runs_start);
        space[total - 4..total].copy_from_slice(&entry);
    }
}

// A long plain key can use the same length-prefixed spare storage as a
// key over 512 bytes. Keep the old inline key authoritative until commit.
fn move_key<S: Storage + BodySlots>(
    engine: &mut Engine<S>,
    id: SlotId,
    transfer: &mut BlockTransfer<S::Token>,
) -> Option<()> {
    if !transfer.plain_q_snapshot() {
        return None;
    }
    let mut key = transfer.observe_selection()?;
    let len = usize::from(key.len);
    let header = usize::from(transfer.plain_q_header_len());
    if len == 0 || len + header > key.bytes.len() {
        return None;
    }
    let (size, spare) = engine
        .storage_mut()
        .tx_body_spare_mut(id)?
        .split_first_chunk_mut::<2>()?;
    spare.get_mut(..len)?.copy_from_slice(&key.bytes[..len]);
    size.copy_from_slice(&key.len.to_be_bytes());
    key.bytes.copy_within(len..len + header, 0);
    key.len = 0;
    transfer.retain_observe_selection(Some(key));
    Some(())
}

// Only the suffix of the existing request binding is available. Store the
// deadline, sent repair MID run count, repair token, protected request
// sequence (when applicable), one base/bitmap per remaining set, and accepted
// repair MID runs at the tail. The original stream binding stays live.
fn prepare<K: OwnedToken>(
    transfer: &mut BlockTransfer<K>,
    meta: &SendResponse<'_, K>,
    request: &QBlock2Request<'_>,
) -> Option<Set> {
    transfer.notification_metadata()?;
    #[cfg(feature = "oscore")]
    let original = transfer.oscore_request.map(|(_, r)| r);
    let out = transfer.q2_repair_space()?;
    if out.len() < 9 {
        return None;
    }
    out[8] = 0;
    let mut used = 9;
    let mut append = |bytes: &[u8]| {
        out.get_mut(used..used + bytes.len())?
            .copy_from_slice(bytes);
        used += bytes.len();
        Some(())
    };
    append(&u16::try_from(meta.token.len()).ok()?.to_be_bytes())?;
    append(meta.token.as_bytes())?;
    #[cfg(feature = "oscore")]
    match (original, meta.oscore) {
        (Some(owner), Some(repair)) if owner.kid() == repair.kid() => {
            append(&repair.piv().seq().to_be_bytes())?;
        }
        (None, None) => {}
        _ => return None,
    }
    let mut first = Set::for_num(request.first.num());
    let mut next: Option<Set> = None;
    let mut save = |set: Set| {
        append(&set.base.to_be_bytes())?;
        append(&set.mask.to_be_bytes())
    };
    for value in request.values() {
        if value.num() < first.base + WIDTH {
            first.include(value);
            continue;
        }
        if let Some(set) = next
            && value.num() >= set.base + WIDTH
        {
            save(set)?;
            next = None;
        }
        next.get_or_insert_with(|| Set::for_num(value.num()))
            .include(value);
    }
    save(next?)?;
    // Reserve room for at least one accepted repair MID run so Reset can stop this repair.
    if used + 4 > out.len() {
        return None;
    }
    transfer.set_q2_repair_len(used as u16);
    Some(first)
}

fn pop<K: OwnedToken>(transfer: &mut BlockTransfer<K>) -> Option<(K, oscore::Request, Set)> {
    let bytes = transfer.q2_repair()?;
    let total = bytes.len();
    let runs = usize::from(*bytes.get(8)?);
    let sets_end = total.checked_sub(runs.checked_mul(4)?)?;
    let (token, rest) = binding(&bytes[..sets_end])?;
    let token = K::try_from_bytes(token).ok()?;
    #[cfg(feature = "oscore")]
    let (request, rest) = match transfer.oscore_request {
        Some((_, original)) => {
            let (seq, rest) = rest.split_first_chunk::<8>()?;
            let piv = crate::oscore::PartialIv::from_seq(u64::from_be_bytes(*seq)).ok()?;
            (
                Some(crate::oscore::RequestRef::from_kid(original.kid(), piv).ok()?),
                rest,
            )
        }
        None => (None, rest),
    };
    #[cfg(not(feature = "oscore"))]
    let request = oscore::no_request();
    let start = sets_end - rest.len();
    let (base, rest) = rest.split_first_chunk::<4>()?;
    let (mask, rest) = rest.split_first_chunk::<2>()?;
    let set = Set {
        base: u32::from_be_bytes(*base),
        mask: u16::from_be_bytes(*mask),
    };
    if rest.is_empty() {
        transfer.set_q2_repair_len(0);
    } else {
        transfer
            .q2_repair_space()?
            .copy_within(start + 6..total, start);
        transfer.set_q2_repair_len((total - 6) as u16);
    }
    Some((token, request, set))
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(issue_set_async, bound(crate::app::async_server::ProtocolIo), calls(send_issued => send_issued_async, completion_time => async_server::completion_time_async))]
fn issue_set<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: &SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    id: SlotId,
    transfer: &mut BlockTransfer<S::Token>,
    mut set: Set,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    let mut mid = meta.mid;
    loop {
        let num = set.base + set.mask.trailing_zeros();
        let issued = engine.reissue_q_block2(id, num).map_err(Error::Block)?;
        send_issued(
            engine,
            io,
            meta,
            response,
            Type::NonConfirmable,
            mid,
            issued,
            true,
            None,
            oscore,
        )?;
        if transfer.record_q2_repair(issued.block()) {
            // A later send may suspend. Commit only the accepted bit to
            // the live window, without publishing the uncommitted plan.
            let mut accepted = engine.tx_body_transfer(id).ok_or(Error::CommitAfterSend)?;
            accepted.record_q2_repair(issued.block());
            engine
                .storage_mut()
                .set_tx_body_transfer(id, accepted)
                .map_err(|_| Error::CommitAfterSend)?;
        }
        record_mid(transfer, mid);
        set.mask &= set.mask - 1;
        if set.mask == 0 || !issued.block().more() {
            break;
        }
        mid = ids.next_for(engine, io, now_ms)?;
    }
    if transfer.selecting_q2() && transfer.q2_repair().is_none() {
        // The timer claim restored the preloaded window before sending.
        return Ok(());
    }
    transfer.arm_q2_repair(completion_time(io, now_ms), ids.jitter());
    engine
        .storage_mut()
        .set_tx_body_transfer(id, *transfer)
        .map_err(|_| Error::CommitAfterSend)
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(start_async, bound(crate::app::async_server::ProtocolIo), calls(admission::send_refusal => admission::send_refusal_async, issue_set => issue_set_async, q_response_mid => q_response_mid_async))]
pub(super) fn start<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    meta: SendResponse<'_, S::Token>,
    response: &Response<'_, S::Token>,
    first_ty: Type,
    temporary: bool,
    id: SlotId,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
    closed: &mut Option<DedupClosed>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    let prepared = {
        let mut transfer = engine
            .tx_body_transfer(id)
            .ok_or(Error::Block(BlockTransferError::NoTransfer))?;
        let request = meta.q_request.expect("repeated Q2");
        for value in request.values() {
            transfer
                .reissue_q_outgoing(value.num())
                .map_err(Error::Block)?;
        }
        let first = if transfer.q2_repair().is_some() {
            None
        } else if transfer.notification_metadata().is_some() {
            prepare(&mut transfer, &meta, request).or_else(|| {
                move_key(engine, id, &mut transfer)?;
                prepare(&mut transfer, &meta, request)
            })
        } else {
            // A one-off selection has no persistent App key. Keep only the
            // response options and repair binding until the last selected set.
            let mut header = DeferredSelection {
                bytes: [0; client::RESPONSE_OPTION_BYTES],
                len: 0,
            };
            header
                .retain_header(response, engine.storage_mut(), id)
                .and_then(|len| {
                    let deadline =
                        now_ms.saturating_add(u64::from(Transmission::EXCHANGE_LIFETIME_MS));
                    transfer.begin_q2_selection(len, temporary, deadline, request.exclusion)?;
                    transfer.retain_observe_selection(Some(header.stored()));
                    transfer.remember_notification(
                        response.code(),
                        response.format(),
                        response.max_age_secs(),
                    );
                    #[cfg(feature = "oscore")]
                    {
                        transfer.oscore_request = meta.oscore.map(|r| (meta.token, r));
                    }
                    prepare(&mut transfer, &meta, request)
                })
        };
        first.map(|first| (first, transfer))
    };
    let Some((first, mut transfer)) = prepared else {
        return admission::send_refusal(
            engine,
            io,
            ids,
            now_ms,
            SendResponse {
                // A separate response has already acknowledged the request.
                ty: if first_ty == Type::Confirmable {
                    Type::NonConfirmable
                } else {
                    meta.ty
                },
                block1: None,
                q_block2: None,
                q_request: None,
                ..meta
            },
            oscore,
            closed,
        );
    };
    let mid = q_response_mid(engine, io, ids, now_ms, &meta, first_ty, closed)?;
    let meta = SendResponse { mid, ..meta };
    issue_set(
        engine,
        io,
        ids,
        now_ms,
        &meta,
        response,
        id,
        &mut transfer,
        first,
        oscore,
    )
}

#[allow(clippy::too_many_arguments)]
#[coaptic_io::dual_io(resume_deferred_async, bound(crate::app::async_server::ProtocolIo), calls(issue_deferred_q => issue_deferred_q_async))]
pub(super) fn resume_deferred<
    S,
    T,
    Snap: response::DeferredSnapshotSlot,
    const DEFERRED: usize,
    const REQUESTS: usize,
>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    id: SlotId,
    deferred: &DeferredTable<DEFERRED, S::Token, Snap>,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + PendingCons + DedupSlots,
    T: DatagramIo,
{
    let Some((row, plan, token, q, upload_reply, request)) = ({
        let Some(mut transfer) = engine.tx_body_transfer(id) else {
            return Ok(());
        };
        let Some(row) = deferred.rows.iter().flatten().find(|row| {
            row.can_serve_followup()
                && now_ms < row.deadline_ms
                && row.meta.dest == transfer.endpoint()
                && row.meta.token == transfer.token()
                && row.snapshot.as_ref().is_some_and(|snap| snap.0 == id)
        }) else {
            return Ok(());
        };
        let mut plan = DeferredQPlan::default();
        let (token, q, upload_reply, request) = if transfer.deferred_q2_repair() {
            let (token, szx, upload_reply, used) = transfer
                .take_deferred_q2(&mut plan.selected)
                .ok_or(Error::Block(BlockTransferError::IdentityMismatch))?;
            plan.used = used;
            #[cfg(feature = "oscore")]
            let request = transfer.oscore_request.take().map(|(_, request)| request);
            #[cfg(not(feature = "oscore"))]
            let request = oscore::no_request();
            let q = BlockValue::new(plan.selected[0], false, szx).expect("validated repair");
            (token, q, upload_reply, request)
        } else {
            let q = transfer.deferred_q2_window().expect("deferred stream");
            let length = engine
                .tx_body_payload(id)
                .ok_or(Error::Block(BlockTransferError::NoTransfer))?
                .len();
            plan = plan_deferred_q(core::iter::once(q), length).map_err(Error::Block)?;
            plan.stream = true;
            (row.meta.token, q, true, row.meta.oscore)
        };
        // Claim the repair before I/O. A dropped send leaves the original
        // stream retryable on the same interval, under the row's fixed expiry.
        if transfer.deferred_q2_window().is_some() {
            transfer.arm_deferred_q2(now_ms, ids.jitter());
        }
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
        Some((row, plan, token, q, upload_reply, request))
    }) else {
        return Ok(());
    };
    let retained = &row.snapshot.as_ref().expect("matched snapshot").1;
    let meta = SendResponse {
        ty: Type::NonConfirmable,
        mid: ids.next_for(engine, io, now_ms)?,
        token,
        q_block2: Some(q),
        block1: if upload_reply { row.meta.block1 } else { None },
        oscore: request,
        ..row.meta
    };
    issue_deferred_q(
        engine,
        io,
        ids,
        now_ms,
        meta,
        &retained.response(),
        Type::NonConfirmable,
        id,
        DeferredQIssue::Planned(plan),
        oscore,
        &mut None,
    )
}

#[coaptic_io::dual_io(resume_async, bound(crate::app::async_server::ProtocolIo), calls(issue_set => issue_set_async, issue_q_window => issue_q_window_async, completion_time => async_server::completion_time_async))]
pub(super) fn resume<S, T, const REQUESTS: usize>(
    engine: &mut Engine<S>,
    io: &mut T,
    ids: &mut AppIds,
    now_ms: u64,
    id: SlotId,
    oscore: &mut oscore::Field<REQUESTS, S::Token>,
) -> Result<(), Error<T::Error>>
where
    S: Storage + DatagramSlots + BodySlots + PendingCons + DedupSlots + ObserveSlots,
    T: DatagramIo,
{
    let Some(mut transfer) = engine.tx_body_transfer(id) else {
        return Ok(());
    };
    // Claim the timer before any send can suspend. A failed or dropped send
    // leaves the immutable snapshot available to a fresh repair request.
    let repair = transfer.q2_repair().is_some();
    if repair {
        let mut claimed = transfer;
        claimed.set_q2_repair_len(0);
        claimed.finish_q2_selection();
        claimed.arm_q2_repair(now_ms, ids.jitter());
        engine.storage_mut().set_tx_body_transfer(id, claimed)?;
    } else {
        transfer.open_due_q2_window(now_ms).map_err(Error::Block)?;
        engine.storage_mut().set_tx_body_transfer(id, transfer)?;
    }
    let mut guard = async_server::BodyOwner::outgoing(engine, id);
    if !transfer.temporary_q2() {
        guard.disarm();
    }
    let engine = &mut *guard.engine;
    let missing = Error::Block(BlockTransferError::IdentityMismatch);
    let (token, request, set) = if repair {
        let (token, request, set) = pop(&mut transfer).ok_or(missing)?;
        (token, request, Some(set))
    } else {
        #[cfg(feature = "oscore")]
        let request = transfer.oscore_request.map(|(_, r)| r);
        #[cfg(not(feature = "oscore"))]
        let request = oscore::no_request();
        (transfer.token(), request, None)
    };
    let dest = transfer.endpoint();
    let (code, format, age) = transfer.notification_metadata().expect("retained reply");
    let mut response = Response::new(code)
        .retain_format(format)
        .retain_max_age(age);
    if let Some(tag) = transfer.identity().as_slice() {
        response = response.etag(tag);
    }
    let header_len = usize::from(transfer.plain_q_header_len());
    let mut selection;
    if header_len != 0 {
        selection = transfer.q2_reply_binding().expect("retained reply binding");
        let header = plain_q_header(&mut selection, engine.storage_mut(), id, header_len)
            .ok_or(Error::Response(ResponseError::DeferredMetadataBounds))?;
        response = client::ReplyHeader::apply_options(response, header);
    }
    let meta = SendResponse {
        dest,
        token,
        mid: ids.next_for(engine, io, now_ms)?,
        ty: Type::NonConfirmable,
        no_response: NoResponse::DEFAULT,
        block2: None,
        q_block2: None,
        q_request: None,
        block1: None,
        oscore: request,
        request: Code::GET,
    };
    if let Some(set) = set {
        issue_set(
            engine,
            io,
            ids,
            now_ms,
            &meta,
            &response,
            id,
            &mut transfer,
            set,
            oscore,
        )?;
        if transfer.q2_repair().is_some() {
            guard.disarm();
        }
    } else {
        {
            let progress = NonObserveProgress {
                engine,
                body: id,
                now_ms,
                previous: transfer.q_observe_last_mid(),
            };
            if let Some(sequence) = transfer.q_observe_sequence() {
                response = response.observe(sequence);
            }
            issue_q_window(
                progress.engine,
                io,
                ids,
                now_ms,
                &meta,
                &response,
                Type::NonConfirmable,
                id,
                oscore,
                &mut None,
                None,
            )?;
        }
        if transfer.q_observe_sequence().is_some() {
            record_q_observe_sent(
                guard.engine,
                BlockKey::new(transfer.token(), dest),
                completion_time(io, now_ms),
            );
        }
    }
    Ok(())
}
