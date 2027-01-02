# Project plan

**Updated:** 2027-01-02 UTC  
**Baseline:** `main` at `5b7e176a` (tree `b962a60e213801d931e91e6f6c9d77108f380f92`)  
**Active batch:** None — cleanly merged through PR #906.

## Bottom line

- **Reliability, sync host adapter, and managed admission diagnostics landed through PR #906** (`7f5206b5`, `32ef2920`, `5b7e176a`), with local all-feature / no-default-feature / `alloc,oscore` / `coaptic-sync-host` checks green and zero `App`/`BlockTransfer`/`progress_async` footprint regression.
- **Primary objective ([#650](https://github.com/jeffglousher/coaptic/issues/650)):** earn technical leadership in independent CoAP validation — predictable timing under changing load, lower CPU per verified completion than the strongest equivalent peer (including stock libcoap), comparable or smaller memory, and sustained stability.
- **Next unblocked step:** run independent `coaptic-validation` checks on `5b7e176a` — confirm the #897 Observe non-Observe Q-Block2 repair Reset fix, then run rotated, identical-binary-controlled streaming-page and stock libcoap comparisons (including `coaptic-sync-host` alongside `coaptic-tokio` and `coaptic-async-host`).

## Recently landed (through `5b7e176a`)

- **[#906](https://github.com/jeffglousher/coaptic/pull/906) (`5b7e176a`):** Added read-only local admission diagnostics (`CoapRecovery::admission_status`, `ManagedConnection::admission_status`, `RecoveryAdmission`, `ManagedAdmission`, `ManagedAdmissionBlocker`, `ManagedConnection::MAX_CACHES = 4`) distinguishing pending Confirmable work from full completion caches, active candidates, MID reservations, and policy blocks without changing duplicate retention or wire behavior ([#898](https://github.com/jeffglousher/coaptic/issues/898), [#899](https://github.com/jeffglousher/coaptic/issues/899)). Verified shared `0/6/70/248 s` timing trace across `CACHES = 2` vs `3` and host x86-64 RAM delta (`2,112 B`/slot).
- **[#905](https://github.com/jeffglousher/coaptic/pull/905) (`32ef2920`):** Added first-class safe synchronous host adapter [tools/coaptic-sync-host](tools/coaptic-sync-host/README.md) (`#![forbid(unsafe_code)]`, zero background threads, `Clock`, `Udp::new` / `Udp::direct` on Windows & Linux, `wait_readable` / `Udp::wait_until`, `app_loopback` example, and real localhost UDP tests covering Block2, Q-Block1/Q-Block2, OSCORE + replay checkpoints, oversize recovery, and Observe repair Reset isolation).
- **[#904](https://github.com/jeffglousher/coaptic/pull/904) (`7f5206b5`):** Fixed Observe cancellation/suppression after Empty Reset of a separate non-Observe Q-Block2 repair response ([#897](https://github.com/jeffglousher/coaptic/issues/897)). Kept `QControl::Notification` strictly for accepted Observe MIDs, tracked multi-set NON repair MID runs inside `q2_repair` with zero `BlockTransfer`/`App`/`progress_async` growth so Reset stops only the pending repair, and isolated CON recovery Resets while preserving Reset cancellation for actual notifications (sync/async, unprotected/OSCORE).
- **[#894](https://github.com/jeffglousher/coaptic/pull/894) (`f2bc17d6`):** Cut `App::progress_async` future footprint by **45–48%** across all four presets (`SmallDevice` `15,992 → 8,392 B`, `Device` `13,824 → 7,360 B`, `Gateway` `14,016 → 7,552 B`, `Service` `14,400 → 7,936 B`) with zero `App` layout change, ARM/RISC-V layout parity, and no Tokio CPU regression.
- **[#893](https://github.com/jeffglousher/coaptic/pull/893) (`bc3bc3f9`):** Added zero-scratch direct UDP receive (`coaptic::storage::UdpSocketIo::direct` on Windows; `coaptic-async-host::Udp::direct` on Windows and Linux via `WSAEMSGSIZE` / `MSG_TRUNC`), zero `unsafe`.
- **[#891](https://github.com/jeffglousher/coaptic/pull/891) (`12d13fef`) / [#892](https://github.com/jeffglousher/coaptic/pull/892) (`d401b1bb`) / [#890](https://github.com/jeffglousher/coaptic/pull/890) (`8a47baca`):** Enforced response critical-option and OSCORE bounds, `/.well-known/core` discovery validators/Table 4 checks, and partial Q-Block2 reply expiry without interrupting Observe.

## Recommended next batches (Reliability → Performance → Ease of use)

1. **Reliability & independent validation — Recheck #897 and continue correctness gates (next recommended batch):**
   - **Action:** Run the independent `coaptic-validation` loopback suite against `5b7e176a` to confirm [#897](https://github.com/jeffglousher/coaptic/issues/897) (Empty Reset of a non-Observe Q-Block2 repair stops only that repair and preserves Observe delivery) and close #897 on pass.
   - **Remaining correctness gates:** continue [architecture/requirements/INDEPENDENT-VALIDATION.md](architecture/requirements/INDEPENDENT-VALIDATION.md) — protected/OSCORE multi-set Q-Block1/Q-Block2 recovery, partial-expiry/renewal/reuse, and unmodified EDHOC peer interop (stock aiocoap message 1/2 `Content-Format` 65 gap).

2. **Performance & memory ([#650](https://github.com/jeffglousher/coaptic/issues/650)) — Windows/Linux host comparison & streaming-page profile:**
   - **Diagnostic baseline:** Local Windows cycle isolation shows Coaptic's protocol core is **1.6–2.6%** of unprotected server CPU (`~2.0k` cyc/piggybacked read, `~3.5k` cyc/separate read). `coaptic-tokio` pays `2×` Windows AFD polls per receive; `coaptic-async-host` halves `other_io` to `2.00`/read (`−8–11%` cycles vs Tokio); synchronous `App::poll` + OS wait (`coaptic-sync-host`) cuts server cycles **31–46%** vs Tokio and lowers private memory to `~812 KiB`.
   - **Next steps:** Run rotated, identical-binary-controlled independent peer validation on `5b7e176a` across changing load (64 B & 16 KiB Block2 streaming pages, 1/3 clients + overflow, 10 s expiry, delayed wait/wake, cancellation, cursor resume, separate OSCORE contexts) comparing `coaptic-sync-host`, `coaptic-async-host`, `coaptic-tokio`, and stock libcoap.
   - **Done when:** rotated, identical-binary-controlled independent suite runs verify timing/jitter, CPU, memory and sustained stability against stock libcoap without cross-workload regressions.

3. **Ease of use & API ergonomics ([#896](https://github.com/jeffglousher/coaptic/issues/896), [#899](https://github.com/jeffglousher/coaptic/issues/899)):**
   - Document association peer-endpoint rebinding or fresh-association cursor resume when an OSCORE client resumes a stream from a new UDP endpoint.
   - Add constrained-target (ESP32-S3/ARM) marginal RAM measurement and runnable small-initiator / higher-churn-responder examples for `ManagedConnection<..., CACHES>` ([#899](https://github.com/jeffglousher/coaptic/issues/899)), and address bounded OSCORE Observe/Q-Block2 API discoverability feedback ([#896](https://github.com/jeffglousher/coaptic/issues/896)).

## Blocked and deferred work

- **[#130](https://github.com/jeffglousher/coaptic/issues/130) / [#333](https://github.com/jeffglousher/coaptic/issues/333):** Physical Waveshare ESP32-S3 qualification and cold-power/interrupted-write recovery require reachable board hardware and physical power control.
- **[#365](https://github.com/jeffglousher/coaptic/issues/365):** Installed three-credential backup-owner recovery requires operator credential touch.
- **[#341](https://github.com/jeffglousher/coaptic/issues/341):** Reverse MCU-to-host LAN cells require scoped inbound UDP access.
- **[#647](https://github.com/jeffglousher/coaptic/issues/647):** Volatile plaintext/zeroization hardening is future research, not a remote defect.
- **[#132](https://github.com/jeffglousher/coaptic/issues/132):** Tags, crates.io publication and public outreach require separate authorization.

## Reference and history

- [Correctness & comparison gates](architecture/requirements/INDEPENDENT-VALIDATION.md)
- [Protocol scope](architecture/IETF-RFC-PLAN.md) · [Runtime policy](architecture/ASYNC-RUNTIMES.md) · [Qualification checklist](architecture/requirements/VALIDATION-PLAN.md)
- [Windows Tokio separate-response baseline](architecture/requirements/TOKIO-DEADLINE-WAKE-20261126.md)
- Archived history (do not rerun rejected experiments unchanged): [through 2026-12-27](architecture/requirements/PROJECT-HISTORY-20261227.md) · [through 2026-11-17](architecture/requirements/PROJECT-HISTORY-20261117.md) · [failed timer/layout trials](architecture/requirements/ESP-TIMER-LIFETIMES-20261117.md)
