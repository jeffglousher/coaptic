# Project plan

**Updated:** 2026-12-28 UTC  
**Baseline:** `main` at `f2bc17d6` (tree `fe64f9975cfac4a7b555b42cbf107f7e4c672cc4`)  
**Active batch:** None — cleanly merged and handed back to the CoAP team.

## Bottom line

- **Core correctness and footprint work landed through PR #894** (clean `main`, local + CI green, independent cross-provider reviews passed).
- **Primary objective ([#650](https://github.com/jeffglousher/coaptic/issues/650)):** earn technical leadership in independent CoAP validation — predictable timing under changing load, lower CPU per verified completion than the strongest equivalent peer (including stock libcoap), comparable or smaller memory, and sustained stability.
- **Immediate reliability follow-up:** fix Observe suppression when an Empty Reset of a non-Observe Q-Block2 repair arrives from the original port (reproduced 4/4 on `12d13fef`) before expanding performance campaigns.

## Recently landed (through `f2bc17d6`)

- **[#894](https://github.com/jeffglousher/coaptic/pull/894) (`f2bc17d6`):** Cut `App::progress_async` future footprint by **45–48%** across all four presets (`SmallDevice` `15,992 → 8,392 B`, `Device` `13,824 → 7,360 B`, `Gateway` `14,016 → 7,552 B`, `Service` `14,400 → 7,936 B`) with zero `App` layout change, ARM/RISC-V layout parity, and no Tokio CPU regression.
- **[#893](https://github.com/jeffglousher/coaptic/pull/893) (`bc3bc3f9`):** Added zero-scratch direct UDP receive (`coaptic::storage::UdpSocketIo::direct` on Windows; `coaptic-async-host::Udp::direct` on Windows and Linux via `WSAEMSGSIZE` / `MSG_TRUNC`), zero `unsafe`.
- **[#891](https://github.com/jeffglousher/coaptic/pull/891) (`12d13fef`):** Enforced RFC 7252 / 7959 / 8613 / 9177 response critical-option and OSCORE option bounds (including packet-wide Block/Q-Block mix rejection and repeated outer OSCORE rejection before decrypt/replay mutation).
- **[#892](https://github.com/jeffglousher/coaptic/pull/892) (`d401b1bb`):** Enforced `/.well-known/core` discovery `Accept`/`ETag` validators and Table 4 critical option checks (CON `4.02` / NON Reset).
- **[#890](https://github.com/jeffglousher/coaptic/pull/890) (`8a47baca`):** Expired partial Q-Block2 replies cleanly without interrupting active Observe registrations.
- **Independent validation receipts recorded:** mixed NON Q-Block1 repair & queue-capacity follow-ups on `948c24b9` passed; deferred tagged NON POST repair & interruption controls on `7dfc363f` passed (unprotected loopback scope).

## Recommended next batches (Reliability → Performance → Ease of use)

1. **Reliability — Observe non-Observe repair Reset isolation (next recommended batch):**
   - **Finding:** Independent loopback testing reproduced 4/4 on `12d13fef` that an Empty Reset of a non-Observe Q-Block2 repair response from the original port suppresses the next Observe notification (while another port, unrelated MID, and no-Reset controls deliver normally).
   - **Done when:** Resetting a non-Observe repair response stops only that repair without cancelling or suppressing the live Observe registration/next notification, verified on sync/async unprotected and OSCORE tests and confirmed by the independent suite.
   - **Remaining correctness gates:** continue [architecture/requirements/INDEPENDENT-VALIDATION.md](architecture/requirements/INDEPENDENT-VALIDATION.md) — protected/OSCORE multi-set Q-Block1/Q-Block2 recovery, partial-expiry/renewal/reuse, and unmodified EDHOC peer interop (stock aiocoap message 1/2 `Content-Format` 65 gap).

2. **Performance & memory ([#650](https://github.com/jeffglousher/coaptic/issues/650)) — Windows host comparison & streaming-page profile:**
   - **Diagnostic baseline:** Local Windows cycle isolation shows Coaptic's protocol core is **1.6–2.6%** of unprotected server CPU (`~2.0k` cyc/piggybacked read, `~3.5k` cyc/separate read). `coaptic-tokio` pays `2×` Windows AFD polls per receive (upstream Mio `IoSourceState::do_io` reregistering `READABLE | WRITABLE` on `WouldBlock`); `coaptic-async-host` halves `other_io` to `2.00`/read (`−8–11%` cycles vs Tokio); synchronous `App::poll` + OS wait (`select`/safe `SO_RCVTIMEO`, matching stock libcoap's sync model) cuts server cycles **31–46%** vs Tokio and lowers private memory to `~812 KiB`.
   - **Next steps:**
     - Run independent peer validation on `f2bc17d6` across changing load (64 B & 16 KiB Block2 streaming pages, 1/3 clients + overflow, 10 s expiry, delayed wait/wake, cancellation, cursor resume, separate OSCORE contexts) and stock libcoap comparisons.
     - Promote a reusable safe synchronous host readiness-wait helper (pattern in [examples/support/udp_wait.rs](examples/support/udp_wait.rs) paired with `UdpSocketIo::direct`) so sync Coaptic servers have a first-class host adapter alongside `coaptic-tokio` and `coaptic-async-host`.
   - **Done when:** rotated, identical-binary-controlled independent suite runs verify timing/jitter, CPU, memory and sustained stability against stock libcoap without cross-workload regressions.

3. **Ease of use — Streaming client OSCORE endpoint resume:**
   - Clarify/document association peer-endpoint rebinding or fresh-association cursor resume when an OSCORE client resumes a stream from a new UDP endpoint.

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
