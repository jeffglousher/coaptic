# Independent CoAP validation worklist

The independent validation suite owns the requirements, equivalent peers,
measurements and verdicts. Record the exact Coaptic commit and tree, suite
revision, adapter and peer revisions, enabled features, negotiated parameters
and topology for each run. Keep the complete per-case evidence in the suite.
Coaptic owns product regressions and fixes. A local pass leaves independent
coverage open.

## Correctness gates

| Priority | Scope | Required checks |
|---|---|---|
| 1 | Q-Block2 | For ordinary and observed NON GET, issue a full set, then Continue with a fresh token. Verify the original stream token, bytes, ETag, Size2 and Observe presence. Verify missing-block requests separately with their own tokens. Cover one and two slots, static and borrowed payloads, immediate and deferred handlers, option retention, ambiguity, partial sends, timeout and reuse. |
| 2 | Classic Block1 and Q-Block1 | Distinguish full pools, byte limits, option bounds and missing blocks. Verify 4.13 and Size1 only where applicable. Protect the admitted owner, reclaim rejected assemblies, preserve Request-Tag identity and apply a completed upload once. |
| 3 | Observe and Block2 | Keep the observation live while a separate exchange obtains later blocks. Verify subscription, refresh, supersession, stale notifications, ACK loss, reset, cancellation, re-registration, resource removal, Max-Age, pacing and recovery. Require exact selection and fail closed on ambiguity. |
| 4 | UDP, discovery and option processing | Exercise both roles, discovery filters and validators, unsupported critical options, Location extensions, No-Response, Echo, extended tokens and Message ID wrap. Check delivery, refusals and subsequent reuse under loss, duplication, reordering and concurrency. |
| 5 | Protected directions | Match OSCORE contexts, replay capacity and persistence. Match EDHOC methods, suites, credentials and combined or sequential flows. Verify malformed ACK handling, retries and authenticated recovery. Track every unsupported native peer or missing adapter separately. |
| 6 | Candidate coverage | Compare test names per binary with the executed roster across minimal, alloc, oscore, alloc plus oscore, std and all features. Include ignored smoke tests, fixed storage, no-allocation checks, adapter crates, the supported Rust version and Engine and App Plugtests. Record empty targets separately. |

## Plugtest and deployment prerequisites

The in-memory Engine pair covers CORE, BLOCK, OBS and LINK. Check the
vendored identifiers with `cargo test --test plugtest inventory -- --nocapture`.
The App requires a separate network run with independent client and server
directions. Preserve the declared peer in each cell.

- Observe needs control over NON and CON notifications, restart at the same
  endpoint, mutation, refresh, ACK loss and overlapping blockwise updates.
  Keep OBS_01, OBS_06, OBS_10 and OBS_11 open for peer-specific wire review.
- DTLS needs a transport adapter. Check the DTLS_02 alert expectation,
  the DTLS_03 reverse loss control and raw public keys for DTLS_04–07.
  Host results using a shared backend cover only that backend.
- The 29 6LoWPAN cases require a link-specific setup. Physical persistence,
  interrupted writes, credential recovery, reverse device traffic and routed
  or cloud paths require their own authorized environments.

Retain failures, skips and unknowns. Separate product, peer, adapter and
measurement causes only when packet-level controls support the assignment.
A reproducible disagreement goes to the suite with unchanged inputs.

## Comparison gates

1. Verify page, wait, replay, cancellation and resume timing under changing
   load. Retain jitter, tail latency, late dispatches and missed deadlines.
2. Compare both endpoints' idle and active CPU per verified completion with
   the strongest equivalent peer, including stock libcoap when applicable.
   Repeat in rotated order with identical-binary controls. Resolve CPU
   measurement floors and report uncertainty, ties and losses by profile.
3. Match block size, retained bodies, concurrency, capacity, security, replay
   and topology. Count storage, allocations, stack, futures, runtime and
   socket buffers once. Keep whole-process memory and inline sizes separate.
4. Verify sustained operation through saturation, interruption, cancellation,
   reconnect and reuse. Track failures, recovery, timing and memory drift.

The historical half-original CPU target is retained only for regression
analysis. A full pass establishes qualification. Leadership additionally
requires a measured advantage outside repeat variation.
