# Refresh upload send deadlines when an upload is due

An async progress pass used to visit every configured Observe, incoming-body and outgoing-body slot just before checking for a paced Q-Block1 upload. A server with no upload due discarded the result at the end of that pass. The refresh now runs when the existing Call search finds a due upload, immediately before its pace state is cleared and its send begins. It uses the same completion clock, deadline floors and table contents. The next receive wait still evaluates its own absolute deadlines.

The test drives the async progress path with a paced upload and an earlier Observe deadline. It verifies no tail refresh or send before the due time, then checks the effective deadline at send entry. The original source executes the refresh before the upload send too. A synchronous transport's refresh is a no-op. [Regression and pacing code](../../src/app/client.rs)

## Cost per async progress pass

A native Linux release fixture ran six permutations of the original, changed and identical original executables. One test called progress on an idle server, the other verified NON GETs using in-memory transport. Separate diagnostic builds counted the actual table visits. The timings cover 56,592,000 passes across 108 windows, including 2,592,000 verified GETs. The timed App was 13,000 bytes in both arms. Instrumenting it for counts brought it to 13,112 bytes. [Native Linux per-run timings, diagnostic counts and binary identities](QBLOCK1-DUE-PROGRESS-LINUX-20261204.json.gz)

Each value below is the median within-round saving in process CPU. The value in parentheses is the median absolute difference between the two launches of the identical executable. A visit count includes each configured row examined during the skipped refresh.

| Observe / RX body / TX body slots | Visits removed per pass | Idle ns saved (repeat spread) | Verified GET ns saved (repeat spread) |
|---|---:|---:|---:|
| 4 / 2 / 2 | 8 | 5.2 (1.1) | 20.8 (13.6) |
| 32 / 32 / 32 | 96 | 31.4 (7.5) | 67.1 (26.7) |
| 96 / 96 / 96 | 288 | 129.0 (19.0) | 170.6 (57.5) |

At 96 slots per table the changed binary used less CPU than either original run in all six orders for both workloads. A GET still performs its separate dispatch-time refresh. No configured capacity, allocator request, or authentication setting changed.

## Complete Windows reads

The Windows release ran the ordinary 64-byte and 4 KiB workloads in both security modes at 800/s and capacity. Six permutations per cell verified 1,303,200 reads across 144 windows with 84 missed pacing periods, zero dropped starts and 4,723,200 datagrams each way. Both empty ACKs were counted. The native verifier, server capacities and runtime were fixed. The receipt includes server and client process CPU, cycles, working set, private bytes, p50, p99 and throughput for every window. [Profiler-off Windows measurements and wire checks](QBLOCK1-DUE-PROGRESS-WINDOWS-20261204.json.gz)

At capacity, median paired server CPU changes were +1.30 and −7.39 µs/read for small and blockwise unprotected reads, and −0.65 and 0.00 µs/read with OSCORE. All four fit within the identical-run spreads. At 800 protected 4 KiB reads/s, server CPU moved −40.69 µs/read while server cycles moved −74 cycles/read against 17,686 cycles of identical-run spread. This study establishes a configuration-dependent progress-pass saving. The ordinary-read results provide no repeatable material capacity CPU gain. Both original 50% server CPU targets remain open.

In the initial 4 KiB OSCORE capacity cohort, the timer build ended 12 KiB higher in server private commit than its paired controls, exceeding an 8 KiB identical-run spread. An additional six-order repeat verified 133,200 reads with 1,065,600 datagrams in each direction. Post-window private commit was about 1 KiB higher against 12 KiB of control variation and exceeded both controls in two of six rounds. Private commit growth from the post-warmup sample was about 6 KiB higher, equal to the control spread. Server CPU moved +1.58 microseconds/read against a 2.11 microsecond spread. The repeat did not reproduce a persistent private-memory increase.
