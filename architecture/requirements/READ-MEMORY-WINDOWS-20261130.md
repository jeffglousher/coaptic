# Windows read qualification for compact pending metadata

The allocated RX change at `7c18495` was withheld after a repeated Linux
capacity regression. The four-way
comparison below measures the experimental combined build at `9129afa`.
The isolated 64-byte OSCORE comparison also measures the RX-only
executable. The combined build increased the constrained target's
protected engine poll frame. [Storage decisions and target measurements](ALLOCATED-RX-20261130.md)

## How production Coaptic compares with stock C

The same 128-window cohort includes the production-code Rust executable
at `3ee127d`, the original Rust project at `b8f44fa`, stock libcoap and
the combined trial. Each pair below gives the **production Rust / C**
median. Capacity starts the next verified read immediately.
At 800/s, both servers delivered the offered rate in every cell. CPU is
charged process time in µs per complete verified read. Latency is wall
time in µs. Memory is resident working set in MiB.

| Security | Bytes | Load | Reads/s | Server CPU | Client CPU | p50 | p99 | Server memory | Client memory |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| Unprotected | 64 | 800/s | 800 / 800 | 76.90 / 15.87 | 100.10 / 41.50 | 73.40 / 71.10 | 102.30 / 103.25 | 6.10 / 5.38 | 5.01 / 5.01 |
| Unprotected | 64 | Capacity | 39,682 / 33,878 | 25.39 / 24.41 | 25.39 / 29.30 | 23.75 / 27.40 | 47.70 / 51.60 | 6.08 / 5.39 | 5.13 / 5.13 |
| Unprotected | 4,096 | 800/s | 800 / 800 | 196.53 / 150.15 | 234.38 / 223.39 | 212.00 / 220.28 | 278.10 / 306.35 | 6.16 / 5.42 | 5.03 / 5.04 |
| Unprotected | 4,096 | Capacity | 9,933 / 8,117 | 99.24 / 97.13 | 99.24 / 122.47 | 98.85 / 114.75 | 156.45 / 184.85 | 6.15 / 5.42 | 5.03 / 5.03 |
| OSCORE | 64 | 800/s | 800 / 800 | 76.90 / 97.66 | 115.97 / 134.28 | 78.60 / 112.55 | 110.80 / 160.90 | 6.21 / 5.55 | 5.09 / 5.08 |
| OSCORE | 64 | Capacity | 38,108 / 16,354 | 26.04 / 55.99 | 26.37 / 61.20 | 25.15 / 56.35 | 34.75 / 97.35 | 6.19 / 5.55 | 5.21 / 5.21 |
| OSCORE | 4,096 | 800/s | 800 / 800 | 187.99 / 289.31 | 234.38 / 383.30 | 249.65 / 378.32 | 330.70 / 552.85 | 6.27 / 5.57 | 5.11 / 5.11 |
| OSCORE | 4,096 | Capacity | 8,526 / 3,761 | 117.19 / 240.71 | 117.19 / 266.05 | 114.90 / 250.75 | 171.40 / 420.70 | 6.27 / 5.57 | 5.11 / 5.11 |

Coaptic completed more reads at capacity in all four workloads. At 800
small unprotected reads/s, C used much less charged server time at similar
latency. The client's polling and kernel CPU accounting matter in this
regime. Wall stack samples cannot apportion that gap. The Windows C peer
requests about 8 MiB of temporary storage per OSCORE reply. Earlier sizing
of that C allocation substantially reduced the stock peer's measured cost.
[C allocation control](MATCHED-ACK-20261125.md)

Against original Coaptic in these four paired capacity rounds, production
code used **4.9% / 7.8% less server CPU** unprotected (64 B / 4 KiB) and
**4.8% / 6.7% less** with OSCORE. Both 50% targets remain open.

## Workload and source

The release comparison uses Coaptic `9129afa7ea730d9024b721bed2f890807dd06b34` and the pre-memory `3ee127d99b2ab414f3d33ae6753cda2e149a781a`. Both were rebuilt sequentially at the same path with the same Rust server fixture, dependency lock, and release settings. Cargo reported fresh compilation for both the core and server in each arm. The older project baseline is the retained, source-matched Windows `b8f44fa16b3e16f4c9c6cc5f1205d2aee9cb0b57` executable. The C arm uses the frozen libcoap `851533c` peers for the unprotected callback and OSCORE fixture respectively. The receipt binds each exact PE, code section, fixture, and client. The current and previous Rust builds also retain matching PDB identities. [Machine-readable evidence](READ-MEMORY-WINDOWS-20261130.json.gz)

One frozen client verified complete 64-byte or 4 KiB bodies on loopback UDP in unprotected and pairwise OSCORE modes. Servers used separate CON replies and the client sent empty ACKs for each response. A 64-byte read therefore used two datagrams per direction. A 4 KiB read used four 1 KiB response blocks and eight datagrams per direction. Every window started with 32 warmup reads. The four orders balanced arm positions and immediate predecessors in each cell. Paced windows verified 6,400 reads at 800 reads/s. Capacity windows verified 24,000 small or 7,400 blockwise reads, starting each read as soon as the previous one completed. Capacity rates include the verifier and UDP/runtime overhead.

The Rust server uses a current-thread Tokio UDP adapter and one populated route with the allocating backend. It reserves four RX and four TX datagrams at 1,472 bytes, eight duplicate rows, four Observe rows, one RX body slot and two TX body slots. The body slots are 1,024 bytes each for 64-byte reads and 4,096 bytes each for 4 KiB reads. Stock libcoap uses its own allocation and dispatch policies. The measured application and wire behavior is matched across arms.

## Memory scope

Separate Windows x64 startup-allocation measurements for four RX and four TX slots and 1 KiB bodies recorded 23,446 bytes before either change, 23,350 bytes after the allocated RX sidecar change, and 23,318 bytes with the compact TX pending mark. That is 24 bytes per allocated RX slot and 8 bytes per allocated TX slot, 128 bytes in the combined requested-heap ledger. The process working set and private bytes below come from distinct running executables and include runtime and allocator activity. The inline App and borrowed future ledgers have their own scope. [Allocated RX qualification](ALLOCATED-RX-20261130.md)

The inline App measured 13,576 bytes including the 2,096-byte adapter in both recent builds. The separate loop future borrowing App measured 11,712 bytes in both builds. The original reported 16,048 and 19,184 bytes respectively. The 2,049-byte UDP scratch is inside the adapter. The archived original uses its own lock, including AES 0.9.3, while the recent matched pair uses AES 0.9.4. These measurements are a Windows host comparison. [Historical source and build context](EMPTY-ACK-CONTROLS-20261126.md)

## Matched reads

The main cohort verified 1,414,400 reads across 128 windows, 5,478,400 datagrams per direction and all 32 pre/post peer wire checks. No attempted read failed, was cancelled or was left unattempted. The paced driver missed 110 periods across the cohort. Each percentage gives the median of four paired changes. The receipt preserves exact per-window latency, throughput, CPU, process cycles, working set, private bytes and pacing summaries, including all paired values. Absolute CPU and latency values are in microseconds, process cycles and charged CPU are per verified read, and process memory is in MiB.

| Workload | Reads/s | Server CPU/read | Server cycles/read | Client CPU/read | p50 | p99 | Server working set | Server private bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| unprotected-64-800 | -0.00% | +4.43% | -2.36% | +2.87% | -1.36% | -0.05% | +0.67% | +1.85% |
| unprotected-64-cap | +3.96% | -5.27% | -4.22% | -3.92% | -2.77% | -6.87% | +0.80% | +2.20% |
| unprotected-4096-800 | -0.00% | +15.56% | -0.88% | +17.78% | -0.02% | -0.58% | +0.73% | +1.16% |
| unprotected-4096-cap | +0.37% | +1.09% | -0.41% | +1.06% | -1.78% | +10.87% | +0.64% | +1.34% |
| oscore-64-800 | +0.00% | -9.97% | -0.84% | -18.21% | +0.70% | +0.45% | +0.63% | +0.83% |
| oscore-64-cap | -4.80% | +6.25% | +4.58% | +4.97% | +4.93% | +26.91% | +0.69% | +1.01% |
| oscore-4096-800 | +0.00% | +1.86% | +0.39% | +2.45% | -0.04% | +2.51% | +0.62% | +0.65% |
| oscore-4096-cap | -2.61% | +2.69% | +2.03% | +1.79% | +1.18% | +36.93% | +0.56% | +0.17% |

At 800 reads/s, the observed process CPU time quantized in 15.625 ms increments per window, or about 2.44 μs of charged CPU per completed read per increment. The process-cycle counter is separate. Both unprotected charged-CPU estimates rose at 800/s while server cycles and p99 fell slightly. The protected capacity cells moved together in three of four rounds, with lower achieved rate and higher server cycles and p99. The follow-up below isolates the 64-byte cell.

### Original project baseline and libcoap

Percent changes in each rate, charged server CPU and cycle metric are median paired candidate minus peer. The receipt supplies the companion CPU, client, latency, memory and lateness rows for both peers.

| Workload | Reads/s vs original | Server CPU vs original | Server cycles vs original | Reads/s vs libcoap | Server CPU vs libcoap | Server cycles vs libcoap |
|---|---:|---:|---:|---:|---:|---:|
| unprotected-64-800 | -0.00% | +10.16% | -4.17% | -0.00% | +406.67% | +35.59% |
| unprotected-64-cap | +11.15% | -10.01% | -10.03% | +22.27% | -1.32% | -2.93% |
| unprotected-4096-800 | +0.00% | +41.73% | -5.97% | -0.00% | +50.04% | +22.18% |
| unprotected-4096-cap | +7.79% | -7.77% | -7.18% | +23.60% | +3.29% | -4.51% |
| oscore-64-800 | -0.00% | -8.89% | -2.89% | -0.00% | -23.07% | -22.89% |
| oscore-64-cap | +0.04% | +0.00% | -0.58% | +126.11% | -50.60% | -51.97% |
| oscore-4096-800 | +0.00% | +0.47% | -5.65% | +0.00% | -32.55% | -32.55% |
| oscore-4096-cap | +9.81% | -7.63% | -8.72% | +120.58% | -50.88% | -50.56% |

At 800/s, libcoap used fewer server cycles for unprotected reads, and Coaptic used fewer for OSCORE. Coaptic completed more capacity reads against libcoap in all four cells and used more measured process working set. The older Coaptic build and both libcoap peers passed the same wire checks before and after measurement.

## Isolated 64-byte OSCORE follow-up

Eight balanced four-arm rounds held the workload at capacity and verified 768,000 reads, including 24,000 per window. The original pre-memory arm ran twice in each round with the identical PE. RX-only `7c1849521cf080e9050c87ac4f94f36f819f81d2` was built in the same path, and the combined arm reused the main cohort executable. The first two treatment columns compare each candidate against the mean of the two pre-memory runs in the same round. The third pairs the two treatments. The final column gives the median absolute variation between the two pre-memory runs. The table and receipt use percent values per round before taking medians.

| Metric | RX-only vs previous | Combined vs previous | Combined vs RX-only | Identical previous spread |
|---|---:|---:|---:|---:|
| Reads/s | +0.88% | -0.29% | -0.97% | 5.07% |
| Server CPU/read | -1.81% | +0.00% | +2.47% | 4.64% |
| Server cycles/read | -0.66% | -0.02% | +0.83% | 4.63% |
| Client CPU/read | -0.56% | -0.60% | +2.44% | 5.87% |
| p50 | -0.09% | -0.00% | +0.60% | 0.80% |
| p99 | -1.09% | -3.01% | +6.18% | 27.17% |
| Server working set | +0.88% | +0.71% | -0.25% | 0.16% |
| Server private bytes | +0.34% | +1.43% | +1.17% | 0.67% |

The broad 64-byte OSCORE capacity slowdown did not repeat in this isolated cohort. Completed rate and server cycles split their signs four to four for both variants against the identical-control mean. Both treatments raised measured process working set in all eight rounds, with isolated medians of +0.88% for RX-only and +0.71% for combined against 0.16% identical-control spread. This qualifies the startup heap saving separately from a whole-process memory gain. The 4 KiB OSCORE capacity signal has only the broad cohort. The isolated control covers 64-byte OSCORE reads.

## PID-scoped stack sampling

The process-scoped profile verified 38,400 additional 64-byte unprotected reads at 800/s. Four sampled windows had exact PDBs for the server, and each sampled window was bracketed by two observer-off windows. Observer-on p99 rose by 5.88–6.13 ms relative to the bracketing mean. The stack samples are inclusive wall samples and describe where the instrumented server spent time.

- Previous had 24/30 frames containing `control_route` out of 3489/3488 samples.

- Candidate had 26/15 frames containing `control_route` out of 3483/3401 samples.

The identified marks rarely appeared as standalone frames, and inlining limits inference from missing symbols. The measurements establish no retry-mark cycle attribution and do not sample the OSCORE capacity slowdown on this host.

The registered build target was reused and the staging source was restored. The receipt records disk use for retained raw windows, PDBs and private captures, the exact artifacts and the verified summaries. [Windows receipt](READ-MEMORY-WINDOWS-20261130.json.gz)

## RX-only Windows follow-up

The evaluated RX-only `7c1849521cf080e9050c87ac4f94f36f819f81d2` build reuses the exact PE and PDB from the isolated capacity control. The broader process comparison ran that same executable twice per round alongside the archived original and stock libcoap executables. Four orders balanced positions and direct predecessors. All eight security, body and load cells match the earlier fixture, including the fixed client and both ACK roles. [RX-only Windows receipt](READ-MEMORY-WINDOWS-RX-ONLY-20261130.json.gz)

All 128 paired windows verified 1,414,400 reads and 5,478,400 datagrams in each direction. All 24 pre/post wire checks verified complete bodies and both ACK roles. There were 162 missed periods across the paced windows. The receipt gives measured start lateness, CPU time and cycles for server and client, process working set and private bytes, and latency and rate by window.

Each percentage is the median paired change of the mean of the two RX-only runs against the named peer. The null columns are the median absolute difference between identical RX-only runs as a share of their paired mean.

| Workload | Rate vs original | CPU vs original | Cycles vs original | Rate vs C | CPU vs C | Cycles vs C | Cycle null | p99 null |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| unprotected-64-800 | +0.0% | -29.3% | -5.7% | +0.0% | +121.6% | +33.4% | 1.8% | 1.9% |
| unprotected-64-cap | +10.4% | -10.5% | -9.1% | +21.8% | -5.6% | -2.9% | 1.7% | 5.1% |
| unprotected-4096-800 | +0.0% | -8.7% | -6.6% | +0.0% | +1.5% | +23.7% | 2.6% | 4.0% |
| unprotected-4096-cap | +14.2% | -13.4% | -11.8% | +26.3% | -7.3% | -7.4% | 3.6% | 20.9% |
| oscore-64-800 | -0.0% | +1.8% | -3.8% | +0.0% | -35.9% | -21.4% | 0.6% | 1.2% |
| oscore-64-cap | +3.6% | -4.1% | -3.6% | +125.3% | -50.4% | -51.3% | 3.5% | 25.8% |
| oscore-4096-800 | -0.0% | +23.2% | -5.0% | -0.0% | -25.5% | -35.1% | 1.8% | 2.2% |
| oscore-4096-cap | +5.5% | -4.5% | -5.1% | +128.8% | -53.6% | -52.4% | 2.8% | 15.3% |

For paced unprotected reads, these are median charged server time per verified read in microseconds. The user and system columns take separate medians.

| Body | RX-only user / system | Original user / system | libcoap user / system |
|---|---:|---:|---:|
| 64 B | 31.1 / 29.3 | 45.2 / 37.8 | 17.1 / 15.9 |
| 4096 B | 81.8 / 85.4 | 92.8 / 79.3 | 68.4 / 102.5 |

Charged process CPU time is quantized and system time covers the process’s kernel accounting. The fields cannot identify time per socket operation or distinguish event-list work, scheduler overhead and socket-driver execution. Earlier process-local counts found more paced AFD submissions for Rust despite fewer context switches than libcoap. The earlier clocked send spans were close between peers within the instrumented worker scopes. [Earlier Windows attribution](TOKIO-DEADLINE-WAKE-20261126.md) [Readiness rearm trial](WINDOWS-READ-WALK-20261128.md)

The RX-only variant remains withheld based on the separate repeated Linux 4 KiB OSCORE capacity degradation. These Windows measurements preserve the exact evaluated code and its uncertainty. [Allocated RX investigation](ALLOCATED-RX-20261130.md)
