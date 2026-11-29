# Native socket wakes, process placement and duplicate expiry

A small, paced, unprotected read is the native workload where libcoap most consistently spends less server CPU. We tested how much of that difference followed the CPUs on which the two processes ran, and whether bounding a repeated duplicate-expiry scan improved either host. All comparisons use actual verified reads. Throughput counts completed representations, including every Block2 follow-up. Shared host tracing, affinity and power settings were left intact.

## What moved with process placement

Both servers sent a separate confirmable response to a confirmable GET. Each block included the empty request ACK and the final response ACK. The same native Coaptic client verified 64-byte reads, one in flight at 800/s, with 32 warmups, six alternating server pairs per cell and 3,200 verified reads per window. Within each round the order of the placement/security cases was shuffled. Each platform completed 153,600 verified reads. In the fixed cells only the two test processes received affinity settings. They used different physical cores, Linux logical CPUs 4 and 6, Windows 12 and 14. Unrestricted cells used the OS defaults. The table shows medians across windows. Every cell achieved 800 reads/s.

| Host | Placement | Security | Server | Server CPU µs/read | Client CPU µs/read | p50 / p99 µs | Server / client RSS MiB |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| Linux | OS default | unprotected | libcoap | 43.75 | 57.81 | 47.0 / 138.2 | 2.64 / 2.82 |
| Linux | OS default | unprotected | Coaptic | 65.62 | 87.50 | 66.8 / 185.2 | 5.59 / 2.83 |
| Linux | Fixed | unprotected | libcoap | 40.62 | 50.00 | 42.9 / 88.2 | 2.60 / 2.83 |
| Linux | Fixed | unprotected | Coaptic | 42.19 | 53.12 | 43.2 / 130.4 | 5.54 / 2.79 |
| Linux | OS default | oscore | libcoap | 54.69 | 71.88 | 51.1 / 170.4 | 2.79 / 2.86 |
| Linux | OS default | oscore | Coaptic | 59.38 | 76.56 | 56.1 / 181.5 | 5.68 / 2.86 |
| Linux | Fixed | oscore | libcoap | 43.75 | 56.25 | 47.2 / 98.7 | 2.71 / 2.89 |
| Linux | Fixed | oscore | Coaptic | 40.62 | 56.25 | 47.5 / 98.8 | 5.66 / 2.83 |
| Windows | OS default | unprotected | libcoap | 48.83 | 65.92 | 60.0 / 106.6 | 5.40 / 5.00 |
| Windows | OS default | unprotected | Coaptic | 56.15 | 68.36 | 61.1 / 123.4 | 6.13 / 5.00 |
| Windows | Fixed | unprotected | libcoap | 24.41 | 43.95 | 42.0 / 70.0 | 5.36 / 4.97 |
| Windows | Fixed | unprotected | Coaptic | 41.50 | 43.95 | 43.2 / 75.2 | 6.09 / 4.97 |
| Windows | OS default | oscore | libcoap | 102.54 | 119.63 | 99.5 / 160.9 | 5.56 / 5.07 |
| Windows | OS default | oscore | Coaptic | 51.27 | 63.48 | 66.6 / 116.2 | 6.24 / 5.08 |
| Windows | Fixed | oscore | libcoap | 80.57 | 97.66 | 80.1 / 122.7 | 5.52 / 5.05 |
| Windows | Fixed | oscore | Coaptic | 53.71 | 48.83 | 47.2 / 81.1 | 6.20 / 5.05 |

On Linux the small unprotected server CPU gap fell from 21.9 to 1.6 µs/read under fixed placement. Coaptic still had the higher p99. The server thread's median scheduled CPU and runnable queue delay per read were 68.0 and 0.11 µs for unrestricted Coaptic, 44.9 and 0.05 for unrestricted libcoap, 42.9 and 0.91 for fixed Coaptic, and 41.1 and 1.08 for fixed libcoap. Time waiting in the runnable queue is separate from scheduled CPU. The experiment cannot assign the change to a particular cache, frequency or wake mechanism. On Windows the unprotected CPU gap persisted under fixed placement. Windows Coaptic used less server CPU than C in both OSCORE placements. These are workload-specific results, with allocated pools on the Rust side and the peer's native allocator on the C side. RSS includes the runtime and mapped code.

## What the process traces show

We suspended only the selected Windows benchmark server thread, sampled its stack with symbols, and separately sampled the scheduler state of that same thread in another run. All three arms (portable Coaptic, experimental Coaptic, libcoap) used profiler-off, stack and state runs. Each verified 3,200 reads at 800/s. Sample counts include waits. Call paths can overlap, and shorter stacks may omit callers. Libcoap has limited internal symbol coverage.

* Small unprotected Coaptic had 3,532 stack samples. Socket sends appeared in 1,135, receives in 411, completion waits in 688 and option reads/writes in five. The independent scheduler capture saw 205 waits and ten running states.
* Protected 4 KiB Coaptic had 3,385 samples. Socket sends appeared in 1,449, receives in 350, and AES/CCM in 200. The state capture saw 186 waits, 24 running and three standby states.
* Protected 4 KiB libcoap had 4,022 samples. The top instruction was in NtFreeVirtualMemory in 571 and NtAllocateVirtualMemory in 147. This locates an allocation cost in this fixture. More detailed C-side symbols would be needed to attribute all of it to individual allocation sites.

Windows sampling perturbed the workload substantially. Plain Coaptic server CPU was 92.77 µs/read with the profiler off, 34.18 with stack sampling and 83.01 with state sampling. The same protected 4 KiB sequence was 180.66, 151.37 and 214.84. For C it was 43.95, 43.95 and 53.71 unprotected, and 253.91, 346.68 and 253.91 protected. Each value comes from one window. Use repeated profiler-off pairs for performance claims. [Folded stacks, per-mode CPU and thread states](NATIVE-WAKE-STACKS-20261129.json.gz).

On Linux a process-local wrapper observed 3.60–3.68 receive attempts per small read on the original portable Coaptic server, including 1.60–1.68 readiness misses. C received twice. Coaptic's epoll waits took roughly 1,190 µs of wall time per read but only 16–17 µs of scheduled worker CPU. Readiness misses help rearm edge-triggered I/O. The wrappers raised median Coaptic server CPU from 62.5 to 77.1 µs/read and C from 41.7 to 54.2. [Linux measurement boundaries and receipts](REPLY-OWNERSHIP-20261129.md).

## Rejected duplicate-expiry shortcut

The experimental change used the existing conservative duplicate expiry decision to omit a scan when an earlier wake already limited the result. The original timer-search change, runtime, memory limits and adapter stayed fixed in both arms. The first four unpinned Linux pairs suggested median paired 4 KiB capacity improvements of 17.5% unprotected and 18.7% under OSCORE. On Windows small unprotected capacity throughput fell 2.9%, server CPU rose 5.6% and p99 rose 30.3%.

The second Linux run put the candidate and two copies of the identical original executable in all six orders, with fixed CPU placement. Candidate 4 KiB throughput differences were then −0.2% unprotected and −0.5% under OSCORE. At 800 small unprotected reads/s all three server CPU medians were 40.625 µs. Candidate p99 rose 21% in paired comparisons while the second copy of the original shifted by −8.7%. Order and host placement can generate a much larger signal than this proposed change. The patch was discarded.

## Latest core against the original project on Windows

Both libraries were rebuilt with the same Rust compiler, release codegen, Tokio/Mio versions, native socket adapter and exact historical server fixture source. We drove both with the same client executable, service capacity, process CPU gate and separate CON exchange. The early local adapter in this fixture keeps the original project runnable on its own public API. The shipped adapter is measured in the other comparisons. Each round shuffled all eight workload cells and reversed server order on alternating rounds. Six pairs used 3,200 verified reads per paced window, 16,000 per small capacity window and 7,040 per blockwise capacity window. Both executables passed the wire preflight. The source hashes, dependency differences and window-level metrics are in the receipts.

| Security | Body | Offered load | Original → latest server CPU µs/read | Original → latest client CPU µs/read | Original → latest reads/s | Paired server CPU change |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| unprotected | 64 | 800/s | 80.57 → 75.68 | 78.12 → 75.68 | 800 → 800 | -16.7% |
| unprotected | 64 | capacity | 25.39 → 23.44 | 25.39 → 23.44 | 39,094 → 43,534 | -9.4% |
| unprotected | 4096 | 800/s | 144.04 → 131.84 | 151.37 → 146.48 | 800 → 800 | -8.0% |
| unprotected | 4096 | capacity | 104.31 → 97.66 | 105.42 → 97.66 | 9,547 → 10,272 | -7.4% |
| oscore | 64 | 800/s | 75.68 → 70.80 | 87.89 → 70.80 | 800 → 800 | +2.9% |
| oscore | 64 | capacity | 27.34 → 25.39 | 27.34 → 24.90 | 36,935 → 39,831 | -8.9% |
| oscore | 4096 | 800/s | 180.66 → 197.75 | 195.31 → 205.08 | 800 → 800 | +18.1% |
| oscore | 4096 | capacity | 120.96 → 113.19 | 122.07 → 113.19 | 8,241 → 8,833 | -5.6% |

At capacity the latest core used less server CPU in all 24 pairs and finished the same number of verified reads in less time in all 24. The percent column takes the median of the six within-pair changes. The time columns take the median of each arm separately. These statistics can differ in size and even direction. Across the 48 original/latest pairs, the latest used fewer server cycles every time. The OSCORE paced CPU-time differences were mixed and are examined below. Both original 50% server CPU targets remain open. Each receipt also includes p50 and p99, Windows process cycles, and separate working set and private bytes.

## Longer paced OSCORE control on Windows

Six rounds rotated the original core and two runs of the identical latest executable through every order. Each window verified 6,400 reads at 800/s. The same client, fixture, service capacity and host defaults were used. All 230,400 reads completed. Percentages below are medians of within-round changes. Counts show how often the first latest arm used less CPU than the original across the six pairs.

| Body | Original / latest / identical repeat server CPU µs/read | Latest vs original CPU | Identical repeat vs latest CPU | Latest vs original cycles | Latest vs original p99 | CPU lower |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 69.58 / 56.15 / 58.59 | -13.9% | -4.8% | -4.4% | -4.5% | 3/6 |
| 4096 | 224.61 / 214.84 / 191.65 | -6.8% | -4.8% | -5.1% | -0.1% | 3/6 |

The longer trial reversed the sign of both paced CPU-time medians from the shorter trial. Latest beat original in three of six pairs at each size. Even identical executable arms moved by 4.8% in paired CPU time. Cycles fell in both trials. The paced OSCORE data establish neither a repeatable CPU-time regression nor a 50% saving.

[All profiler-off measurement windows and process counters](NATIVE-WAKE-COST-20261129.json.gz). The retained production improvements and their independent qualifications are [reply storage](REPLY-OWNERSHIP-20261129.md), [Call timers](CALL-TIMERS-20261129.md) and [opt-in direct receive](DIRECT-TOKIO-20261129.md).
