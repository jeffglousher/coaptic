# Windows read cost against the original Coaptic project and stock libcoap

Three release server executables served the same fixed Windows client. The original Coaptic project was `b8f44fa`, the current core was `f08ca15` and libcoap was `851533c`. Each round ran the three implementations in a different order. Each of the six permutations covered both body sizes, both security modes, 800/s and capacity. All 1,360,800 timed reads verified the body and ETag. Twelve independent preflight checks verified the separate confirmable request, empty ACK, separate confirmable response and return empty ACK. The 4 KiB read repeated that exchange four times. Every window also checked the exact incoming and outgoing datagram counts.

Both Rust servers used the same fixture source and bounded configuration on a current-thread Tokio runtime with the buffered UDP adapter. Release builds retained symbols. Registry dependencies followed their project source, including aes 0.9.3 in the original and 0.9.4 in the current release. The OSCORE comparison measures the whole stack including that dependency change. The C peer uses libcoap's allocation, replay and session policies. The offered workload and wire messages matched. Instrumentation was off and shared tracing settings stayed intact.

Each cell gives **original Coaptic / current Coaptic / stock libcoap**. CPU is time the OS charged to each process per complete verified read. Latencies are wall-clock microseconds, including time runnable or waiting for UDP. WS is working set, measured separately for each process. Capacity means the client immediately issues its next request. A rate near 800 in a paced row means the server met that offered load.

| Security | Bytes | Load | Reads/s | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Server WS MiB | Client WS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | 39,725 / 42,421 / 35,623 | 25.07 / 23.44 / 22.79 | 25.07 / 23.44 / 27.99 | 24.55 / 22.85 / 27.05 | 32.15 / 29.80 / 46.80 | 6.21 / 6.15 / 5.38 | 5.13 / 5.13 / 5.13 |
| unprotected | 4096 | Capacity | 9,295 / 10,291 / 8,775 | 107.69 / 97.13 / 97.13 | 106.63 / 97.13 / 114.02 | 105.45 / 95.90 / 111.75 | 173.75 / 114.75 / 162.55 | 6.28 / 6.22 / 5.42 | 5.03 / 5.03 / 5.03 |
| oscore | 64 | Capacity | 36,228 / 38,018 / 17,212 | 27.67 / 26.04 / 53.39 | 27.67 / 26.37 / 57.62 | 26.65 / 25.25 / 56.55 | 41.00 / 36.35 / 91.90 | 6.30 / 6.25 / 5.55 | 5.21 / 5.21 / 5.21 |
| oscore | 4096 | Capacity | 8,118 / 8,587 / 4,060 | 122.47 / 116.13 / 221.71 | 123.52 / 116.13 / 244.93 | 120.05 / 114.40 / 242.25 | 166.55 / 161.65 / 326.90 | 6.37 / 6.32 / 5.57 | 5.11 / 5.11 / 5.11 |
| unprotected | 64 | 800 | 800 / 800 / 800 | 65.92 / 46.39 / 43.95 | 75.68 / 63.48 / 68.36 | 64.60 / 63.55 / 61.70 | 104.90 / 102.05 / 103.30 | 6.21 / 6.16 / 5.39 | 4.99 / 4.98 / 4.98 |
| unprotected | 4096 | 800 | 800 / 800 / 800 | 139.16 / 146.48 / 161.13 | 141.60 / 146.48 / 217.29 | 154.32 / 143.48 / 162.25 | 312.85 / 277.95 / 297.25 | 6.29 / 6.23 / 5.42 | 5.01 / 5.00 / 5.01 |
| oscore | 64 | 800 | 800 / 800 / 800 | 75.68 / 68.36 / 65.92 | 97.66 / 85.45 / 92.77 | 70.10 / 67.93 / 99.15 | 112.75 / 111.35 / 159.50 | 6.31 / 6.26 / 5.55 | 5.06 / 5.06 / 5.06 |
| oscore | 4096 | 800 | 800 / 800 / 800 | 195.31 / 173.34 / 283.20 | 202.64 / 205.08 / 329.59 | 170.55 / 164.65 / 305.55 | 342.15 / 339.05 / 556.70 | 6.39 / 6.33 / 5.57 | 5.09 / 5.09 / 5.09 |

## Distance from the original CPU goal

The sign is relative to the original project. Negative server CPU percentages mean fewer CPU microseconds per verified read. The paired difference is computed within each round before taking the median. A percentage from dividing two independent table medians can differ. Both 50% targets remain open.

| Mode | Bytes | Load | Current server CPU change | Pairs using less server CPU | Current throughput change |
| --- | ---: | --- | ---: | ---: | ---: |
| unprotected | 64 | Capacity | -6.5% | 6/6 | +6.9% |
| unprotected | 4096 | Capacity | -9.0% | 6/6 | +8.8% |
| oscore | 64 | Capacity | -5.9% | 6/6 | +6.5% |
| oscore | 4096 | Capacity | -6.0% | 6/6 | +5.4% |
| unprotected | 64 | 800 | -17.9% | 4/6 | -0.0% |
| unprotected | 4096 | 800 | +9.6% | 3/6 | +0.0% |
| oscore | 64 | 800 | -10.1% | 5/6 | -0.0% |
| oscore | 4096 | 800 | -9.9% | 5/6 | -0.0% |

## When C is faster

Each comparison below pairs current Coaptic with libcoap within the same capacity round. Throughput is an end-to-end result for both processes. A server can consume less CPU per read while the fixed client takes longer to finish the exchange. The separate socket profile measured send work independently of waiting for the next datagram. [Worker CPU and clock overhead](PACKET-OWNERSHIP-AND-CPU-20261129.md)

| Mode | Bytes | Coaptic throughput relative to C | Coaptic server CPU relative to C | Coaptic client CPU relative to C | Pairs with higher Coaptic throughput |
| --- | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | +19.9% | +4.3% | -16.3% | 6/6 |
| unprotected | 4096 | +16.5% | +5.4% | -14.8% | 6/6 |
| oscore | 64 | +120.9% | -51.8% | -54.8% | 6/6 |
| oscore | 4096 | +112.9% | -48.3% | -52.8% | 6/6 |

The fixed client missed 13 send periods across the paced windows. All attempted reads completed. Process CPU clocks have finite resolution, especially for short paced runs. Full window values include user and kernel CPU, cycles, working sets, private bytes, source digests, executable hashes and the wire preflights. [Matched Windows receipt](MATCHED-WINDOWS-F08CA15-20261129.json.gz)

## Process-scoped profile of the measured executable

The same current release server and matching PDB were profiled in four 800/s workloads. Each had one profiling-off window, one stack-sampled window and a separate low-frequency thread-state window of 3,200 verified reads. The stack sampler suspended only the server worker to unwind its stack. The state observer queried only this process. Shared host trace settings stayed intact. Stack counts below are inclusive wall samples. A socket frame can contain executing code and time waiting in the kernel. Process CPU clocks and the earlier per-poll worker-cycle measurements supply the separate execution evidence.

| Mode | Bytes | Stack samples | UDP send | UDP receive | Completion wait | Crypto | Worker waiting / state samples | p99 µs (off / stacks / states) | Reads/s (off / stacks / states) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| unprotected | 64 | 3589 | 1561 | 441 | 120 | 0 | 205 / 213 | 103.4 / 8,814.7 / 110.4 | 800 / 800 / 800 |
| unprotected | 4096 | 3541 | 1307 | 468 | 58 | 0 | 200 / 209 | 289.7 / 24,566.7 / 280.1 | 800 / 800 / 800 |
| oscore | 64 | 3632 | 1312 | 432 | 131 | 92 | 209 / 213 | 113.5 / 9,632.9 / 109.3 | 800 / 800 / 800 |
| oscore | 4096 | 3504 | 1243 | 378 | 70 | 153 | 202 / 216 | 327.2 / 25,438.8 / 375.1 | 800 / 800 / 800 |

Waiting accounted for 94–98% of thread-state observations at 800/s. The worker was recorded as running in 4–13 observations per workload and on standby in at most three. The Windows wait reason alone cannot identify the socket or assign time to a specific scheduler wakeup. Crypto appeared in 92 of 3,632 small protected stack samples and 153 of 3,504 blockwise protected samples. The stack observer perturbed timing substantially. All capacity and CPU comparisons above used profiler-off runs. The receipt includes complete symbolized stack counts in leaf-first order and the separately observed states. This process-local profile covered 38,400 additional verified reads.

The downloadable stack distribution was corrected on November 30. The first export counted each distinct address-stack row once before combining rows with the same symbol names. The four raw traces contained 4,483 such rows representing 14,266 observations. The corrected distribution sums the sampler counts and reproduces all four sample totals above. The inclusive table, worker-state data and profiler-off measurements already used their original counts.
