# Reusing option classification during OSCORE protection

The trial removed repeated searches for Observe, Block2 and Q-Block2. Encoding the outer message already visits each option. The trial returns its findings to the caller, which uses them to select the outer code, set outer Max-Age and retain the correct request binding. The inner plaintext still needs a separate encoding pass. Direct and staged fallback encoding preserve their error order. The behavior for Observe follows [RFC 8613 §4.1.3.5](https://www.rfc-editor.org/rfc/rfc8613.html#section-4.1.3.5).

**Decision.** Withhold the change. It improved the isolated Linux operation. Windows protected capacity throughput moved less than the identical-executable spread at both sizes. On the small unprotected path, the candidate had higher median latency than both controls in five of six rounds in each of two cohorts. That path does not execute the OSCORE encoder. The paired results establish a difference between these binaries. They do not locate its cause.

## Windows end-to-end reads

Each cell shows **previous / candidate**. CPU is charged process time divided by verified reads. Memory is the process working set. Throughput counts verified complete representations. The single client requested one 64-byte reply or four 1 KiB blocks and acknowledged each separate CON. Each security mode and size passed packet and body checks before and after timing. The same Windows client binary, fixture, settings and bounded pool capacities ran against both release builds. Cargo rebuilt the library and fixture in each arm. Each server's debug symbols matched its executable.

Each of the six orders ran the baseline twice and the candidate once. Within a round we compared the candidate with the mean of both baseline launches. The spread is the median absolute difference between those two launches. The previous column is the median of those control means. Medians in the table can differ from the paired median changes quoted in the text.

### At capacity

| Body and security | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs | Server MiB | Client MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B unprotected | 43,112 / 42,003 | 23.11 / 23.76 | 23.11 / 23.76 | 22.62 / 23.25 | 33.48 / 31.05 | 6.114 / 6.115 | 5.134 / 5.137 |
| 64 B OSCORE | 37,860 / 38,870 | 26.37 / 25.72 | 26.53 / 25.72 | 25.30 / 24.60 | 39.88 / 32.70 | 6.217 / 6.211 | 5.215 / 5.211 |
| 4096 B unprotected | 10,244 / 10,093 | 97.13 / 98.18 | 97.13 / 99.24 | 95.78 / 96.80 | 144.10 / 146.70 | 6.180 / 6.170 | 5.031 / 5.031 |
| 4096 B OSCORE | 8,644 / 8,765 | 115.08 / 114.02 | 115.60 / 114.02 | 113.07 / 111.45 | 164.72 / 157.00 | 6.277 / 6.283 | 5.115 / 5.113 |

Each small window verified 24,000 reads and each blockwise window verified 7,400. The 72 windows completed 1,130,400 reads and 3,859,200 datagrams in each direction. For 64 B and 4 KiB OSCORE, the paired capacity changes were +671 and +104 reads/s against control spreads of 1,985 and 152. Small unprotected throughput fell 1,109 reads/s against a spread of 689. Its median latency rose 0.58 µs against a spread of 0.30 µs.

The small unprotected repeat completed another 538,200 reads in 18 windows of 29,900. The candidate's rate was below the control mean in all six rounds. Its median difference was −822 reads/s against a spread of 852. Its p50 increased 0.45 µs against a 0.40 µs spread, and the candidate again exceeded both controls in five rounds.

### At 800 reads/s

| Body and security | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs | Server MiB | Client MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B unprotected | 800 / 800 | 71.61 / 55.34 | 71.61 / 58.59 | 47.39 / 47.12 | 101.12 / 99.20 | 6.123 / 6.123 | 4.976 / 4.982 |
| 64 B OSCORE | 800 / 800 | 61.85 / 32.55 | 74.87 / 48.83 | 52.39 / 50.40 | 103.72 / 105.60 | 6.220 / 6.211 | 5.059 / 5.059 |
| 4096 B unprotected | 800 / 800 | 125.33 / 107.42 | 138.35 / 126.95 | 135.74 / 136.68 | 257.43 / 239.20 | 6.178 / 6.168 | 5.007 / 5.008 |
| 4096 B OSCORE | 800 / 800 | 141.60 / 172.53 | 159.51 / 185.55 | 154.11 / 154.62 | 292.10 / 331.35 | 6.282 / 6.279 | 5.087 / 5.088 |

These 72 windows completed 172,800 reads and 864,000 datagrams in each direction. The client recorded 10 missed pacing periods and 0 dropped operations. Each window had 2,400 verified reads. One Windows process CPU tick corresponds to about 6.51 µs/read at that window length, so the published receipt also includes both processes' cycle counts.

## Execution and waiting

At capacity on 64-byte protected reads, the candidate used a median 17.58 µs/read of kernel CPU and 7.81 µs/read of user CPU. Each value is a median of six charged windows. Reducing application option scans can address only a portion of the user-mode cost.

We observed only the selected server worker and left shared tracing settings untouched. With small protected reads at 800/s, the state observer found the worker waiting in 98 of 100 baseline snapshots and 93 of 101 candidate snapshots. The process CPU values above count charged execution. They exclude the time spent waiting for the next read.

The stack sampler collected 3,456 baseline and 3,506 candidate wall-stack observations. Each total is the sum of every raw row weight, including rows that resolved to the same stack. The nearest Coaptic frame was `send_tx_async` in 1,549 and 2,005 samples and `recv_from_async` in 439 and 460. Windows socket send/receive paths appeared in 1,652 and 2,102. The sampled stacks include waits and nested calls. Sampling itself increased p99 by 8.43 ms and 6.39 ms against the mean of the adjacent observer-off windows. Sampling cannot resolve tens of nanoseconds inside the encoder or establish that these differences represent CPU savings.

## Native Linux isolation and device coverage

An earlier candidate on `f4dc8f9` ran 2,534,400 synthetic protection operations on one native x86-64 core, across all six permutations. The median saving ranged from 18.95 ns for Q-Block2 to 30.31 ns for an ordinary response. Across eight cases the candidate beat both baseline launches in four to five of six orders. The fixture prebuilt the security contexts and request bindings. It checked 34 matching wire, refusal or retention results. [Linux isolated measurements](OSCORE-SEAL-LINUX-20261204.json.gz)

The Windows trial is against `bf09ffd` and exercises the expanded wire and flag regression. All 139 focused OSCORE tests passed. The Waveshare ESP32-S3 had no serial port, matching CoAP reply, ESPHome API or OTA connection, or hostname resolution at 04:11 UTC on December 4. The device has no measurements for this candidate. Both original-baseline 50% server CPU targets remain open. [Windows measurements, candidate diff and weighted process-scoped stacks](OSCORE-SEAL-WINDOWS-20261204.json.gz)
