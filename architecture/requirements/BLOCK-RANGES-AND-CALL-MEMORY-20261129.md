# Separate Block2 reads and retained Call memory

Coaptic now returns the requested byte range on a separate response even when the whole representation fits in one datagram. A 28-byte response requested in 16-byte blocks previously returned all 28 bytes at once. The first request now returns 16 bytes with M=1, the next returns the remaining 12 with M=0, and a request past the end receives 4.00. The baseline failed the new wire test. Timing comparisons below use workloads both builds completed correctly.

Requests with a canonical identity already retained every Uri-Query in wire order. They now borrow those bytes when building follow-ups. Ordinary Calls keep their existing path and query capacities. The change removes one persistent backing per configured Call. It also avoids fetching and copying a duplicate-history row for an incomplete classic block. Final replies with recorded replay release their body slot once.

## Reading the measurements

One operation is one complete verified response including status, metadata and every body byte. Each 64-byte read used a confirmable request, an empty request ACK, a separate confirmable response and its empty ACK. A 4,096-byte read used four such exchanges. Each native wire preflight checked both ACKs and their MIDs. Measured clients counted sends and receives in both security modes. Protected runs established OSCORE before timing.

The predecessor was `2a97cae`. The corrected implementation used for the broad comparisons was `4ebed6e`. A subsequent correction in `4dce17f` removes an invalid Block1 option from a UDP BERT refusal. Four profiler-off rounds rotated the executable pairs in every cell. CPU is OS-charged process time in microseconds per verified read, client and server separately. p50 and p99 are elapsed latency in microseconds. Tables show medians of per-window values. The 800/s runs measure the cost of meeting a specified load. Capacity runs offer the next request immediately.

## Windows against libcoap

Each cell gives **current Coaptic server / libcoap server**, with the same predecessor client executable. Both used loopback. Coaptic ran the current-thread Tokio server with its portable buffered UDP adapter. The C peer was libcoap `851533c`, using the separate-response handler for unprotected reads and the stock OSCORE fixture for protected reads. The fixtures sent the same wire exchange. Coaptic used fixed capacities and duplicate replay. The C peer allocated PDUs dynamically.

**Capacity**

| Security | Bytes | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 | 41,339 / 35,108 | 23.4 / 22.8 | 23.4 / 28.7 | 23.1 / 27.2 | 42.8 / 51.5 |
| Unprotected | 4096 | 10,123 / 8,680 | 99.0 / 100.3 | 99.0 / 114.6 | 97.1 / 111.8 | 126.5 / 175.0 |
| OSCORE | 64 | 37,319 / 17,696 | 27.3 / 51.4 | 27.3 / 57.3 | 25.2 / 54.7 | 40.4 / 92.7 |
| OSCORE | 4096 | 8,493 / 3,983 | 115.9 / 227.9 | 117.2 / 251.3 | 114.4 / 243.6 | 175.2 / 355.9 |

**Paced at 800/s**

| Security | Bytes | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 | 800 / 800 | 46.9 / 43.0 | 46.9 / 54.7 | 57.8 / 61.6 | 97.5 / 100.3 |
| Unprotected | 4096 | 800 / 800 | 125.0 / 128.9 | 136.7 / 191.4 | 141.1 / 152.7 | 242.1 / 257.5 |
| OSCORE | 64 | 800 / 800 | 66.4 / 85.9 | 85.9 / 136.7 | 62.7 / 94.7 | 104.5 / 151.7 |
| OSCORE | 4096 | 800 / 800 | 140.6 / 257.8 | 160.2 / 293.0 | 162.8 / 302.8 | 280.8 / 438.6 |

Both servers sustained the offered rate. Coaptic served more reads per second in each capacity workload. The C server used less CPU on the small unprotected read. Coaptic's larger protected throughput advantage includes the C fixture's upstream OSCORE scratch allocation. A previous library-only experiment isolated that cost. [C allocation control](MATCHED-ACK-20261125.md)

### Windows controls against the predecessor

The broad Windows rotation verified 704,000 reads. It suggested a worse p99 for small reads and a higher paced CPU cost for protected 4 KiB reads. Four focused repeats used six permutations of the corrected stack and two identical predecessor runs, for another 1,076,400 reads. Small unprotected p99 moved by −2.22 µs, with a 2.65 µs median difference between identical runs. Protected small-read p99 moved by −3.55 µs against a 14.30 µs identical-run difference. Paced protected blockwise server CPU moved by −13.02 µs/read against a 26.04 µs difference between identical runs. The apparent penalties did not repeat. At this resolution, the Windows data supports the memory saving and leaves small CPU and latency changes uncertain.

A second fixed-server cohort verified eight ordered queries totaling 256 bytes on every request, including multiple empty, repeated and extended-length values, plus an elective custom option. The clients completed 352,000 timed reads with both ACKs per block in both modes. Small capacity throughput split two pairs each way in both security modes. Unprotected 4 KiB capacity was lower for the compact client in four of four pairs (9,720 to 9,604 reads/s). This 1.2% difference warrants a follow-up on the work of rebuilding options for each block. A memory reduction alone establishes no throughput gain on query-bearing traffic.

## Native Linux against the predecessor

Each cell gives **both predecessor peers / both corrected peers**. The two processes ran on distinct physical cores on the Home Assistant x86-64 host. These fixtures use the direct Linux UDP adapter. The matched Windows experiment used the portable adapter. The receipt also includes both mixed executable pairings, thread-scheduled time and process RSS for every Linux window.

**Capacity**

| Security | Bytes | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 | 51,837 / 51,541 | 15.8 / 16.3 | 18.8 / 18.8 | 18.9 / 18.9 | 27.6 / 28.2 |
| Unprotected | 4096 | 13,647 / 13,908 | 63.5 / 62.5 | 71.9 / 70.8 | 71.3 / 70.2 | 97.3 / 91.9 |
| OSCORE | 64 | 40,929 / 41,838 | 21.3 / 17.9 | 25.0 / 24.2 | 24.6 / 23.2 | 39.6 / 38.5 |
| OSCORE | 4096 | 11,197 / 10,397 | 76.0 / 83.3 | 88.5 / 95.8 | 86.6 / 98.5 | 118.5 / 149.6 |

**Paced at 800/s**

| Security | Bytes | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 | 800 / 800 | 39.1 / 40.6 | 57.8 / 56.3 | 46.3 / 44.6 | 126.1 / 121.0 |
| Unprotected | 4096 | 800 / 800 | 128.1 / 128.1 | 156.3 / 156.3 | 145.6 / 146.2 | 220.6 / 222.7 |
| OSCORE | 64 | 800 / 800 | 40.6 / 40.6 | 56.3 / 56.3 | 48.6 / 48.0 | 96.8 / 102.6 |
| OSCORE | 4096 | 800 / 800 | 146.9 / 143.8 | 181.3 / 181.3 | 172.3 / 171.3 | 263.0 / 257.6 |

The first arm in each protected 4 KiB capacity round was unusually slow, whichever executable pair ran first. We repeated each 4 KiB cell with all six orders of two identical predecessor runs and one corrected run. Each window verified 7,400 reads. Against the average of the two adjacent-cohort controls, corrected throughput was higher in all six orders for each mode. Median paired differences were +489 reads/s unprotected and +303 reads/s with OSCORE. Server and client CPU fell by 1.69 and 2.03 µs/read unprotected and by 2.03 and 2.36 µs/read protected. The protected p99 improvement fell within the spread between the identical binaries. The broad Linux matrix and the two focused controls verified 1,008,800 reads.

The libcoap executable in the stopped Linux benchmark add-on was unavailable in this cohort. The last same-host direct comparison used earlier executables, with separate protected and unprotected results. [Historical Linux comparison](DIRECT-TOKIO-20261129.md)

## Memory

| Target and quantity | Predecessor | Current | Difference |
| --- | ---: | ---: | ---: |
| Windows, zero configured Calls, App bytes | 9,368 | 9,368 | 0 |
| Windows, one Call, App bytes | 11,240 | 10,960 | −280 |
| Windows, 32 Calls, App bytes | 69,272 | 60,312 | −8,960 |
| ESP32-S3, zero Calls, App bytes | 8,808 | 8,808 | 0 |
| ESP32-S3, one Call, App bytes | 10,600 | 10,336 | −264 |
| ESP32-S3, 32 Calls, App bytes | 66,024 | 57,576 | −8,448 |

The compiler produced the complete App layouts on the Windows and Xtensa ABIs at 0, 1, 4 and 32 Calls. The one-Call constrained Xtensa App saved 264 bytes. The zero-Call control had no change. These are inline sizes. Process working set, private memory, App, adapter and driver-future sizes have separate fields in the native receipts. The runtime, packet slots and dynamic allocations have distinct owners. The physical ESP32-S3 did not answer its recorded interfaces during this cohort. Its earlier worker-clock comparison against C still shows an unexplained 1.27–1.38 ms per unprotected datagram. [Physical worker-clock ledger](LANDED-LIBCOAP-20261125.md)

On the small unprotected Windows capacity workload, the corrected server used 6.09 MiB of working set and 1.15 MiB of private memory. Libcoap used 5.39 MiB and 0.93 MiB. The identical client used 5.04 MiB of working set in both comparisons and 0.88 and 0.89 MiB of private memory, respectively. Those are medians of post-window samples. Four-Call Linux App sizes fell by 1,120 bytes in both roles. The native Linux server driver future grew by 40 bytes. Its allocation is separate from the App it borrows.

## Windows scheduling and profiling overhead

The symbolized stack sampler and thread-state observer attached only to the server process. The profiler-off runs supplied the performance results. In the corrected small unprotected stack trace, 1,550 of 3,699 wall samples included a socket send and 472 included a receive. In the protected 4 KiB trace the counts were 1,686 and 379 of 3,602. Crypto occurred in 244 samples there. These are inclusive stacks. A socket frame can include time waiting inside the kernel. The independent low-frequency state observer found the worker waiting in 210 of 211 small-read samples and 199 of 214 blockwise samples. Each counter includes observation uncertainty. Wait-reason labels alone do not identify a particular datagram.

Sampling raised small-read p99 from 105 to 9,474 µs and protected blockwise p99 from 335 to 20,702 µs. The thread-state observer gave 106 and 348 µs respectively. Such large stack-sampler overhead prevents assigning per-function CPU durations from those samples. The process CPU gates and matched profiler-off windows measure executing cost separately. Shared host tracing settings stayed intact.

## Correctness and remaining targets

The all-feature workspace suite passed 1,736 tests, compared with 1,730 on the predecessor. The no-default build passed 1,066. All 47 deferred and Block2 tests passed, including full and absent body pools, retry after refusal, protected and unprotected ranges, duplicate ACK replay, exact-byte CON retransmission, cancellation, expiry and slot reuse. Additional tests exercise order, empty values, repeated queries and extended query lengths on both sync and async fragment senders. The classic UDP BERT selector receives 4.00 after authentication and before handler dispatch.

## Direct comparison with the original project

Four alternating pairs rebuilt `b8f44fa` and `4ebed6e` with the same release compiler, server fixture, Tokio runtime, UDP adapter, capacities and client executable. The current dependency graph uses AES 0.9.4 where the original uses 0.9.3. Both separate-response servers passed the wire preflight. The timed windows verified 471,040 complete reads.

| Security | Bytes | Capacity server CPU µs/read, original → current | Paired change | Paced server CPU µs/read, original → current | Paired change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 | 25.88 → 23.44 | −9.4% | 51.27 → 95.21 | +115.9% |
| Unprotected | 4096 | 109.86 → 103.20 | −6.1% | 219.73 → 153.81 | −32.7% |
| Established OSCORE | 64 | 27.34 → 27.83 | +3.2% | 51.27 → 58.59 | +5.5% |
| Established OSCORE | 4096 | 120.96 → 114.30 | −7.2% | 190.43 → 183.11 | −4.0% |

The percentages are the median of the four within-pair percentage changes. CPU columns are the median for each executable. In all four small unprotected paced pairs, the current server accrued more process CPU time and fewer process cycles. Both arms sustained 800/s. The individual original CPU readings ranged from 4.88 to 73.24 µs/read.

A longer control repeated that paced workload in all six orders of the original, the same original executable again, and the current server. Across 144,000 verified reads, the median server CPU values were 76.17, 77.15 and 46.88 µs/read. Against each round's mean original value, the current build used less CPU in four rounds and more in two. It used fewer cycles in all six rounds and reduced p99 in all six. The median paired differences were −9,924 cycles and −4.7 µs at p99. The initial doubling of charged CPU did not reproduce. Its magnitude and direction are unreliable at this offered rate.

**Both 50% server CPU targets remain open.** Neither the unprotected nor the established OSCORE measurements support halving the original server cost across the two sizes. The C comparison uses a different reference point. [Earlier original-baseline comparison](NATIVE-WAKE-COST-20261129.md) · [Per-window measurements, wire checks and source identifiers](BLOCK-RANGES-AND-CALL-MEMORY-20261129.json.gz)
