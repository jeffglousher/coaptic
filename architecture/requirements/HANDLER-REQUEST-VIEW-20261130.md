# Request ownership at the handler boundary

A registered handler accepts a Request by value. The previous Xtensa build made a 224-byte copy of the entire validated request immediately before the handler. Two changes in call ordering moved the copy without eliminating it. [Prior disassembly and rejected alternatives](NATIVE-SEND-AND-DISPATCH-20261129.md)

The candidate keeps the parsed message and its token directly in the Request. URI path, query position, method, peer, authenticated association and body metadata already have a single owner for the duration of the callback. Request borrows that storage. Keeping the token by value preserves support for user token types that implement Send without Sync. Ordinary, custom and selected Observe callbacks still receive Request by value. Selected Observe keeps its required validation of the retained packet. Debug output reflects the nested representation.

## What changed in Xtensa machine code

In the matched relocatable objects based on `dd66be3`, the App constructed a 36-byte view using eight four-byte transfers from the validated message and a four-byte pointer to its metadata. Site and the method router passed that same view address to the registered handler in both App dispatch specializations. The former 224-byte copy at that boundary disappeared completely. A separate 36-byte copy remains on the custom callback branch. In the inspected handler setup, the original made two 181-byte transfers around association lookup. The candidate materialized the 72-byte association result in callback-local storage.

The Site routine shrank from 1,648 to 939 bytes. The two App dispatch routines grew by 971 and 245 bytes, and their stack frames remained 11,504 and 11,680 bytes. These are compiler results, with conditional branches and function-relative offsets retained in the receipt. They establish neither device cycles saved nor a reduction in the allocated worker stack. Physical qualification requires a reachable board.

## Windows behavior and cost

The test build matched all 135 Rust source files in the candidate checkout. All 1,739 all-feature and 1,069 no-default-feature tests passed, along with both strict Clippy configurations. Targeted tests also exercised custom and extended tokens, discovery, selected Observe, authenticated deferred completion and blockwise preconditions.

One fixed client drove both copies of the previous Windows server and the candidate across six order permutations. The previous executable was the same release binary used in the [original-project and libcoap comparison](MATCHED-WINDOWS-F08CA15-20261129.md). Four independent wire checks qualified the candidate. Each of the 144 profiler-off windows verified data and exact datagram counts including both empty ACKs. Each cell gives **previous / identical previous / candidate**. CPU and latency are microseconds per whole verified read. Working set is sampled separately for each process.

| Mode | Bytes | Load | Verified reads/s | Server CPU µs | Client CPU µs | Median µs | p99 µs | Server WS MiB | Client WS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | 42,111 / 42,047 / 42,756 | 23.76 / 23.44 / 23.44 | 23.76 / 23.44 / 23.44 | 22.85 / 22.90 / 22.85 | 36.20 / 32.25 / 29.85 | 6.15 / 6.15 / 6.11 | 5.13 / 5.13 / 5.13 |
| unprotected | 4096 | Capacity | 10,212 / 10,019 / 10,165 | 97.13 / 100.30 / 97.13 | 97.13 / 100.30 / 97.13 | 96.25 / 96.95 / 96.10 | 134.65 / 172.40 / 153.75 | 6.21 / 6.22 / 6.16 | 5.03 / 5.03 / 5.03 |
| oscore | 64 | Capacity | 37,146 / 38,188 / 38,193 | 26.37 / 26.04 / 26.37 | 26.69 / 26.04 / 26.37 | 25.30 / 25.00 / 24.95 | 54.40 / 45.75 / 35.15 | 6.26 / 6.26 / 6.21 | 5.21 / 5.21 / 5.21 |
| oscore | 4096 | Capacity | 8,489 / 8,480 / 8,640 | 117.19 / 117.19 / 115.08 | 118.24 / 118.24 / 115.08 | 114.60 / 114.75 / 112.95 | 172.45 / 188.40 / 154.35 | 6.32 / 6.33 / 6.27 | 5.11 / 5.11 / 5.11 |
| unprotected | 64 | 800 | 800 / 800 / 800 | 68.36 / 53.71 / 58.59 | 80.57 / 63.48 / 61.04 | 64.00 / 64.05 / 62.42 | 102.20 / 101.40 / 104.40 | 6.16 / 6.16 / 6.12 | 4.98 / 4.98 / 4.98 |
| unprotected | 4096 | 800 | 800 / 800 / 800 | 153.81 / 136.72 / 146.48 | 168.46 / 141.60 / 161.13 | 146.95 / 145.70 / 142.65 | 272.65 / 278.20 / 293.75 | 6.23 / 6.23 / 6.18 | 5.01 / 5.01 / 5.00 |
| oscore | 64 | 800 | 800 / 800 / 800 | 68.36 / 68.36 / 63.48 | 80.57 / 75.68 / 65.92 | 68.58 / 66.60 / 69.10 | 110.90 / 111.35 / 110.00 | 6.26 / 6.26 / 6.22 | 5.07 / 5.06 / 5.06 |
| oscore | 4096 | 800 | 800 / 800 / 800 | 141.60 / 212.40 / 148.93 | 158.69 / 244.14 / 187.99 | 163.88 / 162.50 / 165.25 | 334.15 / 330.20 / 331.20 | 6.33 / 6.33 / 6.27 | 5.09 / 5.09 / 5.09 |

## Within-round differences

The candidate is compared with the mean of the two identical original runs in each round. Each metric gives **median candidate difference / median absolute difference between the identical runs**. The second value estimates order and host variation.

| Mode | Bytes | Load | Server CPU µs/read | Client CPU µs/read | Reads/s | p50 µs | p99 µs |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | -0.16 / 0.65 | -0.33 / 0.65 | +492.77 / 729.25 | -0.03 / 0.25 | -7.03 / 12.15 |
| unprotected | 4096 | Capacity | -0.53 / 4.22 | +0.00 / 3.17 | +54.59 / 137.34 | -0.25 / 0.70 | -10.12 / 26.20 |
| oscore | 64 | Capacity | -0.16 / 0.33 | -0.33 / 0.33 | +436.36 / 801.55 | -0.10 / 0.35 | -8.68 / 13.05 |
| oscore | 4096 | Capacity | -2.11 / 0.00 | -2.64 / 1.06 | +176.86 / 46.31 | -1.48 / 0.55 | -25.62 / 16.00 |
| unprotected | 64 | 800 | -8.54 / 17.09 | -17.09 / 19.53 | -0.03 / 0.02 | -1.52 / 1.80 | +2.93 / 2.40 |
| unprotected | 4096 | 800 | +36.62 / 26.86 | +29.30 / 39.06 | -0.03 / 0.04 | -2.71 / 1.45 | +6.15 / 34.30 |
| oscore | 64 | 800 | +6.10 / 24.41 | -4.88 / 29.30 | -0.01 / 0.03 | +0.95 / 2.57 | -0.82 / 4.45 |
| oscore | 4096 | 800 | -20.75 / 48.83 | -8.54 / 43.95 | +0.01 / 0.03 | -2.11 / 2.30 | -5.18 / 13.80 |

In all six capacity rounds, the intermediate view completed 4 KiB OSCORE reads faster and lowered p99 against the mean of the two identical previous-main windows. The median differences were +177 reads/s and −26 µs. At 800/s, unprotected 4 KiB server CPU rose by a paired median 36.6 µs/read, with higher CPU in four of six rounds. The final comparison below retains that workload and doubles the paced window length.

## Borrowing the authenticated association

The final change keeps a reference to the selected association through the callback. The public getter still returns an owned handle. It copies an installed handle when the application requests it. On both Xtensa dispatch layouts the 72-byte materialization after the lookup became one four-byte pointer store. The custom-only 36-byte copy remained. Relative to the intermediate view, the two dispatch functions shrank by 242 and 614 bytes. Stack frame sizes were unchanged. These intermediate comparisons use target objects based on `dd66be3`. The final Windows and Linux application builds used the merged `1bd9b79` source with the two recorded patches. The 135 Windows core source files match commit `1fa2f4b` after line-ending normalization. All 1,739 all-feature and 1,069 no-default-feature tests passed on that source, as did both strict Clippy configurations.

## Final Windows comparison

Four order-balanced rounds compared the original project, previous main, this change and stock libcoap. Each arm occupied each position once and each ordered neighbor pair occurred once. One client, identical Rust fixture, runtime, capacities and separate confirmable service. Both modes and body sizes passed 16 independent wire checks. All 1,414,400 reads verified their payload and datagram counts. Each 800/s window requested 6,400 reads. Complete reads are the denominator for both process CPU figures. RSS here is the after-window process working set. **The four values in each cell follow original / previous main / final candidate / stock C.**

| Security | Bytes | Offered | Verified reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs | Server WS MiB | Client WS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | 38,554 / 41,865 / 42,808 / 35,408 | 25.72 / 23.76 / 23.11 / 23.76 | 26.04 / 23.44 / 23.11 / 28.32 | 25.15 / 23.10 / 22.85 / 26.85 | 37.55 / 40.90 / 30.60 / 48.35 | 6.21 / 6.15 / 6.13 / 5.38 | 5.13 / 5.13 / 5.13 / 5.13 |
| unprotected | 4096 | Capacity | 9,352 / 10,008 / 9,976 / 8,522 | 107.69 / 98.18 / 100.30 / 97.13 | 107.69 / 99.24 / 100.30 / 118.24 | 104.75 / 97.70 / 97.40 / 111.05 | 166.05 / 155.10 / 178.40 / 194.90 | 6.28 / 6.22 / 6.19 / 5.42 | 5.03 / 5.03 / 5.03 / 5.03 |
| oscore | 64 | Capacity | 35,872 / 35,790 / 36,806 / 16,578 | 27.99 / 27.34 / 27.34 / 53.39 | 27.99 / 27.99 / 27.34 / 60.22 | 27.00 / 25.95 / 25.30 / 57.90 | 44.85 / 52.30 / 49.25 / 96.30 | 6.29 / 6.26 / 6.23 / 5.55 | 5.21 / 5.21 / 5.21 / 5.21 |
| oscore | 4096 | Capacity | 8,035 / 8,346 / 8,613 / 4,053 | 122.47 / 119.30 / 115.08 / 217.48 | 124.58 / 119.30 / 115.08 / 245.99 | 121.75 / 115.65 / 113.70 / 240.85 | 168.35 / 223.35 / 160.25 / 334.60 | 6.38 / 6.33 / 6.29 / 5.57 | 5.11 / 5.11 / 5.11 / 5.11 |
| unprotected | 64 | 800 | 800 / 800 / 800 / 800 | 95.21 / 87.89 / 69.58 / 52.49 | 111.08 / 100.10 / 80.57 / 89.11 | 70.60 / 67.65 / 67.90 / 67.75 | 108.10 / 104.55 / 104.30 / 104.15 | 6.23 / 6.16 / 6.14 / 5.39 | 5.01 / 5.01 / 5.00 / 5.01 |
| unprotected | 4096 | 800 | 800 / 800 / 800 / 800 | 205.08 / 195.31 / 174.56 / 145.26 | 225.83 / 216.06 / 185.55 / 198.97 | 194.80 / 187.15 / 185.95 / 211.07 | 291.15 / 295.15 / 287.25 / 308.60 | 6.29 / 6.23 / 6.20 / 5.42 | 5.04 / 5.03 / 5.04 / 5.03 |
| oscore | 64 | 800 | 800 / 800 / 800 / 800 | 89.11 / 72.02 / 89.11 / 69.58 | 101.32 / 72.02 / 111.08 / 107.42 | 77.05 / 74.85 / 73.90 / 119.85 | 116.80 / 115.35 / 112.35 / 164.50 | 6.31 / 6.26 / 6.23 / 5.55 | 5.09 / 5.09 / 5.09 / 5.08 |
| oscore | 4096 | 800 | 800 / 800 / 800 / 800 | 253.91 / 213.62 / 227.05 / 322.27 | 264.89 / 220.95 / 230.71 / 411.38 | 246.10 / 236.75 / 236.53 / 446.00 | 351.55 / 339.50 / 335.80 / 583.60 | 6.38 / 6.33 / 6.31 / 5.57 | 5.11 / 5.11 / 5.11 / 5.12 |

Across the 800/s runs the client missed 56 pacing periods. It completed every attempted read.

Percent differences are paired by round. Negative CPU and latency mean lower cost. Positive throughput means more verified reads per second. For the original project CPU column, the count gives the number of rounds that used less server CPU. Both 50% goals remain open.

| Security | Bytes | Offered | Server CPU vs original | Server CPU vs previous main | Server CPU vs C | Client CPU vs C | Reads/s vs C | p99 vs C |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | -10.9% (4/4) | -2.8% | -1.4% | -15.4% | +18.8% | -34.4% |
| unprotected | 4096 | Capacity | -6.8% (4/4) | +3.3% | +3.2% | -13.4% | +15.2% | -5.0% |
| oscore | 64 | Capacity | -1.2% (2/4) | -1.9% | -48.1% | -54.1% | +118.4% | -47.1% |
| oscore | 4096 | Capacity | -6.0% (4/4) | -2.7% | -46.4% | -52.8% | +109.1% | -51.8% |
| unprotected | 64 | 800 | -24.7% (4/4) | -29.7% | +25.5% | -22.9% | +0.0% | -0.1% |
| unprotected | 4096 | 800 | -19.8% (3/4) | -20.1% | +21.6% | -3.8% | -0.0% | -6.7% |
| oscore | 64 | 800 | +3.0% (1/4) | +27.5% | +29.8% | +3.8% | +0.0% | -32.1% |
| oscore | 4096 | 800 | -15.2% (3/4) | +3.1% | -35.0% | -47.0% | +0.0% | -42.7% |

## Executing and waiting on the final release

The profiler observed one server worker in each mode at 800/s. Its stack sampler suspends the thread to unwind it, so time under a socket frame includes blocking and observer overhead. A second observer recorded thread states. The CPU columns above come from the independent profiler-off windows. The symbolized stacks, executable and matching PDB identities, process cycles and observer-off controls are in the receipt.

| Security | Bytes | Inclusive stack samples | UDP send | UDP receive | Completion wait | Worker waiting / observed states | p99 µs, off / stack / state | Reads/s, off / stack / state |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | 3567 | 1461 | 426 | 162 | 207 / 214 | 102.4 / 8,511.1 / 112.1 | 800.2 / 800.1 / 800.2 |
| unprotected | 4096 | 3440 | 1800 | 404 | 52 | 196 / 211 | 297.1 / 18,797.1 / 348.2 | 800.2 / 800.1 / 800.2 |
| oscore | 64 | 3556 | 1719 | 423 | 59 | 212 / 214 | 118.1 / 6,528.4 / 116.8 | 800.1 / 800.2 / 800.2 |
| oscore | 4096 | 3532 | 1003 | 421 | 94 | 196 / 217 | 323.4 / 23,946.2 / 322.6 | 800.2 / 800.1 / 800.1 |

For the 64-byte unprotected stack trace, the most frequent leaf symbols and the nearest Coaptic frames below them show where the observer found this worker. These counts include blocked time in socket calls.

- Leaf observations included `ntdll!NtDeviceIoControlFile` (1,679), `ntdll!NtSetIoCompletion` (249), `ntdll!ZwRemoveIoCompletionEx` (160).
- The nearest Coaptic frame was `send_tx_async` in 1,797 samples and `recv_from_async` in 520. Another 190 samples had a dispatch-related nearest frame, including 183 naming `dispatch_rx_io_async` itself. The dispatch column below uses all 190.

[Full per-window data and complete symbolized stack counts](HANDLER-REQUEST-VIEW-20261130.json.gz)

## Where the worker was sampled before and after

For each sample the nearest Coaptic frame is the first frame belonging to the library when walking from the leaf toward the caller. Each sample therefore belongs to at most one of the three columns. Each percentage pair is **previous main / final handler**, computed separately for each process-scoped 800/s trace. These observations include time in the kernel. The earlier worker-cycle probe timed each send poll while scheduled and excluded the wait for the next datagram. [Worker time and probe overhead](PACKET-OWNERSHIP-AND-CPU-20261129.md)

| Security | Bytes | TX send | Receive into RX slot | RX dispatch |
| --- | ---: | ---: | ---: | ---: |
| unprotected | 64 | 52.5% / 50.4% | 14.9% / 14.6% | 5.8% / 5.3% |
| unprotected | 4096 | 47.5% / 60.9% | 15.9% / 14.2% | 6.4% / 4.7% |
| oscore | 64 | 44.7% / 57.0% | 14.4% / 13.8% | 5.2% / 4.8% |
| oscore | 4096 | 45.9% / 40.3% | 13.3% / 14.6% | 5.6% / 5.7% |

Socket send remains the largest of these three groups. The instruction comparison identifies the removed request copies. The wall-stack samples do not resolve their individual CPU cost.

## Exact final ESP32-S3 target code

The final target control was merged main `1bd9b79`. The candidate applied the two patches that produced the measured Windows core `1fa2f4b`. The locked Xtensa compiler built the same fixture for each. Following register and branch operands through both App dispatch specializations established that the 224-byte copy at Site offset 0x2a8 was eliminated. On the registered path Site offset 0x99 forwards the original App view address to MethodRouter and its indirect handler call. A custom callback still receives a separate 36-byte view. These are relocatable target objects.

At the association boundary the original performed two 181-byte transfers around the getter. The final candidate stored the returned optional reference in one four-byte instruction. The two App dispatch text lengths were 84,284 → 84,889 bytes and 92,577 → 92,336 bytes. Their frame sizes stayed at 11,424 and 11,600 bytes. Site fell from 1,648 to 935 bytes and MethodRouter stayed at 203. These exact-build figures supersede the intermediate archive for claims about the final source. On Windows the App stayed at 13,576 bytes and the borrowed driver future fell from 11,824 to 11,712 bytes. Native Linux measured the same 112-byte reduction.

The managed-association getter still uses the full authenticated endpoint and skips revoked rows. Primary OSCORE and unprotected handlers receive an absent managed association. A physical saving of 72 bytes per unprotected read cannot be inferred from the intermediate generic copy instruction. The measured end-to-end differences cover the entire handler change. The getter's public owned return value and the synchronous handler API are preserved. The explicit regression with a Send, non-Sync token also compiled and passed.

## Windows controls for apparent regressions

The four-arm comparison put unprotected 4 KiB p99 above previous main in every capacity round. Paced protected CPU also rose against previous main. A separate control evaluated these three workloads across all six permutations of previous main, identical previous main and candidate. All 572,400 reads verified content and datagram counts. Each unprotected capacity arm used two 7,400-read windows per round. The protected 64-byte and 4 KiB windows used 9,600 and 7,400 reads respectively at 800/s. A proposed single 24,000-read blockwise window exceeded the fixture's per-window 60,000-datagram limit and was refused before traffic. The bounded windows retain the original message-ID budget.

The candidate difference is relative to the average of the two identical controls within each round. Each cell gives **median signed difference / median absolute difference between identical runs / number of rounds with a higher candidate value**. The capacity row averages its two independent subwindow statistics per arm within the round, including their individual p99s.

| Security | Bytes | Load | Server CPU µs/read | Client CPU µs/read | Throughput reads/s | p50 µs | p99 µs | Server cycles/read |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 4096 | Capacity | +1.06 / 2.64 / 4/6 | +0.79 / 3.17 / 4/6 | -112.09 / 252.41 / 2/6 | +0.60 / 1.30 / 4/6 | +7.66 / 45.62 / 5/6 | +3,570.35 / 8,287.53 / 4/6 |
| oscore | 64 | 800 | -6.92 / 22.79 / 3/6 | +1.22 / 18.72 / 3/6 | -0.00 / 0.01 / 2/6 | -0.33 / 0.60 / 1/6 | +0.88 / 0.85 / 4/6 | -715.14 / 5,701.71 / 3/6 |
| oscore | 4096 | 800 | -27.45 / 53.84 / 1/6 | -43.81 / 70.73 / 1/6 | -0.00 / 0.01 / 3/6 | -2.94 / 1.30 / 1/6 | -5.03 / 2.60 / 0/6 | -7,527.63 / 4,311.54 / 1/6 |

The full receipt includes all original and control windows, scalar sizes, both sets of target disassembly, and sample weights. The reproducible Linux controls and memory attribution have a [separate report](NATIVE-LINUX-HANDLER-20261130.md).

## Isolating the Windows unprotected 4 KiB tail

This capacity comparison isolates the association change from the earlier request view. Sixteen windows per arm compared previous main, the intermediate view, the combined handler and an identical repeat of the combined executable. Two balanced order rotations gave eight rounds. Each arm completed two 7,400-read subwindows per round. All 473,600 reads verified the representation and both empty ACKs for every block.

Each difference uses the mean of the two combined-build arms in its round. It gives **median difference against the specified comparator / number of rounds with higher combined value**. The last column is the median absolute difference between the two identical combined arms. p99 represents the mean of individual subwindow p99s in the round.

| Metric | Combined against previous main | Combined against view only | Identical combined spread |
| --- | ---: | ---: | ---: |
| Verified reads/s | -41.60 / 4/8 | +137.08 / 6/8 | 163.01 |
| Server CPU µs/read | -0.53 / 2/8 | -2.11 / 2/8 | 1.58 |
| Client CPU µs/read | +0.00 / 2/8 | -1.58 / 3/8 | 2.11 |
| Median latency µs | -0.01 / 4/8 | -0.32 / 2/8 | 0.75 |
| p99 latency µs | +8.26 / 5/8 | -26.79 / 2/8 | 23.43 |
| Server cycles/read | +1,538.72 / 4/8 | -4,340.70 / 2/8 | 5,318.85 |

We retained the borrowed handler. The copies were eliminated in both target specializations and the native future uses 112 fewer bytes. In the final isolation, unprotected 4 KiB p99 was 8.26 µs higher against previous main in the median round, with five of eight rounds higher and a 23.43 µs median spread between identical executables. The same combined build had lower p99 than the intermediate view in six rounds. This leaves a possible small Windows tail cost. The tests support neither a general latency improvement nor a repeatable 20% regression. The paced protected CPU increases in the four-arm comparison did not reproduce against the repeated original.

Stock libcoap's protected Windows result includes its temporary encryption-buffer allocation policy. A separate C-only benchmark changed the allocation size and substantially improved its protected throughput. The stock binary and both empty acknowledgments are retained in the comparisons here. [C buffer control](MATCHED-ACK-20261125.md)

## Independent rebuild of the measured Windows programs

A stale Cargo output in a separate [registration trial](ROUTE-REGISTRATION-20261130.md) prompted a check of the read benchmarks. The previous server, intermediate request view and combined handler were rebuilt from their recorded inputs. Cargo reported fresh compilation of both the core and the linked server in each build. All three reproduced their own measured executable code byte for byte, with matching mapped and on-disk `.text`. Their three code hashes are distinct. The library configurations, compiler and benchmark lockfile are recorded with the comparison.

The whole executable hashes differ after relinking. Among the PE sections, only `.rdata` changed. For the combined handler the 22 changed bytes comprise six debug timestamp bytes and the 16-byte CodeView identifier. Only section hashes are available for that comparison on the two earlier arms. The audit also checked the server and fixed client hashes in all 416 windows of the three main cohorts. The original project and stock C arms were checked against their frozen binaries and source records. [Compiler records, sections and window identities](WINDOWS-HANDLER-PROVENANCE-20261130.json.gz)
