# Skipping Observe work on ordinary responses

Dispatch already knows whether the current request registers or deregisters an
Observe relation, or deletes a resource. It now calls `apply_observe` only for
those requests. The idle branch clears unsolicited Observe metadata before
sending the response. The active helper still owns relation state, notification
selection, deletion and its response-error rollback. The final guard adds no
inlining annotation.

The integrated production code at `0dcfd38` is `f79ec0c` plus guard patch SHA-256
3b6fabd68c98df9f86810de8c0bb2b2ae2e9b88fb5154b8d6cfb800bfcd70315. It includes
direct encoding of a 4.02 with one unrecognized critical option. The healthy
read comparison measures the complete integration against 3b96c2b. The 4.02
branch is outside these successful reads, and process results reflect the
whole executable. Eleven focused library tests passed against the exact
candidate. They covered unsolicited metadata, registration, deregistration,
selected Observe through deferred completion, delete/terminal delivery and
async cancellation.

## ESP32-S3 release instructions

The matched xtensa-esp32s3-none-elf static archives use the same offline
fixture, Constrained storage and async-network, oscore and standalone features.
The guard-only archive isolates the source change at 3b96c2b. The integrated
archive contains the final source described above. Both branch around the
helper for ordinary GET. The guard-only helper remains the 2,922-byte local
function with a 3,264-byte frame. Its bytes match the baseline helper. The
earlier annotated experiment reserved 3,280 bytes on the active Observe
branch, so the final version omits that annotation.

| Archive | Dispatch text bytes, campaign / protected service | Dispatch frame bytes, campaign / protected service | apply_observe frame bytes on active branch |
| --- | ---: | ---: | ---: |
| Baseline 3b96c2b | 84,712 / 92,156 | 11,424 / 11,600 | 3,264 |
| Guard only on 3b96c2b | 84,763 / 92,205 | 11,424 / 11,600 | 3,264 |
| Integrated | 84,632 / 92,027 | 11,408 / 11,584 | 3,264 |

With the guard alone, the enclosing reservations stay the same and ordinary
dispatch skips a 3,264-byte reservation in its call chain. The integrated
object also reserves 16 fewer bytes in each enclosing dispatch. These
relocatable objects establish frame sizes and call paths. Peak task stack
use, provisioned stack, whole-App storage and device CPU time need separate
measurements. On the latest presence check the recorded service, OTA, CoAP and mDNS endpoints did not respond, and Windows had zero serial ports. On the earlier physical firmware the unprotected 7-byte, first-block and follow-up worker times were 2.857, 3.151 and 3.308 ms on Coaptic and 1.587, 1.873 and 1.931 ms on libcoap. The earlier durable OSCORE Coaptic worker took 14.14 and 34.78 ms per small and two-block read. The retained Espressif C archive compiles its OSCORE support query to false. A new matched protected result requires a capable C fixture with matched context and replay policy. [Target archives, board checks and physical ledger](OBSERVE-IDLE-TARGET-20261130.json.gz)

The baseline, guard-only and integrated archive SHA-256 values are
7bc846f74ad743209035491cd81d4392937684ec8096380bb87b7cf90009aeec,
cba5cd15891da02f76b566ab19f3dce3e82fbac7469401d2744d036f383e8930
and c57684afcb29c5a75e1698209378b1e5fb56354bd596457edf7964f867861bc1.

## Workload and ledgers

Each loopback read verifies the complete 64-byte or 4,096-byte body. Each block
uses a confirmable request, a matching empty ACK, a separately confirmable
response and a final empty ACK. A complete read contributes two datagrams in
each direction for 64 bytes and eight in each direction for 4 KiB. One client
Call is active at a time. The same client binary drives every peer on its host.
The client sleeps between paced admissions and polls while waiting for an
active Call. Its process CPU includes time spent polling for its peer. Capacity
runs admit the next read as soon as the last one finishes.

The native Coaptic fixture uses the allocated Default host-control
configuration with one populated route and blockwise transfer enabled. It
configures four RX and four TX datagram slots at 1,472 bytes, eight dedup
entries, four Observe entries, one RX body slot and two TX body slots. Body
slots hold 1,024 or 4,096 bytes each for the respective workload. The
protected case uses one fixture OSCORE context. Stock libcoap has its own
allocation and storage model. The comparison matches the client and service
behavior.

Windows used four counterbalanced rounds over the integrated server, immediate
batch baseline, original project server and stock libcoap. It verified 16
separate-CON preflight cells and 128 timing windows, totaling 1,414,400
completed reads and 5,478,400 datagrams in each direction after warmup. All
windows verified the requested operation count and exact packet counts. The
Rust release pair was built at a single staged path with the same server
fixture and lock, fresh library and executable artifacts, and matched per-arm
PDB identities. The immediate baseline is 3b96c2b. The original project
baseline is the retained b8f44fa release with the same benchmark server
fixture and client. The two stock libcoap configurations use revision
851533c. The immediate baseline and integrated server PE SHA-256 values are
da22d5e8afe84cf0da12542960479fbec1d7ccecf36208a39bb4246cce37ee9b
and f0380ea6c01ece178ea966dfe92da0575c99c8c4b7cf955ffd63427296f869c9.

The Linux eight-cell cohort compared the integrated release, the previous
release, a second run of the previous ELF and stock libcoap at revision 851533c. It
verified 96 windows, 515,200 reads and 3,065,600 datagrams in each direction,
with four refusal checks and separate wire checks. Each 4 KiB workload ran in
four orders, and each 64-byte workload ran in two. A
six-order follow-up using the integrated ELF twice and stock libcoap at 800 reads/s for both 64-byte security modes verified
36 windows, 172,800 reads and 345,600 datagrams in each direction. The Linux
table uses that follow-up for its 64-byte paced rows. The other rows use the
eight-cell cohort, and the phase results remain separate. The integrated
Linux ELF, libcoap ELF and fixed native client SHA-256 values are
07e163186a8b6f2ae8ab8653789755a3972e605605d46b7ceefbb7691f9fc2ac,
595c0c1d522a03438bfd77b2001cb2c57b2e2aeeffe1d7816542c9fea74ec8ab and
7cbf061e3948e77a1d816088eb4b275f9274fd206637f326bcc5dc7c8227490e.
The earlier annotated guard ELF has different loaded code and data. Its
results remain a separate experiment.

## Process measurements

The following medians are **integrated Coaptic / stock libcoap** on each
host. CPU is per completed read and includes the work charged to the separate
client and server processes. Latency is end to end. Windows working set and
Linux RSS are observed resident process memory. They include more than the
configured pools. The Windows integrated server reports 2,049 bytes of UDP
scratch within a 2,096-byte adapter, within a 13,576-byte App. The 11,712-byte
loop future borrows the App. The App figure already includes the adapter and
scratch. Runtime heap, thread/init stack, allocator and kernel owners fall
outside this component ledger. The corresponding Linux adapter, App and loop future measured 2,088, 13,568 and 11,704 bytes. Both Linux processes ran on separate physical cores. [Windows run ledger and protected capacity repeat](OBSERVE-IDLE-WINDOWS-20261130.json.gz) · [Linux run ledger and small-read tail repeat](OBSERVE-IDLE-LINUX-20261130.json.gz)

### Windows

| Load | Security | Body B | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 800/s | unprotected | 64 | 800 / 800 | 65.9 / 53.7 | 83.0 / 70.8 | 72.2 / 71.8 | 99.2 / 101.3 |
| 800/s | unprotected | 4096 | 800 / 800 | 127.0 / 167.2 | 157.5 / 253.9 | 211.1 / 219.1 | 281.2 / 315.9 |
| 800/s | OSCORE | 64 | 800 / 800 | 70.8 / 98.9 | 101.3 / 145.3 | 78.2 / 112.5 | 109.2 / 159.1 |
| 800/s | OSCORE | 4096 | 800 / 800 | 211.2 / 245.4 | 268.6 / 330.8 | 248.0 / 377.4 | 327.1 / 549.8 |
| Capacity | unprotected | 64 | 40,192 / 32,565 | 24.7 / 25.7 | 25.1 / 30.9 | 23.5 / 28.2 | 41.8 / 54.4 |
| Capacity | unprotected | 4096 | 9,978 / 8,033 | 99.2 / 108.7 | 99.2 / 124.6 | 97.8 / 115.5 | 159.3 / 186.7 |
| Capacity | OSCORE | 64 | 37,171 / 16,035 | 27.0 / 54.7 | 27.0 / 62.2 | 26.3 / 57.0 | 41.7 / 98.8 |
| Capacity | OSCORE | 4096 | 8,468 / 3,824 | 118.2 / 238.6 | 118.2 / 259.7 | 115.2 / 245.2 | 192.1 / 401.2 |

The large Windows OSCORE advantage is relative to stock libcoap. On this C build, each protected data response requests 8,388,880 bytes of temporary ciphertext space. A separate C-only experiment limited that reservation to the actual output size and removed most of its CPU disadvantage. This helps explain why the Windows protected gap is much larger than the Linux gap. It does not affect the comparison to original Coaptic. [Matched ACK and C allocator control](MATCHED-ACK-20261125.md)

### Linux

| Load | Security | Body B | Reads/s | Server CPU µs/read | Client CPU µs/read | p50 µs | p99 µs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 800/s | unprotected | 64 | 800 / 800 | 39.6 / 41.7 | 52.1 / 52.1 | 42.6 / 43.4 | 95.6 / 85.4 |
| 800/s | unprotected | 4096 | 800 / 800 | 123.4 / 142.2 | 143.8 / 164.1 | 134.8 / 152.6 | 210.1 / 227.8 |
| 800/s | OSCORE | 64 | 800 / 800 | 43.8 / 45.8 | 56.2 / 58.3 | 46.1 / 48.4 | 94.3 / 100.4 |
| 800/s | OSCORE | 4096 | 800 / 800 | 143.7 / 156.2 | 173.4 / 187.5 | 163.4 / 179.4 | 244.3 / 264.2 |
| Capacity | unprotected | 64 | 52,559 / 48,917 | 17.2 / 18.9 | 18.9 / 20.6 | 19.4 / 21.0 | 31.0 / 32.1 |
| Capacity | unprotected | 4096 | 15,594 / 13,684 | 58.1 / 66.9 | 63.5 / 73.0 | 62.2 / 71.2 | 87.3 / 98.1 |
| Capacity | OSCORE | 64 | 59,537 / 54,106 | 14.4 / 16.7 | 16.7 / 17.8 | 16.3 / 18.0 | 25.7 / 27.1 |
| Capacity | OSCORE | 4096 | 12,708 / 10,890 | 68.9 / 80.4 | 77.7 / 90.5 | 76.3 / 90.1 | 111.0 / 125.4 |

### Resident memory

| Host | Load | Security | Body B | Server MiB | Client MiB |
| --- | --- | --- | ---: | ---: | ---: |
| Windows | 800/s | unprotected | 64 | 6.10 / 5.38 | 5.02 / 5.01 |
| Windows | 800/s | unprotected | 4096 | 6.16 / 5.42 | 5.04 / 5.03 |
| Windows | 800/s | OSCORE | 64 | 6.20 / 5.54 | 5.08 / 5.08 |
| Windows | 800/s | OSCORE | 4096 | 6.27 / 5.57 | 5.12 / 5.11 |
| Windows | Capacity | unprotected | 64 | 6.09 / 5.39 | 5.13 / 5.13 |
| Windows | Capacity | unprotected | 4096 | 6.15 / 5.42 | 5.03 / 5.03 |
| Windows | Capacity | OSCORE | 64 | 6.19 / 5.54 | 5.21 / 5.21 |
| Windows | Capacity | OSCORE | 4096 | 6.26 / 5.57 | 5.11 / 5.11 |
| Linux | 800/s | unprotected | 64 | 3.32 / 2.70 | 2.82 / 2.84 |
| Linux | 800/s | unprotected | 4096 | 3.28 / 2.60 | 2.87 / 2.92 |
| Linux | 800/s | OSCORE | 64 | 3.30 / 2.71 | 2.85 / 2.86 |
| Linux | 800/s | OSCORE | 4096 | 3.29 / 2.82 | 2.88 / 2.87 |
| Linux | Capacity | unprotected | 64 | 3.24 / 2.64 | 2.87 / 2.89 |
| Linux | Capacity | unprotected | 4096 | 3.33 / 2.67 | 2.90 / 2.95 |
| Linux | Capacity | OSCORE | 64 | 3.34 / 2.68 | 2.85 / 2.93 |
| Linux | Capacity | OSCORE | 4096 | 3.35 / 2.74 | 2.92 / 2.91 |

### Windows against the original project build

CPU is the operating-system server process time in microseconds per verified
read. The paired percentage is the median of four same-round percentages.
Direction counts show rounds with lower candidate CPU. Ratios of the displayed
medians can differ from paired percentages. Charged processor time is coarse
in paced windows.

| Load | Security | Body B | Original CPU µs/read | Integrated CPU µs/read | Paired change | Rounds lower |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 800/s | unprotected | 64 | 70.8 | 65.9 | −0.9% | 2/4 |
| 800/s | unprotected | 4,096 | 174.6 | 127.0 | −27.2% | 3/4 |
| 800/s | OSCORE | 64 | 61.0 | 70.8 | +8.2% | 2/4 |
| 800/s | OSCORE | 4,096 | 207.5 | 211.2 | −9.3% | 3/4 |
| Capacity | unprotected | 64 | 27.0 | 24.7 | −8.4% | 4/4 |
| Capacity | unprotected | 4,096 | 109.8 | 99.2 | −8.7% | 3/4 |
| Capacity | OSCORE | 64 | 28.0 | 27.0 | −3.5% | 2/4 |
| Capacity | OSCORE | 4,096 | 124.6 | 118.2 | −5.1% | 4/4 |

The integrated build used less server CPU in 13 of 16 capacity pairs and 10
of 16 paced pairs. The capacity medians saved 3.5–8.7%. The 50% server CPU target remains open separately for unprotected and
established OSCORE traffic. The paced
64-byte unprotected server also still costs more than stock libcoap on Windows.

At single-reader capacity the Windows kernel alone used more than half the original **total** server CPU in 15 of 16 paired comparisons. Half the original total is the whole budget for a 50% reduction. For example, the 4 KiB unprotected read had a median budget of 54.90 µs and already spent 68.62 µs in kernel mode, before counting Rust or runtime user-mode work. Reducing application work can save CPU. Meeting the full target in these conditions also requires reducing kernel work per verified read. The split comes from process accounting during profiler-off runs. It includes kernel work charged to the process and does not assign every kernel cycle to a specific syscall.

| Security | Body B | Half original total µs | Current user µs | Current kernel µs | Paired kernel excess over budget µs | Pairs over budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | 13.51 | 7.81 | 17.58 | 4.07 | 4/4 |
| unprotected | 4096 | 54.90 | 31.67 | 68.62 | 13.72 | 4/4 |
| OSCORE | 64 | 14.00 | 7.49 | 19.53 | 5.21 | 4/4 |
| OSCORE | 4096 | 62.29 | 43.29 | 76.01 | 13.20 | 3/4 |

Each quantity is per verified read. The excess is computed within rounds. Separate medians of user and kernel time need not add to the displayed median total. In the one pair below budget, the protected 4 KiB server used 61.23 µs in kernel mode against 62.29 µs available. One Windows accounting tick contributes 2.11 µs/read at that window length. The estimate belongs to this matched single-reader workload. [Original and integrated process counters](OBSERVE-IDLE-WINDOWS-20261130.json.gz)

Against the same-path immediate baseline, Windows paced throughput was stable
and server cycles per read fell 0.38–2.51% across the four cells. The integrated executable missed 13 paced periods across its 16 paced
windows (5 / 5 unprotected and 2 / 1 protected, small / large). Every
scheduled read completed. Median missed periods per cell were zero. Three capacity cells saved 1.07–1.83% in server cycles.
The OSCORE 4 KiB capacity cell initially showed 1.54% higher cycles, 1.78%
lower throughput, and 18.39% higher p99. A six-order repeat compared the
integrated executable with two instances of the identical previous binary.
All 18 windows and 133,200 reads verified. The candidate relative to the mean
of its two controls showed −1.36% charged server CPU, +0.07% server cycles,
−0.15% throughput and +1.78% p99. Median absolute differences between the
identical controls were 1.75%, 1.52%, 1.35% and 8.11%, respectively. The
adverse result from the initial cell did not reproduce against that control.

### Linux 64-byte paced tail

The six-order 64-byte repeat showed unprotected p99 of 95.6 µs for the
integrated build, 85.4 µs for libcoap and 121.9 µs for a repeat of the identical integrated executable. OSCORE p99 was 94.3, 100.4 and 98.8 µs, respectively. The unprotected
tail difference against libcoap survives this repeat. This comparison gives
no direct comparison to the previous Rust executable.
The separate phase study examined only the unprotected case.

The phase study interleaved four observer-off/on/off brackets per server,
keeping the same verified workload, binaries and single outstanding read.
It verified all 24 windows, 76,800 reads and 153,600 datagrams in each
direction. The observer linked the actual request, empty ACK, separate CON
and final ACK on both sockets by their header fields, for 25,600 instrumented
reads. It measured successful owned UDP calls with bounded event storage.
The accepted on-windows had no ledger overflow.

The interval from client request send entry to server receive return had
the largest excess over its usual duration in 111 of 128 integrated tail
reads and 92 of 128 libcoap tail reads. Its median in those tails was 80.1 µs
for Coaptic and 44.0 µs for libcoap, compared with 15.2 and 14.1 µs over all
instrumented reads. The interval from the first ACK send entry to the data
CON send entry led in 8 and 27 tail reads, respectively. The larger Coaptic
tail concentrates before the application's receive returns in this study,
with secondary contributions from later intervals. The first interval includes
the socket path, readiness and scheduling. Per-event scheduler attribution
and dispatch CPU are outside the phase bins.

The observer increased the resident memory of each process by roughly
0.6–1.1 MiB across brackets. Its server CPU effect was between 0 and 3.125
µs/read relative to the bracketing off mean, and integrated p99 changes under
the observer varied in sign. The performance and resident-memory tables use
observer-off cohorts. The instrumented Rust p99 moved by −35.8 to +7.9 µs against its bracketing off mean. Attribution to readiness, scheduling, or kernel work within the first interval requires another observation boundary. [Per-read phase ledger and overhead](OBSERVE-IDLE-LINUX-PHASE-20261130.json.gz)

### Linux with a blocking verifier

A separate experiment kept the same unmodified server executables and ran a Python verifier that sleeps in the socket receive while a request is outstanding. It sustained 800 reads/s for 86,400 verified unprotected 64-byte reads, including both ACKs. All 18 windows finished. The client reported 88 late pacing periods across those windows. Timing starts after warmup and ends before report formatting. The Python client and the native client have different verification and runtime costs. Compare server arms within each client cohort.

| Metric | Coaptic | Identical Coaptic repeat | libcoap |
| --- | ---: | ---: | ---: |
| Reads/s | 800 | 800 | 800 |
| Server CPU µs/read | 43.8 | 43.8 | 45.8 |
| Client CPU µs/read | 200.0 | 202.1 | 200.0 |
| p50 µs | 109.9 | 111.1 | 110.6 |
| p99 µs | 195.8 | 201.3 | 184.3 |
| Server RSS MiB | 3.31 | 3.32 | 2.62 |
| Client RSS MiB | 39.79 | 39.54 | 39.60 |

Stock C led the paired p99 in five of six orders, with a median advantage of 9.37 µs against the average of the two Rust runs. The identical Rust runs differed by 15.94 µs, and C beat both of them in two orders. Under this client the tail ordering was within run-to-run variation. C still used 1.38 µs more scheduled server time per read, rising in all six pairs, and 734 KiB less server RSS. Changing the verifier also changes its runtime and work per read. This comparison leaves the contribution of client polling unresolved. [Event-wait client, both process ledgers and per-window ACK counts](OBSERVE-IDLE-EVENT-CLIENT-20261130.json.gz)

## Where the Windows worker spent time

Each row covers three independent, 3,200-read windows at an offered 800/s. The first ran the release process with both observers off. The second sampled stacks on the worker thread with its matching PDB. The third queried that thread’s scheduler state. Stack counts weight every observation and classify it by the closest Coaptic frame. Waiting counts come from the independent state window. No shared host tracing configuration changed.

| Build | Security | Body B | Stack samples | Nearest send / receive / dispatch | Waiting / states | p99 µs off / stack / state | Server CPU µs/read off / stack / state |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| previous | unprotected | 64 | 3,556 | 2,147 / 455 / 183 | 212 / 214 | 100.5 / 6,497.4 / 96.0 | 63.5 / 29.3 / 87.9 |
| previous | unprotected | 4096 | 3,477 | 2,001 / 517 / 180 | 191 / 212 | 252.1 / 19,896.2 / 262.4 | 117.2 / 170.9 / 156.2 |
| previous | oscore | 64 | 3,504 | 1,997 / 491 / 175 | 209 / 212 | 105.0 / 6,828.8 / 105.6 | 83.0 / 39.1 / 63.5 |
| previous | oscore | 4096 | 3,369 | 1,679 / 434 / 173 | 187 / 211 | 311.9 / 22,315.6 / 319.8 | 170.9 / 214.8 / 185.5 |
| candidate | unprotected | 64 | 3,490 | 2,030 / 497 / 179 | 205 / 211 | 96.2 / 7,868.5 / 98.9 | 29.3 / 39.1 / 9.8 |
| candidate | unprotected | 4096 | 3,484 | 1,933 / 535 / 177 | 195 / 214 | 293.4 / 20,083.7 / 267.5 | 234.4 / 166.0 / 161.1 |
| candidate | oscore | 64 | 3,538 | 2,003 / 502 / 180 | 204 / 211 | 109.7 / 6,919.3 / 105.5 | 97.7 / 29.3 / 29.3 |
| candidate | oscore | 4096 | 3,449 | 1,759 / 417 / 156 | 196 / 211 | 316.5 / 22,030.7 / 322.6 | 141.6 / 185.5 / 87.9 |

The send stacks lead through the separate empty ACK and the encoded data response into Tokio/Mio, Winsock `sendto` and `NtDeviceIoControlFile`. Receive stacks lead through `recv_from_async` to Winsock. In the integrated executable those two Coaptic call paths account for 63–72% of stack observations. The state observer saw the worker waiting in 91–97% of observations. Stack suspension pushed p99 from hundreds of microseconds into milliseconds, and most paced periods were missed while it ran. These samples locate calls. They cannot assign exclusive on-CPU microseconds to those calls. Use the profiler-off tables for latency, throughput and process CPU. [Weighted stacks, scheduler states, observer costs and executable identities](OBSERVE-IDLE-PROFILE-20261130.json.gz)

## Rejected follow-up on wake scheduling

Before registering a receive, the App can inspect the same occupied Observe and outgoing body rows for immediate work and for a future deadline. A trial combined those inspections, preserving the configured bounds used by custom storage. It deferred timer-only slots until immediate readiness had lost. It produced the same nine Rust results as the original and repeated original binaries. A separate model agreed across 32,768 wake states and 163,840 timeout-floor checks.

The candidate reduced a sparse 96-slot query from 416 to 328 ns in the displayed medians, faster in all six round pairs. A four-slot empty query was 26.2% slower in the median pair (five of six slower), one occupied row was 12.9% slower, and an immediately ready RX was 2.1 ns slower. Both exclusive timeout-floor queries were about 67% slower. Each of those last four cases slowed in all six paired rounds. These are release in-process method timings across 5,971,968 queries. The candidate was rejected before network qualification. An independent inspection found no evidence that the compiler copies an entire incoming body sidecar to read its deadline on the measured code path. [Sources, result oracle, bounded model and all timing windows](WAKE-TABLE-PASS-20261130.json.gz)

## Acceptance

The full checkout at `0dcfd38` passed 1,743 tests with all features and 1,073 with default features disabled, including integration tests and doctests. Each configuration reported one ignored test. Both configurations passed all-target Clippy with warnings denied and rustfmt passed. Eleven focused Observe tests and 16 independent wire checks exercised the integrated build. Ordinary GET skips the nested Observe helper on the ESP32-S3 target. Keeping this guard earns the verified reduction in work and stack depth on that branch. End-to-end host CPU changes attributable solely to the guard remain unresolved.
