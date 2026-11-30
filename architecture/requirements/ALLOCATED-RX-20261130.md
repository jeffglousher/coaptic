# Datagram pool memory and native Linux read performance

Removing the retry record from allocated receive slots saved 96 requested
heap bytes in the four-RX/four-TX Windows fixture, from 23,446 to 23,350.
A focused native Linux comparison twice showed lower 4 KiB OSCORE capacity.
The earlier and later paired median throughput losses were 1.0% and 1.25%.
We rejected the receive-only change as a standalone optimization.
An experimental second change saved a further 32 bytes in this fixture.
It also grew the ESP32-S3 protected engine poll frame by 48 bytes. We set
that change aside. On Linux, the experimental version beat stock libcoap for small reads
at capacity in all four paired rounds for each security mode. At 4 KiB each
server won two rounds in each mode. Libcoap used less resident memory in
all 32 comparisons. The sections below distinguish measurements of the first
change alone from the combined build at `9129afa`.

## Source and setup

### What the storage layouts change

Allocated receive slots held a message ID and retransmission timer that only
outgoing confirmable packets can use. Removing that field reduced the Windows
x64 request for the RX metadata array from 88 to 64 bytes per slot. A second
change stores an outgoing MID beside the unmodified timer fields in the same
record. The full-width deadline, timeout, attempt count and started flag fit in
16 bytes with the MID. This saves another 8 bytes per allocated TX slot.
The fixed pool exposes pending state on both directions, so it keeps that
capability and saves 8 bytes on each fixed RX and TX slot. [Measured layouts, allocation sizes, builds and tests](DATAGRAM-SLOT-LAYOUT-20261130.json.gz)

The first timing and incremental layout fixtures omit the later test for
body-pool-enabled heap budgets. Their release Rust code matches the source
at `7c18495` and `9129afa` respectively. The combined Linux timing and
direct C fixtures used the full source at `9129afa`. The production-source
unit suite checks budgets with and without body pools. The compact patch's
allocation-file index names an earlier blob. Applying its edits to the
RX-only tree reproduces the four changed files at `9129afa`.

| Windows x64 fixture | Before | RX change | Both changes |
| --- | ---: | ---: | ---: |
| Requested heap, 4 RX / 4 TX, blockwise pools | 23,446 B | 23,350 B | 23,318 B |
| Requested heap, 4 RX / 5 TX, blockwise pools | 25,145 B | 25,049 B | 25,009 B |
| Increment to add the fifth TX slot and its exchange row | 1,699 B | 1,699 B | 1,691 B |

These host-control fixtures use 1,472-byte datagrams, one RX body and two TX
bodies of 1,024 bytes. Actual allocator requests sum to the reported heap
budget. The four-TX fixture makes 29 allocation requests in every build and
the five-TX fixture makes 30. The core test checks refusal at one byte below
budget and successful construction at the exact budget with body pools
enabled and disabled. The same-index reuse test checks that a received
datagram can be released and reacquired while the outgoing bytes and retry
owner survive. [Four-peer admission and replay controls](MULTIPEER-READS-20261130.md)

On the ESP32-S3 compiler target the fixed Constrained storage falls from 7,720
to 7,688 bytes, and the measured App falls from 28,752 to 28,720. The borrowed
serving future stays at 8,792 bytes. The frame reserved on entry to the
protected service's engine poll grows from 6,304 to 6,352 bytes, and its code
grows 1,014 bytes. The other measured engine poll grows 16 bytes of frame and
947 bytes of code. These static measurements leave whole-device peak memory
and CPU unsettled. At 03:51 UTC on November 30 the recorded CoAP, API and OTA
endpoints did not answer, the recorded hostname did not resolve, and Windows
reported zero serial ports. [Target and host receipts](DATAGRAM-SLOT-LAYOUT-20261130.json.gz)

The pinned ESPHome C fixture explicitly disables
`CONFIG_COAP_OSCORE_SUPPORT`. Its unprotected worker measurement remains
the physical C comparison. Enabling OSCORE and restoring a sender sequence
alone would still leave a different durability workload. Coaptic's device
service also restores its recipient replay checkpoint. The stock C setup
API documents a sender-sequence persistence callback. A protected device
comparison needs evidence of the receiver's recovery policy and its cost
on both sides. [Device results](OBSERVE-IDLE-20261130.md) · [libcoap 4.3.5 OSCORE setup](https://libcoap.net/doc/reference/4.3.5/man_coap_new_oscore_conf.html)

### Receive-only timing arms

The baseline is Coaptic `3ee127d99b2ab414f3d33ae6753cda2e149a781a`. The candidate changes only `src/storage/alloc_memory.rs`, with patch SHA-256 `b0875887c925e7b78911745935aa8d3b598f362160ec681a987b379d12cd5e05`. The core library and benchmark server were freshly built for both arms in the same path with the same native release profile, lockfile and fixture. The baseline’s executable load segments matched the earlier integrated fixture after build ID normalization. The candidate’s ELF changed, including .text from 922,776 to 923,144 bytes. ELF file size fell by 8,912 bytes. These are file-level results.

The benchmark ran one named host-control service on a buffered Tokio current-thread UDP runtime. Both arms used AllocMemory, one route, four RX and four TX datagram slots of 1,472 bytes, eight duplicate entries, four Observe entries, one RX body slot and two TX body slots. Body capacity was 1,024 or 4,096 bytes per slot for the respective fixture. Each server used the same pinned original spin client and each arm shared the same benchmark policy and separate-CON handler. The second baseline arm launched the identical binary again. Server and client were on separate fixed physical cores. Profiling was off. The receipt gives the exact ELF, source, driver and fixture hashes. [Machine-readable evidence](ALLOCATED-RX-20261130.json.gz)

Four rounds used two reversed order pairs for each of eight cells. Six subsequent order permutations covered the four cells with concerning initial estimates or large identical-arm spread. The broad trial verified 595,200 full reads and 2,572,800 datagrams in each direction across 96 windows. The focus verified 612,000 reads and 2,433,600 datagrams in each direction across 72 windows. Both completed eight independent wire checks before and after timing, verifying the empty request ACK and final response ACK for each separate block exchange. Timed windows verified full content, exact total datagrams and one active Call. Paced windows achieved 800 reads/s with zero dropped starts. The focus conserves the 6,400-read bound at 4 KiB. A prior incomplete focus pilot requested a 10,000-read 4 KiB window and the driver rejected it before launch at its 60,000 outbound datagram bound. Its nine preceding windows are excluded.

## Paired findings

Every number below is the median of the candidate minus the same-round mean of the two identical baseline arms. Process CPU is tick-accounted execution time; scheduled CPU is per-thread execution time summed within an endpoint. Both CPU columns give microseconds per verified read. Latencies are microseconds, rate is verified reads per second, and RSS is KiB. Capacity is one continuously active CON Call without pacing.

### Four-round matrix

| Bytes | Security | Load | Rate | p50 | p99 | Server process CPU | Server scheduled CPU | Client process CPU | Client scheduled CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | +0.002 | +0.77 | +8.42 | +2.34 | +0.51 | +2.34 | +0.78 | -33 | +11 |
| 64 | unprotected | capacity | -64.8 | 0.00 | -0.33 | +0.21 | +0.08 | 0.00 | -0.02 | +25 | -26 |
| 64 | OSCORE | 800 | +0.002 | -1.72 | +0.29 | -1.56 | -0.59 | 0.00 | -0.75 | -36 | +15 |
| 64 | OSCORE | capacity | -2340.4 | +1.47 | +2.50 | +0.63 | +0.63 | +0.83 | +0.78 | -43 | +10 |
| 4,096 | unprotected | 800 | 0.000 | +1.58 | +7.18 | +2.34 | +1.57 | +3.12 | +2.02 | -1 | -28 |
| 4,096 | unprotected | capacity | +2116.9 | -15.14 | -17.98 | -11.72 | -11.75 | -12.11 | -12.70 | -31 | +64 |
| 4,096 | OSCORE | 800 | 0.000 | +0.80 | -2.76 | +0.78 | +0.80 | -0.78 | +0.38 | +4 | -31 |
| 4,096 | OSCORE | capacity | -21.5 | -0.03 | -0.83 | +1.17 | +0.43 | 0.00 | +0.12 | +66 | +25 |

### Six-order follow-up

| Bytes | Security | Load | Rate | p50 | p99 | Server process CPU | Server scheduled CPU | Client process CPU | Client scheduled CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | 0.000 | -0.29 | -6.63 | -0.52 | -0.41 | 0.00 | -1.11 | +1 | -5 |
| 64 | OSCORE | capacity | -307.7 | +0.15 | -0.15 | +0.56 | +0.07 | 0.00 | +0.09 | +13 | +13 |
| 4,096 | unprotected | 800 | +0.001 | -0.23 | -1.38 | 0.00 | -0.39 | -0.52 | -0.22 | +50 | +13 |
| 4,096 | OSCORE | capacity | -133.3 | +0.75 | +3.62 | +0.78 | +1.30 | +0.39 | +0.80 | -67 | +17 |

Plain 4 KiB paced p99 increased 7.18 µs in the original matrix, with positive deltas in all four rounds. The 4.8k-read focus p99 moved −1.38 µs, with a 6.22 µs median absolute spread between identical baselines. The small OSCORE capacity throughput loss also shrank from −2,340 to −308 reads/s in the focus and stayed within the identical-arm spread in both cohorts. For unprotected 4 KiB capacity the broad throughput difference was smaller than the identical-arm spread, so it does not establish a speedup.

The focused 4 KiB OSCORE capacity server scheduled CPU cost increased 1.30 µs/read in five of six rounds, with identical-baseline median absolute spread of 0.73 µs/read. Its rate fell 133 reads/s against a null spread of 83 reads/s, and p99 rose 3.62 µs against a null spread of 2.62 µs. The broad matrix gave +0.43 µs/read, −22 reads/s and −0.83 µs p99 for the same cell. The focused CPU increase is worth preserving as a cost observation. The same cell’s paired server RSS moved +66 KiB in the matrix and −67 KiB in the focus. RSS and elapsed latency are process- and workload-level observations. The receipt keeps all per-window endpoint CPU, scheduler wait, RSS, p50, p99 and throughput data separately, along with identical-arm spread.

The isolated benchmark app was removed after hash-verified export.

## Combined allocated RX and pending layout

The final combined source `9129afa7ea730d9024b721bed2f890807dd06b34` was rebuilt against the same original `3ee127d99b2ab414f3d33ae6753cda2e149a781a` baseline. The fresh baseline ELF matches the baseline from the receive-only trial byte for byte. The combined ELF is `38cd9a0a3ac41e35e4236bda5cb75d57a97433e5f7d36ba7536f97df24d68a85`. Its .text grew from 922,776 to 923,640 bytes relative to baseline. The App, client, allocation options, capacities, security, wire checks and physical CPU placement stayed fixed.

The profiler-off cohort repeated all eight cells with four matched rounds, using all six orders for 4 KiB OSCORE capacity. It completed 102 windows, verified 633,600 reads and counted 2,880,000 datagrams in each direction. Separate from those totals, eight first and eight last wire checks verified both empty ACK identities. The reproduced binaries, source overlays and proof of fresh builds are identified by hash. [Combined-source receipt](ALLOCATED-RX-COMBINED-20261130.json.gz)

Values use the same paired median and units as above. Each row compares the combined candidate with the mean of two fresh launches of the identical baseline ELF.

| Bytes | Security | Load | Rate | p50 | p99 | Server process CPU | Server scheduled CPU | Client process CPU | Client scheduled CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | -0.003 | +0.38 | -18.81 | -0.78 | -1.04 | +1.56 | -0.81 | +64 | -17 |
| 64 | unprotected | capacity | +811.1 | +0.27 | -0.92 | -0.83 | -0.34 | -0.83 | -0.47 | +31 | -64 |
| 64 | OSCORE | 800 | +0.001 | -0.54 | +3.47 | 0.00 | -0.25 | +1.56 | +0.45 | -6 | +24 |
| 64 | OSCORE | capacity | -2121.9 | +0.40 | +0.05 | +1.46 | +1.18 | +1.25 | +1.15 | -20 | +14 |
| 4,096 | unprotected | 800 | +0.005 | -0.40 | +8.20 | 0.00 | +0.01 | 0.00 | +1.35 | -53 | +18 |
| 4,096 | unprotected | capacity | +413.9 | -11.81 | +12.63 | -5.08 | -4.96 | -5.08 | -5.41 | +55 | -32 |
| 4,096 | OSCORE | 800 | -0.001 | +2.27 | -1.37 | +3.91 | +3.24 | +3.12 | +2.50 | -28 | -19 |
| 4,096 | OSCORE | capacity | +14.4 | +0.25 | -4.85 | +1.17 | +0.11 | -0.39 | -0.09 | +35 | -7 |

In the six-order 4 KiB OSCORE capacity check, the paired server schedule time increased 0.11 µs/read, rate increased 14 reads/s, and p99 fell 4.85 µs. Identical-baseline median absolute spreads for these metrics were 1.93 µs/read, 596 reads/s and 13.96 µs. The candidate exceeded both controls’ scheduled CPU in three rounds and fell below both in one. The combined source did not reproduce the receive-only +1.9% CPU observation in that cell.

Two of the other cells merit preserving narrower observations. At 800 reads/s, the 4 KiB OSCORE server used 3.24 µs/read more scheduled CPU in the paired median, or about 2.3%, with positive differences in all four rounds and 2.30 µs/read identical-arm spread. The unprotected 4 KiB p99 increased 8.20 µs in the paired median, with positive differences in all four rounds and 6.05 µs identical-arm spread. Scheduled server CPU and p50 were near zero in that unprotected cell. Those results describe this finite cohort. With few matched rounds on one machine, capacity-rate swings between identical arms and multiple observed outcomes, the comparison does not establish a general speed change. The process RSS samples did not resolve a memory reduction.

## Direct comparison with libcoap

A separate cohort ran the exact final Coaptic ELF against the prebuilt libcoap fixture from `851533c3cf63d16984d370ce39d586ecb3694971`, using the same spin client, fixed cores, representation and established OSCORE settings. Libcoap used the fixture’s matched separate-CON handler for unprotected reads and the OSCORE peer for protected reads. Four paired repeats ran each arm first twice in each cell. The 64 timed windows verified 288,000 reads and 1,305,600 datagrams in each direction. The same separate preflight and final wire checks verified both empty ACK identities for every server, size and security configuration. [Direct peer receipt](ALLOCATED-RX-COMBINED-LIBCOAP-20261130.json.gz)

Each value gives the Coaptic and libcoap arm medians in that order. CPU, latency, rate and memory use the units above. The receipt also includes the four signed within-round differences and both run queues for every cell.

| Bytes | Security | Load | Rate | p50 | p99 | Server process CPU | Server scheduled CPU | Client process CPU | Client scheduled CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | 800 / 800 | 43.60 / 43.64 | 108.32 / 96.55 | 41.67 / 41.67 | 40.66 / 42.27 | 54.17 / 52.08 | 56.22 / 54.84 | 3,348 / 2,634 | 2,918 / 2,960 |
| 64 | unprotected | capacity | 41,295 / 37,399 | 23.28 / 26.07 | 39.21 / 40.03 | 21.25 / 25.00 | 21.86 / 24.65 | 23.12 / 26.25 | 24.22 / 26.74 | 3,382 / 2,654 | 2,942 / 2,972 |
| 64 | OSCORE | 800 | 800 / 800 | 45.76 / 48.95 | 95.89 / 91.95 | 41.67 / 43.75 | 43.37 / 46.72 | 54.17 / 56.25 | 57.02 / 58.89 | 3,426 / 2,818 | 2,916 / 2,966 |
| 64 | OSCORE | capacity | 38,903 / 35,234 | 24.47 / 27.03 | 44.20 / 48.88 | 23.12 / 25.00 | 23.43 / 26.09 | 25.00 / 27.50 | 25.71 / 28.38 | 3,380 / 2,896 | 2,920 / 2,870 |
| 4,096 | unprotected | 800 | 800 / 800 | 136.88 / 152.49 | 213.55 / 226.05 | 127.08 / 141.67 | 127.00 / 142.13 | 150.00 / 164.58 | 150.18 / 163.14 | 3,404 / 2,706 | 2,908 / 2,904 |
| 4,096 | unprotected | capacity | 11,822 / 9,947 | 80.68 / 99.82 | 125.86 / 144.96 | 78.85 / 93.27 | 78.79 / 94.21 | 85.58 / 101.92 | 86.05 / 101.75 | 3,438 / 2,708 | 2,994 / 2,982 |
| 4,096 | OSCORE | 800 | 800 / 800 | 161.30 / 182.42 | 250.70 / 278.88 | 139.58 / 158.33 | 142.83 / 161.30 | 172.92 / 191.67 | 174.79 / 193.47 | 3,370 / 2,758 | 2,950 / 2,912 |
| 4,096 | OSCORE | capacity | 11,443 / 11,021 | 91.68 / 89.23 | 140.86 / 125.00 | 77.88 / 78.85 | 78.18 / 79.21 | 88.46 / 90.38 | 88.78 / 90.73 | 3,412 / 2,834 | 2,928 / 2,926 |

Coaptic’s 64-byte capacity throughput was higher in all four pairs for both modes, with paired median advantages of 4,070 reads/s unprotected and 3,768 reads/s with OSCORE. At 4 KiB the medians favored Coaptic in each mode, while the four paired directions split two each way. Those short capacity windows leave the 4 KiB ordering unresolved. At 800 reads/s, Coaptic used less scheduled server CPU in every pair. Libcoap had lower 64-byte p99 medians in both modes, with a paired median difference of 11.77 µs in unprotected operation and 1.81 µs with OSCORE, in two and four pairs respectively. Coaptic had lower 4 KiB paced p99 in three pairs per mode. Coaptic’s server RSS was higher in every pair, with cell paired medians growing by roughly 0.49–0.73 MiB. The RSS differences describe these two benchmark processes.

All four ELF files from the combined and direct peer comparisons were exported privately and checked against their measured SHA-256 digests before the isolated benchmark app and its files were removed.

## Separate ACK lookup experiment

A separate Windows candidate cached the first matching pending slot. With 32
dense slots, the in-memory poll took about 617 ns per ACK, compared with 758 ns
on the baseline and 739 ns on a rebuild. This is elapsed time around a poll
on an in-memory transport. In the full UDP comparison, 144 windows verified
1,591,200 reads and included 6,163,200 datagrams in each direction. The
local saving did not produce a consistent CPU or throughput gain. At 800
unprotected 64-byte reads/s, p99 rose 2.54% with a 0.88% difference between
runs of the same executable. Five of six pairs had a higher p99.

The PID-only stack traces observed the ACK route infrequently and included
socket waits. They could not isolate its CPU cost. The cache also inherited
an ownership ambiguity when advanced callers retarget an unsent slot onto a
transmitted packet's endpoint and MID. The cache was rejected. Its source,
binary identities, in-memory timing, profiler-off reads, and observer controls
are separate from the datagram memory trials. [ACK experiment data](ACK-OWNER-TRIAL-20261130.json.gz)

## What the retransmission scan costs

The built-in pools scan for a due confirmable packet during engine polling.
At the Rust source level they construct a proposed retry while selecting a slot, then
reads the slot again to return its current owner. Only commit may advance
the timer. The compiler can remove unused parts of the proposed retry.
We tested two ways to separate selection and commit. Both kept
the original packet, endpoint, MID and timer across a refused commit, and
released the slot normally after give-up.

Each native Linux trial ran 144 profiler-off windows, covering 38,928,384
operations. A four-slot engine held one transmitted unacknowledged packet.
An early check ran one millisecond before expiry. A due check ran exactly at
expiry. The retry and give-up measurements include selection and commit.
Six orders compared the candidate with two launches of the identical base
executable. The reported change is the median in-round difference from
the mean of those controls. Batched elapsed time includes loop overhead.
The counter-only loop cost about 0.48 ns for a check and 1.5–1.9 ns for a
selection and commit. [Window data, executable identities and target builds](RETRY-OWNER-TRIALS-20261130.json.gz)

Returning the full owner from the first pass on `9129afa` made the early
check 3.08 ns slower on allocated storage and 3.28 ns slower on fixed
storage. Both lost in all six orders. Checking the resident timer before
loading the endpoint on `7c18495` reduced those changes to +0.25 ns and
−0.10 ns. At expiry, selection and retry commit together saved 6.37 ns and
5.92 ns respectively. The allocated early check was still slower than
both controls in five orders. The fixed due check was 0.61 ns slower,
against 0.39 ns between identical controls. In the ESP32-S3 object code
the endpoint load moved after the deadline check on both backends.
The two App poll frames stayed at 6,192 and 6,304 bytes.

We kept these changes out of the read server. A healthy exchange checks
for retries more often than it performs one. Neither trial demonstrated
lower server CPU per verified read. [Windows read profile](READ-MEMORY-WINDOWS-20261130.md)

## Receive-only candidate against libcoap

The candidate source is `7c1849521cf080e9050c87ac4f94f36f819f81d2`, tested separately from the experimental combined layout. Fresh release builds of the library and fixture produced Coaptic server ELF `5faca9889d6e9acf2a955b4664ec06fc7b8b25845cb8fa621872ba5d95c2cde9`. The comparison used the same stock libcoap fixture, pinned spin client, verified separate CON response and CPU placement described above. Four matched rounds used two reversed order pairs for libcoap, Coaptic and a second launch of the identical Coaptic ELF. There were 96 windows, 432,000 verified reads, 1,958,400 datagrams in each direction and no dropped starts. Independent first and last wire gates checked both empty ACKs for each size, peer and security mode. [Receive-only source and direct peer receipt](ALLOCATED-RX-ONLY-LIBCOAP-20261130.json.gz)

The table gives the medians of the named Coaptic and libcoap arms in that order. The receipt also gives the individual repeat medians and per-round differences between the mean of the Coaptic arms and libcoap, along with the identical-arm spread. Units follow the preceding comparisons.

| Bytes | Security | Load | Rate | p50 | p99 | Server process CPU | Server scheduled CPU | Client process CPU | Client scheduled CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | 800 / 800 | 43.12 / 42.51 | 108.31 / 90.25 | 37.50 / 41.67 | 40.62 / 41.15 | 52.08 / 52.08 | 54.91 / 54.34 | 3,428 / 2,672 | 2,894 / 2,926 |
| 64 | unprotected | capacity | 41,883 / 37,470 | 22.94 / 26.12 | 39.21 / 42.21 | 21.25 / 23.75 | 21.72 / 24.63 | 23.12 / 26.25 | 23.88 / 26.69 | 3,390 / 2,620 | 2,964 / 2,892 |
| 64 | OSCORE | 800 | 800 / 800 | 47.44 / 47.94 | 100.69 / 106.38 | 41.67 / 43.75 | 43.12 / 45.57 | 58.33 / 58.33 | 60.62 / 61.47 | 3,380 / 2,888 | 2,916 / 2,894 |
| 64 | OSCORE | capacity | 39,278 / 35,714 | 24.49 / 26.81 | 43.64 / 46.82 | 22.50 / 25.00 | 23.22 / 25.81 | 25.00 / 27.50 | 25.46 / 28.00 | 3,368 / 2,832 | 2,942 / 2,942 |
| 4,096 | unprotected | 800 | 800 / 800 | 135.31 / 151.07 | 211.95 / 225.99 | 125.00 / 141.67 | 126.34 / 142.79 | 145.83 / 162.50 | 146.97 / 163.86 | 3,446 / 2,714 | 2,930 / 2,916 |
| 4,096 | unprotected | capacity | 12,469 / 11,103 | 77.62 / 83.82 | 125.31 / 142.74 | 73.08 / 83.65 | 73.33 / 83.56 | 79.81 / 90.38 | 80.19 / 90.09 | 3,428 / 2,798 | 2,956 / 2,952 |
| 4,096 | OSCORE | 800 | 800 / 800 | 163.04 / 180.48 | 247.23 / 266.54 | 143.75 / 158.33 | 144.91 / 158.44 | 172.92 / 187.50 | 174.50 / 190.64 | 3,402 / 2,932 | 2,900 / 2,944 |
| 4,096 | OSCORE | capacity | 12,860 / 11,060 | 75.24 / 88.83 | 108.25 / 122.78 | 68.27 / 78.85 | 68.70 / 78.67 | 76.92 / 90.38 | 77.75 / 90.40 | 3,382 / 2,798 | 2,950 / 2,912 |

At 64-byte capacity the within-round rate gap favored both Coaptic arms in three of four unprotected rounds and all four OSCORE rounds. Paired median advantages were 4,620 and 3,322 reads/s, against identical-arm spreads of 570 and 709 reads/s. For 4 KiB capacity the paired median rate advantages were smaller than the spreads between Coaptic repeats in both modes, which leaves those capacity rankings uncertain. At 800 reads/s libcoap’s 64-byte unprotected p99 was lower than both Coaptic arms in every round, with a 17.30 µs paired median gap. Both 4 KiB paced cells used less scheduled server CPU on Coaptic in every comparable round, and their paired median p99 favored Coaptic by 14.30 µs unprotected and 15.74 µs with OSCORE. Server RSS was higher for each Coaptic repeat in every matched comparison. The paired median gaps range from 0.48 to 0.72 MiB across cells.

### Receive-only 4 KiB OSCORE capacity follow-up

The earlier RX-only matrix suggested a small scheduled CPU cost at 4 KiB OSCORE capacity. A fresh six-order follow-up compared the receive-only ELF and its identical repeat against the pre-memory `3ee127d` baseline. It verified 115,200 reads and 921,600 datagrams in each direction with the same fixture and two independent wire gates at each boundary. [Focused comparison receipt](ALLOCATED-RX-ONLY-OSCORE-FOCUS-20261130.json.gz)

The mean of the two RX arms used 0.98 µs/read more scheduled server CPU in the paired median, about 1.4%. Both RX launches used more scheduled CPU in five of six rounds. The median absolute difference between identical RX launches was 1.24 µs/read. Rate fell 160 reads/s in the paired median, about 1.25%, with both RX launches lower in five rounds and identical-arm spread of 104 reads/s. The p50 difference was +0.87 µs and the p99 difference was +0.69 µs. p99 split three rounds each way and its identical-arm spread was 1.87 µs. Scheduled client CPU also increased by 1.01 µs/read. Together with the prior focused result, this supports a small capacity cost in this specific workload. The process-level samples do not identify its cause or resolve a resident memory change.
