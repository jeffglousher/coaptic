# Retained request paths and occupied body transfers

## Fixed-capacity Call memory

A plain Call needs its original static path segments for later packets. A Call with a canonical request, such as a FETCH, Observe or custom-option request, already owns its ordered Uri-Path and Uri-Query options. The candidate puts the plain path alongside the plain queries. A canonical Call borrows both sets of URI options from its existing encoded request. The method, endpoint including its OSCORE association, path boundaries, query order, duplicate queries and empty queries still participate in the same comparisons and follow-up encodings.

The table measures the complete inline App with 0, 1, 4 and 32 configured Calls. Fixed pools, routes, features and compiler flags match within each pair. Each cell gives **before → after**, in bytes. Equal sizes at zero Calls distinguish the per-Call saving from a change in shared App storage.

| Target ABI | 0 Calls | 1 Call | 4 Calls | 32 Calls | Bytes saved per Call |
| --- | ---: | ---: | ---: | ---: | ---: |
| Windows x86-64 | 9,368 → 9,368 | 10,960 → 10,824 | 15,736 → 15,192 | 60,312 → 55,960 | 136 |
| ESP32-S3 Xtensa | 8,808 → 8,808 | 10,336 → 10,264 | 14,904 → 14,616 | 57,576 → 55,272 | 72 |

The Xtensa values come from target-compiled object layouts. Physical-device latency, CPU and throughput require a board run. Earlier query ownership work is the baseline for these figures. [Prior memory and throughput comparison](BLOCK-RANGES-AND-CALL-MEMORY-20261129.md)

## Testing a borrow of the server's transfer metadata

A separate server candidate projected fields from resident TX body transfers. The original code returned the transfer by value even when the caller only needed its slot ID. The candidate lent the metadata from the built-in fixed and allocated pools, kept a copy fallback for custom backends, and selected only the fields needed across an asynchronous send.

The controlled Windows experiment kept a second body slot available in both builds. Half the cells held one unrelated live representation in the other slot, forcing lookup against occupied state. Four paired orders per cell verified 1,004,800 reads. The server, client, fixed pool sizes, separate confirmable exchange and packet counts matched within each pair. A 4 KiB operation includes all four blocks. All rows below are at capacity. Each cell gives **original → projected** medians.

| Security | Body | Other body held | Server CPU µs/read | Client CPU µs/read | Median latency µs | p99 latency µs | Verified reads/s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 B | No | 24.09 → 24.41 | 23.76 → 24.41 | 22.9 → 23.3 | 47.5 → 47.7 | 41,467 → 40,808 |
| Unprotected | 64 B | Yes | 24.09 → 23.76 | 24.41 → 23.76 | 23.1 → 22.9 | 48.6 → 41.9 | 40,908 → 42,034 |
| Unprotected | 4 KiB | No | 99.24 → 97.13 | 100.30 → 99.24 | 96.8 → 98.2 | 145.1 → 150.3 | 10,047 → 9,980 |
| Unprotected | 4 KiB | Yes | 98.18 → 100.30 | 98.18 → 100.30 | 96.4 → 98.9 | 140.5 → 129.0 | 10,176 → 9,991 |
| Established OSCORE | 64 B | No | 28.65 → 26.69 | 28.65 → 27.34 | 26.6 → 25.9 | 59.5 → 52.5 | 35,212 → 36,534 |
| Established OSCORE | 64 B | Yes | 27.34 → 30.92 | 27.67 → 30.92 | 26.5 → 27.0 | 56.6 → 68.1 | 36,275 → 32,284 |
| Established OSCORE | 4 KiB | No | 115.08 → 116.13 | 117.19 → 118.24 | 114.7 → 115.2 | 162.7 → 171.1 | 8,546 → 8,466 |
| Established OSCORE | 4 KiB | Yes | 118.24 → 121.41 | 118.24 → 122.47 | 115.0 → 115.3 | 178.0 → 236.9 | 8,472 → 8,196 |

The projected version lost small protected throughput in all four occupied-slot pairs. The blockwise protected p99 was higher in all four occupied-slot pairs. We rejected the implementation. Borrowing more fields in source gave no guarantee about machine code or whole-read cost. Projected median server working sets spanned 6.09–6.28 MiB across these cells, and the client spanned 5.03–5.21 MiB.

## Verified client traffic

The plain request used one path segment. The canonical request (marked *query*) used four path segments, eight ordered query values at the 256-byte total bound and elective option 65000. The fixed server required the selected route, query sequence and custom option. Each client verified the body and ETag. Each 64-byte read required two datagrams in each direction, including the empty acknowledgments. Each 4 KiB read required eight in each direction. Both security modes used the same bounded service capacities across arms.

The first 64 capacity windows alternated the original client and the path-storage change, completing 1,004,800 verified reads. Each table cell below is **original / path-storage change**. CPU and latency are per complete verified read. Working sets cover the two processes separately. The median of each window's p99 is the tail metric.

| Request | Mode | Bytes | Load | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Reads/s | Server WS MiB | Client WS MiB |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| plain | oscore | 4096 | Capacity | 114.02 / 114.02 | 114.02 / 114.02 | 112.65 / 112.30 | 149.95 / 162.15 | 8,752 / 8,738 | 6.25 / 6.26 | 5.11 / 5.13 |
| plain | oscore | 64 | Capacity | 28.32 / 25.72 | 28.32 / 25.72 | 26.75 / 24.50 | 53.45 / 32.45 | 35,566 / 38,895 | 6.19 / 6.19 | 5.22 / 5.22 |
| plain | unprotected | 4096 | Capacity | 97.13 / 97.13 | 97.13 / 97.13 | 95.00 / 95.95 | 138.15 / 137.15 | 10,359 / 10,249 | 6.14 / 6.15 | 5.03 / 5.05 |
| plain | unprotected | 64 | Capacity | 23.11 / 23.44 | 23.11 / 23.11 | 22.55 / 22.65 | 30.15 / 29.10 | 42,894 / 43,106 | 6.08 / 6.08 | 5.13 / 5.15 |
| query | oscore | 4096 | Capacity | 130.91 / 133.02 | 130.91 / 133.02 | 128.85 / 128.65 | 195.00 / 217.75 | 7,643 / 7,534 | 6.30 / 6.30 | 5.12 / 5.13 |
| query | oscore | 64 | Capacity | 29.30 / 29.30 | 29.30 / 29.30 | 29.00 / 28.90 | 41.75 / 36.05 | 33,899 / 34,228 | 6.24 / 6.23 | 5.21 / 5.22 |
| query | unprotected | 4096 | Capacity | 101.35 / 102.41 | 101.35 / 102.41 | 99.75 / 99.85 | 130.80 / 179.60 | 9,874 / 9,853 | 6.17 / 6.17 | 5.04 / 5.04 |
| query | unprotected | 64 | Capacity | 25.72 / 24.74 | 25.72 / 25.39 | 24.10 / 23.60 | 42.65 / 41.20 | 39,188 / 40,046 | 6.11 / 6.11 | 5.13 / 5.14 |

The unprotected 4 KiB query p99 increased in the initial comparison. Six additional rounds rotated the original executable, an identical repeat and the path-storage executable through all six orders. Ninety windows verified 486,000 reads. In the targeted 4 KiB query cell, the higher tail repeated against the first baseline in five of six pairs. In the paced cells six scheduled send periods were missed across the cohort. Every attempted operation completed. Each cell below is **original / identical original / path-storage change**.

| Request | Mode | Bytes | Load | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Reads/s |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| plain | unprotected | 4096 | Capacity | 102.41 / 99.24 / 98.18 | 102.41 / 99.24 / 98.18 | 97.10 / 97.15 / 96.10 | 186.60 / 172.80 / 149.95 | 9,892 / 10,001 / 10,140 |
| query | oscore | 4096 | Capacity | 130.91 / 134.08 / 130.91 | 133.02 / 134.08 / 131.97 | 129.95 / 130.45 / 128.95 | 206.60 / 190.90 / 195.95 | 7,524 / 7,484 / 7,602 |
| query | oscore | 64 | 800 | 39.06 / 48.83 / 35.81 | 55.34 / 68.36 / 32.55 | 63.50 / 67.65 / 58.58 | 109.85 / 112.25 / 116.95 | 800 / 800 / 800 |
| query | unprotected | 4096 | Capacity | 102.41 / 101.35 / 102.41 | 102.41 / 101.35 / 102.41 | 100.45 / 100.45 / 100.20 | 170.45 / 168.80 / 186.30 | 9,727 / 9,765 / 9,708 |
| query | unprotected | 64 | 800 | 58.59 / 61.85 / 45.57 | 74.87 / 81.38 / 74.87 | 60.25 / 58.60 / 54.40 | 107.05 / 104.80 / 103.05 | 800 / 800 / 800 |

## Ordering the next block request

The first path-storage version inserted retained URI options after the block selectors. The option builder keeps its output sorted and can repeatedly shift later entries. A third implementation merges fresh selectors into canonical wire order and emits plain URI options in order. A six-order trial tested the original, the smaller Call and the smaller Call with ordered follow-ups. A separate fixed server verified each request shape. The source and executable digests for all six clients are in the receipt.

Each cell gives **original / smaller Call / ordered follow-ups**. All 144 capacity windows validated the same packet counts and completed 2,260,800 reads. The server and reply bodies stayed fixed while the client varied.

| Request | Mode | Bytes | Load | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Reads/s | Server WS MiB | Client WS MiB |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| plain | oscore | 4096 | Capacity | 116.13 / 117.19 / 116.13 | 116.13 / 118.24 / 116.13 | 113.20 / 115.40 / 112.40 | 164.90 / 186.20 / 195.85 | 8,605 / 8,407 / 8,607 | 6.26 / 6.25 / 6.26 | 5.13 / 5.13 / 5.13 |
| plain | oscore | 64 | Capacity | 26.37 / 27.02 / 26.04 | 26.69 / 27.67 / 26.04 | 24.90 / 25.30 / 24.70 | 54.20 / 47.25 / 38.90 | 37,077 / 36,574 / 38,471 | 6.19 / 6.19 / 6.19 | 5.22 / 5.23 / 5.21 |
| plain | unprotected | 4096 | Capacity | 98.18 / 98.18 / 97.13 | 97.13 / 99.24 / 97.13 | 95.95 / 96.05 / 95.70 | 149.30 / 170.85 / 120.00 | 10,120 / 10,161 / 10,297 | 6.15 / 6.15 / 6.15 | 5.04 / 5.04 / 5.04 |
| plain | unprotected | 64 | Capacity | 24.09 / 24.09 / 24.09 | 24.09 / 24.41 / 24.41 | 22.95 / 23.15 / 22.90 | 38.30 / 40.15 / 46.95 | 42,083 / 41,463 / 41,564 | 6.09 / 6.08 / 6.08 | 5.14 / 5.14 / 5.13 |
| query | oscore | 4096 | Capacity | 128.80 / 130.91 / 127.74 | 128.80 / 130.91 / 126.69 | 126.50 / 128.55 / 127.65 | 177.75 / 182.45 / 165.05 | 7,788 / 7,677 / 7,758 | 6.29 / 6.29 / 6.29 | 5.11 / 5.12 / 5.13 |
| query | oscore | 64 | Capacity | 29.95 / 29.95 / 29.95 | 30.27 / 29.95 / 30.27 | 29.60 / 30.05 / 29.90 | 50.50 / 39.20 / 46.30 | 33,034 / 32,896 / 32,936 | 6.24 / 6.23 / 6.23 | 5.21 / 5.21 / 5.22 |
| query | unprotected | 4096 | Capacity | 101.35 / 101.35 / 104.52 | 101.35 / 101.35 / 104.52 | 99.50 / 100.45 / 102.00 | 169.05 / 119.95 / 159.60 | 9,816 / 9,879 / 9,575 | 6.17 / 6.17 / 6.18 | 5.03 / 5.04 / 5.04 |
| query | unprotected | 64 | Capacity | 24.09 / 24.09 / 24.74 | 24.09 / 24.09 / 24.74 | 23.30 / 23.20 / 23.60 | 31.80 / 40.80 / 31.95 | 41,496 / 41,400 / 40,356 | 6.11 / 6.12 / 6.11 | 5.13 / 5.14 / 5.14 |

The fully sorted reconstruction increased CPU in the unprotected four-segment 4 KiB query workload. Median client CPU rose from 101.35 to 104.52 µs/read and throughput fell from 9,816 to 9,575 reads/s. Its lower tail for the plain unprotected 4 KiB read did not offset that regression.

## Retaining the encoder's option boundary

The final candidate keeps the byte offset where options end when a canonical request is first encoded. Follow-ups and Observe identity comparisons can borrow the exact option and payload slices. The change also lets a plain request write its static segments and packed queries directly. This avoids reconstructing known options and structurally decoding a locally generated message to rediscover its bounds. Retransmission still sends the stored packet. The new test covers an empty FETCH body and 0xff bytes in both an option value and the FETCH payload. A canonical root request can visit low-number options while looking for URI options. All 1,739 full-feature tests and 1,069 no-default-feature tests passed, including refusal, duplicate, retry, cancellation, expiry and reuse. Strict Clippy passed in both configurations.

On both target ABIs, the final App layout matched the smaller values in the first table at every Call capacity. A test-only counter observed 64 classic and Q-Block FETCH follow-ups across sync, async, protected and unprotected modes. Each build inserted 708 options. The original implementation shifted existing entries 528 times, the initial smaller Call 724 times, the fully sorted version zero times and the final version 196 times. These counts cover bounded metadata entries and do not measure time or copied payload bytes. Every throughput window below ran without these counters.

The six-order comparison used two identical baseline binaries and the final candidate. The 144 capacity windows completed 2,260,800 reads. Each cell gives **original / identical original / final candidate**.

| Request | Mode | Bytes | Load | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Reads/s | Server WS MiB | Client WS MiB |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| plain | oscore | 4096 | Capacity | 116.13 / 116.13 / 115.08 | 117.19 / 118.24 / 116.13 | 114.25 / 114.50 / 114.10 | 165.40 / 213.25 / 170.30 | 8,603 / 8,383 / 8,553 | 6.25 / 6.26 / 6.25 | 5.13 / 5.13 / 5.11 |
| plain | oscore | 64 | Capacity | 26.04 / 26.69 / 26.04 | 26.04 / 26.69 / 26.04 | 24.80 / 25.15 / 24.75 | 33.75 / 46.70 / 33.10 | 38,106 / 37,476 / 38,530 | 6.19 / 6.19 / 6.18 | 5.22 / 5.22 / 5.21 |
| plain | unprotected | 4096 | Capacity | 97.13 / 100.30 / 98.18 | 97.13 / 100.30 / 98.18 | 95.70 / 97.30 / 96.15 | 146.10 / 163.10 / 148.50 | 10,249 / 10,026 / 10,162 | 6.15 / 6.15 / 6.15 | 5.04 / 5.04 / 5.04 |
| plain | unprotected | 64 | Capacity | 24.09 / 23.76 / 24.09 | 24.09 / 23.76 / 24.09 | 22.90 / 23.05 / 22.90 | 47.90 / 31.00 / 49.05 | 41,827 / 42,205 / 41,055 | 6.08 / 6.08 / 6.08 | 5.14 / 5.13 / 5.13 |
| query | oscore | 4096 | Capacity | 129.86 / 127.74 / 127.74 | 129.86 / 128.80 / 129.86 | 127.80 / 127.40 / 125.95 | 174.15 / 186.05 / 219.85 | 7,727 / 7,670 / 7,706 | 6.29 / 6.29 / 6.29 | 5.11 / 5.11 / 5.13 |
| query | oscore | 64 | Capacity | 29.95 / 29.30 / 29.62 | 29.95 / 29.62 / 29.95 | 29.85 / 29.45 / 29.40 | 37.10 / 36.60 / 38.35 | 33,437 / 33,869 / 33,762 | 6.23 / 6.23 / 6.23 | 5.21 / 5.21 / 5.23 |
| query | unprotected | 4096 | Capacity | 103.46 / 101.35 / 99.24 | 103.46 / 101.35 / 99.24 | 100.45 / 99.75 / 98.75 | 185.10 / 182.90 / 124.20 | 9,651 / 9,848 / 10,026 | 6.18 / 6.17 / 6.17 | 5.03 / 5.03 / 5.04 |
| query | unprotected | 64 | Capacity | 24.09 / 24.09 / 24.09 | 24.09 / 24.09 / 24.09 | 23.30 / 23.40 / 23.20 | 31.40 / 30.20 / 32.80 | 41,543 / 41,751 / 41,758 | 6.11 / 6.11 / 6.12 | 5.13 / 5.13 / 5.14 |

For unprotected four-segment blockwise reads, the candidate beat the mean of the two original runs on throughput and p99 in all six rounds. Median paired changes were +135 reads/s and −24.8 µs at p99. Identical runs differed by 315 reads/s and 22.9 µs, respectively, so the fixed Call-memory saving is a stronger general result than the throughput difference. For the same protected workload the candidate's median latency fell in every round, but p99 rose in four. Small plain unprotected p99 also warranted a check.

## Independent tail controls

Six new order permutations tested those two cells at capacity and 800/s. Seventy-two windows verified 680,400 reads. At capacity the protected query p99 increased by a median 10.6 µs relative to the within-round mean of the two original runs, which differed by 15.7 µs. At 800/s its p99 decreased in all six rounds. The initial small unprotected capacity p99 increase reversed in this control. Its paced p99 rose by 2.7 µs in the median pair, while two identical runs differed by 1.0 µs. All attempted reads completed, with thirteen missed pacing periods across the timed windows. This leaves some tail variation and supports keeping the change for its repeatable memory and redundant-work reductions. It does not qualify a universal latency or throughput win.

| Request | Mode | Bytes | Load | Server CPU µs | Client CPU µs | p50 µs | p99 µs | Reads/s | Server WS MiB | Client WS MiB |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| plain | unprotected | 64 | 800 | 56.15 / 61.04 / 36.62 | 61.04 / 53.71 / 51.27 | 63.20 / 63.55 / 63.92 | 101.70 / 103.40 / 106.40 | 800 / 800 / 800 | 6.09 / 6.09 / 6.09 | 4.99 / 4.99 / 4.98 |
| plain | unprotected | 64 | Capacity | 23.44 / 23.44 / 23.44 | 23.76 / 23.76 / 23.44 | 22.90 / 22.85 / 23.00 | 38.55 / 39.75 / 32.05 | 42,025 / 41,528 / 42,169 | 6.09 / 6.09 / 6.08 | 5.13 / 5.14 / 5.13 |
| query | oscore | 4096 | 800 | 192.87 / 158.69 / 185.55 | 200.20 / 163.57 / 180.66 | 178.22 / 174.97 / 175.45 | 346.20 / 347.00 / 336.30 | 800 / 800 / 800 | 6.30 / 6.30 / 6.30 | 5.08 / 5.08 / 5.11 |
| query | oscore | 4096 | Capacity | 128.80 / 129.86 / 127.74 | 127.74 / 129.86 / 127.74 | 126.85 / 127.45 / 125.90 | 179.35 / 194.45 / 201.90 | 7,732 / 7,684 / 7,796 | 6.29 / 6.30 / 6.29 | 5.11 / 5.11 / 5.13 |

The receipt retains per-window process CPU, cycles, throughput, working sets, private bytes and latency statistics. The final controls also retain the slowest 2% of latency samples per window. A preliminary control launch overlapped the build lane and its results were discarded before the six-order control began.

[Window values, source and executable digests, and target layouts](CALL-PATHS-AND-TRANSFER-METADATA-20261129.json.gz)
