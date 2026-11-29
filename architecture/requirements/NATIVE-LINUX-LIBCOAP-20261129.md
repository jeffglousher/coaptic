# Coaptic and libcoap on native Linux

The Home Assistant x86-64 host ran the merged Coaptic `c432b62` server and stock libcoap `851533c` with mbedTLS. Each timed pairing used the same Rust client executable and the same CPU placement. The server ran on CPU 4 and the client on CPU 6. Eight independent wire checks covered each server, security mode and body size. Each block used one confirmable request, an empty ACK, a separate confirmable data response and the client's empty ACK. A 4 KiB read repeated that sequence four times. Every timed window also checked both packet counts and the verified representation.

## Direct comparison

Each cell gives **Coaptic / libcoap**. The client and server CPU columns are separate process times per complete verified read. RSS is resident memory measured at the end of the window. The four alternating pairs per cell completed 380,800 reads. The same-hash C executable was reproduced by the native build. Both servers reached 800 reads/s in every paced cell.

| Load | Security | Body bytes | Verified reads/s | Server CPU µs/read | Client CPU µs/read | Median latency µs | p99 latency µs | Server RSS MiB | Client RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Capacity | Unprotected | 64 | 63,936 / 58,571 | 13.8 / 15.0 | 15.0 / 15.8 | 15.1 / 16.5 | 24.7 / 25.6 | 5.58 / 2.63 | 2.93 / 2.92 |
| Capacity | Unprotected | 4096 | 12,773 / 12,992 | 74.1 / 70.4 | 80.6 / 75.9 | 78.4 / 70.8 | 109.9 / 113.9 | 5.79 / 2.64 | 2.82 / 2.88 |
| Capacity | OSCORE | 64 | 39,307 / 42,374 | 22.5 / 21.7 | 25.0 / 23.3 | 24.2 / 22.5 | 41.9 / 38.5 | 5.65 / 2.74 | 2.91 / 2.93 |
| Capacity | OSCORE | 4096 | 12,626 / 10,244 | 68.5 / 85.2 | 78.7 / 97.2 | 75.7 / 90.8 | 114.8 / 140.5 | 5.72 / 2.69 | 2.89 / 2.86 |
| 800/s | Unprotected | 64 | 800 / 800 | 37.5 / 39.1 | 53.1 / 53.1 | 44.4 / 43.5 | 88.5 / 93.5 | 5.69 / 2.59 | 2.87 / 2.83 |
| 800/s | Unprotected | 4096 | 800 / 800 | 125.0 / 140.6 | 145.3 / 162.5 | 136.4 / 151.9 | 218.1 / 230.3 | 5.61 / 2.61 | 2.85 / 2.85 |
| 800/s | OSCORE | 64 | 800 / 800 | 43.8 / 45.3 | 59.4 / 56.2 | 47.8 / 48.0 | 102.2 / 104.1 | 5.76 / 2.71 | 2.85 / 2.90 |
| 800/s | OSCORE | 4096 | 800 / 800 | 142.2 / 157.8 | 170.3 / 189.1 | 162.2 / 180.6 | 249.6 / 271.0 | 5.77 / 2.89 | 2.85 / 2.84 |

At capacity, Coaptic served more small unprotected reads in all four pairs and more protected blockwise reads in three. The broad table puts C ahead on small OSCORE and unprotected blockwise throughput when taking each arm's median separately. Small OSCORE nevertheless favored Coaptic in three of the four individual pairs. A second run addressed this sensitivity to order and host conditions.

## Capacity controls for the two apparent C leads

Six rounds permuted the C server and two copies of the identical Rust server executable through every possible order. Each round paired C with the mean of its two Rust measurements. The same client, source revisions, executable hashes, CPU placement, 32 warmups and packet counts were verified. An additional 313,200 reads completed. Linux per-thread scheduling counters measured execution time and time runnable in the scheduler queue for each process.

| Workload | Median paired reads/s gained by Coaptic | Median absolute difference between identical Rust runs, reads/s | Server / client CPU saved, µs/read | Server / client scheduled time saved, µs/read | Median / p99 latency reduction, µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 B, established OSCORE | 4,439 | 605 | 1.67 / 0.83 | 1.54 / 1.42 | 1.29 / 0.43 |
| 4 KiB, unprotected | 1,381 | 206 | 6.48 / 7.41 | 6.35 / 6.63 | 6.24 / 4.82 |

Coaptic served more reads and used less CPU in both processes in all six control rounds for each workload. Median paired scheduler-queue differences were at most 0.015 µs/read. Waiting for the network or the next pacing deadline falls outside both the scheduled and runnable-queue clocks. The small protected p99 difference was close to the repeat noise of 0.36 µs. Absolute throughput changed across cohorts even for identical executable hashes. The paired results, both cohorts and their differences are retained. [Window and wire receipts](NATIVE-LINUX-LIBCOAP-20261129.json.gz)

## Process memory

The Rust server retained about 2.9 to 3.0 MiB more RSS in the two control cells. In the broad run, median server RSS across 32 windows per implementation was 5.684 MiB for Rust and 2.689 MiB for C, both immediately after warmup and after the timed work. The resident memory Linux reported in the shared field was 5.277 and 2.494 MiB, respectively. Per-window RSS minus that field had medians of 0.402 and 0.188 MiB. These aggregate OS counters cover the full process. The separate inline Rust App was 14,112 bytes including the buffered adapter, and the future borrowing the App was 11,872 bytes.

This comparison uses a portable buffered Tokio UDP server on Linux. The earlier Linux comparison used the direct adapter. Each fixture includes its own runtime and allocation strategy. The original-project CPU target uses a comparison against `b8f44fa`. [Original-project comparison](BLOCK-RANGES-AND-CALL-MEMORY-20261129.md)

A separate process-local `smaps` experiment attributed the resident pages. Sixteen windows verified 128 reads apiece after 32 warmups. Snapshots of both processes at both boundaries gave 64 measurements against the same three executable hashes. The table gives median server RSS in KiB after the reads. Medians by mapping group can differ slightly from the median whole-process total.

| Mapping | Coaptic KiB | libcoap KiB |
| --- | ---: | ---: |
| Main executable | 3,620 | 328 |
| Shared libraries | 2,060 | 2,256 |
| Heap | 90 | 22 |
| Stack | 136 | 16 |
| Anonymous VMAs | 52 | 60 |
| Other | 8 | 8 |
| **Whole-process RSS** | **5,916** | **2,684** |

Median proportional set size was 4,679.5 KiB for Coaptic and 1,718.5 KiB for libcoap. Median private dirty memory was 414 and 192 KiB. Most of the RSS difference came from pages mapped from the main executable. Median RSS was stable between the warm and final samples. The ELF load segments contained 9,002,956 file-backed bytes for the Rust benchmark and 339,125 for the C benchmark. Each file also contains debug information. Mapping-level data identifies the executable as the dominant owner, but does not identify the specific functions resident on each page. The C fixture statically linked libcoap, and both processes also mapped shared libraries.

## One configured Linux server

The general benchmark executable links multiple service configurations. To measure what this costs, a second executable retained the selected HostControl server and omitted the command-line entry points for unused profiles, transports and peers. It used the same current-thread Tokio runtime, buffered UDP adapter, allocated Default pools, handler and OSCORE choice. Capacities stayed at four RX and four TX datagrams, eight duplicate entries, four Observe entries, one RX body and two TX bodies. Both Rust servers reported a 14,112-byte inline App and an 11,872-byte driver future. The generic benchmark accepts additional CLI selections. This experiment changes only the fixture.

The original Rust server, C server and fixed client reproduced their earlier binary hashes. Twelve wire checks verified both empty ACKs and the matching confirmable messages. Two reversed rounds verified 3,072 reads in 24 memory windows and another 153,600 reads in 24 throughput windows with memory-map sampling off. The comparison below uses medians after the verified reads, in KiB except for ELF code size.

| Quantity | General Rust benchmark | One configured Rust server | libcoap |
| --- | ---: | ---: | ---: |
| ELF .text, bytes | 7,668,796 | 930,776 | 238,443 |
| Server RSS, KiB | 5,822 | 3,394 | 2,754 |
| Server PSS, KiB | 4,628 | 2,178.5 | 1,753.5 |
| Executable RSS, KiB | 3,556 | 1,096 | 328 |
| Private dirty, KiB | 412 | 362 | 192 |
| Heap RSS, KiB | 90 | 90 | 22 |
| Stack RSS, KiB | 134 | 136 | 16 |

Selecting just the measured server removed 2,428 of the 3,068 KiB RSS difference (79%) and 2,449.5 of the 2,874.5 KiB PSS difference (85%). Heap RSS stayed at 90 KiB. The remaining whole-process gap is 640 KiB RSS or 425 KiB PSS. That residual includes differences in executable text, runtime, stack, allocator and protocol state. This result explains a bias in the full-fixture memory comparison. It does not reduce the library's pool memory or establish a minimum deployment size.

These short capacity checks give **general Rust / one configured Rust / libcoap**. CPU and latency are per complete verified read in microseconds. Only two orders were run. Use the larger cohorts above for throughput conclusions.

| Mode | Bytes | Verified reads/s | Server CPU µs | Client CPU µs | Median latency µs | p99 latency µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| oscore | 4096 | 12,657 / 12,717 / 9,917 | 68.75 / 68.75 / 81.25 | 78.91 / 77.34 / 100.78 | 76.25 / 75.62 / 101.08 | 114.99 / 112.38 / 134.46 |
| oscore | 64 | 56,840 / 57,858 / 54,217 | 14.06 / 14.06 / 16.41 | 16.41 / 15.62 / 17.19 | 16.73 / 16.77 / 17.88 | 30.14 / 26.51 / 27.11 |
| unprotected | 4096 | 15,238 / 15,253 / 13,757 | 59.38 / 58.59 / 66.41 | 64.84 / 64.06 / 72.66 | 63.29 / 63.64 / 70.58 | 92.37 / 88.60 / 96.71 |
| unprotected | 64 | 63,308 / 63,466 / 57,765 | 14.06 / 13.28 / 14.84 | 14.84 / 14.06 / 16.41 | 15.26 / 14.94 / 16.54 | 24.43 / 26.83 / 26.58 |

The receipt includes every window, the source diff for the single-service fixture and all executable hashes. [Comparison and memory receipts](NATIVE-LINUX-LIBCOAP-20261129.json.gz)
