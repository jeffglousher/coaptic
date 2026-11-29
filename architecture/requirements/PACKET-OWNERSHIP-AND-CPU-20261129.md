# What the Windows server spends on a separate read

The server sends two datagrams for each confirmable block. A 64-byte read produces an empty acknowledgment and a separate data response. A 4 KiB read repeats that exchange four times. The client acknowledges every data response. This study counts the complete, verified read as one operation.

## Running and waiting

The Windows ledger uses the server worker's thread-cycle counter and elapsed time on a single-thread Tokio runtime. It starts each packet at receive return, marks dispatch and handler boundaries, and records every send poll and its result. A pending poll ends the measured interval. The ledger excludes time parked for the next incoming packet. Socket send intervals include kernel execution charged to this thread. Time outside the marked portions, including receive syscalls and runtime scheduling, remains in the whole-process measurements.

The separate and piggyback preflights accounted for each received request, Block2 follow-up, accepted data send, and empty ACK. The 48 profiling windows verified 264,000 reads. The two timed orders used three server configurations: the stock release, the metered release with collection disabled, and that same release with collection enabled. The executable identifiers and the calibration for each window are in the [source and measurement receipt](PACKET-OWNERSHIP-AND-CPU-20261129.json.gz).

| Capacity workload | Worker cycles inside empty ACK sends per read | Worker cycles inside data sends per read | All measured packet intervals, cycles/read | Stock throughput, reads/s | Collection disabled, reads/s | Collection enabled, reads/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Unprotected, 64 B | 20,574 | 16,415 | 58,716 | 42,306 | 41,728 | 34,911 |
| Unprotected, 4 KiB | 81,982 | 68,670 | 245,777 | 10,267 | 9,967 | 8,895 |
| Established OSCORE, 64 B | 21,005 | 16,847 | 63,300 | 38,234 | 37,846 | 33,165 |
| Established OSCORE, 4 KiB | 88,411 | 73,049 | 292,621 | 8,504 | 8,125 | 7,348 |

Empty ACK and data send numbers are sums across every block in a verified read. The columns at right measure instrumentation overhead. On a 64-byte unprotected read, the portion from handler return to the first ACK send took 3,606 cycles. Dispatch through completion of the client's incoming empty ACK took 2,381. The socket polls consumed the largest measured intervals even with this overhead. A pair of consecutive clock reads cost roughly 900–960 cycles in these capacity runs. Shorter differences between individual functions require a lower-overhead experiment.

## Changes evaluated

**Transmit packet release.** Four synchronous helpers sent a transient packet and then released the slot. Their generated async versions sent through an existing owner that already released the slot, then called release again. The second release found an unoccupied slot. A test build counted eight of these calls in the deferred and Block2 suite and zero after the change. The extended-token suite recorded zero in both builds. Pinned duplicate and retransmission packets keep their existing owners. Sending still returns the original refusal or I/O error. Dropping the transport future still unpins before releasing the slot.

Six orders of three metered executables repeated the profile at capacity over 259,200 verified reads. The third executable both releases once and shares the four encoded empty-ACK bytes with duplicate replay. Each number below is the median of six windows. A 4 KiB read includes four ACK sends.

| Security and size | Handler return to ACK poll, cycles/read, stock → one release → shared ACK | All marked worker intervals, cycles/read, same three builds |
| --- | ---: | ---: |
| Unprotected, 64 B | 3,564 → 3,426 → 3,332 | 57,610 → 58,129 → 56,856 |
| Unprotected, 4 KiB | 14,403 → 13,971 → 13,337 | 247,891 → 245,737 → 241,594 |
| Established OSCORE, 64 B | 3,583 → 3,390 → 3,346 | 62,140 → 62,739 → 61,376 |
| Established OSCORE, 4 KiB | 14,391 → 14,133 → 13,705 | 281,419 → 281,126 → 278,650 |

The redundant release occurred *after* ACK transmission. A change in time *before* the send also captures code layout and measurement variability. Use the counters for the release count and profiler-off measurements for the effect on a full read. The release-only executable had 3,968 fewer bytes of machine code than stock. Sharing the four ACK bytes grew the executable's code by 81,280 bytes relative to release-only. Each executable reserved 14,120 inline bytes for the server App, including its 2,096-byte adapter, and 11,872 bytes for the separate future that borrows the App.

### End-to-end effect of releasing once

The 144 profiler-off Windows windows completed 1,015,200 reads. All six orders of stock, release-only and shared-ACK ran with the same verifier. Each window checked the response contents and both packet counts. The table gives **stock → release-only** medians. CPU is process time per verified read. The paced windows verified 2,400 reads each, so a single Windows CPU accounting tick moves a process result by 6.51 µs/read. The receipt includes cycles, working sets, private bytes and each individual window.

| Security | Body | Offered load | Server CPU µs/read | Client CPU µs/read | Median latency µs | p99 latency µs | Verified reads/s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Unprotected | 64 B | 800/s | 58.59 → 71.61 | 78.12 → 81.38 | 48.2 → 48.7 | 100.4 → 102.9 | 800 → 800 |
| Unprotected | 4 KiB | 800/s | 156.25 → 143.23 | 172.53 → 156.25 | 137.4 → 137.0 | 318.3 → 286.2 | 800 → 800 |
| Established OSCORE | 64 B | 800/s | 74.87 → 52.08 | 91.15 → 58.59 | 51.6 → 51.6 | 108.8 → 109.9 | 800 → 800 |
| Established OSCORE | 4 KiB | 800/s | 169.27 → 156.25 | 208.33 → 169.27 | 158.0 → 157.6 | 371.5 → 363.6 | 800 → 800 |
| Unprotected | 64 B | Capacity | 23.44 → 22.95 | 23.44 → 23.44 | 22.8 → 22.5 | 32.0 → 29.5 | 42,541 → 43,317 |
| Unprotected | 4 KiB | Capacity | 97.13 → 99.24 | 97.13 → 99.24 | 95.6 → 95.8 | 124.1 → 149.2 | 10,275 → 10,132 |
| Established OSCORE | 64 B | Capacity | 26.37 → 26.37 | 26.37 → 26.37 | 25.1 → 25.9 | 46.1 → 38.6 | 37,833 → 37,933 |
| Established OSCORE | 4 KiB | Capacity | 116.13 → 114.02 | 117.19 → 116.13 | 114.4 → 113.5 | 163.5 → 160.6 | 8,551 → 8,583 |

Across the four capacity cells, release-only median working sets ranged from 6.10 to 6.27 MiB on the server and 5.03 to 5.15 MiB on the client. Median private bytes ranged from 1.14 to 1.17 MiB on the server and 0.86 to 0.92 MiB on the client.

The adverse unprotected 4 KiB cell prompted 18 more windows and 133,200 reads. Six permutations included two runs of the identical stock executable. Stock, stock repeat and release-only medians were 100.30, 98.18 and 97.13 µs of server CPU, and 9,826, 10,130 and 10,225 reads/s. Release-only used fewer cycles than each stock arm in five of six pairs. The first cohort's slowdown did not repeat. The reliable change is the removal of the redundant release and the smaller executable. End-to-end CPU moved in both directions.

Sharing the four ACK bytes reduced marked cycles in the instrumented run. With profiling off it decreased small OSCORE capacity throughput in **all six pairs**, from a median of 37,833 to 36,786 reads/s, and used more server cycles in all six. The larger shared-ACK change was rejected.

### Where the C peer spends worker cycles

The unprotected libcoap `851533c` fixture served the same separate exchange and used the same client as the Rust worker ledger. A bounded process-local probe bracketed the C socket send and recorded initial and follow-up handler registrations separately. Controls verified the incoming final ACK, outgoing empty ACK, outgoing data CON, handler counts and clean shutdown. The 24 timed windows verified 132,000 reads. The worker spans below are inclusive and can overlap. A data CON can be sent on a later libcoap I/O turn, so the gap between sends is unassigned.

| Body at capacity | C empty ACK socket cycles/read | C data socket cycles/read | Receive return to first ACK send entry, cycles/read | Incoming ACK receive to I/O turn return, cycles/read | Stock / counters off / counters on, reads/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 B | 27,202 | 19,644 | 8,327 | 4,436 | 34,532 / 34,527 / 27,987 |
| 4 KiB | 92,809 | 72,352 | 33,533 | 16,464 | 8,716 / 8,527 / 7,714 |

Both implementations spent more measured worker cycles in their sends than in the short handler and ACK-processing intervals. The C probe brackets the socket wrapper. The Rust probe brackets a transport poll. Their builds ran in separate cohorts and instrumentation reduced capacity on both. The direct profiler-off paired totals remain the basis for comparing the implementations. [Windows Coaptic and libcoap comparison](BLOCK-RANGES-AND-CALL-MEMORY-20261129.md#windows-against-libcoap)

**Call admission.** Combining cooldown expiry, maximum matching backoff and first-vacancy selection into one traversal kept behavior and resident size. An unprotected piggyback workload verified 1,769,472 reads at 1, 8 and 24 concurrent Calls with identical server code. At width 24, median client CPU changed from 9.86 to 10.01 µs/read and throughput from 99,604 to 99,177 reads/s. At width 8, throughput moved from 103,104 to 103,314. We rejected this trial. Counting fewer source-level loops provided no repeatable end-to-end advantage.

**Query-bearing reads.** A separate client prototype borrowed builder query inputs and reused the stable encoded options for follow-ups. An independent fixed server verified 579,200 reads with eight ordered queries and an elective custom option. At capacity, median 64-byte throughput rose by about 2% in both modes. Blockwise unprotected throughput changed from 9,647 to 9,561 reads/s, with two of four pairs in each direction. Protected blockwise throughput changed from 7,538 to 7,741. These results do not establish an improvement across sizes. The [preceding measurements](BLOCK-RANGES-AND-CALL-MEMORY-20261129.md) retain the independent original-project CPU targets and the physical-device status.
