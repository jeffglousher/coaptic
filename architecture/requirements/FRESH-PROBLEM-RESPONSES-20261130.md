# Constructing built-in problem responses once

A request for a missing resource used to make Coaptic encode a code-only problem, decode it to check for an existing detail, then encode the same code with the title “Not Found.” At twelve built-in refusal sites the stack already knew the code and title, and it had just created the response. Those sites now give both fields to the existing encoder in one call. Public title and detail setters rebuild a compact map from the response code and fitting plain text. Other CBOR fields can be lost when those setters run. The critical-option refusal still adds its option number. Echo, Max-Age, the OSCORE response context and the duplicate replay record retain their existing owners.

The complete Windows checkout passed 1,740 all-feature and 1,071 no-default tests, including integration tests and doctests. Each run skipped the repository's opt-in idle microbenchmark. Both strict Clippy configurations and formatting passed. The new integration test checks the entire missing-resource and unbound-method datagrams, the successful subsequent read and released packet slots. The Linux wire checks below exercise authenticated errors.

## Time spent dispatching fresh requests on Windows

Each release executable processed the same three requests through synchronous `App::poll` with a memory transport. The timer covered the poll. The fixture verified the entire datagram outside each timed interval. Six permutations compared the previous implementation, an identical repeat and the change. The fixture checked all 221,184 timed replies and 13,824 warmups. Each time below is the median of the windows' mean times. The percentage uses same-round pairs.

| Verified reply | Previous mean ns | Identical repeat ns | Changed mean ns | Paired change | Rounds faster |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4.04 missing resource | 573.0 | 592.0 | 495.1 | −11.4% | 6/6 |
| 4.05 unbound method | 572.6 | 569.7 | 491.0 | −13.7% | 6/6 |
| 2.05 registered method | 446.2 | 441.2 | 448.1 | +1.6% | 2/6 |

The two refusal paths saved about 65 and 79 ns per poll in the median pair. The registered-method control had the same 400 ns median and 500 ns p99 across all three executables. These timings exclude the socket, client and network. [Per-window times, output verification and release identities](FRESH-PROBLEM-DISPATCH-20261130.json.gz)

## ESP32-S3 instructions and stack reservations

On the matched target objects the 4.04 and 4.05 branches each call the problem encoder once. The previous 4.05 branch called the encoder and then the public title setter, whose compiled code decoded and encoded the problem again. The new Site also dispatches a registered method directly to the same handler function pointer. Its frame is 352 bytes. Previously this path reserved 592 bytes for Site and another 576 bytes for the method router. That removes 816 bytes from this portion of the successful call chain. The two enclosing App frames still reserve 11,424 and 11,600 bytes. The compile-time saving does not establish a change in task stack allocation, peak stack use or CPU time on the physical board. [Branch instructions and frame sizes](FRESH-PROBLEM-DISPATCH-20261130.json.gz)

## Verified network reads

Each value pair gives **Coaptic / stock libcoap**. A read verifies the complete 64-byte or 4,096-byte representation. A block uses a confirmable request, an empty acknowledgment, a separate confirmable data response and its empty acknowledgment. Each host used one fixed client across all servers. The verifier on both hosts sleeps between paced admissions and polls continuously while its single Call is active. Its CPU therefore includes time polling for the other endpoint's reply. The async server waits on socket readiness. CPU is operating-system time per complete read, measured separately for each process. Latency includes waiting. Windows values are medians across four profiler-off windows. Linux uses six balanced windows for each 4 KiB capacity cell and two reversed windows for the other cells.

| Host | Mode | Bytes | Offered reads/s | Reads/s | Server CPU µs | Client CPU µs | p50 µs | p99 µs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows | unprotected | 64 | 800 | 800 / 800 | 57.4 / 47.6 | 69.6 / 89.1 | 73.0 / 71.7 | 99.8 / 100.9 |
| Windows | unprotected | 4096 | 800 | 800 / 800 | 203.9 / 128.2 | 249.0 / 203.9 | 208.4 / 216.2 | 267.8 / 314.6 |
| Windows | oscore | 64 | 800 | 800 / 800 | 84.2 / 96.4 | 112.3 / 134.3 | 79.2 / 114.8 | 108.4 / 161.4 |
| Windows | oscore | 4096 | 800 | 800 / 800 | 200.2 / 304.0 | 246.6 / 406.5 | 249.1 / 383.0 | 329.6 / 562.5 |
| Windows | unprotected | 64 | Capacity | 41,367 / 33,100 | 24.4 / 25.1 | 24.4 / 30.6 | 23.4 / 27.9 | 39.6 / 53.1 |
| Windows | unprotected | 4096 | Capacity | 9,691 / 8,190 | 102.4 / 109.8 | 102.4 / 122.5 | 98.8 / 114.0 | 180.9 / 194.6 |
| Windows | oscore | 64 | Capacity | 36,454 / 15,592 | 27.0 / 57.9 | 27.3 / 63.8 | 25.6 / 59.0 | 51.8 / 102.2 |
| Windows | oscore | 4096 | Capacity | 8,140 / 3,907 | 119.3 / 232.3 | 121.4 / 255.5 | 115.8 / 237.9 | 227.5 / 392.6 |
| Linux | unprotected | 64 | 800 | 800 / 800 | 40.6 / 39.1 | 54.7 / 53.1 | 43.2 / 42.8 | 123.1 / 88.6 |
| Linux | unprotected | 4096 | 800 | 800 / 800 | 123.4 / 139.1 | 146.9 / 159.4 | 135.3 / 150.5 | 221.2 / 229.0 |
| Linux | oscore | 64 | 800 | 800 / 800 | 40.6 / 43.8 | 54.7 / 62.5 | 45.6 / 50.6 | 96.7 / 134.0 |
| Linux | oscore | 4096 | 800 | 800 / 800 | 137.5 / 159.4 | 170.3 / 189.1 | 159.7 / 181.0 | 239.8 / 270.9 |
| Linux | unprotected | 64 | Capacity | 56,357 / 47,997 | 15.8 / 19.6 | 17.5 / 21.2 | 17.6 / 21.3 | 29.6 / 33.2 |
| Linux | unprotected | 4096 | Capacity | 15,264 / 13,791 | 58.8 / 66.2 | 64.9 / 71.6 | 63.2 / 70.5 | 89.4 / 98.0 |
| Linux | oscore | 64 | Capacity | 50,732 / 45,050 | 18.3 / 21.2 | 20.0 / 22.5 | 20.0 / 22.5 | 32.7 / 34.3 |
| Linux | oscore | 4096 | Capacity | 12,728 / 11,004 | 67.6 / 78.4 | 78.4 / 89.9 | 76.3 / 89.6 | 107.5 / 121.1 |

### Process memory

Values are **Coaptic / stock libcoap**, in MiB. Windows reports end-of-window working set. Linux reports resident set size. The client has its own process and allocation history.

| Host | Mode | Bytes | Offered reads/s | Server MiB | Client MiB |
| --- | --- | --- | --- | --- | --- |
| Windows | unprotected | 64 | 800 | 6.12 / 5.38 | 5.01 / 5.02 |
| Windows | unprotected | 4096 | 800 | 6.18 / 5.42 | 5.03 / 5.03 |
| Windows | oscore | 64 | 800 | 6.23 / 5.54 | 5.08 / 5.09 |
| Windows | oscore | 4096 | 800 | 6.29 / 5.57 | 5.11 / 5.11 |
| Windows | unprotected | 64 | Capacity | 6.11 / 5.38 | 5.13 / 5.13 |
| Windows | unprotected | 4096 | Capacity | 6.17 / 5.41 | 5.03 / 5.03 |
| Windows | oscore | 64 | Capacity | 6.23 / 5.54 | 5.21 / 5.21 |
| Windows | oscore | 4096 | Capacity | 6.29 / 5.57 | 5.12 / 5.11 |
| Linux | unprotected | 64 | 800 | 3.28 / 2.64 | 2.92 / 2.75 |
| Linux | unprotected | 4096 | 800 | 3.36 / 2.68 | 2.87 / 2.90 |
| Linux | oscore | 64 | 800 | 3.33 / 2.78 | 2.82 / 2.80 |
| Linux | oscore | 4096 | 800 | 3.35 / 2.85 | 2.86 / 2.90 |
| Linux | unprotected | 64 | Capacity | 3.27 / 2.62 | 2.91 / 2.92 |
| Linux | unprotected | 4096 | Capacity | 3.31 / 2.69 | 2.92 / 2.94 |
| Linux | oscore | 64 | Capacity | 3.29 / 2.73 | 2.99 / 2.97 |
| Linux | oscore | 4096 | Capacity | 3.36 / 2.76 | 2.88 / 2.90 |

### Windows paired comparisons

Each percentage is the median of four changes within the same round. Parentheses give the number of rounds with lower Coaptic server CPU or higher Coaptic throughput. Read the original column for the 50% server CPU target. Both security modes remain open. Paced throughput is capped by the offered load.

| Mode | Bytes | Offered reads/s | CPU vs original project | CPU vs previous | Rate vs previous | CPU vs C | Rate vs C |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unprotected | 64 | 800 | +103.5% (1/4) | -29.0% (3/4) | -0.0% (1/4) | +63.3% (1/4) | -0.0% (1/4) |
| unprotected | 4096 | 800 | -2.9% (2/4) | +79.3% (1/4) | +0.0% (4/4) | +46.2% (1/4) | +0.0% (4/4) |
| oscore | 64 | 800 | -2.6% (2/4) | +24.4% (1/4) | -0.0% (2/4) | -3.3% (2/4) | +0.0% (3/4) |
| oscore | 4096 | 800 | +6.3% (1/4) | +19.4% (1/4) | -0.0% (2/4) | -30.7% (4/4) | -0.0% (0/4) |
| unprotected | 64 | Capacity | -5.0% (3/4) | +2.7% (0/4) | -1.8% (0/4) | -2.6% (4/4) | +25.0% (4/4) |
| unprotected | 4096 | Capacity | -11.0% (4/4) | +3.1% (1/4) | -3.8% (1/4) | -5.8% (3/4) | +19.2% (4/4) |
| oscore | 64 | Capacity | -4.6% (3/4) | +2.5% (1/4) | -2.3% (1/4) | -53.9% (4/4) | +135.6% (4/4) |
| oscore | 4096 | Capacity | -1.7% (2/4) | +1.8% (0/4) | -3.5% (0/4) | -48.0% (4/4) | +108.7% (4/4) |

The Windows matrix verified 1,414,400 reads across 128 windows and 16 peer wire checks. The client missed 48 scheduled pacing periods. Every attempted read completed. The original was `b8f44fa`. The previous production implementation was `1fa2f4b`, merged in #823, and the candidate production implementation was `6544d19`. Both newly linked Coaptic executables required fresh compilation of the library and server. [Windows CPU, cycles, memory, latency and wire records](FRESH-PROBLEM-WINDOWS-20261130.json.gz)

At 800/s the same original small unprotected server recorded 9.8 and 68.4 µs of charged CPU in two windows, while its cycle count stayed close at 217,051 and 212,073 cycles/read. Across all four pairs the latest build used fewer cycles for that workload even though its median paired charged time rose 103.5%. The reported time and cycles are separate observations. This paced CPU result cannot establish an efficiency change on its own.

### Repeating the previous Windows executable

Across the four-arm capacity matrix, the candidate served 1.8–3.8% fewer successful reads per second than the previous Rust server. In the small protected cell its median paired p99 increased 41.9%. A second comparison used the exact same two executables, repeating the previous server as a third arm. All six orders ran for each workload. All 1,130,400 reads verified, with the same wire shape and client.

Each cell shows **candidate change / absolute spread between the two identical previous runs**, paired within round. A positive rate change means faster throughput. A positive CPU, cycle or latency change means higher cost.

| Mode | Bytes | Server CPU | Server cycles | Reads/s | p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | -0.00% / 2.74% | -0.31% / 2.39% | +0.21% / 2.85% | -7.79% / 8.27% |
| unprotected | 4096 | -1.02% / 6.16% | +0.76% / 5.09% | -0.65% / 5.62% | -19.62% / 45.91% |
| oscore | 64 | -0.00% / 1.23% | -1.25% / 2.04% | +1.31% / 2.31% | -5.17% / 23.16% |
| oscore | 4096 | -0.88% / 1.80% | -0.34% / 1.30% | +0.33% / 1.34% | -0.27% / 3.53% |

The large apparent penalty did not recur. In each cell the median changes in CPU, cycles, rate and p99 were inside the corresponding identical-executable spread. This leaves small changes unresolved. The measurable benefit of this patch is in fresh refusals and target frame reservations. [All balanced Windows controls](FRESH-PROBLEM-CAPACITY-CONTROL-20261130.json.gz)

### Longer Windows trials at 800 reads/s

The unprotected cases each ran all six orders of candidate, previous and identical previous for 7,040 reads per window. All 253,440 reads verified. Every server and client user/kernel time increment fell on the 15.625 ms accounting grid, or 2.22 µs/read for one tick in these longer windows. Small-read server CPU changed +21.2% against an identical-run spread of 30.0%. At 4 KiB it changed −5.4% against 16.5% spread. The large charged-time differences from the broad run did not repeat beyond this control.

There was a smaller 4 KiB signal. Server cycles rose 2.1% and p99 rose 2.5% (6.9 µs), each in five of six rounds. The identical spreads were 1.3% and 2.0%. In the earlier four-arm comparison the same two binaries had lower cycles and p99 in three of four pairs. We retained the repeatable refusal and stack improvements and leave a possible paced blockwise tail cost open. [Tick counts, per-window CPU, latency, cycles and memory](FRESH-PROBLEM-PACED-CONTROL-20261130.json.gz)

### Linux controls

The native Linux matrix verified 297,600 reads. The established OSCORE client also authenticated the 4.04 and 4.05 replies and compared their problem payloads across the two Rust builds. On small successful reads Coaptic outpaced C in this cohort. In the initial 4 KiB runs, almost all the apparent loss against the previous Rust build occurred in one round. Six permutations then compared the candidate with two copies of the previous executable on the same pinned cores. The comparison verified 266,400 more reads. Median paired throughput differences were −0.73% unprotected and −0.60% with OSCORE. Scheduled server CPU increased by 0.42 and 0.32 µs/read respectively. The large second-round loss did not repeat. All measured tasks stayed on their assigned cores and the cgroup reported no CPU throttling. The earlier snapshots cannot establish why that round was slower. [Linux memory, packet checks, process counters and six-order controls](FRESH-PROBLEM-LINUX-20261130.json.gz)

In the separate direct comparison the latest Coaptic and stock C binaries exchanged 266,400 more verified reads. Coaptic served more in every same-round comparison, by a median 1,512 reads/s unprotected and 1,720 reads/s with OSCORE. Median absolute spreads between the two identical Coaptic controls were 226 and 110 reads/s. Coaptic used 7.16 and 10.14 µs less scheduled server time per read, and its p99 was 8.87 and 13.80 µs lower. C used 655 and 600 KiB less resident server memory. Each difference is paired by round. These direct windows supply the Linux 4 KiB capacity rows above.
