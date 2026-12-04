# Windows qualification of allocated table pin metadata

The pin-only candidate is withheld. It removed 72 inline bytes in native x64 allocated storage, and the isolated performance repeat found no consistent 64-byte OSCORE capacity cost. The native Windows process working set rose across all eight workloads. A separate page-residency control attributed the net increase at 64-byte OSCORE capacity to the server executable image. [Per-window evidence](TABLE-PINS-WINDOWS-20261130.json.gz)

## Source and workload

The release candidate uses `42be1f7b49dffc05ca0559ea2fe04f76477c6536`. Its production difference from `0be77400f7337e0db57510ca071abde448f58855` is in `src/storage/alloc_memory.rs` and `src/storage/occupancy.rs`. The pre-memory comparison reuses the verified `3ee127d99b2ab414f3d33ae6753cda2e149a781a` server twice. Its release input archive differs from the pre-memory revision only in `src/app/tests.rs`, a `#[cfg(test)]` module. The candidate was freshly built at the same fixture path with the same native lock and compiler profile. Cargo and PDB identities are in the receipt. The shared staging directory was restored.

The candidate PE SHA-256 is `783c7b27715ebca8325e881954ac6793ba2bcfe2b985915cd5acf7c01bc18ae1`, with 7,671,777 .text bytes. The previous PE SHA-256 is `908c4e1089c00150b86763b9130e35e6c5b2a12baed053f5dee08b793b2996b9`, with 7,686,753 .text bytes. The libcoap peers are revision `851533c`, with the existing matched unprotected and OSCORE fixture binaries. A separate comparison uses the verified original Windows release `b8f44fa16b3e16f4c9c6cc5f1205d2aee9cb0b57` with its historical lock.

The same frozen client verified 64-byte or 4 KiB bodies over loopback UDP at 800 offered reads/s and at capacity. Each request block used a separate CON reply, with one empty ACK in each direction, for two datagrams each direction per small read and eight per blockwise read. The Rust fixture used a current-thread Tokio UDP adapter, allocating storage, one populated route, four RX and TX datagrams per direction, eight dedup and four Observe entries, one RX and two TX body slots. All windows used one outstanding read and 32 warmups. Capacity includes the client and socket runtime.

## Four-arm time and memory

Four balanced orders gave 128 verified windows and 1,414,400 completed reads. The client observed 5,478,400 datagrams in each direction. There were 89 missed pacing periods and no failed, cancelled, or unattempted reads. Pre/post wire checks verified both ACK roles and full bodies for all 24 cases. The receipt records latency, per-role CPU and cycles, pacing, working-set and private-byte snapshots before and after each measurement.

Absolute columns give median previous / pin / libcoap. The previous value is the median of same-round means of its two identical arms. CPU is charged microseconds per verified read and latency is in microseconds. Charged process time used 15.625 ms steps on this host.

| Workload | Reads/s | Server CPU/read | Server cycles/read | p50 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| oscore-4096-800 | 800 / 800 / 800 | 197.8 / 174.6 / 257.6 | 661,456 / 642,068 / 1,010,578 | 249.9 / 248.2 / 379.4 | 340.4 / 326.7 / 574.8 |
| oscore-4096-cap | 8,300 / 8,518 / 3,771 | 119.3 / 117.2 / 235.4 | 406,151 / 395,717 / 814,205 | 115.0 / 113.6 / 246.3 | 210.4 / 198.1 / 412.9 |
| oscore-64-800 | 800 / 800 / 800 | 70.8 / 75.7 / 89.1 | 220,080 / 218,037 / 288,134 | 79.6 / 79.1 / 115.0 | 110.1 / 109.8 / 163.6 |
| oscore-64-cap | 37,401 / 34,858 / 14,934 | 26.5 / 28.3 / 61.5 | 90,457 / 95,938 / 203,836 | 25.5 / 25.4 / 60.3 | 47.0 / 60.5 / 124.5 |
| unprotected-4096-800 | 800 / 800 / 800 | 156.2 / 205.1 / 142.8 | 582,798 / 580,633 / 484,439 | 210.8 / 210.8 / 217.5 | 293.0 / 283.2 / 318.5 |
| unprotected-4096-cap | 9,575 / 9,984 / 7,955 | 104.5 / 100.3 / 108.7 | 354,076 / 339,503 / 363,599 | 100.2 / 98.7 / 114.9 | 163.2 / 128.2 / 195.7 |
| unprotected-64-800 | 800 / 800 / 800 | 54.9 / 72.0 / 51.3 | 209,628 / 205,616 / 150,703 | 74.1 / 72.8 / 72.5 | 103.6 / 102.0 / 102.3 |
| unprotected-64-cap | 41,713 / 42,210 / 33,559 | 23.8 / 23.8 / 24.4 | 81,305 / 80,370 / 85,975 | 23.4 / 23.1 / 27.7 | 31.7 / 30.6 / 51.3 |

Working-set deltas are candidate minus the mean of the two previous runs, with the median absolute difference between those controls after the slash. The private-commit and peak working-set columns use the same pairing. All values are KiB. The machine-readable receipt also compares every arm separately against both controls and libcoap, with sign counts.

| Workload | Warm working set | Post-read working set | Post-read private | Peak working set |
| --- | ---: | ---: | ---: | ---: |
| oscore-4096-800 | +30 / 6 | +30 / 6 | +7 / 4 | +30 / 6 |
| oscore-4096-cap | +30 / 6 | +32 / 8 | +4 / 6 | +32 / 8 |
| oscore-64-800 | +39 / 4 | +39 / 4 | +12 / 2 | +39 / 4 |
| oscore-64-cap | +31 / 2 | +34 / 4 | -4 / 10 | +34 / 4 |
| unprotected-4096-800 | +38 / 4 | +38 / 4 | +9 / 4 | +38 / 4 |
| unprotected-4096-cap | +30 / 0 | +25 / 2 | -1 / 10 | +25 / 2 |
| unprotected-64-800 | +35 / 2 | +35 / 2 | -1 / 8 | +35 / 2 |
| unprotected-64-cap | +39 / 6 | +38 / 8 | +12 / 10 | +38 / 8 |

The candidate’s warm and post-read working sets were higher than both previous launches in all 32 comparisons. After reads, the smallest gap to either control was 8 KiB. Paired cell medians ranged from +25 to +39 KiB. Private commit changed in both directions across the cells. Independently, x64 layout probes with equivalent production storage source found AllocMemory at 664→592 bytes and Engine at 760→688 bytes. Plain and blockwise allocated App instantiations in that synchronous probe also each saved 72 bytes. The 12 checked allocator request layouts were identical. The matched asynchronous fixture reports its own inline App and borrowed loop future in every row.

## OSCORE capacity repeat and page attribution

The broad 64-byte OSCORE capacity signal was −5.04% achieved rate, +6.07% charged server CPU, +4.51% cycles and +23.29% p99 against the paired previous mean. The broad p99 increase sits within its 26.0% identical-arm spread. A separate 18-window repeat used all six orders of candidate and identical previous controls, with 432,000 verified reads. Rate, charged server CPU, server and client cycles, and p99 each split three orders in either direction. The paired median for each fell within its median identical-control spread. Individual orders varied substantially. Rate exceeded the magnitude of its own order’s control difference in five of six orders. Working set rose in all six, by 26 to 44 KiB. Server/client cycle correlation was 0.99944 across all 18 windows. Compiler and profiler exclusions passed at the measurement boundaries. An optional host counter hook did not attach, so other system load cannot be classified.

| Measure | Repeat delta | Identical previous spread |
| --- | ---: | ---: |
| rate | -0.98% | 4.53% |
| Server process CPU | -0.66% | 4.48% |
| Server cycles | +0.86% | 3.28% |
| Client cycles | +1.21% | 3.96% |
| p99 | +2.22% | 9.24% |
| Server working set | +0.63% | 0.16% |

A separate 18-window page classification used the same orders and checkpoint immediately after CPU/read capture. It verified 432,000 additional reads. QueryWorkingSet enumerated resident pages of the exact server process, and VirtualQueryEx classified their allocation type. Mapped-file identity was used internally to distinguish the server PE from other images. Only page category totals were exported. A privatized image page can retain the image allocation type, so the receipt preserves the separate count with the shareable bit clear. No pages were touched or locked by the probe. [QueryWorkingSet](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-queryworkingset) [VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

| Measure | Median delta KiB | Median identical spread KiB | Higher windows |
| --- | ---: | ---: | ---: |
| Warm working set | +30 | 6 | 6 |
| Post-read working set | +23 | 6 | 6 |
| Main executable image | +36 | 0 | 6 |
| Other images | +0 | 0 | 0 |
| Resident MEM_PRIVATE | -13 | 6 | 0 |
| Mapped data | +0 | 0 | 0 |
| Committed private bytes | -6 | 8 | 0 |

The main image added nine 4 KiB shareable resident pages in each of six rounds. Private residency fell in every round, by 6–14 KiB. The process working-set increases ranged from 18 to 30 KiB, with a median of 23 KiB in this cohort. The page enumeration was 28–32 KiB below the process counter. Paired deltas agreed in five rounds. In the sixth, classification gave +22 KiB and the process counter gave +18 KiB. The on-disk .text section was smaller in the candidate. The probe classifies executable-image residency as a whole and does not identify specific code or data sections. The warm checkpoint shows the extra working set before the measured reads. The pin-only candidate stays withheld on this measured whole-process regression.

## Direct original and scoped profiling

Two opposite orders compared the candidate directly with the original Windows executable in all eight cells. They verified 181,920 reads in 32 windows. Each row shows medians from paired windows. CPU can be heavily affected by charge quantization in the short paced windows. The 50% original-baseline CPU goals remain unresolved.

| Workload | Original / pin CPU/read µs | Server CPU delta | Server cycles delta | Rate delta | p99 delta |
| --- | ---: | ---: | ---: | ---: | ---: |
| oscore-4096-800 | 177.6 / 221.9 | +54.18% | -6.33% | -0.01% | -3.35% |
| oscore-4096-cap | 126.7 / 124.6 | -1.84% | -2.48% | +2.61% | +0.80% |
| oscore-64-800 | 44.4 / 79.9 | +333.33% | -2.09% | -0.01% | -1.25% |
| oscore-64-cap | 29.3 / 26.7 | -8.33% | -7.73% | +9.88% | -4.25% |
| unprotected-4096-800 | 175.3 / 148.7 | -15.61% | -5.77% | +0.00% | -6.38% |
| unprotected-4096-cap | 114.0 / 111.9 | -1.92% | -1.95% | +2.28% | -4.88% |
| unprotected-64-800 | 57.7 / 35.5 | -41.07% | -5.18% | -0.00% | -4.27% |
| unprotected-64-cap | 26.0 / 23.4 | -10.00% | -10.09% | +11.50% | -6.04% |

The separate attribution cohort verified 48,000 reads across 15 windows at 800/s and 64 bytes. Each process probe ran between two observer-off windows. The scheduler-state observer sampled only the chosen worker thread of the exact candidate and original by PID. Observed wait counts were 93/99 and 97/100 unprotected, 96/99 and 93/98 OSCORE, in candidate/original order. The observations show that the workers usually waited, and do not measure short ready intervals or scheduled CPU.

The exact-PDB candidate stack window contained 3,310 wall snapshots after summing all weights for repeated symbolized stacks, including 1,713 in a socket send, 78 in a completion-port wait, and 191 posting to the completion port. Frames are inclusive and can overlap. Stack-on p99 increased 6.48 ms versus its off brackets. The scheduler-state observer’s p99 changes ranged from −3.9 to +9.0 µs and its process cycle changes were variable. Neither observer’s measurements are part of the performance tables. [Earlier scoped attribution](TOKIO-DEADLINE-WAKE-20261126.md)

Evidence SHA-256 `55670886b259869086718aafa6f1aa9bb4dda5abef1231dcb392c05868d57eaa`.
