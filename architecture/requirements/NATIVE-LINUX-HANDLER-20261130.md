# Native Linux request-view comparison

The comparison used Coaptic main 1bd9b7933fd85e106bfad4a3762ba4832fd4adcf and the same source plus the request-view and request-association patches, applied in order. The patch SHA-256 values were f6bcb7f3c3a3643cd5142eb42a4d7e83f3f949357352f33509985694bf36eed8 and 103cf72e3650c31b778d697577076aa8d6a82c8ce0abce03396159cd8110e0cc. The nine changed files were hash-checked by the native builder. The unchanged C control was libcoap 851533c3cf63d16984d370ce39d586ecb3694971 with mbedTLS.

The fixed 1bd9b79 client issued one confirmable read at a time. Main and candidate used the same single-service fixture entry point, buffered Tokio UDP on the current-thread runtime and the HostControl capacities. The same server and client physical cores were used across both cohorts. Untimed relay checks verified separate confirmable responses and both empty ACKs for each block. Each timed window followed 32 warmups and verified the content and packet counts. CPU in the process tick and per-thread scheduled-time columns uses distinct clocks. Both include a bounded client end gate which can precede server handling of the last ACK.

The main comparison passed 12 wire cases and verified 297,600 reads over 48 windows. All paced arms sustained 800 reads/s. For 64-byte capacity reads, the candidate improved on main in both reversed rounds, by 2,158–10,056 reads/s unprotected and 1,165–3,293 with OSCORE. Scheduled server time fell in both rounds at both security settings. Paced 4 KiB OSCORE process CPU fell in both candidate/main pairs by 6.25 microseconds per read on the server and 9.375 on the client. The two 4 KiB capacity pairs disagreed in both security modes. The candidate was faster when run last and slower when run first. The full C/main/candidate numbers, memory, p50/p99 and source and executable identities are in summary.json.

The 4 KiB capacity follow-up ran all six permutations of candidate with two copies of identical main, using the same executable hashes, verify client, cores, 32 warmups, and 7,400 reads per window. This verified 266,400 reads in 36 windows. Candidate-minus-mean-of-identicals median throughput changed by −13 reads/s unprotected and −15 with OSCORE, against a median absolute identical-control spread of 223 and 77 respectively. Both signs split 3–3 in each mode. Scheduled server-time and p99 differences were also within the identical-control spreads. The first, middle and last position medians varied by at most 1.2% in this follow-up. Endpoint CPU frequencies and run-queue delays showed no corresponding large effect. The previous 4 KiB capacity swings did not reproduce, and the snapshots do not establish their cause. The follow-up summary contains the full absolute measurements, every signed main/repeat difference and executable identities.

The App was 13,568 bytes in both Rust arms. The candidate loop future shrank from 11,816 to 11,704 bytes. ELF .text shrank from 929,128 to 928,984 bytes. Process RSS observations for the follow-up were within the identical-binary spreads.

Both isolated apps completed and stopped. Raw receipts were exported and hash-verified before uninstall. The temporary source and data were cleared, the original app was verified stopped, and the operator returned to observe. Two earlier harness attempts were excluded. One had no retained timing rows after a Python save error, and the other had incomplete rows after a filename-label error. Neither was counted in the accepted cohorts.

## Cost per verified read

Each group of three values is **previous main / final handler / stock libcoap**, using each arm’s median across the two reversed rounds. CPU is measured separately for the server and the fixed client. RSS is sampled independently for the two processes. Use the six-order control above when interpreting the 4 KiB capacity rows.

| Security | Bytes | Load | Verified reads/s | Server CPU µs/read | Client CPU µs/read | Median µs | p99 µs | Server RSS MiB | Client RSS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| unprotected | 64 | Capacity | 51,409 / 57,516 / 48,084 | 17.92 / 15.83 / 20.00 | 19.58 / 16.67 / 21.25 | 19.62 / 16.45 / 21.35 | 31.11 / 29.54 / 32.25 | 3.30 / 3.36 / 2.58 | 2.90 / 2.90 / 2.89 |
| unprotected | 4096 | Capacity | 14,262 / 12,659 / 13,752 | 64.06 / 74.22 / 66.41 | 69.53 / 81.25 / 71.88 | 65.68 / 79.28 / 70.77 | 101.49 / 113.09 / 93.97 | 3.34 / 3.31 / 2.58 | 2.93 / 2.84 / 2.88 |
| oscore | 64 | Capacity | 48,199 / 50,427 / 44,622 | 19.17 / 18.33 / 21.25 | 21.25 / 20.00 / 23.33 | 20.89 / 20.13 / 22.52 | 34.81 / 33.03 / 36.05 | 3.34 / 3.33 / 2.92 | 2.93 / 2.81 / 2.86 |
| oscore | 4096 | Capacity | 12,196 / 11,395 / 10,638 | 71.09 / 78.12 / 82.03 | 81.25 / 89.06 / 92.97 | 78.00 / 92.10 / 89.48 | 114.86 / 126.93 / 133.40 | 3.39 / 3.32 / 2.74 | 2.86 / 2.84 / 2.89 |
| unprotected | 64 | 800 | 800 / 800 / 800 | 40.62 / 40.62 / 40.62 | 51.56 / 51.56 / 51.56 | 42.91 / 42.90 / 42.71 | 124.05 / 107.51 / 90.62 | 3.32 / 3.39 / 2.64 | 2.86 / 2.83 / 2.84 |
| unprotected | 4096 | 800 | 800 / 800 / 800 | 125.00 / 123.44 / 140.62 | 143.75 / 145.31 / 160.94 | 133.56 / 134.17 / 151.46 | 206.71 / 212.32 / 223.96 | 3.34 / 3.35 / 2.71 | 2.90 / 2.79 / 2.79 |
| oscore | 64 | 800 | 800 / 800 / 800 | 40.62 / 43.75 / 43.75 | 57.81 / 53.12 / 62.50 | 48.44 / 47.63 / 51.27 | 102.58 / 90.26 / 112.52 | 3.26 / 3.37 / 2.88 | 2.82 / 2.81 / 2.82 |
| oscore | 4096 | 800 | 800 / 800 / 800 | 143.75 / 137.50 / 160.94 | 178.13 / 168.75 / 190.62 | 166.59 / 160.40 / 183.98 | 264.70 / 241.36 / 262.64 | 3.26 / 3.40 / 2.83 | 2.84 / 2.84 / 2.78 |

[All 84 accepted windows, wire checks, source identities and order controls](NATIVE-LINUX-HANDLER-20261130.json.gz)

## Startup memory and direct 4 KiB control

Exact candidate, libcoap and client executable identities match the preceding request-view comparison. Two independent marker builds add synchronous startup gates. Each gate signals only the phase name on a pipe and waits for an acknowledgment while an external process reads aggregate process-local smaps. No mapping paths, addresses or process contents are in the exported samples.

The phase cohort passed 16 wire checks and completed 24 verified reads in 24 fresh process windows, covering both body sizes and security modes with no data warmup. Marker-off and marker-paused use the same ELF. Endpoint sampling brackets the first verified read after protocol bootstrap, which can already have touched service code. "Entry" occurs in main after dynamic loading. The app/context allocation phase excludes earlier representation, runtime and socket or library setup. A before-poll gate marks completed setup. A separate empty first-poll return was unavailable on the blocking C loop, so post-poll and bootstrap effects are combined. Each sampled server had one thread.

Exact pooled median server RSS was 2,836 KiB for libcoap and 3,418 KiB for single-service Coaptic. PSS was 1,805.5 and 2,218 KiB. Executable, heap, main stack and private dirty RSS were 328/22/14/192 KiB for C and 1,098/88/134/362 KiB for Coaptic. Pooled medians were stable across the first verified read.

With markers enabled, C and Coaptic already had 2,052 and 2,930 KiB median RSS at main entry. Executable map RSS was 156 and 856 KiB. Within the same process, the median RSS increase during storage/context setup was 4 KiB for C and 28 KiB for Coaptic. Heap RSS accounted for the full increase in each of the eight windows. For C, three windows grew by 4 KiB and one stayed flat. For Coaptic, two grew by 24 KiB and two by 32 KiB. The aggregate mappings do not identify which instructions touched the other resident pages.

Pausing at the measurement gates also affected endpoint RSS. Compared within each workload against the same instrumented binary with markers off, the C differences ranged from −32 to +204 KiB (median +86). Coaptic ranged from −12 to +128 KiB (median +52). The earlier +82 and +48 KiB figures subtracted the two pooled endpoint medians. The uninstrumented endpoint measurements above provide the steady-state comparison.

The exact profile-off peer control ran 18 separate windows and 133,200 verified unprotected 4 KiB reads. All six permutations compared libcoap to two identical Coaptic instances using the same fixed client, core placement and 32 warmups. Throughput medians were 13,833 reads/s for libcoap, 15,594 for Coaptic and 15,635 for the identical repeat. Coaptic beat libcoap in all six same-round comparisons, with a median +1,824 reads/s against an identical-binary spread of 99 reads/s. Median server and client process CPU decreased by 8.11 and 8.78 microseconds per read. Paired p50 and p99 decreased by 8.24 and 10.07 microseconds. Coaptic server RSS remained 769,024 bytes higher with a 34,816-byte identical-control spread. The short earlier broad run that appeared to favor libcoap for this cell did not repeat.

The temporary app stopped after its bounded run, raw receipts were exported and verified, and the owned app, definition and data were removed. The original app remained stopped, and Home Assistant Operator returned to observe.

[Per-window startup measurements, observer controls and direct peer comparison](NATIVE-LINUX-HANDLER-20261130.json.gz)

## Link-time optimization on the consuming executable

This is a consuming executable build choice. It changes no Coaptic source, library features, repository defaults, allocator, runtime, endpoint or wire capacity. Both variants use Coaptic commit 1fa2f4b619de48a172cbef7bf058b840946aa97e, the exact same single-service HostControl buffered Tokio fixture, line-table debug info, codegen-units=1 and Rust 1.99.1 x86-64 GNU/Linux. The thin server uses the fixture's release profile. The fat server adds only CARGO_PROFILE_RELEASE_LTO=fat. A fixed thin-build Coaptic client and the same stock libcoap binary provide controls. All executable hashes, ELF segments, source hashes and build settings are in the receipt.

Thin ELF .text was 928,984 bytes and fat .text was 888,952 bytes, a 40,032-byte reduction. Files including debug information were 6,275,656 versus 5,914,984 bytes. The stock libcoap control had 238,443 .text bytes.

Across both representation sizes and security modes, pooled post-read server medians in KiB were 3,358 RSS and 2,153.5 PSS for thin, versus 3,282 RSS and 2,025 PSS for fat. Executable-mapping RSS was 1,094 versus 944. Heap RSS stayed at 88 KiB, stack RSS moved from 132 to 136, and private dirty moved from 360 to 356. The C control measured 2,780 KiB RSS, 1,768 KiB PSS and 328 KiB executable RSS. All requested smaps fields were present.

The driver verified 12 wire cases, including separate confirmable responses and both empty ACKs. The memory cohort verified 3,072 reads in 24 windows. The separate profile-off sanity cohort verified 153,600 reads in 24 reverse-order windows across 64-byte and 4 KiB reads with either unprotected traffic or established OSCORE. Across the four capacity cells fat's median rates varied from −0.2% to +2.5% versus thin. The short run checks for gross regressions. It does not resolve small CPU or tail changes.

The reused native target held the pinned dependencies before the thin build. The observed bounded server stages took 15.07 seconds for thin and 69.46 seconds for fat. The sampled peak above each stage's starting target size was 3,784 KiB and 710,416 KiB. The fixed client was built outside those stage timings. These costs include compiler dependency/cache work and three-second monitor polling. They are not matched cold builds or pure linker times.

The app stopped after its bounded cohort. All 51 aggregate receipts were hash-verified on export. The temporary app, source and data were removed, the original app stayed stopped, and Home Assistant Operator returned to observe.

[ELF identities, process mappings, build observations and per-window data](NATIVE-LINUX-HANDLER-20261130.json.gz)
