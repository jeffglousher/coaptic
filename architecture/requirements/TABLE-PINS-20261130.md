# Removing empty pin headers from allocated protocol tables

A table row can refer to a pinned packet, but the pin belongs to the packet pool. Coaptic kept one empty vector header in each of its duplicate, exchange and Observe tables. At `42be1f7` those three tables use zero-sized pin storage. Datagram and body pools keep their pin flags and still refuse to release a pinned slot.

We withheld the change from production. Its exact Windows server used more resident memory in all 32 comparisons with the previous binary. A separate matched process measurement at 64-byte OSCORE capacity found a median increase of 23 KiB after a read window. The main executable accounted for 36 KiB more resident image pages, while resident private pages fell by 13 KiB. Linux showed the smaller inline allocation and a neutral timing result. This working-set finding applies to the measured Windows executable. [Windows process accounting and peer comparisons](TABLE-PINS-WINDOWS-20261130.md)

## Where the bytes go

Each pair gives bytes before and after the change. The App rows in this table use synchronous callback I/O. The native server measurements below use an async transport. Each App already includes its storage.

| Owner | Windows x64 | ESP32-S3 compiler target |
|---|---:|---:|
| Allocated storage object | 664 → 592 | 344 → 304 |
| Allocated App with datagrams | 8,912 → 8,840 | 7,680 → 7,640 |
| Allocated App with blockwise pools | 13,008 → 12,936 | 11,776 → 11,736 |
| Fixed Constrained App with blockwise pools | 29,800 → 29,800 | 28,752 → 28,752 |

The three removed headers total 72 bytes on x64. Target alignment brings
the saving to 40 bytes on ESP32-S3. The ESP32-S3 synchronous poll frame
remained 6,720 bytes in the allocated fixture. All 12 Windows startup
allocation traces retained identical requested sizes and counts. At four
RX and four TX slots with 1 KiB body slots the requested heap remained
23,446 bytes. A separate four-arm comparison obtained the same header
savings when combined with the withheld receive-slot experiment.
[Source, compiler, layout and allocation evidence](UNPINNED-TABLE-LAYOUT-20261130.json.gz)

The fixed tables already used zero-length pin arrays. The allocated version
first removed the backing allocations in #695. A private replay experiment
also tried removing the headers together with changes to message lookup.
This comparison isolates the header change, including unchanged capacity,
allocation-refusal behavior, pin lifetime and reuse. Baseline and candidate
each passed all 278 scoped storage tests. [Earlier allocated table change](https://github.com/jeffglousher/coaptic/pull/695)

## Native Linux storage and server

The Linux heap proof accepts the exact requested limit and rejects a limit one byte smaller. It measures allocated storage layout at the matched four-RX/four-TX server capacities.

| Source arm | AllocMemory inline | Requested heap, 1 KiB body slots | Requested heap, 4 KiB body slots | Server ELF .text |
| --- | ---: | ---: | ---: | ---: |
| Pre-memory baseline | 664 B | 23,446 B | 32,662 B | 922,776 B |
| RX-only | 664 B | 23,350 B | 32,566 B | 923,144 B |
| Table-only | 592 B | 23,446 B | 32,662 B | 920,392 B |
| RX plus table | 592 B | 23,350 B | 32,566 B | 924,664 B |

The Rust server App including its UDP adapter fell from 13,568 to 13,496 inline bytes with table-only. Its separately reported loop future remains 11,704 bytes. These measured types do not include the complete outer setup future or the runtime.

The baseline is `0be7740`. The prior `3ee127d` comparison differs only in test code. RX-only uses exact `7c18495`. Both table arms add patch SHA-256 `6dd8555833fcc60833d14425f9afae6756d84101a07c2ad6bf1717ff4d23ade0` to their respective base. The library, server and heap proof were freshly built for all four source arms. Each executable is independently identified. The prior ELF recorded in the factorial receipt is the earlier baseline at `3ee127d` (SHA-256 begins `12909151`). The earlier RX-only candidate begins `5731d39a`; the newly built RX-only arm begins `ab5329a3`. Both RX executables have 923,144 bytes of code. [Earlier RX-only binaries](ALLOCATED-RX-20261130.json.gz) Both table-only source files match `42be1f7` after newline normalization. [Factorial receipt with source, binary and heap proof hashes](TABLE-PINS-20261130.json.gz)

## Focused factorial

Five position-balanced rounds compared the four source arms plus an identical baseline launch in each of three cells. The 75 windows verified 280,000 reads and 1,520,000 datagrams in each direction. Twelve before and twelve after wire checks verified both empty ACKs for all source arms and selected cells. The fixed original spin client, separate-CON handler, established security and fixed physical CPU placement matched the preceding Linux studies.

Each cell below reports the median difference from the same-round mean of the two baseline arms. The last column gives the median absolute spread between the identical baseline launches.

| Cell | Metric | RX-only | Table-only | RX plus table | Identical spread |
| --- | --- | ---: | ---: | ---: | ---: |
| 64 unprotected 800/s | reads/s | -0.001 | -0.002 | -0.002 | 0.004 |
| 64 unprotected 800/s | p50 µs | -0.91 | +1.32 | -1.57 | 1.79 |
| 64 unprotected 800/s | p99 µs | -14.07 | -1.89 | -0.30 | 8.96 |
| 64 unprotected 800/s | server scheduled µs/read | -0.22 | +0.39 | +0.38 | 1.08 |
| 64 unprotected 800/s | server RSS KiB | -42.00 | -66.00 | -30.00 | 52.00 |
| 64 OSCORE 800/s | reads/s | +0.000 | -0.000 | -0.000 | 0.001 |
| 64 OSCORE 800/s | p50 µs | +0.42 | +1.37 | -0.63 | 1.38 |
| 64 OSCORE 800/s | p99 µs | +3.37 | +7.24 | -0.96 | 6.35 |
| 64 OSCORE 800/s | server scheduled µs/read | +1.03 | +1.11 | -0.01 | 1.19 |
| 64 OSCORE 800/s | server RSS KiB | -42.00 | +26.00 | +30.00 | 68.00 |
| 4,096 OSCORE capacity | reads/s | -161.55 | -209.54 | +229.80 | 983.08 |
| 4,096 OSCORE capacity | p50 µs | -0.14 | +1.45 | -0.60 | 0.42 |
| 4,096 OSCORE capacity | p99 µs | +6.04 | -4.93 | -5.24 | 24.25 |
| 4,096 OSCORE capacity | server scheduled µs/read | +1.36 | +1.60 | -1.00 | 5.72 |
| 4,096 OSCORE capacity | server RSS KiB | +16.00 | +32.00 | -20.00 | 28.00 |

At 4 KiB OSCORE capacity the paired scheduled CPU differences were +1.36 µs/read for RX-only, +1.60 for table-only, and −1.00 for the combination. Identical-baseline spread was 5.72 µs/read and 983 reads/s. These windows leave the interaction unresolved. The two small paced cells had stable rates. Table-only showed an adverse short-window OSCORE p99 estimate of +7.24 µs, against 6.35 µs identical-arm spread, and exceeded both controls in three of five rounds. The full comparison below checks the table-only arm with independently ordered controls. The factorial RSS observations varied across cells and do not resolve the 72-byte inline saving.

## Eight-cell table-only check

The independently ordered cohort used the exact factorial table-only ELF `567cd100f347684de3fc5b5e749f13971163cf90f202b7fbdb1aa211853a1e3e`, the exact baseline ELF and an identical baseline repeat, plus the stock libcoap fixture. The measured table-only inputs match the two production source edits at `42be1f7b49dffc05ca0559ea2fe04f76477c6536` after CRLF-to-LF normalization. The build and source hashes in the receipt identify the measured binaries.

Four position- and predecessor-balanced orders covered both sizes, both security modes and 800 reads/s or capacity. The 128 windows verified 550,400 full reads, 2,483,200 datagrams per direction and zero dropped starts. Twelve before and twelve after wire gates verified both empty ACK identities for each of the three binaries across the four size/security combinations. The four exact ELF artifacts, including the frozen client, were hash-verified and retained privately before the app was removed. [Full matched receipt](TABLE-PINS-FULL-20261130.json.gz)

Each statistic below gives the same-round paired median in two comparisons. The first value is table-only minus the mean of the two baseline arms. The second value is table-only minus libcoap. CPU reports scheduled server or client microseconds per read. RSS reports KiB. The receipt also retains process CPU, identical-arm spread, individual arm medians and all individual windows.

| Bytes | Security | Load | Reads/s | p50 µs | p99 µs | Server CPU | Client CPU | Server RSS | Client RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | unprotected | 800 | -0.001 / -0.002 | +0.21 / -0.54 | +3.08 / +18.64 | -0.02 / -0.13 | +1.58 / +1.17 | -10 / +646 | +68 / +24 |
| 64 | unprotected | capacity | +914 / +5,282 | -0.31 / -3.63 | -0.97 / -1.32 | -0.25 / -3.23 | -0.53 / -3.35 | +13 / +652 | +47 / -14 |
| 64 | OSCORE | 800 | +0.001 / -0.000 | -0.31 / -2.32 | -4.69 / -4.87 | +0.02 / -2.35 | -0.75 / -2.61 | -26 / +604 | -28 / -6 |
| 64 | OSCORE | capacity | -1,828 / +2,024 | +0.25 / -2.12 | +4.84 / +1.57 | +0.54 / -1.95 | +1.18 / -1.50 | -24 / +570 | +46 / -16 |
| 4,096 | unprotected | 800 | -0.002 / +0.008 | -1.34 / -17.22 | +3.08 / -12.54 | -0.66 / -16.14 | -1.04 / -17.15 | -4 / +686 | +15 / -34 |
| 4,096 | unprotected | capacity | +530 / +1,343 | +3.33 / +3.62 | -5.58 / -11.51 | -3.30 / -7.24 | -4.06 / -7.35 | +43 / +750 | +46 / -8 |
| 4,096 | OSCORE | 800 | +0.003 / +0.008 | -0.96 / -21.80 | -9.01 / -24.96 | -1.80 / -18.21 | -3.72 / -20.21 | -11 / +608 | +4 / +26 |
| 4,096 | OSCORE | capacity | +92 / +1,822 | +0.42 / -13.13 | -1.94 / -18.73 | -0.62 / -10.65 | -0.55 / -12.71 | +40 / +400 | -30 / -56 |

All eight table-only rate, p99 and scheduled server CPU estimates fell within the corresponding identical-arm spreads. The 4 KiB OSCORE capacity differences were +92 reads/s, −1.94 µs p99 and −0.62 µs scheduled server CPU per read, with identical-arm spreads of 485 reads/s, 19.85 µs and 2.83 µs/read. The +7.24 µs small paced OSCORE p99 estimate from the factorial did not repeat. Its full-cohort paired median was −4.69 µs against 4.93 µs identical-arm spread. The full comparison supports the inline reduction without evidence of repeatable material timing degradation on this host. RSS samples remain inconclusive for the table-only change itself.

The small capacity gaps against libcoap favored table-only Coaptic by 5,282 reads/s in unprotected operation and 2,024 reads/s in OSCORE, in three and four paired rounds respectively. The large capacity rates varied by order. At 800 reads/s libcoap had an 18.64 µs paired p99 advantage on 64-byte unprotected reads in three of four rounds. Table-only Coaptic used less scheduled server CPU in all paced 4 KiB pairs, by 16.14 and 18.21 µs/read in the two modes. Libcoap used less server RSS in every matched round of all eight cells.

## Physical device status

At 03:51 UTC on November 30 the recorded CoAP, ESPHome API and OTA
interfaces did not respond. The recorded hostname did not resolve and
Windows reported zero serial ports. Home Assistant also reported the
device's address and uptime sensors unavailable. Its seven-day address
history contained only the previously recorded IP. The target object
sizes above are cross-compiler results. The last physical worker comparison
also used a different read shape, with a 7-byte body and two blocks for
2,000 bytes. The C device fixture supported unprotected reads.
[Physical measurements and source](LANDED-LIBCOAP-20261125.md)

## Correctness checks

The exact product revision passed 1,744 tests with all features and 1,073 with default features disabled. Each configuration reported one ignored test and zero failures. Both all-target Clippy checks passed with warnings denied. The feature suites overlap. They exercise bounded admission, refusal and reuse, retransmission, cancellation and expiry. [Exact feature-suite results and Clippy log hashes](TABLE-PINS-CHECKS-20261130.json)

The full host fixtures verify the empty ACK for every request and the final ACK for each separate response.
