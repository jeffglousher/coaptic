# What costs persist on the send and route paths

## Sending a confirmable response on Windows

The fixed and allocated stores immediately looked up a pending message after recording the same endpoint, slot, message ID and timer. A candidate returned the values the store had just written and skipped the nonexistent timer of a non-confirmable send. On confirmable sends the caller continued to read the installed timer after acceptance. This preserves custom backends that acknowledge a successful commit with an earlier snapshot. The bounded clock test checked that the first retry is scheduled from send acceptance. All 1,268 library tests and 47 deferred/Block2 tests passed in this trial.

Six rounds permuted both copies of the original server and the candidate, completing 1,130,400 reads. The separate response and both empty acknowledgments were verified for every block. The fixed client and security settings were identical across arms. Each metric gives **original / identical original / candidate**. CPU and latency are per complete verified read. WS is the OS process working set.

| Mode | Bytes | Load | Server CPU µs | Client CPU µs | Median µs | p99 µs | Verified reads/s | Server WS MiB | Client WS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| oscore | 4096 | Capacity | 116.13 / 114.02 / 117.19 | 116.13 / 114.02 / 117.19 | 114.00 / 112.95 / 114.20 | 171.05 / 163.65 / 159.95 | 8,653 / 8,698 / 8,562 | 6.27 / 6.27 / 6.28 | 5.11 / 5.11 / 5.11 |
| oscore | 64 | Capacity | 26.37 / 26.04 / 26.04 | 26.37 / 26.04 / 26.37 | 25.85 / 24.85 / 24.95 | 33.85 / 34.00 / 45.25 | 38,093 / 38,296 / 37,736 | 6.21 / 6.21 / 6.22 | 5.21 / 5.21 / 5.21 |
| unprotected | 4096 | Capacity | 99.24 / 99.24 / 98.18 | 99.24 / 99.24 / 98.18 | 97.05 / 96.35 / 96.50 | 132.85 / 158.60 / 168.85 | 10,124 / 10,085 / 10,136 | 6.16 / 6.16 / 6.16 | 5.03 / 5.03 / 5.03 |
| unprotected | 64 | Capacity | 24.09 / 23.76 / 23.76 | 24.09 / 24.09 / 24.41 | 23.00 / 22.85 / 23.20 | 39.55 / 45.75 / 39.65 | 41,789 / 41,572 / 40,867 | 6.10 / 6.10 / 6.10 | 5.13 / 5.13 / 5.13 |

The small unprotected throughput decreased from 41,789 to 40,867 reads/s by arm median. The candidate improved throughput in exactly three of six pairs in each workload. We kept the existing implementation. The source-level reduction in lookups did not give a repeatable end-to-end gain.

## Sending to an already resolved UDP address

A separate candidate changed the portable Tokio adapter from an awaited socket send to polling the socket directly at a resolved address. Six order permutations per workload verified 1,360,800 reads at capacity and 800/s. Each metric gives **original / identical original / direct poll**.

| Mode | Bytes | Load | Server CPU µs | Client CPU µs | Median µs | p99 µs | Verified reads/s | Server WS MiB | Client WS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| oscore | 4096 | 800 | 183.11 / 144.04 / 178.22 | 192.87 / 144.04 / 195.31 | 163.60 / 164.75 / 162.30 | 330.10 / 335.15 / 328.90 | 800 / 800 / 800 | 6.26 / 6.26 / 6.25 | 5.09 / 5.09 / 5.09 |
| oscore | 4096 | Capacity | 115.08 / 116.13 / 114.02 | 115.08 / 116.13 / 114.02 | 114.15 / 113.65 / 113.30 | 153.95 / 157.05 / 153.70 | 8,606 / 8,647 / 8,682 | 6.25 / 6.25 / 6.25 | 5.11 / 5.11 / 5.11 |
| oscore | 64 | 800 | 68.36 / 61.04 / 46.39 | 85.45 / 85.45 / 78.12 | 63.10 / 65.08 / 66.50 | 114.55 / 110.55 / 111.10 | 800 / 800 / 800 | 6.20 / 6.20 / 6.19 | 5.06 / 5.06 / 5.06 |
| oscore | 64 | Capacity | 27.02 / 26.04 / 25.72 | 27.02 / 26.37 / 26.04 | 27.20 / 25.05 / 24.75 | 49.15 / 38.10 / 44.75 | 36,995 / 37,860 / 38,152 | 6.19 / 6.19 / 6.17 | 5.21 / 5.21 / 5.21 |
| unprotected | 4096 | 800 | 146.48 / 175.78 / 139.16 | 153.81 / 195.31 / 146.48 | 142.40 / 143.10 / 144.30 | 310.85 / 302.30 / 273.15 | 800 / 800 / 800 | 6.16 / 6.16 / 6.14 | 5.01 / 5.01 / 5.00 |
| unprotected | 4096 | Capacity | 99.24 / 99.24 / 100.30 | 100.30 / 99.24 / 100.30 | 97.60 / 97.35 / 97.05 | 173.70 / 170.90 / 151.85 | 9,891 / 9,941 / 10,056 | 6.15 / 6.15 / 6.13 | 5.03 / 5.03 / 5.03 |
| unprotected | 64 | 800 | 58.59 / 61.04 / 70.80 | 75.68 / 85.45 / 73.24 | 64.47 / 61.40 / 62.50 | 102.45 / 105.45 / 103.55 | 800 / 800 / 800 | 6.10 / 6.10 / 6.07 | 4.99 / 4.98 / 4.99 |
| unprotected | 64 | Capacity | 23.76 / 23.44 / 23.44 | 23.76 / 23.76 / 23.44 | 22.80 / 22.70 / 22.80 | 34.95 / 41.20 / 30.75 | 42,562 / 42,245 / 42,734 | 6.09 / 6.09 / 6.06 | 5.13 / 5.13 / 5.13 |

For small OSCORE reads, capacity increased from 36,995 to 38,152 reads/s. Repeating the original binary alone reached 37,860. The unprotected small-read throughput improved in two of six pairs. Across the 800/s windows the client missed 22 pacing periods and completed every attempted read. Direct polling also changes Tokio's cooperative accounting after spurious writability and leaves a canceled task's writer waker installed until a later writable event. The original adapter remains in use.

## Which code the native benchmark includes

The Windows PE and PDB match at GUID `fe0e8752-f54b-4b89-a6d2-5b088115281c`, age 1. Resolving 6,122 procedure records to 5,610 distinct code ranges and accounting separately for shared addresses, padding and uncovered bytes gives the following partition of the executable text section. This is code in the release executable. RSS is a different measurement, taken on Linux. [Linux process mappings](NATIVE-LINUX-LIBCOAP-20261129.md)

| Named code group | Bytes in Windows .text |
| --- | ---: |
| Coaptic App and protocol | 4,468,695 |
| Standard library and native runtime | 713,722 |
| Benchmark server and CLI | 609,730 |
| Other named procedure | 484,673 |
| Bundled peer and DTLS crates | 475,063 |
| Async and socket runtime | 326,149 |
| Coaptic storage and IO | 308,715 |
| Crypto crates | 239,903 |
| No procedure span | 190,869 |
| Coaptic other | 55,381 |
| Ambiguous exact-range aliases | 3,415 |
| Coaptic Tokio adapter | 582 |
| **Total** | **7,876,897** |

Ten distinct async receive-dispatch procedures account for 810,620 bytes. Ten async engine-poll procedures account for 536,458 bytes. The largest receive-dispatch procedures are specialized for multiple profiles and storage types selected by the benchmark command line. Each total deduplicates exact address ranges within that function family. An individual deployment uses its configured set of entry points. These sizes do not establish how much text one deployed App can remove or which pages a particular process touched.

## ESP32-S3 handler call

The retained ordinary and metered ESP32-S3 images both copy a 224-byte Request into a stack temporary on the successful registered-route path. The ordinary image calls ROM memcpy at 0x4201cd50, and the metered image at 0x4201ce74. Their instruction streams reserve stack in the async dispatch prologue without clearing the full frame. No current hardware cycle cost is available for the copy.

Matched ESP32-S3 release object builds tested two changes at `dd66be3`. First, Site obtained the registered handler and called it directly. This removed MethodRouter::call, but the compiler still called memcpy for 224 bytes at Site offset 0x2b5 and passed the copy to the handler. Second, the App selected the handler using a borrowed path and method, then called the handler from the owner of the Request. Each of two async dispatch specializations now emitted the copy in the caller at offset 0x11731 or 0x132a7, then passed the destination to the callback. Dispatch frames remained 0x2cf0 and 0x2da0 bytes and dispatch machine code grew by 160 and 161 bytes. Both candidates were rejected.

The recorded board API and OTA ports did not respond, its recorded hostname did not resolve, and Windows enumerated zero serial ports. These are target-object comparisons. The historical physical-device worker gap remains open. [Historical device worker measurements](LANDED-LIBCOAP-20261125.md)

[Window values, binary hashes and code attribution](NATIVE-SEND-AND-DISPATCH-20261129.json.gz)
