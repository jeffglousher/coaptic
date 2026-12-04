# Initializing the allocated datagram and body pools

With 128 KiB body slots, constructing and dropping an allocated storage instance took 467 µs on native Linux. Initializing each byte buffer in bulk reduced that to 78 µs. The configured pools requested 413,590 heap bytes in both builds. Applications pay this setup cost when they construct storage.

The previous constructors reserved each buffer in full, then called a fallible element initializer and pushed one zero per iteration. The release executable still checked capacity inside that loop. The new constructors reserve the same capacity with `try_reserve_exact` and resize the buffer to its initialized length. The allocation error returns through the existing `BuildError` path. The new native executable calls `memset` for both pool types.

## Native Linux setup cost

Each row shows the median elapsed time for one complete construction and teardown with a warmed allocator. The three arms ran in all six orders. The repeat launched the original executable a second time. The four configurations account for 72 windows and 54,889,200 constructions. The probe checked exact-budget acceptance, refusal at one byte under positive budgets, initialized contents and release/reuse of pinned storage. The timed loop measured construction and teardown separately from those contract checks.

| Configured storage | Heap bytes requested | Previous | Bulk initialization |
|---|---:|---:|---:|
| Empty | 0 | 95.7 ns | 98.5 ns |
| Datagram pools, body support disabled | 18,208 | 11.86 µs | 0.59 µs |
| Datagram pools and 4 KiB body slots | 32,662 | 24.16 µs | 0.99 µs |
| Datagram pools and 128 KiB body slots | 413,590 | 466.95 µs | 77.69 µs |

For every nonempty shape, the changed executable used less elapsed time than both controls in all six rounds. Process CPU confirmed the reduction. The empty configuration moved 1.36 ns in the paired estimate, within the 5.66 ns identical-run spread. The measured source was `23e5084` with only the payload-initialization change. [Native executables, disassembly excerpts, complete probe and raw measurements](NATIVE-LINUX-ALLOCATED-POOL-SETUP-20261204.json.gz)

The probe checked the full initial capacity of RX and TX datagrams and TX bodies. On RX bodies it checked the empty filled prefix and pin on acquisition. Reacquiring released slots restored an empty logical length. The numeric configurations initialized all eight datagram buffers and all three body buffers. Their times include table setup and teardown.

## Complete network reads

The native Linux verifier completed 475,200 UDP reads across 72 windows. The test switched the server or client independently in two capacity workloads, 64 B unprotected and 4 KiB with OSCORE. Median paired changes in scheduled server CPU were +0.055 and −1.708 µs/read, with identical-launch spreads of 0.382 and 4.065 µs. On the client, the corresponding changes were +0.308 and +0.165 µs, against spreads of 0.317 and 1.089 µs. Throughput and p99 stayed within the control spread in each cell. These results place the observed benefit at setup.

On the measured runtime source, 1,748 all-feature tests and 1,075 no-default-feature tests passed. Strict Clippy passed in both configurations. [Per-role UDP measurements, source hashes and checks](NATIVE-LINUX-ALLOCATED-POOL-UDP-20261204.json.gz)
