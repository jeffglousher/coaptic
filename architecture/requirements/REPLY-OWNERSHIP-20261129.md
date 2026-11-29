# Borrowed reply collection and deferred memory

The App now borrows a completed reply in its inbox row. Taking it clears the small ownership record immediately. The response borrow prevents a subsequent mutable operation from overwriting the bytes while the caller can still read them. Deferred responses keep their encoded representation header and existing bounded body owner. Their rows previously reserved another 128 bytes for inline payload they never stored.

## Which memory fell

The Windows x64 benchmark server including the UDP adapter fell from 15,928 to 15,240 bytes. Its benchmark client fell from 15,336 to 14,648 bytes. The Linux amd64 server and client each saved the same 688 bytes. The fixed-pool capacities and the portable UDP adapter are identical in these comparisons.

For the ESP32-S3 ABI, a SmallDevice App with four routes, one Call, one association, four request bindings and zero deferred slots fell from 11,288 to 10,600 bytes, or from 24,984 to 24,296 with blockwise storage. With 32 deferred slots and blockwise disabled it fell from 57,112 to 52,072 bytes. The 5,040-byte difference includes a 136-byte reduction per deferred slot. These are cross-compiled inline object sizes. The device did not answer the endpoint probe, so there is no new device CPU, free-heap or peak-stack result.

## How to read the comparison

Four alternating profiler-off repetitions used a fixed client, a single pending read, 32 warmups, a verified 64-byte or 4,096-byte representation, and a separate confirmable response. Each block included the empty ACK to the request and the ACK to the response. The 800/s arm measured cost at an offered load. The capacity arm ran without pacing. OSCORE comparisons used established contexts. Windows used the stock libcoap benchmark peers for the selected exchanges. The native Linux app used libcoap revision 851533c. Its ABI, process scheduler and crypto backend differ from Windows.

At capacity, Windows served 42,960 and 10,299 unprotected reads/s for the smaller and larger bodies. Libcoap served 36,301 and 8,920. Established OSCORE results were 39,516 and 8,613 for Coaptic, versus 17,117 and 4,032 for libcoap. The corresponding Coaptic server CPU medians were 22.9, 96.6, 25.4 and 114.4 microseconds/read. They matched the preceding Coaptic build at the precision of the process CPU meter. The client's four medians were 22.9, 96.6, 25.4 and 115.7 microseconds/read.

On Linux, the combined core changes delivered 42,032 and 15,037 unprotected reads/s versus 36,353 and 13,681 for C. Established OSCORE delivered 38,775 and 12,118 versus 36,724 and 11,022. The fixed clients and separate server processes appear individually in the receipts. Whole-process RSS includes code, runtime and shared libraries. At 800 small unprotected reads/s Linux Coaptic still used 62.5 microseconds of server CPU per verified read against 43.8 for C. On Windows, the paced 4 KiB unprotected median also favored C, including p99 latency. The core change earns a bounded-memory claim. Neither an across-workload CPU win nor either original 50% CPU target follows.

## Time asleep and time running

In two earlier Linux windows of 2,400 small unprotected reads at 800/s, the original Coaptic server attempted 3.60 and 3.68 receives per verified read, including 1.60 and 1.68 that returned EAGAIN. Libcoap received twice in both. Both servers sent twice. Coaptic's epoll waits spanned 1,188 and 1,192 microseconds/read, of which only 17.3 and 16.2 microseconds ran on the worker thread. The runnable scheduling delay was 0.12 and 1.30 microseconds/read. Most of that interval was waiting for a packet. Coaptic uses edge-triggered socket readiness and a readiness miss can be necessary to rearm a socket.

The process-local syscall wrappers and thread clocks themselves cost CPU. Coaptic's two-window process CPU median rose from 62.5 to 77.1 microseconds/read with measurement enabled. C rose from 41.7 to 54.2. Only profiler-off measurements count toward the throughput and CPU comparison. Shared trace settings were untouched.

The [per-window receipts](REPLY-OWNERSHIP-20261129.json.gz) include separate client/server CPU and memory, latency, offered and achieved load, executable hashes, receipt digests, repeated controls and the underlying syscall counts. The baseline was fb18309 on Windows. The pinned native Linux core 3eb6de5 has identical library and adapter sources. In the first Linux run only inbox ownership changed. In the second Linux run and the Windows run the deferred header was also split. Compare within a run and hold the opposite endpoint fixed. Other controls in the raw trial were excluded from this core decision.

The frozen Linux combined candidate used `src/app/client.rs` with SHA-256 `f1151d9b003925123f740d2a7de0307b04026f06864c5f66f45b2c0a7a0b0e5a`. The merged file at `cbd8106` names the same reply result type with an alias and adds a unit test. The other two changed production files match the frozen candidate byte for byte. The Windows build copied the worktree sources. Its receipts identify the executables by hash.
