# Native Linux multi-peer unprotected reads

The fitted Coaptic and libcoap servers both sustained 800 verified 64-byte reads/s with one or two independent UDP peers. Two clients overlapped in every accepted two-peer window. Unpaced throughput rose from 18,794 to 38,004 reads/s for Coaptic and from 16,359 to 37,654 for libcoap. Each added client had its own physical core. These are end-to-end rates for the blocking Python verifier and the fitted servers.

With four peers, Coaptic issued correlated `5.03 Service Unavailable` responses. Libcoap completed every four-peer pilot read. The unchanged Coaptic configuration recovered on every original socket after the accepted response CONs were acknowledged. A separate serial control reproduced the refusal by holding three response CONs unacknowledged before issuing a fourth request. The paired timing comparison covers one and two peers.

## Source and measurement

The measured Coaptic image was built from `f79ec0c4d4ade215780e79c0353f161aa5dcd702` plus the Observe idle guard without an inline attribute. The guard patch SHA-256 is `3b6fabd68c98df9f86810de8c0bb2b2ae2e9b88fb5154b8d6cfb800bfcd70315`. The comparison reused the exact executable from the integrated Linux qualification. That build verified fresh Cargo code generation for the core and the single-entry server. The unchanged C peer used libcoap `851533c3cf63d16984d370ce39d586ecb3694971` with mbedTLS and the fixture’s separate-CON handler. Both executable hashes were verified for every accepted window. [Integrated Linux qualification](OBSERVE-IDLE-20261130.md)

- Coaptic ELF SHA-256 `07e163186a8b6f2ae8ab8653789755a3972e605605d46b7ceefbb7691f9fc2ac`
- libcoap ELF SHA-256 `595c0c1d522a03438bfd77b2001cb2c57b2e2aeeffe1d7816542c9fea74ec8ab`
- Fixture archive SHA-256 `fd9016506ca904925cb2c2507213dc0679c3f4400c00465e55fc4010d062ee29`, from companion revision `31eb422b58e6d646fc214502b3bdabf0f848f92d`
- Gated multi-peer verifier SHA-256 `e6835dd1c5ba31d6a35e3d7b386c7f5a587cbef087497bed3bbe86b431d4e3b6`. Controller SHA-256 `805c673cb0d95bd796f07f93305fecf81bdeaa4e4d917984db64c41036172678`. The receipt records the recipe, lock, entry point, overlay, original verifier, recovery driver and receipt-generator digests. [Machine-readable evidence](MULTIPEER-READS-20261130.json.gz)

Coaptic used the single-service HostControl fixture with buffered Tokio UDP on a current-thread runtime. Its fixed limits were four RX and four TX datagrams of 1,472 bytes, eight duplicate rows, four Observe rows, one RX body slot and two TX body slots of 1,024 bytes each. One TX slot is reserved for control traffic. The Rust process reported 13,568 inline bytes for App including the 2,088-byte adapter, and 11,704 bytes for the separate future borrowing App. Those component sizes and process RSS measure different owners. No server capacity, authentication setting, or protocol behavior changed between peer counts. [Packet admission](../../src/app/admission.rs)

Each lane used one blocking verifier process, one bound UDP socket, a separate request MID range and token namespace, and a single outstanding CON until terminal verification and final ACK. A lane verified the 64-byte body and fixture ETag, the matching request empty ACK, the separate data CON, and the final empty ACK sent with the response MID. Each successful read accounts for two datagrams in each direction. Request MIDs did not wrap, the verified response MIDs were distinct within each peer window, and no socket rotated. The controller proved overlap from intervals between request send and receipt of the final verified data datagram. These intervals do not include time spent verifying that data and sending the final ACK.

The server stayed on logical CPU 4. The client cores for widths one, two and four were 6, 6/8 and 6/8/10/12 respectively, with distinct physical cores verified before admission. The driver retained the archived pacing and wire checks. It added a common monotonic start epoch, process-accounting gates and verified per-lane interval evidence. Clients started and warmed sequentially with 32 warmups per lane. At 800/s, each lane offered 800 divided by width, with aligned admission epochs. At capacity, each lane immediately started another read after finishing the preceding one. The four rounds were two reversed order pairs, with the position order varied between cells. The source-matched repeated Coaptic arm ran the identical ELF.

The timed comparison accepted all 48 windows and 192,000 complete reads, with 384,000 datagrams in each direction. Paced windows contained 3,200 measured reads in total and unpaced windows contained 4,800. Paced windows achieved 800.21–800.45 reads/s. The verifier recorded 62 late pacing periods across the accepted windows, at most 21 in one window. It completed every planned start with no drops, retries or refusals. The original validation app was verified stopped after the temporary app and its files were removed.

## One and two peers

Each value group gives **Coaptic / libcoap / identical Coaptic repeat**. Rows show medians across four windows. Scheduled time measures execution on the selected server or client threads. The clients block on their sockets while waiting for replies. Their 800/s start scheduler sleeps until close to the next release, then polls the clock for up to 150 µs per release. Client CPU includes this pacing and Python verification. CPU and RSS samples bracket the measured workload after warmup and before client report serialization. Aggregate client RSS sums process values and can count shared mappings more than once.

| Peers | Load | Reads/s | p50 µs | p99 µs | Server scheduled µs/read | Clients scheduled µs/read | Server RSS MiB | Client RSS MiB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 800/s | 800 / 800 / 800 | 110.0 / 109.6 / 110.3 | 190.4 / 192.3 / 193.5 | 44.23 / 45.15 / 44.48 | 204.76 / 200.50 / 203.46 | 3.24 / 2.55 / 3.36 | 39.25 / 39.70 / 39.25 |
| 1 | Capacity | 18,794 / 16,359 / 18,954 | 49.3 / 60.1 / 48.4 | 70.8 / 93.5 / 72.2 | 17.69 / 21.71 / 17.78 | 47.63 / 55.09 / 46.82 | 3.28 / 2.72 / 3.29 | 40.40 / 40.50 / 40.51 |
| 2 | 800/s | 800 / 800 / 800 | 262.0 / 255.9 / 259.8 | 414.2 / 413.4 / 442.9 | 41.08 / 44.38 / 41.40 | 313.17 / 311.32 / 309.30 | 3.28 / 2.55 / 3.23 | 78.83 / 78.63 / 78.68 |
| 2 | Capacity | 38,004 / 37,654 / 37,776 | 49.0 / 49.0 / 49.2 | 70.7 / 72.2 / 69.5 | 15.41 / 16.47 / 15.39 | 47.32 / 47.19 / 47.40 | 3.34 / 2.57 / 3.33 | 80.48 / 80.54 / 80.87 |

Each following group gives **median paired libcoap minus mean Coaptic / median absolute difference between the identical Coaptic arms**. C used more scheduled server time at two peers in both load settings. Its server RSS was lower in every cell. Capacity and p99 differences between servers were smaller than the corresponding identical-arm spreads in this cohort. With two peers at capacity, aggregate client scheduled time occupied about 1.8 cores while server scheduled time occupied about 0.6 of its pinned core. The observed rates include the verifier’s own capacity and do not identify the server’s saturation point. [Per-window data and paired metrics](MULTIPEER-READS-20261130.json.gz)

| Peers | Load | Reads/s | p99 µs | Server scheduled µs/read | Clients scheduled µs/read | Server RSS KiB | Client RSS KiB |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 800/s | 0.00 / 0.00 | +1.98 / 14.48 | +0.98 / 1.46 | −1.69 / 2.78 | −734 / 92 | +537 / 150 |
| 1 | Capacity | −1,238 / 2,747 | +13.63 / 18.27 | +2.27 / 3.55 | +3.32 / 9.45 | −561 / 28 | +36 / 370 |
| 2 | 800/s | 0.00 / 0.01 | −15.82 / 61.10 | +3.25 / 1.23 | +2.20 / 27.24 | −735 / 62 | −83 / 208 |
| 2 | Capacity | −251 / 475 | +1.79 / 2.53 | +1.03 / 0.13 | −0.01 / 0.67 | −795 / 58 | −88 / 592 |

The separate Linux process counters give the following charged CPU time in µs per verified read. The client column adds the CPU of all verifier processes. Each group again shows Coaptic / libcoap / identical Coaptic repeat. The process tick is coarser than the per-thread scheduled-time clock.

| Peers | Load | Server process CPU µs/read | Combined client process CPU µs/read |
| --- | --- | ---: | ---: |
| 1 | 800/s | 42.19 / 43.75 / 43.75 | 204.69 / 201.56 / 203.12 |
| 1 | Capacity | 16.67 / 20.83 / 16.67 | 48.96 / 56.25 / 48.96 |
| 2 | 800/s | 40.62 / 43.75 / 40.62 | 314.06 / 312.50 / 309.38 |
| 2 | Capacity | 14.58 / 15.62 / 13.54 | 46.88 / 47.92 / 47.92 |

## Four-peer refusal and recovery

At four peers and a synchronized total of 800/s, Coaptic verified 121 of 160 attempted reads and sent 39 refusals. Unpaced it verified 97 of 128 and sent 31 refusals. Libcoap verified 160 of 160 and 128 of 128 respectively, with four concurrently live lanes observed. Every verified read included both empty ACKs. Each observed Coaptic refusal was a piggyback ACK with the request MID and token, code 5.03, only option 14 with Max-Age 1, and an empty payload. On the same process and the same four sockets, all four later serial recovery reads completed with both empty ACKs after outstanding accepted responses had been ACKed. [Pilot and recovery receipts](MULTIPEER-READS-20261130.json.gz)

The held-ACK control used a fresh server and four peers. It sent the first three reads serially, verified their separate data CONs and withheld their final ACKs. A fourth fresh request got the same 5.03 from Coaptic and a valid separate CON from libcoap. After ACK release, all four peers on each server verified a fresh read using their original sockets. The control reproduces the refusal without simultaneous ingress, a second outstanding request on any one peer, or eight occupied duplicate entries. It supports the explanation that three held outgoing CONs consume the ordinary TX budget while the fourth slot remains available for control replies. The fixture exposes no setting to increase only its TX slot count, and the test collected no internal admission counters. This finding concerns the fitted configuration’s bounded admission policy. [TX headroom and refusal implementation](../../src/app/admission.rs)

The recovery driver's per-lane records check the echoed token and MID at receipt and retain a boolean token-match result. Its second set of concurrent requests reproduced the same total refusals with a different distribution among peers. The `lane_checks[].recovery` field records a later successful read on that lane. The held-ACK control independently records four further successful reads after ACK release. The verified read count excludes every refusal.

An allocating App regression varies just the configured TX count. With four slots it observes three pending responses, one counted admission refusal and a 5.03 with Max-Age 1. With five slots the same four requests leave four responses pending. Repeating a request at the limit replays its original ACK. Both Apps release all held slots on the response ACKs and complete a later read on the fourth peer. The allocating backend also sizes its exchange table from TX capacity. The test uses server responses and checks the ordinary TX refusal counter directly. The native Linux executable used four slots throughout. [Four- and five-slot regression](../../src/app/tests.rs)

An earlier CPU topology gate rejected a proposed set of logical CPUs that shared physical cores. It produced no timed windows. A separate short preflight stopped after Coaptic verified 52 of 64 four-peer unpaced reads and returned 12 responses outside the required success shape. These failed pilots and the later labeled four-peer observations are separate from the accepted timing rows. All 82 stage files were hash-verified at export. The public receipt preserves source and artifact hashes, response roles, MIDs, scalar options, relative intervals and window counts. Host paths, endpoint addresses and ports, absolute host-clock values, credentials and packet contents are omitted. [Complete sanitized evidence](MULTIPEER-READS-20261130.json.gz)
