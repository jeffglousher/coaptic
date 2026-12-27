# Project plan

Updated 2026-12-27 UTC. Full-time adoption depends on predictable timing under
changing load, followed by CPU per verified completion, equivalent blockwise
memory and sustained stability. Track implementation and comparison work in
[#650](https://github.com/jeffglousher/coaptic/issues/650) and remaining device
qualification in [#130](https://github.com/jeffglousher/coaptic/issues/130).

## Current goal

Beat the strongest functionally comparable CoAP implementation on CPU in every
supported workload. Match or improve on peer memory use and long-run stability.
Start with a real streaming client's page, wait, replay, cancellation and resume
operations. Use the [validation suite](https://github.com/jeffglousher/coaptic-validation/tree/main/tools/benchmark)
to select the leading peer for each workload and extend it where coverage is
missing. Include stock libcoap wherever it supports the same operation.

Compare idle, steady, burst, capacity, saturation and recovery under unprotected
and established OSCORE operation. Record CPU for each endpoint, verified useful
work, tail latency, jitter, missed deadlines and refusals. Match block size,
retained bodies, concurrent exchanges, security and replay capacity before
comparing memory. Exercise reconnect and resource reuse over a sustained run.
Publish losses, measurement uncertainty and unsupported cells alongside wins.

## Independent validation

The [correctness worklist](architecture/requirements/INDEPENDENT-VALIDATION.md)
tracks the remaining gates. The current integration starts from #875 and
includes discovery filtering, bounded Message ID reuse, upload refusal and
recovery, Observe continuation identity, Q-Block negotiation and option
handling. It also includes separate RX/TX body capacities, static response
backing and storage reuse in App and OSCORE. The transport boundary is
unchanged.

App distinguishes concurrent Block1 and Q-Block1 uploads by the ordered
Request-Tag list, including empty values. A duplicate or future Q-Block1
payload uses the selected upload for recovery. The raw RX slot API still
reserves one upload per peer and first tag. An unprotected client resets
a valid Q-Block1 missing-block report for a forgotten token. The server
can release the partial upload on a Reset for its current report. Protected
uploads retain their authenticated recovery path. The independent suite
verified unprotected cancellation and slot reuse on the #883 tree with a
shared token per upload. Unprotected NON uploads can now select
`q_block1_distinct_tokens()` for a fresh token per payload and repair.
The first token identifies the Call. Later tokens and their payload-set
indices use the remaining space in its 512-byte request buffer. Independent
unprotected loopback checks covered completion on earlier tokens, repair,
cancellation and Q-Block2 replies on the answering token. Delayed NON
Continue and missing-block reports from a completed Q-Block1 upload
cannot replace its partial reply. An ordinary 4.08 still ends the Call.
Local sync and async checks cover a lost upload block, reordered delivery,
a missing reply block and a lost window request in one exchange. OSCORE
checks distinguish old packets from fresh feedback bound to the final
repair. Keep independent multi-set loss and protected checks open.

NON Q-Block1 clients check Continue against the current payload set and use
one randomized interval per upload when feedback is lost. A missing-block
report that crosses payload sets triggers one set of repairs per interval,
including after the final upload block. Timer progress does not acknowledge
data. Unprotected uploads retain missing-block report
IDs for the life of the upload. Duplicate reports cannot postpone the next
set. Exhausting the bounded history retires that Call before another send.
Verify lost, delayed and repeated Continue and repair reports, protected
recovery and concurrent proxy-tagged uploads independently.

The client bounds incomplete Q-Block2 replies by the first fragment's
Max-Age (60 seconds if omitted) and NON_PARTIAL_TIMEOUT. Expiry frees
the receive slot before another response is admitted. A partial Observe
notification can expire without ending the registration. Continue and
repair requests follow the notification's lifetime and the Call deadline.
A NON notification uses NON Continue even after a CON registration.
A newer unprotected Observe serial starts a new lifetime even if the ETag stays
the same. Duplicate fragments preserve the original deadline. A late
repair cannot reopen an old body after a newer notification fits in
one datagram or replace a newer classic Block2 exchange. Unprotected
notification repairs use a separate token so a delayed block cannot
start a reply to a renewed registration. Continue uses the observation
token. OSCORE retains its request binding. Verify expiry, renewal, late
repairs and reuse independently across client profiles.

For tagged NON writes, retain the Q-Block2 result for repair
without dispatching the write again. An empty request can retrieve the
result by its ordered options, including all Request-Tags. The prepared
result survives a failed send or cancellation of the send future until
its deadline. When a full slot cannot store the selection, refuse a
possible repair with 5.03 before dispatch. A different selection can
still identify another retained reply. A deferred write also refuses
repairs until its result exists. A partial send leaves the result
available for repair and the handle available for completion retry.
The independent suite checked
the write count and reply bytes for unprotected static and borrowed
results, including reordered conditional uploads. Verify interrupted
sends, full-slot refusal, expiry, protected and deferred replies with
independent peers.

For ordinary CON and NON GET Q-Block2, a fresh-token Continue can resume
a unique retained whole-body response with one TX slot. After an empty
ACK the separate NON sets use the original token and OSCORE request
binding. A repair uses its own token and binding. A deferred server
answers an invalid or busy fresh-token Continue with 4.00 or 5.03 on
the requesting exchange. The stream and any pending repair keep their
deadlines.

With a retained Q-Block2 reply, a fresh GET or FETCH can request block
zero alone or first in a list with M clear. NUM=0 with M set still
starts a new whole read on a fresh token. Independent unprotected FETCH
checks covered first-block recovery and atomic 4.00 refusal of past-end
repairs without moving the original deadline. For a retained ordinary
read, also refuse a fresh same-size Continue beyond the body on its
own exchange. Verify this separately from active repair admission.

Whole-body Q-Block2 replies to an unfragmented FETCH also advance if
Continue is lost. A fresh token can select a unique retained reply when
the full query payload and selecting options match. An immediate handler
refuses a multi-set reply with 5.03 before sending the first set if the
query or reply metadata cannot fit. Independent unprotected checks
covered fresh and lost Continue, query isolation and capacity recovery.
Repairs restart the original pacing interval from the last send.
Deferred handles require the entire encoded selection to fit 512 bytes.
Keep protected peer checks and larger deferred queries open.

Cross-token matching requires a complete
selection and retained reply metadata. Plain GET selections stream their
options in order. Immediate replies retain only Location and Echo alongside
the key because the transfer already owns the other metadata. Byte-backed
slots can use spare space after the payload for excess reply options or for
a complete key that exceeds the inline bound.

If the snapshot still cannot fit, a known selection mismatch returns 4.00
even on the original token. A matching retry can use the handler and body
identity check. A changed representation returns 5.03 without advancing
the old body. A retained selection still counts toward ambiguity
even without a complete reply. A fresh token receives 4.00 for multiple
matching owners or 5.03 when storage prevents safe selection or delivery.
Acknowledging a new window extends an ordinary stream's inactivity deadline.
Deferred replies keep their configured deadline and inline selection bound.
An oversized plain GET cannot be admitted by omitting Request-Tag or other
selection options.

An immediate Q-Block2 repair can name multiple payload sets in one
request. The server sends the first NON set immediately, after an empty
ACK for a CON request, and reuses one random interval from each set's
last accepted send. Continue uses the original stream
token. A pending repair retains its own token even when Continue finishes
the stream first. A selective GET after completion can start a new
response and holds its body only through the last scheduled set.
The schedule shares spare selection space and can move an inline key
into unused body bytes. Insufficient space for the schedule or a competing
repair on a different token can produce 5.03 before partial delivery.
Check concurrent streams and protected peers independently.

For a one-off selection, a possible competing repair gets 5.03 before
handler dispatch. A difference in the ordered options or FETCH payload
can rule out the busy selection. A matching check value never authorizes
delivery. An unrelated immediate blockwise read that needs an occupied
slot gets 5.03, allowing a due set to go out in the same poll. Completion,
interruption or expiry releases a temporary body and returns a preloaded
Engine window to its original owner.

Ordinary deferred Q-Block2 replies pace separate NON payload sets even
when a CON request first receives an empty ACK. A smaller requested SZX
selects the repair ranges without changing the stored representation.
For whole-body GET and FETCH, a lost Continue at either boundary no
longer stops the stream. A repair pauses the original cursor. A late
poll sends one set, and a failed send resumes at the first unsent block.
If Continue arrives during that retry interval, resume at the block
containing the first unsent byte in the requested block size. Explicit
repairs leave the stream cursor in place.
On the #888 tree, independent unprotected NON GET and FETCH checks
confirmed that a deferred read can serve a repair after an interrupted
first set without invoking the handler again. A competing repair received
5.03, completion retry returned the full body, and expiry at the next
repair deadline suppressed the queued block.

Local sync and async checks also cover CON, a competing Continue,
cancellation and reuse, both unprotected and with OSCORE. An empty ACK
can still be replayed after the body expires. Verify these cases and
the original and repair request bindings independently. Keep Observe
responses separate.

When Continue is lost, a retained ordinary GET with complete reply
metadata can send its next Q-Block2 set after the same randomized interval.
A late poll advances one set. Repairs take priority over automatic
progress. An interrupted first set with accepted data retains its
resumable snapshot. A repair that delivers a previously unsent block
of a non-final set counts toward opening the next set on Continue.
Keep interrupted sends and partial repairs open for independent checks.
Only a peer opening a new window refreshes
the inactivity deadline. If the slot cannot hold the full selection
and reply options, the server cannot reconstruct the response on a
timer. That case still requires an original-token request and identity
check.

For NON Observe, the retained Q-Block2 notification now keeps a timer
beside its last Message ID. A missed Continue advances one set at a
time with the original token, Observe value and request binding. Timed
repairs keep their own token and omit Observe. A cancelled send can
resume at the first uncommitted block. A retained notification tracks
consecutive accepted Message IDs for Reset, including during partial
deferred completion. Earlier ranges use spare selection bytes. A full
selection or repair can displace those ranges. App and Engine expire NON Reset
identifiers independently of the deferred body deadline and the pacing
deadline shared by observers. The independent suite verified progress
at both boundaries for registration and later updates. In controlled
unprotected and OSCORE runs an earlier matching Reset stopped delivery
and a different source port preserved it. Reset itself is unauthenticated.
Verify interrupted sends, replacement and Message ID reuse separately.
If the first
set of an update stops after a NON packet was accepted, keep its last
Message ID and pace the next update from that acceptance. A changed
value must use a new Observe sequence.

The local controls cover one and two owners, ambiguity, static and
borrowed bodies, deferred completion, option retention, OSCORE, repair,
repeated requests, expiry and slot reuse.

The independent suite confirmed the original one-slot recovery on #881
and checked concurrent downloads across resource changes, repeated
options and full body slots. Keep frozen refusal expectations separate
from successful service of a complete snapshot. If a full slot cannot
store a long key, a differing option checksum can exclude that owner.
Equality alone cannot authorize a fresh token. Independent checks through
523ec4c covered original-token selection changes, deferred Request-Tag
admission and expiry. Track the protected 16-option capacity separately.

The independent suite confirmed managed EDHOC ACK handling on a1f551b
against 83cdd2c. Windows UDP loopback covered sync and native async
initiators with a fixed Coaptic responder and a controlled clock.
A matching 2.04 ACK without Content-Format stopped retries without
advancing authentication or extending the response deadline. Withheld
and mismatched ACKs preserved retries. An empty ACK after message 3
still requires a separate message 4.

The direct UDP example at e3d9030 reserves all four possible initiator
Message IDs, including the Echo retry and a final error. Local loopback
covered loss of message 3 or 4 and one authorized PUT after recovery.
Managed sync and native async at 7ce5c44 use the first Echo occurrence
just as the direct controller does. The recovery example routes delivery
controls by bootstrap MID. A rejected replacement leaves the established
session usable. The local controls used Coaptic at both ends.

The independent direct run on a1f551b with stock aiocoap 0.4.16 did not
reach a protected PUT in either direction. The selected profile requires
explicit Content-Format. It was absent on the peer's message 1 as initiator
and message 2 as responder. Keep both directions open pending message 4
and a verified protected operation with unmodified traffic. A relay
adding format 65 to messages 1 and 3 completed the reverse exchange.
Verify the updated managed and recovery paths independently.

Qualification and comparative leadership remain open. After correctness,
measure changing-load timing and jitter before CPU, memory and sustained
stability under [#650](https://github.com/jeffglousher/coaptic/issues/650).

## Evidence from earlier goals

The December 4 comparison used a 50% CPU reduction against original Coaptic
as its target. Those measurements remain available for regression analysis.
Current acceptance uses matched peer results across the full workload matrix.
Detailed results are in the [evidence history](architecture/requirements/PROJECT-HISTORY-20261117.md).

The packed Windows registered-I/O prototype served three simultaneous clients at
76.1% of original server CPU unprotected and 73.8% with established OSCORE at
64 B capacity. Both need another 4.34 µs/read at the paired median to meet the
50% target. With 24,000 reads per paced window at 800/s the ratios were 60.2%
and 54.7%. Collecting four receive completions at once raised single-peer
unprotected CPU and gave no three-peer CPU improvement beyond repeat variation.
Arming the next receive notification before dispatch then raised server cycles
in every three-client order under both security modes. The prototype retains
notification on an empty queue.
[Early notification trial](architecture/requirements/WINDOWS-RIO-APP-20261204.md#arming-the-receive-notification-before-dispatch) · [Three-client comparison and reproducible fixture](architecture/requirements/WINDOWS-RIO-APP-20261204.md#three-simultaneous-clients-on-the-packed-prototype)

The Windows registered-I/O completion-port prototype used 51.3–60.0% of
original server CPU at capacity and 53.0–65.4% at 800 reads/s. Packing the
receive addresses then reduced registered memory from 32 to 28 KiB with all
16 receives posted. On allocated
Linux HostControl, switching the same unprotected server from Mio to blocking
receive saved 11.8% CPU per read. One protected latency pair exceeded both
limits. [Windows comparison](architecture/requirements/WINDOWS-RIO-APP-20261204.md#registered-io-completion-notifications) · [Linux comparison](architecture/requirements/LINUX-SMALLDEVICE-CPU-20261204.md#scheduling-comparison-on-allocated-hostcontrol)

Observe deregistration now has a wire test for two 32-byte tokens that differ
only in their final byte. After deregistration, only the second token receives
the next notification. On Windows, two trials reduced the public progress
future by up to 336 bytes. With the smaller of the two futures, all six
protected 64-byte capacity rounds used more server cycles and completed fewer
reads per second than both controls. Production keeps the existing Observe
plan. [Read costs and compiled sizes](architecture/requirements/OBSERVE-PLAN-COST-20261204.md)

The fixed Linux SmallDevice server at `1eb2095` used 91.3% of original
CPU unprotected and 88.3% under OSCORE across 480,000 verified reads.
Both security modes passed the paired and pooled latency limits.
[SmallDevice workload and results](architecture/requirements/LINUX-SMALLDEVICE-CPU-20261204.md)

Deferred Q-Block2 completion now reuses the outgoing body record found by the
selection scan. The fixed-storage partial-send recovery test read 44 transfer
records across its unprotected and OSCORE cases, down from 46. The Windows
completion future kept its size with 8-, 32- and 300-byte token capacities.
[Deferred completion and recovery tests](tests/deferred_qblock2.rs)

Fixed and allocated Apps now track elapsed time from the first accepted CON.
A late progress pass stops retrying after 45 seconds. The maximum-jitter
schedule still sends its fourth retry at 45 seconds and waits until 93 seconds
for its ACK. Both storage backends passed the delayed-clock regressions.
The Windows fixed test App kept its size and its async progress future grew
by 48 bytes. [Public retry and ownership checks](tests/retransmit_span.rs)

Retaining Echo once saves 40 bytes per configured Call on native Linux and
ESP32-S3, or 1,280 bytes at 32 Calls. In the final native Linux comparison
the paced protected 4 KiB client used 1.90 µs more scheduled CPU per read
against 1.52 µs of identical-launch variation. The final Windows protected
4 KiB client p50 change was +0.30 µs against 1.40 µs of variation.
[Call memory, transfer tests and matched client costs](architecture/requirements/CALL-ECHO-20261204.md)

Separate Block2 reads can reference an immutable handler representation in
the bounded body slot. At 128 KiB, the previous server copied 16 MiB into
that slot during a single read. Six matched Linux UDP orders measured
545 µs less scheduled server CPU per unprotected read and 564 µs less
under established OSCORE. Libcoap had a smaller resident server in all
large-body rounds. Windows saved 671 and 397 microseconds of charged server CPU
at 128 KiB in the same modes. Ordinary Windows capacity CPU changes stayed within
identical-run variation. Physical device timing and the original Windows CPU goals remain open.
[Workloads, copy counts and both roles' costs](architecture/requirements/STATIC-SEPARATE-BLOCK2-20261204.md)

Skipping the selected block's staging copy yielded a 0.95 µs saving per 4 KiB
read in an isolated Linux test. Across 1,130,400 complete Windows reads, both
4 KiB server CPU changes stayed within identical-launch variation. The release
keeps its staged encoder. [Whole-read Windows comparison](architecture/requirements/WINDOWS-DIRECT-RANGE-APP-20261204.json.gz)

The integrated App at `36e3b41` completed 1,004,800 verified Windows capacity
reads. Its server CPU was 89.2–97.7% of the original, above the 50% target in
all 16 pairs. Median throughput exceeded stock libcoap in each workload.
Unprotected 4 KiB server CPU differed by +2.11 µs/read against libcoap, with
two rounds favoring each. [Integrated capacity comparison](architecture/requirements/WINDOWS-MAIN-CAPACITY-20261204.json.gz)
At 800 reads/s the earlier static Block2 release’s longer 64 B windows measured 116.3% of original CPU
unprotected and 89.5% with OSCORE. Each mode used about 4–5% fewer
server cycles. The longer 4 KiB paced runs measured 82.6% unprotected
and 81.3% with OSCORE against the mean of the two original launches.
Neither mode reached half the original CPU in any of its 12 rounds.
A single-peer fixed responder on the same Tokio adapter still charged 22.14
and 88.68 µs/read at unprotected 64 B and 4 KiB capacity, above the respective
13.8 and 54.9 µs target budgets.
Blocking Winsock lowered the same fixed responder's CPU to 16.28 and
65.46 µs/read. Client CPU rose in every capacity round and throughput
fell at both sizes.
In a fixed unprotected responder, Registered I/O lowered capacity server CPU to
11.39 and 49.62 µs/read. Combined CPU also fell, while throughput fell and p99
rose. A dedicated-thread prototype subsequently ran the complete App with 32 KiB
of registered socket buffers. Its four capacity medians used 55.8–62.4% of
original server CPU. At 800 reads/s the 64 B and 4 KiB medians were 62.0% and
52.3% unprotected, and 31.0% and 49.3% under established OSCORE. With sixteen peers it admitted three first requests and returned
thirteen explicit capacity refusals. The public async adapter and physical-device targets remain open.
[Full-App Windows RIO comparison](architecture/requirements/WINDOWS-RIO-APP-20261204.md)
[Windows read capacity, server CPU and target budgets](architecture/requirements/WINDOWS-READ-TARGET-20261204.md)

Passing the RIO receive descriptor directly to the App saved 1,504 inline bytes.
Server CPU stayed within identical-run variation in all four capacity workloads.
A separate trial skipping redundant endpoint writes on the shipped Tokio path
increased protected server cycles at both sizes and was withheld.
[Receive storage](architecture/requirements/WINDOWS-RIO-APP-20261204.md)
and [core dispatch measurements](architecture/requirements/WINDOWS-READ-TARGET-20261204.md).

Building each outgoing block key from the response's full token and routed
endpoint reduced the Windows x64 separate-response future by 88, 160 and
704 bytes at token capacities 8, 32 and 300. The ordinary response future saved
40, 80 and 352 bytes. App and public progress sizes remained the same in each
build. The 32-byte token regression checks the retained ETag, second-window
selection and body-slot release. [Release layouts](architecture/requirements/OUTGOING-BLOCK-KEY-LAYOUT-20261204.json)

Refreshing upload deadlines only when an upload was due saved 171 ns per
in-memory GET at 96 slots per table. On top of the released Block2 change
it also cost 163 protected 4 KiB reads/s on Windows at capacity. The
combined server trailed both identical controls in five of six rounds.
Keep the existing production timer order.
[Isolated and combined deadline results](architecture/requirements/QBLOCK1-DUE-PROGRESS-20261204.md)

Keeping the deadline refresh in place and selecting the paced Q-Block1 Call
once saved 6–31 ns per idle native Linux async progress pass across 0–96
configured Calls. All 146,880 active uploads preserved the expected wire
output and equal-deadline ordering. At 32 Calls the paired whole-process CPU
cost, including setup and validation, rose by 309 ns against 177 ns of
identical-launch variation. Isolated active progress times lay within
variation at that width. [Active uploads, idle passes and layouts](architecture/requirements/NATIVE-LINUX-QBLOCK1-SELECT-ONCE-20261204.json.gz)

A longer repeat used the same two executables for 442,368 verified uploads.
At 32 Calls, whole-process CPU was 50 ns lower per upload against 152 ns of
identical-launch variation. At four Calls it was 181 ns lower against 113 ns
of variation. [Balanced active-upload repeat](architecture/requirements/NATIVE-LINUX-QBLOCK1-SELECT-ONCE-ACTIVE-REPEAT-20261204.json.gz)

An interrupted ACK or Reset for a discarded response now preserves a client's
unread reply or live observation. Protected response processing reuses the
exchange match made on the outer token, endpoint and Message ID. Linux
regressions covered cancellation and transport failure during both control sends.
Across 849,600 native Linux reads, client scheduled CPU stayed within
identical-launch variation in all eight cells. Three fixed-profile progress
futures grew by 136 bytes in a separate debug build. The App sizes were
unchanged. [UDP comparison](architecture/requirements/NATIVE-LINUX-RESPONSE-OWNER-20261204.json.gz)
and [integrated future sizes](architecture/requirements/NATIVE-LINUX-RESPONSE-OWNER-INTEGRATED-20261204.json.gz).

Borrowing decoded response options through client completion saved 304 bytes
in the native Linux public progress future. On the integrated source, SmallDevice
with 4 or 32 Calls went from 12,272 to 11,968 bytes. Default with blockwise
transfers and 4 Calls went from 11,240 to 10,936. The inner continuation went
from 4,928 to 4,504 bytes. Debug and release agreed in all three profiles.
[Integrated layouts](architecture/requirements/NATIVE-LINUX-RESPONSE-METADATA-INTEGRATED-20261204.json.gz) · [Earlier matched run](architecture/requirements/NATIVE-LINUX-RESPONSE-METADATA-BORROW-20261204.json.gz)

Bulk initialization of allocated byte buffers reduced native Linux storage
setup from 24.16 to 0.99 µs with 4 KiB body slots and from 466.95 to
77.69 µs with 128 KiB slots. Both builds requested the same heap budget.
[Construction, teardown and allocation evidence](architecture/requirements/ALLOCATED-POOL-SETUP-20261204.md)

Empty ACK handling reuses the exchange slot found during routing. Across
1,179,648 synchronous in-memory Windows polls comparing `90e3868` to `91c21bb`, elapsed
time fell by 4.43 ns with four TX slots and 113.07 ns with 128 sparsely
occupied slots. Identical-launch spreads were 1.33 and 5.98 ns. At 32
densely occupied slots the 4.36 ns increase was within the 30.98 ns spread.
The release probe lost 160 bytes of code. These timings cover a server ACK
with no client exchange.
[Measured revisions, fixture, layouts and timing windows](architecture/requirements/ACK-EXCHANGE-LOOKUP-20261204.json.gz)

For a managed OSCORE upload, the ACK continuation carries the original
association, method, path, token and request tag into the next payload.
The protected regression completed both blocks and received the final
authenticated reply. Comparing `9f9101f` with `feefeca`, the Q-Block1 ACK
future was 80, 112 and 384 bytes smaller at token capacities of 8, 32 and 300.
The public progress futures and App sizes were identical in each pair.
[Protected upload regression and release layouts](architecture/requirements/ACK-ASSOCIATION-LAYOUT-20261204.json)

Reusing option metadata during OSCORE encoding saved 19–30 ns per protection
call in an isolated native Linux trial. On Windows, small unprotected p50
increased in two six-order capacity cohorts. The experiment stays out of the
library. The release comparison includes both roles' CPU and memory and the
overhead of observing the server worker. [OSCORE encoding qualification](architecture/requirements/OSCORE-SEAL-20261204.md)

At `f4dc8f9`, managed OSCORE ingress avoids a preliminary association-table
walk. Native Linux server ingress took 114 ns less for a single matching
recipient and 64 ns less for the last of 32. Most complete exchanges stayed
within identical-run variation. All four ordinary Linux capacity throughput
changes were within that variation. A 538,200-read Windows repeat put the
small protected p99 change within identical-run variation. Both historical
server CPU targets remain open. [Managed routing and ordinary reads](architecture/requirements/MANAGED-ROUTING-20261130.md) · [Windows measurements](architecture/requirements/MANAGED-ROUTING-WINDOWS-20261130.md)

The advanced Engine checks the destination's NSTART credit when moving an
unsent CON reservation. A busy peer refuses the move locally, preserving the
original packet and retry owner. A transmitted CON keeps its destination for
ACK/RST matching. The fixed and allocated backends share the admission rule.

The exact four-byte ACK shortcut saved 7–34 ns per matched in-memory ACK
but produced mixed endpoint costs across 2,219,120 Windows and 550,400 Linux
reads. Small paced OSCORE used more server time on both hosts. We withheld
the change. [Empty ACK and readiness comparisons](architecture/requirements/EMPTY-CONTROL-20261130.md)

At `27dad9b`, 32 pending Observe subscriptions on one held peer required one
congestion check per wake decision, down from 32. Median Windows wake time
fell from 3,812 to 513 ns. Authenticated notification delivery resumed after
the other association's ACK on the same physical endpoint. On native Linux
the same change passed real UDP wake, retransmission and delivery checks.
In 550,400 ordinary reads, Coaptic led median capacity throughput against
stock libcoap in all four workloads. Libcoap used less resident memory in
every pair and served small paced unprotected reads with lower p99 in all
four orders. The normal-read CPU goals remain open in both security modes.
[Wake decisions, delivery and peer comparison](architecture/requirements/OBSERVE-SHARED-PEER-20261130.md)

The three empty table pin headers at `42be1f7` cost 72 inline bytes on
x64 and 40 on the allocated ESP32-S3 target. Removing them increased
the measured Windows server working set in all 32 pairs. A separate
post-read check attributed 36 KiB more resident pages to the executable
and 13 KiB fewer to private memory. We withheld the layout change.
[Table layout and host results](architecture/requirements/TABLE-PINS-20261130.md)

Four independent Linux peers showed the cost of the control reserve.
With four TX slots the server completed 14,411 of 19,200 unpaced reads.
At five TX slots the same executable completed all 19,200 at 72,883
reads/s, compared with 67,813 for stock libcoap. The extra TX slot and
exchange row cost 1,699 requested bytes. Acknowledging one held response
also restored service to the refused peer with the original four slots.
[Four-peer admission, CPU, latency and memory](architecture/requirements/FOUR-PEER-HEADROOM-20261130.md)

Removing the outgoing retry record from four allocated receive slots saved 96
requested bytes on Windows. Native Linux 4 KiB OSCORE capacity fell by 1.0%
and 1.25% in two focused comparisons. We withheld the standalone change.
The compact retry record increased the protected ESP32-S3 poll frame by 48
bytes while saving 32 bytes in the fixed App. It was also set aside.
[Allocator, target and Linux measurements](architecture/requirements/ALLOCATED-RX-20261130.md) · [Windows controls and original CPU budgets](architecture/requirements/READ-MEMORY-WINDOWS-20261130.md)

At 800 small reads/s on Linux, letting the verifier sleep until the socket
was readable saved 15–20 µs of client process CPU per verified read. Median
latency rose 3–4 µs, and OSCORE p99 rose 12–14 µs. Libcoap's small
unprotected p99 lead persisted with the sleeping client in all six paired
orders. The optional harness mode also recovered from a dropped request
and expired a Call against a silent peer. [Client wait, wire checks and CPU costs](architecture/requirements/NATIVE-CLIENT-WAIT-20261130.md)

With two independent clients on native Linux, Coaptic and stock libcoap each
served about 38,000 verified unprotected 64-byte reads/s. With four clients,
Coaptic refused the fourth request while three response CONs awaited ACKs.
Libcoap completed all four. Both served all four original sockets after ACK
release. A local regression raises the TX capacity from four to five, which
also adds one exchange row. With five slots, all four responses can remain
pending together and the control reserve stays available. Duplicates replay
the original ACK in both configurations. [Peer counts, costs and recovery](architecture/requirements/MULTIPEER-READS-20261130.md)

Windows kernel CPU alone exceeded the entire 50% target budget in 15 of 16
single-reader capacity pairs. At the current wire exchange, the target requires
a reduction in kernel time per read as well as investigation of user-mode work.
Caching response validity increased protected refusal time by 3.79% and left
ordinary reads within run-to-run variation. The candidate was discarded.
[Original CPU budgets](architecture/requirements/OBSERVE-IDLE-20261130.md) · [Response validation trials](architecture/requirements/RESPONSE-VALIDATION-20261130.md)

Ordinary GET at `0dcfd38` skips a nested 3,264-byte Observe helper frame
on the ESP32-S3 target. Measured single-reader capacity exceeded stock libcoap
in all four workloads on each host. C used less resident memory on both hosts.
On native Linux its small unprotected response had a lower paced p99. In the
instrumented slowest reads, most of the excess occurred before server receive
returned. On Windows a 4 KiB OSCORE capacity slowdown against the preceding
Rust build did not repeat in six balanced orders. Compared with original Coaptic
at capacity, paired median server CPU fell 8.4% / 8.7% unprotected and
3.5% / 5.1% with OSCORE (64 B / 4 KiB). Each 50% target remains open.
[Peer measurements, process profiles and hardware status](architecture/requirements/OBSERVE-IDLE-20261130.md)

An unknown critical option at `f79ec0c` produces its complete 4.02 problem
in one encode. Verified Windows in-memory dispatch saved 33.0% and 33.7%
in two cohorts, faster in all 18 comparisons. A small healthy GET slowdown
in the first cohort did not repeat in twelve further pairs. [Measurements and wire checks](architecture/requirements/CRITICAL-OPTION-ENCODE-20261130.md)

Public problem text setters at `3b96c2b` borrow the surviving text. They took
5.1–14.4% less time in ten Windows setter workloads, with all six pairs faster
in each workload. Healthy Windows and Linux server code matched the previously
timed binaries, and both new executables passed wire checks. The constrained
Site frame fell another 144 bytes. Physical ESP32-S3 timing and both original
project server CPU targets remain open. [Results and limits](architecture/requirements/PUBLIC-PROBLEM-TEXT-20261130.md)

At `6544d19`, twelve built-in refusal sites construct the final problem directly.
Verified Windows dispatch took 11.4% less time for 4.04 and 13.7% less for 4.05.
ESP32-S3 code reserves 816 fewer bytes between Site entry and a registered
handler. On Linux the latest Rust server beat stock libcoap in every paired
4 KiB capacity run in both modes, while C used less resident memory. An apparent
Windows healthy-read capacity regression did not repeat in the six-order
identical-executable control. Against original Coaptic at Windows capacity the
paired median server CPU savings were 5.0% / 11.0% unprotected and 4.6% / 1.7%
with OSCORE (64 B / 4 KiB). Both 50% goals remain open. Physical timing still
requires the board. [Refusal, peer and memory results](architecture/requirements/FRESH-PROBLEM-RESPONSES-20261130.md)

At `4ebed6e`, separate replies honor the requested byte range even when
the full representation fits a datagram. Deferred snapshots survive a
range miss and their original expiry still applies. Retaining one copy of
URI queries saves 280 bytes per configured native Call and 264 bytes per
Call on the ESP32-S3 ABI. Both native hosts sustained 800 verified reads/s.
On Windows the corrected server outperformed stock libcoap at capacity in
all four workloads with a fixed client. The C server still used less CPU on
small unprotected reads. Two six-order Linux controls resolved an apparent
4 KiB regression. [Measurements and controls](architecture/requirements/BLOCK-RANGES-AND-CALL-MEMORY-20261129.md)

Against the original project `b8f44fa`, Windows server CPU at capacity
with the measured handler change (`1fa2f4b`) fell by a paired median
10.9% and 6.8% for 64-byte and 4 KiB unprotected reads. Established OSCORE
fell by 1.2% and 6.0%. The small protected result varied by round. Coaptic
completed more reads than stock C in all 16 capacity pairs. At 800/s C
used less server CPU for both unprotected sizes. The two original-project
50% goals remain open. [Handler-build measurements](architecture/requirements/HANDLER-REQUEST-VIEW-20261130.md)

In the preceding six-round comparison against `b8f44fa`, the `f08ca15` Windows
server used less CPU in all 24 capacity pairs. Median paired savings were
6.5% and 9.0% for 64-byte and 4 KiB unprotected reads, and 5.9% and 6.0%
with established OSCORE. At 800/s the unprotected 4 KiB result rose 9.6%
with three of six pairs using less CPU. Both 50% targets remain open.
Stock libcoap used less server CPU for both unprotected sizes while Coaptic
served more reads in every capacity pair. [Preceding Windows comparison](architecture/requirements/MATCHED-WINDOWS-F08CA15-20261129.md)

The Windows worker spent about 20,600 cycles sending the empty ACK and
16,400 sending the separate data response for a small unprotected read.
The bounded release probe found eight attempts to release an already free
slot in the async deferred/Block2 tests. The single-owner path removed all
eight. Call admission scan fusion and query builder changes gave mixed or
adverse end-to-end results. [Worker profile and controls](architecture/requirements/PACKET-OWNERSHIP-AND-CPU-20261129.md)

On native Linux, a second six-order comparison put Coaptic ahead of stock
libcoap on small OSCORE and unprotected 4 KiB reads in all six pairs.
The general Rust benchmark linked multiple service configurations. Building
only the measured server reduced RSS from 5,822 to 3,394 KiB while stock C
used 2,754 KiB. The selected App retained its 14,112 inline bytes and all
configured capacities. [Linux measurements](architecture/requirements/NATIVE-LINUX-LIBCOAP-20261129.md)

At `f08ca15`, retaining one path per Call saves 136 bytes on Windows and
72 bytes on Xtensa. Follow-ups borrow their canonical option and payload
ranges from the original encode. The four-segment unprotected blockwise
tail improved in six paired rounds. Protected tail and whole-read CPU
varied. [Call memory, timings and controls](architecture/requirements/CALL-PATHS-AND-TRANSFER-METADATA-20261129.md)

The occupied-transfer and pending-CON changes lacked a repeatable gain.
Two router changes moved the same 224-byte copy closer to the handler.
In matched ESP32-S3 objects the `1fa2f4b` handler view eliminates that
copy and forwards a borrowed association. The native driver future shrinks
by 112 bytes at the same capacities. A custom callback still copies the
36-byte view. Physical ESP32-S3 CPU and latency remain open until the
board answers on a recorded interface. [Handler disassembly, Windows process profile and comparisons](architecture/requirements/HANDLER-REQUEST-VIEW-20261130.md)

On native Linux both Rust builds were within identical-binary variation for
4 KiB capacity after six order-balanced rounds. In a separate direct control
the changed server beat stock C in all six unprotected 4 KiB rounds.
Coaptic used 8.11 fewer server CPU microseconds per read and 751 KiB more RSS.
Sampling at startup found most of the process RSS gap already present at entry
to main. [Native Linux controls and startup memory](architecture/requirements/NATIVE-LINUX-HANDLER-20261130.md)

Two one-pass registration candidates reduced sparse 128-slot setup cost.
Both slowed four-slot startup in all six qualified pairs. We kept the existing
registration path and discarded a trial whose nominal original linked stale
code. [Route registration trials and corrected build identities](architecture/requirements/ROUTE-REGISTRATION-20261130.md)

Adversarial review found that revoking a managed OSCORE association could
admit a new Call while an earlier terminal result still occupied its inbox
slot, or deliver a second result for a collected overload response. Revoked
Calls now hold their slot through collection, and revocation drops retired
cooldowns. Ending a paced Q-Block1 upload disarms its send timer immediately.
Linux direct UDP receive now handles connected socket errors and resumes on
the same socket. The [Linux review runs](architecture/requirements/DIRECT-TOKIO-20261129.md#corrected-receive-and-call-handling-on-native-linux)
verified 860,800 reads across the final comparison and controls. The server
App stayed at 13,168 bytes and its driver future shrank by 8 bytes. The small
unprotected throughput and tail-latency penalties did not repeat.

The [native socket traces and placement controls](architecture/requirements/NATIVE-WAKE-COST-20261129.md)
show where the small unprotected read still costs more than libcoap. On Linux,
fixing both peers to distinct cores narrowed the paced server CPU difference
from 21.9 to 1.6 µs/read. On Windows the difference persisted. A proposed
duplicate-expiry shortcut lost its apparent blockwise gain against an identical
binary control. The earlier Windows core used less server CPU in all 24 capacity
pairs against b8f44fa. Median paired savings were 9.4% and 7.4% for small and
blockwise unprotected reads, and 8.9% and 5.6% with established OSCORE. Both
50% targets remain open. The next device measurement needs the
same-image worker-clock boundaries from poll entry through send acceptance.

The [opt-in Tokio direct receive](architecture/requirements/DIRECT-TOKIO-20261129.md)
saves 2,056 inline bytes on both native targets with 2,048-byte RX slots.
Throughput and CPU effects varied across workloads, so portable buffered
receive remains the default.

The [Call timer comparison](architecture/requirements/CALL-TIMERS-20261129.md)
found redundant ownership searches on deadlines that could not affect a wake.
Skipping these searches improved verified 24-Call throughput by 13.6% on
Windows and 18.4% on Linux with a fixed server. Single-Call client CPU was
slightly higher on Windows and level on Linux.

[Reply ownership measurements](architecture/requirements/REPLY-OWNERSHIP-20261129.md)
show that in-place collection saves 688 bytes in the native benchmark Apps and
in the one-Call ESP32-S3 layout. The Xtensa App saves another 136 bytes per
deferred slot. Both native peers sustained 800 reads/s. Linux libcoap still
used less CPU for the paced small unprotected read, while the combined Coaptic
build had higher median capacity in all four workloads on each host.

The manual Home Assistant app adds native amd64 Linux to Windows and ESP32-S3.
Across 262,144 verified Linux reads, Coaptic led all four capacity pairs for
64-byte unprotected reads and both OSCORE sizes. For 4 KiB unprotected reads,
the second peer won in either order. At 800/s, the 64-byte unprotected Coaptic
server used 62.26 µs/read versus 42.72 for libcoap. Profile the paced receive
and ACK wake path before changing the core for this gap. Both original-baseline
CPU targets remain open. [Linux results and raw receipts](https://github.com/jeffglousher/coaptic-validation/tree/eb9532ce642235f6076b156417563e3860933646/tools/benchmark/evidence/ha-linux-20261128).

The [authenticated association installation comparison](architecture/requirements/MANAGED-INSTALL-20261128.md)
found repeated preflight work and a 32-byte owner copy in a single-pass trial.
Borrowing the row and keeping the checked vacancy cut the final authenticated
32-slot install time by 57–61% in ten alternating pairs per vacancy layout.
Direct 32-slot calls improved in at least 29/30 pairs per case across three runs.
Placing the new implementation after the lookup implementations preserves the
previous established-read server's complete executable code. One-slot direct
success remained inconclusive. The final Windows release completed more reads
than stock libcoap in all 24 capacity pairs. At 800/s both met the offered rate.

The [Windows and ESP32-S3 throughput comparison](architecture/requirements/THROUGHPUT-AND-LOOKUP-20261128.md)
separates capacity, an 800/s offered load and active device intervals. Coaptic
won all six Windows capacity pairs per workload in the second rotation. The
preceding unprotected 4 KiB rotation was mixed. The landed ESP32-S3 peers had
similar mixed throughput, while Coaptic consumed 1.27–1.38 ms more worker CPU
per datagram. Physical stage attribution and both original 50% server-CPU
targets remain open. Bounding the association scan while the generation is zero
raised unprotected four-block throughput by 6.2% and 4.8% in two independent
32-slot Windows cohorts. A wider association-lookup rewrite and a compact duplicate
history representation both regressed on repeat and were rejected.

The [Windows read and ACK walkthrough](architecture/requirements/WINDOWS-READ-WALK-20261128.md)
follows both received datagrams per block. The rotating RX scan already excludes
inbox-held replies. Protected ingress can track replay on its selected context,
and an admitted client replay must mark its durable checkpoint before an awaited
continuation can be cancelled. In the integrated comparison, unprotected 4 KiB
capacity reads used 97.66 µs of server CPU and 97.66 µs of client CPU, versus
99.88 µs each before. The protected 4 KiB medians held at 119.85 and 120.96 µs.
A private Mio trial suppressed all 20 redundant writable edges but cut capacity
throughput in every pair at both sizes and security modes. It was rejected.

The [shipped Tokio adapter comparison](architecture/requirements/TOKIO-DEADLINE-WAKE-20261126.md)
verified 1,497,600 Windows reads with both empty ACKs. At capacity, 4 KiB reads
used 103.08 versus 106.34 µs of unprotected server CPU for Coaptic and libcoap,
and 122.61 versus 238.72 µs under established OSCORE. At 800/s the small
unprotected Coaptic server used 34.3% more cycles in the median pair, with
higher cycles in all six. Skipping a timer poll on immediately writable sends
improved capacity in two independent cohorts. At 800/s the trial raised paired
unprotected blockwise server CPU by 16.1% and 11.6% and grew the loop future
by 24 bytes. The trial was rejected.

The [direct unprotected and historical controls](architecture/requirements/EMPTY-ACK-CONTROLS-20261126.md)
measure both empty ACKs on both peers. At capacity, separate 4 KiB reads used
99.88 µs of Coaptic server CPU and 95.44 µs for libcoap. Verified throughput
was 9,955 and 8,926 reads/s respectively. Against the original Coaptic release,
paired capacity server CPU fell 9.4% and 8.2% for unprotected small and blockwise
reads, and 1.7% and 6.1% for established OSCORE. Neither mode meets the 50% target.

The [matched acknowledgement study](architecture/requirements/MATCHED-ACK-20261125.md)
covers stock Coaptic and libcoap, small and blockwise reads, two security
modes and both process roles. The [comparison harness](https://github.com/jeffglousher/coaptic-validation/pull/278)
verifies every block and both empty ACKs when separate responses are selected.
At Windows capacity, matched protected server CPU was 28.32 versus 50.78 µs
for 64 bytes and 122.07 versus 229.71 µs for 4 KiB. A controlled C experiment
showed that libcoap’s temporary encryption-buffer allocation explains much
of that difference. In a direct three-way test the adjusted C server consumed
29.79 and 117.63 µs per read. Coaptic completed more reads/s in all six pairs.
Two Rust borrowing trials eliminated full-body staging but slowed other reads
and were rejected. Both original-project 50% targets remain open.
The ESP32-S3 separate-response fixtures are built and wire-verified on Windows.
Physical qualification awaits a connection to the board.

The complete ACK/RST dispatch check also exposed a Call ownership bug. An empty
ACK frees the outgoing packet while the Call still awaits its separate reply.
Reset and retransmit cleanup now select the exchange by Message ID and routed
peer, and failed continuation sends retire the exchange they inserted.
A separate empty-table optimization improved unprotected 4 KiB reads, but
made small protected reads slower in every scaled-capacity latency pair.
The complete-profile study above records the rejected trial and traces
deadline timer registration through the Windows completion port.

The packet-path improvements landed in [#799](https://github.com/jeffglousher/coaptic/pull/799)
at `32fdf57`. The [Windows and Waveshare peer comparison](architecture/requirements/LANDED-LIBCOAP-20261125.md)
covers 1,534,080 native Windows reads and regrades both blocks of each ESP read.
On the ESP32-S3, Coaptic used 1.27 ms more worker CPU than libcoap on a small
reply, 1.28 ms more on block zero and 1.38 ms more on the follow-up. Windows
unprotected reads also used more server CPU. The protected Windows peers used
different acknowledgement strategies.

**Next focus.** On the board, use the staged worker-clock probes at receive
return, async poll entry, handler and send to locate the common cost across
the small GET and both block positions. On Windows, follow the send and receive calls accounting for charged kernel
CPU in small unprotected reads. Narrowing receive re-registration reduced
paced other-I/O counts from 3.81 to 2.12 per read but slowed saturated
reads. Keep the stock readiness behavior while attributing the remaining gap. At capacity, Coaptic used more kernel CPU in
all ten small unprotected pairs. Small piggyback reads counted 2.01 other I/O
operations per read for Coaptic and 1.00 for the matched C handler. Check the
whole-read worker time in reversed boot pairs and retain refusal, duplicate,
retry and cancellation coverage. Both historical Windows 50% targets are open.

The landed packet-path batch was measured at diff `510df7f0`. It carries Call
expiry and admission decisions forward, borrows deferred rows, and reduces
option and upload-binding work. Six balanced rounds of verified eight-fragment
PUTs through the fixed-pool App took 6.03 to 5.38 microseconds without a
Request-Tag and 6.32 to 5.59 with one, relative to `3eb1b847`. Neither
comparison includes UDP or an executor. The preceding build refused a valid
original-size retry after an invalid smaller block. The new one accepts it.
At Windows capacity the original and current releases used 17.58 and 16.60
microseconds of server CPU per 64-byte unprotected read, and 72.92 and 66.41
at 4 KiB. Established OSCORE used 19.53 and 18.07 for the small read, and
95.05 and 85.94 at 4 KiB. Each comparison used six order-balanced rounds.
On the Waveshare, current Coaptic and libcoap workers used 2.86 and 1.59 ms
for seven bytes, and 6.53 and 3.82 ms for 2,000 bytes. Both Windows 50%
server CPU targets remain open against the original project. On the Waveshare,
192 eight-fragment uploads took 62.71 to 60.25 ms untagged and 65.08 to
60.88 ms tagged across two reversed boot pairs. Protected read worker CPU
was 14.21 to 14.14 ms small and 34.35 to 34.78 ms large. A separate receive
queue change regressed four-Call paths and stayed out. The
[packet-path report](architecture/requirements/PACKET-WORK-20261125.md)
records the rates, both process roles, stack traces, candidate decisions and
five verified restorations. A separate six-order rotation isolated the original
AES pin. The 4 KiB protected CPU saving repeated with AES matched. The small
protected saving varied from 7.5% to zero across historical-control rotations.
All-feature workspace tests passed (1,719).

The earlier chained-read controls used the working tree on `161a22569c1d` with source diff
`e412562a082fcc1f7f46b6b0c4789a7cae31892db9e9f41b972e943d490e3b05`.
Diff identities cover `git -c core.safecrlf=false diff --binary --no-ext-diff HEAD -- src examples`.
The working tree also lends completed responses to a synchronous caller and
extracts OSCORE key material once per association setup.

- Call setup carries the selected live row to send acceptance. Block follow-ups
  use the retained path and query bytes. Ordinary reply collection uses the
  saved payload boundary, and the first accepted block supplies header metadata
  for the finished representation.
- Classic and Q block assembly copy each admitted fragment directly from the
  parsed payload into its bounded body slot. Authenticated requests and block
  responses consume plaintext in dispatch scratch. Full ordinary replies retain
  plaintext in RX for the caller. Token-capacity refusals reuse the original
  validated datagram and authenticate protected requests before replying.
- Admission skips exemption lookups when packet headroom suffices. Observe
  scheduling borrows interest rows, accounts for each physical endpoint's send
  credit, and handles queued ingress before scanning deadlines. The desktop
  client and protected two-peer example wait for socket readiness or the
  earliest deadline on Windows and Unix.

Windows passed 1,716 all-feature workspace tests. Loopback returned the expected
unprotected value and both protected examples verified all 200 bytes. An idle
socket initially returned before its deadline. The wait now re-arms after an
early timeout and passed 32 consecutive idle checks. Rust 1.89 and ESP32-S3
Xtensa library checks passed, including heap-free OSCORE. The device read comparisons used the integrated server. Later Windows runs also covered
the borrowed client API and revised association setup on the exact checkout.

The [chained-read measurements](architecture/requirements/CHAINED-READS-20261125.md)
retain each process window and boot. In four position-balanced capacity rounds
the integrated server used 6–10% less CPU per verified read than the original
`b8f44fa` across 64-byte and 4 KiB unprotected and established OSCORE reads.
At 800/s the small unprotected CPU result reversed between campaigns.
Both original 50% server CPU targets remain open. On the Waveshare, unprotected
2,000-byte reads with automatic Block2 took 16.91 ms with Coaptic and 13.29 ms
with libcoap. The cached-history-deadline experiment increased latency in all
three boot pairs and was removed. Native release images, process-local traces
and same-board controls retain their separate source identities.

The exact working source diff is `3eb1b84701050813796a3f07aa283aff75a1425b7e29d6c56c012727808b59a5`.
Four original/current pairs per workload verified 658,944 reads. At capacity
the current release served 1.8% to 10.1% more reads/s across the four cells.
Small protected p99 rose and small unprotected server/client CPU rose at 800/s.
Borrowing a 4 KiB result eliminated a caller-owned destination of that size.
One extraction per association reduced complete Windows setup by 43.1%.
The revised Xtensa setup has the same 1,360-byte deepest identified frame sum
as the original three-extraction code. In one image on two Waveshare boots,
6,144 complete setups used 52.7% to 53.0% less CPU and 96 fewer stack bytes
per worker across both inputs. The protected read worker used 14.6/38.4 ms
of CPU for 7/2,000 bytes, with 48.1% of observed CPU inside durable state I/O.
The protected option-reuse build traded wins across boots and was removed.

For unprotected reads the matched Waveshare worker clocks measured 2.94/6.72 ms
of CPU for Coaptic against 1.62/3.74 ms for libcoap. Ready-to-run time was
similar. Four more boots isolate the gap before the UDP send. The two workers
used 2.079 vs 0.834 ms there for seven bytes and 4.916 vs 2.095 ms for
2,000 bytes. Inside send the differences were 0.045 and 0.120 ms. The next
server attribution boundary is ingress/dispatch versus encode/replay bookkeeping.
A role-lookup experiment reduced a fixed-slot search from 11.4 to 8.2 ns,
but 454,144 complete reads did not support a client CPU gain. It was rejected.
Per-read energy needs a physical power meter.

The preceding packet-path fixture followed a multi-segment, multi-query GET through
Block2 reassembly. Server admission and Observe planning reuse the option
validation pass. The client encodes follow-ups from the live Call's retained
query bytes. An empty TX body pool skips its slot search. A retained response
carries its slot and metadata into the sender, which checks representation
identity before reusing the bytes. The client classifies notification freshness
and format once and records ACK replay only after an admitted response succeeds.
Against `161a22569c1d`, identical verified Windows fixtures counted codec
option-header reads for each 2,000-byte transfer. The unprotected 32-block
read went from 7,530 to 4,982 and the established OSCORE read with
negotiated blocks went from 274 to 158. The counts include both endpoints
and the test's wire checks. Outgoing body slot inspections went from
384 to 0 and 20 to 0 respectively. On x64 the borrowed Request view grew
from 304 to 328 bytes and each live Call row fell from 1,136 to 1,128 bytes.
Physical ESP32-S3 performance and the two original server CPU targets remain open.

The [Windows foreground server](architecture/requirements/WINDOWS-FOREGROUND-READS-20261122.md)
now waits for socket readability or the next App deadline. In three alternating
release-build pairs it sustained 800 offered reads/s for 64 B and 4 KiB in
unprotected and established OSCORE modes. Both original Tokio server CPU-time
targets remain open. A [281,600-read follow-up](architecture/requirements/WINDOWS-ESP-READ-VALIDATION-20261122.md)
repeated the foreground latency gain in all 16 pairs. Against the original
Tokio baseline at 800/s, protected 4 KiB reads used less server CPU in all
four pairs; unprotected 64 B reads used more in three and tied in one. The
ESP32-S3 was offline on November 22. On November 23 the
[fresh physical Wi-Fi campaign](architecture/requirements/ESP32-WIFI-READS-20261123.md)
verified 816 reads. The instrumented protected worker used 15.16 ms of CPU
for the 7-byte value and 38.88 ms for the 2,000-byte value. Normal firmware
was restored and identified after every trial.
The [24-boot libcoap comparison](architecture/requirements/ESP32-LIBCOAP-HEAD-TO-HEAD-20261123.md)
verified another 2,208 unprotected reads. Coaptic sync and libcoap traded
the single-read lead with the client. Libcoap finished pairs of overlapping
reads sooner and had more free heap. Coaptic async trailed libcoap on both
body sizes in every native-client rotation. The single-datagram device path
is the next profiling target. Both security modes still need baseline CPU evidence.
The [GET source audit](architecture/requirements/ESP32-GET-SOURCE-AUDIT-20261124.md)
traced the installed async binary and tested reusing the parsed Observe flag.
Two option walks disappeared and Windows loopback improved, but 2,176 physical
reads across eight boots gave mixed latency and worse overlapping small reads.
The production path retains its original behavior.
The [route and Block2 comparison](architecture/requirements/ESP32-ROUTES-BLOCK2-20261124.md)
verified 1,152 unprotected Waveshare reads across all six orders of baseline
Coaptic, a heapless route index and libcoap. The index cut a mixed 128-route
Windows lookup from 670 to 34 ns. With six registered device handlers its gains
varied with the request, and libcoap still served both ordinary reads faster.
An explicit 1,024-byte first block eliminated one failed encode and one TX
acquisition on a large response. The board's normal image was restored.
Passing an already matched route through Observe dispatch reduced complete
Windows registration time by 31% at the last of 128 routes. On the Waveshare,
960 timed operations across eight boots showed mixed registration latency and
slower small ordinary reads in three of four pairs. That packet-path change
remains experimental. The checkout keeps the independent route-removal change:
after the App drains, it frees the slot it already found. Removing and reusing
the last of eight routes fell from 266 to 175 ns and improved in all twelve
host pairs. The final Windows build sustained 800 verified reads/s in all four
cells. Against the original project, aggregate server CPU per read was 20%
and 5.5% lower for unprotected 64 B and 4 KiB, and 18.2% and 6.0% higher for
established OSCORE. Route removal is outside the GET path. Both 50% targets
remain open.
At equal delivered rates the original foreground comparison reduced
blockwise server CPU in both modes. Small-read server CPU medians increased.
Direct ACK encoding, duplicate-slot reuse, admission recounting and Mio rearm
each regressed at least one capacity workload. Reusing validated OSCORE option
bytes reduced reconstruction time but also lowered median protected read capacity.

The supported direct UDP App implementation is delivered: bounded fixed/allocated
storage, sync/async operation, OSCORE/EDHOC, commissioning, durable ownership and
application receipts. Software recovery coverage has improved. Selected current-source installed-device recovery cells are qualified. Broader
qualification and faster-than-libcoap/CPU goals remain unfinished. A completed batch is not project completion.

## Preceding software batch

- [#760](https://github.com/jeffglousher/coaptic/pull/760): same-App recovery across
  finite datagram blackouts, including identical retries, duplicate suppression,
  capacity refusal/recovery, cancellation and expiry, in sync/async and
  unprotected/OSCORE cells. This is software injection, not physical Wi-Fi proof.
- [#762](https://github.com/jeffglousher/coaptic/pull/762): bounded custom elective
  request options and the runnable sync/async `application_options` example,
  covering payload, Accept/Content-Format, deadlines and useful errors.
- [#763](https://github.com/jeffglousher/coaptic/pull/763): known-size NON Q-Block2
  trailing-loss recovery. The integrated core passes 1,711 all-feature tests,
  743 no-default library tests and 91 source-selected companion checks, plus
  strict lint, MSRV, rustdoc and an Xtensa OSCORE library check. Original
  capacities and whole-App ceilings remain; native body sidecar stays 688 bytes.
  See the [source-matched receipt](https://github.com/jeffglousher/coaptic/pull/763#issuecomment-6954242320).

No new performance improvement or firmware execution was established by that
batch. Hosted checks on #763 have since settled without failures. The recovery batch explicitly advances companion ordinary CI to accepted core
`b875088`; older CI proof is not relabeled.

## Latest device qualification

The source-matched [ESP32-S3 functional matrix](architecture/requirements/ESP-WIFI-RELIABILITY-20261117.md)
passed sync/async device service in unprotected and durable OSCORE modes:
96 complete timed reads, two nine-case independent unprotected campaigns and two
nine-case protected campaigns. Normal authorized firmware was restored and
verified after each cell. No core protocol fix or performance gain was established.
Two mismatched fixture assemblies were rejected and retained before corrected
sync qualification. All advisory checks on #765 settled without failure.

## Latest recovery batch

The host EDHOC recovery example misrouted a payload-free error receipt to
the live App. With the same independent libedhoc and aiocoap UDP harness
at companion f593015, routing by outbound MID owner changed the recovery
result from 15/16 to 16/16. Both roles rejected replay while the old context
was live, then admitted a fresh PUT and replacement session. This covers
the example on Windows loopback. Device persistence remains separate.

All four sync/async and unprotected/durable OSCORE device cells passed observable
duplicate effects, explicit Observe refusal/reuse, known-size NON Q-Block2 suffix
loss/repair and same-App Call retry/reconnect during a bounded per-device Wi-Fi
interruption. Normal firmware was restored and verified after every trial.
Q-Block2 loss is on host receive; MCU-client recovery and other pool exhaustion
remain separate. Calls started during the outage; pre-existing-at-disable Calls
are not established. The [source-matched recovery record](architecture/requirements/ESP-DEVICE-RECOVERY-20261118.md)
retains failures, exact scope, image/archive identities and independent review.

One bounded async OSCORE CPU diagnostic completed 24 authenticated reads and 32
matched exchanges, with 350 complete metadata rows and protected traffic resource
observations. It separates scheduled CPU, blocked and ready-unscheduled time;
readiness/send and available post-send tails have explicit boundaries. It is not
whole-App CPU, a normal-firmware peak-memory claim or a performance gain. No core
protocol fix or new optimization was required.

Implementation and evidence reviews are complete. No device/build job remains
active; normal firmware restoration is verified. Detailed custody and private
evidence locations belong in the batch handoff.

## Active performance and reliability effort

On 2026-12-11 the [CoAP comparison](https://github.com/jeffglousher/coaptic-validation/pull/285)
tested 41df7b7 against stock libcoap 4.3.5 on Windows loopback. Keep the
classic Block2 encoder. In 12 of 48 rotated windows (four per arm), observed
median server cycles per verified 4096-byte unprotected GET were 8.4% higher
with the ordered encoder even though process CPU time fell. Keep the exact
fragment and validation-order tests.
Next isolate unprotected per-datagram cost with fixed client and peer controls.
The single-client screen leaves sustained, memory, LAN and device work open.

This is a continuation checkpoint. After verifying current state and custody,
execute the next unblocked batch in the same run; completed qualification and
advisory-check settlement alone are not reasons to end. Follow the
[continuation and handoff procedure](DEVELOPMENT.md#finish-a-batch-or-hand-off)
for actual stop or transfer conditions.

1. The [current Windows screen](architecture/requirements/WINDOWS-RUNTIME-SCREEN-20261119.md)
   covers both runtime and security modes, complete small and blockwise reads,
   process time and cycles, and an independent libcoap screen. High-rate pacing
   missed periods. Lower-rate cycles are more repeatable than process CPU time
   in the pilot. Two independent endpoints also complete overlapping CON Calls
   in all selected cells. The Tokio path remains a priority after the
   same-runtime sync control. Existing staged receive does not earn adoption.
2. The [Windows phase attribution](architecture/requirements/WINDOWS-UDP-PHASES-20261119.md)
   records 282,080 verified reads and a further 256,000-read matched Windows
   reactor screen. A smaller completion dequeue bound reduces small-read
   server cycles. Four blockwise pairs miss the advancement gate, so retain
   the default bound. The [64-entry follow-up](architecture/requirements/WINDOWS-IOCP-BOUND-20261119.md)
   establishes a Windows API argument effect and rejects the 64-entry
   candidate on complete operations. Companion
   [#268](https://github.com/jeffglousher/coaptic-validation/pull/268)
   proves same-process oversized receive recovery in 12 Windows cells.
   Resetting the async burst budget after a pending wait also misses the
   gate. Retain the current Tokio scheduling policy.
3. The [matched peer screen](architecture/requirements/WINDOWS-PACED-PEERS-20261119.md)
   establishes a protected median latency advantage in these Windows cells
   and a 600/s eligible rung for protected blockwise C1. The 800/s rung
   misses the pacing guard. The [paired-start follow-up](architecture/requirements/WINDOWS-PAIRED-PEERS-20261119.md)
   verifies overlapping 4,096-byte operations across two endpoints and
   passes the protected 800/s rung. The 1,000/s rung misses pace in the
   libcoap arms. Retain the original #650 baseline and the physical
   prerequisites when reproducing that comparison.
4. The [Tokio loopback tests](tools/coaptic-tokio/README.md) exercise body
   refusal and reuse, Call refusal and established OSCORE binding refusal.
   Keep #130 open for the remaining runtime/security cells and device
   qualification. Reuse settled recovery evidence where it applies.
5. The [standalone async-io screen](architecture/requirements/WINDOWS-HOST-ADAPTERS-20261119.md)
   passes selected small-read cycle pairs and misses the blockwise gates.
   Both adapters now report oversized receives as InvalidData on Windows
   and prove same-socket reuse.
6. The [common Mio screen](architecture/requirements/WINDOWS-ORIGINAL-MIO-20261119.md)
   compares current core with the original #650 source. Both protected
   4,096-byte pairs reduce server cycles, with inconsistent CPU-time
   ratios. The unprotected 4,096-byte pairs fail the p99 guard. Keep
   the original matrix and both targets open. The
   [tail follow-up](architecture/requirements/WINDOWS-MIO-TAIL-20261119.md)
   reproduces the clean failure. The probe changes the tail and its
   phase timings leave the cause open. Keep the current runtime settings.
7. The synchronous standard UDP transport now reports oversized
   receives as InvalidData. The same App completes a 2,000-byte Block2
   read after that refusal. Preserve the fixed and allocated host
   recovery evidence with the async adapter proofs.
8. The [fixed Service peer screen](architecture/requirements/WINDOWS-SERVICE-PEERS-20261120.md)
   verifies 16 KiB reads with four overlapping endpoints. The 400/s
   unprotected and 200/s OSCORE rungs pass. Both modes complete all
   reads at their next rungs and miss pacing or overlap. The protected
   peer comparison includes libcoap's separate responses and Coaptic's
   piggybacked responses. Companion
   [#270](https://github.com/jeffglousher/coaptic-validation/pull/270)
   makes group starts and response accounting repeatable. The
   [loss check](architecture/requirements/WINDOWS-PROTECTED-RESPONSE-RECOVERY-20261120.md)
   verifies exact retry and reply replay plus a fresh read across both
   runtimes, security modes and body sizes.
9. The [Linux C1 comparison](architecture/requirements/LINUX-SERVICE-CPU-20261120.md)
   restores the historical AES lock and verifies all 24,000 fixed Service
   reads. Both protections fail a pair's latency gate. Keep both CPU
   ratios withheld. Companion #272 adds native group starts and #273
   enforces latency guards in short runs. The [fixed Service C4 comparison](architecture/requirements/LINUX-SERVICE-C4-CPU-20261120.md)
   verifies all 24,000 reads and all four endpoints in each group.
   Unprotected server CPU time falls 11.9% with all latency guards met.
   Established OSCORE fails median latency guards and its ratio stays withheld.
10. The [Windows fixed Service App control](architecture/requirements/WINDOWS-SERVICE-APP-20261120.md)
    verifies 72,000 measured reads against those same core revisions.
    Server poll wall medians fall in all pairs. The unprotected 16 KiB
    p99 also falls in all four pairs. The clean socket tail cause stays open.
11. The [Windows affinity control](architecture/requirements/WINDOWS-PROCESS-AFFINITY-20261120.md)
    verifies all 172,800 measured reads. All pairs miss pacing, and all
    operation p99 observations rise with a single-CPU server. Keep the
    default placement.
12. The [Windows primary-thread results](architecture/requirements/WINDOWS-PRIMARY-THREAD-CYCLES-20261120.md)
    charge every sampled server cycle to the primary thread. Separate
    process-only controls limit the runtime comparison. The App, runtime
    and kernel costs within that thread stay unresolved.
13. The [Linux SmallDevice comparison](architecture/requirements/LINUX-SMALLDEVICE-CPU-20261120.md)
    verifies all 480,000 body-free 32-byte reads. Both protection modes
    fail p99 guards at 1,000 starts/s and withhold CPU-time ratios.
    Companion [#274](https://github.com/jeffglousher/coaptic-validation/pull/274)
    separately verifies four occupied 16 KiB receive bodies, cancellation
    and expiry, late replies and successful replacement Calls on the same
    endpoints in both protection modes.
14. The [empty readiness scan candidate](architecture/requirements/WINDOWS-EMPTY-READINESS-SCAN-20261120.md)
    verifies 96,000 fixed Service reads. Only one of 16 pairs meets every
    advancement gate. Preserve the rejected source and keep the accepted
    App wake path.
15. The Tokio loopback test drops the first mutating reply in each
    protection mode. It verifies the same retry and reply bytes, one
    server effect per Call, and a second completed mutation on the same
    sockets. The test drives protocol time and uses real UDP readiness.
16. The [allocated Service C4 comparison](architecture/requirements/LINUX-SERVICE-ALLOCATED-C4-CPU-20261120.md)
    verifies 24,000 reads and all pair and pooled latency guards. Seven
    windows miss the CPU accounting floor. Both ratios stay withheld.
17. The [Windows direct Mio screen](architecture/requirements/WINDOWS-DIRECT-MIO-20261120.md)
    verifies 115,200 reads, with a 2,048-byte smaller App owner. Only
    one of 16 pairs meets every advancement gate. Keep the guarded path.
18. A Tokio UDP test fills the server's only Block1 receive body slot with
    a partial upload in each protection mode. A second upload receives a
    refusal with no handler effect. The first and a fresh third upload
    each deliver the complete tagged body once and release the slot.
19. The [allocated Service long-window comparisons](architecture/requirements/LINUX-SERVICE-ALLOCATED-C4-LONG-CPU-20261120.md)
    clear the CPU accounting floor and verify all 57,600 reads. Both
    modes fail a latency guard and withhold the CPU ratios.
20. The [Windows Tokio timer-poll probe](architecture/requirements/WINDOWS-TOKIO-TIMER-POLLS-20261120.md)
    verifies 157,440 reads and counts a pending progress timer poll per
    send. Timing perturbation limits the comparison. Keep the current
    timer policy and preserve the earlier timer results.
21. The [Linux process-clock audit](architecture/requirements/LINUX-ALLOCATED-PROCESS-CLOCK-AUDIT-20261120.md)
    records lower alternate CPU time in every 30-second pair under both
    protections. The original CPU ratios stay withheld. Run a same-binary
    control at the 72-second workload to quantify repeatability.
22. The [Service storage control](architecture/requirements/WINDOWS-SERVICE-APP-BACKENDS-20261120.md)
    verifies all 96,000 socket-free reads. Fixed Service has a lower
    16 KiB poll-wall median in each pair. Keep both backends and use
    separate measurements for Linux sockets and process CPU time.
23. The [Linux identical-binary control](architecture/requirements/LINUX-ALLOCATED-SAME-BINARY-20261120.md)
    verifies 28,800 reads and clears every accounting floor. The median
    and p99 guards still fail on identical code. Preserve the original
    comparisons and establish repeatable matched conditions before
    qualifying more long-window CPU deltas.
24. The [Windows thread-dispatch probe](architecture/requirements/WINDOWS-THREAD-DISPATCH-20261120.md)
    verifies 314,880 reads. Tokio switches contexts less often for
    blockwise replies and still records more cycles per send. Check
    a single-reader readiness alternative within the Tokio sync path.
25. The [Tokio single-reader screen](architecture/requirements/WINDOWS-TOKIO-SINGLE-READER-WAIT-20261120.md)
    verifies all 209,920 reads. None of the 16 pairs meets the
    advancement gate. Keep the existing readiness wait.
26. A Tokio UDP test drops the final Block1 reply after the assembled
    body is released. Both protection modes replay the exact reply
    without a second effect, then reuse the slot for another upload.
27. The [Linux peer-placement control](architecture/requirements/LINUX-PEER-CPU-PLACEMENT-20261120.md)
    verifies 28,800 reads with stable masks. Separate guest cores still
    fail three pair medians and the pooled median. Retain the control
    and keep the existing placement. The next qualifying CPU comparison
    needs repeatable matched windows under the original latency guards.
28. The [Windows read profile](architecture/requirements/WINDOWS-READ-PROFILE-20261120.md)
    verifies 614,400 reads and measures thread cycles in App bursts, socket
    calls and the readiness path. Neither the option lookup nor the OSCORE
    sealing candidate reduces CPU time consistently. Both were reverted.
29. The [Windows async adapter profile](architecture/requirements/WINDOWS-TOKIO-ADAPTER-PROFILE-20261120.md)
    measures send and receive polls on the production Tokio adapter. Direct
    polling did not repeat a server CPU-time gain across complete reads.
    With the original project fixture, unprotected server cycles fell in all
    six pairs and CPU time varied in direction. Established OSCORE server
    CPU time fell in all three small-read pairs and rose in all three
    blockwise pairs. Both original #650 CPU-time targets remain open.
30. The [Windows option and duplicate-table profile](architecture/requirements/WINDOWS-OPTIONS-DEDUP-PROFILE-20261120.md)
    separates sampled server-thread waits from running and standby states.
    An identical binary recorded a 50% server CPU-time reduction in one
    protected blockwise pair at 799/s, with a 0.9% cycle reduction.
    Neither pacing rate established repeatable CPU-time accounting for
    both cells on this host. Keep the original targets separate and open.

## Blocked and deferred work

- [#333](https://github.com/jeffglousher/coaptic/issues/333): physical cold-power and
  interrupted persistent-write recovery requires physical power control.
- [#365](https://github.com/jeffglousher/coaptic/issues/365): installed three-credential
  backup-owner recovery requires the operator's deferred credential touch.
- [#341](https://github.com/jeffglousher/coaptic/issues/341): reverse MCU-to-host LAN
  cells require scoped inbound UDP access. Host-to-MCU proof does not complete them.
- [#650](https://github.com/jeffglousher/coaptic/issues/650) tracks peer-relative CPU, deterministic
  timing, memory and long-run stability. At unprotected 4 KiB capacity, C still uses
  less Windows server CPU per read. Coaptic recorded 4.23 additional
  unsuccessful receives per read in the diagnostic run. Eliminating them
  with overlapped receives on a matched synchronous App reduced throughput
  by 5.2–7.9% against two Mio launches. The four random jitter draws cost
  about 0.094 µs/read. The original CPU gap remains open.
  [Paired Windows measurements](architecture/requirements/WINDOWS-READ-TARGET-20261204.md)
- [#647](https://github.com/jeffglousher/coaptic/issues/647): volatile plaintext and
  zeroization policy is future hardening research, not an established remote defect.
- Runtime adapter development is complete for the preceding optimization batch.
  Embassy firmware migration, new platforms and unrelated tooling remain deferred.
  Publication, tags and outreach need separate authorization under
  [#132](https://github.com/jeffglousher/coaptic/issues/132).

## Retained decisions and evidence

The accepted packet-lifetime batch measured 2.91% lower complete-App CPU cost sync
and 3.28% async against its pinned baseline, with smaller selected futures and App
owners. These are [source-specific historical results](architecture/requirements/PACKET-LIVE-RANGES-20261106.md),
not fresh device or current-main measurements.

Quiet-dispatch, timer-lifetime, cache-size and target-layout integrations failed
preservation or speed gates. Keep the
[failed sources, raw vectors and limits](architecture/requirements/ESP-TIMER-LIFETIMES-20261117.md)
and [earlier experiment history](architecture/requirements/PROJECT-HISTORY-20261117.md).
Do not rerun unchanged failures or use host results from rejected code as accepted
current-source performance. The rejected extra Q-Block2 mode field also exceeded
the whole-App ceiling; its smaller receive-state representation is the accepted fix.

[Protocol scope](architecture/IETF-RFC-PLAN.md), the
[qualification checklist](architecture/requirements/VALIDATION-PLAN.md), and
[runtime/comparison policy](architecture/ASYNC-RUNTIMES.md) define supported
behavior and valid claims. Keep this page short and current; detailed acceptance
belongs in issues and execution history in evidence documents.
