# Response validity on the target send path

The transient-error experiment preserved reported errors and reduced validation code inside the ESP32-S3 sender. Ordinary Windows App polls showed no repeatable improvement, protected 4.02 responses slowed, and both large target dispatch bodies grew. We rejected the representation change. A smaller send-entry experiment eliminates two redundant source checks under the existing call-site invariants. The wire encoders and response admission roots still validate.

Both experiments use source commit `3ee127d99b2ab414f3d33ae6753cda2e149a781a`. The [qualification receipt](RESPONSE-VALIDATION-20261130.json.gz) contains the exact patches, source and build hashes, native fixture, per-window timings, and target instruction and frame records.

## Transient truncation in the existing error field

The trial reuses the existing error representation for a replaceable `PayloadTruncated` state. Payload writers update the original length and this state together. A complete replacement clears truncation, and the first sticky option error takes priority in either order. The public truncation query still compares lengths so it can report truncation when an option error wins. A private wrapper keeps the derived Debug output identical. Both Windows executables emitted the exact size and alignment oracle line `check,layout,536,8` for the default Response.

The executables returned all 29 exact oracle lines, including layout, Debug output, lengths, option-error priority, replacement and assembly, and refusal of partial or invalid handler replies before wire output. The unprotected partial reply supplied No-Response. The protected invalid reply left the sender sequence unchanged. The timed cases verified the ACK, Token, Message ID and response bytes outside each poll timer, and authenticated protected replies with an independent client context.

## Windows release results

Each comparison paired the previous and changed executables across six balanced orders with an identical baseline repeat. Each case and arm ran seven 2,048-operation windows per order, for 2,322,432 timed calls across the nine cases. Constructor windows time batches. Dispatch windows sum individual `App::poll` intervals. Each window is divided by its call count. For each arm and order, take the median of its seven window means. The reported ns values take the median of those six order medians independently for each arm. The paired change is the median of the six within-order percentages, each calculated against the baseline median for that order. The identical repeat uses the same calculation.

- New static, borrowed and inline payloads shifted −1.46%, −1.05% and −3.61%. Replacing a truncated payload shifted +0.30%, and replacing a payload under a sticky error shifted −0.74%.
- Unprotected success moved from 359.57 to 360.28 ns per poll in the independent arm medians, with a paired change of +0.43%. Protected success moved from 1,027.03 to 1,035.21 ns, with a paired change of +0.84%.
- Unprotected 4.02 improved by 2.71% in the median pair and was faster in all six. Protected 4.02 rose 3.79% and was slower in five of six. Its identical-repeat change was +1.24%.

The fixture measures elapsed in-memory work and has no socket or external scheduling workload. Process CPU and physical device time were outside the measurement.

## ESP32-S3 object evidence

At the tested sender edge, the baseline loaded the error tag, switched on payload kind, and compared source and stored lengths. The candidate branches on the same error tag and skips the second part of that guard. The previously emitted 64-byte validator with its 32-byte frame disappears. The field check remains at sites that validate a Response, including inlined sites.

The two large dispatch bodies grew from 84,632 and 92,027 to 84,940 and 92,525 bytes. Their frames remained 11,408 and 11,584 bytes. The send bodies shrank from 4,285 and 4,592 to 4,210 and 4,521 bytes with identical 1,216 and 1,232-byte frames. The ordinary encode body fell from 3,388 to 3,277 bytes and its frame from 480 to 464. The wider encoder kept its 816-byte frame. These are code sizes and frame reservations in matched relocatable objects.

## Narrow send-entry alternative

A separate two-line patch removes validation at the entries to `send_response` and `send_separate`. Ordinary dispatch and deferred completion validate at their original admission positions. The direct refusal and recovery paths construct bounded replies. The experiment passed 11 focused tests, including invalid-handler cleanup, separate ACK refusal, deferred protected completion, critical-option handling and independent wire-encoder error order.

The two target send bodies shrank from 4,285 and 4,592 to 4,169 and 4,477 bytes with identical frames. The ordinary encoder stayed at 3,388 bytes with a 480-byte frame. Dispatch changed from 84,632 and 92,027 to 84,073 and 92,400 bytes with identical frames. Runtime timing for this alternative remains open.

For the Xtensa comparison, the receipt distinguishes SHA-256 hashes of LF Git-form source from CRLF staged source. Both runs used the same invocation, manifests, lock and fixture hashes, and only the staged `src/app/mod.rs` hash differed among core Rust inputs. Cargo emitted `fresh: false` compiler-artifact records for the core and static-library probe in each arm, indicating that Cargo compiled both crates in the reused target directory. Each retained archive was copied from its emitted artifact path, verified against the artifact by SHA-256, and matched by hash to the archive used for the object inspection.

Moving every validation into a wire leaf would change the failure boundary. Dispatch must reject invalid options and truncation before Observe mutation. Deferred completion must resolve the handle first and validate before admission or send. Notification fanout validates even for an absent resource, and a fresh due snapshot can enter the notification sender directly. Generated refusals, retained response reconstruction and authenticated OptionsFull fallback have separate input boundaries. A checked borrow could carry a prior successful check through a direct sender and encoder. Each newly constructed Response needs its own proof, and the change would require independent qualification.
