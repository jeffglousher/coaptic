# Editing a compact problem response

In `3b96c2b`, a handler replacing a problem title or detail borrows the other text directly from the response. The old code copied that text through a 128-byte local array and checked UTF-8 again. Both setters now finish the encode before replacing its source, then store the new inline payload and its length together. This also works for a response borrowing a larger body. [Source, fixture identities and raw windows](PUBLIC-PROBLEM-TEXT-20261130.json.gz)

## Cost in a handler

On Windows a fitting title took 90.4 ns before and 83.9 ns after. Across ten cases covering both setters, retained text, and overflow, the median paired reduction ranged from 5.1% to 14.4%. Each case improved in all six rounds. Rerunning the original executable in the same rotations took 1.5% to 4.2% longer. Each of the 1,620 timed windows contained 4,096 edits. Times measure elapsed time in the calling process. A native fixture exercised all 1,026 boundary cases with identical output before and after. Its final linked executable sections matched the timed candidate byte for byte.

The ESP32-S3 compiler reserved 352 bytes at Site dispatch entry before and 208 bytes afterward. The out-of-line titled constructor went from 320 to 176 bytes. Both still call the same bounded encoder. These are separate functions. Their savings cannot be added as one call chain. The outer App frames still reserve 11,424 and 11,600 bytes in the two inspected specializations. Device high-water, CPU time and latency require a running board.

## Wire behavior and limits

The public setters rebuild the map from the current response code, the requested text and the fitting opposite text. This behavior predates the change. Language, direction, extensions, instance and unprocessed option numbers are not retained by these setters. Applying `unprocessed_options` after editing the text preserves its numbers. When the full map exceeds the inline bound, the encoder tries title-only and then code-only. The stored length describes the complete fallback map. An explicitly selected Content-Format survives even when the new body contains problem CBOR. This matters if the caller changes a response that already advertises text/plain.

The repository regression checks the emitted bytes, metadata and zeroed unused inline bytes for plain text, malformed CBOR, a borrowed oversized title or detail, multibyte replacements and combined overflow. The all-features and minimal suites passed 1,741 and 1,072 tests respectively, including doctests. Each configuration ignored its opt-in idle benchmark.

## Which peer comparisons carry forward

The healthy Windows server has 7,696,545 identical code bytes. Five read-only data bytes changed source line numbers for diagnostics. The remaining differences in the mapped image are debug timestamps and the symbol-file identifier. The final executable passed 16 fresh reads across both sizes, security modes and ACK patterns. Its 4.04 and 4.05 responses matched the preceding binary in both security modes.

The native Linux server has 927,400 identical code bytes. Outside the build identifier, five loaded bytes changed source line numbers for diagnostics. Sixteen wire checks and four refusal cases verified the compared binaries. Performance, per-process CPU, latency and resident-memory figures still come from the preceding timed executables. The new binaries received wire and code-equivalence checks. No end-to-end read gain is attributed to these public setters. The Windows unprotected and established-OSCORE 50% server CPU targets against the original project each remain open. [Peer measurements, controls and per-process results](FRESH-PROBLEM-RESPONSES-20261130.md)
