# Working on Coaptic

Read [PLAN.md](PLAN.md) for the next work and [DEVELOPMENT.md](DEVELOPMENT.md)
for checks. Humans and agents may author and review.

## Deliver

- Verify current source and requirements, then own the next unblocked task.
  Finish code and integration before expanding diagnostics or qualification,
  unless that work is requested.
- Work in coherent batches, then run checks that can catch faults in the change.
  Reuse valid evidence; repeat tests for a concrete concern. After each validated
  batch, begin the next unblocked work toward the authorized objective in the
  same run. A merged PR or completed batch is a checkpoint, not a stopping rule.
- Keep independent work moving during builds and reviews. A hardware action or
  approval blocks only the work that needs it.
- Fix review findings and merge authorized changes to main by squash only.
  Clean settled branches and worktrees. Hosted CI is advisory during pre-release.
- Report what changed, what ran and what remains. Ask for an exact human action
  only when it cannot be completed autonomously.
- At meaningful batch boundaries, update the short
  project status in PLAN.md and follow the
  [continuation and handoff](DEVELOPMENT.md#finish-a-batch-or-hand-off) requirements.
  Continue through checkpoints; hand over when requested or when a concrete
  execution/continuity limit justifies it, with verified state and clear custody.

## Preserve the design

- Follow [runtime and comparison policy](architecture/ASYNC-RUNTIMES.md): keep the
  core executor-neutral, use explicit platform adapters, and distinguish working
  integrations from planned ones. Match service capabilities in peer comparisons;
  do not equate allocation strategies or silently change capacities to claim a win.
- Pre-release APIs and formats may change directly. Update callers together;
  no compatibility shims, deprecation periods or version bumps unless requested.
- Constrained means predictable memory and work, with complete supported features,
  explicit capacity refusal and recovery. Allocate pools at startup and reuse them.
  Automatic expansion stays off; any future growth must be explicit and bounded.
- Reuse storage before adding buffers. Count metadata, scratch, alignment,
  initialization, security, transport and runtime costs without double-counting.
  Keep whole-object ceilings. Start device comparisons with SmallDevice/Constrained
  and name the route, Call, deferred, security and body capacities.
- Count passes, lookups and bytes copied per request. Parse, look up or compute
  each fact once and pass it by borrow or value while its inputs and trust
  context remain valid. When choosing a data structure, measure lookup cost,
  update cost and memory at realistic capacities, then verify the gain end to end.
- Preserve authentication, protocol invariants, credentials, identity, NVS and
  unresolved effects. Missing history is never first use. Hardware qualification
  and software tests are separate claims.
- Describe security, blockwise transfers and storage as options of one App.
  Compare equivalent workloads and identify the measured sources. Keep failures
  and limitations; no whole-RFC or certification claim from a passing suite.
- When switching source snapshots in a shared Cargo target, verify that the
  measured library and fixture rebuilt, or match their emitted code to a
  source-verified build. Keep that evidence with the timing results.

## Keep it clear

Apply the scoped [Rust design guidance](DEVELOPMENT.md#rust-design-guidance)
and [Power of Ten adaptation](DEVELOPMENT.md#power-of-ten-applied-to-rust)
when editing Rust; external style guides do not override project contracts.

Put API contracts in rustdoc, priorities in PLAN.md and actionable work in issues.
Write the README for users. Comments explain decisions and invariants.
Call security-disabled operation **unprotected**; retain standard protocol terms.
Read original RFCs in `knowledge/rfcs/` instead of copying wire specifications.

Reuse compatible build lanes. Remove only settled, owned output with no active
consumer; preserve evidence and shared caches. Keep private state out of this
public repository. Tags, publication and outreach require separate authorization
under [#132](https://github.com/jeffglousher/coaptic/issues/132).
