# Day 6 — AI Rule Drafter

## Phase 2 offline foundation candidate

- Built from merged Day 5 commit `be612b13d76f504bddafb10aa437eeb5004e446d`
  in the isolated Builder worktree. The fake-provider CLI accepts one
  versioned 8.13.0 synthetic profile and produces a disabled preview.
- Validated exact request and proposal shapes, approved ATT&CK and field
  choices, typed scalar predicates, and canonical output with the reused
  offline detection contract. The preview remains outside the canonical
  rule directory and has no deployable rule ID.
- The focused offline suite covers output stability, positive and benign
  fixtures, missing and multivalued data, abstention, injection-style scope
  overrides, provider failure, and redacted diagnostics. Evidence from
  independent reviews and broader tests belongs to the frozen candidate's
  decision packet.
- Independent review prompted two candidate corrections. The public entry
  point binds provenance to the selected fake provider and rejects custom
  providers. The reviewed profile requires both PowerShell process variants.
  The mapping read is bounded before digest verification.
- No live Elastic, real provider, credential, worktree handoff or
  deployment operations were performed by the Builder.

## Phase 3A opt-in Ollama adapter candidate

- Added a loopback-only, nonstreaming model adapter with one generation,
  manifest-digest inventory checks before and after, a shared client deadline,
  and bounded HTTP and proposal parsing. Default CLI and CI still use the
  fake provider. The existing validation and renderer remain authoritative.
- Added a versioned synthetic evaluation fixture set and proposed validation
  metrics. Mock tests exercise real transport framing and timing through
  fake streams, malformed and oversized replies, aborts, rejected fields and
  activation, and approved abstention. The two drafter suites passed 22 tests
  in the Builder worktree.
- No runtime or model was installed or downloaded. No live inference, MCP,
  credentials, Elastic calls, or deployment actions were used. The separately
  approved setup and evaluation still need runtime version and installed
  digest verification, live schema compatibility, and measured performance.

## 2026-12-10 Phase 3C first inference and offline diagnostic refinement

- The one approved synthetic Qwen3 request returned HTTP 200. The CLI
  rejected the proposal after 7.861 seconds under the 30-second deadline.
  The sanitized transcript retained the original `UNAPPROVED_FIELD` code,
  with no predicate identifier or raw reply. No preview was emitted.
- The pinned synthetic mapping and proposal schema agree with the approved
  field list. The original validator shared a diagnostic across non-string,
  unapproved, and repeated identifiers. The proposal schema permits repeated
  entries, so an HTTP 200 cannot establish validator acceptance. The precise
  first-run failure category remains unknown.
- The deterministic validator now emits `INVALID_FIELD_TYPE`,
  `UNAPPROVED_FIELD_IDENTIFIER`, or `DUPLICATE_FIELD_IDENTIFIER`. Synthetic
  mocked-response regressions exercise each failure. The schema, allowlist,
  rejection order, and disabled-preview controls are preserved. Rejections
  expose fixed codes without model content.
- The refinement was assessed offline. A separate approval is required for
  another synthetic inference. A future result cannot recover the first
  rejected predicate.

## 2026-12-10 Phase 3C generation constraint follow-up

- The second approved synthetic request returned HTTP 200 and
  `DUPLICATE_FIELD_IDENTIFIER` after 7.499 seconds. No preview was emitted.
  The seven-predicate conjunction requires every approved field once.
  A fixed-length array with interchangeable item alternatives permits
  repeated fields. Whole-item uniqueness would not express uniqueness by
  field for profiles with multiple valid representations per field.
- Ollama prompt version 2 asks for one keyed object entry per approved
  field. The wire schema derives required properties and typed operators
  and values from the existing profile. It forbids extra properties.
  Strict JSON parsing rejects duplicate keys before normalization to the
  shared predicate list. The provider-neutral contract and deterministic
  validator remain unchanged.
- For future conjunctions, derive keyed properties from each reviewed
  profile. If a future detection needs multiple clauses for one field or
  nested Boolean groups, version the grammar and use explicit clause
  identities and deterministic validation. Mocked checks establish the
  adapter contract. Installed-runtime schema enforcement and model
  conformance still require a separately approved trial.
