# P1-M1 — Day 5 Implementation Log

## 26 November 2026 — Read-only MCP design reviewed

- Verified GitHub `main` at `6b6dd424f9b934e5d31c74018d9e4b4d5ea0a132`.
  PR #4 is merged and the MCP directory still contains only a placeholder.
  Reviewed the existing HTTPS transport, deployment projection, detection
  roles, Day 2 and Day 4 evidence, architecture and CI configuration.
- Prepared the [Day 5 design](../day5-mcp-design.md) with two fixed-profile
  read tools, separate rule and alert permissions, bounded pagination and
  output, local audit handling, and mock/live approval boundaries.
- Proposed official `mcp==2.3.0` with its stdio API and Python 3.11.14 to
  match CI. The local default Python is 3.9.6. Package resolution and
  host compatibility smoke tests remain pending separate approval.
- Appended a local recording plan for the mocked and separately authorized
  live checkpoints. **NO RECORDING NEEDED** for design review.
- No application code, dependencies, credentials or infrastructure were
  changed. No Elastic lab requests were made. Active effort was not measured.

## 26 November 2026 — Phase 1 offline foundation implemented

- Started `feature/p1-day5-mcp-foundation` from the reviewed main revision.
  Verified official `mcp==2.3.0` and `mcp-types==2.3.0` in an isolated
  Python 3.11.14 environment. Installed 28 distributions from the
  hash-locked dependencies in a separate clean environment using the new
  CI step. The initial interpreter download timed out. A verified copy
  of the same standalone release provided the interpreter.
- Implemented the fixed `default` / `P1-PS-001` tool contracts over
  local stdio using the official SDK's low-level `Server` API. This
  lets the server advertise exact schemas, validate bounded frames
  before SDK parsing, and return sanitized errors. The backend uses
  deterministic synthetic fixtures. Alert pages use signed, expiring
  continuation cursors, a 50-item page limit, and a 200-item traversal
  cap. Tool calls require a writable private, bounded local audit file.
- Added the fake-backend suite to the existing detection-tests job in
  a separate virtual environment. Local validation passed 9 MCP tests
  including actual subprocess discovery and invocation, pagination,
  denials and failure handling, plus all 140 existing detection tests.
  Offline detection contracts, strict configuration, artifact policy,
  Ruff, documentation links and Git diff checks passed. Hosted GitHub Actions was not run.
- **RECORD AFTER.** Capture synthetic tool discovery, an allowed call,
  a denied space and the corresponding sanitized audit record in a local
  terminal. See the [offline run instructions](../../mcp-server/README.md).
- Third-party MCP host compatibility and both live read adapters remain
  pending. No Elastic lab requests, credentials, privilege changes,
  infrastructure changes, commits or pushes. Active effort was not measured.

## 26 November 2026 — Phase 3A Kibana rule backend implemented offline

- Added explicit `kibana` mode to the MCP stdio server. Synthetic remains
  the default, including in CI. The two tool schemas are unchanged.
  Kibana mode limits HTTPS to one fixed GET per accepted rule call for
  `P1-PS-001` in `default`. It requires an independently reviewed UUID,
  an explicitly trusted lab CA, and the existing reader's protected password
  file. Alert calls are denied before any network access.
- Reused the Day 4 TLS transport and scoped reader with a dedicated metadata
  projection. Deployment callers retain their existing stricter deployment
  projection. MCP returns actual enabled state and omits upstream queries,
  action payloads, usernames and execution metadata. Unsupported responses
  and transport or auth failures return fixed codes.
- Verified least-privilege requirements against the Elastic 8.13 permissions
  guide and the Day 4 permission evidence. Day 4 established default-space
  Security Read and no cluster, index, global, or run-as grants for the
  existing reader. Current effective privileges and credential availability
  were not checked against the lab.
- Prepared a single-call MCP probe with a 15-second session deadline and a
  sanitized result. **RECORD BEFORE** a separately approved live check:
  capture the reviewed scope, trusted CA selection and privilege evidence,
  keeping credential paths and contents off screen. See the
  [one-shot procedure](../../mcp-server/README.md#one-shot-validation-pending-approval).
- Offline MCP suite passed 16 tests, including the 9 original synthetic
  tests and 7 new mocked tests. All 140 detection regression tests, Ruff,
  actionlint, offline contracts, configuration and artifact checks, and
  the redacted working-tree secret scan passed. No live lab requests,
  writes, alert-index reads, new identities or privilege changes.
  Active effort was not measured.

## 26 November 2026 — Phase 3A live MCP probe prepared

- Configured the reviewed default-space P1-PS-001 UUID
  `3c4ab643-839d-4d94-a2f5-8743aa4b097f` as the one-shot probe baseline.
  The probe starts the real Kibana backend over MCP stdio and checks the
  returned identity after the backend verifies it against the same baseline.
- Added direct, read-only macOS Keychain retrieval for the existing detection
  reader. The one-shot probe selects that source explicitly. Synthetic remains
  the default and both MCP tool schemas are unchanged.
- Offline testing passed all 19 MCP tests, including Keychain selection,
  credential error redaction, exact Kibana routing and rejection of an
  unexpected returned UUID. The live MCP test remains pending approval.
  No live request, credential change, privilege change, rule change or
  infrastructure change was made during preparation.

### First live MCP-to-Kibana verification

- The first attempt timed out after the macOS Keychain authorization prompt.
  Its audit contained only `START`. Whether Kibana received that request
  remains unconfirmed.
- Moved Keychain authorization ahead of MCP initialization for the controlled
  retry. At 13:01:56 UTC on 26 November, the user ran one confirmed retry in
  the VS Code terminal. Its projected result matched the reviewed UUID for
  `P1-PS-001` in `default` and showed revision `2`, interval `5m`,
  and `enabled: false`. The local audit independently showed `START`
  followed by `OK`, one result, and 150 ms tool duration.
- **RECORD AFTER.** Capture the existing sanitized output and audit outcome.
  No additional GET is needed for recording.

## 26 November 2026 — Phase 3B offline alert adapter validated

- Preserved the local alert adapter and wired it into the existing MCP tool
  dispatcher in offline tests through an injected POST transport. The CLI
  still defaults to synthetic alerts and its Kibana mode remains rule-only.
  The adapter builds one fixed, read-only search per page against
  `.alerts-security.alerts-default`, filtered to `P1-PS-001` and the bounded
  UTC window. It requests only six fields and validates projected scope,
  ordering, uniqueness within each response, and continuation boundaries.
  The existing signed cursor, page size, and traversal limits are unchanged.
- Added fail-closed handling for malformed transport responses and ignored
  projected fields. Tests cover authentication and authorization denial,
  authentication and transport error redaction, unsafe inputs, sensitive
  fields, partial shards, signed pagination, and audit failure before search.
- Added offline checks for the effective exact-alias read grant, Elasticsearch
  8.13 version, and date/keyword sort mappings with doc values on every
  backing index. Reviewed versioned Elastic role and pagination docs and
  Kibana's tagged 8.13.0 UUID mapping. Offline fixtures do not establish
  installed-cluster alias authorization, mapping coverage, or uniqueness.
- Passed 37 MCP tests and all 140 detection tests, plus Ruff, actionlint,
  strict configuration, detection contracts, artifact policy, diff, and
  redacted secret scanning. Validation used mocked alert transport only.
- Before any live alert access, separately review the dedicated reader,
  collect installed-cluster alias and mapping evidence, and review a network
  transport that enforces the total deadline and response byte cap. No live
  access, credential provisioning, identity, role, or infrastructure changes
  occurred. Active effort was not measured.

## 26 November 2026 — Phase 3B Elasticsearch HTTPS transport prepared

- Added the production HTTPS transport for the fixed alert search. It rebuilds
  the allowlisted body before sending, binds Basic authentication to the
  dedicated alert reader, and requires an explicit trusted CA and loopback IP
  identity. It disables environment proxies, redirects, and retries. A single
  10-second deadline covers connection, headers, and streaming. Responses are
  capped at 256 KiB and fail closed on invalid framing or truncation. Existing
  CLI backend choices and dependencies were preserved.
- Mock-tested the exact route, TLS policy, authentication failures, redirect
  denial, header and body deadlines, and oversized or truncated responses.
  The [compatibility runbook](../day5-alert-compatibility.md) separates setup
  operator metadata reads from reader self-privilege verification and the
  separately approved two-page sort and UUID uniqueness check. Rehearsed its
  commands with fake curl responses only.
- Passed 44 MCP tests, 140 detection tests, Ruff, actionlint, offline contracts,
  configuration and artifact checks, and the redacted secret scan. No live
  requests, identities, credential provisioning, privilege or infrastructure
  changes occurred. Installed-cluster compatibility and live enablement
  remain pending separate approval. Active effort was not measured.

## 26 November 2026 — Phase 3B installed-cluster metadata preflight blocked

- Verified Elasticsearch HTTPS with the lab CA and loopback IP identity.
  The connection negotiated TLS 1.2. The installed version endpoint
  returned HTTP 200 and reported Elasticsearch 8.13.0.
- The existing `elastic` operator's effective privileges endpoint returned
  HTTP 200. It showed cluster `all` (including `manage_security`) and wildcard
  index `all`. This is operator metadata authority and is broader than the
  dedicated alert-reader profile.
- The runbook's exact
  `GET /_alias/.alerts-security.alerts-default?expand_wildcards=none`
  returned HTTP 404. Stopped at the alias gate. The result does not
  establish whether the name resolves as another target type or whether
  different hidden-target resolution is needed. Backing indices, both
  mappings, and installed sort support remain unverified.
- No alert documents were searched. No live MCP alert tool, account or
  credential provisioning, or changes to roles, indices or infrastructure
  occurred.

## 26 November 2026 — Phase 3B hidden alert alias resolved

- Reproduced the alias lookup discrepancy in one verified HTTPS session
  as the authorized `elastic` operator. The same exact alias path returned
  HTTP 404 with `expand_wildcards=none` and HTTP 200 with
  `expand_wildcards=open,hidden`. The endpoint default also returned 200.
  The resolve-index metadata API classified the name as an alias and
  confirmed the same backing index.
- `.alerts-security.alerts-default` resolved to exactly one backing index,
  `.internal.alerts-security.alerts-default-000001`. Both field mappings
  returned HTTP 200. `@timestamp` is `date`, and `kibana.alert.uuid` is
  `keyword`, both with doc values enabled. This confirms mapping-level
  support for the proposed two-field sort. Actual search ordering, UUID
  uniqueness, and exact-alias authorization for the proposed reader are
  still unverified.
- Updated the [compatibility runbook](../day5-alert-compatibility.md) to
  include hidden targets explicitly in the metadata requests. No alert
  documents were searched, no MCP alert calls were made, and no rules,
  indices, roles, or identities changed. Active effort was not measured.

## 26 November 2026 — Phase 3B dedicated alert reader provisioned

- Aligned the transport, tests, and runbook on `p1_day5_alert_reader`.
  Passed 44 offline MCP tests, Ruff, configuration and artifact policy,
  and the redacted secret scan. Five additional mock cases exercised
  provisioning success, inspection, collision, uncertain write, and
  unexpected grants.
- The user confirmed an exclusive provisioning window. Verified the existing
  `elastic` operator's effective `manage_security` over trusted Elasticsearch
  HTTPS, the exact alias and reviewed backing index, and the absence of the
  proposed role, user, and login Keychain item. Rechecked those prerequisites
  immediately before writing.
- Elasticsearch acknowledged creation of the native role
  `p1_day5_alert_reader`, with only `read` on
  `.alerts-security.alerts-default` and restricted-index expansion disabled.
  Generated the credential in process memory, added the dedicated macOS login
  Keychain item, and confirmed its readback before the user creation request.
  Elasticsearch acknowledged creation of the enabled native user with only
  that role.
- Authentication, effective-privilege enumeration, and the read-only
  `_has_privileges` request verified exact-alias read. The check denied alias
  write and metadata, direct backing-index access, canary alert and synthetic
  source index access, cluster and API-key management, and Kibana Security
  privileges. No secret, raw response, or alert document was printed.
- The metadata and privilege checks issued no alert search and no MCP alert
  call. No existing identities were changed. A bounded alert search still
  requires separate approval to establish live alias access, sort behavior,
  and UUID uniqueness. Active effort was not measured.

## 26 November 2026 — Phase 3B bounded alert sample prepared

- Prepared a direct adapter probe using the existing alert reader in the
  login Keychain and the production HTTPS transport. The approval scope
  is the fixed default-space alias and P1-PS-001, UTC 15:55–16:02 on
  14 November 2026. The window is based on Day 2 synthetic execution evidence.
- The probe permits at most two searches and emits aggregate counts and
  outcomes only. It checks the signed continuation, ordering and UUID
  uniqueness across the returned pages. A sample without a timestamp tie
  is inconclusive for the secondary sort. Coverage and uniqueness outside
  the sample are outside this check.
- All 46 MCP tests passed offline, plus Ruff and the redacted secret scan.
  No credential was retrieved during preparation. No live search, MCP
  alert call, identity, role, index, or rule change occurred.

### First Phase 3B compatibility sample blocked

- The user reported `BLOCKED: INVALID_RESPONSE`. The original probe used
  one status for multiple validation checks and retained no stage or page
  marker. The failed check and whether a continuation was attempted remain
  unconfirmed.
- Added fixed diagnostic stage and page labels to the direct probe. Existing
  response validation and the public MCP error contract are unchanged.
  Diagnostic labels contain no field values, alert IDs, or response data.
  Repeating the bounded sample requires fresh approval.

### Phase 3B compatibility probe diagnostics expanded

- Added sanitized per-page attempt, HTTP status, stage, and failure-category
  reporting to the direct compatibility probe. Status remains null when
  the transport fails before receiving HTTP headers. The MCP error
  contract and response validators remain unchanged.
- Mocked probe tests verified TLS, timeout, and protocol errors before
  status, HTTP 403 without reading the error body, and HTTP 200 followed
  by an invalid second-page sort. Diagnostic output omitted credentials,
  response values, and alert identifiers.
- The approval command remains the same. The fixed seven-minute window,
  six-field projection, two-search limit, 10-second per-request deadline,
  and 256 KiB streamed cap remain unchanged. No live search was made.

### Phase 3B diagnostic sample reached alert projection

- The user-provided diagnostic confirms one search received HTTP 200.
  Page one failed during hit projection, before sort-tuple validation and
  cursor creation. The first page did not reach the continuation request.
- Added fixed projection check labels for timestamp format and window,
  alert ID, rule ID, workflow status, severity, and risk score. The
  diagnostic contains no field values and the accepted response contract
  remains unchanged. All 51 offline MCP tests passed, with Ruff and the
  redacted secret scan. No live search was repeated.

### Phase 3B ES|QL alert ID compatibility correction

- The field-specific diagnostic showed HTTP 200 on page one followed by
  `hit_projection_alert_id`. No continuation was attempted.
- Tagged Kibana 8.13.0 ES|QL source passes its `object-hash` identifier
  to `kibana.alert.uuid` and uses it as the document ID. The declared
  dependency defaults to SHA-1 encoded as 40 lowercase hex characters.
  Retained Day 2 document ID shapes corroborate this format. The failed
  response value was never retained or printed.
- Added the exact 40-character lowercase hex format to the shared alert ID
  validation, signed cursor boundary, and MCP output schema. Existing
  formats and all other query and validation boundaries remain in place.
  A synthetic two-page regression checked acceptance and rejected malformed
  lengths, uppercase and nonhex values. Passed 52 offline MCP tests, Ruff,
  and the redacted secret scan. No live search was repeated.

### Phase 3B bounded live compatibility sample passed

- The user supplied sanitized output from the Keychain-backed direct
  Elasticsearch probe for `P1-PS-001` on
  `.alerts-security.alerts-default`. The fixed window was
  15:55–16:02 UTC on 14 November 2026.
- Both requests returned HTTP 200 and reached `page_validated`. The two
  pages returned two alerts each. Strict ordering and `search_after`
  continuation passed, an equal-timestamp pair exercised the tie-breaker,
  and all four sampled alert IDs were distinct.
- The second page indicated additional results. The probe stopped at the
  two-page limit, so the evidence establishes uniqueness only in the
  four-result sample. This was a direct adapter probe. Live MCP alert-tool
  validation remains a separate approval step.
- **RECORD AFTER.** Use the retained aggregate result and two sanitized
  diagnostic records. No additional search is needed for recording.

### Phase 3B first MCP alert retrieval prepared

- Added an explicitly selected one-shot backend that eagerly authorizes
  the existing alert reader via login Keychain and waits for interactive
  approval before the MCP session. One search is allowed for the previously
  validated seven-minute window with limit two. The existing synthetic
  default, rule backend, transport limits and tool schemas remain in place.
- Prepared aggregate-only output that validates the six-field projection,
  ordering, continuation metadata, and matching private audit records.
  The probe does not print alert values, credential material or cursor
  tokens. The [runbook](../day5-alert-compatibility.md#first-one-shot-mcp-alert-retrieval)
  records the exact command and stop criteria.
- All 55 MCP tests passed offline. The new tests exercised a real stdio
  subprocess with mocked Keychain and HTTPS, denied second or out-of-scope
  searches, and rejected unexpected projection and audit records. Ruff,
  static configuration, artifact policy and the redacted secret scan passed.
  No live MCP call, secret retrieval, or live state change occurred
  during preparation. The call requires separate live approval.

## 8 December 2026 — Phase 3B closure evidence review

- Retained the direct Elasticsearch compatibility sample above. The user
  supplied actual sanitized output from the separately executed one-shot
  live MCP alert probe. `list_detection_alerts` reported `PASS` for
  `P1-PS-001` in `default`, with two alerts, six-field projection `PASS`,
  `has_more: true`, `capped: false` and `audit: OK`.
- Reviewed the probe source. It prints that success output only after
  verifying the private audit contains exactly matching `START` and `OK`
  entries, with result counts zero and two. No corresponding local
  `p1-day5-mcp-alert-audit.*` directory was found under `/private/tmp` on
  8 December. The audit outcome is retained from the terminal output.
  Independent inspection of the original audit records remains unavailable.
  No live request was repeated for closure.
- Updated the local Video 5 recording plan for
  `V05_02_Live_MCP_Alert_Retrieval.mov`. Footage is pending or unconfirmed
  and will be stored outside the repository.
- Preserved the supervised pilot decision packet and frozen patch digest
  as local, Git-ignored evidence. The pilot patch and unrelated Day 1 edit
  are excluded from the Phase 3B candidate.
