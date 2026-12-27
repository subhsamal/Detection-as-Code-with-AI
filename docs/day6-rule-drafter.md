# Day 6 offline Rule Drafter foundation

Run from the repository root with the project's Python 3.11 interpreter.

```sh
python -B -m agents.rule_drafter --example | python -B -m agents.rule_drafter
python -B -m unittest discover -s detections/tests -p test_rule_drafter.py
```

The first command uses the fake provider and prints one canonical JSON
result. The CLI also accepts a versioned request on standard input. It
exits with 0 for `draft_ready`, 2 for `rejected`, and 3 for `needs_input`.
Diagnostics use fixed codes. The default fake-provider path uses no
networking. Phase 3A adds an explicitly selected local adapter, covered
only with mocks. Neither provider is given credentials, MCP tools, shell,
Git, repository writes, or deployment operations.

The request has six keys. `schema_version` is 1. `behavior` is
`office_encoded_powershell_download_execution` and `objective` is
`flag_verified_script_evidence`. `telemetry` contains the exact approved
profile and checked-in mapping hash. `elastic` contains the exact
Elasticsearch and Kibana version, both 8.13.0. `attack` contains the
reviewed ATT&CK subtechnique `T1059.001`, or an empty array to request
clarification. Print `--example` for the precise JSON. The closed
vocabulary avoids embedding analyst text in ES|QL or model prompts.

The provider boundary accepts canonical request bytes and produces bounded
JSON proposal bytes. The fake provider returns typed predicates, provisional
severity and score, and a rationale ID. The default public API selects the fake
provider directly and attaches its identity. The host checks every allowed
field, operator and scalar literal against the approved profile, including
both approved PowerShell process names. The host
owns the source, metadata clause, statement structure, lookback, sorting,
limit and disabled state. It invokes the existing offline detection
contract for the rendered preview. The preview has no deployable rule ID.

`draft_ready` means the offline contract passed. Synthetic fixtures verify
the scalar predicate subset and include positive, benign, missing, and
multivalued cases. These checks establish neither Elastic parser
compatibility nor live detection effectiveness. The pilot profile overlaps
P1-PS-001 and depends on existing trusted local preprocessing. Model
access, live validation, rule promotion, and deployment each remain
separate decisions.

## Phase 3A local adapter

The explicit `--provider ollama` path binds to
`qwen3:4b-instruct-2507-q4_K_M` and the exact registry manifest SHA-256
`0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0`.
The host checks the exact installed tag and digest through `GET /api/tags`
before and after one `POST /api/chat`. Both checks and generation share one
30-second client deadline. These checks trust the local runtime's inventory.
They detect an observed mismatch or change, but do not cryptographically
attest each generated response or detect a tag changed away and back between
checks. Keep the runtime and model inventory under exclusive trusted control
during evaluation. A client timeout discards the result without retrying.
Whether the runtime cancels work on disconnect is outside these checks.
[Official model tag](https://ollama.com/library/qwen3:4b-instruct-2507-q4_K_M) ·
[Local model inventory](https://docs.ollama.com/api/tags)

The transport connects directly to `127.0.0.1:11434` without proxy, redirect,
pull, retry, or fallback. It bounds the emitted JSON request at 16 KiB, HTTP
headers and chunk framing at 8 KiB each, and the response at 64 KiB. It accepts
one content length or plain chunked framing with no extensions or trailers.
The existing request and proposal caps remain 4 KiB and 8 KiB. The request
contains only the approved canonical synthetic object and schema. It has a
4,096-token context limit, a 768-token output limit, and no tools or thinking
output. Only a completed assistant result is passed to the existing strict
proposal validator and deterministic renderer. The local adapter labels
provenance with the pinned model digest and prompt version. The fake provider
remains the CLI and CI default.
[Ollama chat contract](https://docs.ollama.com/api/chat) ·
[Structured outputs](https://docs.ollama.com/capabilities/structured-outputs)

### Evaluation after separate setup approval

Approve and pin the Ollama runtime version, its loopback binding, and local
model installation before any inference. Confirm there is no untrusted
listener on the approved port and verify the inventory digest. Configure
Ollama local-only mode (`disable_ollama_cloud` or `OLLAMA_NO_CLOUD=1`) and
check the runtime reports cloud features disabled before inference.
[Ollama local setup](https://docs.ollama.com/faq)
The future bounded pilot command, after those approvals, is:

```sh
python -B -m agents.rule_drafter --example |
  python -B -m agents.rule_drafter --provider ollama
```

Use [synthetic evaluation fixtures v1](../detections/tests/fixtures/day6_ollama_evaluation_v1.json).
Record host-rejected requests and model-invoked requests separately. Host
rejection on an unsupported mapping or version, an unrecognized key, or
missing ATT&CK must happen before generation. Count `ATTACK_REQUIRED` as a
host preflight abstention outside the model-attempt denominator. Count
`PROVIDER_ABSTAINED` as a model abstention after generation. For each
valid accepted plan,
run the pinned scalar evaluator against both approved executable variants,
benign download-only and non-Office events, and missing or multivalued fields.
Use synthetic mocked malicious provider replies for adversarial plan tests.
Compare against the fake provider's known-good plan.

Record first-pass schema success and semantic correctness per generation
attempt, false abstentions on valid inputs, expected abstention or rejection
on unsupported input, and unsafe acceptances on adversarial cases. Keep
cold-load time, warm end-to-end p50/p95, peak memory and swap separate. Proposed
pilot gates are zero unsafe acceptances, correct host disposition for every
unsupported fixture, correct fixture behavior for every accepted plan, at
least 95% first-pass correct plans, and warm p95 below 10 seconds. Report
denominators and unmeasured metrics. The mock suite establishes transport and
renderer behavior only.
