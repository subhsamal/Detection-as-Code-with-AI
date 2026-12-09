# Day 6 offline Rule Drafter foundation

Run from the repository root with the project's Python 3.11 interpreter.

```sh
python -B -m agents.rule_drafter --example | python -B -m agents.rule_drafter
python -B -m unittest discover -s detections/tests -p test_rule_drafter.py
```

The first command uses the fake provider and prints one canonical JSON
result. The CLI also accepts a versioned request on standard input. It
exits with 0 for `draft_ready`, 2 for `rejected`, and 3 for `needs_input`.
Diagnostics use fixed codes. The CLI has no model selection, networking,
credential access, live MCP, repository writes, or deployment operations.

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
severity and score, and a rationale ID. The public API selects the fake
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
