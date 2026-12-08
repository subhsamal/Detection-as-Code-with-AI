# Day 5 Phase 3B Elasticsearch 8.13 compatibility runbook

These are proposed commands for a later, separately approved window. Run in
Bash from the checkout with tracing off and the isolated MCP Python available.
The examples use the verified loopback Elasticsearch port 9200. Confirm the
approved port and lab CA before use. Curl prompts for the password in the
terminal. Keep prompts and raw results off screen.

```bash
set +x
set -euo pipefail
es='https://127.0.0.1:9200'
ca="$PWD/infra/certs/ca.crt"
alias_name='.alerts-security.alerts-default'
es_call() {
  command curl -q --proto '=https' --noproxy '*' --cacert "$ca" \
    --tlsv1.2 --max-time 10 --max-redirs 0 --max-filesize 262144 \
    --fail --silent --show-error "$@"
}
```

## Setup operator metadata reads

Use an existing authorized operator with alias and backing-index metadata
access. These checks use the established local administrator `elastic`;
authorize them separately. The application reader needs no metadata grant.

```bash
es_call --user elastic "$es/?filter_path=version.number" |
  jq -er '.version.number | select(test("^8[.]13[.][0-9]+$"))'

targets=$(es_call --user elastic "$es/_alias/$alias_name?expand_wildcards=open,hidden" |
  jq -ec --arg alias "$alias_name" '
    select(length > 0 and all(.[]; .aliases | has($alias))) | keys')
mappings=$(es_call --user elastic \
  "$es/$alias_name/_mapping/field/@timestamp,kibana.alert.uuid?include_defaults=true&expand_wildcards=open,hidden&allow_no_indices=false&ignore_unavailable=false" |
  jq -ec 'with_entries(.value |= (
    .mappings | with_entries(.value |= (.mapping | to_entries |
      select(length == 1) | .[0].value | {type, doc_values: (.doc_values // false)}))
  ))')
jq -en --argjson targets "$targets" --argjson map "$mappings" '
  ($targets == ($map | keys)) and
  all($targets[]; test("^[.]internal[.]alerts-security[.]alerts-default-[0-9]+$")) and
  all($map[];
    (.["@timestamp"] == {type:"date",doc_values:true}) and
    (.["kibana.alert.uuid"] == {type:"keyword",doc_values:true})) |
  select(.) | "PASS | exact alias and both sort fields on every backing index"'
```

Use explicit hidden-target expansion for these metadata routes. On the
installed 8.13.0 lab, the exact alias lookup returned 404 with
`expand_wildcards=none` and 200 with `expand_wildcards=open,hidden`.
If the alias, backing set, or field types differ, stop. Mapping confirms
sortability and doc values, while the bounded reader check below establishes
uniqueness only for its fixture window.

## Dedicated reader checks

The installed lab reader `p1_day5_alert_reader` passed self-privilege
verification on 26 November 2026. Use this check for a separately approved
revalidation. A denial or broader grant stops the procedure. Direct
backing-index access, rule access and writes require no probe.

```bash
es_call --user p1_day5_alert_reader "$es/_security/user/_privileges" |
  jq -er --arg alias "$alias_name" '
    select(
      ((keys - ["applications","cluster","global","indices","remote_indices","run_as"]) == []) and
      .cluster == [] and .global == [] and .applications == [] and .run_as == [] and
      ((has("remote_indices") | not) or .remote_indices == []) and
      .indices == [{names:[$alias],privileges:["read"],allow_restricted_indices:false}]
    ) | "PASS | reader has only exact-alias read"'
```

For a separately approved search, set `start`, `end` and `expected` to a
reviewed UTC fixture window of up to 24 hours with **two to four known
synthetic hits**, including an equal-timestamp pair. Set `mcp_python` to the
isolated interpreter. This diagnostic uses a page size of two and a bounded
exact count of up to five to verify coverage. The MCP production query keeps
`track_total_hits: false`. Raw pages and sort tuples are handled locally and
only the final count is printed.

```bash
(
  set +x
  set -euo pipefail
  : "${start:?Set approved UTC start}" "${end:?Set approved UTC end}" \
    "${expected:?Set expected fixture count}" "${mcp_python:?Set isolated Python path}"
  [[ "$expected" =~ ^[234]$ ]]
  request=$("$mcp_python" -B -c '
import json, sys
sys.path.insert(0, "mcp-server")
from tools.elasticsearch import search_body
from tools.security import utc
start, end = (utc(value, "INVALID_INPUT") for value in sys.argv[1:])
print(json.dumps({**search_body(start, end, None, 2), "track_total_hits": 5}))
' "$start" "$end")
  route="$es/$alias_name/_search?allow_partial_search_results=false"
  read_page() {
    es_call --user p1_day5_alert_reader --request POST \
      --header 'Content-Type: application/json' --data-binary @- "$route"
  }
  first=$(printf '%s' "$request" | read_page)
  anchor=$(printf '%s' "$first" | "$mcp_python" -B -c '
import json, sys
sys.path.insert(0, "mcp-server")
from tools.elasticsearch import parse_hits
from tools.security import require, utc
start, end = (utc(value, "INVALID_INPUT") for value in sys.argv[1:3])
raw = sys.stdin.buffer.read(262145)
rows = parse_hits(raw, start, end, None, 2)
hits = json.loads(raw)["hits"]
require(hits["total"] == {"value": int(sys.argv[3]), "relation": "eq"} and len(rows) == 2,
        "INVALID_FIXTURE_PAGE")
print(json.dumps(hits["hits"][-1]["sort"]))
' "$start" "$end" "$expected")
  continuation=$(printf '%s\n%s\n' "$request" "$anchor" | jq -cs '.[0] + {search_after:.[1]}')
  second=$(printf '%s' "$continuation" | read_page)
  printf '%s\0%s' "$first" "$second" | "$mcp_python" -B -c '
import json, sys
sys.path.insert(0, "mcp-server")
from tools.elasticsearch import parse_hits
from tools.security import require, utc
start, end = (utc(value, "INVALID_INPUT") for value in sys.argv[1:3])
total = int(sys.argv[3])
first, second = sys.stdin.buffer.read(524290).split(b"\0")
a = parse_hits(first, start, end, None, 2)
after = (a[-1]["timestamp"], a[-1]["alert_id"])
b = parse_hits(second, start, end, after, 2)
rows = a + b
require(json.loads(second)["hits"]["total"] == {"value": total, "relation": "eq"} and
        len(rows) == len({row["alert_id"] for row in rows}) == total and
        len({row["timestamp"] for row in rows}) < total,
        "INVALID_FIXTURE_COVERAGE")
print(f"PASS | two sorted pages, {total} distinct UUIDs and a timestamp tie")
' "$start" "$end" "$expected"
)
```

Stop on any error and retain only sanitized outcomes. The exact-alias read,
sort behavior, and UUID uniqueness remain pending until these checks pass
against the approved installed-cluster window. The check assumes the reviewed
fixture window stays stable across both requests.

[Get alias](https://www.elastic.co/guide/en/elasticsearch/reference/8.13/indices-get-alias.html) ·
[Elasticsearch field mappings](https://www.elastic.co/docs/api/doc/elasticsearch/v8/operation/operation-indices-get-field-mapping) ·
[Self-privileges](https://www.elastic.co/guide/en/elasticsearch/reference/8.13/security-api-get-user-privileges.html) ·
[Search pagination](https://www.elastic.co/guide/en/elasticsearch/reference/8.13/paginate-search-results.html)

## Keychain-backed production-query sample

The Day 2 execution evidence places the synthetic alert activity in
`2026-11-14T15:55:00Z` through `2026-11-14T16:02:00Z`. This is the fixed
candidate window for the production-query sample. The two-to-four-hit
fixture procedure above checks complete fixture coverage. This separate
sample uses the production query and checks uniqueness among returned
results only.

After explicit approval for up to two searches, run from the repository
root in the macOS login context with the verified `p1_day5_alert_reader`
Keychain item. Set `mcp_python` to the isolated Python interpreter.

```sh
"$mcp_python" -B mcp-server/probe_alert_compatibility.py \
  --ca-file "$PWD/infra/certs/ca.crt" --execute-approved-search
```

Use **Allow** if macOS prompts. Keychain retrieval completes before the
first request deadline starts. The probe calls the production adapter
directly. Each HTTPS POST has a 10-second total deadline and a 256 KiB
streamed response cap. Each page returns up to two hits to the probe,
with one additional lookahead hit. The continuation uses the same filter
and sort and a signed cursor. The probe stops after the second page even
if a further cursor is available.

Keep only the counts and outcome. `PASS` requires strict order, a valid
nonempty continuation, distinct UUIDs across both pages, and an observed
timestamp tie. `INCONCLUSIVE` means the sampled pages had no tie to exercise
the secondary sort. `BLOCKED` means a credential, TLS, auth, response, sort
or continuation check failed. Stop on either outcome and obtain a new
approval before changing the window or trying again. No live MCP call
is involved.

The probe also emits one sanitized `DIAGNOSTIC` record per page reached.
It includes the page number, whether the client started a request attempt,
the numeric HTTP status if available, and a fixed validation stage and
failure category. A started attempt with `http_status: null` does not prove
that Elasticsearch received the request. Keep these records with the
aggregate outcome. They contain no request headers, payloads or alert values.

## First one-shot MCP alert retrieval

Use the one-shot mode in the interactive macOS login session. This starts
Keychain authorization and waits before opening the timed MCP session.
Use **Allow** if requested and wait for
`KEYCHAIN_READY | no Elasticsearch request sent`.

```sh
audit_dir=$(mktemp -d /private/tmp/p1-day5-mcp-alert-audit.XXXXXX) &&
  "$mcp_python" -B mcp-server/probe_mcp_alerts.py --prepare-one-shot \
    --ca-file "$PWD/infra/certs/ca.crt" --audit-directory "$audit_dir"
```

Only after live approval, enter `retrieve` once. Any other input stops
before the search. The MCP client invokes `list_detection_alerts` for
`P1-PS-001` in `default`, with the same 14 November 2026 15:55–16:02 UTC
window and limit two. The server permits one Elasticsearch alias search
with one lookahead hit. It blocks continuation and rule calls in this mode.
The MCP session has a 15-second deadline, and the HTTPS request keeps the
10-second deadline and 256 KiB cap.

Expected output contains counts and validation results only.

```json
{"alert_count":2,"audit":"OK","capped":false,"has_more":true,"projection":"PASS","result":"PASS","tool":"list_detection_alerts"}
```

The probe validates the exact six-field projection and cursor metadata
without printing alert values or the cursor. It checks the private audit
contains only the matching `START` and `OK` records with result count two.
On a blocked or unexpected result, stop. No retry or continuation is included
in the approval.
