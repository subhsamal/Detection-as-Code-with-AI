"""Validate synthetic drafting requests and render a bounded ES|QL preview."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Protocol

from scripts.ci.validate import ValidationError, detection_contract, field, strict_json

VERSION = 1
FAKE_PROVIDER_ID = 'fake-v1'
INPUT_CAP = 4096
PLAN_CAP = 8192
MAPPING_CAP = 32768
PROFILE = 'p1-powershell-synthetic-v1'
SOURCE = 'logs-p1-powershell-synthetic'
MAPPING = Path(__file__).resolve().parents[2] / 'detections' / 'mappings' / f'{SOURCE}.json'
MAPPING_SHA256 = '817af1adfc07fbef458b17e956837cd5e73e4df68a7b9d242cdb72784d619caf'
ELASTIC = {'elasticsearch': '8.13.0', 'kibana': '8.13.0'}
BEHAVIOR = 'office_encoded_powershell_download_execution'
OBJECTIVE = 'flag_verified_script_evidence'
ATTACK = 'T1059.001'
RATIONALES = {
    'bounded_script_evidence': 'Verified Office lineage, encoded PowerShell and download-to-execution evidence support analyst review.',
}
LIMITATIONS = (
    'Script evidence is not proof of successful execution.',
    'Coverage overlaps P1-PS-001. Human review is required before proposing a separate production rule.',
    'The prototype compares canonical scalar keywords case-sensitively.',
)
TEST_SUGGESTIONS = (
    'Match a verified Office-origin event with encoded PowerShell and download-to-execution evidence.',
    'Exclude a download-only or non-Office event.',
    'Exclude a record missing verified lineage or containing multivalued predicate fields.',
)

# Each field has an exact allowlisted vocabulary and an expected mapping type.
FIELDS = {
    'host.os.type': ('keyword', ('windows',)),
    'process.name': ('keyword', ('powershell.exe', 'pwsh.exe')),
    'p1.analysis_version': ('keyword', ('p1-ps-001-local-v1',)),
    'p1.lineage.verified': ('boolean', (True,)),
    'p1.lineage.office_origin': ('boolean', (True,)),
    'p1.powershell.encoded_command': ('boolean', (True,)),
    'p1.powershell.script_evidence.status': ('keyword', ('download_and_execute',)),
}


class DraftError(ValueError):
    """A fixed diagnostic safe for user output."""


def require(condition, code):
    if not condition:
        raise DraftError(code)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def decode(raw, cap, code):
    require(type(raw) is bytes and 0 < len(raw) <= cap, code)
    try:
        return strict_json(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise DraftError(code) from None


def exact_keys(value, keys, code):
    require(type(value) is dict and value.keys() == keys, code)


def example_request():
    return {
        'schema_version': VERSION, 'behavior': BEHAVIOR, 'objective': OBJECTIVE,
        'telemetry': {'profile': PROFILE, 'mapping_sha256': MAPPING_SHA256},
        'elastic': ELASTIC.copy(), 'attack': [ATTACK],
    }


def validate_request(raw):
    request = decode(raw, INPUT_CAP, 'INVALID_REQUEST')
    exact_keys(request, {'schema_version', 'behavior', 'objective', 'telemetry', 'elastic', 'attack'},
               'INVALID_REQUEST')
    require(type(request['schema_version']) is int and request['schema_version'] == VERSION,
            'UNSUPPORTED_SCHEMA_VERSION')
    require(request['elastic'] == ELASTIC, 'UNSUPPORTED_ELASTIC_VERSION')
    require(request['telemetry'] == example_request()['telemetry'], 'UNAPPROVED_TELEMETRY')
    require(request['behavior'] == BEHAVIOR and request['objective'] == OBJECTIVE, 'UNSUPPORTED_INTENT')
    require(request['attack'] in ([ATTACK], []), 'UNAPPROVED_ATTACK')
    return request


@dataclass(frozen=True)
class Predicate:
    field: str
    operator: str
    values: tuple[str | bool, ...]


@dataclass(frozen=True)
class Plan:
    predicates: tuple[Predicate, ...]
    severity: str
    risk_score: int
    rationale: str


class ProposalProvider(Protocol):
    def propose(self, request: bytes) -> bytes:
        """Return bounded JSON for the typed plan or a fixed abstention."""


class FakeProvider:
    """Fixed synthetic proposal. No ambient configuration or I/O."""

    def propose(self, request: bytes) -> bytes:
        predicates = [
            {'field': name, 'op': 'eq', 'value': allowed[0]} if len(allowed) == 1 else
            {'field': name, 'op': 'in', 'value': list(allowed)}
            for name, (_, allowed) in FIELDS.items()
        ]
        return canonical({'schema_version': VERSION, 'status': 'proposal', 'predicates': predicates,
                          'severity': 'high', 'risk_score': 73, 'rationale': 'bounded_script_evidence'})


def validate_proposal(raw):
    proposal = decode(raw, PLAN_CAP, 'INVALID_PROPOSAL')
    require(type(proposal) is dict and type(proposal.get('schema_version')) is int and
            proposal['schema_version'] == VERSION, 'INVALID_PROPOSAL')
    if proposal.get('status') == 'needs_input':
        exact_keys(proposal, {'schema_version', 'status', 'reason'}, 'INVALID_PROPOSAL')
        require(proposal['reason'] == 'insufficient_evidence', 'INVALID_PROPOSAL')
        return None
    exact_keys(proposal, {'schema_version', 'status', 'predicates', 'severity', 'risk_score', 'rationale'},
               'INVALID_PROPOSAL')
    require(proposal['status'] == 'proposal', 'INVALID_PROPOSAL')
    require(proposal['severity'] in ('low', 'medium', 'high', 'critical') and
            type(proposal['risk_score']) is int and 0 <= proposal['risk_score'] <= 100 and
            type(proposal['rationale']) is str and proposal['rationale'] in RATIONALES, 'INVALID_PRIORITY')
    terms = proposal['predicates']
    require(type(terms) is list and len(terms) == len(FIELDS), 'INVALID_PREDICATES')
    parsed = {}
    for term in terms:
        exact_keys(term, {'field', 'op', 'value'}, 'INVALID_PREDICATES')
        name, op, value = term['field'], term['op'], term['value']
        require(type(name) is str, 'INVALID_FIELD_TYPE')
        require(name in FIELDS, 'UNAPPROVED_FIELD_IDENTIFIER')
        require(name not in parsed, 'DUPLICATE_FIELD_IDENTIFIER')
        kind, allowed = FIELDS[name]
        require(op in ('eq', 'in') and (kind == 'keyword' or op == 'eq'), 'UNAPPROVED_OPERATOR')
        require(op == 'eq' or type(value) is list and 1 < len(value) <= len(allowed), 'INVALID_LITERAL')
        values = [value] if op == 'eq' else value
        literal_type = bool if kind == 'boolean' else str
        require(all(type(item) is literal_type and item in allowed for item in values) and
                len(set(values)) == len(values), 'INVALID_LITERAL')
        require(set(values) == set(allowed), 'INCOMPLETE_PROFILE_SCOPE')
        parsed[name] = Predicate(name, op, tuple(sorted(values)))
    return Plan(tuple(parsed[key] for key in FIELDS), proposal['severity'], proposal['risk_score'],
                proposal['rationale'])


def load_mapping():
    try:
        with MAPPING.open('rb') as stream:
            raw = stream.read(MAPPING_CAP + 1)
        require(0 < len(raw) <= MAPPING_CAP and sha256(raw).hexdigest() == MAPPING_SHA256,
                'TELEMETRY_CONTRACT_FAILED')
        mapping = decode(raw, MAPPING_CAP, 'TELEMETRY_CONTRACT_FAILED')
        require(all(field(mapping, name)['type'] == kind for name, (kind, _) in FIELDS.items()),
                'TELEMETRY_CONTRACT_FAILED')
        return mapping
    except (KeyError, OSError, TypeError):
        raise DraftError('TELEMETRY_CONTRACT_FAILED') from None


def _render(plan, mapping):
    filters = []
    for predicate in plan.predicates:
        literals = [json.dumps(value) for value in predicate.values]
        operation = f'== {literals[0]}' if predicate.operator == 'eq' else f'IN ({", ".join(literals)})'
        filters.append(f'{predicate.field} {operation}')
    query = (
        f'FROM {SOURCE} [metadata _id, _index, _version]\n'
        '| WHERE ' + '\n    AND '.join(filters) + '\n| SORT @timestamp DESC\n| LIMIT 100'
    )
    preview = {
        'name': 'Draft: Office-origin encoded PowerShell with execution evidence',
        'description': RATIONALES[plan.rationale],
        'type': 'esql', 'language': 'esql', 'version': 1, 'enabled': False, 'actions': [],
        'interval': '5m', 'from': 'now-7m', 'to': 'now', 'max_signals': 100,
        'severity': plan.severity, 'risk_score': plan.risk_score,
        'severity_mapping': [], 'risk_score_mapping': [], 'query': query,
    }
    try:
        source = detection_contract({**preview, 'rule_id': 'DAY6-VALIDATION-PREVIEW'}, query, mapping)
        require(source == SOURCE, 'RULE_CONTRACT_FAILED')
    except (ValidationError, KeyError, TypeError):
        raise DraftError('RULE_CONTRACT_FAILED') from None
    return preview


def evaluate_fixture(plan, event):
    """Evaluate the scalar conjunction on synthetic fixtures, outside Elastic."""
    for predicate in plan.predicates:
        value = event
        for key in predicate.field.split('.'):
            value = value.get(key) if type(value) is dict else None
        if not any(type(value) is type(option) and value == option for option in predicate.values):
            return False
    return True


def draft(raw):
    """Use the fake provider by default and attach its trusted provenance."""
    result = _draft(raw, FakeProvider())
    if result['status'] == 'draft_ready':
        result['provenance']['provider_id'] = FAKE_PROVIDER_ID
    return result



def draft_ollama(raw):
    """Explicitly select the fixed local model, with host-owned provenance."""
    from .ollama import MODEL, MODEL_DIGEST, PROMPT_VERSION, PROVIDER_ID, OllamaProvider

    result = _draft(raw, OllamaProvider())
    if result['status'] == 'draft_ready':
        result['provenance'].update(provider_id=PROVIDER_ID, model=MODEL,
                                    model_digest=MODEL_DIGEST, prompt_version=PROMPT_VERSION)
    return result

def _draft(raw, provider: ProposalProvider):
    """Internal adapter boundary for the fixed host selection and trusted tests."""
    try:
        request = validate_request(raw)
        if not request['attack']:
            return {'schema_version': VERSION, 'status': 'needs_input', 'code': 'ATTACK_REQUIRED'}
        mapping = load_mapping()
        validated_request = canonical(request)
        try:
            reply = provider.propose(validated_request)
        except Exception:
            raise DraftError('PROVIDER_FAILED') from None
        plan = validate_proposal(reply)
        if plan is None:
            return {'schema_version': VERSION, 'status': 'needs_input', 'code': 'PROVIDER_ABSTAINED'}
        return {
            'schema_version': VERSION, 'status': 'draft_ready',
            'validation': 'offline_contract_only',
            'provenance': {'proposal_schema_version': VERSION,
                           'renderer_version': VERSION, 'mapping_sha256': MAPPING_SHA256,
                           'input_sha256': sha256(validated_request).hexdigest()},
            'rule_preview': _render(plan, mapping),
            'attack': [{'id': ATTACK, 'provenance': 'reviewed_profile_and_request'}],
            'rationale': RATIONALES[plan.rationale],
            'assumptions': ['Approved local preprocessing supplies verified scalar lineage and script evidence.'],
            'limitations': list(LIMITATIONS),
            'test_suggestions': list(TEST_SUGGESTIONS),
        }
    except DraftError as error:
        return {'schema_version': VERSION, 'status': 'rejected', 'code': str(error)}
