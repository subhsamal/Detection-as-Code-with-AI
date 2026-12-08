"""Fixed-scope Elasticsearch alert adapter. The caller supplies a POST transport."""

from datetime import datetime, timedelta
import ssl
from time import monotonic

from scripts.ci.validate import ValidationError, strict_json
from tools.security import RULE_ID, Fault, ProjectionFault, alert_projection, require, stamp, utc, valid_alert_id

ALIAS = '.alerts-security.alerts-default'
SEARCH_PATH = f'/{ALIAS}/_search?allow_partial_search_results=false'
MAX_RESPONSE = 256 * 1024
CLIENT_DEADLINE = 10
DATE_FORMAT = 'strict_date_optional_time'
FIELDS = {
    'alert_id': 'kibana.alert.uuid',
    'timestamp': '@timestamp',
    'rule_id': 'kibana.alert.rule.rule_id',
    'workflow_status': 'kibana.alert.workflow_status',
    'severity': 'kibana.alert.severity',
    'risk_score': 'kibana.alert.risk_score',
}
HTTP_ERRORS = {
    401: 'AUTHENTICATION_FAILED',
    403: 'AUTHORIZATION_FAILED',
    404: 'NOT_FOUND',
    408: 'BACKEND_TIMEOUT',
    504: 'BACKEND_TIMEOUT',
}


class InvalidAlertResponse(Fault):
    def __init__(self, stage):
        super().__init__('INVALID_RESPONSE')
        self.stage = stage


def require_response(condition, stage):
    if not condition:
        raise InvalidAlertResponse(stage)


def search_body(start, end, after, size):
    require(all(isinstance(value, datetime) and value.utcoffset() == timedelta(0)
                for value in (start, end)) and timedelta(0) < end - start <= timedelta(hours=24) and
            type(size) is int and 1 <= size <= 51, 'INVALID_INPUT')
    first, last = stamp(start), stamp(end)
    body = {
        'size': size,
        'timeout': '5s',
        '_source': False,
        'track_total_hits': False,
        'fields': [{'field': name, 'format': DATE_FORMAT} if name == '@timestamp' else name
                   for name in FIELDS.values()],
        'query': {'bool': {'filter': [
            {'term': {FIELDS['rule_id']: RULE_ID}},
            {'range': {'@timestamp': {'gte': first, 'lt': last}}},
        ]}},
        'sort': [
            {'@timestamp': {'order': 'desc', 'format': DATE_FORMAT}},
            {'kibana.alert.uuid': {'order': 'desc'}},
        ],
    }
    if after is not None:
        require(type(after) is tuple and len(after) == 2, 'INVALID_CURSOR')
        timestamp, alert_id = after
        require(first <= stamp(utc(timestamp, 'INVALID_CURSOR')) < last and valid_alert_id(alert_id),
                'INVALID_CURSOR')
        body['search_after'] = [timestamp, alert_id]
    return body


def project_hit(hit, start, end):
    require_response(type(hit) is dict and type(hit.get('fields')) is dict, 'hit_fields')
    fields = hit['fields']
    ignored = hit.get('ignored_field_values', {})
    require_response(type(ignored) is dict and not ignored.keys() & FIELDS.values(), 'hit_fields')
    row = {}
    for key, name in FIELDS.items():
        values = fields.get(name)
        require_response(type(values) is list and len(values) == 1, 'hit_fields')
        row[key] = values[0]
    try:
        projected = alert_projection(row, start, end)
    except ProjectionFault as error:
        raise InvalidAlertResponse('hit_projection_' + error.field) from None
    sort = hit.get('sort')
    require_response(type(sort) is list and len(sort) == 2, 'hit_sort')
    try:
        timestamp = stamp(utc(sort[0], 'INVALID_RESPONSE'))
    except Fault:
        raise InvalidAlertResponse('hit_sort') from None
    require_response(timestamp == projected['timestamp'] and sort[1] == projected['alert_id'], 'hit_sort')
    return projected


def parse_hits(raw, start, end, after, size):
    require_response(type(raw) is bytes and 0 < len(raw) <= MAX_RESPONSE, 'response_json')
    try:
        data = strict_json(raw.decode('utf-8'))
    except (ValueError, ValidationError, RecursionError):
        raise InvalidAlertResponse('response_json') from None
    require_response(type(data) is dict and type(data.get('timed_out')) is bool, 'search_envelope')
    require(not data['timed_out'], 'BACKEND_TIMEOUT')
    require_response('terminated_early' not in data or data['terminated_early'] is False, 'search_envelope')
    shards = data.get('_shards')
    require_response(type(shards) is dict and all(type(shards.get(key)) is int
                     for key in ('total', 'successful', 'failed', 'skipped')) and
                     shards['failed'] == 0 and 0 < shards['total'] == shards['successful'] and
                     0 <= shards['skipped'] <= shards['total'], 'search_shards')
    hits = data.get('hits')
    require_response(type(hits) is dict and type(hits.get('hits')) is list and len(hits['hits']) <= size,
                     'search_hits')
    projected = [project_hit(hit, start, end) for hit in hits['hits']]
    keys = [(row['timestamp'], row['alert_id']) for row in projected]
    require_response(all(a > b for a, b in zip(keys, keys[1:])) and
                     (not keys or after is None or keys[0] < after) and
                     len({row['alert_id'] for row in projected}) == len(projected), 'page_order')
    return projected


class ElasticsearchAlertBackend:
    """Compose an alert reader with an optional existing rule backend.

    The injected post(path, body, *, deadline_seconds, max_response_bytes)
    returns (HTTP status, media type, response bytes) without following
    redirects. The production HTTPS transport enforces the total deadline and
    streaming byte cap. This adapter also supports mocked transport.
    """

    def __init__(self, post, *, rule_backend=None, clock=monotonic):
        self._post = post
        self._clock = clock
        self._rule_backend = rule_backend

    def rule(self):
        require(self._rule_backend is not None, 'BACKEND_UNAVAILABLE')
        return self._rule_backend.rule()

    def alerts(self, start, end, after, size):
        body = search_body(start, end, after, size)
        deadline = self._clock() + CLIENT_DEADLINE
        try:
            response = self._post(
                SEARCH_PATH, body, deadline_seconds=CLIENT_DEADLINE, max_response_bytes=MAX_RESPONSE,
            )
        except ssl.SSLError:
            raise Fault('TLS_FAILURE') from None
        except TimeoutError:
            raise Fault('BACKEND_TIMEOUT') from None
        except (OSError, TypeError, ValueError):
            raise Fault('BACKEND_FAILURE') from None
        require(self._clock() < deadline, 'BACKEND_TIMEOUT')
        require_response(type(response) is tuple and len(response) == 3, 'transport_response')
        status, media_type, raw = response
        require_response(type(status) is int, 'transport_response')
        require(status == 200, HTTP_ERRORS.get(status, 'BACKEND_FAILURE'))
        require_response(media_type == 'application/json', 'http_media')
        return parse_hits(raw, start, end, after, size)
