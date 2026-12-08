"""Run two separately approved direct searches and report only aggregate evidence."""

import json
import logging
from pathlib import Path
import sys

from server import ERRORS, Arguments
from tools.keychain import read_alert_keychain_password
from tools.security import ALERT_TOOL, RULE_ID, SPACE, Fault, ReadTools, require, validate

ORIGIN = 'https://127.0.0.1:9200'
WINDOW = {'space': SPACE, 'rule_id': RULE_ID, 'start': '2026-11-14T15:55:00Z',
          'end': '2026-11-14T16:02:00Z', 'limit': 2}


RESPONSE_STAGES = {
    'http_media', 'http_framing', 'http_size', 'response_json', 'search_envelope',
    'search_shards', 'search_hits', 'hit_fields', 'hit_projection', 'hit_sort',
    'page_order', 'transport_response', 'hit_projection_timestamp_format',
    'hit_projection_timestamp_window', 'hit_projection_alert_id', 'hit_projection_rule_id',
    'hit_projection_workflow_status', 'hit_projection_severity', 'hit_projection_risk_score',
}
CATEGORIES = {
    'AUTHENTICATION_FAILED': 'authentication',
    'AUTHORIZATION_FAILED': 'authorization',
    'BACKEND_TIMEOUT': 'timeout',
    'TLS_FAILURE': 'tls',
    'BACKEND_FAILURE': 'transport_or_http',
    'NOT_FOUND': 'http_not_found',
    'INVALID_RESPONSE': 'invalid_response',
    'INVALID_INPUT': 'request_validation',
    'INVALID_CURSOR': 'cursor_validation',
    'NO_CONTINUATION': 'pagination',
    'EMPTY_CONTINUATION': 'pagination',
    'DUPLICATE_UUID': 'pagination',
}


class ProbeDiagnostics:
    def __init__(self):
        self.pages = []

    def begin(self, number):
        self.pages.append({'page': number, 'request_attempt': 'not_started', 'http_status': None,
                           'stage': 'request_validation', 'failure_category': 'none'})

    def observe(self, event, status):
        page = self.pages[-1]
        if event == 'request_attempt':
            page.update(request_attempt='started', stage='await_http_status')
        elif event == 'http_status' and type(status) is int and 100 <= status <= 599:
            page.update(http_status=status, stage='http_response')

    def validated(self):
        self.pages[-1]['stage'] = 'page_validated'

    def fail(self, code, stage=None):
        if not self.pages:
            return
        page = self.pages[-1]
        page['failure_category'] = CATEGORIES.get(code, 'unexpected_error')
        if stage in RESPONSE_STAGES:
            page['stage'] = stage
        elif code in {'NO_CONTINUATION', 'EMPTY_CONTINUATION', 'DUPLICATE_UUID'}:
            page['stage'] = 'continuation'
        elif code == 'INVALID_RESPONSE':
            page['stage'] = 'mcp_projection'

    def emit(self):
        for page in self.pages:
            print('DIAGNOSTIC | ' + json.dumps(page, sort_keys=True))


def check_sample(backend, diagnostics=None):
    tools = ReadTools(backend)
    first = read_page(tools, WINDOW, 1, diagnostics)
    require(first['next_cursor'] is not None, 'NO_CONTINUATION')
    continuation = {**WINDOW, 'cursor': first['next_cursor']}
    second = read_page(tools, continuation, 2, diagnostics)
    require(bool(second['alerts']), 'EMPTY_CONTINUATION')
    rows = first['alerts'] + second['alerts']
    require(len({row['alert_id'] for row in rows}) == len(rows), 'DUPLICATE_UUID')
    tied = len({row['timestamp'] for row in rows}) < len(rows)
    return {
        'result': 'PASS' if tied else 'INCONCLUSIVE',
        'pages': [len(first['alerts']), len(second['alerts'])],
        'sample_unique': len(rows),
        'ordering': 'PASS',
        'search_after': 'PASS',
        'timestamp_tie_observed': tied,
        'more_results': second['next_cursor'] is not None,
    }


def read_page(tools, arguments, number, diagnostics):
    if diagnostics is not None:
        diagnostics.begin(number)
    try:
        result = tools.read(ALERT_TOOL, arguments, validate(ALERT_TOOL, arguments))
    except Fault as error:
        if str(error) == 'INVALID_RESPONSE':
            error.page = number
        raise
    if diagnostics is not None:
        diagnostics.validated()
    return result


def main():
    logging.disable(logging.CRITICAL)
    diagnostics = ProbeDiagnostics()
    try:
        parser = Arguments(description=__doc__)
        parser.add_argument('--execute-approved-search', action='store_true', required=True)
        parser.add_argument('--ca-file', type=Path, required=True)
        args = parser.parse_args()
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from tools.elasticsearch import ElasticsearchAlertBackend
        from tools.elasticsearch_https import ElasticsearchHTTPS

        try:
            password = read_alert_keychain_password()
        except (Exception, KeyboardInterrupt):
            raise Fault('CREDENTIAL_UNAVAILABLE') from None
        transport = ElasticsearchHTTPS(ORIGIN, args.ca_file, password, observe=diagnostics.observe)
        del password
        outcome = check_sample(ElasticsearchAlertBackend(transport), diagnostics)
        print(json.dumps(outcome, sort_keys=True))
        return 0 if outcome['result'] == 'PASS' else 1
    except Fault as error:
        known = ERRORS | {'BACKEND_FAILURE', 'INVALID_LAUNCH_ARGUMENTS', 'NO_CONTINUATION',
                          'EMPTY_CONTINUATION', 'DUPLICATE_UUID'}
        print('BLOCKED: ' + (str(error) if str(error) in known else 'ALERT_COMPATIBILITY_FAILED'))
        diagnostics.fail(str(error), getattr(error, 'stage', None))
    except (Exception, KeyboardInterrupt):
        print('BLOCKED: ALERT_COMPATIBILITY_FAILED')
        diagnostics.fail('UNEXPECTED')
    finally:
        diagnostics.emit()
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
