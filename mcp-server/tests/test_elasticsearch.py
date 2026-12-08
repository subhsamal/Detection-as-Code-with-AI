"""Phase 3B tests use fake POST transport and synthetic alert documents."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import Mock, patch

import httpx2
from mcp import Client

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent)]
from probe_alert_compatibility import check_sample, main  # noqa: E402
from server import build_server  # noqa: E402
from tools.alert_compatibility import verify_alert_readiness  # noqa: E402
from tools.elasticsearch import ElasticsearchAlertBackend, FIELDS, MAX_RESPONSE, SEARCH_PATH  # noqa: E402
from tools.security import ALERT_TOOL, OUTPUT_SCHEMAS, RULE_TOOL, FakeBackend, Fault, ReadTools, stamp, validate  # noqa: E402

SCOPE = {'space': 'default', 'rule_id': 'P1-PS-001'}
ARGS = {**SCOPE, 'start': '2026-01-01T00:00:00Z', 'end': '2026-01-02T00:00:00Z', 'limit': 2}
TIMESTAMP = '2026-01-01T12:00:00.123Z'
PRIVATE = 'synthetic-private-marker'


def hit(n, timestamp=TIMESTAMP, *, id_width=64):
    values = {
        'alert_id': f'{n:0{id_width}x}', 'timestamp': timestamp, 'rule_id': SCOPE['rule_id'],
        'workflow_status': 'open', 'severity': 'medium', 'risk_score': 47,
    }
    return {
        'fields': {**{FIELDS[key]: [value] for key, value in values.items()}, 'process.command_line': [PRIVATE]},
        'sort': [timestamp, values['alert_id']], '_source': {'private': PRIVATE}, '_index': PRIVATE,
    }


def envelope(*rows):
    return {'timed_out': False, '_shards': {'total': 2, 'successful': 2, 'failed': 0, 'skipped': 1},
            'hits': {'hits': list(rows)}}


def response(data):
    return 200, 'application/json', json.dumps(data).encode()


class ElasticsearchTests(unittest.TestCase):
    def setUp(self):
        self.post = Mock(return_value=response(envelope(hit(2), hit(1), hit(0))))
        self.backend = ElasticsearchAlertBackend(self.post, rule_backend=FakeBackend())
        self.tools = ReadTools(self.backend)

    def read(self, args=ARGS):
        return self.tools.read(ALERT_TOOL, args, validate(ALERT_TOOL, args))

    def test_exact_search_and_allowlisted_fields(self):
        result = self.read()
        start, end, _ = validate(ALERT_TOOL, ARGS)
        self.post.assert_called_once_with(
            '/.alerts-security.alerts-default/_search?allow_partial_search_results=false',
            {
                'size': 3, 'timeout': '5s', '_source': False, 'track_total_hits': False,
                'fields': ['kibana.alert.uuid', {'field': '@timestamp', 'format': 'strict_date_optional_time'},
                           'kibana.alert.rule.rule_id', 'kibana.alert.workflow_status',
                           'kibana.alert.severity', 'kibana.alert.risk_score'],
                'query': {'bool': {'filter': [{'term': {'kibana.alert.rule.rule_id': 'P1-PS-001'}},
                                              {'range': {'@timestamp': {'gte': stamp(start), 'lt': stamp(end)}}}]}},
                'sort': [{'@timestamp': {'order': 'desc', 'format': 'strict_date_optional_time'}},
                         {'kibana.alert.uuid': {'order': 'desc'}}],
            },
            deadline_seconds=10, max_response_bytes=256 * 1024,
        )
        self.assertEqual(len(result['alerts']), 2)
        self.assertNotIn(PRIVATE, repr(result))
        self.assertEqual(set(result['alerts'][0]), set(FIELDS))
        self.assertEqual(result['alerts'][0]['timestamp'], '2026-01-01T12:00:00.123000Z')

    def test_signed_pagination_preserves_filter_and_sort(self):
        token = self.read()['next_cursor']
        body = self.post.call_args.args[1]
        self.post.return_value = response(envelope(hit(0)))
        page = self.read({**ARGS, 'cursor': token})
        path, next_body = self.post.call_args.args
        self.assertEqual(path, SEARCH_PATH)
        self.assertEqual(next_body, {**body, 'search_after': ['2026-01-01T12:00:00.123000Z', f'{1:064x}']})
        self.assertEqual(len(page['alerts']), 1)
        self.assertIsNone(page['next_cursor'])

        self.post.reset_mock()
        for args in ({**ARGS, 'limit': 1, 'cursor': token}, {**ARGS, 'cursor': token + 'x'}):
            with self.subTest(args=args), self.assertRaisesRegex(Fault, '^INVALID_CURSOR$'):
                self.read(args)
        self.post.assert_not_called()

    def test_auth_missing_alias_redirect_and_transport_errors_are_sanitized(self):
        for failure, code in ((401, 'AUTHENTICATION_FAILED'), (403, 'AUTHORIZATION_FAILED'),
                              (404, 'NOT_FOUND'), (302, 'BACKEND_FAILURE'), (429, 'BACKEND_FAILURE'),
                              (TimeoutError(PRIVATE), 'BACKEND_TIMEOUT'), (ssl.SSLError(PRIVATE), 'TLS_FAILURE')):
            with self.subTest(code=code), self.assertRaisesRegex(Fault, f'^{code}$'):
                if isinstance(failure, Exception):
                    self.post.side_effect = failure
                else:
                    self.post.side_effect = None
                    self.post.return_value = (failure, 'text/plain', PRIVATE.encode())
                self.read()

    def test_rejects_incomplete_searches(self):
        for changes, code in (
            ({'timed_out': True}, 'BACKEND_TIMEOUT'),
            ({'terminated_early': True}, 'INVALID_RESPONSE'),
            ({'_shards': {'total': 2, 'successful': 1, 'failed': 1, 'skipped': 0}}, 'INVALID_RESPONSE'),
            ({'_shards': {'total': 2, 'successful': 1, 'failed': 0, 'skipped': 0}}, 'INVALID_RESPONSE'),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(Fault, f'^{code}$'):
                self.post.return_value = response({**envelope(), **changes})
                self.read()

    def test_rejects_malformed_media_type_json_and_size(self):
        for media, body in (('text/html', b'{}'), ('application/json', b'\xff'),
                            ('application/json', b'{"hits": {}, "hits": {}}'),
                            ('application/json', b'{"score":1e999}'),
                            ('application/json', b'x' * (MAX_RESPONSE + 1))):
            with self.subTest(media=media, length=len(body)), self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
                self.post.return_value = (200, media, body)
                self.read()

    def test_rejects_invalid_transport_envelopes(self):
        for value in (None, (200,), (True, 'application/json', b'{}')):
            with self.subTest(value=value), self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
                self.post.return_value = value
                self.read()

    def test_rejects_missing_multivalued_and_invalid_fields(self):
        for field, value in (('kibana.alert.uuid', []), ('kibana.alert.severity', ['high', 'low']),
                             ('kibana.alert.rule.rule_id', ['P1-OTHER']), ('kibana.alert.risk_score', [True]),
                             ('@timestamp', ['2026-01-02T00:00:00Z'])):
            with self.subTest(field=field), self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
                row = hit(1)
                row['fields'][field] = value
                self.post.return_value = response(envelope(row))
                self.read()

    def test_rejects_mismatched_duplicate_reordered_and_overlong_pages(self):
        ignored = hit(3)
        ignored['ignored_field_values'] = {'kibana.alert.uuid': [PRIVATE]}
        invalid_sort = hit(3)
        invalid_sort['sort'][1] = f'{2:064x}'
        for rows in ((ignored,), (invalid_sort,), (hit(1), hit(1)), (hit(1), hit(2)),
                     (hit(4), hit(3), hit(2), hit(1))):
            with self.subTest(rows=len(rows)), self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
                self.post.return_value = response(envelope(*rows))
                self.read()

    def test_rejects_repeated_page_and_keeps_valid_empty_distinct(self):
        token = self.read()['next_cursor']
        with self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
            self.read({**ARGS, 'cursor': token})
        self.post.return_value = response(envelope())
        self.assertEqual(self.read(), {'alerts': [], 'next_cursor': None, 'capped': False})

    def test_denies_unsafe_requests_before_transport(self):
        for args in ({**ARGS, 'space': 'other'}, {**ARGS, 'rule_id': '*'}, {**ARGS, 'query': {}},
                     {**ARGS, 'index': '*'}, {**ARGS, 'limit': 51}, {**ARGS, 'limit': True},
                     {**ARGS, 'end': '2026-01-03T00:00:00Z'}):
            with self.subTest(args=args), self.assertRaises(Fault):
                self.read(args)
        start, end, _ = validate(ALERT_TOOL, ARGS)
        with self.assertRaisesRegex(Fault, '^INVALID_CURSOR$'):
            self.backend.alerts(start, end, (TIMESTAMP, 'x' * 64), 3)
        self.post.assert_not_called()

    def test_client_deadline_rejects_late_response(self):
        backend = ElasticsearchAlertBackend(self.post, clock=Mock(side_effect=[0, 10.01]))
        start, end, _ = validate(ALERT_TOOL, ARGS)
        with self.assertRaisesRegex(Fault, '^BACKEND_TIMEOUT$'):
            backend.alerts(start, end, None, 3)
        self.post.assert_called_once()

    def test_traversal_cap_with_real_projection(self):
        def post(_path, body, **_kwargs):
            bound = int(body['search_after'][1], 16) if 'search_after' in body else 205
            return response(envelope(*(hit(n) for n in range(bound - 1, max(-1, bound-body['size']-1), -1))))

        tools = ReadTools(ElasticsearchAlertBackend(post))
        args = {**ARGS, 'limit': 50}
        for page in range(4):
            result = tools.read(ALERT_TOOL, args, validate(ALERT_TOOL, args))
            self.assertEqual(len(result['alerts']), 50)
            self.assertEqual(result['capped'], page == 3)
            if page < 3:
                args['cursor'] = result['next_cursor']
        self.assertIsNone(result['next_cursor'])


class MCPAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_denies_unsafe_scope_or_unavailable_audit_before_search(self):
        post = Mock()
        backend = ElasticsearchAlertBackend(post)
        audit = Mock()
        async with Client(build_server(backend, audit)) as client:
            denied = await client.call_tool(ALERT_TOOL, {**ARGS, 'space': 'other', 'index': PRIVATE})
            self.assertEqual(denied.structured_content['error'], 'INVALID_INPUT')
            self.assertNotIn(PRIVATE, repr(denied))
            audit.side_effect = OSError(PRIVATE)
            blocked = await client.call_tool(ALERT_TOOL, ARGS)
            self.assertEqual(blocked.structured_content['error'], 'AUDIT_UNAVAILABLE')
            self.assertNotIn(PRIVATE, repr(blocked))
        post.assert_not_called()
        self.assertNotIn(PRIVATE, repr(audit.call_args_list))

    async def test_mcp_projection_audit_and_error_contracts(self):
        post = Mock(return_value=response(envelope(hit(1))))
        events = []
        backend = ElasticsearchAlertBackend(post, rule_backend=FakeBackend())
        async with Client(build_server(backend, events.append)) as client:
            rule = await client.call_tool(RULE_TOOL, SCOPE)
            self.assertFalse(rule.is_error)
            result = await client.call_tool(ALERT_TOOL, ARGS)
            self.assertFalse(result.is_error)
            self.assertNotIn(PRIVATE, repr(result))
            post.return_value = (403, 'application/json', PRIVATE.encode())
            denied = await client.call_tool(ALERT_TOOL, ARGS)
            self.assertTrue(denied.is_error)
            self.assertIn('AUTHORIZATION_FAILED', repr(denied))
            self.assertNotIn(PRIVATE, repr(denied))
        self.assertEqual([event['outcome'] for event in events],
                         ['START', 'OK', 'START', 'OK', 'START', 'AUTHORIZATION_FAILED'])
        self.assertNotIn(PRIVATE, repr(events))
        self.assertNotIn(f'{1:064x}', repr(events))


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.version = '8.13.0'
        self.targets = ['.internal.alerts-security.alerts-default-000001',
                        '.internal.alerts-security.alerts-default-000002']
        self.fields = {'@timestamp': {'type': 'date'}, 'kibana.alert.uuid': {'type': 'keyword'}}
        self.mappings = {name: dict(self.fields) for name in self.targets}
        self.privileges = {'cluster': [], 'global': [], 'applications': [], 'run_as': [],
                           'indices': [{'names': ['.alerts-security.alerts-default'], 'privileges': ['read'],
                                        'allow_restricted_indices': False}]}

    def check(self):
        verify_alert_readiness(self.version, self.targets, self.mappings, self.privileges)

    def test_exact_alias_and_date_keyword_doc_values_pass_offline(self):
        self.check()

    def test_rejects_broadened_effective_privileges(self):
        exact = self.privileges['indices'][0]
        for altered in [
            {'indices': [{**exact, 'names': ['.alerts-security.alerts-*']}]},
            {'indices': [{**exact, 'names': [*exact['names'], self.targets[0]]}]},
            {'indices': [{**exact, 'allow_restricted_indices': True}]},
            {'indices': [{**exact, 'privileges': ['read', 'view_index_metadata']}]},
            {'cluster': ['manage_security']}, {'run_as': ['*']},
            {'remote_indices': [{'names': ['*']}]},
        ]:
            with self.subTest(altered=altered), self.assertRaisesRegex(Fault, '^ALERT_PRIVILEGES_UNVERIFIED$'):
                verify_alert_readiness(self.version, self.targets, self.mappings, {**self.privileges, **altered})

    def test_requires_consistent_sort_mappings_for_every_backing_index(self):
        for fields in [
            {'@timestamp': {'type': 'date'}},
            {**self.fields, '@timestamp': {'type': 'date_nanos'}},
            {**self.fields, 'kibana.alert.uuid': {'type': 'text'}},
            {**self.fields, 'kibana.alert.uuid': {'type': 'keyword', 'doc_values': False}},
        ]:
            with self.subTest(fields=fields), self.assertRaisesRegex(Fault, '^ALERT_SORT_MAPPING_UNVERIFIED$'):
                verify_alert_readiness(self.version, self.targets, {**self.mappings, self.targets[1]: fields},
                                       self.privileges)
        with self.assertRaisesRegex(Fault, '^ALERT_SORT_MAPPING_UNVERIFIED$'):
            verify_alert_readiness(self.version, self.targets, {self.targets[0]: self.fields}, self.privileges)
        with self.assertRaisesRegex(Fault, '^ES_VERSION_UNSUPPORTED$'):
            verify_alert_readiness('8.14.0', self.targets, self.mappings, self.privileges)
        with self.assertRaisesRegex(Fault, '^ALERT_ALIAS_UNVERIFIED$'):
            verify_alert_readiness(self.version, ['.internal.alerts-security.alerts-other-000001'],
                                   self.mappings, self.privileges)

class CompatibilityProbeTests(unittest.TestCase):
    def test_kibana_813_esql_digest_through_mcp_schema_and_cursor(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        def fixture(n):
            return hit(n, timestamp, id_width=40)

        first = response(envelope(*(fixture(n) for n in (5, 4, 3))))
        second = response(envelope(*(fixture(n) for n in (3, 2, 1))))
        post = Mock(side_effect=[first, second])
        outcome = check_sample(ElasticsearchAlertBackend(post))
        self.assertEqual(outcome['result'], 'PASS')
        self.assertEqual(outcome['sample_unique'], 4)
        self.assertEqual(post.call_args.args[1]['search_after'][1], f'{4:040x}')

        schema = OUTPUT_SCHEMAS[ALERT_TOOL]['properties']['alerts']['items']['properties']['alert_id']
        self.assertRegex(f'{4:040x}', schema['pattern'])
        for invalid in ('a' * 39, 'a' * 41, 'A' * 40, 'z' * 40):
            self.assertNotRegex(invalid, schema['pattern'])
            bounds = validate(ALERT_TOOL, ARGS)
            with self.assertRaisesRegex(Fault, '^INVALID_CURSOR$'):
                ElasticsearchAlertBackend(post).alerts(*bounds[:2], (TIMESTAMP, invalid), 2)
        self.assertEqual(post.call_count, 2)

    def test_two_searches_use_production_body_and_return_counts_only(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        first = response(envelope(*(hit(n, timestamp) for n in (5, 4, 3))))
        second = response(envelope(*(hit(n, timestamp) for n in (3, 2, 1))))
        post = Mock(side_effect=[first, second])
        outcome = check_sample(ElasticsearchAlertBackend(post))
        self.assertEqual(outcome, {'result': 'PASS', 'pages': [2, 2], 'sample_unique': 4,
                                  'ordering': 'PASS', 'search_after': 'PASS',
                                  'timestamp_tie_observed': True, 'more_results': True})
        self.assertNotIn(PRIVATE, repr(outcome))
        self.assertEqual(post.call_count, 2)
        a, b = [call.args[1] for call in post.call_args_list]
        self.assertEqual(b, {**a, 'search_after': ['2026-11-14T15:56:14.893000Z', f'{4:064x}']})
        self.assertIs(a['track_total_hits'], False)

    def test_no_continuation_stops_and_cross_page_duplicate_blocks(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        post = Mock(return_value=response(envelope(hit(5, timestamp))))
        backend = ElasticsearchAlertBackend(post)
        with self.assertRaisesRegex(Fault, '^NO_CONTINUATION$'):
            check_sample(backend)
        post.assert_called_once()

        post.reset_mock()
        post.side_effect = [response(envelope(*(hit(n, timestamp) for n in (5, 4, 3)))),
                            response(envelope(hit(5, '2026-11-14T15:56:13.893Z')))]
        with self.assertRaisesRegex(Fault, '^DUPLICATE_UUID$'):
            check_sample(backend)
        self.assertEqual(post.call_count, 2)

    def test_invalid_second_page_exposes_only_fixed_diagnostic_labels(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        bad_hit = hit(2, timestamp)
        bad_hit['sort'] = [PRIVATE, f'{2:064x}']
        post = Mock(side_effect=[
            response(envelope(*(hit(n, timestamp) for n in (5, 4, 3)))),
            response(envelope(bad_hit)),
        ])
        with self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$') as stopped:
            check_sample(ElasticsearchAlertBackend(post))
        self.assertEqual((stopped.exception.page, stopped.exception.stage), (2, 'hit_sort'))
        self.assertNotIn(PRIVATE, repr(stopped.exception))
        self.assertEqual(post.call_count, 2)

    def run_diagnostic_probe(self, replies):
        seen = []
        replies = iter(replies)

        async def respond(request):
            seen.append(request)
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            status, _, content = reply
            return httpx2.Response(status, headers={'content-type': 'application/json',
                                                     'content-length': str(len(content))},
                                   stream=httpx2.ByteStream(content))

        stdout = StringIO()
        argv = ['probe_alert_compatibility.py', '--execute-approved-search', '--ca-file', 'fake-ca.pem']
        with patch.object(sys, 'argv', argv), patch.object(ssl.SSLContext, 'load_verify_locations'), \
                patch('probe_alert_compatibility.read_alert_keychain_password', return_value=PRIVATE), \
                patch('probe_alert_compatibility.logging.disable'), redirect_stdout(stdout), \
                patch('tools.elasticsearch_https.httpx2.AsyncHTTPTransport',
                      return_value=httpx2.MockTransport(respond)):
            status = main()
        output = stdout.getvalue()
        self.assertNotIn(PRIVATE, output)
        self.assertNotIn('authorization:', output.lower())
        self.assertNotIn(f'{5:064x}', output)
        reports = [json.loads(line.removeprefix('DIAGNOSTIC | ')) for line in output.splitlines()
                   if line.startswith('DIAGNOSTIC | ')]
        self.assertEqual(len(seen), len(reports))
        return status, reports

    def test_diagnostics_cover_transport_errors_before_status(self):
        failure = httpx2.ConnectError(PRIVATE)
        failure.__cause__ = ssl.SSLCertVerificationError(PRIVATE)
        for error, stage, category in [
            (failure, 'await_http_status', 'tls'),
            (httpx2.ReadTimeout(PRIVATE), 'await_http_status', 'timeout'),
            (httpx2.RemoteProtocolError(PRIVATE), 'http_framing', 'invalid_response'),
        ]:
            with self.subTest(stage=stage, category=category):
                status, reports = self.run_diagnostic_probe([error])
                self.assertEqual(status, 1)
                self.assertEqual(reports, [{'page': 1, 'request_attempt': 'started', 'http_status': None,
                                            'stage': stage, 'failure_category': category}])

    def test_diagnostics_preserve_http_status_and_page_validation_stage(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        first = response(envelope(*(hit(n, timestamp) for n in (5, 4, 3))))
        bad_hit = hit(3, timestamp)
        bad_hit['sort'] = [PRIVATE, f'{3:064x}']
        status, reports = self.run_diagnostic_probe([first, response(envelope(bad_hit))])
        self.assertEqual(status, 1)
        self.assertEqual(reports, [
            {'page': 1, 'request_attempt': 'started', 'http_status': 200,
             'stage': 'page_validated', 'failure_category': 'none'},
            {'page': 2, 'request_attempt': 'started', 'http_status': 200,
             'stage': 'hit_sort', 'failure_category': 'invalid_response'},
        ])

    def test_diagnostics_report_authorization_denial_without_response_content(self):
        status, reports = self.run_diagnostic_probe([(403, 'application/json', PRIVATE.encode())])
        self.assertEqual(status, 1)
        self.assertEqual(reports, [{'page': 1, 'request_attempt': 'started', 'http_status': 403,
                                    'stage': 'http_response', 'failure_category': 'authorization'}])

    def test_projection_diagnostics_identify_check_without_values(self):
        timestamp = '2026-11-14T15:56:14.893Z'
        for field, value, stage in [
            ('timestamp', PRIVATE, 'timestamp_format'),
            ('timestamp', '2026-11-14T15:54:59Z', 'timestamp_window'),
            ('alert_id', PRIVATE, 'alert_id'),
            ('rule_id', PRIVATE, 'rule_id'),
            ('workflow_status', PRIVATE, 'workflow_status'),
            ('severity', PRIVATE, 'severity'),
            ('risk_score', PRIVATE, 'risk_score'),
        ]:
            with self.subTest(stage=stage):
                row = hit(5, timestamp)
                row['fields'][FIELDS[field]] = [value]
                status, reports = self.run_diagnostic_probe([response(envelope(row))])
                self.assertEqual(status, 1)
                self.assertEqual(reports, [{
                    'page': 1, 'request_attempt': 'started', 'http_status': 200,
                    'stage': 'hit_projection_' + stage, 'failure_category': 'invalid_response',
                }])
