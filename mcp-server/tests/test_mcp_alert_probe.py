"""Offline tests for the one-search MCP alert validation path."""

from contextlib import redirect_stderr
from functools import partial
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from mcp.client.stdio import StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent)]
from probe_mcp_alerts import checked_result, verify_audit  # noqa: E402
from probe_rule import authorize_then_read, read_once  # noqa: E402
from tools.alert_probe import WINDOW, OneShotAlertBackend  # noqa: E402
from tools.elasticsearch import FIELDS  # noqa: E402
from tools.security import ALERT_TOOL, Fault, validate  # noqa: E402

PRIVATE = 'synthetic-private-probe-marker'
TIMESTAMP = '2026-11-14T15:56:14.893Z'


def payload():
    hits = []
    for number in (3, 2, 1):
        row = {'alert_id': f'{number:040x}', 'timestamp': TIMESTAMP, 'rule_id': WINDOW['rule_id'],
               'workflow_status': 'open', 'severity': 'medium', 'risk_score': 47}
        hits.append({'sort': [TIMESTAMP, row['alert_id']], '_source': {'private': PRIVATE},
                     'fields': {FIELDS[key]: [value] for key, value in row.items()}})
    return json.dumps({'timed_out': False, '_shards': {'total': 1, 'successful': 1, 'failed': 0, 'skipped': 0},
                       'hits': {'hits': hits}}).encode()


class AlertProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_mcp_stdio_one_alert_call_with_mocked_keychain_and_https(self):
        # The child uses the production CLI and a mock that refuses a second POST.
        child = (
            "import sys; from unittest.mock import patch, Mock; "
            "from tools import alert_probe; import server; "
            "post = Mock(side_effect=[(200, 'application/json', " + repr(payload()) + ")]); "
            "patch.object(alert_probe, 'read_alert_keychain_password', return_value='fixture-only').start(); "
            "patch.object(alert_probe, 'ElasticsearchHTTPS', return_value=post).start(); "
            "raise SystemExit(server.main())"
        )
        with tempfile.TemporaryDirectory() as audit:
            launch = StdioServerParameters(
                command=sys.executable, cwd=str(ROOT),
                env={'PYTHONPATH': str(ROOT) + ':' + str(ROOT.parent)},
                args=['-B', '-c', child, '--backend', 'elasticsearch-alert-probe', '--keychain',
                      '--audit-directory', audit, '--ca-file', 'mock-ca'],
            )
            with patch.object(sys.stdin, 'isatty', return_value=True), \
                    patch('builtins.input', return_value='retrieve'), redirect_stderr(StringIO()) as stderr:
                result = await authorize_then_read(
                    launch, read=partial(read_once, tool=ALERT_TOOL, arguments=WINDOW),
                    endpoint='Elasticsearch', answer='retrieve', operation='one alert search',
                )
            count = checked_result(result)
            self.assertEqual(count, 2)
            verify_audit(Path(audit), count)
            audit_text = (Path(audit)/'audit.jsonl').read_text()
            for secret in (PRIVATE, result.structured_content['next_cursor'], f'{3:040x}', 'fixture-only'):
                self.assertNotIn(secret, f'{stderr.getvalue()} {audit_text}')
            self.assertNotIn(PRIVATE, repr(result))

    def test_backend_refuses_rule_reads_scope_changes_and_second_search(self):
        post = Mock(return_value=(200, 'application/json', payload()))
        backend = OneShotAlertBackend('mock-ca')
        start, end, limit = validate(ALERT_TOOL, WINDOW)
        with patch('tools.alert_probe.read_alert_keychain_password', return_value='fixture-only'), \
                patch('tools.alert_probe.ElasticsearchHTTPS', return_value=post):
            backend.preauthorize_keychain()
        with self.assertRaisesRegex(Fault, '^BACKEND_UNAVAILABLE$'):
            backend.rule()
        with self.assertRaisesRegex(Fault, '^DENIED_SCOPE$'):
            backend.alerts(start, end, (TIMESTAMP, 'a' * 40), limit + 1)
        with self.assertRaisesRegex(Fault, '^DENIED_SCOPE$'):
            backend.alerts(start, end, None, limit)
        post.assert_not_called()
        backend.alerts(start, end, None, limit + 1)
        with self.assertRaisesRegex(Fault, '^BACKEND_UNAVAILABLE$'):
            backend.alerts(start, end, None, limit + 1)
        post.assert_called_once()

    def test_rejects_unexpected_projection_and_audit(self):
        result = Mock(is_error=False, structured_content={
            'alerts': [{'unexpected': PRIVATE}, {'unexpected': PRIVATE}], 'next_cursor': 'a.b', 'capped': False,
        })
        with self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
            checked_result(result)
        with tempfile.TemporaryDirectory() as audit:
            audit_path = Path(audit)/'audit.jsonl'
            audit_path.write_text('{}\n{}\n')
            audit_path.chmod(0o600)
            with self.assertRaisesRegex(Fault, '^AUDIT_MISMATCH$'):
                verify_audit(Path(audit), 2)
