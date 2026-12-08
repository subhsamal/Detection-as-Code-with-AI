"""Fixed scope and one-search gate for the Phase 3B MCP validation."""

from threading import Lock

from tools.elasticsearch import ElasticsearchAlertBackend
from tools.elasticsearch_https import ElasticsearchHTTPS
from tools.keychain import read_alert_keychain_password
from tools.security import ALERT_TOOL, RULE_ID, SPACE, Fault, require, validate

ORIGIN = 'https://127.0.0.1:9200'
WINDOW = {'space': SPACE, 'rule_id': RULE_ID, 'start': '2026-11-14T15:55:00Z',
          'end': '2026-11-14T16:02:00Z', 'limit': 2}


class OneShotAlertBackend:
    def __init__(self, ca_file):
        self._ca_file = ca_file
        self._backend = None
        self._attempted = False
        self._lock = Lock()

    def preauthorize_keychain(self):
        try:
            password = read_alert_keychain_password()
        except (Exception, KeyboardInterrupt):
            raise Fault('CREDENTIAL_UNAVAILABLE') from None
        self._backend = ElasticsearchAlertBackend(ElasticsearchHTTPS(ORIGIN, self._ca_file, password))

    def rule(self):
        raise Fault('BACKEND_UNAVAILABLE')

    def alerts(self, start, end, after, size):
        expected_start, expected_end, limit = validate(ALERT_TOOL, WINDOW)
        require((start, end, after, size) == (expected_start, expected_end, None, limit + 1), 'DENIED_SCOPE')
        with self._lock:
            require(self._backend is not None and not self._attempted, 'BACKEND_UNAVAILABLE')
            self._attempted = True
        return self._backend.alerts(start, end, after, size)
