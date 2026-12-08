"""Authorize Keychain, then perform a separately approved one-call MCP alert probe."""

from functools import partial
import json
import logging
import os
from pathlib import Path
import re
import stat
import sys

import anyio
from mcp.client.stdio import StdioServerParameters

# Use the same stdio authorization gate as the earlier rule probe.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from probe_rule import authorize_then_read, read_once  # noqa: E402
from server import ERRORS, Arguments  # noqa: E402
from tools.alert_probe import WINDOW  # noqa: E402
from tools.audit import MAX_BYTES  # noqa: E402
from tools.security import ALERT_TOOL, Fault, alert_projection, require, validate  # noqa: E402

FIELDS = {'alert_id', 'timestamp', 'rule_id', 'workflow_status', 'severity', 'risk_score'}
AUDIT_FIELDS = {'time', 'request_id', 'tool', 'outcome', 'duration_ms', 'result_count', 'space', 'rule_id'}


def checked_result(result):
    if result.is_error:
        code = result.structured_content['error']
        raise Fault(code if code in ERRORS | {'AUDIT_UNAVAILABLE', 'BACKEND_FAILURE'} else 'MCP_PROBE_FAILED')
    data = result.structured_content
    require(type(data) is dict and data.keys() == {'alerts', 'next_cursor', 'capped'}, 'INVALID_RESPONSE')
    alerts = data['alerts']
    cursor = data['next_cursor']
    # The earlier approved direct sample confirmed more than one page.
    require(type(alerts) is list and len(alerts) == WINDOW['limit'] and data['capped'] is False and
            type(cursor) is str and len(cursor) <= 1024 and
            re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', cursor), 'UNEXPECTED_PAGE')
    start, end, _ = validate(ALERT_TOOL, WINDOW)
    require(all(type(row) is dict and row.keys() == FIELDS and row == alert_projection(row, start, end)
                for row in alerts), 'INVALID_RESPONSE')
    keys = [(row['timestamp'], row['alert_id']) for row in alerts]
    require(keys[0] > keys[1] and keys[0][1] != keys[1][1], 'INVALID_RESPONSE')
    return len(alerts)


def verify_audit(path, count):
    fd = os.open(path / 'audit.jsonl', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as data:
        info = os.fstat(data.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
                stat.S_IMODE(info.st_mode) == 0o600, 'AUDIT_MISMATCH')
        raw = data.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, 'AUDIT_MISMATCH')
    events = [json.loads(line) for line in raw.splitlines()]
    require(len(events) == 2 and all(type(event) is dict and event.keys() == AUDIT_FIELDS and
            event['tool'] == ALERT_TOOL and event['space'] == WINDOW['space'] and event['rule_id'] == WINDOW['rule_id']
            for event in events), 'AUDIT_MISMATCH')
    first, last = events
    require(type(first['request_id']) is str and re.fullmatch(r'[0-9a-f]{32}', first['request_id']) and
            first['request_id'] == last['request_id'] and
            (first['outcome'], last['outcome']) == ('START', 'OK') and
            (first['result_count'], last['result_count']) == (0, count), 'AUDIT_MISMATCH')


def main():
    logging.disable(logging.CRITICAL)
    try:
        parser = Arguments(description=__doc__)
        parser.add_argument('--prepare-one-shot', required=True, action='store_true')
        parser.add_argument('--ca-file', required=True)
        parser.add_argument('--audit-directory', required=True, type=Path)
        args = parser.parse_args()
        info = args.audit_directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and
                stat.S_IMODE(info.st_mode) == 0o700 and not any(args.audit_directory.iterdir()), 'AUDIT_MISMATCH')
        launch = StdioServerParameters(
            command=sys.executable,
            args=['-B', str(Path(__file__).with_name('server.py').resolve()), '--backend', 'elasticsearch-alert-probe',
                  '--audit-directory', str(args.audit_directory), '--ca-file', args.ca_file, '--keychain'],
        )
        approved = partial(authorize_then_read, read=partial(read_once, tool=ALERT_TOOL, arguments=WINDOW),
                           endpoint='Elasticsearch', answer='retrieve', operation='one alert search')
        result = anyio.run(approved, launch)
        count = checked_result(result)
        verify_audit(args.audit_directory, count)
        print(json.dumps({'result': 'PASS', 'alert_count': count, 'projection': 'PASS', 'has_more': True,
                          'capped': False, 'audit': 'OK', 'tool': ALERT_TOOL}, sort_keys=True))
        return 0
    except TimeoutError:
        print('BLOCKED: BACKEND_TIMEOUT')
    except Fault as error:
        known = ERRORS | {'AUDIT_UNAVAILABLE', 'BACKEND_FAILURE', 'AUDIT_MISMATCH', 'UNEXPECTED_PAGE'}
        print('BLOCKED: ' + (str(error) if str(error) in known else 'MCP_PROBE_FAILED'))
    except (Exception, KeyboardInterrupt):
        print('BLOCKED: MCP_PROBE_FAILED')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
