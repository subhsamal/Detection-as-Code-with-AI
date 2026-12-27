"""Run the Rule Drafter over bounded JSON on stdin."""

import argparse
import sys

from .foundation import INPUT_CAP, canonical, draft, draft_ollama, example_request


class DraftArguments(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, '{"code":"INVALID_ARGUMENTS","schema_version":1,"status":"rejected"}\n')


def main():
    parser = DraftArguments(description=__doc__)
    parser.add_argument('--example', action='store_true', help='Print the approved synthetic request.')
    parser.add_argument('--provider', choices=('fake', 'ollama'), default='fake')
    args = parser.parse_args()
    if args.example:
        sys.stdout.buffer.write(canonical(example_request()) + b'\n')
        return 0
    run = draft_ollama if args.provider == 'ollama' else draft
    result = run(sys.stdin.buffer.read(INPUT_CAP + 1))
    sys.stdout.buffer.write(canonical(result) + b'\n')
    return {'draft_ready': 0, 'needs_input': 3, 'rejected': 2}[result['status']]


if __name__ == '__main__':
    raise SystemExit(main())
