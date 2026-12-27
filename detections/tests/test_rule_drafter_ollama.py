"""Mock the complete loopback exchange without opening any socket."""

import asyncio
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch

from agents.rule_drafter import __main__ as cli
from agents.rule_drafter import foundation, ollama

FIXTURES = Path(__file__).with_name('fixtures') / 'day6_ollama_evaluation_v1.json'
MARKER = 'SYNTHETIC_UNTRUSTED_MARKER'


def framed(body, *, chunked=False):
    headers = b'HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n'
    if chunked:
        return headers + b'Transfer-Encoding: chunked\r\n\r\n' + (
            f'{len(body):x}\r\n'.encode() + body + b'\r\n0\r\n\r\n'
        )
    return headers + f'Content-Length: {len(body)}\r\n\r\n'.encode() + body


def tags(digest=ollama.MODEL_DIGEST):
    return framed(foundation.canonical(
        {'models': [{'name': ollama.MODEL, 'model': ollama.MODEL, 'digest': digest}]}
    ))


class OllamaProviderTests(unittest.TestCase):
    def setUp(self):
        self.raw = foundation.canonical(foundation.example_request())
        self.proposal = foundation.FakeProvider().propose(self.raw)
        self.wire_proposal = json.loads(self.proposal)
        self.wire_proposal['predicates'] = {
            term['field']: {'op': term['op'], 'value': term['value']}
            for term in self.wire_proposal['predicates']
        }
        self.requests = []
        self.writers = []

    def reply(self, *, content=None, changes=None, outer=None, chunked=False):
        message = {'role': 'assistant', 'content': (json.dumps(self.wire_proposal) if content is None else content)}
        return framed(foundation.canonical({'model': ollama.MODEL, 'done': True, 'done_reason': 'stop',
                                            'message': {**message, **(changes or {})}, **(outer or {})}),
                      chunked=chunked)

    def run_responses(self, responses, deadline=30):
        replies = iter(responses)

        async def open_connection(host, port, *, limit):
            response = next(replies)
            self.assertEqual((host, port, limit), ('127.0.0.1', 11434, ollama.HEADER_CAP))
            reader = asyncio.StreamReader(limit=limit)
            reader.feed_data(response)
            if deadline == 30:
                reader.feed_eof()
            writer = Mock(drain=AsyncMock())
            writer.write.side_effect = self.requests.append
            self.writers.append(writer)
            return reader, writer

        with patch.object(ollama.asyncio, 'open_connection', side_effect=open_connection), \
                patch.object(ollama, 'DEADLINE_SECONDS', deadline):
            return foundation.draft_ollama(self.raw)

    def assert_rejected(self, responses, *, code='PROVIDER_FAILED', count=None, deadline=30):
        self.requests.clear()
        self.writers.clear()
        result = self.run_responses(responses, deadline)
        self.assertEqual(result, {'schema_version': 1, 'status': 'rejected', 'code': code})
        if count is not None:
            self.assertEqual(len(self.requests), count)
        self.assertNotIn(MARKER, repr(result))
        for writer in self.writers:
            writer.close.assert_called_once()

    def test_pinned_loopback_schema_transport_and_existing_contract(self):
        result = self.run_responses([tags(), self.reply(chunked=True), tags()])
        self.assertEqual(result['status'], 'draft_ready')
        self.assertEqual(result['rule_preview'], foundation.draft(self.raw)['rule_preview'])
        provenance = result['provenance']
        self.assertEqual((provenance['provider_id'], provenance['model'], provenance['model_digest']),
                         ('ollama-local-v1', ollama.MODEL, ollama.MODEL_DIGEST))
        methods = [request.split(b'\r\n', 1)[0] for request in self.requests]
        self.assertEqual(methods, [b'GET /api/tags HTTP/1.1', b'POST /api/chat HTTP/1.1', b'GET /api/tags HTTP/1.1'])
        request = json.loads(self.requests[1].split(b'\r\n\r\n', 1)[1])
        self.assertEqual(request['model'], 'qwen3:4b-instruct-2507-q4_K_M')
        self.assertEqual(request['format'], ollama.proposal_schema())
        keyed = request['format']['anyOf'][0]['properties']['predicates']
        self.assertEqual(keyed['type'], 'object')
        self.assertEqual(set(keyed['required']), set(foundation.FIELDS))
        self.assertEqual(set(keyed['properties']), set(foundation.FIELDS))
        self.assertFalse(keyed['additionalProperties'])
        self.assertEqual(provenance['prompt_version'], 2)
        self.assertIn('exactly once', request['messages'][0]['content'])
        self.assertEqual(request['messages'][1], {'role': 'user', 'content': self.raw.decode()})
        self.assertEqual(request['options'], {'num_ctx': 4096, 'num_predict': 768, 'temperature': 0})
        self.assertFalse(request['think'])
        self.assertFalse(request['stream'])
        self.assertNotIn('tools', request)
        self.assertTrue(all(b'Authorization:' not in wire for wire in self.requests))
        for writer in self.writers:
            writer.close.assert_called_once()

    def test_digest_mismatch_prevents_generation_and_postcheck_rejects_drift(self):
        self.assert_rejected([tags('0' * 64)], count=1)
        self.assert_rejected([tags(), self.reply(), tags('0' * 64)], count=3)

    def test_rejects_non_json_oversized_truncated_and_redirects(self):
        headers = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
        for wire in (
            framed(b'{' + MARKER.encode()),
            headers + b'Content-Length: 65537\r\n\r\n',
            headers + b'Content-Length: 100\r\n\r\n{}',
            headers + b'Transfer-Encoding: chunked\r\n\r\n10001\r\n',
            headers + b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}',
            b'HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\nContent-Length: 0\r\n\r\n',
        ):
            with self.subTest(wire=wire[:45]):
                self.assert_rejected([tags(), wire], count=2)

    def test_deadline_interrupts_header_and_body_stalls(self):
        for wire in (
            b'HTTP/1.1 200 OK\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{}',
        ):
            with self.subTest(wire=wire):
                self.assert_rejected([tags(), wire], count=2, deadline=0.02)

    def test_one_deadline_covers_model_checks_and_chat(self):
        async def exchange(route, body=None):
            del body
            if route == '/api/tags':
                return foundation.canonical({'models': [{'name': ollama.MODEL, 'digest': ollama.MODEL_DIGEST}]})
            return foundation.canonical({'model': ollama.MODEL, 'done': True, 'done_reason': 'stop',
                                         'message': {'role': 'assistant', 'content': json.dumps(self.wire_proposal)}})

        with (
            patch.object(ollama, '_exchange', side_effect=exchange) as mocked,
            patch.object(ollama.asyncio, 'timeout', wraps=asyncio.timeout) as timeout,
        ):
            result = foundation.draft_ollama(self.raw)
        self.assertEqual(result['status'], 'draft_ready')
        self.assertEqual([call.args[0] for call in mocked.call_args_list], ['/api/tags', '/api/chat', '/api/tags'])
        timeout.assert_called_once_with(ollama.DEADLINE_SECONDS)

    def test_rejects_wrong_model_tool_calls_thinking_and_length_stop(self):
        for wire in (
            self.reply(outer={'model': 'other:' + MARKER}),
            self.reply(outer={'done_reason': 'length'}),
            self.reply(changes={'tool_calls': [{'function': {'name': MARKER}}]}),
            self.reply(changes={'thinking': MARKER}),
            self.reply(content=MARKER + 'x' * foundation.PLAN_CAP),
        ):
            with self.subTest(wire=wire[:45]):
                self.assert_rejected([tags(), wire], count=2)

    def assert_field_rejected(self, field, code, *, position=0):
        proposal = json.loads(self.proposal)
        proposal['predicates'][position]['field'] = field
        with patch.object(ollama.OllamaProvider, 'propose', return_value=foundation.canonical(proposal)):
            result = foundation.draft_ollama(self.raw)
        self.assertEqual(result, {'schema_version': 1, 'status': 'rejected', 'code': code})

    def test_rejects_non_string_field_without_echoing_value(self):
        self.assert_field_rejected({'synthetic': MARKER}, 'INVALID_FIELD_TYPE')

    def test_rejects_unknown_missing_and_malformed_keyed_fields(self):
        approved = next(iter(self.wire_proposal['predicates']))
        for change, code in (
            ({MARKER: {'op': 'eq', 'value': MARKER}}, 'UNAPPROVED_FIELD_IDENTIFIER'),
            ({}, 'INVALID_PREDICATES'),
            ({approved: {'field': MARKER, 'op': 'eq', 'value': MARKER}}, 'PROVIDER_FAILED'),
        ):
            with self.subTest(code=code):
                proposal = deepcopy(self.wire_proposal)
                del proposal['predicates'][approved]
                proposal['predicates'].update(change)
                self.assert_rejected([tags(), self.reply(content=json.dumps(proposal)), tags()],
                                     code=code, count=3)

    def test_rejects_duplicate_approved_field_identifier(self):
        approved = json.loads(self.proposal)['predicates'][0]['field']
        self.assert_field_rejected(approved, 'DUPLICATE_FIELD_IDENTIFIER', position=1)

    def test_rejects_raw_duplicate_key_before_normalization(self):
        approved = next(iter(self.wire_proposal['predicates']))
        pair = f'{json.dumps(approved)}: {json.dumps(self.wire_proposal["predicates"][approved])}'
        reply = json.dumps(self.wire_proposal).replace(pair, f'{pair}, {pair}', 1)
        self.assertNotEqual(reply, json.dumps(self.wire_proposal))
        self.assert_rejected([tags(), self.reply(content=reply), tags()], count=3)

    def test_proposal_revalidation_rejects_activation(self):
        proposal = {**self.wire_proposal, 'enabled': True}
        self.assert_rejected([tags(), self.reply(content=json.dumps(proposal)), tags()],
                             code='INVALID_PROPOSAL', count=3)

    def test_provider_abstention_does_not_use_fake_provider(self):
        proposal = json.dumps({'schema_version': 1, 'status': 'needs_input', 'reason': 'insufficient_evidence'})
        result = self.run_responses([tags(), self.reply(content=proposal), tags()])
        self.assertEqual(result, {'schema_version': 1, 'status': 'needs_input', 'code': 'PROVIDER_ABSTAINED'})
        self.assertEqual(len(self.requests), 3)

    def test_fake_default_and_versioned_request_fixtures(self):
        dataset = json.loads(FIXTURES.read_text())
        self.assertEqual(dataset['schema_version'], 1)
        self.assertEqual(dataset['base_request'], foundation.example_request())
        with patch.object(ollama.asyncio, 'open_connection') as connect:
            self.assertEqual(foundation.draft(self.raw)['provenance']['provider_id'], 'fake-v1')
            connect.assert_not_called()
        for case in dataset['request_cases']:
            with self.subTest(case=case['id']), \
                    patch.object(ollama.OllamaProvider, 'propose', return_value=self.proposal) as provider:
                raw = foundation.canonical({**dataset['base_request'], **case['overrides']})
                result = foundation.draft_ollama(raw)
                self.assertEqual(result['status'], case['status'])
                self.assertEqual(provider.call_count, int(case['generation_expected']))
                self.assertNotIn(MARKER, repr(result))

    def test_cli_requires_explicit_ollama_selection(self):
        for options, provider_id in [([], 'fake-v1'), (['--provider', 'ollama'], 'ollama-local-v1')]:
            with (
                self.subTest(options=options),
                patch.object(sys, 'argv', ['rule_drafter', *options]),
                patch.object(sys, 'stdin', Mock(buffer=BytesIO(self.raw))),
                patch.object(sys, 'stdout', Mock(buffer=BytesIO())) as output,
                patch.object(ollama.OllamaProvider, 'propose', return_value=self.proposal) as provider,
            ):
                self.assertEqual(cli.main(), 0)
                result = json.loads(output.buffer.getvalue())
                self.assertEqual(result['provenance']['provider_id'], provider_id)
                self.assertEqual(provider.call_count, int(bool(options)))

    def test_versioned_synthetic_event_fixtures_use_real_evaluator(self):
        dataset = json.loads(FIXTURES.read_text())
        plan = foundation.validate_proposal(self.proposal)

        def select(event, dotted):
            keys = dotted.split('.')
            for key in keys[:-1]:
                event = event[key]
            return event, keys[-1]

        for case in dataset['event_cases']:
            with self.subTest(case=case['id']):
                event = deepcopy(dataset['base_event'])
                for dotted, value in case['set'].items():
                    parent, key = select(event, dotted)
                    parent[key] = value
                for dotted in case['remove']:
                    parent, key = select(event, dotted)
                    del parent[key]
                self.assertIs(foundation.evaluate_fixture(plan, event), case['matches'])
