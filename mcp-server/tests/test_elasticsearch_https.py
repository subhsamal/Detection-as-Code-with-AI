"""Exercise the production transport without opening a network connection."""

import base64
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import patch

import anyio
import httpx2

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parent)]
from tools.elasticsearch import CLIENT_DEADLINE, MAX_RESPONSE, SEARCH_PATH, ElasticsearchAlertBackend  # noqa: E402
from tools.elasticsearch import search_body  # noqa: E402
from tools.elasticsearch_https import ElasticsearchHTTPS  # noqa: E402
from tools.security import Fault, utc  # noqa: E402

ORIGIN = 'https://127.0.0.1:9200'
START = utc('2026-01-01T00:00:00Z', 'INVALID_INPUT')
END = utc('2026-01-02T00:00:00Z', 'INVALID_INPUT')
PRIVATE = 'synthetic-private-marker'


class Stream(httpx2.AsyncByteStream):
    def __init__(self, *chunks):
        self.chunks = chunks
        self.reads = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            self.reads += 1
            if isinstance(chunk, Exception):
                raise chunk
            if chunk is None:
                await anyio.sleep_forever()
            yield chunk

    async def aclose(self):
        self.closed = True


class ElasticsearchHTTPSTests(unittest.TestCase):
    def setUp(self):
        self.ca = self.enterContext(patch.object(ssl.SSLContext, 'load_verify_locations'))
        self.transport = ElasticsearchHTTPS(ORIGIN, 'mock-ca.pem', PRIVATE)
        self.body = search_body(START, END, None, 2)
        self.requests = []

    def mock_http(self, *, status=200, stream=None, headers=None, error=None):
        def handler(request):
            self.requests.append(request)
            if error is not None:
                raise error
            return httpx2.Response(status, headers=headers or {'content-type': 'application/json',
                                                               'content-length': '2'}, stream=stream)

        return patch('tools.elasticsearch_https.httpx2.AsyncHTTPTransport',
                     return_value=httpx2.MockTransport(handler))

    def call(self, path=SEARCH_PATH, body=None):
        return self.transport(path, self.body if body is None else body,
                              deadline_seconds=CLIENT_DEADLINE, max_response_bytes=MAX_RESPONSE)

    def test_exact_request_tls_and_no_proxy_retry_or_redirect(self):
        stream = Stream(b'{', b'}')
        with self.mock_http(stream=stream) as factory:
            self.assertEqual(self.call(), (200, 'application/json', b'{}'))
        self.ca.assert_called_once_with(cafile='mock-ca.pem')
        context = factory.call_args.kwargs['verify']
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        factory.assert_called_once_with(verify=context, retries=0, trust_env=False)
        self.assertEqual(len(self.requests), 1)
        request = self.requests[0]
        self.assertEqual((request.method, str(request.url)), ('POST', ORIGIN + SEARCH_PATH))
        self.assertEqual(request.headers['accept-encoding'], 'identity')
        self.assertEqual(request.headers['authorization'], 'Basic ' + base64.b64encode(f'p1_day5_alert_reader:{PRIVATE}'.encode()).decode('ascii'))
        self.assertNotIn(PRIVATE.encode(), request.content)
        self.assertTrue(stream.closed)

    def test_auth_failure_or_redirect_does_not_read_body_or_follow(self):
        for status, error in ((401, 'AUTHENTICATION_FAILED'), (403, 'AUTHORIZATION_FAILED'),
                              (302, 'BACKEND_FAILURE')):
            with self.subTest(status=status):
                self.requests.clear()
                stream = Stream(PRIVATE.encode())
                with self.mock_http(status=status, stream=stream, headers={'location': 'https://example.invalid'}):
                    with self.assertRaisesRegex(Fault, f'^{error}$'):
                        ElasticsearchAlertBackend(self.transport).alerts(START, END, None, 2)
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(stream.reads, 0)

    def test_tls_failure_and_socket_timeout_are_sanitized(self):
        tls = httpx2.ConnectError(PRIVATE)
        tls.__cause__ = ssl.SSLCertVerificationError(PRIVATE)
        for error, code in ((tls, 'TLS_FAILURE'), (httpx2.ReadTimeout(PRIVATE), 'BACKEND_TIMEOUT')):
            with self.subTest(code=code), self.mock_http(error=error):
                with self.assertRaisesRegex(Fault, f'^{code}$'):
                    self.call()
        self.assertEqual(len(self.requests), 2)

    def test_total_deadline_interrupts_a_stalled_stream(self):
        stream = Stream(b'{', None, b'}')
        fail_after = anyio.fail_after
        with self.mock_http(stream=stream), patch('tools.elasticsearch_https.anyio.fail_after',
                                                  side_effect=lambda _: fail_after(0.05)) as timer:
            with self.assertRaisesRegex(Fault, '^BACKEND_TIMEOUT$'):
                self.call()
        timer.assert_called_once_with(CLIENT_DEADLINE)
        self.assertEqual(stream.reads, 2)
        self.assertTrue(stream.closed)
        self.assertEqual(len(self.requests), 1)

    def test_total_deadline_also_covers_waiting_for_headers(self):
        async def handler(request):
            self.requests.append(request)
            await anyio.sleep_forever()

        fail_after = anyio.fail_after
        with patch('tools.elasticsearch_https.httpx2.AsyncHTTPTransport',
                   return_value=httpx2.MockTransport(handler)), \
                patch('tools.elasticsearch_https.anyio.fail_after', side_effect=lambda _: fail_after(0.05)):
            with self.assertRaisesRegex(Fault, '^BACKEND_TIMEOUT$'):
                self.call()
        self.assertEqual(len(self.requests), 1)

    def test_oversized_and_truncated_responses_fail_closed(self):
        for length, chunks, framing, reads in (
            (str(MAX_RESPONSE + 1), (b'{}',), {}, 0),
            (None, (b'x' * MAX_RESPONSE, b'x', b'ignored'), {'transfer-encoding': 'chunked'}, 2),
            ('3', (b'{}',), {}, 1),
            (None, (b'{', httpx2.RemoteProtocolError(PRIVATE)), {'transfer-encoding': 'chunked'}, 2),
            ('2', (b'{}',), {'transfer-encoding': 'chunked'}, 0),
            ('2', (b'{}',), {'content-encoding': 'gzip'}, 0),
        ):
            with self.subTest(length=length, framing=framing):
                headers = {'content-type': 'application/json', **framing}
                if length is not None:
                    headers['content-length'] = length
                stream = Stream(*chunks)
                with self.mock_http(stream=stream, headers=headers):
                    with self.assertRaisesRegex(Fault, '^INVALID_RESPONSE$'):
                        self.call()
                self.assertEqual(stream.reads, reads)
                self.assertTrue(stream.closed)

    def test_unapproved_request_or_origin_stops_before_transport(self):
        with self.mock_http() as factory:
            for path, body in (('/_search', self.body), (SEARCH_PATH, {**self.body, '_source': True}),
                               (SEARCH_PATH, {**self.body, 'query': {'match_all': {}}})):
                with self.subTest(path=path), self.assertRaisesRegex(Fault, '^INVALID_INPUT$'):
                    self.call(path, body)
            factory.assert_not_called()
        for origin in ('http://127.0.0.1:9200', 'https://example.invalid:9200', ORIGIN + '/_search'):
            with self.subTest(origin=origin), self.assertRaisesRegex(Fault, '^INVALID_LAUNCH_ARGUMENTS$'):
                ElasticsearchHTTPS(origin, 'mock-ca.pem', PRIVATE)
