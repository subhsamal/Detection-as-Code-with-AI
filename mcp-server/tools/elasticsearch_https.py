"""Verified HTTPS transport for the fixed Day 5 Elasticsearch search."""

import re
import ssl

import anyio
import httpx2

from tools.elasticsearch import (
    CLIENT_DEADLINE, MAX_RESPONSE, SEARCH_PATH, InvalidAlertResponse, require_response, search_body,
)
from tools.keychain import ALERT_READER
from tools.security import Fault, compact, require, utc


def checked_body(body):
    """Rebuild the allowlisted query before a request can reach the wire."""
    try:
        bounds = body['query']['bool']['filter'][1]['range']['@timestamp']
        start = utc(bounds['gte'], 'INVALID_INPUT')
        end = utc(bounds['lt'], 'INVALID_INPUT')
        after = tuple(body['search_after']) if 'search_after' in body else None
        payload = compact(body)
        require(payload == compact(search_body(start, end, after, body['size'])), 'INVALID_INPUT')
        return payload
    except (Fault, KeyError, IndexError, TypeError, ValueError, RecursionError):
        raise Fault('INVALID_INPUT') from None


class ElasticsearchHTTPS:
    """One direct, non-retried POST per page, using the separately scoped reader."""

    def __init__(self, origin, ca_file, password, *, observe=None):
        match = re.fullmatch(r'https://127\.0\.0\.1:([0-9]{1,5})', origin)
        require(match and 0 < int(match[1]) <= 65535, 'INVALID_LAUNCH_ARGUMENTS')
        require(type(password) is str and 0 < len(password) <= 1024 and
                not any(char in password for char in '\r\n\0'), 'CREDENTIAL_UNAVAILABLE')
        self._origin = origin
        self._password = password
        self._observe = observe
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            self._tls.load_verify_locations(cafile=ca_file)
        except (OSError, ValueError, TypeError):
            raise Fault('TLS_FAILURE') from None

    def __call__(self, path, body, *, deadline_seconds, max_response_bytes):
        require(path == SEARCH_PATH and type(deadline_seconds) is int and deadline_seconds == CLIENT_DEADLINE and
                type(max_response_bytes) is int and max_response_bytes == MAX_RESPONSE, 'INVALID_INPUT')
        payload = checked_body(body)
        try:
            return anyio.run(self._post, payload)
        except (TimeoutError, httpx2.TimeoutException):
            raise Fault('BACKEND_TIMEOUT') from None
        except httpx2.RemoteProtocolError:
            raise InvalidAlertResponse('http_framing') from None
        except (ssl.SSLError, httpx2.RequestError) as error:
            cause = error
            while cause is not None:
                if isinstance(cause, ssl.SSLError):
                    raise Fault('TLS_FAILURE') from None
                cause = cause.__cause__
            raise Fault('BACKEND_FAILURE') from None

    async def _post(self, payload):
        headers = {'Accept': 'application/json', 'Accept-Encoding': 'identity', 'Content-Type': 'application/json'}
        with anyio.fail_after(CLIENT_DEADLINE) as scope:
            transport = httpx2.AsyncHTTPTransport(verify=self._tls, retries=0, trust_env=False)
            async with httpx2.AsyncClient(transport=transport, trust_env=False, follow_redirects=False,
                                          timeout=None) as client:
                if self._observe is not None:
                    self._observe('request_attempt', None)
                async with client.stream('POST', self._origin + SEARCH_PATH, content=payload, headers=headers,
                                         auth=(ALERT_READER, self._password)) as response:
                    if self._observe is not None:
                        self._observe('http_status', response.status_code)
                    result = await read_response(response)
            require(anyio.current_time() < scope.deadline, 'BACKEND_TIMEOUT')
            return result


async def read_response(response):
    if response.status_code != 200:
        return response.status_code, '', b''
    media = response.headers.get('content-type', '').partition(';')[0].strip().lower()
    require_response(media == 'application/json' and
                     response.headers.get('content-encoding', 'identity').lower() == 'identity', 'http_media')

    lengths = response.headers.get_list('content-length')
    transfer = response.headers.get_list('transfer-encoding')
    if lengths:
        require_response(len(lengths) == 1 and not transfer and re.fullmatch(r'[0-9]{1,10}', lengths[0]),
                         'http_framing')
        expected = int(lengths[0])
        require_response(0 < expected <= MAX_RESPONSE, 'http_size')
    else:
        require_response(len(transfer) == 1 and transfer[0].lower() == 'chunked', 'http_framing')
        expected = None

    body = bytearray()
    async for chunk in response.aiter_raw():
        require_response(len(chunk) <= MAX_RESPONSE - len(body), 'http_size')
        body.extend(chunk)
    require_response(bool(body) and (expected is None or len(body) == expected), 'http_framing')
    return response.status_code, media, bytes(body)
