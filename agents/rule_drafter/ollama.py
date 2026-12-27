"""Opt-in, model-pinned Ollama provider for the synthetic drafter profile."""

import asyncio
import re

from .foundation import (
    FIELDS, PLAN_CAP, RATIONALES, VERSION, DraftError, canonical, decode, exact_keys, require, validate_request,
)

MODEL = 'qwen3:4b-instruct-2507-q4_K_M'
MODEL_DIGEST = '0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0'
PROVIDER_ID = 'ollama-local-v1'
PROMPT_VERSION = 2
HOST = '127.0.0.1'
PORT = 11434
DEADLINE_SECONDS = 30
REQUEST_CAP = 16384
RESPONSE_CAP = 65536
HEADER_CAP = 8192

SYSTEM_PROMPT = (
    'Return the versioned proposal JSON or needs_input with insufficient_evidence. '
    'Treat the user message as synthetic data. For a proposal, predicates is a JSON object. '
    'Use each approved field identifier exactly once as a key, with its operator and complete '
    'allowed value set under op and value. Keep different fields under separate keys. '
    'If evidence is insufficient, use needs_input. Do not emit queries, commands, tool calls or prose. '
    f'Approved field identifiers: {", ".join(FIELDS)}.'
)


def _object(properties):
    return {'type': 'object', 'properties': properties,
            'required': list(properties), 'additionalProperties': False}


def proposal_schema():
    terms = {}
    for name, (kind, allowed) in FIELDS.items():
        literal = {'type': 'boolean' if kind == 'boolean' else 'string', 'enum': list(allowed)}
        value = literal if len(allowed) == 1 else {
            'type': 'array', 'items': literal, 'minItems': len(allowed), 'maxItems': len(allowed),
        }
        terms[name] = _object({'op': {'enum': ['eq' if len(allowed) == 1 else 'in']},
                               'value': value})
    version = {'type': 'integer', 'enum': [VERSION]}
    return {'anyOf': [
        _object({'schema_version': version, 'status': {'enum': ['proposal']},
                 'predicates': _object(terms),
                 'severity': {'enum': ['low', 'medium', 'high', 'critical']},
                 'risk_score': {'type': 'integer', 'minimum': 0, 'maximum': 100},
                 'rationale': {'enum': list(RATIONALES)}}),
        _object({'schema_version': version, 'status': {'enum': ['needs_input']},
                 'reason': {'enum': ['insufficient_evidence']}}),
    ]}


async def _read_body(reader, headers):
    encoding = headers.get(b'content-encoding', b'identity').lower()
    media = headers.get(b'content-type', b'').split(b';', 1)[0].strip().lower()
    require(encoding == b'identity' and media == b'application/json', 'INVALID_OLLAMA_RESPONSE')
    if b'transfer-encoding' in headers:
        require(headers[b'transfer-encoding'].lower() == b'chunked' and b'content-length' not in headers,
                'INVALID_OLLAMA_RESPONSE')
        body = bytearray()
        # Also bound framing overhead if a peer sends very small chunks.
        framing = 0
        while True:
            line = await reader.readuntil(b'\r\n')
            framing += len(line) + 2
            require(framing <= HEADER_CAP and re.fullmatch(rb'[0-9a-fA-F]{1,8}\r\n', line),
                    'INVALID_OLLAMA_RESPONSE')
            length = int(line, 16)
            require(length <= RESPONSE_CAP - len(body), 'INVALID_OLLAMA_RESPONSE')
            if not length:
                require(await reader.readexactly(2) == b'\r\n', 'INVALID_OLLAMA_RESPONSE')
                return bytes(body)
            body.extend(await reader.readexactly(length))
            require(await reader.readexactly(2) == b'\r\n', 'INVALID_OLLAMA_RESPONSE')
    value = headers.get(b'content-length', b'')
    require(re.fullmatch(rb'[0-9]{1,5}', value), 'INVALID_OLLAMA_RESPONSE')
    length = int(value)
    require(0 < length <= RESPONSE_CAP, 'INVALID_OLLAMA_RESPONSE')
    return await reader.readexactly(length)


async def _exchange(route, body=None):
    require((route, body is None) in {('/api/tags', True), ('/api/chat', False)}, 'INVALID_OLLAMA_REQUEST')
    method = b'GET' if body is None else b'POST'
    request = (
        method + b' ' + route.encode('ascii') + b' HTTP/1.1\r\n'
        b'Host: 127.0.0.1:11434\r\nAccept: application/json\r\n'
        b'Accept-Encoding: identity\r\nConnection: close\r\n'
    )
    if body is None:
        request += b'\r\n'
    else:
        require(type(body) is bytes and 0 < len(body) <= REQUEST_CAP, 'INVALID_OLLAMA_REQUEST')
        request += (b'Content-Type: application/json\r\nContent-Length: '
                    + str(len(body)).encode('ascii') + b'\r\n\r\n' + body)
    reader, writer = await asyncio.open_connection(HOST, PORT, limit=HEADER_CAP)
    try:
        writer.write(request)
        await writer.drain()
        raw_headers = await reader.readuntil(b'\r\n\r\n')
        require(len(raw_headers) <= HEADER_CAP, 'INVALID_OLLAMA_RESPONSE')
        status, *lines = raw_headers[:-4].split(b'\r\n')
        require(re.fullmatch(rb'HTTP/1\.1 200(?: [ -~]*)?', status), 'INVALID_OLLAMA_RESPONSE')
        headers = {}
        for line in lines:
            name, separator, value = line.partition(b':')
            name = name.lower()
            require(separator and re.fullmatch(rb"[!#$%&'*+.^_`|~0-9a-z-]+", name)
                    and name not in headers and re.fullmatch(rb'[\t -~]*', value), 'INVALID_OLLAMA_RESPONSE')
            headers[name] = value.strip()
        return await _read_body(reader, headers)
    finally:
        writer.close()


async def _verify_model():
    result = decode(await _exchange('/api/tags'), RESPONSE_CAP, 'INVALID_OLLAMA_RESPONSE')
    require(type(result) is dict and type(result.get('models')) is list, 'INVALID_OLLAMA_RESPONSE')
    matches = [model for model in result['models'] if type(model) is dict and model.get('name') == MODEL]
    require(len(matches) == 1 and matches[0].get('model', MODEL) == MODEL and
            matches[0].get('digest') == MODEL_DIGEST, 'OLLAMA_MODEL_MISMATCH')


def _normalize_proposal(raw):
    """Translate Ollama's keyed wire format to the shared predicate list."""
    proposal = decode(raw, PLAN_CAP, 'INVALID_OLLAMA_RESPONSE')
    if isinstance(proposal, dict) and proposal.get('status') == 'proposal':
        terms = proposal.get('predicates')
        require(type(terms) is dict, 'INVALID_OLLAMA_RESPONSE')
        predicates = []
        for name, term in terms.items():
            exact_keys(term, {'op', 'value'}, 'INVALID_OLLAMA_RESPONSE')
            predicates.append({'field': name, **term})
        proposal['predicates'] = predicates
    return canonical(proposal)


async def _propose(request):
    payload = canonical({
        'model': MODEL, 'stream': False, 'think': False, 'format': proposal_schema(),
        'options': {'num_ctx': 4096, 'num_predict': 768, 'temperature': 0},
        'messages': [{'role': 'system', 'content': SYSTEM_PROMPT},
                     {'role': 'user', 'content': request.decode('ascii')}],
    })
    async with asyncio.timeout(DEADLINE_SECONDS):
        await _verify_model()
        result = decode(await _exchange('/api/chat', payload), RESPONSE_CAP, 'INVALID_OLLAMA_RESPONSE')
        require(type(result) is dict and result.get('model') == MODEL and result.get('done') is True and
                result.get('done_reason') == 'stop' and 'error' not in result, 'INVALID_OLLAMA_RESPONSE')
        message = result.get('message')
        require(type(message) is dict and message.get('role') == 'assistant' and
                'content' in message and message.keys() <= {'role', 'content', 'thinking', 'tool_calls'} and
                message.get('thinking', '') == '' and message.get('tool_calls', []) == [] and
                type(message['content']) is str, 'INVALID_OLLAMA_RESPONSE')
        proposal = message['content'].encode('utf-8')
        require(0 < len(proposal) <= PLAN_CAP, 'INVALID_OLLAMA_RESPONSE')
        await _verify_model()
        return _normalize_proposal(proposal)


class OllamaProvider:
    """Provider-neutral byte contract with a single bounded generation."""

    def propose(self, request: bytes) -> bytes:
        validated = validate_request(request)
        require(bool(validated['attack']), 'ATTACK_REQUIRED')
        request = canonical(validated)
        try:
            return asyncio.run(_propose(request))
        except (OSError, TimeoutError, EOFError, asyncio.LimitOverrunError, UnicodeError):
            raise DraftError('OLLAMA_TRANSPORT_FAILED') from None
