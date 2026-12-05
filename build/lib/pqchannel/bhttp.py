"""
Binary HTTP messages (RFC 9292) - the plaintext format carried inside Oblivious HTTP.

Encoding: known-length form only (framing indicators 0 = request, 1 = response), which is what
RFC 9458 clients send. Decoding: known-length and indeterminate-length (2 / 3), trailing zero padding,
and truncated trailing empty sections, so any conforming peer can talk to us.

    req = Request("POST", "https", "api.internal", "/orders", [("content-type", "application/json")], b"{}")
    data = req.encode()
    assert Request.decode(data) == req
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .errors import PQCError

Fields = list  # list[tuple[str, str]] - order preserved, names lowercased


class BHTTPError(PQCError):
    """Malformed Binary HTTP message."""


# --------------------------------------------------------------------------- #
# QUIC variable-length integers (RFC 9000 section 16)
# --------------------------------------------------------------------------- #
def encode_varint(v: int) -> bytes:
    if v < 0:
        raise BHTTPError("negative varint")
    if v < 1 << 6:
        return v.to_bytes(1, "big")
    if v < 1 << 14:
        return (v | 0x4000).to_bytes(2, "big")
    if v < 1 << 30:
        return (v | 0x80000000).to_bytes(4, "big")
    if v < 1 << 62:
        return (v | 0xC000000000000000).to_bytes(8, "big")
    raise BHTTPError("varint too large")


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = memoryview(bytes(data)), 0

    def eof(self) -> bool:
        return self.i >= len(self.d)

    def varint(self) -> int:
        if self.eof():
            raise BHTTPError("truncated varint")
        first = self.d[self.i]
        n = 1 << (first >> 6)
        if self.i + n > len(self.d):
            raise BHTTPError("truncated varint")
        v = int.from_bytes(self.d[self.i:self.i + n], "big") & ((1 << (8 * n - 2)) - 1)
        self.i += n
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise BHTTPError("truncated message")
        out = bytes(self.d[self.i:self.i + n])
        self.i += n
        return out

    def lp(self) -> bytes:
        return self.take(self.varint())

    def rest_is_padding(self) -> bool:
        return all(b == 0 for b in self.d[self.i:])


def _lp(b: bytes) -> bytes:
    return encode_varint(len(b)) + b


def _enc_fields(fields: Fields) -> bytes:
    body = b"".join(_lp(k.lower().encode("latin-1")) + _lp(v.encode("latin-1")) for k, v in fields)
    return _lp(body)


def _dec_field_body(data: bytes) -> Fields:
    r, out = _Reader(data), []
    while not r.eof():
        name, value = r.lp(), r.lp()
        if not name or name != name.lower():
            raise BHTTPError("field names must be non-empty lowercase")
        out.append((name.decode("latin-1"), value.decode("latin-1")))
    return out


def _dec_fields(r: _Reader, indeterminate: bool) -> Fields:
    if r.eof():  # truncated: an omitted trailing section is empty (RFC 9292 section 3.8)
        return []
    if not indeterminate:
        return _dec_field_body(r.lp())
    out = []
    while True:
        name = r.lp()
        if not name:
            return out
        if name != name.lower():
            raise BHTTPError("field names must be lowercase")
        out.append((name.decode("latin-1"), r.lp().decode("latin-1")))


def _dec_content(r: _Reader, indeterminate: bool) -> bytes:
    if r.eof():
        return b""
    if not indeterminate:
        return r.lp()
    chunks = []
    while True:
        c = r.lp()
        if not c:
            return b"".join(chunks)
        chunks.append(c)


def _finish(r: _Reader) -> None:
    if not r.rest_is_padding():
        raise BHTTPError("unexpected data after message (non-zero padding)")


def get_field(fields: Fields, name: str) -> str | None:
    name = name.lower()
    vals = [v for k, v in fields if k == name]
    return ", ".join(vals) if vals else None


# --------------------------------------------------------------------------- #
# Messages
# --------------------------------------------------------------------------- #
@dataclass
class Request:
    method: str
    scheme: str = "https"
    authority: str = ""
    path: str = "/"
    headers: Fields = field(default_factory=list)
    content: bytes = b""
    trailers: Fields = field(default_factory=list)

    def header(self, name: str) -> str | None:
        return get_field(self.headers, name)

    def encode(self) -> bytes:
        return (encode_varint(0)
                + b"".join(_lp(x.encode("latin-1")) for x in (self.method, self.scheme, self.authority, self.path))
                + _enc_fields(self.headers) + _lp(bytes(self.content)) + _enc_fields(self.trailers))

    @classmethod
    def decode(cls, data: bytes) -> "Request":
        r = _Reader(data)
        fi = r.varint()
        if fi not in (0, 2):
            raise BHTTPError(f"not a BHTTP request (framing indicator {fi})")
        ind = fi == 2
        try:
            method, scheme, authority, path = (r.lp().decode("latin-1") for _ in range(4))
        except UnicodeDecodeError:  # pragma: no cover - latin-1 never fails
            raise BHTTPError("bad control data") from None
        if not method:
            raise BHTTPError("empty method")
        req = cls(method, scheme, authority, path, _dec_fields(r, ind), _dec_content(r, ind), _dec_fields(r, ind))
        _finish(r)
        return req


@dataclass
class Response:
    status: int
    headers: Fields = field(default_factory=list)
    content: bytes = b""
    trailers: Fields = field(default_factory=list)
    informational: list = field(default_factory=list)  # [(status, Fields)]

    def header(self, name: str) -> str | None:
        return get_field(self.headers, name)

    def encode(self) -> bytes:
        if not 200 <= self.status <= 599:
            raise BHTTPError("final status must be 200..599")
        out = encode_varint(1)
        for st, f in self.informational:
            out += encode_varint(st) + _enc_fields(f)
        return out + encode_varint(self.status) + _enc_fields(self.headers) + _lp(bytes(self.content)) \
            + _enc_fields(self.trailers)

    @classmethod
    def decode(cls, data: bytes) -> "Response":
        r = _Reader(data)
        fi = r.varint()
        if fi not in (1, 3):
            raise BHTTPError(f"not a BHTTP response (framing indicator {fi})")
        ind = fi == 3
        info = []
        while True:
            status = r.varint()
            if 100 <= status <= 199:
                info.append((status, _dec_fields(r, ind)))
                continue
            if not 200 <= status <= 599:
                raise BHTTPError(f"invalid status {status}")
            break
        resp = cls(status, _dec_fields(r, ind), _dec_content(r, ind), _dec_fields(r, ind), info)
        _finish(r)
        return resp
