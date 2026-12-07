"""Minimal ctypes binding of libpqchannel.so (pqchannel-c), for the interop tests.

Library path: $PQC_C_LIB, else c/build/libpqchannel.so next to this file.
"""
from __future__ import annotations

import ctypes as C
import os
from pathlib import Path

DEFAULT_LIB = Path(__file__).resolve().parent.parent / "build" / "libpqchannel.so"

OK, ERR_ARG, ERR_KEY, ERR_UNSUPPORTED, ERR_BUFFER, ERR_RNG, ERR_STATE, ERR_LIMIT, ERR_MALFORMED, ERR_AUTH, \
    ERR_REPLAY = 0, -1, -2, -3, -4, -5, -6, -7, -8, -9, -10
OVERHEAD = 34
HELLO_MAX = 21 + 255 + 1568 + 16

RNG_FN = C.CFUNCTYPE(C.c_int, C.c_void_p, C.POINTER(C.c_uint8), C.c_size_t)
_u8p = C.POINTER(C.c_uint8)
_szp = C.POINTER(C.c_size_t)


def lib_path() -> Path:
    return Path(os.environ.get("PQC_C_LIB", DEFAULT_LIB))


def load():
    lib = C.CDLL(str(lib_path()))
    lib.pqc_session_size.restype = C.c_size_t
    lib.pqc_hello_len.restype = C.c_size_t
    lib.pqc_hello_len.argtypes = [C.c_char_p, C.c_size_t, C.c_size_t]
    lib.pqc_session_connect.restype = C.c_int
    lib.pqc_session_connect.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_char_p,
                                        C.c_size_t, C.c_uint64, RNG_FN, C.c_void_p, C.c_void_p, C.c_size_t, _szp]
    for name in ("pqc_session_seal", "pqc_session_open"):
        f = getattr(lib, name)
        f.restype = C.c_int
        f.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_void_p, C.c_size_t, _szp]
    lib.pqc_session_wipe.argtypes = [C.c_void_p]
    lib.pqc_session_wipe.restype = None
    lib.pqc_session_id.argtypes = [C.c_void_p]
    lib.pqc_session_id.restype = _u8p
    lib.pqc_strerror.argtypes = [C.c_int]
    lib.pqc_strerror.restype = C.c_char_p
    return lib


class PQCError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(f"{msg} ({code})")
        self.code = code


class Device:
    """A C device session. rng: callable(n) -> bytes (default os.urandom)."""

    def __init__(self, lib, rng=os.urandom):
        self.lib = lib
        self.state = C.create_string_buffer(lib.pqc_session_size())
        self._rng = rng
        self.rng_calls: list[int] = []

        def cb(_ctx, out, n):
            try:
                data = self._rng(n)
            except Exception:  # noqa: BLE001 - an exhausted fixed RNG
                return 1
            if len(data) != n:
                return 1
            self.rng_calls.append(n)
            C.memmove(out, data, n)
            return 0
        self._cb = RNG_FN(cb)   # keep a reference

    def _err(self, rc):
        return PQCError(rc, self.lib.pqc_strerror(rc).decode())

    def connect(self, server_pk: bytes, device_id: bytes = b"", psk: bytes | None = None, timestamp: int = 0) -> bytes:
        out = C.create_string_buffer(HELLO_MAX)
        n = C.c_size_t(0)
        rc = self.lib.pqc_session_connect(self.state, server_pk, len(server_pk), device_id, len(device_id), psk,
                                          len(psk) if psk is not None else 0, timestamp, self._cb, None, out,
                                          HELLO_MAX, C.byref(n))
        if rc != OK:
            raise self._err(rc)
        return out.raw[:n.value]

    def seal(self, payload: bytes, aad: bytes = b"") -> bytes:
        cap = len(payload) + OVERHEAD
        out = C.create_string_buffer(max(cap, 1))
        n = C.c_size_t(0)
        rc = self.lib.pqc_session_seal(self.state, payload, len(payload), aad, len(aad), out, cap, C.byref(n))
        if rc != OK:
            raise self._err(rc)
        return out.raw[:n.value]

    def open(self, message: bytes, aad: bytes = b"") -> bytes:
        cap = max(len(message) - OVERHEAD, 0)
        out = C.create_string_buffer(max(cap, 1))
        n = C.c_size_t(0)
        rc = self.lib.pqc_session_open(self.state, message, len(message), aad, len(aad), out, cap, C.byref(n))
        if rc != OK:
            raise self._err(rc)
        return out.raw[:n.value]

    @property
    def session_id(self) -> bytes | None:
        p = self.lib.pqc_session_id(self.state)
        return bytes(p[:8]) if p else None

    def wipe(self) -> None:
        self.lib.pqc_session_wipe(self.state)
