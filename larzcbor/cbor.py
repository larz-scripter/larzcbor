"""CBOR — Concise Binary Object Representation (RFC 8949) — encode and decode.

CBOR is the IETF's standard binary data format — compact like MessagePack, but an
actual internet standard used by WebAuthn/FIDO2, COSE, and IoT (CoAP). larzcbor
encodes and decodes the core data model (ints, floats, bytes, strings, arrays,
maps, bools, null) with **canonical** map ordering, in pure Python.

    from larzcbor import encode, decode

    encode({"a": 1, "b": [2, 3]})     # b'\\xa2aba\\x01ab\\x82\\x02\\x03'
    decode(encode([1, "two", 3.0, {"x": True}]))
"""

import struct


class CBORError(Exception):
    """A value can't be encoded, or bytes can't be decoded."""


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xFF:
        return bytes([(major << 5) | 24, value])
    if value <= 0xFFFF:
        return bytes([(major << 5) | 25]) + struct.pack(">H", value)
    if value <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + struct.pack(">I", value)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return bytes([(major << 5) | 27]) + struct.pack(">Q", value)
    raise CBORError("integer too large for CBOR: %d" % value)


def encode(obj):
    """Encode a Python object to canonical CBOR bytes."""
    if obj is None:
        return b"\xf6"
    if obj is True:
        return b"\xf5"
    if obj is False:
        return b"\xf4"
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj >= 0:
            return _head(0, obj)
        return _head(1, -1 - obj)
    if isinstance(obj, float):
        return b"\xfb" + struct.pack(">d", obj)
    if isinstance(obj, (bytes, bytearray)):
        data = bytes(obj)
        return _head(2, len(data)) + data
    if isinstance(obj, str):
        data = obj.encode("utf-8")
        return _head(3, len(data)) + data
    if isinstance(obj, (list, tuple)):
        return _head(4, len(obj)) + b"".join(encode(x) for x in obj)
    if isinstance(obj, dict):
        entries = sorted((encode(k), encode(v)) for k, v in obj.items())
        return _head(5, len(obj)) + b"".join(k + v for k, v in entries)
    raise CBORError("cannot encode type %s" % type(obj).__name__)


class _Reader(object):
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, n):
        if self.pos + n > len(self.data):
            raise CBORError("unexpected end of data")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def _arg(self, info):
        if info < 24:
            return info
        if info == 24:
            return self.read(1)[0]
        if info == 25:
            return struct.unpack(">H", self.read(2))[0]
        if info == 26:
            return struct.unpack(">I", self.read(4))[0]
        if info == 27:
            return struct.unpack(">Q", self.read(8))[0]
        raise CBORError("unsupported additional info %d" % info)

    def item(self):
        b = self.read(1)[0]
        major = b >> 5
        info = b & 0x1F
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info in (22, 23):
                return None
            if info == 25:
                return struct.unpack(">e", self.read(2))[0]
            if info == 26:
                return struct.unpack(">f", self.read(4))[0]
            if info == 27:
                return struct.unpack(">d", self.read(8))[0]
            raise CBORError("unsupported simple/float value %d" % info)
        arg = self._arg(info)
        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major == 2:
            return self.read(arg)
        if major == 3:
            return self.read(arg).decode("utf-8")
        if major == 4:
            return [self.item() for _ in range(arg)]
        if major == 5:
            out = {}
            for _ in range(arg):
                key = self.item()
                out[key] = self.item()
            return out
        if major == 6:                          # tag: return the tagged value
            return self.item()
        raise CBORError("unknown major type %d" % major)


def decode(data):
    """Decode CBOR bytes into a Python object. Raises on trailing bytes."""
    r = _Reader(bytes(data))
    value = r.item()
    if r.pos != len(r.data):
        raise CBORError("%d trailing bytes" % (len(r.data) - r.pos))
    return value
