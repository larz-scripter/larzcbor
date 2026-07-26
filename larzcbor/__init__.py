"""larzcbor — CBOR (RFC 8949) encode/decode. Pure Python, zero dependencies.

The IETF standard binary format (WebAuthn/COSE/IoT), compact like MessagePack,
with canonical map ordering.

    from larzcbor import encode, decode
    decode(encode({"a": 1, "b": [2, 3]}))

Part of the Larz stack — https://github.com/larz-scripter/larzcbor
"""

from .cbor import CBORError, decode, encode

__version__ = "0.1.0"
__all__ = ["encode", "decode", "CBORError", "__version__"]
