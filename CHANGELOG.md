# Changelog

## 0.1.0
First release. Pure Python, zero dependencies.
- encode()/decode() for the CBOR core data model (unsigned/negative ints, byte
  and text strings, arrays, maps, bool, null, float16/32/64) per RFC 8949.
- Canonical map ordering (keys sorted by encoded bytes); tags decoded (value
  passthrough); trailing-byte + truncation errors.
- 16 tests including RFC 8949 Appendix A byte vectors.
