# zlib-ng regression fixtures

All `.deflate` files are raw DEFLATE, compressed by zlib-ng **2.3.3** at
level 9, window bits -15, memory level 8, default strategy, with one input
buffer and `Z_FINISH`. Tests use frozen bytes so encoder upgrades cannot
silently change the regression inputs.

- `zlib_ng_offset.deflate`: bounded deletion reduction of inflated PNG IDAT
  scanlines from the existing repository sample `samples/treegdi.png` at commit
  `4c1c8332eac4dd2b19fbd083907cab080cb017de`. Its 17,480-byte plaintext has SHA-256
  `81fee416749815d388ae577ef22032a3bbf8ed2a9eda1450784fbe27ef09d8b3`.
  At plaintext offset 17,407 the encoder emits length 44, distance 17,378;
  the original predictor instead chose length 35, distance 2,989.
- `zlib_ng_offset.legacy.corrections`: frozen `0x81` corrections for the same
  plaintext/DEFLATE pair, produced during development with the offset-chain
  admission estimator but the unchanged legacy predictor. This is a decoder
  compatibility fixture, not a claim that unmodified upstream could analyze
  this stream. Do not regenerate it with the new predictor.
- `zlib_ng_sparse_0.deflate` and `zlib_ng_sparse_1.deflate`: entirely synthetic
  zero runs interspersed with seeded small-alphabet data. No executable or
  artwork bytes are included. The inferred policies are `AddFirst(198)` and
  `AddFirst(178)`; ordinary candidates fail, but full-dictionary offset search
  reconstructs each with 33 correction bytes.

Run `python3 preflate/tests/data/generate_sparse.py` from the repository root
with CPython 3.12 to regenerate the synthetic plaintext in memory and check it
against the fixtures using Python's independent DEFLATE decoder. An optional
output-directory argument saves the plaintext. To reproduce the compressed
bytes, feed each plaintext to zlib-ng 2.3.3 with the parameters above (for
example using `deflateInit2` followed by `deflate(..., Z_FINISH)`).

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `zlib_ng_offset.deflate` | 483 | `d450f2b9d0782b59e8b877f1505ea868a1c3a84267419e4fd3703f25a3eb87c0` |
| `zlib_ng_offset.legacy.corrections` | 40 | `3522f3d5f09822fb12ec159b514da9fd44cec20f1d2fc538755fdecc2af85abb` |
| `zlib_ng_sparse_0.deflate` | 613 | `d9a511a473370c14dbbbf024ba4732f8234eba66df59290066cd407ae649e4f2` |
| `zlib_ng_sparse_1.deflate` | 601 | `432cbc998de8f06794ebf23e7aaf92a8fbe7d853277fdcb887fc412d0026c492` |
