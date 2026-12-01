#!/usr/bin/env python3
"""Reproduce synthetic sparse-policy plaintext; verify the frozen DEFLATE files.

Run with CPython 3.12. No third-party data or Python dependencies are needed.
Pass an output directory to save plaintext for recompression with zlib-ng 2.3.3.
"""
import hashlib
from pathlib import Path
import random
import sys
import zlib

EXPECTED = [
    "5784ebc922b3984630e048e08e63daeba398e4948ee092c61842c960a0403531",
    "9d35e346cbf35a31dc0fec88295cd491bfdd3e44c001571c14e65472eab82dd9",
]

for seed, digest in enumerate(EXPECTED):
    rng = random.Random(seed)
    plain = bytearray()
    for _ in range(80):
        plain.extend(bytes(rng.randrange(20, 200)))
        plain.extend(bytes(rng.randrange(1, 16) for _ in range(rng.randrange(3, 15))))
    assert hashlib.sha256(plain).hexdigest() == digest
    raw = Path(__file__).with_name(f"zlib_ng_sparse_{seed}.deflate").read_bytes()
    assert zlib.decompress(raw, -15) == plain
    if len(sys.argv) > 1:
        dest = Path(sys.argv[1])
        dest.mkdir(parents=True, exist_ok=True)
        dest.joinpath(f"sparse_{seed}.bin").write_bytes(plain)
    print(f"seed {seed}: verified {len(plain)} plaintext bytes, {len(raw)} DEFLATE bytes")
