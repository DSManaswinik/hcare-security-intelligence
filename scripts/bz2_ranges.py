"""Read selected parts of a remote .tar.bz2 without downloading all of it.

bzip2 data is a series of independent blocks, each starting with a 48-bit
magic number and carrying its own CRC. Any block can therefore be cut out,
wrapped in a small header/footer and decoded (and CRC-checked) on its own.
"""
from __future__ import annotations

import bz2
import time
import urllib.request

BLOCK = bytes.fromhex("314159265359")
END = bytes.fromhex("177245385090")


def fetch(url: str, start: int, length: int, tries: int = 8) -> bytes:
    for attempt in range(tries):
        try:
            req = urllib.request.Request(
                url, headers={"Range": f"bytes={start}-{start + length - 1}", "User-Agent": "curl/8"}
            )
            with urllib.request.urlopen(req, timeout=60) as r:
                if r.status != 206:
                    raise OSError(f"range request not honoured (HTTP {r.status})")
                return r.read()
        except OSError:
            if attempt == tries - 1:
                raise
            time.sleep(2 * (attempt + 1))
    raise AssertionError("unreachable")


def _shifted(buf: bytes, s: int) -> bytes:
    if s == 0:
        return buf
    n = len(buf)
    return ((int.from_bytes(buf, "big") << s) & ((1 << 8 * n) - 1)).to_bytes(n, "big")


def magics(buf: bytes) -> list[tuple[int, bool]]:
    """Return sorted (bit offset, is_block) for every block / end-of-stream marker."""
    out = []
    for s in range(8):
        b = _shifted(buf, s)
        for pat, is_block in ((BLOCK, True), (END, False)):
            i = b.find(pat)
            while i != -1:
                if (i + 6) * 8 + s <= len(buf) * 8:
                    out.append((i * 8 + s, is_block))
                i = b.find(pat, i + 1)
    return sorted(out)


def decode(buf: bytes, start: int, end: int) -> bytes:
    """Decode the single block in bits [start, end) of buf. Raises OSError on a bad CRC."""
    first, last = start // 8, (end + 7) // 8
    chunk = int.from_bytes(buf[first:last], "big") >> (last * 8 - end)
    nbits = end - start
    chunk &= (1 << nbits) - 1
    crc = (chunk >> (nbits - 80)) & 0xFFFFFFFF
    body = (((chunk << 48) | int.from_bytes(END, "big")) << 32) | crc
    total = nbits + 80
    pad = -total % 8
    return bz2.decompress(b"BZh9" + (body << pad).to_bytes((total + pad) // 8, "big"))
