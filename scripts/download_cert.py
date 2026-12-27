"""Download the parts of CERT Insider Threat r4.2 that this project uses.

Source: Carnegie Mellon University SEI, https://doi.org/10.1184/R1/12841247.v1 (CC BY 4.0)

The archive is 4.8 GB, but nearly all of it is http.csv (web browsing) and email.csv,
which have no equivalent in a hospital audit log. This script fetches only the byte
ranges that hold the sign-in, device and file logs (about 100 MB). It can be re-run:
finished chunks are kept.

    python scripts/download_cert.py
"""
from __future__ import annotations

import os
import re
import sys
import tarfile
import urllib.request
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from bz2_ranges import decode, fetch, magics  # noqa: E402

URL = "https://ndownloader.figshare.com/files/24856766"
ANSWERS_URL = "https://ndownloader.figshare.com/files/24857828"
OUT = Path(__file__).parent.parent / "data" / "cert"
CHUNK = 8_000_000
OVERLAP = 1_500_000            # longer than any compressed block
RANGES = {"front": (0.0, 0.015), "middle": (0.912, 0.9162), "tail": (0.995, 1.0)}
NEEDED = ("logon.csv", "device.csv", "file.csv")


def archive_size() -> int:
    req = urllib.request.Request(URL, headers={"Range": "bytes=0-0", "User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return int(r.headers["Content-Range"].split("/")[1])


def get_chunk(args) -> Path:
    path, start, length = args
    if not (path.exists() and path.stat().st_size == length):
        data = fetch(URL, start, length)
        if len(data) != length:
            raise OSError(f"short read at {start}")
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
    return path


def decode_chunk(args) -> bytes:
    """Decode every block that STARTS inside this chunk (finishing it in the overlap)."""
    path, next_path, last = args
    own = path.read_bytes()
    buf = own + (next_path.read_bytes()[:OVERLAP] if next_path else b"")
    marks = magics(buf)
    out = []
    for i, (pos, is_block) in enumerate(marks):
        if not is_block or pos >= len(own) * 8:
            continue
        if i + 1 == len(marks):
            if last:               # cut off by the end of the range we asked for
                break
            raise ValueError(f"block runs past the overlap in {path.name}")
        out.append(decode(buf, pos, marks[i + 1][0]))
    return b"".join(out)


def extract(raw: Path, skip_to_header: bool) -> list[str]:
    """Extract the complete files in a (possibly mid-stream) tar fragment, except the web log."""
    done = []
    size = raw.stat().st_size
    with open(raw, "rb") as f:
        pos = 0
        if skip_to_header:
            carry = b""
            while True:
                block = f.read(1 << 24)
                if not block:
                    raise ValueError("no tar header found")
                hay = carry + block
                m = re.search(rb"r4\.2/[\w./-]+\0", hay)
                if m and hay[m.start() + 257:m.start() + 262] == b"ustar":
                    pos = f.tell() - len(hay) + m.start()
                    break
                carry = hay[-1024:]
        while pos + 512 <= size:
            f.seek(pos)
            head = f.read(512)
            if head == b"\0" * 512:
                break
            info = tarfile.TarInfo.frombuf(head, "utf-8", "strict")
            pos += 512
            name = Path(info.name)
            if info.isfile() and name.name != "http.csv":
                if pos + info.size > size:
                    break          # continues beyond this range, so not one we want
                if name.is_absolute() or ".." in name.parts:
                    raise ValueError(f"unsafe path {name}")
                dest = OUT / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                left = info.size
                with open(dest, "wb") as o:
                    while left:
                        b = f.read(min(1 << 24, left))
                        o.write(b)
                        left -= len(b)
                done.append(f"{name} ({info.size / 1e6:.1f} MB)")
            pos += (info.size + 511) // 512 * 512
    return done


def main() -> None:
    parts = OUT / "parts"
    parts.mkdir(parents=True, exist_ok=True)
    if not (OUT / "answers" / "insiders.csv").exists() and not list(OUT.glob("answers/**/insiders.csv")):
        a = OUT / "answers.tar.bz2"
        urllib.request.urlretrieve(ANSWERS_URL, a)
        with tarfile.open(a) as t:
            t.extractall(OUT / "answers", filter="data")
    n = archive_size()
    jobs = {}
    for name, (lo, hi) in RANGES.items():
        start, end = int(n * lo), int(n * hi)
        jobs[name] = [(parts / f"{name}_{i:04d}.bin", s, min(CHUNK, end - s))
                      for i, s in enumerate(range(start, end, CHUNK))]
    todo = [j for js in jobs.values() for j in js]
    print(f"downloading {sum(j[2] for j in todo) / 1e6:.0f} MB in {len(todo)} chunks", flush=True)
    with ThreadPoolExecutor(10) as ex:
        for i, _ in enumerate(ex.map(get_chunk, todo), 1):
            if i % 10 == 0:
                print(f"  {i}/{len(todo)}", flush=True)
    for name, js in jobs.items():
        paths = [j[0] for j in js]
        raw = OUT / f"{name}.raw"
        args = [(p, q, q is None) for p, q in zip(paths, [*paths[1:], None])]
        with ProcessPoolExecutor(max(1, min(6, (os.cpu_count() or 2) - 2))) as ex, open(raw, "wb") as o:
            for data in ex.map(decode_chunk, args):
                o.write(data)
        print(name, "->", extract(raw, skip_to_header=name != "front"), flush=True)
        raw.unlink()
    missing = [f for f in NEEDED if not (OUT / "r4.2" / f).exists()]
    if missing:
        raise SystemExit(f"not found in the downloaded ranges: {missing}")


if __name__ == "__main__":
    main()
