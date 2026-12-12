"""Download the raw datasets (they are already included in data/raw/, so this is only needed to refresh them).

Run from the repository root:  python -m ml.download_data

NSL-KDD: the official copy is at https://www.unb.ca/cic/datasets/nsl.html (Canadian Institute for
Cybersecurity). This script fetches the widely used GitHub mirror and checks the files against the
official row counts (125,973 train / 22,544 test), so a corrupted or different file is rejected.
Loghub: fetched from the authors' own repository, https://github.com/logpai/loghub.
"""
from __future__ import annotations

import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
SOURCES = {
    "nsl-kdd/KDDTrain+.txt": ("https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt", 125_973),
    "nsl-kdd/KDDTest+.txt": ("https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt", 22_544),
    "loghub/OpenSSH_2k.log": ("https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log", 2_000),
    "loghub/Linux_2k.log": ("https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log", 2_000),
    "loghub/Apache_2k.log": ("https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log", 2_000),
}


def main() -> None:
    for rel, (url, expected) in SOURCES.items():
        dest = RAW / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        print(f"downloading {url}")
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read()
        rows = len(data.decode("utf-8", errors="replace").splitlines())
        if rows != expected:
            raise SystemExit(f"{rel}: expected {expected} lines, got {rows} — not the official file, aborting")
        dest.write_bytes(data)
        print(f"  ok: {rows:,} lines -> {dest.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
