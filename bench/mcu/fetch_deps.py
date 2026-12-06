"""
Fetch third-party sources used only by the benchmarks, pinned to exact commits.

    python bench/mcu/fetch_deps.py          # idempotent; clones into bench/third_party/

Nothing fetched here is committed (bench/.gitignore). The pins are verified after checkout.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

THIRD_PARTY = Path(__file__).resolve().parents[1] / "third_party"

DEPS = {
    # mlkem-native v2.1.0 (portable C ML-KEM, FIPS 203). Used to validate the emulator harness
    # against a known, widely benchmarked implementation.
    "mlkem-native": ("https://github.com/pq-code-package/mlkem-native",
                     "4d69d6b0358e678e3a694ea1bb8404a41770f68e"),
}


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def fetch(name: str) -> Path:
    url, sha = DEPS[name]
    dest = THIRD_PARTY / name
    if (dest / ".git").exists():
        try:
            if _git("rev-parse", "HEAD", cwd=dest) == sha:
                return dest
        except subprocess.CalledProcessError:
            pass
    dest.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        _git("init", "-q", cwd=dest)
        _git("remote", "add", "origin", url, cwd=dest)
    print(f"fetching {name} @ {sha[:12]} from {url}", file=sys.stderr)
    try:
        _git("fetch", "-q", "--depth", "1", "origin", sha, cwd=dest)
    except subprocess.CalledProcessError:       # server without fetch-by-sha: full fetch
        _git("fetch", "-q", "origin", cwd=dest)
    _git("checkout", "-q", "--detach", sha, cwd=dest)
    head = _git("rev-parse", "HEAD", cwd=dest)
    if head != sha:
        raise SystemExit(f"{name}: checked out {head}, expected pinned {sha}")
    return dest


def main() -> None:
    for name in DEPS:
        print(fetch(name))


if __name__ == "__main__":
    main()
