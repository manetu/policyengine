"""Download and verify the pinned ONNX model and tokenizer.

Network access is needed only when the cache is cold. The tokenizer ships in
the knowledge jar; the model does not, so a deployment fetches it the same way
this does -- from embed_model_url, checked against embed_model_sha256, both
recorded in the jar's manifest.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import requests

HERE = Path(__file__).parent
PIN_FILE = HERE / "model_pin.json"
CACHE_DIR = HERE / ".model-cache"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def file_url(pin: dict, name: str) -> str:
    """Download URL of the pinned file `name`.

    The jar's manifest publishes this for the model, and a deployment fetches
    the model from it, so this is the one place the URL is composed.
    """
    return f"{pin['base_url']}/{pin['files'][name]['path']}"


def fetch_file(name: str, *, record: bool = False) -> Path:
    """Return a local path to the pinned file `name`, downloading if absent.

    The pin is required: an empty sha256 raises unless `record` is set, in
    which case the computed hash is printed (for pasting into the pin file)
    and no verification is claimed. Downloads land in a `.part` file and are
    promoted onto the final path only after the hash check, so an
    interrupted or unverified download never occupies the real path.
    """
    pin = json.loads(PIN_FILE.read_text())
    entry = pin["files"][name]
    expected = entry["sha256"]
    if not expected and not record:
        raise RuntimeError(
            f"{name}: no sha256 pinned in {PIN_FILE.name}. "
            "Run `fetch_model.py --record <name>` and paste the printed hash."
        )
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    dest = CACHE_DIR / name

    if not dest.exists():
        url = file_url(pin, name)
        print(f"Fetching {name} from {url} ...")
        part = dest.with_suffix(dest.suffix + ".part")
        try:
            with requests.get(url, stream=True, timeout=300) as resp:
                resp.raise_for_status()
                with part.open("wb") as fh:
                    for block in resp.iter_content(chunk_size=1024 * 1024):
                        fh.write(block)
            actual = _sha256(part)
            if expected and actual != expected:
                raise RuntimeError(
                    f"{name} hash mismatch: expected {expected}, got {actual}."
                )
            os.replace(part, dest)
        finally:
            part.unlink(missing_ok=True)
    else:
        actual = _sha256(dest)
        if expected and actual != expected:
            dest.unlink()
            raise RuntimeError(
                f"{name} hash mismatch: expected {expected}, got {actual}. "
                "Cached copy deleted."
            )

    if expected:
        print(f"{name}: sha256 verified")
    else:
        print(f"{name}: sha256={actual}  (recorded, NOT verified)")
    return dest


def fetch_model(variant: str, *, record: bool = False) -> tuple[Path, Path]:
    """Fetch (onnx_path, tokenizer_path) for the named variant."""
    return fetch_file(variant, record=record), fetch_file("tokenizer.json", record=record)


if __name__ == "__main__":
    args = sys.argv[1:]
    record = "--record" in args
    args = [a for a in args if a != "--record"]
    variant = args[0] if args else json.loads(PIN_FILE.read_text())["variant"]
    onnx_path, tok_path = fetch_model(variant, record=record)
    print(f"model:     {onnx_path}")
    print(f"tokenizer: {tok_path}")
