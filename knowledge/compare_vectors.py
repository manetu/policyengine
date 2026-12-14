"""Compare two model variants' vectors over the full chunk corpus.

A tool for choosing a quantization, not a gate against any shipped artifact.
The reference is the fp32 ONNX export, which reproduces nomic's official
PyTorch model at cosine 1.00000; a candidate is judged by how closely it
tracks that reference.

Pass: mean cosine >= 0.99 AND minimum cosine >= 0.95. The per-chunk floor
stops a single poor chunk hiding behind a favourable average.

Chunk texts are read from --chunks, either a chunks.jsonl or a knowledge
jar (which contains chunks.jsonl).
"""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

import numpy as np

from embed_onnx import Embedder
from fetch_model import fetch_model

MEAN_FLOOR = 0.99
MIN_FLOOR = 0.95
BATCH = 8


def load_texts(path: Path) -> list[str]:
    if path.suffix == ".jar":
        with zipfile.ZipFile(path) as zf:
            raw = zf.read("chunks.jsonl").decode()
    else:
        raw = path.read_text()
    return [json.loads(l)["text"] for l in raw.splitlines() if l.strip()]


def embed_all(variant: str, texts: list[str]) -> np.ndarray:
    onnx_path, tok_path = fetch_model(variant)
    emb = Embedder(onnx_path, tok_path)
    return np.vstack([emb.embed_documents(texts[i:i + BATCH])
                      for i in range(0, len(texts), BATCH)])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reference", required=True, help="e.g. model.onnx")
    ap.add_argument("--candidate", required=True, help="e.g. model_fp16.onnx")
    ap.add_argument("--chunks", required=True, type=Path,
                    help="chunks.jsonl, or a knowledge jar containing one")
    args = ap.parse_args()

    texts = load_texts(args.chunks)
    ref = embed_all(args.reference, texts)
    cand = embed_all(args.candidate, texts)
    assert ref.shape == cand.shape, f"{ref.shape} != {cand.shape}"

    cos = np.einsum("ij,ij->i", ref, cand)
    mean, lo = float(cos.mean()), float(cos.min())
    worst = int(cos.argmin())

    print(f"reference={args.reference}  candidate={args.candidate}  n={len(cos)}")
    print(f"  mean cosine  {mean:.5f}   (floor {MEAN_FLOOR})")
    print(f"  min  cosine  {lo:.5f}   (floor {MIN_FLOOR})  chunk #{worst}")
    print(f"  p05 cosine   {float(np.percentile(cos, 5)):.5f}")
    print(f"  below {MIN_FLOOR}: {int((cos < MIN_FLOOR).sum())} chunks")

    ok = mean >= MEAN_FLOOR and lo >= MIN_FLOOR
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
