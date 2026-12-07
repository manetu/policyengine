"""Confirm the rebuilt index retrieves sensible chunks.

Not a labelled eval. This exists to catch the case where vectors are faithful
to the model but retrieval is broken for some unrelated reason -- a wrong
prefix at query time, a row-order mismatch between chunks.jsonl and
vectors.bin, or a normalization slip. Those would all pass a parity check.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

from embed_onnx import Embedder
from fetch_model import fetch_model

# Each query names a topic the corpus definitely covers. The check is that the
# top hit is topically right, not that it is one specific chunk.
QUERIES = [
    "what is a policy domain",
    "how do I bind a role to a policy",
    "mapper selector extracts claims from a JWT",
    "resource group default policy",
    "scopes limit what an operation can touch",
    "rego policy evaluation by OPA",
    "allow or deny decision from the PDP",
    "shared policy library referenced by MRN",
    "sidecar injection into a pod",
    "groups contain roles",
]


def main(variant: str, top_k: int = 3) -> int:
    chunks = [json.loads(l) for l in
              Path("knowledge/target/chunks.jsonl").read_text().splitlines() if l.strip()]
    raw = Path("knowledge/target/vectors.bin").read_bytes()
    vecs = np.frombuffer(raw, dtype="<f4").reshape(len(chunks), -1)

    onnx_path, tok_path = fetch_model(variant)
    emb = Embedder(onnx_path, tok_path)

    for q in QUERIES:
        qv = emb.embed_query(q)[0]
        scores = vecs @ qv
        top = np.argsort(-scores)[:top_k]
        print(f"\nQ: {q}")
        for rank, i in enumerate(top, 1):
            c = chunks[i]
            print(f"  {rank}. {scores[i]:.3f}  {c['path']}  {c.get('heading_path','')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else json.loads((Path(__file__).parent / "model_pin.json").read_text())["variant"]))
