"""In-process embedding for the knowledge artifact.

A second implementation of this recipe exists in Clojure (the service). Every
item below affects the output vector and MUST match exactly in both places:

1. Prefixes: "search_document: " for documents, "search_query: " for queries,
   each with a trailing space.
2. Truncation to MAX_INPUT_CHARS (5000, equal to the generator's
   EMBED_MAX_INPUT_CHARS in build.py) Unicode code points, applied AFTER the prefix
   is prepended. Code points, not UTF-16 code units: a Clojure implementation
   must use codePointCount / offsetByCodePoints rather than subs, or non-BMP
   characters (emoji, some CJK) cut at a different place and can split a
   surrogate pair.
3. Tokenizer special tokens: add_special_tokens=True (CLS/SEP added), which is
   the encode_batch default.
4. Token truncation at MAX_TOKENS (2048).
5. Padding with pad_id=0. Harmless to the vector because the attention mask
   excludes padding, but listed so the tokenizer setup is reproduced fully.
6. Mean pooling over the attention mask (padding excluded), with the divisor
   clamped to a minimum of 1e-9.
7. L2 normalization to unit length, with the norm clamped to a minimum of
   1e-12 so an all-zero vector stays zero instead of dividing by zero.

No layer_norm and no Matryoshka truncation: 768 is the native width.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

EMBED_DIMS = 768
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "

# Budget per input in Unicode code points (Python str length), applied AFTER
# the prefix is prepended. Not UTF-16 code units; see the module docstring.
MAX_INPUT_CHARS = 5000

# The model's position limit. Chunks are well inside this (max observed
# ~1180 tokens), so truncation here is a backstop, not routine.
MAX_TOKENS = 2048


def _prepare(text: str, prefix: str) -> str:
    """Prefix then truncate. Order matters: the prefix is part of the budget."""
    return (prefix + text)[:MAX_INPUT_CHARS]


def _mean_pool(hidden: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """Average token vectors over the attention mask, excluding padding."""
    m = mask.astype(np.float32)[..., None]
    summed = (hidden * m).sum(axis=1)
    counts = np.clip(m.sum(axis=1), 1e-9, None)
    return summed / counts


def _l2_normalize(v: np.ndarray) -> np.ndarray:
    norms = np.clip(np.linalg.norm(v, axis=1, keepdims=True), 1e-12, None)
    return (v / norms).astype(np.float32)


class Embedder:
    def __init__(self, onnx_path: Path, tokenizer_path: Path):
        self.session = ort.InferenceSession(
            str(onnx_path), providers=["CPUExecutionProvider"]
        )
        self.tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self.tokenizer.enable_truncation(max_length=MAX_TOKENS)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
        self._input_names = [i.name for i in self.session.get_inputs()]
        self._output_name = self.session.get_outputs()[0].name

    def _feed(self, texts: list[str]) -> dict[str, np.ndarray]:
        encs = self.tokenizer.encode_batch(texts)
        available = {
            "input_ids": np.array([e.ids for e in encs], dtype=np.int64),
            "attention_mask": np.array([e.attention_mask for e in encs], dtype=np.int64),
            "token_type_ids": np.array([e.type_ids for e in encs], dtype=np.int64),
        }
        feed = {}
        for name in self._input_names:
            if name not in available:
                raise RuntimeError(
                    f"ONNX model declares an input this code does not supply: "
                    f"{name!r}. Declared inputs: {self._input_names}"
                )
            feed[name] = available[name]
        return feed

    def _encode(self, texts: list[str]) -> np.ndarray:
        feed = self._feed(texts)
        hidden = self.session.run([self._output_name], feed)[0]
        return _l2_normalize(_mean_pool(hidden, feed["attention_mask"]))

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        return self._encode([_prepare(t, DOC_PREFIX) for t in texts])

    def embed_query(self, text: str) -> np.ndarray:
        return self._encode([_prepare(text, QUERY_PREFIX)])
