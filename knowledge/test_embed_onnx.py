import numpy as np
import pytest

from embed_onnx import (
    DOC_PREFIX, QUERY_PREFIX, EMBED_DIMS, MAX_INPUT_CHARS,
    Embedder, _mean_pool, _l2_normalize, _prepare,
)


def test_prefix_constants_have_trailing_space():
    assert DOC_PREFIX == "search_document: "
    assert QUERY_PREFIX == "search_query: "


def test_prepare_prefixes_then_truncates():
    text = "x" * (MAX_INPUT_CHARS * 2)
    out = _prepare(text, DOC_PREFIX)
    assert out.startswith(DOC_PREFIX)
    assert len(out) == MAX_INPUT_CHARS


def test_prepare_short_text_untouched():
    assert _prepare("hello", QUERY_PREFIX) == QUERY_PREFIX + "hello"


def test_mean_pool_excludes_padding():
    # two tokens real, one padded; the padded row must not affect the mean
    hidden = np.array([[[1.0, 1.0], [3.0, 3.0], [99.0, 99.0]]], dtype=np.float32)
    mask = np.array([[1, 1, 0]], dtype=np.int64)
    np.testing.assert_allclose(_mean_pool(hidden, mask), [[2.0, 2.0]])


def test_mean_pool_clamps_empty_mask():
    hidden = np.zeros((1, 2, 2), dtype=np.float32)
    mask = np.zeros((1, 2), dtype=np.int64)
    assert np.isfinite(_mean_pool(hidden, mask)).all()


def test_l2_normalize_unit_length():
    v = np.array([[3.0, 4.0]], dtype=np.float32)
    np.testing.assert_allclose(_l2_normalize(v), [[0.6, 0.8]], rtol=1e-6)


@pytest.fixture(scope="module")
def embedder():
    from fetch_model import fetch_model
    onnx_path, tok_path = fetch_model("model_quantized.onnx")
    return Embedder(onnx_path, tok_path)


def test_embed_dimensions_and_norm(embedder):
    v = embedder.embed_documents(["policy domains define roles and scopes"])
    assert v.shape == (1, EMBED_DIMS)
    assert v.dtype == np.float32
    np.testing.assert_allclose(np.linalg.norm(v, axis=1), [1.0], rtol=1e-5)


def test_embed_is_deterministic(embedder):
    a = embedder.embed_documents(["mapper selectors extract claims"])
    b = embedder.embed_documents(["mapper selectors extract claims"])
    np.testing.assert_array_equal(a, b)


def test_query_and_document_prefixes_differ(embedder):
    same_text = "what is a resource group"
    d = embedder.embed_documents([same_text])
    q = embedder.embed_query(same_text)
    assert (d @ q.T).item() < 0.999, "prefixes must actually change the vector"


def test_prepare_truncates_by_code_points_not_utf16_units():
    # Each emoji is one code point but two UTF-16 code units. A UTF-16-based
    # cut would land mid-pair or at a different position.
    text = "\U0001F600" * (MAX_INPUT_CHARS * 2)
    out = _prepare(text, DOC_PREFIX)
    assert len(out) == MAX_INPUT_CHARS
    assert out.startswith(DOC_PREFIX)
    assert out == DOC_PREFIX + "\U0001F600" * (MAX_INPUT_CHARS - len(DOC_PREFIX))
    # No surrogate pair was split: the string round-trips through UTF-8.
    assert out.encode("utf-8").decode("utf-8") == out
    # In UTF-16 terms the result is longer than the budget, proving the cut
    # is by code point.
    assert len(out.encode("utf-16-le")) // 2 > MAX_INPUT_CHARS


def test_max_input_chars_matches_build():
    import build
    import embed_onnx
    assert embed_onnx.MAX_INPUT_CHARS == build.EMBED_MAX_INPUT_CHARS
