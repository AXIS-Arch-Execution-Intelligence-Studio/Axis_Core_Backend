"""Text -> 384 numbers. Same meaning => close numbers.

Real model: ibm-granite/granite-embedding-small-english-r2 (the RAG back-end's model) through fastembed (ONNX, CPU only, no GPU, no API cost).
EMBEDDER=hash is a deterministic fake used by tests (word-hash bag of words), NOT for production.
"""
import hashlib
import math
import re
import threading

from .config import get_settings

DIM = 384
MODEL_NAME = "ibm-granite/granite-embedding-small-english-r2"   # stored in knowledge_node.embedding_model; a query needs no instruction prefix
_lock = threading.Lock()
_model = None


def _hash_embed(text: str) -> list[float]:
    v = [0.0] * DIM
    for tok in re.findall(r"[a-z0-9]+", text.lower()):
        h = int.from_bytes(hashlib.md5(tok.encode()).digest()[:4], "big")
        v[h % DIM] += 1.0
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def embed_many(texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    if get_settings().embedder == "hash":
        return [_hash_embed(t) for t in texts]
    global _model
    with _lock:
        if _model is None:
            from fastembed import TextEmbedding  # imported late: it is heavy

            _model = TextEmbedding(model_name=MODEL_NAME)
    return [list(map(float, e)) for e in _model.embed(texts)]  # already L2-normalised


def embed_one(text: str) -> list[float]:
    return embed_many([text])[0]
