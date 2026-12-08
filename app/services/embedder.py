from __future__ import annotations

from functools import lru_cache
from typing import List, Sequence

from sentence_transformers import SentenceTransformer

from app.config import get_settings


@lru_cache(maxsize=1)
def get_model() -> SentenceTransformer:
    settings = get_settings()
    return SentenceTransformer(settings.embedding_model)


def embed_text(text: str) -> List[float]:
    model = get_model()
    vec = model.encode(text, normalize_embeddings=True, convert_to_numpy=True)
    return vec.tolist()


def embed_texts(texts: Sequence[str]) -> List[List[float]]:
    if not texts:
        return []
    model = get_model()
    vecs = model.encode(
        list(texts),
        normalize_embeddings=True,
        convert_to_numpy=True,
        batch_size=32,
        show_progress_bar=False,
    )
    return [v.tolist() for v in vecs]
