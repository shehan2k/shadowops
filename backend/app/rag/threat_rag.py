from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from typing import Any, Callable
from urllib import request
import uuid

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

EmbeddingFn = Callable[[list[str]], list[list[float]]]


@dataclass
class ThreatDocument:
    doc_id: str
    title: str
    text: str
    source: str = "playbook"
    mitre_id: str = ""
    metadata: dict[str, Any] | None = None


def local_hash_embed(texts: list[str], dim: int = 384) -> list[list[float]]:
    """Deterministic unit-norm bag-of-ngrams embedding for fast/offline use."""
    vectors: list[list[float]] = []
    for text in texts:
        vec = [0.0] * dim
        tokens = text.lower().split()
        if not tokens:
            vectors.append(vec)
            continue
        for tok in tokens:
            digest = hashlib.sha256(tok.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % dim
            sign = 1.0 if (digest[4] % 2 == 0) else -1.0
            vec[idx] += sign
        norm = sum(v * v for v in vec) ** 0.5
        if norm > 0:
            vec = [v / norm for v in vec]
        vectors.append(vec)
    return vectors


def ollama_embed_fn(
    model: str | None = None,
    base_url: str | None = None,
    fallback_dim: int = 384,
    allow_hash_fallback: bool = True,
) -> EmbeddingFn:
    """Embed texts via Ollama /api/embed; optionally fall back to local_hash_embed."""
    model_name = model or os.getenv("OLLAMA_EMBED_MODEL", "llama3.2:1b")
    ollama_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip("/")

    def _embed(texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        payload = json.dumps({"model": model_name, "input": texts}).encode("utf-8")
        req = request.Request(
            f"{ollama_url}/api/embed",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                embeddings = data.get("embeddings")
                if isinstance(embeddings, list) and len(embeddings) == len(texts):
                    return [[float(x) for x in row] for row in embeddings]
        except Exception as exc:
            if not allow_hash_fallback:
                raise RuntimeError(f"Ollama embedding failed for model '{model_name}': {exc}") from exc
        return local_hash_embed(texts, dim=fallback_dim)

    return _embed


def build_embed_fn(
    backend: str | None = None,
    dim: int | None = None,
) -> EmbeddingFn:
    """Single source of truth for embedding functions across ingestion and retrieval."""
    mode = (backend or os.getenv("RAG_EMBED_BACKEND", "hash")).strip().lower()
    target_dim = int(dim or os.getenv("RAG_EMBED_DIM", "384"))

    if mode == "ollama":
        return ollama_embed_fn(fallback_dim=target_dim, allow_hash_fallback=False)
    return lambda texts: local_hash_embed(texts, dim=target_dim)


class ThreatRagEngine:
    """Qdrant-backed retrieval engine for ShadowOps threat playbooks and artifacts."""

    def __init__(
        self,
        qdrant_url: str | None = None,
        collection_name: str = "shadowops_threat_rag",
        embed_fn: EmbeddingFn | None = None,
        recreate_on_dim_mismatch: bool = True,
    ) -> None:
        self.url = qdrant_url or os.getenv("QDRANT_URL", "http://localhost:6333")
        self.collection_name = collection_name
        self.embed_fn = embed_fn or build_embed_fn()
        self.recreate_on_dim_mismatch = recreate_on_dim_mismatch
        self.client = QdrantClient(url=self.url)

    def _existing_vector_size(self) -> int | None:
        if not self.client.collection_exists(self.collection_name):
            return None
        info = self.client.get_collection(self.collection_name)
        vectors_cfg = info.config.params.vectors
        if hasattr(vectors_cfg, "size"):
            return int(vectors_cfg.size)
        if isinstance(vectors_cfg, dict) and vectors_cfg:
            first_cfg = next(iter(vectors_cfg.values()))
            return int(getattr(first_cfg, "size", 0))
        return None

    def ensure_collection(self, vector_size: int) -> None:
        existing_size = self._existing_vector_size()
        if existing_size is None:
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
            )
            return

        if existing_size != vector_size:
            if self.recreate_on_dim_mismatch:
                self.client.delete_collection(self.collection_name)
                self.client.create_collection(
                    collection_name=self.collection_name,
                    vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
                )
            else:
                raise ValueError(
                    f"Qdrant collection '{self.collection_name}' has dim={existing_size}, "
                    f"but embedding produced dim={vector_size}."
                )

    @staticmethod
    def _point_id(doc_id: str, chunk_idx: int) -> str:
        name = f"{doc_id}::chunk::{chunk_idx}"
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, name))

    @staticmethod
    def _chunk_text(text: str, chunk_size: int = 600, overlap: int = 80) -> list[str]:
        cleaned = " ".join(text.split())
        if not cleaned:
            return []
        if len(cleaned) <= chunk_size:
            return [cleaned]
        chunks: list[str] = []
        step = max(1, chunk_size - overlap)
        for start in range(0, len(cleaned), step):
            part = cleaned[start : start + chunk_size].strip()
            if part:
                chunks.append(part)
            if start + chunk_size >= len(cleaned):
                break
        return chunks

    def ingest_documents(self, docs: list[ThreatDocument]) -> int:
        all_chunks: list[str] = []
        chunk_meta: list[dict[str, Any]] = []

        for doc in docs:
            parts = self._chunk_text(doc.text)
            for idx, part in enumerate(parts):
                all_chunks.append(part)
                chunk_meta.append(
                    {
                        "doc_id": doc.doc_id,
                        "chunk_idx": idx,
                        "title": doc.title,
                        "source": doc.source,
                        "mitre_id": doc.mitre_id,
                        "text": part,
                        "metadata": doc.metadata or {},
                    }
                )

        if not all_chunks:
            return 0

        vectors = self.embed_fn(all_chunks)
        self.ensure_collection(vector_size=len(vectors[0]))

        points = [
            PointStruct(
                id=self._point_id(meta["doc_id"], meta["chunk_idx"]),
                vector=vec,
                payload=meta,
            )
            for vec, meta in zip(vectors, chunk_meta)
        ]

        self.client.upsert(collection_name=self.collection_name, points=points)
        return len(points)

    def retrieve(self, query: str, top_k: int = 4) -> list[dict[str, Any]]:
        query_vecs = self.embed_fn([query])
        if not query_vecs:
            return []
        self.ensure_collection(vector_size=len(query_vecs[0]))

        results = self.client.query_points(
            collection_name=self.collection_name,
            query=query_vecs[0],
            limit=top_k,
            with_payload=True,
        )

        hits: list[dict[str, Any]] = []
        for pt in results.points:
            payload = pt.payload or {}
            hits.append(
                {
                    "score": float(pt.score) if pt.score is not None else 0.0,
                    "doc_id": payload.get("doc_id", ""),
                    "title": payload.get("title", ""),
                    "source": payload.get("source", ""),
                    "mitre_id": payload.get("mitre_id", ""),
                    "text": payload.get("text", ""),
                    "metadata": payload.get("metadata", {}),
                }
            )
        return hits

    def format_context(self, query: str, top_k: int = 4) -> str:
        hits = self.retrieve(query=query, top_k=top_k)
        if not hits:
            return "No matching threat context found."
        lines: list[str] = []
        for i, h in enumerate(hits, start=1):
            tag = f" [{h['mitre_id']}]" if h["mitre_id"] else ""
            lines.append(
                f"{i}. ({h['score']:.3f}) {h['title']}{tag} ({h['source']}): {h['text']}"
            )
        return "\n".join(lines)