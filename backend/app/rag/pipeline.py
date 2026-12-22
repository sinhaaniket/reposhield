"""RAG pipeline using configurable chunking, Sentence Transformers embeddings, and ChromaDB."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.config.logging import get_logger, log_event
from app.config.settings import Settings, get_settings
from app.models.domain import FailureClass, RetrievedChunk

logger = get_logger(__name__)

# Two embedding configurations benchmarked in evaluation.
DEFAULT_EMBEDDING_CONFIGS: dict[str, str] = {
    "minilm": "sentence-transformers/all-MiniLM-L6-v2",
    "bge_small": "BAAI/bge-small-en-v1.5",
}


@dataclass
class KnowledgeDocument:
    doc_id: str
    title: str
    source: str
    category: str
    cwe_id: str
    ecosystem: str
    content: str
    file_path: str = ""


@dataclass
class DocumentChunk:
    chunk_id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


def _parse_frontmatter(raw_text: str, fallback_title: str) -> tuple[dict[str, str], str]:
    """Parse simple YAML-style ``---`` frontmatter from Markdown documents."""
    if not raw_text.startswith("---"):
        return {"title": fallback_title}, raw_text
    parts = raw_text.split("---", 2)
    if len(parts) < 3:
        return {"title": fallback_title}, raw_text
    meta: dict[str, str] = {}
    for line in parts[1].splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip()
    meta.setdefault("title", fallback_title)
    return meta, parts[2].strip()


def load_knowledge_documents(kb_dir: Path) -> list[KnowledgeDocument]:
    """Load all Markdown and plain text documents from ``kb_dir`` with metadata."""
    docs: list[KnowledgeDocument] = []
    if not kb_dir.is_dir():
        return docs

    for fpath in sorted(kb_dir.rglob("*")):
        if not fpath.is_file() or fpath.suffix.lower() not in (".md", ".txt"):
            continue
        raw = fpath.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            continue
        meta, body = _parse_frontmatter(raw, fallback_title=fpath.stem.replace("_", " ").title())
        doc_id = hashlib.sha256(fpath.name.encode("utf-8")).hexdigest()[:12]
        docs.append(
            KnowledgeDocument(
                doc_id=doc_id,
                title=meta.get("title", fpath.stem),
                source=meta.get("source", fpath.name),
                category=meta.get("category", "general"),
                cwe_id=meta.get("cwe_id", ""),
                ecosystem=meta.get("ecosystem", "general"),
                content=body,
                file_path=str(fpath),
            )
        )
    return docs


def chunk_text(text: str, chunk_size: int = 600, chunk_overlap: int = 100) -> list[str]:
    """Split text into overlapping character windows preferring paragraph/sentence boundaries."""
    cleaned = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not cleaned:
        return []
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be >= 0 and < chunk_size")
    if len(cleaned) <= chunk_size:
        return [cleaned]

    chunks: list[str] = []
    start = 0
    length = len(cleaned)
    while start < length:
        end = min(start + chunk_size, length)
        if end < length:
            # Prefer breaking cleanly on paragraph, newline, or space within the last 25%.
            window = cleaned[start:end]
            min_break = int(chunk_size * 0.75)
            for sep in ("\n\n", "\n", ". ", " "):
                pos = window.rfind(sep)
                if pos >= min_break:
                    end = start + pos + len(sep)
                    break
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= length:
            break
        start = max(end - chunk_overlap, start + 1)
    return chunks


def _collection_name(prefix: str, model_name: str, chunk_size: int, chunk_overlap: int) -> str:
    slug = hashlib.sha256(f"{model_name}|{chunk_size}|{chunk_overlap}".encode()).hexdigest()[:10]
    safe_prefix = re.sub(r"[^a-zA-Z0-9_-]", "_", prefix)[:32]
    return f"{safe_prefix}_{slug}"


class RAGPipeline:
    """ChromaDB + Sentence Transformers semantic retrieval pipeline with source citations."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        embedding_model: str | None = None,
        chunk_size: int | None = None,
        chunk_overlap: int | None = None,
        persist_dir: Path | None = None,
        in_memory: bool = False,
    ) -> None:
        self.settings = settings or get_settings()
        self.embedding_model = embedding_model or self.settings.embedding_model
        self.chunk_size = chunk_size or self.settings.rag_chunk_size
        self.chunk_overlap = chunk_overlap if chunk_overlap is not None else self.settings.rag_chunk_overlap
        self.persist_dir = persist_dir or self.settings.chroma_persist_dir
        self.in_memory = in_memory
        self._embedder: Any | None = None
        self._client: Any | None = None
        self._collection: Any | None = None

    def _get_embedder(self) -> Any:
        if self._embedder is None:
            from sentence_transformers import SentenceTransformer

            self._embedder = SentenceTransformer(self.embedding_model)
        return self._embedder

    def _get_collection(self) -> Any:
        if self._collection is None:
            import chromadb

            if self.in_memory:
                self._client = chromadb.EphemeralClient()
            else:
                self.persist_dir.mkdir(parents=True, exist_ok=True)
                self._client = chromadb.PersistentClient(path=str(self.persist_dir))
            cname = _collection_name(
                self.settings.chroma_collection_prefix,
                self.embedding_model,
                self.chunk_size,
                self.chunk_overlap,
            )
            self._collection = self._client.get_or_create_collection(
                name=cname,
                metadata={"hnsw:space": "cosine", "embedding_model": self.embedding_model},
            )
        return self._collection

    def build_chunks(self, kb_dir: Path | None = None) -> list[DocumentChunk]:
        source_dir = kb_dir or self.settings.knowledge_base_dir
        docs = load_knowledge_documents(source_dir)
        chunks: list[DocumentChunk] = []
        for doc in docs:
            pieces = chunk_text(doc.content, chunk_size=self.chunk_size, chunk_overlap=self.chunk_overlap)
            for idx, piece in enumerate(pieces):
                cid = f"{doc.doc_id}_{idx}"
                chunks.append(
                    DocumentChunk(
                        chunk_id=cid,
                        text=piece,
                        metadata={
                            "doc_id": doc.doc_id,
                            "title": doc.title,
                            "source": doc.source,
                            "category": doc.category,
                            "cwe_id": doc.cwe_id,
                            "ecosystem": doc.ecosystem,
                            "chunk_index": idx,
                        },
                    )
                )
        return chunks

    def ingest(self, kb_dir: Path | None = None, *, force: bool = False) -> int:
        """Ingest knowledge base documents into ChromaDB. Returns chunk count indexed."""
        collection = self._get_collection()
        if not force and collection.count() > 0:
            return int(collection.count())

        chunks = self.build_chunks(kb_dir)
        if not chunks:
            return 0

        embedder = self._get_embedder()
        texts = [c.text for c in chunks]
        embeddings = embedder.encode(texts, normalize_embeddings=True).tolist()

        if force and collection.count() > 0:
            existing = collection.get()
            if existing.get("ids"):
                collection.delete(ids=existing["ids"])

        collection.upsert(
            ids=[c.chunk_id for c in chunks],
            documents=texts,
            metadatas=[c.metadata for c in chunks],
            embeddings=embeddings,
        )
        log_event(
            logger,
            20,
            "RAG knowledge base ingested",
            embedding_model=self.embedding_model,
            chunk_count=len(chunks),
            chunk_size=self.chunk_size,
            chunk_overlap=self.chunk_overlap,
        )
        return len(chunks)

    def retrieve(
        self,
        query: str,
        *,
        top_k: int | None = None,
        cwe_filter: str | None = None,
    ) -> list[RetrievedChunk]:
        """Retrieve semantically relevant security guidance chunks with source references."""
        if not query or not query.strip():
            return []
        k = top_k or self.settings.rag_top_k
        try:
            collection = self._get_collection()
            if collection.count() == 0:
                self.ingest()
            if collection.count() == 0:
                return []

            embedder = self._get_embedder()
            q_vec = embedder.encode([query], normalize_embeddings=True).tolist()
            kwargs: dict[str, Any] = {
                "query_embeddings": q_vec,
                "n_results": min(k, collection.count()),
            }
            if cwe_filter:
                kwargs["where"] = {"cwe_id": cwe_filter.upper()}

            raw = collection.query(**kwargs)
            # If strict CWE filter returns nothing, retry unfiltered semantic search.
            if cwe_filter and not (raw.get("ids") and raw["ids"][0]):
                kwargs.pop("where", None)
                raw = collection.query(**kwargs)

            ids = (raw.get("ids") or [[]])[0]
            docs = (raw.get("documents") or [[]])[0]
            metas = (raw.get("metadatas") or [[]])[0]
            dists = (raw.get("distances") or [[]])[0]

            results: list[RetrievedChunk] = []
            for cid, doc_text, meta, dist in zip(ids, docs, metas, dists, strict=False):
                # Convert cosine distance (0=identical) into similarity score in [0, 1].
                score = round(max(0.0, min(1.0, 1.0 - float(dist))), 4)
                m = meta or {}
                results.append(
                    RetrievedChunk(
                        doc_id=str(cid),
                        source=str(m.get("source", "")),
                        title=str(m.get("title", "")),
                        category=str(m.get("category", "")),
                        cwe_id=str(m.get("cwe_id", "")),
                        ecosystem=str(m.get("ecosystem", "")),
                        content=str(doc_text),
                        score=score,
                        query=query,
                    )
                )
            return results
        except Exception as exc:  # noqa: BLE001
            log_event(
                logger,
                30,
                "RAG retrieval failed",
                error_message=f"{type(exc).__name__}: {exc}",
                failure_class=FailureClass.RAG_RETRIEVAL_FAILURE.value,
                query=query[:120],
            )
            return []


def compare_embedding_configs(
    queries: list[dict[str, Any]],
    *,
    settings: Settings | None = None,
    configs: dict[str, str] | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Compare retrieval quality (Hit@K, Recall@K, MRR) across at least two embedding models.

    Each query item should have ``{"query": str, "expected_cwe": str}``.
    """
    cfg = settings or get_settings()
    model_map = configs or DEFAULT_EMBEDDING_CONFIGS
    results: dict[str, Any] = {}

    for label, model_name in model_map.items():
        rag = RAGPipeline(settings=cfg, embedding_model=model_name, in_memory=True)
        chunk_count = rag.ingest(force=True)
        hits = 0
        mrr_sum = 0.0
        per_query: list[dict[str, Any]] = []

        for q in queries:
            expected_cwe = str(q.get("expected_cwe", "")).upper()
            retrieved = rag.retrieve(str(q["query"]), top_k=top_k)
            rank = 0
            for idx, ch in enumerate(retrieved, start=1):
                if ch.cwe_id.upper() == expected_cwe:
                    rank = idx
                    break
            if rank > 0:
                hits += 1
                mrr_sum += 1.0 / rank
            per_query.append(
                {
                    "query": q["query"],
                    "expected_cwe": expected_cwe,
                    "hit": rank > 0,
                    "rank": rank,
                    "top_cwes": [c.cwe_id for c in retrieved],
                }
            )

        total = max(len(queries), 1)
        results[label] = {
            "embedding_model": model_name,
            "chunk_count": chunk_count,
            "top_k": top_k,
            "hit_at_k": round(hits / total, 4),
            "mrr": round(mrr_sum / total, 4),
            "queries_evaluated": len(queries),
            "details": per_query,
        }
    return results
