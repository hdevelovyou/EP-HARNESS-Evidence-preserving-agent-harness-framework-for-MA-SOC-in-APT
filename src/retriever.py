import json
import os
from functools import lru_cache
from pathlib import Path

import numpy as np
from sentence_transformers import SentenceTransformer


DEFAULT_MODEL = "all-MiniLM-L6-v2"
SRC_DIR = Path(__file__).resolve().parent
DATA_DIR = SRC_DIR.parent / "data"
DEFAULT_DB_PATH = SRC_DIR / "chroma_db"


@lru_cache(maxsize=2)
def _load_embedding_model(model_name):
    return SentenceTransformer(model_name)


def _encode_normalized(model, texts, batch_size=64):
    vecs = np.asarray(
        model.encode(list(texts), batch_size=batch_size, show_progress_bar=False),
        dtype=np.float32,
    )
    if vecs.ndim == 1:
        vecs = vecs.reshape(1, -1)
    norms = np.linalg.norm(vecs, axis=1, keepdims=True)
    return vecs / np.maximum(norms, 1e-12)


def _format_cve(cve):
    return (
        f"\nCVE ID: {cve['id']}\n"
        f"Description: {cve['text']}\n"
        f"CWE: {cve['cwe']}\n"
        f"Severity: {cve['severity']}\n"
    )


def _format_attack(atk):
    return (
        f"\nTechnique ID: {atk['id']}\n"
        f"Name: {atk['name']}\n"
        f"Tactics: {', '.join(atk.get('tactics', []))}\n"
        f"Description: {atk['text']}\n"
    )


def _load_threat_intel_corpus(data_dir):
    base = Path(data_dir)
    with open(base / "cleanNVD_cve.json", "r", encoding="utf-8") as f:
        cve_data = json.load(f)
    with open(base / "mitre_attack_dataset.json", "r", encoding="utf-8") as f:
        attack_data = json.load(f)

    documents = []
    metadatas = []
    ids = []

    for i, cve in enumerate(cve_data):
        documents.append(_format_cve(cve))
        metadatas.append({"type": "cve"})
        ids.append(f"cve_{i}")

    cve_count = len(cve_data)

    for atk in attack_data:
        documents.append(_format_attack(atk))
        metadatas.append({
            "type": "attack",
            "technique_id": atk["id"],
            "name": atk["name"],
            "tactics": ",".join(atk.get("tactics", [])),
            "platforms": ",".join(atk.get("platforms", [])),
            "is_subtechnique": bool(atk.get("is_subtechnique", False)),
        })
        ids.append(f"attack_{atk['id'].replace('.', '_')}")

    attack_count = len(attack_data)
    indices_by_type = {
        "cve": np.arange(0, cve_count, dtype=np.int64),
        "attack": np.arange(cve_count, cve_count + attack_count, dtype=np.int64),
    }
    return documents, metadatas, ids, cve_count, attack_count, indices_by_type


def _matches_where(meta, where):
    if not where:
        return True
    if "$and" in where:
        return all(_matches_where(meta, clause) for clause in where["$and"])
    if "$or" in where:
        return any(_matches_where(meta, clause) for clause in where["$or"])
    for key, expected in where.items():
        actual = meta.get(key)
        if isinstance(expected, dict):
            if "$eq" in expected and actual != expected["$eq"]:
                return False
            if "$ne" in expected and actual == expected["$ne"]:
                return False
            if "$in" in expected and actual not in expected["$in"]:
                return False
            if "$nin" in expected and actual in expected["$nin"]:
                return False
        else:
            if actual != expected:
                return False
    return True


class _NumpyThreatIntelIndex:
    """In-process NumPy vector index replacing ChromaDB Rust bindings on Windows Python 3.8."""

    def __init__(self, documents, metadatas, ids, embeddings, indices_by_type):
        self.documents = documents
        self.metadatas = metadatas
        self.ids = ids
        self.embeddings = embeddings
        self.indices_by_type = indices_by_type

    def count(self):
        return len(self.documents)

    def _candidate_indices(self, where):
        if not where:
            return None
        if (
            isinstance(where, dict)
            and len(where) == 1
            and "type" in where
            and not isinstance(where["type"], dict)
        ):
            return self.indices_by_type.get(where["type"], np.empty(0, dtype=np.int64))
        matched = [i for i, meta in enumerate(self.metadatas) if _matches_where(meta, where)]
        return np.asarray(matched, dtype=np.int64)

    def search_vectors(self, query_vecs, n_results=3, where=None):
        q_count = int(query_vecs.shape[0])
        if q_count == 0:
            return {"documents": [], "metadatas": [], "distances": [], "ids": []}

        cand_idx = self._candidate_indices(where)
        doc_vecs = self.embeddings if cand_idx is None else self.embeddings[cand_idx]
        m_count = int(doc_vecs.shape[0])
        if m_count == 0 or int(n_results) <= 0:
            return {
                "documents": [[] for _ in range(q_count)],
                "metadatas": [[] for _ in range(q_count)],
                "distances": [[] for _ in range(q_count)],
                "ids": [[] for _ in range(q_count)],
            }

        # Squared L2 distance on L2-normalized vectors matches ChromaDB's default L2 space.
        sims = np.matmul(query_vecs, doc_vecs.T)
        dists = np.maximum(0.0, 2.0 - 2.0 * sims)
        k = min(int(n_results), m_count)

        out_docs = []
        out_metas = []
        out_dists = []
        out_ids = []

        for q_idx in range(q_count):
            row = dists[q_idx]
            if k < m_count:
                part = np.argpartition(row, k - 1)[:k]
                top_local = part[np.argsort(row[part], kind="mergesort")]
            else:
                top_local = np.argsort(row, kind="mergesort")

            q_docs = []
            q_metas = []
            q_dists = []
            q_ids = []
            for local_i in top_local:
                local_int = int(local_i)
                global_i = local_int if cand_idx is None else int(cand_idx[local_int])
                q_docs.append(self.documents[global_i])
                q_metas.append(dict(self.metadatas[global_i]))
                q_dists.append(float(row[local_int]))
                q_ids.append(self.ids[global_i])

            out_docs.append(q_docs)
            out_metas.append(q_metas)
            out_dists.append(q_dists)
            out_ids.append(q_ids)

        return {
            "documents": out_docs,
            "metadatas": out_metas,
            "distances": out_dists,
            "ids": out_ids,
        }

    def query(self, query_embeddings, n_results=3, where=None):
        vecs = np.asarray(query_embeddings, dtype=np.float32)
        if vecs.ndim == 1:
            vecs = vecs.reshape(1, -1)
        norms = np.linalg.norm(vecs, axis=1, keepdims=True)
        vecs = vecs / np.maximum(norms, 1e-12)
        return self.search_vectors(vecs, n_results=n_results, where=where)


def _resolve_cache_file(db_path, collection_name):
    p = Path(db_path).resolve()
    if p.suffix.lower() == ".npz":
        return p
    return p / f"{collection_name}_vectors.npz"


@lru_cache(maxsize=8)
def _load_collection(db_path, collection_name, model_name=DEFAULT_MODEL, data_dir=None):
    resolved_data_dir = str(Path(data_dir or DATA_DIR).resolve())
    documents, metadatas, ids, cve_count, attack_count, indices_by_type = _load_threat_intel_corpus(
        resolved_data_dir
    )
    cache_file = _resolve_cache_file(db_path, collection_name)
    embeddings = None

    if cache_file.is_file():
        try:
            with np.load(str(cache_file), allow_pickle=False) as cached:
                emb = cached["embeddings"]
                c_cnt = int(cached["cve_count"])
                a_cnt = int(cached["attack_count"])
                if (
                    emb.ndim == 2
                    and emb.shape[0] == len(documents)
                    and c_cnt == cve_count
                    and a_cnt == attack_count
                ):
                    embeddings = np.asarray(emb, dtype=np.float32)
        except Exception:
            embeddings = None

    if embeddings is None:
        model = _load_embedding_model(model_name)
        embeddings = _encode_normalized(model, documents, batch_size=128)
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = cache_file.with_name(f"{cache_file.stem}.tmp.npz")
        np.savez(
            str(tmp_file),
            embeddings=embeddings,
            cve_count=np.int64(cve_count),
            attack_count=np.int64(attack_count),
        )
        os.replace(str(tmp_file), str(cache_file))

    return _NumpyThreatIntelIndex(
        documents=documents,
        metadatas=metadatas,
        ids=ids,
        embeddings=embeddings,
        indices_by_type=indices_by_type,
    )


class Retriever:
    def __init__(self, db_path=None, collection_name="threat_intel", model_name=DEFAULT_MODEL):
        """Initialize Threat Intelligence Retriever (NumPy + SentenceTransformer)."""
        if db_path is None:
            db_path = DEFAULT_DB_PATH

        self.db_path = str(Path(db_path).resolve())
        self.model_name = model_name
        self.model = _load_embedding_model(model_name)
        self.collection = _load_collection(self.db_path, collection_name, model_name)

    def search(self, query, n_results=3, where=None):
        """Search threat intelligence database."""
        return self.search_batch([query], n_results=n_results, where=where)

    def search_batch(self, queries, n_results=3, where=None):
        """Embed and retrieve multiple behavior queries in a single batch."""
        query_list = list(queries or [])
        if not query_list:
            return {"documents": [], "metadatas": [], "distances": [], "ids": []}
        query_vecs = _encode_normalized(self.model, query_list, batch_size=32)
        return self.collection.search_vectors(query_vecs, n_results=n_results, where=where)

    def pretty_print(self, results):
        """Pretty print search results."""
        docs = results.get("documents", [[]])[0]
        metas = results.get("metadatas", [[]])[0]

        for i, (doc, meta) in enumerate(zip(docs, metas)):
            print(f"\n===== RESULT {i+1} =====")
            print(f"Type: {meta.get('type')}")
            print(doc)


if __name__ == "__main__":
    retriever = Retriever()
    while True:
        query = input("\nEnter query: ")

        if query.lower() in ["exit", "quit"]:
            break

        results = retriever.search(query)
        retriever.pretty_print(results)
