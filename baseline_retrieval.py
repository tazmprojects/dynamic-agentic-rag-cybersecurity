import json
import numpy as np
import faiss
from pathlib import Path
from sentence_transformers import SentenceTransformer

# Project paths
BASE_DIR = Path.home() / "cybersecurity_project"
INDEX_FILE = BASE_DIR / "embeddings" / "evidence.index"
MAPPING_FILE = BASE_DIR / "embeddings" / "chunk_mapping.jsonl"

# Configuration
MODEL_NAME = "all-mpnet-base-v2"
TOP_K = 7

print("Loading FAISS index...")
index = faiss.read_index(str(INDEX_FILE))

print("Loading evidence mapping...")
chunks = []
with open(MAPPING_FILE, "r", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            chunks.append(json.loads(line))

print("Loading embedding model...")
model = SentenceTransformer(MODEL_NAME, device="cpu")

print("\nBaseline RAG Retrieval Ready.")
print(f"Indexed chunks: {index.ntotal}")
print(f"Mapped chunks: {len(chunks)}")
print(f"Top-K: {TOP_K}")

while True:
    query = input("\nInvestigation query (or 'exit'): ").strip()

    if query.lower() == "exit":
        break

    if not query:
        continue

    query_vector = model.encode(
        [query],
        convert_to_numpy=True,
        normalize_embeddings=True
    ).astype("float32")

    scores, indices = index.search(query_vector, TOP_K)

    print("\n" + "=" * 80)
    print("BASELINE RETRIEVAL RESULTS")
    print("=" * 80)

    for rank, (score, idx) in enumerate(zip(scores[0], indices[0]), start=1):
        chunk = chunks[int(idx)]

        print(f"\nRank: {rank} | Similarity: {score:.4f}")
        print(f"Dataset: {chunk['dataset']}")
        print(f"Evidence Type: {chunk['evidence_type']}")
        print(f"Chunk ID: {chunk['chunk_id']}")
        print(f"Timestamp: {chunk['timestamp_start']}")
        print(f"Evidence: {chunk['text']}")
