import numpy as np
import faiss
import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
EMBEDDINGS_FILE = BASE_DIR / "embeddings" / "evidence_embeddings.npy"
MAPPING_FILE = BASE_DIR / "embeddings" / "chunk_mapping.jsonl"
INDEX_FILE = BASE_DIR / "embeddings" / "evidence.index"

print("Loading embeddings...")
embeddings = np.load(EMBEDDINGS_FILE).astype("float32")

dimension = embeddings.shape[1]

print(f"Embedding count: {embeddings.shape[0]}")
print(f"Dimension: {dimension}")

# Exact inner-product index
index = faiss.IndexFlatIP(dimension)

print("Adding vectors to FAISS...")
index.add(embeddings)

print(f"FAISS index size: {index.ntotal}")

# Save index
faiss.write_index(index, str(INDEX_FILE))

# Verify mapping count
with open(MAPPING_FILE, "r", encoding="utf-8") as f:
    mapping_count = sum(1 for line in f if line.strip())

print("\nFAISS index created successfully.")
print(f"Index saved: {INDEX_FILE}")
print(f"Vectors indexed: {index.ntotal}")
print(f"Mapping records: {mapping_count}")
print(f"Index dimension: {index.d}")
