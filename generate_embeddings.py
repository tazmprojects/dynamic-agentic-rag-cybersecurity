import json
import numpy as np
from pathlib import Path
from sentence_transformers import SentenceTransformer

BASE_DIR = Path.home() / "cybersecurity_project"
CHUNK_FILE = BASE_DIR / "semantic_chunks" / "evidence_chunks.jsonl"
OUTPUT_DIR = BASE_DIR / "embeddings"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

EMBEDDINGS_FILE = OUTPUT_DIR / "evidence_embeddings.npy"
MAPPING_FILE = OUTPUT_DIR / "chunk_mapping.jsonl"

MODEL_NAME = "all-mpnet-base-v2"
BATCH_SIZE = 32

print("Loading evidence chunks...")

chunks = []
with open(CHUNK_FILE, "r", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            chunks.append(json.loads(line))

print(f"Loaded {len(chunks)} chunks.")

texts = [chunk["text"] for chunk in chunks]

print(f"Loading embedding model: {MODEL_NAME}")
model = SentenceTransformer(MODEL_NAME, device="cpu")

print("Generating embeddings...")

embeddings = model.encode(
    texts,
    batch_size=BATCH_SIZE,
    show_progress_bar=True,
    convert_to_numpy=True,
    normalize_embeddings=True
)

embeddings = np.asarray(embeddings, dtype="float32")

print("Embedding generation completed.")
print(f"Embedding shape: {embeddings.shape}")

np.save(EMBEDDINGS_FILE, embeddings)

with open(MAPPING_FILE, "w", encoding="utf-8") as f:
    for chunk in chunks:
        mapping = {
            "chunk_id": chunk["chunk_id"],
            "dataset": chunk["dataset"],
            "evidence_type": chunk["evidence_type"],
            "source_file": chunk["source_file"],
            "record_id": chunk["record_id"],
            "timestamp_start": chunk["timestamp_start"],
            "timestamp_end": chunk["timestamp_end"],
            "text": chunk["text"],
            "metadata": chunk["metadata"]
        }
        f.write(json.dumps(mapping, ensure_ascii=False) + "\n")

print(f"Embeddings saved to: {EMBEDDINGS_FILE}")
print(f"Chunk mapping saved to: {MAPPING_FILE}")
print("Stage 5 embedding generation finished.")
