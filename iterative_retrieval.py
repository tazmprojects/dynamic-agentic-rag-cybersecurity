
import json
import numpy as np
import faiss
from pathlib import Path
from collections import Counter
from sentence_transformers import SentenceTransformer

# Project paths
BASE_DIR = Path.home() / "cybersecurity_project"
INDEX_FILE = BASE_DIR / "embeddings" / "evidence.index"
MAPPING_FILE = BASE_DIR / "embeddings" / "chunk_mapping.jsonl"

MODEL_NAME = "all-mpnet-base-v2"
TOP_K = 7
FOLLOWUP_K = 3

# Evidence categories to investigate
TARGET_TYPES = ["dns", "http", "connection", "ssl"]

# Load resources
print("Loading FAISS index...")
index = faiss.read_index(str(INDEX_FILE))

print("Loading evidence mapping...")
chunks = []
with open(MAPPING_FILE, "r", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            chunks.append(json.loads(line))

if index.ntotal != len(chunks):
    raise ValueError("FAISS index and evidence mapping sizes do not match.")

print("Loading embedding model...")
model = SentenceTransformer(MODEL_NAME, device="cpu")

print("\nQUERY-GUIDED ITERATIVE RETRIEVAL READY")
print(f"Indexed chunks: {index.ntotal}")
print(f"Evidence categories: {TARGET_TYPES}")


def retrieve(query, allowed_type=None, top_k=TOP_K):
    """Retrieve semantically similar evidence, optionally by type."""

    vector = model.encode(
        [query],
        convert_to_numpy=True,
        normalize_embeddings=True
    ).astype("float32")

    # Search the complete index
    scores, indices = index.search(vector, index.ntotal)

    results = []

    for score, idx in zip(scores[0], indices[0]):
        if idx < 0:
            continue

        chunk = chunks[int(idx)]

        if allowed_type and chunk["evidence_type"] != allowed_type:
            continue

        results.append((float(score), int(idx), chunk))

        if len(results) >= top_k:
            break

    return results


def display_results(title, results):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)

    for rank, (score, idx, chunk) in enumerate(results, 1):
        print(f"\nRank: {rank} | Similarity: {score:.4f}")
        print(f"Dataset: {chunk['dataset']}")
        print(f"Evidence Type: {chunk['evidence_type']}")
        print(f"Chunk ID: {chunk['chunk_id']}")
        print(f"Timestamp: {chunk['timestamp_start']}")
        print(f"Evidence: {chunk['text']}")


while True:
    original_query = input(
        "\nInvestigation query (or 'exit'): "
    ).strip()

    if original_query.lower() == "exit":
        break

    if not original_query:
        continue

    # Stage 1: Initial retrieval
    initial_results = retrieve(original_query)

    display_results("INITIAL RETRIEVAL", initial_results)

    combined_results = list(initial_results)
    retrieved_ids = {item[2]["chunk_id"] for item in initial_results}

    found_types = {
        item[2]["evidence_type"] for item in initial_results
    }

    print("\nInitial evidence coverage:")
    print(dict(Counter(item[2]["evidence_type"] for item in initial_results)))

    # Stage 2: Identify missing evidence categories
    missing_types = [
        category for category in TARGET_TYPES
        if category not in found_types
    ]

    print("\nMissing evidence categories:", missing_types)

    # Stage 3: Query-guided follow-up retrieval
    for iteration, category in enumerate(missing_types, 1):

        followup_query = (
            f"{original_query} "
            f"Find relevant {category} evidence, including "
            f"related hosts, network activity, and indicators."
        )

        print("\n" + "-" * 80)
        print(f"ITERATION {iteration}: TARGETING {category.upper()}")
        print("Follow-up query:", followup_query)

        new_results = retrieve(
            followup_query,
            allowed_type=category,
            top_k=FOLLOWUP_K
        )

        added = []

        for result in new_results:
            chunk_id = result[2]["chunk_id"]

            if chunk_id not in retrieved_ids:
                combined_results.append(result)
                retrieved_ids.add(chunk_id)
                added.append(result)

        display_results(
            f"NEW {category.upper()} EVIDENCE",
            added
        )

        if not added:
            print(f"No new {category} chunks were added.")

    # Stage 4: Combined evidence
    print("\n" + "=" * 80)
    print("FINAL COMBINED EVIDENCE SUMMARY")
    print("=" * 80)

    print("Initial results:", len(initial_results))
    print("Total unique results:", len(combined_results))
    print(
        "Evidence type coverage:",
        dict(Counter(
            item[2]["evidence_type"] for item in combined_results
        ))
    )

    print(
        "Datasets covered:",
        sorted(set(item[2]["dataset"] for item in combined_results))
    )

    print("\nIterative retrieval completed.")
