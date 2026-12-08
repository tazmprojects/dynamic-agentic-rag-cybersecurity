import json
from pathlib import Path
from collections import defaultdict

BASE = Path.home() / "cybersecurity_project" / "evidence"
OUT = BASE / "correlated" / "zeek"
OUT.mkdir(parents=True, exist_ok=True)

LOG_TYPES = ["conn", "http", "files", "ssl"]

def load_jsonl(path):
    records = []
    if not path.exists():
        return records

    with path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records

def index_by_uid(records):
    indexed = defaultdict(list)
    for record in records:
        uid = record.get("uid")
        if uid:
            indexed[uid].append(record)
    return indexed

datasets = sorted(
    path.stem.replace("_conn", "")
    for path in (BASE / "zeek" / "conn").glob("*_conn.jsonl")
)

total_groups = 0

for dataset in datasets:
    loaded = {}

    for log_type in LOG_TYPES:
        path = BASE / "zeek" / log_type / f"{dataset}_{log_type}.jsonl"
        loaded[log_type] = load_jsonl(path)

    indexed = {
        log_type: index_by_uid(records)
        for log_type, records in loaded.items()
    }

    all_uids = set()
    for records_by_uid in indexed.values():
        all_uids.update(records_by_uid.keys())

    output_path = OUT / f"{dataset}_correlated.jsonl"
    dataset_groups = 0

    with output_path.open("w") as f:
        for uid in sorted(all_uids):
            group = {
                "dataset": dataset,
                "uid": uid,
                "connection": indexed["conn"].get(uid, []),
                "http": indexed["http"].get(uid, []),
                "files": indexed["files"].get(uid, []),
                "ssl": indexed["ssl"].get(uid, [])
            }

            f.write(json.dumps(group) + "\n")
            dataset_groups += 1

    total_groups += dataset_groups

    print(
        f"{dataset}: {dataset_groups} UID groups "
        f"-> {output_path}"
    )

print(f"\nTotal correlated UID groups: {total_groups}")
print(f"Output directory: {OUT}")
