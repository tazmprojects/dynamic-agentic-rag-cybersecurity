import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
ZEEK_DIR = BASE_DIR / "zeek_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "zeek" / "files"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_zeek_log(filepath):
    fields = []

    with filepath.open("r", encoding="utf-8") as infile:
        for line in infile:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                continue

            if line.startswith("#") or not line.strip():
                continue

            values = line.rstrip("\n").split("\t")

            if not fields or len(values) != len(fields):
                continue

            yield dict(zip(fields, values))


for dataset_dir in ZEEK_DIR.iterdir():
    if not dataset_dir.is_dir():
        continue

    files_log = dataset_dir / "files.log"

    if not files_log.exists():
        print(f"Skipping {dataset_dir.name}: files.log not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_files.jsonl"
    record_count = 0

    with output_file.open("w", encoding="utf-8") as outfile:
        for record in parse_zeek_log(files_log):

            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": record.get("ts"),
                "file_id": record.get("fuid"),
                "uid": record.get("uid"),
                "src_ip": record.get("id.orig_h"),
                "src_port": record.get("id.orig_p"),
                "dest_ip": record.get("id.resp_h"),
                "dest_port": record.get("id.resp_p"),
                "source": record.get("source"),
                "mime_type": record.get("mime_type"),
                "filename": record.get("filename"),
                "seen_bytes": record.get("seen_bytes"),
                "total_bytes": record.get("total_bytes"),
                "missing_bytes": record.get("missing_bytes"),
                "timedout": record.get("timedout"),
                "md5": record.get("md5"),
                "sha1": record.get("sha1"),
                "sha256": record.get("sha256"),
                "extracted": record.get("extracted"),
                "extracted_size": record.get("extracted_size")
            }

            outfile.write(json.dumps(evidence) + "\n")
            record_count += 1

    print(f"{dataset_dir.name}: {record_count} file records extracted")

print("\nQ5 file evidence extraction completed.")
