import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
ZEEK_DIR = BASE_DIR / "zeek_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "zeek" / "http"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_zeek_log(filepath):
    fields = []

    with filepath.open("r", encoding="utf-8") as infile:
        for line in infile:
            if line.startswith("#fields"):
                fields = line.strip().split("\t")[1:]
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

    http_file = dataset_dir / "http.log"

    if not http_file.exists():
        print(f"Skipping {dataset_dir.name}: http.log not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_http.jsonl"
    record_count = 0

    with output_file.open("w", encoding="utf-8") as outfile:
        for record in parse_zeek_log(http_file):

            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": record.get("ts"),
                "uid": record.get("uid"),
                "src_ip": record.get("id.orig_h"),
                "src_port": record.get("id.orig_p"),
                "dest_ip": record.get("id.resp_h"),
                "dest_port": record.get("id.resp_p"),
                "method": record.get("method"),
                "host": record.get("host"),
                "uri": record.get("uri"),
                "user_agent": record.get("user_agent"),
                "status_code": record.get("status_code"),
                "status_message": record.get("status_msg"),
                "request_body_length": record.get("request_body_len"),
                "response_body_length": record.get("response_body_len"),
                "request_file_ids": record.get("orig_fuids"),
                "response_file_ids": record.get("resp_fuids"),
                "response_mime_types": record.get("resp_mime_types")
            }

            outfile.write(json.dumps(evidence) + "\n")
            record_count += 1

    print(f"{dataset_dir.name}: {record_count} HTTP records extracted")

print("\nQ4 HTTP extraction completed.")
