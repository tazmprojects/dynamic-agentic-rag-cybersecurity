import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "zeek" / "dns"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

groups = defaultdict(lambda: {
    "count": 0,
    "timestamps": [],
    "answers": set()
})

for input_file in INPUT_DIR.glob("*_dns.jsonl"):

    with input_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            record = json.loads(line)

            key = (
                record.get("dataset"),
                record.get("src_ip"),
                record.get("query"),
                record.get("query_type"),
                record.get("response_code")
            )

            group = groups[key]
            group["count"] += 1

            timestamp = record.get("timestamp")
            if timestamp and timestamp != "-":
                group["timestamps"].append(float(timestamp))

            answer = record.get("answers")
            if answer and answer != "-":
                group["answers"].add(answer)


output_file = OUTPUT_DIR / "q8_dns_aggregated.jsonl"

with output_file.open("w", encoding="utf-8") as outfile:

    for key, group in groups.items():

        dataset, src_ip, query, query_type, response_code = key
        timestamps = group["timestamps"]

        summary = {
            "dataset": dataset,
            "src_ip": src_ip,
            "query": query,
            "query_type": query_type,
            "response_code": response_code,
            "occurrence_count": group["count"],
            "answers": sorted(group["answers"]),
            "first_observed": min(timestamps) if timestamps else None,
            "last_observed": max(timestamps) if timestamps else None
        }

        outfile.write(json.dumps(summary) + "\n")

print(f"DNS groups created: {len(groups)}")
print(f"Output: {output_file}")
print("Q8 DNS aggregation completed.")
