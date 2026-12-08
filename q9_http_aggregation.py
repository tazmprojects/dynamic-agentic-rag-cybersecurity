import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "zeek" / "http"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

groups = defaultdict(lambda: {
    "count": 0,
    "timestamps": [],
    "destination_ips": set(),
    "user_agents": set(),
    "file_ids": set(),
    "mime_types": set()
})

for input_file in INPUT_DIR.glob("*_http.jsonl"):

    with input_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            record = json.loads(line)

            key = (
                record.get("dataset"),
                record.get("src_ip"),
                record.get("host"),
                record.get("method"),
                record.get("uri"),
                record.get("status_code")
            )

            group = groups[key]
            group["count"] += 1

            timestamp = record.get("timestamp")
            if timestamp and timestamp != "-":
                group["timestamps"].append(float(timestamp))

            dest_ip = record.get("dest_ip")
            if dest_ip and dest_ip != "-":
                group["destination_ips"].add(dest_ip)

            user_agent = record.get("user_agent")
            if user_agent and user_agent != "-":
                group["user_agents"].add(user_agent)

            file_id = record.get("response_file_id")
            if file_id and file_id != "-":
                group["file_ids"].add(file_id)

            mime_type = record.get("response_mime_types")
            if mime_type and mime_type != "-":
                group["mime_types"].add(mime_type)


output_file = OUTPUT_DIR / "q9_http_aggregated.jsonl"

with output_file.open("w", encoding="utf-8") as outfile:

    for key, group in groups.items():

        dataset, src_ip, host, method, uri, status_code = key
        timestamps = group["timestamps"]

        summary = {
            "dataset": dataset,
            "src_ip": src_ip,
            "host": host,
            "method": method,
            "uri": uri,
            "status_code": status_code,
            "occurrence_count": group["count"],
            "destination_ips": sorted(group["destination_ips"]),
            "user_agents": sorted(group["user_agents"]),
            "response_file_ids": sorted(group["file_ids"]),
            "response_mime_types": sorted(group["mime_types"]),
            "first_observed": min(timestamps) if timestamps else None,
            "last_observed": max(timestamps) if timestamps else None
        }

        outfile.write(json.dumps(summary) + "\n")

print(f"HTTP groups created: {len(groups)}")
print(f"Output: {output_file}")
print("Q9 HTTP aggregation completed.")
