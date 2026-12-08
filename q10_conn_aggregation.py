import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "zeek" / "conn"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

groups = defaultdict(lambda: {
    "count": 0,
    "timestamps": [],
    "durations": [],
    "orig_bytes": [],
    "resp_bytes": [],
    "conn_states": set(),
    "services": set(),
    "protocols": set(),
    "uids": set()
})

for input_file in INPUT_DIR.glob("*_conn.jsonl"):

    with input_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            record = json.loads(line)

            key = (
                record.get("dataset"),
                record.get("src_ip"),
                record.get("src_port"),
                record.get("dest_ip"),
                record.get("dest_port"),
                record.get("protocol")
            )

            group = groups[key]
            group["count"] += 1

            timestamp = record.get("timestamp")
            if timestamp and timestamp != "-":
                group["timestamps"].append(float(timestamp))

            duration = record.get("duration")
            if duration and duration != "-":
                group["durations"].append(float(duration))

            orig_bytes = record.get("orig_bytes")
            if orig_bytes and orig_bytes != "-":
                group["orig_bytes"].append(int(orig_bytes))

            resp_bytes = record.get("resp_bytes")
            if resp_bytes and resp_bytes != "-":
                group["resp_bytes"].append(int(resp_bytes))

            conn_state = record.get("conn_state")
            if conn_state and conn_state != "-":
                group["conn_states"].add(conn_state)

            service = record.get("service")
            if service and service != "-":
                group["services"].add(service)

            protocol = record.get("ip_proto")
            if protocol and protocol != "-":
                group["protocols"].add(protocol)

            uid = record.get("uid")
            if uid and uid != "-":
                group["uids"].add(uid)


output_file = OUTPUT_DIR / "q10_conn_aggregated.jsonl"

with output_file.open("w", encoding="utf-8") as outfile:

    for key, group in groups.items():

        dataset, src_ip, src_port, dest_ip, dest_port, proto = key
        timestamps = group["timestamps"]

        summary = {
            "dataset": dataset,
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "proto": proto,
            "occurrence_count": group["count"],
            "connection_states": sorted(group["conn_states"]),
            "services": sorted(group["services"]),
            "ip_protocols": sorted(group["protocols"]),
            "total_orig_bytes": sum(group["orig_bytes"]),
            "total_resp_bytes": sum(group["resp_bytes"]),
            "average_duration": (
                sum(group["durations"]) / len(group["durations"])
                if group["durations"] else None
            ),
            "uids": sorted(group["uids"]),
            "first_observed": min(timestamps) if timestamps else None,
            "last_observed": max(timestamps) if timestamps else None
        }

        outfile.write(json.dumps(summary) + "\n")

print(f"Connection groups created: {len(groups)}")
print(f"Output: {output_file}")
print("Q10 connection aggregation completed.")
