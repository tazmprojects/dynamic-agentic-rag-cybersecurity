import os
import csv

BASE_DIR = os.path.expanduser("~/cybersecurity_project/zeek_logs")
OUTPUT_DIR = os.path.expanduser("~/cybersecurity_project/processed")

os.makedirs(OUTPUT_DIR, exist_ok=True)

datasets = [
    "easy_as_123",
    "lumma",
    "warm_cookie",
    "fake_software_site",
    "redline_stealer",
    "cold_as_ice",
]

inventory = []
summary = []

for dataset in datasets:
    dataset_path = os.path.join(BASE_DIR, dataset)
    dataset_total = 0
    log_count = 0

    for filename in sorted(os.listdir(dataset_path)):
        if not filename.endswith(".log"):
            continue

        filepath = os.path.join(dataset_path, filename)

        with open(filepath, "r", errors="replace") as file:
            records = sum(1 for line in file if not line.startswith("#"))

        inventory.append([dataset, filename, records])
        dataset_total += records
        log_count += 1

    summary.append([dataset, log_count, dataset_total])

with open(os.path.join(OUTPUT_DIR, "zeek_log_inventory.csv"), "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["dataset", "log_type", "record_count"])
    writer.writerows(inventory)

with open(os.path.join(OUTPUT_DIR, "zeek_dataset_summary.csv"), "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["dataset", "number_of_log_types", "total_records"])
    writer.writerows(summary)

print("Zeek inventory created successfully!")
print("Files saved in:", OUTPUT_DIR)
