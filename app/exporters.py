import csv
from typing import List, Dict

def write_csv(rows: List[Dict], filename: str) -> str:
    if not rows:
        raise ValueError("No rows to write")
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return filename
