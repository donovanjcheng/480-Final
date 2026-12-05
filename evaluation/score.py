"""Replay the recorded jobs and print separate held-out and transfer scores."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path

from verifier.order import closeout


def read_csv(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def assess(job, report):
    capture = job / "traffic.pcap"
    if hashlib.sha256(capture.read_bytes()).hexdigest() != (job / "SHA256SUMS").read_text().split()[0]:
        raise ValueError(f"Capture checksum mismatch: {job.name}")
    # Finish producing the evidence report before opening evaluator-only data.
    closeout(capture, job / "assets.csv", job / "order.csv", report)
    key = json.loads((job / "truth.json").read_text())["key"]
    rows = {row["asset"]: row for row in read_csv(report / "assets.csv")}
    writes = defaultdict(list)
    for row in read_csv(report / "writes.csv"):
        writes[row["asset"]].append(row)
    totals = Counter(jobs=1)
    for asset in sorted(key.keys() | rows.keys()):
        expected = key.get(asset, {})
        row = rows.get(asset, {})
        observations = writes[asset]
        labels = expected.get("corroborated", [])
        if len(labels) != len(observations):
            raise ValueError(f"{job.name}/{asset}: expected {len(labels)} observed writes, got {len(observations)}")
        correct_scope = row.get("scope") == expected.get("scope")
        correct = correct_scope and row.get("finding") == expected.get("finding")
        if not observations:
            baseline = "no write observed"
        elif any(w["response"] == "acknowledged" and
                 (not row["target"] or w["requested"] == row["target"]) for w in observations):
            baseline = "change corroborated"
        elif any(w["response"] == "acknowledged" for w in observations):
            baseline = "requested value differs from order"
        else:
            baseline = observations[-1]["response"]
        totals.update(
            assets=1, correct=int(correct),
            baseline_correct=int(correct_scope and baseline == expected.get("finding")),
            covered=int(any(w["before"] and w["after"] for w in observations)),
            unlisted=int(expected.get("scope") == "unlisted"),
            unlisted_found=int(expected.get("scope") == "unlisted" and correct_scope),
            omitted=int(expected.get("finding") == "no write observed"),
            omitted_found=int(expected.get("finding") == "no write observed" and correct),
        )
        for write, corroborated in zip(observations, labels):
            totals.update(writes=1, unsupported_change=int(not corroborated),
                          false_change=int(not corroborated and write["finding"] == "change corroborated"),
                          baseline_false_change=int(not corroborated and write["response"] == "acknowledged"))
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path, help="New directory; includes per-job frame citations")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    job_names = [f"{group}-{n}" for group in ("complete", "partial", "value", "scope", "ambiguous")
                 for n in range(1, 4)]
    job_scores = {name: assess(args.corpus / name, args.output / name) for name in job_names}
    total = Counter()
    for counts in job_scores.values():
        total.update(counts)
    results = {"held_out": total, "transfer": assess(args.corpus / "transfer", args.output / "transfer"),
               "per_job": job_scores}
    (args.output / "scores.json").write_text(json.dumps(results, indent=2) + "\n")
    for group in ("held_out", "transfer"):
        print(group, dict(results[group]))


if __name__ == "__main__":
    main()
