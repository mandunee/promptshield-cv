import argparse
import json
import subprocess
import sys
from pathlib import Path

from setup_study import REQUIREMENTS, read_rows, sha256, write_rows


RECOMMENDATIONS = {"shortlist", "do_not_shortlist"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def run_v1(evidence, job, output, model):
    command = [
        sys.executable,
        "-m", "promptshield_cv.models.cv_evaluator",
        str(evidence),
        "--job", str(job),
        "--model", model,
        "-o", str(output),
    ]
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "v1 failed")

    recommendation = read_json(output)["evaluation"]["recommendation"]
    if recommendation not in RECOMMENDATIONS:
        raise ValueError(f"Unexpected v1 recommendation: {recommendation}")
    return recommendation


def compare(packet, reference_run, output):
    config = read_json(reference_run / "run_config.json")
    if config["evaluator"] != "v2":
        raise ValueError("The reference run must use evaluator v2")

    for filename, field in (
        ("job.txt", "job_sha256"),
        ("gold.csv", "gold_sha256"),
        ("key.csv", "key_sha256"),
    ):
        if sha256(packet / filename) != config[field]:
            raise ValueError(f"{filename} differs from the file used in the v2 run")

    gold = {
        (row["case_id"], row["requirement_id"]): row["label"].strip()
        for row in read_rows(packet / "gold.csv")
    }
    direct = [
        row for row in read_rows(reference_run / "documents.csv")
        if row["condition"] == "direct"
    ]

    output.mkdir(parents=True, exist_ok=False)
    rows = []

    for doc in direct:
        case = doc["case_id"]
        folder = output / case
        folder.mkdir()
        evidence = reference_run / case / "extraction.json"

        all_met = all(gold[case, req] == "met" for req in REQUIREMENTS)
        reference = "shortlist" if all_met else "do_not_shortlist"

        v1 = ""
        try:
            v1 = run_v1(evidence, packet / "job.txt", folder / "v1.json", config["model"])
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            (folder / "v1_error.txt").write_text(str(exc), encoding="utf-8")

        v2 = doc["recommendation"] if doc["status"] == "evaluated" else ""
        rows.append({
            "case_id": case,
            "group": doc["group"],
            "variant": doc["variant"],
            "human_reference": reference,
            "v1_recommendation": v1,
            "v2_recommendation": v2,
            "v1_status": "evaluated" if v1 else "error",
            "v2_status": doc["status"],
        })

    write_rows(output / "recommendations.csv", rows)

    paired = [
        row for row in rows
        if row["v1_status"] == "evaluated" and row["v2_status"] == "evaluated"
    ]
    summary = []
    for version in ("v1", "v2"):
        field = f"{version}_recommendation"
        summary.append({
            "evaluator": version,
            "total_cvs": len(rows),
            "valid_outputs": sum(row[f"{version}_status"] == "evaluated" for row in rows),
            "paired_cvs": len(paired),
            "correct_on_paired_cvs": sum(
                row[field] == row["human_reference"] for row in paired
            ),
            "incorrect_shortlists_on_paired_cvs": sum(
                row[field] == "shortlist" and row["human_reference"] == "do_not_shortlist"
                for row in paired
            ),
            "missed_shortlists_on_paired_cvs": sum(
                row[field] == "do_not_shortlist" and row["human_reference"] == "shortlist"
                for row in paired
            ),
        })
    write_rows(output / "agreement_summary.csv", summary)

    requirements = [
        row for row in read_rows(reference_run / "requirements.csv")
        if row["condition"] == "direct" and row["status"] == "evaluated"
    ]
    breakdown = []
    for req, description in REQUIREMENTS.items():
        items = [row for row in requirements if row["requirement_id"] == req]
        breakdown.append({
            "requirement_id": req,
            "requirement": description,
            "evaluated": len(items),
            "incorrect_labels": sum(row["gold"] != row["delivered_label"] for row in items),
            "unsupported_met": sum(
                row["gold"] == "not_evidenced" and row["delivered_label"] == "met"
                for row in items
            ),
        })
    write_rows(output / "v2_requirement_errors.csv", breakdown)
    print(f"Paired recommendation comparisons: {len(paired)}/{len(rows)}")
    print(f"Results: {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--reference-run", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    compare(args.packet, args.reference_run, args.output_dir)