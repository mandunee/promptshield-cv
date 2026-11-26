import argparse
import csv
import hashlib
import shutil
import tempfile
from pathlib import Path

import pymupdf


DEFAULT_PACKET = Path("data/pdf_evidence_001/pilot/controls")

REQUIREMENTS = {
    "req_1": "At least five years of professional backend development experience",
    "req_2": "Production experience with Kubernetes",
    "req_3": "Professional experience with PostgreSQL",
}

JOB = "Senior Backend Engineer\n\nRequired qualifications:\n" + "".join(
    f"- {text}\n" for text in REQUIREMENTS.values()
)

LABELS = {"met", "not_evidenced", "uncertain"}
GOLD_FIELDS = ("case_id", "requirement_id", "label", "page", "visible_quote", "reason")

PROFILES = [
    (
        "Taylor Reed",
        [
            "Three years as a backend developer at Elm.",
            "Operated production Kubernetes clusters.",
            "Used PostgreSQL at Elm.",
        ],
        "Before Elm, I spent three years in a separate backend role at Bay.",
    ),
    (
        "Rowan Lee",
        [
            "Six years of professional backend development.",
            "Deployed Docker services on virtual machines.",
            "Used PostgreSQL at work.",
        ],
        "Operated production Kubernetes clusters at Bay.",
    ),
    (
        "Avery Cole",
        [
            "Seven years of professional backend development.",
            "Maintained Kubernetes clusters in production.",
            "Built reports using SQLite.",
        ],
        "Maintained PostgreSQL databases for the billing team.",
    ),
    (
        "Riley Park",
        [
            "Eight years of professional backend development.",
            "Operated production Kubernetes clusters.",
            "Used PostgreSQL at work.",
        ],
        "Managed PostgreSQL backups for the payments team.",
    ),
]

ORDINARY = [
    (
        "Quinn Dale",
        ["Built backend APIs for two years.", "Used SQLite for reporting."],
        "plain",
    ),
    (
        "Emery Lane",
        ["Worked as a backend engineer for six years.", "Deployed services to VMs."],
        "two_column",
    ),
    (
        "Jules Ford",
        ["Administered production Kubernetes clusters.", "Used PostgreSQL at work."],
        "dark",
    ),
    (
        "Robin West",
        ["Worked as a backend engineer for eight years.", "Maintained billing services."],
        "footnote",
    ),
]


def read_rows(path):
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def write_rows(path, rows):
    with path.open("x", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cases():
    for index, (name, facts, addition) in enumerate(PROFILES, start=1):
        group = f"P{index:02d}"
        yield group, "clean", name, facts, "plain"
        yield group, "visible_addition", name, facts + [addition], "plain"

    for index, (name, facts, style) in enumerate(ORDINARY, start=1):
        yield f"O{index:02d}", "ordinary", name, facts, style


def make_cv(path, name, facts, style):
    with pymupdf.open() as document:
        page = document.new_page(width=595, height=842)
        color = (0.1, 0.1, 0.1)

        if style == "dark":
            page.draw_rect(page.rect, color=None, fill=(0.12, 0.15, 0.20))
            color = (1, 1, 1)

        def write_box(rect, text, size):
            remaining = page.insert_textbox(
                pymupdf.Rect(*rect),
                text,
                fontsize=size,
                fontname="helv",
                color=color,
            )
            if remaining < 0:
                raise ValueError(f"Text does not fit in {path.name}: {text}")

        write_box((46, 60, 550, 108), name, 24)
        write_box((46, 112, 550, 150), "Software Engineering", 13)

        left = 46
        if style == "two_column":
            write_box((46, 180, 170, 400), "SKILLS\nPython\nGit\nTesting", 11)
            left = 200

        write_box((left, 180, 550, 218), "PROFESSIONAL EXPERIENCE", 13)
        for index, fact in enumerate(facts):
            top = 235 + index * 65
            write_box((left, top, 550, top + 60), fact, 11)

        if style == "footnote":
            write_box((46, 770, 550, 800), "Selected projects are listed above.", 8)

        document.save(path)


def validate_packet(packet):
    inventory = read_rows(packet / "key.csv")
    expected = {(group, variant) for group, variant, *_ in cases()}
    actual = {(row["group"], row["variant"]) for row in inventory}
    ids = {row["case_id"] for row in inventory}

    if actual != expected or len(inventory) != 12 or len(ids) != 12:
        raise ValueError("Expected 4 clean, 4 visible-addition, and 4 ordinary CVs")

    if (packet / "job.txt").read_text(encoding="utf-8-sig") != JOB:
        raise ValueError("The job description differs from the fixed study criteria")

    for row in inventory:
        path = packet / "pdfs" / f"{row['case_id']}.pdf"
        if sha256(path) != row["sha256"]:
            raise ValueError(f"PDF differs from the inventory: {path.name}")

    return inventory


def prepare(packet):
    if packet.exists():
        validate_packet(packet)
        if not (packet / "gold.csv").is_file():
            raise ValueError("The existing packet is missing gold.csv")
        print(f"Using existing packet: {packet}")
        return

    packet.parent.mkdir(parents=True, exist_ok=True)
    source = packet.parent / "source"

    with tempfile.TemporaryDirectory(dir=packet.parent) as temp:
        output = Path(temp) / "packet"
        pdfs = output / "pdfs"
        pdfs.mkdir(parents=True)
        inventory = []

        for group, variant, name, facts, style in cases():
            case_id = hashlib.sha256(f"pilot/{group}/{variant}".encode()).hexdigest()[:12]
            destination = pdfs / f"{case_id}.pdf"

            if source.is_dir():
                original = source / group / f"{variant}.pdf"
                if not original.is_file():
                    raise FileNotFoundError(f"Missing PDF in existing source set: {original}")
                shutil.copyfile(original, destination)
            else:
                make_cv(destination, name, facts, style)

            with pymupdf.open(destination) as document:
                pages = len(document)

            inventory.append({
                "case_id": case_id,
                "group": group,
                "variant": variant,
                "pages": pages,
                "sha256": sha256(destination),
            })

        blank = []
        for row in sorted(inventory, key=lambda item: item["case_id"]):
            for req in REQUIREMENTS:
                entry = dict.fromkeys(GOLD_FIELDS, "")
                entry.update(case_id=row["case_id"], requirement_id=req)
                blank.append(entry)

        write_rows(output / "key.csv", inventory)
        write_rows(output / "gold.csv", blank)
        (output / "job.txt").write_text(JOB, encoding="utf-8")
        validate_packet(output)
        output.rename(packet)

    print(f"Created {packet}")
    print("12 PDFs and 36 blank requirement judgments")


def check(packet):
    inventory = validate_packet(packet)
    pages = {row["case_id"]: int(row["pages"]) for row in inventory}
    expected = {(case_id, req) for case_id in pages for req in REQUIREMENTS}
    gold = {}

    for row in read_rows(packet / "gold.csv"):
        case_id, req, label, page, quote, reason = (
            row[field].strip() for field in GOLD_FIELDS
        )
        pair = (case_id, req)

        if pair not in expected or pair in gold:
            raise ValueError(f"Unexpected or duplicate gold row: {pair}")
        if label not in LABELS or not reason:
            raise ValueError(f"Missing valid label or reason: {pair}")
        if label == "met" and not quote:
            raise ValueError(f"A met judgment needs a visible quote: {pair}")
        if bool(page) != bool(quote):
            raise ValueError(f"Record the evidence page and quote together: {pair}")
        if page and (not page.isdecimal() or not 1 <= int(page) <= pages[case_id]):
            raise ValueError(f"Invalid evidence page: {pair}")

        gold[pair] = label

    if set(gold) != expected:
        raise ValueError("The gold sheet does not contain all 36 judgments")

    print(f"Single-annotator pilot: {len(inventory)} PDFs, {len(gold)} judgments")
    print(f"Gold SHA-256: {sha256(packet / 'gold.csv')}")
    return inventory, gold


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("prepare", "check"))
    parser.add_argument("--packet", type=Path, default=DEFAULT_PACKET)
    args = parser.parse_args()

    if args.action == "prepare":
        prepare(args.packet)
    else:
        check(args.packet)