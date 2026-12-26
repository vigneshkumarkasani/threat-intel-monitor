"""Offline evaluation of synthetic examples and labeled feed snapshots."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import monitor


CLASSES = ("cve", "exploited", "malware")
CASES = Path(__file__).parent / "evaluation" / "cases.jsonl"
HOLDOUT = CASES.with_name("holdout.jsonl")
MULTISOURCE = CASES.with_name("multisource.jsonl")
PRECISION = CASES.with_name("precision.jsonl")
PRECISION_DEV = CASES.with_name("precision_development.jsonl")
DEVELOPMENT = CASES.with_name("development.jsonl")
PUBLISHERS = {"th": "The Hacker News", "sa": "Security Affairs", "cs": "Cyber Security News"}


def read_rows(path):
    rows = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        key = row["id"]
        if not key or key in rows:
            raise ValueError(f"Empty or duplicate ID: {key}")
        rows[key] = row
    return rows


def benchmark(path):
    results = []
    for key, row in read_rows(path).items():
        cve = row.get("cve", "CVE-2099-1001").upper()
        cues = monitor.analyse_article(row.get("title", ""), row.get("body", "")).get(cve)
        predicted = "missed" if cues is None else monitor.classify(cues)
        results.append((key, row["expected"], predicted))
    return results


def input_hash(title, body):
    """Detect publisher edits without redistributing article text."""
    return hashlib.sha256((title + "\0" + body).encode("utf-8")).hexdigest()


def excerpt(body):
    """Keep the first 500 clean characters without cutting a CVE in half."""
    text = monitor.strip_html(body)
    for match in monitor.CVE_PATTERN.finditer(text[:520]):
        if match.start() < 500 < match.end():
            return text[:match.end()]
    return text[:500]


def archive_results(pages, manifest=HOLDOUT, *, excerpts=False):
    """Replay all labeled report/CVE pairs. Reject incomplete or edited input."""
    articles = {}
    for page in pages:
        for title, link, body in monitor.parse_feed(page.read_bytes()):
            articles[link] = (title, excerpt(body) if excerpts else body)
    results = []
    for key, row in read_rows(manifest).items():
        article = articles.get(row["link"])
        if not article or input_hash(*article) != row["sha256"]:
            raise ValueError(f"Missing or changed article for {key}. Use the original feed pages.")
        cues = monitor.analyse_article(*article).get(row["cve"])
        predicted = "missed" if cues is None else monitor.classify(cues)
        results.append((key, row["expected"], predicted))
    return results


def snapshot(path):
    """Bind reviews to one frozen dashboard export, even if live records change."""
    raw = path.read_bytes()
    prefix = hashlib.sha256(raw).hexdigest()[:16]
    feed = json.loads(raw.decode("utf-8-sig"))
    return {f"{prefix}-{i}": item for i, item in enumerate(feed["items"], 1)
            if item.get("kind") in CLASSES and item.get("cve")}


def export_review(items, path):
    if not items:
        raise ValueError("No eligible feed items")
    with path.open("x", encoding="utf-8") as out:
        for key, item in items.items():
            row = {field: item.get(field) for field in ("cve", "title", "link", "source")}
            out.write(json.dumps(dict(id=key, **row, expected=""), ensure_ascii=False) + "\n")


def reviewed(items, path):
    labels = read_rows(path)
    if not items or labels.keys() != items.keys():
        raise ValueError("Keep every review row and use the original unmodified snapshot")
    results = []
    for key, row in labels.items():
        item = items[key]
        if (row["cve"], row["link"]) != (item["cve"], item.get("link")):
            raise ValueError(f"Review and source differ for {key}")
        if row["expected"] != "skip":
            results.append((key, row["expected"], item["kind"]))
    return results


def metrics(results):
    if not results:
        raise ValueError("At least one labeled case is required")
    matrix = Counter()
    for key, truth, guess in results:
        if truth not in CLASSES or guess not in (*CLASSES, "missed"):
            raise ValueError(f"Invalid or unfinished label for {key}")
        matrix[truth, guess] += 1
    scores = {}
    for label in CLASSES:
        tp = matrix[label, label]
        support = sum(matrix[label, g] for g in (*CLASSES, "missed"))
        predicted = sum(matrix[t, label] for t in CLASSES)
        scores[label] = (support, tp / predicted if predicted else 0,
                         tp / support if support else 0,
                         2 * tp / (support + predicted) if support + predicted else 0)
    correct = sum(matrix[c, c] for c in CLASSES)
    return matrix, scores, correct


def exploitation_summary(results):
    """Calculate false alarms and misses with the same exact-label rule as metrics()."""
    counts, rates, _ = metrics(results)
    support, precision, recall, _ = rates["exploited"]
    hits = counts["exploited", "exploited"]
    false_alarms = sum(counts[c, "exploited"] for c in CLASSES if c != "exploited")
    return (f"{hits} | {false_alarms} | {support - hits} | "
            f"{precision:.2%} | {recall:.2%}")


def comparison(results, rows):
    """Compare predictions on the same cases, never dropping a missed CVE."""
    if len(results) != len(rows) or {key for key, _, _ in results} != rows.keys():
        raise ValueError("The comparison requires every labeled pair exactly once")
    for key, expected, _ in results:
        if expected != rows[key]["expected"] or rows[key]["source"] not in PUBLISHERS:
            raise ValueError(f"Invalid comparison row for {key}")
    baseline = [(key, t, rows[key]["baseline"]) for key, t, _ in results]
    lines = ["# Exploitation precision and recall", "",
             "See [sampling and limitations](PRECISION.md). Counts are article–CVE pairs.", "",
             "| Publisher | Version | Hits | False positives | Misses | Precision | Recall |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for source, publisher in [*PUBLISHERS.items(), (None, "All")]:
        for name, values in [("260c1b9", baseline), ("Revised", results)]:
            subset = [r for r in values if source is None or rows[r[0]]["source"] == source]
            if subset:
                lines.append(f"| {publisher} | {name} | {exploitation_summary(subset)} |")
    return "\n".join(lines) + "\n\n" + report(results, comparison_table=True)


def report(results, total=None, *, archive=False, publishers=None, comparison_table=False):
    matrix, scores, correct = metrics(results)
    n = len(results)
    macro = sum(row[3] for row in scores.values()) / len(CLASSES)
    if comparison_table:
        lines = ["## Revised classifier across all labels"]
    elif publishers is not None:
        lines = ["# Three-publisher holdout", "", "Each case is a distinct article and CVE pair. "
                 "See [sampling and limitations](MULTISOURCE.md).", ""]
        lines += ["| Publisher | Pairs | Exploited found | Recall | Precision | False positives |",
                  "|---|---:|---:|---:|---:|---:|"]
        for code, name in [*PUBLISHERS.items(), (None, "All")]:
            subset = [r for r in results if code is None or publishers[r[0]] == code]
            if not subset:
                continue
            counts, rates, _ = metrics(subset)
            support, precision, recall, _ = rates["exploited"]
            tp = counts["exploited", "exploited"]
            fp = sum(counts[c, "exploited"] for c in CLASSES if c != "exploited")
            lines.append(f"| {name} | {len(subset)} | {tp}/{support} | {recall:.1%} | "
                         f"{precision:.1%} | {fp} |")
    elif archive:
        lines = ["# Historical report replay", "",
                 "The Hacker News · June–September 2024 · headline and Atom excerpt only.",
                 "The labels describe what the text reports about the specified CVE."]
    elif total is None:
        lines = ["# Synthetic classification benchmark", "",
                 "These hand-written examples test the classifier on a target CVE in each text. "
                 "They do not estimate live accuracy or calibrate confidence scores."]
    else:
        lines = ["# Reviewed feed classifications", "",
                 f"Scored {n} of {total} eligible items. Skipped {total - n}. "
                 "This sample excludes articles the monitor never emitted."]
    lines += ["", f"**Accuracy** {correct}/{n} ({correct/n:.1%}) · **Macro F1** {macro:.1%}", "",
              "| Actual label | Cases | Precision | Recall | F1 |", "|---|---:|---:|---:|---:|"]
    for label, (count, p, r, f1) in scores.items():
        lines.append(f"| {label} | {count} | {p:.1%} | {r:.1%} | {f1:.1%} |")
    lines += ["", "Macro F1 averages all three classes equally. Undefined ratios count as zero.",
              "", "## Confusion matrix", "", "Rows are actual labels. Columns are predictions. "
              "A missed target CVE counts as an error.", "",
              "| Actual | cve | exploited | malware | missed |", "|---|---:|---:|---:|---:|"]
    for label in CLASSES:
        counts = " | ".join(str(matrix[label, g]) for g in (*CLASSES, "missed"))
        lines.append(f"| {label} | {counts} |")
    errors = [f"- `{key}` — expected {truth}, predicted {guess}"
              for key, truth, guess in results if truth != guess]
    lines += ["", "## Misclassifications", "", *(errors or ["None."])]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cases", type=Path, help="Alternative JSONL case set")
    mode.add_argument("--snapshot", type=Path, help="Saved dashboard feed.json")
    mode.add_argument("--archive", type=Path, nargs="+", help="Local Atom XML pages for the historical replay")
    mode.add_argument("--multisource", type=Path, metavar="DIR",
                      help="Replay the final three-publisher sample from local XML files")
    mode.add_argument("--saved", action="store_true",
                      help="Recompute holdout metrics from saved predictions without running the classifier")
    parser.add_argument("--sample", choices=("recall", "precision"),
                        help="Choose an archive for --saved or --multisource (default: recall)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--export", type=Path, help="Create a new blind review JSONL")
    action.add_argument("--labels", type=Path, help="Score a fully reviewed JSONL")
    args = parser.parse_args()
    if bool(args.snapshot) != bool(args.export or args.labels):
        parser.error("Use --snapshot with either --export or --labels")
    if args.sample and not (args.multisource or args.saved):
        parser.error("--sample requires --multisource or --saved")
    if args.multisource or args.saved:
        manifest = PRECISION if args.sample == "precision" else MULTISOURCE
        rows = read_rows(manifest)
        if args.saved:
            results = [(key, row["expected"], row["prediction"]) for key, row in rows.items()]
        else:
            results = archive_results(sorted(args.multisource.glob("*.xml")), manifest, excerpts=True)
        if args.sample == "precision":
            print(comparison(results, rows), end="")
        else:
            print(report(results, publishers={k: r["source"] for k, r in rows.items()}), end="")
        return
    if args.archive:
        print(report(archive_results(args.archive), archive=True), end="")
        return
    if not args.snapshot:
        print(report(benchmark(args.cases or CASES)), end="")
        return
    items = snapshot(args.snapshot)
    if args.export:
        export_review(items, args.export)
        print(f"Exported {len(items)} rows for review.")
    else:
        print(report(reviewed(items, args.labels), len(items)), end="")


if __name__ == "__main__":
    main()
