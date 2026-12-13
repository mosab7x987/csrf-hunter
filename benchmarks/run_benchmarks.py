#!/usr/bin/env python3
"""Run the synthetic accuracy benchmark and report TP/FP/FN/TN.

Usage:
    python benchmarks/run_benchmarks.py            # table + metrics
    python benchmarks/run_benchmarks.py --json     # machine-readable
    python benchmarks/run_benchmarks.py --markdown # tables for docs

A case is predicted positive when analysis yields at least one
actionable finding (severity medium or higher); info/low notes do
not count. See BENCHMARKS.md for methodology and limits -- in short:
hand-written synthetic cases, labels encode server behaviour static
analysis cannot see, and the numbers describe this set only.
"""
from __future__ import annotations
import argparse, json, pathlib, sys
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from cases import CASES  # noqa: E402
from csrfhunter.analyzer import SEVERITY_ORDER, analyze_pages  # noqa: E402

ACTIONABLE = ("critical", "high", "medium")


def evaluate(cases=CASES):
    """Run every case -> {rows, totals, metrics, by_category, fp, fn}."""
    names = [c["name"] for c in cases]
    if len(names) != len(set(names)):
        raise ValueError("duplicate benchmark case names")
    rows = []
    for case in cases:
        if case["label"] not in ("vulnerable", "protected"):
            raise ValueError(f"bad label in case {case['name']!r}")
        _forms, findings = analyze_pages(case["pages"])
        actionable = [f for f in findings if f.severity in ACTIONABLE]
        predicted = bool(actionable)
        actual = case["label"] == "vulnerable"
        outcome = ("TP" if predicted and actual else
                   "FP" if predicted else
                   "FN" if actual else "TN")
        rows.append({
            "name": case["name"], "category": case["category"],
            "label": case["label"], "predicted_positive": predicted,
            "outcome": outcome,
            "actionable_ids": sorted({f.id for f in actionable}),
            "finding_ids": sorted({f.id for f in findings}),
            "max_severity": (min((f.severity for f in findings),
                                 key=lambda s: SEVERITY_ORDER.get(s, 9))
                             if findings else None),
            "confidences": dict(Counter(f.confidence for f in findings)),
            "truth": case["truth"],
        })
    totals = {k: sum(1 for r in rows if r["outcome"] == k)
              for k in ("TP", "FP", "FN", "TN")}
    tp, fp, fn, tn = (totals[k] for k in ("TP", "FP", "FN", "TN"))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    metrics = {
        "cases": len(rows),
        "precision": precision,
        "recall": recall,
        "f1": (2 * precision * recall / (precision + recall)
               if precision + recall else 0.0),
        "accuracy": (tp + tn) / len(rows) if rows else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
    }
    by_category = {}
    for row in rows:
        bucket = by_category.setdefault(
            row["category"], {"TP": 0, "FP": 0, "FN": 0, "TN": 0})
        bucket[row["outcome"]] += 1
    return {"rows": rows, "totals": totals, "metrics": metrics,
            "by_category": by_category,
            "false_positives": [r["name"] for r in rows
                                if r["outcome"] == "FP"],
            "false_negatives": [r["name"] for r in rows
                                if r["outcome"] == "FN"]}


def _pct(x):
    return f"{x * 100:.1f}%"


def render_text(result):
    lines = [f"{'case':38} {'category':18} {'label':11} outcome"]
    for r in result["rows"]:
        lines.append(f"{r['name']:38} {r['category']:18} "
                     f"{r['label']:11} {r['outcome']}")
    t, m = result["totals"], result["metrics"]
    lines += ["",
              f"Cases {m['cases']}  TP {t['TP']}  FP {t['FP']}  "
              f"FN {t['FN']}  TN {t['TN']}",
              f"Precision {_pct(m['precision'])}  "
              f"Recall {_pct(m['recall'])}  F1 {_pct(m['f1'])}  "
              f"Accuracy {_pct(m['accuracy'])}  "
              f"FPR {_pct(m['false_positive_rate'])}",
              "False positives: "
              + (", ".join(result["false_positives"]) or "none"),
              "False negatives: "
              + (", ".join(result["false_negatives"]) or "none")]
    return "\n".join(lines)


def render_markdown(result):
    t, m = result["totals"], result["metrics"]
    lines = [
        "| Metric | Value |", "|---|---|",
        f"| Cases | {m['cases']} |",
        f"| True positives | {t['TP']} |",
        f"| False positives | {t['FP']} |",
        f"| False negatives | {t['FN']} |",
        f"| True negatives | {t['TN']} |",
        f"| Precision | {_pct(m['precision'])} |",
        f"| Recall | {_pct(m['recall'])} |",
        f"| F1 | {_pct(m['f1'])} |",
        f"| Accuracy | {_pct(m['accuracy'])} |",
        f"| False-positive rate | {_pct(m['false_positive_rate'])} |",
        "", "| Category | TP | FP | FN | TN |", "|---|---|---|---|---|",
    ]
    for category in sorted(result["by_category"]):
        b = result["by_category"][category]
        lines.append(f"| {category} | {b['TP']} | {b['FP']} | "
                     f"{b['FN']} | {b['TN']} |")
    lines += ["", "| Case | Category | Label | Outcome | "
              "Actionable finding ids |", "|---|---|---|---|---|"]
    for r in result["rows"]:
        lines.append(
            f"| {r['name']} | {r['category']} | {r['label']} | "
            f"{r['outcome']} | "
            f"{', '.join(r['actionable_ids']) or '-'} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true",
                       help="machine-readable JSON result")
    group.add_argument("--markdown", action="store_true",
                       help="Markdown tables (as in BENCHMARKS.md)")
    args = parser.parse_args(argv)
    result = evaluate()
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.markdown:
        print(render_markdown(result))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
