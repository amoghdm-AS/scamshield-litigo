"""
ScamShield Evaluation Script
----------------------------
Loads `data/samples.csv`, performs a reproducible stratified 70/30 split into
a tuning set and a held-out test set, and prints the confusion matrix,
accuracy, precision, and recall for both splits.

Note on label mapping:
`analyze_message` returns:
  - "Likely Scam" (score >= 6) -> predicted positive ("scam")
  - "Suspicious"  (score >= 3) -> predicted positive ("scam")
  - "Looks Safe"  (score < 3)  -> predicted negative ("safe")
Treating score >= 3 as flagged ensures both high-confidence and suspicious
messages are caught in evaluation.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

from detector import analyze_message

SAMPLES_PATH = Path(__file__).resolve().parent / "data" / "samples.csv"
SPLIT_SEED = 42
TUNING_RATIO = 0.70


def load_samples(path: Path) -> list[tuple[str, str]]:
    """Load (text, label) rows from CSV."""
    rows: list[tuple[str, str]] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip().lower()
            if text and label in {"scam", "safe"}:
                rows.append((text, label))
    return rows


def stratified_split(
    rows: list[tuple[str, str]],
    tuning_ratio: float = TUNING_RATIO,
    seed: int = SPLIT_SEED,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """
    Split dataset into tuning and held-out test sets, preserving the scam/safe
    class ratio in both splits.
    """
    rng = random.Random(seed)
    scam_rows = [r for r in rows if r[1] == "scam"]
    safe_rows = [r for r in rows if r[1] == "safe"]

    rng.shuffle(scam_rows)
    rng.shuffle(safe_rows)

    scam_cut = round(len(scam_rows) * tuning_ratio)
    safe_cut = round(len(safe_rows) * tuning_ratio)

    tuning = scam_rows[:scam_cut] + safe_rows[:safe_cut]
    test = scam_rows[scam_cut:] + safe_rows[safe_cut:]

    rng.shuffle(tuning)
    rng.shuffle(test)
    return tuning, test


def evaluate_split(name: str, rows: list[tuple[str, str]]) -> dict[str, float]:
    """Run detector on a split and print confusion matrix + metrics."""
    tp = fp = tn = fn = 0
    misclassified: list[tuple[str, str, int, str]] = []

    for text, true_label in rows:
        res = analyze_message(text)
        pred_label = "scam" if res["score"] >= 3 else "safe"

        if true_label == "scam" and pred_label == "scam":
            tp += 1
        elif true_label == "safe" and pred_label == "scam":
            fp += 1
            misclassified.append((true_label, pred_label, res["score"], text))
        elif true_label == "safe" and pred_label == "safe":
            tn += 1
        else:
            fn += 1
            misclassified.append((true_label, pred_label, res["score"], text))

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0

    print(f"\n=== {name} (n={total}) ===")
    print("Confusion Matrix (positive = scam):")
    print(f"  TP (scam -> scam): {tp:3d} | FN (scam -> safe): {fn:3d}")
    print(f"  FP (safe -> scam): {fp:3d} | TN (safe -> safe): {tn:3d}")
    print(f"Accuracy : {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall   : {recall * 100:.2f}%")

    if misclassified:
        print("Misclassified examples:")
        for t_lbl, p_lbl, score, txt in misclassified:
            print(f"  [true={t_lbl}, pred={p_lbl}, score={score}] {txt[:80]}")

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def main() -> None:
    rows = load_samples(SAMPLES_PATH)
    tuning, test = stratified_split(rows)
    evaluate_split("Tuning Set (70%)", tuning)
    evaluate_split("Held-Out Test Set (30%)", test)


if __name__ == "__main__":
    main()
