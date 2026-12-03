"""Train the release Random Forest and evaluate a held-out feature-profile split."""

import argparse
import hashlib
import json
import platform
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
SEED = 42


def profile_split(features, labels):
    # The complete normalized vector defines its group, including mixed-label groups.
    _, groups = np.unique(features.to_numpy(), axis=0, return_inverse=True)
    counts = pd.crosstab(groups, labels).reindex(columns=[0, 1], fill_value=0)
    strata = np.select(
        [counts[1].eq(0), counts[0].eq(0)], ["benign", "malicious"], default="mixed"
    )
    train, remaining = train_test_split(
        counts.index.to_numpy(), test_size=0.30, random_state=SEED, stratify=strata
    )
    validation, test = train_test_split(
        remaining, test_size=0.50, random_state=SEED, stratify=strata[remaining]
    )
    partitions = {"train": train, "validation": validation, "test": test}
    overlap = {
        f"{left}/{right}": int(np.intersect1d(partitions[left], partitions[right]).size)
        for left, right in [("train", "validation"), ("train", "test"), ("validation", "test")]
    }
    if any(overlap.values()):
        raise RuntimeError("Feature-profile leakage detected")
    return {name: np.isin(groups, ids) for name, ids in partitions.items()}, overlap


def train_model(dataset=BASE_DIR / "dataset" / "drebin.csv", output=BASE_DIR / "model"):
    frame = pd.read_csv(dataset, na_values="?").dropna(subset=["class"])
    labels = frame.pop("class").map({"B": 0, "S": 1})
    if labels.isna().any():
        raise ValueError("Expected Drebin class labels B and S")
    features = frame.apply(pd.to_numeric).fillna(0).astype(np.float32)
    split, overlap = profile_split(features, labels)
    model = RandomForestClassifier(
        n_estimators=500, class_weight="balanced_subsample", random_state=SEED, n_jobs=2
    )
    model.fit(features[split["train"]], labels[split["train"]])
    validation = model.predict_proba(features[split["validation"]])[:, 1]
    validation_f1, threshold = max(
        (f1_score(labels[split["validation"]], validation >= candidate), candidate)
        for candidate in (step / 100 for step in range(1, 100))
    )
    actual = labels[split["test"]]
    probabilities = model.predict_proba(features[split["test"]])[:, 1]
    predicted = probabilities >= threshold
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(actual, predicted, labels=[0, 1]).ravel())

    output.mkdir(parents=True, exist_ok=True)
    bundle = output / "apk_random_forest.joblib"
    staging = bundle.with_suffix(".tmp")
    joblib.dump({"model": model, "features": list(features.columns), "threshold": threshold}, staging, compress=3)
    staging.replace(bundle)
    metrics = {
        "model": "Random Forest",
        "model_version": "sha256:" + hashlib.sha256(bundle.read_bytes()).hexdigest(),
        "dataset_sha256": hashlib.sha256(Path(dataset).read_bytes()).hexdigest(),
        "versions": {"python": platform.python_version(), **{
            name: version(name) for name in ("scikit-learn", "joblib", "numpy", "pandas", "scipy")
        }},
        "seed": SEED,
        "features": features.shape[1],
        "splits": {
            name: {
                "samples": int(mask.sum()), "benign": int((labels[mask] == 0).sum()),
                "malicious": int((labels[mask] == 1).sum()),
                "profiles": int(len(features[mask].drop_duplicates())),
            }
            for name, mask in split.items()
        },
        "profile_overlap": overlap,
        "threshold": threshold,
        "validation_f1": validation_f1,
        "test": {
            "confusion_matrix": [[tn, fp], [fn, tp]],
            "accuracy": accuracy_score(actual, predicted),
            "precision": precision_score(actual, predicted),
            "recall": recall_score(actual, predicted),
            "f1": f1_score(actual, predicted),
            "roc_auc": roc_auc_score(actual, probabilities),
            "fpr": fp / (fp + tn),
            "fnr": fn / (fn + tp),
        },
    }
    report = json.dumps(metrics, indent=2) + "\n"
    (output / "grouped_evaluation.json").write_text(report, encoding="utf-8")
    print(report)
    return model


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=BASE_DIR / "dataset" / "drebin.csv")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "model")
    args = parser.parse_args()
    train_model(args.dataset, args.output)
