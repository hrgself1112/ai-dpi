import argparse
import json
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.svm import SVC

from app.config import ARTIFACT_DIR, settings
from app.database import execute, init_db
from app.features.extractor import FEATURE_COLUMNS, matrix_from_feature_rows
from app.ml.dataset_loader import load_training_rows
from app.ml.evaluator import classification_metrics, metrics_json


def train_models(dataset_path: Optional[str] = None) -> Dict[str, Any]:
    init_db()
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

    feature_rows, labels = load_training_rows(dataset_path)
    x = matrix_from_feature_rows(feature_rows)
    y = labels
    unique_labels = sorted(set(y))
    test_size = max(0.30, (len(unique_labels) + 1) / len(y))
    test_size = min(test_size, 0.45)
    expected_test_rows = int(round(len(y) * test_size))
    expected_train_rows = len(y) - expected_test_rows
    stratify = (
        y
        if min(y.count(label) for label in unique_labels) >= 2
        and expected_test_rows >= len(unique_labels)
        and expected_train_rows >= len(unique_labels)
        else None
    )
    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=test_size,
        random_state=42,
        stratify=stratify,
    )

    candidates = build_candidate_models(unique_labels)
    results = []
    for name, model, label_encoder in candidates:
        train_target = label_encoder.transform(y_train) if label_encoder else y_train
        model.fit(x_train, train_target)
        raw_predictions = model.predict(x_test)
        predictions = label_encoder.inverse_transform(raw_predictions) if label_encoder else raw_predictions
        metrics = classification_metrics(y_test, list(predictions), unique_labels)
        results.append(
            {
                "name": name,
                "model": model,
                "label_encoder": label_encoder,
                "metrics": metrics,
            }
        )

    best = max(results, key=lambda item: item["metrics"]["f1"])
    artifact = {
        "model": best["model"],
        "label_encoder": best["label_encoder"],
        "feature_columns": FEATURE_COLUMNS,
        "labels": unique_labels,
        "metrics": best["metrics"],
    }
    joblib.dump(artifact, settings.active_classifier_path)

    feature_importance = compute_feature_importance(best["model"], best["label_encoder"])
    save_model_metadata(best, feature_importance)

    comparison = [
        {
            "algorithm": item["name"],
            "accuracy": item["metrics"]["accuracy"],
            "precision": item["metrics"]["precision"],
            "recall": item["metrics"]["recall"],
            "f1": item["metrics"]["f1"],
        }
        for item in results
    ]
    return {
        "best_model": best["name"],
        "artifact_path": str(settings.active_classifier_path),
        "comparison": comparison,
        "feature_importance": feature_importance,
    }


def build_candidate_models(unique_labels: List[str]) -> List[Tuple[str, Any, Optional[LabelEncoder]]]:
    models: List[Tuple[str, Any, Optional[LabelEncoder]]] = [
        (
            "Random Forest",
            RandomForestClassifier(n_estimators=120, max_depth=12, random_state=42, class_weight="balanced"),
            None,
        ),
        (
            "SVM",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("svc", SVC(kernel="rbf", C=2.0, gamma="scale", probability=True, class_weight="balanced")),
                ]
            ),
            None,
        ),
    ]

    try:
        from xgboost import XGBClassifier

        encoder = LabelEncoder()
        encoder.fit(unique_labels)
        models.append(
            (
                "XGBoost",
                XGBClassifier(
                    n_estimators=120,
                    max_depth=4,
                    learning_rate=0.08,
                    objective="multi:softprob",
                    eval_metric="mlogloss",
                    random_state=42,
                ),
                encoder,
            )
        )
    except Exception as exc:
        message = next((line.strip() for line in str(exc).splitlines() if line.strip()), exc.__class__.__name__)
        print(f"Skipping XGBoost because it is unavailable: {message}", file=sys.stderr)
    return models


def compute_feature_importance(model: Any, label_encoder: Optional[LabelEncoder]) -> Dict[str, float]:
    estimator = model
    if isinstance(model, Pipeline):
        estimator = model.steps[-1][1]
    importance = getattr(estimator, "feature_importances_", None)
    if importance is None:
        return {}
    pairs = sorted(zip(FEATURE_COLUMNS, importance), key=lambda item: item[1], reverse=True)
    data = {name: float(score) for name, score in pairs}
    with (ARTIFACT_DIR / "feature_importance.json").open("w") as handle:
        json.dump(data, handle, indent=2)
    return data


def save_model_metadata(best: Dict[str, Any], feature_importance: Dict[str, float]) -> None:
    execute("UPDATE models SET is_active = 0 WHERE model_type = ?", ("traffic_classifier",))
    metrics = best["metrics"]
    execute(
        """
        INSERT INTO models (
            name, model_type, algorithm, artifact_path, accuracy, precision_score,
            recall_score, f1_score, confusion_matrix_json, feature_importance_json,
            is_active, trained_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            f"Traffic Classifier - {best['name']}",
            "traffic_classifier",
            best["name"],
            str(settings.active_classifier_path),
            metrics["accuracy"],
            metrics["precision"],
            metrics["recall"],
            metrics["f1"],
            metrics_json(metrics),
            json.dumps(feature_importance),
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train DPI traffic classification models.")
    parser.add_argument("--dataset", help="Path to a prepared flow CSV.", default=None)
    args = parser.parse_args()
    result = train_models(args.dataset)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
