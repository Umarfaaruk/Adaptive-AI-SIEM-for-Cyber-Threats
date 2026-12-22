from sklearn.metrics import classification_report, confusion_matrix

from . import config
from .preprocessing import load_profiles


def evaluate(model, name):
    """Score a model on the held-out rows and record the result in metrics.json."""
    features, labels = load_profiles("test")
    predicted = model.predict(features, verbose=0).argmax(axis=1)
    classes = range(len(config.LABELS))
    report = classification_report(
        labels,
        predicted,
        labels=classes,
        target_names=config.LABELS,
        output_dict=True,
        zero_division=0,
    )
    metrics = {
        "accuracy": float((labels == predicted).mean()),
        "macro_f1": report["macro avg"]["f1-score"],
        "test_rows": len(labels),
        "per_class": {label: report[label] for label in config.LABELS},
        "confusion_matrix": confusion_matrix(labels, predicted, labels=classes).tolist(),
    }
    config.write_metrics(name, metrics)
    return metrics


def print_metrics(metrics):
    print(f"Held-out accuracy {metrics['accuracy']:.3f}, macro F1 {metrics['macro_f1']:.3f}")
    print(f"Confusion matrix (rows = actual, columns = predicted, order {config.LABELS}):")
    for row in metrics["confusion_matrix"]:
        print("  ", row)
