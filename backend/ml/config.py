"""Paths and constants shared by the ML scripts and the web app."""

import json
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BACKEND_DIR.parent / "datasets"
ARTIFACT_DIR = BACKEND_DIR / "artifacts"
PRETRAINED_DIR = BACKEND_DIR / "ml" / "pretrained"  # committed, used until you train your own

RAW_LOGS_CSV = DATASET_DIR / "raw_event_logs.csv"
PROFILES_CSV = ARTIFACT_DIR / "cyber_event_profiles.csv"
VECTORIZER_FILE = ARTIFACT_DIR / "tfidf_vectorizer.pkl"
TRAINED_MODEL = ARTIFACT_DIR / "trained_model.keras"
FEDERATED_MODEL = ARTIFACT_DIR / "aggregated_model.keras"
CLIENT_DIR = ARTIFACT_DIR / "clients"

# The position of a label here is its class index in the model output.
LABELS = ("Benign", "Anomaly", "Attack")
MAX_FEATURES = 500  # upper limit on the TF-IDF vocabulary
SEED = 42


def require(path, hint):
    if not path.exists():
        raise FileNotFoundError(f"{path.name} not found. {hint}")
    return path


def active_file(name):
    """Return a locally trained file when there is one, otherwise the pretrained copy."""
    local = ARTIFACT_DIR / name
    return local if local.exists() else PRETRAINED_DIR / name


def read_metrics():
    return json.loads(active_file("metrics.json").read_text())


def write_metrics(name, metrics):
    path = ARTIFACT_DIR / "metrics.json"
    saved = json.loads(path.read_text()) if path.exists() else {}
    path.write_text(json.dumps({**saved, name: metrics}, indent=2) + "\n")
