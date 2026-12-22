"""Paths and constants shared by the ML scripts and the web app."""

import json
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BACKEND_DIR.parent / "datasets"
ARTIFACT_DIR = BACKEND_DIR / "artifacts"

RAW_LOGS_CSV = DATASET_DIR / "raw_event_logs.csv"
PROFILES_CSV = ARTIFACT_DIR / "cyber_event_profiles.csv"
VECTORIZER_FILE = ARTIFACT_DIR / "tfidf_vectorizer.pkl"
TRAINED_MODEL = ARTIFACT_DIR / "trained_model.keras"
FEDERATED_MODEL = ARTIFACT_DIR / "aggregated_model.keras"
CLIENT_DIR = ARTIFACT_DIR / "clients"
METRICS_FILE = ARTIFACT_DIR / "metrics.json"

# The position of a label here is its class index in the model output.
LABELS = ("Benign", "Anomaly", "Attack")
N_FEATURES = 100
SEED = 42


def require(path, hint):
    if not path.exists():
        raise FileNotFoundError(f"{path.name} not found. {hint}")
    return path


def read_metrics():
    if not METRICS_FILE.exists():
        return {}
    return json.loads(METRICS_FILE.read_text())


def write_metrics(name, metrics):
    METRICS_FILE.write_text(json.dumps({**read_metrics(), name: metrics}, indent=2) + "\n")
