"""Merge the client models with federated averaging (FedAvg).

Usage: python -m ml.federated_aggregator
"""

import json

import joblib
import numpy as np
from tensorflow.keras.models import load_model

from . import config
from .evaluation import evaluate, print_metrics
from .inference import export


def average_weights(client_weights, samples):
    """Average each layer over the clients, weighted by their number of rows."""
    return [np.average(np.stack(layer), axis=0, weights=samples) for layer in zip(*client_weights)]


def run():
    manifest = config.require(
        config.CLIENT_DIR / "samples.json", "Run: python -m ml.federated_client"
    )
    samples = json.loads(manifest.read_text())
    models = [load_model(config.CLIENT_DIR / name) for name in samples]
    merged = models[0]
    merged.set_weights(
        average_weights([model.get_weights() for model in models], list(samples.values()))
    )
    merged.save(config.FEDERATED_MODEL)
    export(merged, joblib.load(config.VECTORIZER_FILE), config.ARTIFACT_DIR / "federated.npz")
    return evaluate(merged, "federated")


if __name__ == "__main__":
    print_metrics(run())
    print(f"Saved {config.FEDERATED_MODEL}")
