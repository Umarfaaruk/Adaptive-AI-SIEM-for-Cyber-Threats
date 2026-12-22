"""Simulate clients that each fine-tune the global model on their own data.

Usage: python -m ml.federated_client
"""

import json

import numpy as np
from tensorflow.keras.models import load_model
from tensorflow.keras.utils import set_random_seed

from . import config
from .preprocessing import load_profiles


def simulate_client_training(features, labels, model_path, epochs=2):
    """Train a copy of the global model on one client's rows and save it."""
    model = load_model(config.TRAINED_MODEL)
    model.fit(features, labels, epochs=epochs, batch_size=16, verbose=0)
    model.save(model_path)


def run(n_clients=3):
    config.require(config.TRAINED_MODEL, "Run: python -m ml.train")
    features, labels = load_profiles("train")
    set_random_seed(config.SEED)
    shards = np.array_split(np.random.permutation(len(labels)), n_clients)

    config.CLIENT_DIR.mkdir(parents=True, exist_ok=True)
    for old in config.CLIENT_DIR.iterdir():
        old.unlink()
    samples = {}
    for number, rows in enumerate(shards, start=1):
        path = config.CLIENT_DIR / f"client_model_{number}.keras"
        simulate_client_training(features[rows], labels[rows], path)
        samples[path.name] = len(rows)
    # Only the models and row counts leave a client, never its log data.
    (config.CLIENT_DIR / "samples.json").write_text(json.dumps(samples, indent=2) + "\n")
    return samples


if __name__ == "__main__":
    for name, count in run().items():
        print(f"{name}: trained on {count} rows")
