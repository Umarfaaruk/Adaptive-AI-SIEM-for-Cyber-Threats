"""Load the saved model on first use and classify single log lines."""

from functools import lru_cache
from typing import NamedTuple

import joblib

from . import config

MODEL_FILES = {"trained": config.TRAINED_MODEL, "federated": config.FEDERATED_MODEL}


class ModelNotReady(Exception):
    pass


class UnknownVocabulary(Exception):
    pass


class Prediction(NamedTuple):
    label: str
    confidence: float
    probabilities: list  # (label, probability) pairs in LABELS order


def is_ready(name):
    return config.VECTORIZER_FILE.exists() and MODEL_FILES[name].exists()


@lru_cache(maxsize=1)
def _load(name, _modified):
    # Imported here because TensorFlow takes seconds to load.
    from tensorflow.keras.models import load_model

    return joblib.load(config.VECTORIZER_FILE), load_model(MODEL_FILES[name])


def predict(log_text, name="trained"):
    if not is_ready(name):
        raise ModelNotReady("The model is not trained yet. Ask an admin to train it.")
    # The modification times are part of the cache key, so retraining reloads the model.
    modified = (config.VECTORIZER_FILE.stat().st_mtime_ns, MODEL_FILES[name].stat().st_mtime_ns)
    vectorizer, model = _load(name, modified)

    features = vectorizer.transform([log_text]).toarray()
    if not features.any():
        raise UnknownVocabulary(
            "The model knows none of the words in this log, so it cannot classify it."
        )
    scores = model(features.reshape(1, config.N_FEATURES, 1).astype("float32")).numpy()[0]
    best = int(scores.argmax())
    return Prediction(
        config.LABELS[best],
        float(scores[best]),
        [(label, float(score)) for label, score in zip(config.LABELS, scores)],
    )
