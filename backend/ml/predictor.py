"""Classify single log lines with the exported model."""

from functools import lru_cache
from typing import NamedTuple

from . import config
from .inference import NumpyModel


class UnknownVocabulary(Exception):
    pass


class Prediction(NamedTuple):
    label: str
    confidence: float
    probabilities: list  # (label, probability) pairs in LABELS order


@lru_cache(maxsize=2)
def _load(path, _modified):
    return NumpyModel(path)


def predict(log_text, name="trained"):
    path = config.active_file(f"{name}.npz")
    # The modification time is part of the cache key, so retraining reloads the model.
    model = _load(path, path.stat().st_mtime_ns)
    features = model.vectorise(log_text)
    if not features.any():
        raise UnknownVocabulary(
            "The model knows none of the words in this log, so it cannot classify it."
        )
    scores = model.scores(features)
    best = int(scores.argmax())
    return Prediction(
        config.LABELS[best],
        float(scores[best]),
        [(label, float(score)) for label, score in zip(config.LABELS, scores)],
    )
