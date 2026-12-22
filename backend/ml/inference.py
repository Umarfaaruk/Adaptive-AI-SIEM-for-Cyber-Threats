"""Run a trained model with NumPy alone.

Training exports the weights and the TF-IDF vocabulary to one .npz file. The web
app reads that file, so a server does not need TensorFlow or scikit-learn.
"""

import re
from collections import Counter

import numpy as np

from .text import normalise_log

TOKEN = re.compile(r"\b\w\w+\b")  # the scikit-learn default
WEIGHTS = (
    "conv_kernel", "conv_bias",
    "lstm_kernel", "lstm_recurrent", "lstm_bias",
    "dense_kernel", "dense_bias",
    "output_kernel", "output_bias",
)  # fmt: skip


def export(model, vectorizer, path):
    """Save a Keras model and its fitted TfidfVectorizer."""
    arrays = dict(zip(WEIGHTS, model.get_weights(), strict=True))
    np.savez_compressed(
        path, words=vectorizer.get_feature_names_out().astype(str), idf=vectorizer.idf_, **arrays
    )


def sigmoid(x):
    return 1 / (1 + np.exp(-x))


class NumpyModel:
    def __init__(self, path):
        with np.load(path, allow_pickle=False) as data:
            self.w = {name: data[name] for name in WEIGHTS}
            self.idf = data["idf"]
            self.index = {str(word): i for i, word in enumerate(data["words"])}

    def vectorise(self, text):
        counts = Counter(w for w in TOKEN.findall(normalise_log(text)) if w in self.index)
        features = np.zeros(len(self.index))
        for word, count in counts.items():
            i = self.index[word]
            features[i] = (1 + np.log(count)) * self.idf[i]
        norm = np.linalg.norm(features)
        return features / norm if norm else features

    def scores(self, features):
        """Return class probabilities for one feature vector."""
        w = self.w
        # Conv1D (width 3, ReLU), then MaxPooling1D(2)
        windows = np.lib.stride_tricks.sliding_window_view(features, 3)
        x = np.maximum(windows @ w["conv_kernel"][:, 0, :] + w["conv_bias"], 0)
        x = x[: len(x) // 2 * 2].reshape(-1, 2, x.shape[1]).max(axis=1)
        # LSTM, keeping every step
        units = w["lstm_recurrent"].shape[0]
        hidden, cell, steps = np.zeros(units), np.zeros(units), []
        for step in x @ w["lstm_kernel"] + w["lstm_bias"]:
            gates = (step + hidden @ w["lstm_recurrent"]).reshape(4, units)
            keep, forget, new, emit = gates
            cell = sigmoid(forget) * cell + sigmoid(keep) * np.tanh(new)
            hidden = sigmoid(emit) * np.tanh(cell)
            steps.append(hidden)
        x = np.maximum(np.concatenate(steps) @ w["dense_kernel"] + w["dense_bias"], 0)
        x = x @ w["output_kernel"] + w["output_bias"]
        x = np.exp(x - x.max())
        return x / x.sum()
