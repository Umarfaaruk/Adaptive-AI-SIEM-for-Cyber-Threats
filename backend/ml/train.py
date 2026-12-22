"""Train the CNN + LSTM model centrally.

Usage: python -m ml.train
"""

from tensorflow.keras.utils import set_random_seed

from . import config
from .evaluation import evaluate, print_metrics
from .model_cnn_lstm import build_model
from .preprocessing import load_profiles


def run(epochs=10, verbose=0):
    features, labels = load_profiles("train")
    set_random_seed(config.SEED)
    model = build_model()
    model.fit(features, labels, epochs=epochs, batch_size=32, verbose=verbose)
    model.save(config.TRAINED_MODEL)
    return evaluate(model, "trained")


if __name__ == "__main__":
    print_metrics(run(verbose=2))
    print(f"Saved {config.TRAINED_MODEL}")
