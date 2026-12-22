"""Train the CNN + LSTM model centrally.

Usage: python -m ml.train
"""

from tensorflow.keras.utils import set_random_seed

from . import config
from .evaluation import evaluate, print_metrics
from .inference import export
from .model_cnn_lstm import build_model
from .preprocessing import build_vectorizer, load_profiles, load_raw_logs


def fit(features, labels, epochs, verbose):
    set_random_seed(config.SEED)
    model = build_model(features.shape[1])
    model.fit(features, labels, epochs=epochs, batch_size=32, verbose=verbose)
    return model


def run(epochs=10, verbose=0):
    model = fit(*load_profiles("train"), epochs, verbose)
    model.save(config.TRAINED_MODEL)
    metrics = evaluate(model, "trained")

    # The scores above come from a model that never saw the test rows. The web app
    # gets a second model fitted on every row, because more data makes it better.
    data = load_raw_logs()
    vectorizer = build_vectorizer()
    features = vectorizer.fit_transform(data["log_content"]).toarray()
    labels = data["threat_label"].map(config.LABELS.index).to_numpy()
    final = fit(features[..., None], labels, epochs, verbose)
    export(final, vectorizer, config.ARTIFACT_DIR / "trained.npz")
    return metrics


if __name__ == "__main__":
    print_metrics(run(verbose=2))
    print(f"Saved {config.TRAINED_MODEL}")
