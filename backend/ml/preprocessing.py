"""Turn raw_event_logs.csv into TF-IDF features.

Usage: python -m ml.preprocessing
"""

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import GroupShuffleSplit, train_test_split

from . import config
from .text import normalise_log


def load_raw_logs(path=config.RAW_LOGS_CSV):
    config.require(path, "Run: python -m ml.generate_dataset")
    data = pd.read_csv(path, encoding="utf-8")
    missing = {"log_content", "threat_label"} - set(data.columns)
    if missing:
        raise ValueError(f"{path.name} is missing columns: {', '.join(sorted(missing))}")
    data = data.dropna(subset=["log_content", "threat_label"])
    unknown = set(data["threat_label"]) - set(config.LABELS)
    if unknown:
        raise ValueError(f"Unknown threat_label values: {', '.join(sorted(map(str, unknown)))}")
    return data.reset_index(drop=True)


def split(data):
    """Return train and test row positions.

    When the data has a template_id column, no template appears on both sides.
    Otherwise near-identical lines would leak into the test set.
    """
    if "template_id" in data.columns:
        test_parts = []
        for _, rows in data.groupby("threat_label"):
            splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=config.SEED)
            _, test = next(splitter.split(rows, groups=rows["template_id"]))
            test_parts.extend(rows.index[test])
        test = sorted(test_parts)
        return sorted(set(data.index) - set(test)), test
    return train_test_split(
        data.index.to_list(),
        test_size=0.2,
        stratify=data["threat_label"],
        random_state=config.SEED,
    )


def build_vectorizer():
    return TfidfVectorizer(
        preprocessor=normalise_log,
        max_features=config.MAX_FEATURES,
        stop_words="english",
        sublinear_tf=True,
    )


def run():
    data = load_raw_logs()
    train_rows, _ = split(data)
    vectorizer = build_vectorizer()
    # Fit on the training rows only, so the test rows stay unseen.
    vectorizer.fit(data.loc[train_rows, "log_content"])

    profiles = pd.DataFrame(
        vectorizer.transform(data["log_content"]).toarray(),
        columns=[f"tfidf_{word}" for word in vectorizer.get_feature_names_out()],
    ).round(6)
    profiles["label"] = data["threat_label"]
    profiles["split"] = "test"
    profiles.loc[train_rows, "split"] = "train"

    config.ARTIFACT_DIR.mkdir(exist_ok=True)
    profiles.to_csv(config.PROFILES_CSV, index=False)
    joblib.dump(vectorizer, config.VECTORIZER_FILE)
    return profiles


def load_profiles(part):
    """Return model-ready (X, y) for "train" or "test"."""
    config.require(config.PROFILES_CSV, "Run: python -m ml.preprocessing")
    profiles = pd.read_csv(config.PROFILES_CSV)
    profiles = profiles[profiles["split"] == part]
    features = profiles.drop(columns=["label", "split"]).to_numpy("float32")
    labels = profiles["label"].map(config.LABELS.index).to_numpy()
    return features[..., None], labels


if __name__ == "__main__":
    result = run()
    print(f"Saved {len(result)} rows to {config.PROFILES_CSV}")
    print(result.groupby(["split", "label"]).size().to_string())
