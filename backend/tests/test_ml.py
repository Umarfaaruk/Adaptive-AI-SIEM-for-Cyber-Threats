"""Runs the full pipeline for a single epoch in a temporary folder."""

import tempfile
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
from django.test import SimpleTestCase
from ml import (
    config,
    federated_aggregator,
    federated_client,
    generate_dataset,
    predictor,
    preprocessing,
    train,
)
from ml.inference import NumpyModel
from ml.text import normalise_log
from tensorflow.keras.models import load_model


class PipelineTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root = Path(folder.name)
        paths = {
            "ARTIFACT_DIR": root,
            "PROFILES_CSV": root / "cyber_event_profiles.csv",
            "VECTORIZER_FILE": root / "tfidf_vectorizer.pkl",
            "TRAINED_MODEL": root / "trained_model.keras",
            "FEDERATED_MODEL": root / "aggregated_model.keras",
            "CLIENT_DIR": root / "clients",
        }
        patcher = patch.multiple(config, **paths)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        preprocessing.run()
        train.run(epochs=1)
        federated_client.run(n_clients=2)
        federated_aggregator.run()

    def test_metrics_are_recorded_for_both_models(self):
        metrics = config.read_metrics()
        self.assertEqual(set(metrics), {"trained", "federated"})
        self.assertEqual(
            np.sum(metrics["trained"]["confusion_matrix"]), metrics["trained"]["test_rows"]
        )

    def test_both_models_predict(self):
        for name in ("trained", "federated"):
            result = predictor.predict("Failed password for root from 192.0.2.1", name)
            self.assertIn(result.label, config.LABELS)
            self.assertAlmostEqual(sum(score for _, score in result.probabilities), 1, places=4)

    def test_numpy_model_matches_keras(self):
        vectorizer = joblib.load(config.VECTORIZER_FILE)
        keras_model = load_model(config.FEDERATED_MODEL)
        numpy_model = NumpyModel(config.ARTIFACT_DIR / "federated.npz")
        for text in ("Failed password for root from 192.0.2.1", "GET / HTTP/1.1 200 GET GET"):
            features = numpy_model.vectorise(text)
            np.testing.assert_allclose(features, vectorizer.transform([text]).toarray()[0])
            expected = keras_model.predict(features.reshape(1, -1, 1), verbose=0)[0]
            np.testing.assert_allclose(numpy_model.scores(features), expected, atol=1e-5)

    def test_label_matches_model_output_index(self):
        with patch.object(NumpyModel, "scores", return_value=np.array([0.1, 0.7, 0.2])):
            self.assertEqual(predictor.predict("failed password").label, "Anomaly")

    def test_unknown_words_are_refused(self):
        with self.assertRaises(predictor.UnknownVocabulary):
            predictor.predict("zzz qqq")


class UnitTests(SimpleTestCase):
    def test_fedavg_weights_clients_by_rows(self):
        merged = federated_aggregator.average_weights(
            [[np.array([0.0, 4.0])], [np.array([4.0, 0.0])]], [1, 3]
        )
        np.testing.assert_allclose(merged[0], [3.0, 1.0])

    def test_no_template_is_in_both_splits(self):
        data = preprocessing.load_raw_logs()
        train_rows, test_rows = preprocessing.split(data)
        self.assertFalse(
            set(data.loc[train_rows, "template_id"]) & set(data.loc[test_rows, "template_id"])
        )

    def test_ip_addresses_and_numbers_are_masked(self):
        self.assertEqual(
            normalise_log("From 10.0.0.1 port 22").split(),
            ["from", "ipaddr", "port", "num"],
        )

    def test_committed_dataset_matches_the_generator(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "logs.csv"
            generate_dataset.run(path)
            self.assertEqual(path.read_bytes(), config.RAW_LOGS_CSV.read_bytes())
