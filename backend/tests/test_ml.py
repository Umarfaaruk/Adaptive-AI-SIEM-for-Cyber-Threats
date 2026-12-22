"""Runs the full pipeline for a single epoch in a temporary folder."""

import tempfile
from pathlib import Path
from unittest.mock import patch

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
            "METRICS_FILE": root / "metrics.json",
        }
        models = {"trained": paths["TRAINED_MODEL"], "federated": paths["FEDERATED_MODEL"]}
        for patcher in (
            patch.multiple(config, **paths),
            patch.dict(predictor.MODEL_FILES, models),
        ):
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        preprocessing.run()
        train.run(epochs=1)
        federated_client.run(n_clients=2)
        federated_aggregator.run()

    def test_metrics_are_recorded_for_both_models(self):
        metrics = config.read_metrics()
        self.assertEqual(set(metrics), {"trained", "federated"})
        self.assertEqual(np.sum(metrics["trained"]["confusion_matrix"]), 450)

    def test_both_models_predict(self):
        for name in predictor.MODEL_FILES:
            result = predictor.predict("Failed password for root from 192.0.2.1", name)
            self.assertIn(result.label, config.LABELS)
            self.assertAlmostEqual(sum(score for _, score in result.probabilities), 1, places=4)

    def test_label_matches_model_output_index(self):
        class FixedModel:
            def __call__(self, _features):
                return self

            def numpy(self):
                return np.array([[0.1, 0.7, 0.2]])

        vectorizer = predictor.joblib.load(config.VECTORIZER_FILE)
        with patch.object(predictor, "_load", return_value=(vectorizer, FixedModel())):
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
            preprocessing.normalise_log("From 10.0.0.1 port 22").split(),
            ["from", "ipaddr", "port", "num"],
        )

    def test_committed_dataset_matches_the_generator(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "logs.csv"
            generate_dataset.run(path)
            self.assertEqual(path.read_bytes(), config.RAW_LOGS_CSV.read_bytes())
