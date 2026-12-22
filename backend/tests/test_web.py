import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from ml import config, predictor
from siem.models import ThreatEvent
from siem.threat_log import log_threat

PREDICTION = predictor.Prediction(
    "Attack", 0.9, [("Benign", 0.04), ("Anomaly", 0.06), ("Attack", 0.9)]
)
PREDICT_URL = "/Predict_CyberThreat_Type/"


class WebTests(TestCase):
    def setUp(self):
        users = get_user_model().objects
        self.user = users.create_user("umar", password="s3cret-pass")
        self.staff = users.create_user("boss", password="s3cret-pass", is_staff=True)

    def test_private_pages_redirect_to_login(self):
        for name in ("dashboard", "Download_Trained_DataSets"):
            response = self.client.get(reverse(name))
            self.assertRedirects(response, f"/login/?next={reverse(name)}")

    def test_register_logs_the_user_in(self):
        response = self.client.post(
            "/register/",
            {"username": "new", "password1": "long-pass-91", "password2": "long-pass-91"},
        )
        self.assertRedirects(response, "/dashboard/")

    @patch("siem.views.log_threat")
    @patch("siem.views.predictor.predict", return_value=PREDICTION)
    def test_prediction_is_shown_saved_and_logged(self, _predict, log):
        self.client.force_login(self.user)
        response = self.client.post(PREDICT_URL, {"log_text": "<b>sql injection</b>"})
        self.assertContains(response, "Attack")
        self.assertContains(response, "&lt;b&gt;sql injection&lt;/b&gt;")
        self.assertEqual(ThreatEvent.objects.get(user=self.user).label, "Attack")
        log.assert_called_once_with("<b>sql injection</b>", "Attack", 0.9)

    def test_empty_log_is_rejected(self):
        self.client.force_login(self.user)
        response = self.client.post(PREDICT_URL, {"log_text": "  "})
        self.assertContains(response, "This field is required.")

    def test_visitor_text_is_not_stored(self):
        response = self.client.post(PREDICT_URL, {"log_text": "failed password my-secret-text"})
        self.assertContains(response, "my-secret-text")
        self.assertFalse(ThreatEvent.objects.filter(log_text__contains="my-secret").exists())

    def test_users_see_only_their_own_events(self):
        ThreatEvent.objects.create(
            user=self.staff, log_text="staff-only-line", label="Benign", confidence=1
        )
        self.client.force_login(self.user)
        self.assertNotContains(self.client.get("/dashboard/"), "staff-only-line")
        self.client.force_login(self.staff)
        self.assertContains(self.client.get("/dashboard/"), "staff-only-line")

    def test_training_needs_staff_and_post(self):
        for name in ("train_model", "federated_aggregation"):
            self.client.force_login(self.user)
            self.assertEqual(self.client.post(reverse(name)).status_code, 403)
            self.client.force_login(self.staff)
            self.assertEqual(self.client.get(reverse(name)).status_code, 405)

    @override_settings(SIEM_TRAINING_AVAILABLE=False)
    def test_training_is_refused_without_the_ml_packages(self):
        self.client.force_login(self.staff)
        response = self.client.post(reverse("train_model"), follow=True)
        self.assertContains(response, "requirements-ml.txt")

    def test_dataset_download(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cyber_event_profiles.csv"
            path.write_text("tfidf_a,label\n")
            with patch.object(config, "PROFILES_CSV", path):
                self.client.force_login(self.user)
                url = reverse("Download_Trained_DataSets")
                self.assertEqual(self.client.get(url).status_code, 403)
                self.client.force_login(self.staff)
                response = self.client.get(url)
                self.assertEqual(b"".join(response.streaming_content), b"tfidf_a,label\n")

    def test_newlines_cannot_forge_audit_entries(self):
        with self.assertLogs("siem.threats", "INFO") as captured:
            log_threat("line one\nfake entry", "Benign", 0.5)
        message = captured.records[0].getMessage()
        self.assertNotIn("\n", message)
        self.assertEqual(json.loads(message)["log"], "line one\nfake entry")
