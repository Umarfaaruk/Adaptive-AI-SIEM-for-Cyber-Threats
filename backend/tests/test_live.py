import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from siem.models import ThreatEvent

PORTS = {
    "0": {"rank": 1, "targetport": 443, "records": 369262, "targets": 251, "sources": 7404},
    "date": "2026-12-22",
    "limit": 1,
}
DAYS = [{"date": "2020-01-01", "records": 18458992, "sources": 175764, "targets": 997}]


class LiveTests(TestCase):
    def setUp(self):
        cache.clear()

    def site_logs(self):
        events = ThreatEvent.objects.filter(source="site").order_by("id")
        return [(event.log_text, event.label) for event in events]

    def test_page_starts_with_labelled_samples(self):
        response = self.client.get("/")
        self.assertContains(response, "Sample</td>")
        self.assertEqual(ThreatEvent.objects.filter(source="sample").count(), 12)

    def test_uptime_checks_with_head_requests_work(self):
        self.assertEqual(self.client.head("/").status_code, 200)

    def test_polling_does_not_add_samples_too_fast_or_record_itself(self):
        self.client.get("/")
        before = ThreatEvent.objects.count()
        self.client.get("/live/events/")
        self.assertEqual(ThreatEvent.objects.count(), before)

    def test_probes_are_recorded_as_attacks(self):
        for path in (
            "/.env",
            "/.git/config",
            "/blog/wp-login.php",
            "/pma/",
            "/x?f=../../etc/passwd",
            "/?q=<script>x",
            "/?id=1%20union%20select%202",
        ):
            self.client.get(path)
        logs = self.site_logs()
        self.assertEqual(len(logs), 7)
        self.assertEqual({label for _, label in logs}, {"Attack"}, logs)

    def test_visitor_text_and_address_are_never_published(self):
        self.client.get("/my-private-text?q=secret", REMOTE_ADDR="198.51.100.7")
        self.client.get("/login/?next=/secret/")
        logs = self.site_logs()
        self.assertEqual(logs[0], ("GET /unlisted-page HTTP/1.1 404", "Anomaly"))
        self.assertEqual(logs[1], ("GET /login/ HTTP/1.1 200", "Benign"))

    def test_private_events_stay_off_the_public_page(self):
        user = get_user_model().objects.create_user("umar")
        for source in ("user", "api"):
            ThreatEvent.objects.create(
                user=user, source=source, log_text="private-line", label="Benign", confidence=1
            )
        self.assertNotContains(self.client.get("/"), "private-line")

    def test_old_public_events_are_removed(self):
        with patch("siem.live.KEEP_PUBLIC_EVENTS", 5):
            self.client.get("/live/events/")
        self.assertEqual(ThreatEvent.objects.count(), 5)

    def test_feed_is_shown_and_cached(self):
        with patch("siem.live.fetch_json", side_effect=[PORTS, DAYS]) as fetch:
            self.assertContains(self.client.get("/live/feed/"), "369,262")
            self.assertContains(self.client.get("/live/feed/"), "18,458,992")
        self.assertEqual(fetch.call_count, 2)

    def test_feed_failure_does_not_break_the_page(self):
        with (
            patch("siem.live.fetch_json", side_effect=TimeoutError),
            self.assertLogs("siem.live", "ERROR"),
        ):
            self.assertContains(self.client.get("/live/feed/"), "not available right now")


@override_settings(SIEM_INGEST_TOKEN="token-1")
class IngestTests(TestCase):
    def send(self, body, token="token-1"):
        return self.client.post(
            "/api/logs/",
            body,
            content_type="application/json",
            headers={"Authorization": f"Bearer {token}"},
        )

    def test_log_is_classified_and_stored(self):
        response = self.send(json.dumps({"log": "Failed password for root from 192.0.2.1"}))
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["label"], "Attack")
        self.assertEqual(ThreatEvent.objects.get().source, "api")

    def test_wrong_token_is_refused(self):
        self.assertEqual(self.send("{}", token="nope").status_code, 401)
        with override_settings(SIEM_INGEST_TOKEN=""):
            self.assertEqual(self.send("{}", token="").status_code, 401)

    def test_bad_body_is_refused(self):
        for body in ("not json", "[]", "{}", '{"log": ""}'):
            self.assertEqual(self.send(body).status_code, 400)
