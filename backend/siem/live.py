"""The public live page: requests to this site, sample logs and a DShield feed."""

import json
import logging
import random
import re
from datetime import timedelta
from urllib.error import URLError
from urllib.parse import unquote_plus
from urllib.request import Request, urlopen

from django.conf import settings
from django.core.cache import cache
from django.db import DatabaseError
from django.db.models import Count
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_safe
from ml import config, predictor
from ml.generate_dataset import TEMPLATES, fill

from .forms import LogForm
from .models import ThreatEvent

logger = logging.getLogger(__name__)

PUBLIC_SOURCES = (ThreatEvent.Source.SITE, ThreatEvent.Source.SAMPLE)
KEEP_PUBLIC_EVENTS = 500
SAMPLE_EVERY = timedelta(seconds=6)
FEED_URL = "https://isc.sans.edu/api"
UNRECORDED = ("/static/", "/live/", "/healthz", "/api/")

# Requests are shown publicly, so a visitor's own text must never be. A probe is
# replaced by a standard example of its kind and other unknown paths by a placeholder.
PROBES = (
    (r"\.env\b", "/.env"),
    (r"\.git(/|$)", "/.git/config"),
    (r"wp-(login|admin|content|includes)|xmlrpc|wordpress", "/wp-login.php"),
    (r"php-?my-?admin|/pma\b", "/phpmyadmin/index.php"),
    (r"cgi-bin|/bin/(ba)?sh", "/cgi-bin/../../../../bin/sh"),
    (r"\.\./|etc/passwd", "/../../etc/passwd"),
    (r"<script", "/search?q=<script>alert(1)</script>"),
    (r"union\s+select|'\s*or\s+1=1", "/?id=1 UNION SELECT password FROM users"),
)


def public_path(request):
    raw = unquote_plus(request.get_full_path()).lower()
    for pattern, example in PROBES:
        if re.search(pattern, raw):
            return example
    return request.path if request.resolver_match else "/unlisted-page"


def save_public_event(line, source, classify_as=None):
    result = predictor.predict(classify_as or line, settings.SIEM_ACTIVE_MODEL)
    ThreatEvent.objects.create(
        log_text=line, source=source, label=result.label, confidence=result.confidence
    )


class SiteRequestMiddleware:
    """Classify the requests this site receives, without storing who sent them."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not request.path.startswith(UNRECORDED):
            method = request.method if request.method in {"GET", "POST", "HEAD"} else "OPTIONS"
            line = f"{method} {public_path(request)} HTTP/1.1 {response.status_code}"
            try:
                # Training lines end in an IP address, so the model gets a dummy one.
                save_public_event(line, ThreatEvent.Source.SITE, f"{line} from 0.0.0.0")
            except (DatabaseError, predictor.UnknownVocabulary):
                logger.exception("Could not record a site request")
        return response


def add_samples():
    """Add a sample log line when the last one is old enough."""
    samples = ThreatEvent.objects.filter(source=ThreatEvent.Source.SAMPLE)
    last = samples.values_list("created_at", flat=True).first()
    if last and timezone.now() - last < SAMPLE_EVERY:
        return
    for _ in range(1 if last else 12):
        kind = random.choices(config.LABELS, weights=(6, 2, 2))[0]
        line = fill(random.choice(TEMPLATES[kind]), random)
        save_public_event(line, ThreatEvent.Source.SAMPLE)
    public = ThreatEvent.objects.filter(source__in=PUBLIC_SOURCES)
    old = public.values_list("id", flat=True)[KEEP_PUBLIC_EVENTS:]
    ThreatEvent.objects.filter(id__in=list(old)).delete()


def public_events():
    public = ThreatEvent.objects.filter(source__in=PUBLIC_SOURCES)
    counts = dict(public.order_by().values_list("label").annotate(Count("id")))
    return {
        "total": sum(counts.values()),
        "tiles": [(label, counts.get(label, 0)) for label in reversed(config.LABELS)],
        "events": public[:15],
        "show_source": True,
    }


@require_safe
def live(request):
    add_samples()
    return render(request, "live.html", {**public_events(), "form": LogForm()})


@require_safe
def events(request):
    add_samples()
    return render(request, "_live_events.html", public_events())


def fetch_json(path):
    request = Request(f"{FEED_URL}/{path}?json", headers={"User-Agent": "siem-demo/1.0"})
    with urlopen(request, timeout=8) as response:
        return json.load(response)


def load_feed():
    today = timezone.now().date()
    ports = fetch_json("topports/records/8")
    days = fetch_json(f"dailysummary/{today - timedelta(days=2)}/{today}")
    # Today is still being counted, so report the last complete day.
    complete = [day for day in days if day["date"] < today.isoformat()]
    rows = [row for row in ports.values() if isinstance(row, dict)]
    return {
        "date": ports["date"],
        "ports": [
            {name: int(row[name]) for name in ("targetport", "records", "sources")} for row in rows
        ],
        "yesterday": {
            "date": complete[-1]["date"],
            "records": int(complete[-1]["records"]),
            "sources": int(complete[-1]["sources"]),
        },
    }


@require_safe
def feed(request):
    data = cache.get("dshield")
    if data is None:
        try:
            data = load_feed()
            cache.set("dshield", data, 60 * 60)
        except (URLError, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            logger.exception("DShield feed failed")
            data = {}
            cache.set("dshield", data, 5 * 60)
    return render(request, "_live_feed.html", {"feed": data})


@require_safe
def healthz(request):
    return HttpResponse("ok", content_type="text/plain")
