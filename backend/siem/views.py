import json
from secrets import compare_digest
from threading import Lock

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.http import FileResponse, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from ml import config, predictor

from .forms import LogForm
from .models import ThreatEvent
from .threat_log import log_threat

_training_lock = Lock()


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    form = UserCreationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        login(request, form.save())
        return redirect("dashboard")
    return render(request, "register.html", {"form": form})


@login_required
@require_GET
def dashboard(request):
    events = ThreatEvent.objects.select_related("user")
    if not request.user.is_staff:
        events = events.filter(user=request.user)
    counts = dict(events.order_by().values_list("label").annotate(Count("id")))
    return render(
        request,
        "dashboard.html",
        {
            "total": sum(counts.values()),
            "tiles": [(label, counts.get(label, 0)) for label in reversed(config.LABELS)],
            "events": events[:25],
            "training_available": settings.SIEM_TRAINING_AVAILABLE,
            "metrics": config.read_metrics(),
        },
    )


def predict_cyber_threat_type(request):
    form = LogForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        log_text = form.cleaned_data["log_text"]
        try:
            result = predictor.predict(log_text, settings.SIEM_ACTIVE_MODEL)
        except predictor.UnknownVocabulary as error:
            form.add_error("log_text", str(error))
        else:
            # Visitors can try the model, but their text is not stored.
            if request.user.is_authenticated:
                save_event(log_text, result, ThreatEvent.Source.USER, request.user)
            return render(request, "predict_result.html", {"result": result, "log_text": log_text})
    return render(request, "predict_form.html", {"form": form})


def save_event(log_text, result, source, user=None):
    ThreatEvent.objects.create(
        user=user,
        source=source,
        log_text=log_text,
        label=result.label,
        confidence=result.confidence,
    )
    log_threat(log_text, result.label, result.confidence)


@csrf_exempt  # authenticated by token, not by cookie
@require_POST
def ingest_log(request):
    """Classify and store one log line sent by another system."""
    token = settings.SIEM_INGEST_TOKEN
    sent = request.headers.get("Authorization", "")
    if not token or not compare_digest(sent.encode(), f"Bearer {token}".encode()):
        return JsonResponse({"error": "Missing or wrong token."}, status=401)
    try:
        body = json.loads(request.body)
    except ValueError:
        body = None
    form = LogForm({"log_text": body.get("log")} if isinstance(body, dict) else {})
    if not form.is_valid():
        return JsonResponse({"error": 'Send JSON such as {"log": "one log line"}.'}, status=400)
    log_text = form.cleaned_data["log_text"]
    try:
        result = predictor.predict(log_text, settings.SIEM_ACTIVE_MODEL)
    except predictor.UnknownVocabulary as error:
        return JsonResponse({"error": str(error)}, status=422)
    save_event(log_text, result, ThreatEvent.Source.API)
    return JsonResponse(
        {"label": result.label, "confidence": round(result.confidence, 4)}, status=201
    )


def _run_training(request, job, success):
    """Run a training job for a staff user, one at a time per server process."""
    if not request.user.is_staff:
        raise PermissionDenied
    if not settings.SIEM_TRAINING_AVAILABLE:
        messages.error(request, "Training needs the packages in requirements-ml.txt.")
        return redirect("dashboard")
    if not _training_lock.acquire(blocking=False):
        messages.warning(request, "A training job is already running.")
        return redirect("dashboard")
    try:
        metrics = job()
    except FileNotFoundError as error:
        messages.error(request, str(error))
    else:
        messages.success(request, f"{success} Held-out accuracy: {metrics['accuracy']:.1%}.")
    finally:
        _training_lock.release()
    return redirect("dashboard")


@login_required
@require_POST
def train_model(request):
    def job():
        from ml import preprocessing, train

        preprocessing.run()
        return train.run()

    return _run_training(request, job, "Model trained and saved.")


@login_required
@require_POST
def federated_aggregation(request):
    def job():
        from ml import federated_aggregator, federated_client

        federated_client.run()
        return federated_aggregator.run()

    return _run_training(request, job, "Client models aggregated.")


@login_required
@require_GET
def download_trained_datasets(request):
    if not request.user.is_staff:
        raise PermissionDenied
    if not config.PROFILES_CSV.exists():
        messages.error(request, "No processed dataset yet. Train the model first.")
        return redirect("dashboard")
    return FileResponse(
        config.PROFILES_CSV.open("rb"), as_attachment=True, filename=config.PROFILES_CSV.name
    )
