from django.conf import settings
from django.db import models


class ThreatEvent(models.Model):
    """One classified log line."""

    class Label(models.TextChoices):
        BENIGN = "Benign"
        ANOMALY = "Anomaly"
        ATTACK = "Attack"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="threat_events"
    )
    log_text = models.TextField()
    label = models.CharField(max_length=10, choices=Label.choices, db_index=True)
    confidence = models.FloatField(help_text="Softmax probability of the label, 0 to 1.")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self):
        return f"{self.label}: {self.log_text[:60]}"
