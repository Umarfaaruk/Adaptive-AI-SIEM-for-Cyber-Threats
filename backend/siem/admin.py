from django.contrib import admin

from .models import ThreatEvent


@admin.register(ThreatEvent)
class ThreatEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "label", "confidence", "source", "user", "log_text")
    list_filter = ("label", "source", "created_at")
    search_fields = ("log_text", "user__username")
    readonly_fields = ("created_at",)
