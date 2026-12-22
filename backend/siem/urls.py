from django.contrib.auth import views as auth_views
from django.urls import path

from . import live, views

urlpatterns = [
    path("", live.live, name="live"),
    path("live/events/", live.events, name="live_events"),
    path("live/feed/", live.feed, name="live_feed"),
    path("healthz", live.healthz, name="healthz"),
    path("api/logs/", views.ingest_log, name="ingest_log"),
    path(
        "login/",
        auth_views.LoginView.as_view(template_name="login.html", redirect_authenticated_user=True),
        name="login",
    ),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("register/", views.register, name="register"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path(
        "Predict_CyberThreat_Type/",
        views.predict_cyber_threat_type,
        name="Predict_CyberThreat_Type",
    ),
    path("train_model/", views.train_model, name="train_model"),
    path("federated_aggregation/", views.federated_aggregation, name="federated_aggregation"),
    path(
        "Download_Trained_DataSets/",
        views.download_trained_datasets,
        name="Download_Trained_DataSets",
    ),
]
