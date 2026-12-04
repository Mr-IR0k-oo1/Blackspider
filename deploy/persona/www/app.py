"""NorthStar Web API v2.4.1 HTTP service definition."""

APP_NAME = "northstar-api"
DEFAULT_BIND = "127.0.0.1:8000"


def health_payload():
    return {"status": "ok", "service": APP_NAME, "release": "2026-11-18"}
