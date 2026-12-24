# -*- coding: utf-8 -*-
"""Firebase Cloud Messaging (FCM HTTP v1) sender for companion Android click-to-call."""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time
from typing import Any, Dict, Optional

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

logger = logging.getLogger(__name__)

FCM_MESSAGING_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"

_token_lock = threading.Lock()
_cached_oauth_token: Dict[str, Any] = {
    "client_email": None,
    "access_token": None,
    "expires_at": 0.0,
}


class FCMDeliveryError(Exception):
    """Raised when an FCM message cannot be delivered."""

    def __init__(self, message: str, *, status_code: int = 502, unregistered: bool = False):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.unregistered = unregistered


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def load_service_account_info(app_config: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Load Firebase service account credentials from config or environment."""
    cfg = app_config or {}
    inline_raw = (
        cfg.get("FIREBASE_CREDENTIALS_JSON")
        or os.environ.get("FIREBASE_CREDENTIALS_JSON")
        or ""
    ).strip()
    path_or_raw = (
        cfg.get("FIREBASE_CREDENTIALS")
        or os.environ.get("FIREBASE_CREDENTIALS")
        or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        or ""
    ).strip()

    raw_json = ""
    if inline_raw:
        if inline_raw.startswith("{"):
            raw_json = inline_raw
        else:
            try:
                raw_json = base64.b64decode(inline_raw).decode("utf-8")
            except Exception as exc:
                raise FCMDeliveryError(f"Invalid base64 FIREBASE_CREDENTIALS_JSON: {exc}") from exc
    elif path_or_raw:
        if path_or_raw.startswith("{"):
            raw_json = path_or_raw
        elif os.path.isfile(path_or_raw):
            with open(path_or_raw, "r", encoding="utf-8") as fh:
                raw_json = fh.read()
        else:
            logger.warning("FIREBASE_CREDENTIALS path does not exist: %s", path_or_raw)
            return None

    if not raw_json:
        return None

    try:
        info = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise FCMDeliveryError(f"Invalid Firebase service account JSON: {exc}") from exc

    required = ("client_email", "private_key")
    missing = [key for key in required if not info.get(key)]
    if missing:
        raise FCMDeliveryError(f"Firebase service account JSON missing fields: {', '.join(missing)}")

    override_project = (cfg.get("FIREBASE_PROJECT_ID") or os.environ.get("FIREBASE_PROJECT_ID") or "").strip()
    if override_project:
        info["project_id"] = override_project

    if not info.get("project_id"):
        raise FCMDeliveryError("Firebase project_id is missing in service account JSON and FIREBASE_PROJECT_ID")

    return info


def is_fcm_configured(app_config: Optional[Dict[str, Any]] = None) -> bool:
    """Return True if Firebase service account credentials are available."""
    try:
        return load_service_account_info(app_config) is not None
    except FCMDeliveryError:
        return False


def _get_access_token(sa_info: Dict[str, Any]) -> str:
    """Obtain and cache a Google OAuth2 bearer token for FCM HTTP v1."""
    now = time.time()
    client_email = sa_info["client_email"]

    with _token_lock:
        if (
            _cached_oauth_token["client_email"] == client_email
            and _cached_oauth_token["access_token"]
            and _cached_oauth_token["expires_at"] - 120 > now
        ):
            return _cached_oauth_token["access_token"]

        token_uri = sa_info.get("token_uri") or DEFAULT_TOKEN_URI
        iat = int(now)
        exp = iat + 3600

        header_b64 = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        claims_b64 = _b64url(
            json.dumps(
                {
                    "iss": client_email,
                    "scope": FCM_MESSAGING_SCOPE,
                    "aud": token_uri,
                    "iat": iat,
                    "exp": exp,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

        private_key_pem = sa_info["private_key"].replace("\\n", "\n").encode("utf-8")
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        assertion = f"{header_b64}.{claims_b64}.{_b64url(signature)}"

        try:
            resp = requests.post(
                token_uri,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
                timeout=10,
            )
        except requests.RequestException as exc:
            raise FCMDeliveryError(f"Failed to reach Google OAuth2 endpoint: {exc}") from exc

        if resp.status_code != 200:
            raise FCMDeliveryError(
                f"Google OAuth2 token exchange failed ({resp.status_code}): {resp.text[:300]}",
                status_code=502,
            )

        token_data = resp.json()
        access_token = token_data.get("access_token")
        expires_in = int(token_data.get("expires_in", 3600))
        if not access_token:
            raise FCMDeliveryError("Google OAuth2 response did not include access_token")

        _cached_oauth_token["client_email"] = client_email
        _cached_oauth_token["access_token"] = access_token
        _cached_oauth_token["expires_at"] = now + expires_in
        return access_token


def send_call_fcm_push(
    fcm_token: str,
    data_payload: Dict[str, Any],
    app_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Send a high-priority FCM data message to a paired Android phone."""
    if not fcm_token:
        raise FCMDeliveryError("Paired device does not have an FCM registration token.", status_code=400)

    sa_info = load_service_account_info(app_config)
    if sa_info is None:
        return {
            "sent": False,
            "configured": False,
            "message_id": None,
            "warning": "Firebase credentials (FIREBASE_CREDENTIALS) are not configured on the server.",
        }

    access_token = _get_access_token(sa_info)
    project_id = sa_info["project_id"]
    endpoint = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"

    # FCM data payloads require all values to be strings
    stringified_data = {str(k): "" if v is None else str(v) for k, v in data_payload.items()}

    body = {
        "message": {
            "token": fcm_token,
            "data": stringified_data,
            "android": {
                "priority": "HIGH",
                "ttl": "120s",
            },
        }
    }

    try:
        resp = requests.post(
            endpoint,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json; charset=utf-8",
            },
            json=body,
            timeout=10,
        )
    except requests.RequestException as exc:
        raise FCMDeliveryError(f"Network error contacting FCM: {exc}") from exc

    if 200 <= resp.status_code < 300:
        resp_json = resp.json() if resp.content else {}
        return {
            "sent": True,
            "configured": True,
            "message_id": resp_json.get("name"),
        }

    unregistered = False
    error_detail = resp.text[:400]
    try:
        err_json = resp.json()
        error_obj = err_json.get("error", {})
        error_detail = error_obj.get("message") or error_detail
        for detail in error_obj.get("details", []):
            if detail.get("errorCode") in ("UNREGISTERED", "INVALID_ARGUMENT"):
                if detail.get("errorCode") == "UNREGISTERED":
                    unregistered = True
    except Exception:
        pass

    raise FCMDeliveryError(
        f"FCM push rejected ({resp.status_code}): {error_detail}",
        status_code=502,
        unregistered=unregistered,
    )
