"""Shared helpers: audit logging, scope enforcement, redaction."""
import json
from urllib.parse import urlparse

from .models import AuditLog

MAX_CONCURRENT_ASSESSMENTS = 3
DEFAULT_TIMEOUT_SECONDS = 300
# Only the localhost test backend may be actively probed, plus the owner's
# own Railway test-backend fixture (owner-approved 2026-12-05; fake users only,
# no real data or money). No other host may be probed.
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1",
               "rare-transformation-production-1000ce3a.up.railway.app"}


def audit(db, actor, action, target="", detail=""):
    db.add(AuditLog(actor=actor, action=action, target=target, detail=detail))
    db.commit()


def scope_hosts(scope):
    try:
        return json.loads(scope.allowed_hosts or "[]")
    except Exception:
        return []


def host_allowed(scope, host: str) -> bool:
    """Exact allowlist match, no wildcards."""
    return host in scope_hosts(scope)


def target_host(target_ref: str):
    """Return the host of a target_ref (URL or bare host)."""
    ref = target_ref.strip()
    if "://" not in ref:
        ref = "http://" + ref
    try:
        return urlparse(ref).hostname
    except Exception:
        return None


def is_localhost_target(target_ref: str) -> bool:
    return target_host(target_ref) in LOCAL_HOSTS


def redact_token(tok: str) -> str:
    if not tok:
        return ""
    return f"{tok[:4]}…[redacted, {len(tok)} chars]"


def redact_obj(obj):
    """Recursively redact any 'token'/'password'/'secret' values in a dict."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = k.lower()
            if lk in ("token", "password", "secret", "authorization") or "token" in lk:
                out[k] = redact_token(str(v)) if isinstance(v, str) else "[redacted]"
            else:
                out[k] = redact_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 500:
        return obj[:500]
    return obj
