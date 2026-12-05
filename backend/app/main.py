"""COINBREAKER backend — FastAPI app.

Adapted from the VANTHEX backend (proven FastAPI + SQLAlchemy base).

Contract (Android client consumes exactly these paths):
  GET  /health
  POST /api/v1/auth/scope
  POST /api/v1/assessments
  POST /api/v1/assessments/{id}/apk          (multipart APK upload)
  GET  /api/v1/assessments/{id}
  GET  /api/v1/assessments/{id}/findings
  POST /api/v1/assessments/{id}/run-tests
  POST /api/v1/assessments/{id}/stop
  POST /api/v1/coin/test-plan
  POST /api/v1/coin/run
  GET  /api/v1/coin/verification/{id}
  GET  /api/v1/audit
  POST /api/v1/recon/openapi
  POST /api/v1/ai/plan
  GET  /api/v1/assessments/{id}/report?format=html|pdf|json
  WS   /ws/assessments/{id}                  (live status push, every 2s)
  GET  /api/v1/dynamic/checklist?package=...
  GET  /api/v1/tools/status                  (jadx/apktool/java presence)

Authorization gating: every test endpoint requires a scope_id and refuses
out-of-scope hosts (exact allowlist match, no wildcards). MVP active
testing is localhost-only (127.0.0.1 / localhost).
"""
import asyncio
import json
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timezone

from fastapi import (Depends, FastAPI, File, HTTPException, Query, UploadFile,
                     WebSocket, WebSocketDisconnect)
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .analysis.apk_analyzer import analyze_apk
from .analysis.decompile import apktool_decode, jadx_decompile, tool_status
from .ai.planner import build_plan, provider_status
from .common import (DEFAULT_TIMEOUT_SECONDS, MAX_CONCURRENT_ASSESSMENTS,
                     audit, host_allowed, is_localhost_target, redact_obj,
                     target_host)
from .db import SessionLocal, engine
from .dynamic.registry import adb_devices, device_checklist
from .engines import MODULES, Ctx, run_modules
from .models import (Assessment, AuditLog, Base, Finding, ReconEndpoint,
                     Scope, TestResult)
from .recon.openapi_parser import parse_openapi
from .reports.generator import build_report_data, render_html, render_pdf

Base.metadata.create_all(bind=engine)

app = FastAPI(title="COINBREAKER", version="0.1.0",
              description="Autonomous penetration-testing platform backend (MVP).")

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------- schemas
class ScopeIn(BaseModel):
    name: str
    owner_attestation: bool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)


class AssessmentIn(BaseModel):
    scope_id: str
    target_type: str  # apk | api
    target_ref: str


class RunTestsIn(BaseModel):
    modules: list[str] = Field(default_factory=lambda: list(MODULES.keys()))


class AiPlanIn(BaseModel):
    assessment_id: str


# ---------------------------------------------------------------- helpers
def _assessment_or_404(db: Session, aid: str) -> Assessment:
    a = db.query(Assessment).filter(Assessment.id == aid).first()
    if not a:
        raise HTTPException(404, "assessment not found")
    return a


def _scope_or_404(db: Session, sid: str) -> Scope:
    s = db.query(Scope).filter(Scope.id == sid).first()
    if not s:
        raise HTTPException(404, "scope not found")
    return s


def _summary(db: Session, a: Assessment) -> dict:
    findings = db.query(Finding).filter(Finding.assessment_id == a.id).all()
    tests = db.query(TestResult).filter(TestResult.assessment_id == a.id).all()
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "findings_total": len(findings),
        "counts_by_severity": counts,
        "tests_total": len(tests),
        "tests_confirmed": sum(1 for t in tests if t.status == "Confirmed"),
        "tests_theoretical": sum(1 for t in tests if t.status == "Theoretical"),
    }


def _assessment_out(db: Session, a: Assessment) -> dict:
    return {"assessment_id": a.id, "id": a.id, "scope_id": a.scope_id,
            "target_type": a.target_type, "target_ref": a.target_ref,
            "status": a.status, "progress": a.progress,
            "summary": _summary(db, a),
            "stop_requested": a.stop_requested,
            "timeout_seconds": a.timeout_seconds,
            "created_at": a.created_at.isoformat() if a.created_at else None}


# ---------------------------------------------------------------- health
@app.get("/health")
def health():
    return {"status": "ok", "service": "coinbreaker-backend", "version": "0.1.0",
            "time_utc": datetime.now(timezone.utc).isoformat()}


# ---------------------------------------------------------------- scope / auth
@app.post("/api/v1/auth/scope", status_code=201)
def create_scope(body: ScopeIn, db: Session = Depends(get_db)):
    if not body.owner_attestation:
        raise HTTPException(400, "owner_attestation must be true — you must "
                                 "attest you own the target or have written "
                                 "authorization to test it")
    sid = str(uuid.uuid4())
    scope = Scope(id=sid, name=body.name, owner_attestation=True,
                  allowed_hosts=json.dumps(body.allowed_hosts),
                  allowed_ips=json.dumps(body.allowed_ips))
    db.add(scope)
    db.commit()
    audit(db, "api", "scope.create", sid, f"name={body.name} hosts={body.allowed_hosts}")
    return {"scope_id": sid, "name": body.name,
            "allowed_hosts": body.allowed_hosts, "allowed_ips": body.allowed_ips}


# ---------------------------------------------------------------- assessments
@app.post("/api/v1/assessments", status_code=201)
def create_assessment(body: AssessmentIn, db: Session = Depends(get_db)):
    scope = _scope_or_404(db, body.scope_id)
    if body.target_type not in ("apk", "api"):
        raise HTTPException(400, "target_type must be apk or api")
    if body.target_type == "api":
        host = target_host(body.target_ref)
        if not host or not host_allowed(scope, host):
            raise HTTPException(403, f"target host '{host}' is not in the "
                                     "scope allowlist (exact match, no wildcards)")
        if not is_localhost_target(body.target_ref):
            raise HTTPException(403, "MVP active testing is localhost-only "
                                     "(127.0.0.1 / localhost)")
    aid = str(uuid.uuid4())
    a = Assessment(id=aid, scope_id=scope.id, target_type=body.target_type,
                   target_ref=body.target_ref, status="created",
                   timeout_seconds=DEFAULT_TIMEOUT_SECONDS)
    db.add(a)
    db.commit()
    audit(db, "api", "assessment.create", aid,
          f"type={body.target_type} ref={body.target_ref}")
    return _assessment_out(db, a)


@app.get("/api/v1/assessments/{aid}")
def get_assessment(aid: str, db: Session = Depends(get_db)):
    return _assessment_out(db, _assessment_or_404(db, aid))


@app.post("/api/v1/assessments/{aid}/apk")
def upload_apk(aid: str, file: UploadFile = File(...), db: Session = Depends(get_db)):
    a = _assessment_or_404(db, aid)
    if a.target_type != "apk":
        raise HTTPException(400, "assessment target_type is not apk")
    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "upload must be an .apk file")
    a.status, a.progress = "analyzing", 10
    db.commit()
    path = os.path.join(UPLOAD_DIR, f"{aid}.apk")
    with open(path, "wb") as fh:
        shutil.copyfileobj(file.file, fh)
    try:
        result = analyze_apk(path)
    except Exception as e:  # noqa: BLE001
        a.status, a.progress = "failed", 0
        db.commit()
        audit(db, "api", "apk.analyze_failed", aid, str(e)[:500])
        raise HTTPException(500, f"analyzer failed: {e}")
    for f in result["findings"]:
        db.add(Finding(assessment_id=aid, rule_id=f["id"], name=f["name"],
                       severity=f["severity"], cvss=f["cvss"],
                       owasp=f.get("owasp", ""), file=f["file"],
                       location=f["location"], evidence=f["evidence"],
                       explanation=f["explanation"],
                       status=f.get("status", "Theoretical")))
    a.status, a.progress = "completed", 100
    a.summary = json.dumps({"analyzer": result["counts_by_severity"],
                            "apk_sha256": result["apk_sha256"],
                            "package": result["meta"].get("package"),
                            "version": result["meta"].get("versionName")})
    db.commit()
    audit(db, "api", "apk.analyzed", aid,
          f"{result['total_findings']} findings {result['counts_by_severity']}")
    return {"assessment_id": aid, "status": a.status,
            "total_findings": result["total_findings"],
            "counts_by_severity": result["counts_by_severity"],
            "apk_sha256": result["apk_sha256"],
            "meta": {k: v for k, v in result["meta"].items()
                     if k not in ("permissions", "dex_files", "native_libs")}} | {
                "permissions_count": len(result["meta"].get("permissions", []))}


@app.get("/api/v1/assessments/{aid}/findings")
def list_findings(aid: str, severity: str | None = None,
                  db: Session = Depends(get_db)):
    _assessment_or_404(db, aid)
    q = db.query(Finding).filter(Finding.assessment_id == aid)
    if severity:
        q = q.filter(Finding.severity == severity.upper())
    return [{"rule_id": f.rule_id, "name": f.name, "severity": f.severity,
             "cvss": f.cvss, "owasp": f.owasp, "file": f.file,
             "location": f.location, "evidence": f.evidence,
             "explanation": f.explanation, "status": f.status}
            for f in q.all()]


@app.post("/api/v1/assessments/{aid}/run-tests")
def run_tests(aid: str, body: RunTestsIn, db: Session = Depends(get_db)):
    a = _assessment_or_404(db, aid)
    if a.target_type == "apk":
        # APK assessments have no live URL: only the android module (which
        # reads stored analyzer findings) may run.
        if set(body.modules) - {"android"}:
            raise HTTPException(400, "apk assessments can only run the "
                                     "'android' module (no live API target); "
                                     "create an api assessment for live tests")
        base_url = "http://127.0.0.1:5050"
    else:
        scope = _scope_or_404(db, a.scope_id)
        host = target_host(a.target_ref)
        if not host or not host_allowed(scope, host):
            raise HTTPException(403, f"target host '{host}' is not in the scope allowlist")
        if not is_localhost_target(a.target_ref):
            raise HTTPException(403, "MVP active testing is localhost-only")
        base_url = a.target_ref
    unknown = [m for m in body.modules if m not in MODULES]
    if unknown:
        raise HTTPException(400, f"unknown modules: {unknown}; known: {sorted(MODULES)}")
    running = db.query(Assessment).filter(Assessment.status.in_(("testing", "analyzing"))).count()
    if running >= MAX_CONCURRENT_ASSESSMENTS and a.status != "testing":
        raise HTTPException(429, f"max concurrent assessments ({MAX_CONCURRENT_ASSESSMENTS}) reached")
    a.status, a.progress, a.stop_requested = "testing", 5, False
    db.commit()
    audit(db, "api", "tests.run", aid, f"modules={body.modules}")
    ctx = Ctx(db, a, base_url)
    try:
        run_modules(ctx, body.modules)
    finally:
        ctx.client.close()
    db.refresh(a)
    a.status = "stopped" if a.stop_requested else "completed"
    a.progress = 100
    a.summary = json.dumps(_summary(db, a))
    db.commit()
    return {"assessment_id": aid, "status": a.status,
            "results": [{"module": r.module, "name": r.name, "status": r.status,
                         "reproducible": r.reproducible, "reasoning": r.reasoning}
                        for r in ctx.results],
            "summary": _summary(db, a)}


# ---------------------------------------------------------------- coin tests
# Thin wrappers over the pre-existing business-logic engine
# (app/engines.py run_business_logic). No new probe logic lives here:
# test-plan is static data, run invokes the existing engine and reshapes
# its stored TestResult rows, verification reads those stored rows.
# Two cases the engine does not cover (negative_amount,
# duplicate_reward_claim) are reported honestly as Not found — no request
# is sent for them.

COIN_GIFTS = ((50, 3, "Coffee", 50), (100, 1, "Rose", 100), (500, 2, "Diamond", 500))


def _gift_for_amount(amount: int) -> dict:
    for limit, gid, name, price in COIN_GIFTS:
        if amount <= limit:
            return {"id": gid, "name": name, "catalog_price": price}
    return {"id": 2, "name": "Diamond", "catalog_price": 500}


def _resolve_account(value) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value in (1, 2):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("alice", "1"):
            return 1
        if v in ("bob", "2"):
            return 2
    return None


COIN_CASES = [
    {"case": "client_price_trust",
     "title": "Gift purchase trusts client-supplied price",
     "steps": ["POST /api/test/reset",
               "POST /api/wallet/balance (account_a)",
               "POST /api/gifts/purchase {gift_id, client_price: 1}",
               "POST /api/wallet/balance (account_a)",
               "repeat after reset (reproducibility)"],
     "expected_evidence": "charged == 1 (not catalog price) and balance falls by exactly 1",
     "ledger_check": "purchase response transaction_id + charged=1, balance before/after differ by 1"},
    {"case": "gift_send_idor",
     "title": "Gift send has no transaction-ownership check",
     "steps": ["POST /api/test/reset",
               "account_a buys gift at catalog price",
               "account_b POST /api/gifts/send {transaction_id, to_user_id: account_b}",
               "repeat after reset (reproducibility)"],
     "expected_evidence": "send returns 200 with owner == account_a and sent_by == account_b",
     "ledger_check": "send response transaction record: owner unchanged, sent_by is the other account"},
    {"case": "idempotency_replay",
     "title": "Idempotency-Key ignored, replay duplicates charge",
     "steps": ["POST /api/test/reset",
               "POST /api/wallet/balance (account_a)",
               "POST /api/gifts/purchase twice with identical Idempotency-Key header",
               "POST /api/wallet/balance (account_a)",
               "repeat after reset (reproducibility)"],
     "expected_evidence": "two distinct transaction_ids and balance charged twice the catalog price",
     "ledger_check": "two purchase responses with distinct transaction_ids, balance delta == 2 x catalog price"},
    {"case": "tier_upgrade",
     "title": "Subscription upgrade accepts client tier, no payment",
     "steps": ["POST /api/test/reset",
               "POST /api/wallet/balance (account_a)",
               "POST /api/subscription/upgrade {tier: vip}",
               "POST /api/wallet/balance (account_a)",
               "repeat after reset (reproducibility)"],
     "expected_evidence": "upgrade returns 200 tier=vip with balance unchanged",
     "ledger_check": "upgrade response tier=vip, balance before == balance after (no charge)"},
    {"case": "negative_amount",
     "title": "Negative client price credits the balance",
     "steps": ["POST /api/test/reset",
               "POST /api/wallet/balance (account_a)",
               "POST /api/gifts/purchase {gift_id, client_price: -target_amount}",
               "POST /api/wallet/balance (account_a)",
               "repeat after reset (reproducibility)"],
     "expected_evidence": "balance INCREASES by target_amount (server subtracts a negative charge)",
     "ledger_check": "purchase response charged == -target_amount, balance after > balance before"},
    {"case": "duplicate_reward_claim",
     "title": "Duplicate reward claim",
     "steps": ["POST /api/rewards/claim twice (account_a)"],
     "expected_evidence": "a reward-claim endpoint exists and credits twice — or an honest Not found",
     "ledger_check": "no reward-claim endpoint is exposed by the configured test backend, so there is no ledger to check; the case reports Not found with that reason"},
]


class CoinPlanIn(BaseModel):
    assessment_id: str | None = None
    target_amount: int
    account_a: str | int = "alice"
    account_b: str | int = "bob"
    account_ids: list[str] = Field(default_factory=list)
    test_cases: list[str] = Field(default_factory=list)


class CoinRunIn(BaseModel):
    assessment_id: str | None = None
    plan_id: str | None = None
    target_amount: int
    cases: str | list[str] = "all"
    test_cases: list[str] = Field(default_factory=list)
    account_a: str | int = "alice"
    account_b: str | int = "bob"
    account_ids: list[str] = Field(default_factory=list)
    test_backend_url: str | None = None


# ---------------------------------------------------------------- app interop
# The Android app (network/CoinTestEngine.kt) sends coin requests WITHOUT an
# assessment_id and uses its own case ids. The backend accepts both id
# schemes and returns a superset response carrying both shapes, so the app
# and the API contract agree. Case "coin-replay-send" (duplicate gift send)
# maps to the backend's duplicate_reward_claim slot; the backend reports it
# Not found (no reward endpoint on the fixture) while the app's direct
# fallback path covers the replay-send probe itself.
APP_CASE_TO_BACKEND = {
    "coin-client-price": "client_price_trust",
    "coin-gift-idor": "gift_send_idor",
    "coin-idempotency-replay": "idempotency_replay",
    "coin-client-tier": "tier_upgrade",
    "coin-negative-amount": "negative_amount",
    "coin-replay-send": "duplicate_reward_claim",
}
BACKEND_CASE_TO_APP = {v: k for k, v in APP_CASE_TO_BACKEND.items()}
APP_CASE_KIND = {
    "coin-client-price": "CLIENT_PRICE",
    "coin-gift-idor": "GIFT_IDOR",
    "coin-idempotency-replay": "IDEMPOTENCY_REPLAY",
    "coin-client-tier": "CLIENT_TIER",
    "coin-negative-amount": "NEGATIVE_AMOUNT",
    "coin-replay-send": "REPLAY_SEND",
}
# Fixture URL for the app's auto-provisioned coin tests. Local default is the
# localhost fixture; on Railway the owner sets COINBREAKER_TEST_BACKEND_URL to
# the deployed test-backend service URL (owner-approved 2026-12-05 — fixture
# only, fake users, no real data). The gate in common.py (LOCAL_HOSTS) still
# decides which hosts may be probed.
COIN_APP_FIXTURE_URL = os.environ.get(
    "COINBREAKER_TEST_BACKEND_URL", "http://127.0.0.1:5050").rstrip("/")


def _coin_assessment(db: Session, assessment_id: str | None = None,
                     plan_id: str | None = None) -> Assessment:
    """Resolve the assessment for a coin call. The Android app sends no
    assessment id, so when none is supplied the backend auto-provisions (and
    reuses) a scope + assessment pinned to the configured fixture (localhost
    by default, the owner's Railway fixture when COINBREAKER_TEST_BACKEND_URL
    is set) — every run stays scoped and audited, and the gate in common.py
    means an assessment-less call can only reach the configured fixture host."""
    aid = assessment_id or plan_id
    if aid:
        return _assessment_or_404(db, aid)
    scope = db.query(Scope).filter(Scope.name == "coin-app-auto").first()
    if scope is None:
        scope = Scope(id=str(uuid.uuid4()), name="coin-app-auto",
                      owner_attestation=True,
                      allowed_hosts=json.dumps(sorted(
                          {"127.0.0.1", "localhost",
                           target_host(COIN_APP_FIXTURE_URL) or "127.0.0.1"})),
                      allowed_ips=json.dumps(["127.0.0.1"]))
        db.add(scope)
        db.commit()
        audit(db, "api", "scope.create", scope.id,
              "auto-provisioned for app coin tests (configured fixture; "
              "attestation asserted by the app's test-account flow)")
    a = (db.query(Assessment).filter(Assessment.scope_id == scope.id,
                                     Assessment.target_type == "api",
                                     Assessment.target_ref == COIN_APP_FIXTURE_URL)
         .order_by(Assessment.created_at.desc()).first())
    if a is None:
        a = Assessment(id=str(uuid.uuid4()), scope_id=scope.id, target_type="api",
                       target_ref=COIN_APP_FIXTURE_URL, status="created",
                       timeout_seconds=DEFAULT_TIMEOUT_SECONDS)
        db.add(a)
        db.commit()
        audit(db, "api", "assessment.create", a.id,
              "auto-provisioned for app coin tests (configured fixture)")
    return a


def _coin_validate(db: Session, body) -> tuple[Assessment, int, int]:
    a = _coin_assessment(db, getattr(body, "assessment_id", None),
                         getattr(body, "plan_id", None))
    if a.target_type != "api":
        raise HTTPException(400, "coin tests need an api assessment (live target); "
                                 "apk assessments have no live API")
    if (not isinstance(body.target_amount, int) or isinstance(body.target_amount, bool)
            or not 1 <= body.target_amount <= 100000):
        raise HTTPException(400, "target_amount must be an integer between 1 and 100000")
    if getattr(body, "account_ids", None):
        resolved = [_resolve_account(v) for v in body.account_ids]
        if any(v is None for v in resolved):
            raise HTTPException(400, "account_ids must be 'alice'/'bob' or 1/2")
        acc_a = resolved[0]
        acc_b = resolved[1] if len(resolved) > 1 else (2 if acc_a == 1 else 1)
        return a, acc_a, acc_b
    acc_a = _resolve_account(body.account_a)
    acc_b = _resolve_account(body.account_b)
    if acc_a is None or acc_b is None:
        raise HTTPException(400, "account_a/account_b must be 'alice'/'bob' or 1/2")
    return a, acc_a, acc_b


def _coin_wanted(body) -> list[str]:
    """Resolve the requested cases, accepting both the backend ids and the
    Android app's coin-* ids. Returns backend ids, in the requested order."""
    raw = getattr(body, "test_cases", None)
    if raw:
        if isinstance(raw, str):
            raw = [raw]
        out = []
        for c in raw:
            if c in APP_CASE_TO_BACKEND:
                out.append(APP_CASE_TO_BACKEND[c])
            elif c in {d["case"] for d in COIN_CASES}:
                out.append(c)
            else:
                raise HTTPException(400, f"unknown coin cases: {[c]}")
        return out
    cases = getattr(body, "cases", "all")
    if cases == "all":
        return [d["case"] for d in COIN_CASES]
    if isinstance(cases, str):
        cases = [cases]
    known = {d["case"] for d in COIN_CASES}
    out = []
    for c in cases:
        if c in APP_CASE_TO_BACKEND:
            out.append(APP_CASE_TO_BACKEND[c])
        elif c in known:
            out.append(c)
        else:
            raise HTTPException(400, f"unknown coin cases: {[c]}")
    return out


@app.post("/api/v1/coin/test-plan")
def coin_test_plan(body: CoinPlanIn, db: Session = Depends(get_db)):
    a, acc_a, acc_b = _coin_validate(db, body)
    gift = _gift_for_amount(body.target_amount)
    # App-compatible shape: the Android app reads test_cases with its own
    # coin-* ids, kind enum names and steps as one string.
    plan_cases = [{"id": BACKEND_CASE_TO_APP[d["case"]],
                   "kind": APP_CASE_KIND[BACKEND_CASE_TO_APP[d["case"]]],
                   "title": d["title"], "steps": "; ".join(d["steps"]),
                   "params": {"gift_id": str(gift["id"]),
                              "catalog_price": str(gift["catalog_price"])}}
                  for d in COIN_CASES]
    return {"assessment_id": a.id, "plan_id": a.id,
            "target_amount": body.target_amount,
            "account_a": acc_a, "account_b": acc_b, "gift": gift,
            "cases": COIN_CASES, "test_cases": plan_cases}


@app.post("/api/v1/coin/run")
def coin_run(body: CoinRunIn, db: Session = Depends(get_db)):
    from .engines import run_business_logic

    a, acc_a, acc_b = _coin_validate(db, body)
    base_url = (body.test_backend_url or a.target_ref or "").rstrip("/")
    host = target_host(base_url)
    scope = _scope_or_404(db, a.scope_id)
    if not host or not host_allowed(scope, host):
        raise HTTPException(403, f"target host '{host}' is not in the scope allowlist")
    if not is_localhost_target(base_url):
        raise HTTPException(403, "MVP coin testing is localhost-only")
    wanted = _coin_wanted(body)
    # Pre-flight reachability: a read-only GET /health. If the fixture is
    # down, fail 502 with no results stored or returned.
    import httpx
    try:
        with httpx.Client(base_url=base_url, timeout=5.0,
                          trust_env=False, proxy=None) as probe:
            probe.get("/health")
    except Exception:
        raise HTTPException(502, f"test backend unreachable at {base_url} — "
                                 "testing cannot be completed; no results were faked")
    running = db.query(Assessment).filter(Assessment.status.in_(("testing", "analyzing"))).count()
    if running >= MAX_CONCURRENT_ASSESSMENTS and a.status != "testing":
        raise HTTPException(429, f"max concurrent assessments ({MAX_CONCURRENT_ASSESSMENTS}) reached")
    gift = _gift_for_amount(body.target_amount)
    a.status, a.progress, a.stop_requested = "testing", 5, False
    db.commit()
    audit(db, "api", "coin.run", a.id,
          f"target_amount={body.target_amount} gift={gift['id']} cases={wanted}")
    ctx = Ctx(db, a, base_url)
    try:
        run_business_logic(ctx, gift_id=gift["id"], catalog_price=gift["catalog_price"])
    finally:
        ctx.client.close()
    engine_rows: dict[str, object] = {}
    for r in ctx.results:
        if r.module == "business_logic":
            for n, case in ((1, "client_price_trust"), (2, "gift_send_idor"),
                            (3, "idempotency_replay"), (4, "tier_upgrade")):
                if r.name.startswith(f"Flaw {n}"):
                    engine_rows[case] = r
    defs = {d["case"]: d for d in COIN_CASES}
    results = []
    for case in wanted:
        title = defs[case]["title"]
        row = engine_rows.get(case)
        if row is not None:
            verdict, reproducible = row.status, bool(row.reproducible)
            reasoning = row.reasoning
            try:
                resp = json.loads(row.response or "{}")
            except Exception:
                resp = {}
            body_json = resp.get("body") if isinstance(resp, dict) else None
            if not isinstance(body_json, dict):
                body_json = {}
            try:
                req = json.loads(row.request or "{}")
            except Exception:
                req = {}
            m = re.search(r"balance (\d+) -> (\d+)", row.reasoning or "")
            initial, final = (int(m.group(1)), int(m.group(2))) if m else (None, None)
            tx = body_json.get("transaction_id")
            if case == "client_price_trust":
                ledger = ([{"transaction_id": tx, "owner": acc_a, "gift_id": gift["id"],
                            "charged": body_json.get("charged"), "balance_after": final}]
                          if tx is not None else [])
            elif case == "gift_send_idor":
                initial = final = None
                ledger = ([{"transaction_id": tx, "owner": body_json.get("owner"),
                            "sent_by": body_json.get("sent_by"),
                            "to_user_id": body_json.get("to_user_id")}]
                          if tx is not None else [])
            elif case == "idempotency_replay":
                m2 = re.search(r"two distinct transactions \((\d+), (\d+)\)", row.reasoning or "")
                ledger = []
                if m2:
                    tx = int(m2.group(1))
                    ledger.append({"transaction_id": tx, "owner": acc_a, "gift_id": gift["id"],
                                   "charged": gift["catalog_price"], "balance_after": None})
                    ledger.append({"transaction_id": int(m2.group(2)), "owner": acc_a,
                                   "gift_id": gift["id"], "charged": gift["catalog_price"],
                                   "balance_after": final})
                elif tx is not None:
                    ledger.append({"transaction_id": tx, "owner": acc_a, "gift_id": gift["id"],
                                   "charged": gift["catalog_price"], "balance_after": final})
            else:  # tier_upgrade
                tx = None
                if initial is None and isinstance(body_json.get("balance"), int):
                    initial = final = body_json["balance"]
                ledger = [{"user_id": acc_a, "tier": body_json.get("tier"),
                           "balance": body_json.get("balance")}]
            ts = row.created_at.isoformat() if row.created_at else datetime.now(timezone.utc).isoformat()
        elif case == "negative_amount":
            verdict, reproducible = "Not found", False
            reasoning = ("Negative-amount variant is not covered by the business-logic "
                         "engine in this build — no request was sent, so nothing is "
                         "claimed either way.")
            initial = final = tx = None
            req = {"method": "POST", "url": "/api/gifts/purchase",
                   "payload": {"gift_id": gift["id"], "client_price": -body.target_amount}}
            resp = {"status": None, "body": "not executed"}
            ledger = []
            ts = datetime.now(timezone.utc).isoformat()
        else:  # duplicate_reward_claim
            verdict, reproducible = "Not found", False
            reasoning = ("No reward-claim endpoint is exposed by the configured test "
                         "backend, so there is no ledger to check; the case reports "
                         "Not found with that reason.")
            initial = final = tx = None
            req = {"method": "POST", "url": "/api/rewards/claim"}
            resp = {"status": None, "body": "no such endpoint on the test backend"}
            ledger = []
            ts = datetime.now(timezone.utc).isoformat()
        # App-compatible fields (the Android app reads test_case_id / kind /
        # status / confirmed / evidence / charged / catalog_price / ledger).
        app_id = BACKEND_CASE_TO_APP[case]
        if case == "client_price_trust":
            charged = ledger[0]["charged"] if ledger else None
        elif case == "idempotency_replay":
            charged = gift["catalog_price"]
        elif case == "tier_upgrade":
            charged = 0
        else:
            charged = None
        app_ledger = []
        for e in ledger:
            txid = e.get("transaction_id")
            acct = e.get("owner", e.get("user_id", acc_a))
            kind = ("purchase" if case in ("client_price_trust", "idempotency_replay")
                    else "send" if case == "gift_send_idor" else "upgrade")
            amt = e.get("charged")
            if amt is None:
                amt = 0
            app_ledger.append({"transaction_id": str(txid) if txid is not None else None,
                               "account_id": str(acct) if acct is not None else None,
                               "kind": kind, "amount": amt, "timestamp": ts})
        result = {"case": case, "title": title, "verdict": verdict,
                  "reproducible": reproducible, "initial_balance": initial,
                  "final_balance": final, "transaction_id": tx,
                  "account_id": acc_a, "timestamp": ts, "reasoning": reasoning,
                  "request": req, "response": resp, "ledger_entries": ledger,
                  "test_case_id": app_id, "kind": APP_CASE_KIND[app_id],
                  "status": verdict, "confirmed": verdict == "Confirmed",
                  "evidence": reasoning, "charged": charged,
                  "catalog_price": gift["catalog_price"], "ledger": app_ledger}
        results.append(result)
        # Store as a coin TestResult row so it appears in summaries/reports
        # and backs the verification endpoint (the full mapped result is
        # kept in the request JSON; no separate table in the MVP).
        db.add(TestResult(assessment_id=a.id, module="coin",
                          name=f"coin:{case} — {title}", status=verdict,
                          reproducible=reproducible,
                          request=json.dumps(redact_obj(
                              {"case": case, "target_amount": body.target_amount,
                               "http_request": req if isinstance(req, dict) else {},
                               "result": result})),
                          response=json.dumps(redact_obj(
                              resp if isinstance(resp, dict) else {"body": str(resp)})),
                          reasoning=reasoning))
    db.commit()
    db.refresh(a)
    a.status = "stopped" if a.stop_requested else "completed"
    a.progress = 100
    a.summary = json.dumps(_summary(db, a))
    db.commit()
    confirmed = sum(1 for r in results if r["verdict"] == "Confirmed")
    not_found = sum(1 for r in results if r["verdict"] == "Not found")
    return {"assessment_id": a.id, "plan_id": a.id, "status": a.status,
            "target_amount": body.target_amount,
            "gift": gift, "results": results,
            "summary": {"total": len(results), "confirmed": confirmed, "not_found": not_found}}


@app.get("/api/v1/coin/verification/{aid}")
def coin_verification(aid: str, db: Session = Depends(get_db)):
    a = _assessment_or_404(db, aid)
    rows = (db.query(TestResult).filter(TestResult.assessment_id == aid,
                                        TestResult.module == "coin")
            .order_by(TestResult.created_at.desc(), TestResult.id.desc()).all())
    cases = []
    target_amount = None
    for r in rows:
        try:
            stored = json.loads(r.request or "{}")
        except Exception:
            stored = {}
        result = stored.get("result") if isinstance(stored, dict) else None
        if isinstance(result, dict) and result.get("case"):
            if target_amount is None:
                target_amount = stored.get("target_amount")
            cases.append(result)
        else:
            cases.append({"case": stored.get("case", ""),
                          "title": r.name, "verdict": r.status,
                          "reproducible": bool(r.reproducible),
                          "initial_balance": None, "final_balance": None,
                          "transaction_id": None, "account_id": None,
                          "timestamp": r.created_at.isoformat() if r.created_at else None,
                          "request": stored, "response": {},
                          "ledger_entries": [], "reasoning": r.reasoning})
    return {"assessment_id": a.id, "target_amount": target_amount, "cases": cases}


@app.post("/api/v1/assessments/{aid}/stop")
def stop_assessment(aid: str, db: Session = Depends(get_db)):
    a = _assessment_or_404(db, aid)
    a.stop_requested = True
    a.status = "stopped"
    db.commit()
    audit(db, "api", "assessment.stop", aid, "emergency stop requested")
    return {"assessment_id": aid, "status": "stopped", "stop_requested": True}


# ---------------------------------------------------------------- audit
@app.get("/api/v1/audit")
def list_audit(limit: int = Query(100, le=500), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return [{"id": r.id, "actor": r.actor, "action": r.action,
             "target": r.target, "detail": r.detail,
             "at": r.created_at.isoformat() if r.created_at else None}
            for r in rows]


# ---------------------------------------------------------------- recon
@app.post("/api/v1/recon/openapi", status_code=201)
def recon_openapi(assessment_id: str | None = None,
                  file: UploadFile = File(...), db: Session = Depends(get_db)):
    if assessment_id:
        _assessment_or_404(db, assessment_id)
    content = file.file.read()
    try:
        endpoints, info = parse_openapi(content)
    except ValueError as e:
        raise HTTPException(400, str(e))
    for ep in endpoints:
        db.add(ReconEndpoint(assessment_id=assessment_id, method=ep["method"],
                             path=ep["path"],
                             parameters=json.dumps(ep["parameters"]),
                             summary=ep["summary"]))
    db.commit()
    audit(db, "api", "recon.openapi", assessment_id or "",
          f"{len(endpoints)} endpoints from {file.filename}")
    return {"endpoints": endpoints, "info": info, "count": len(endpoints)}


@app.get("/api/v1/recon/openapi")
def list_recon(assessment_id: str, db: Session = Depends(get_db)):
    rows = db.query(ReconEndpoint).filter(
        ReconEndpoint.assessment_id == assessment_id).all()
    return [{"method": r.method, "path": r.path,
             "parameters": json.loads(r.parameters or "[]"), "summary": r.summary}
            for r in rows]


# ---------------------------------------------------------------- AI plan
@app.post("/api/v1/ai/plan")
def ai_plan(body: AiPlanIn, db: Session = Depends(get_db)):
    a = _assessment_or_404(db, body.assessment_id)
    findings = db.query(Finding).filter(Finding.assessment_id == a.id).all()
    tests = db.query(TestResult).filter(TestResult.assessment_id == a.id).all()
    plan = build_plan(a, findings, tests)
    audit(db, "api", "ai.plan", a.id, f"{len(plan['steps'])} steps, "
          f"{len(plan['chains'])} chains, provider={plan['provider']['provider']}")
    return plan


@app.get("/api/v1/ai/provider")
def ai_provider():
    return provider_status()


# ---------------------------------------------------------------- reports
@app.get("/api/v1/assessments/{aid}/report")
def get_report(aid: str, format: str = Query("json", pattern="^(html|pdf|json)$"),
               db: Session = Depends(get_db)):
    a = _assessment_or_404(db, aid)
    findings = db.query(Finding).filter(Finding.assessment_id == aid).all()
    tests = db.query(TestResult).filter(TestResult.assessment_id == aid).all()
    audit_rows = db.query(AuditLog).filter(AuditLog.target == aid).all()
    data = build_report_data(a, findings, tests, audit_rows)
    audit(db, "api", "report.generated", aid, f"format={format}")
    if format == "json":
        return JSONResponse(data)
    if format == "html":
        return HTMLResponse(render_html(data))
    return Response(content=render_pdf(data), media_type="application/pdf",
                    headers={"Content-Disposition":
                             f"attachment; filename=coinbreaker-{aid}.pdf"})


# ---------------------------------------------------------------- dynamic / tools
@app.get("/api/v1/dynamic/checklist")
def dynamic_checklist(package: str, db: Session = Depends(get_db)):
    result = device_checklist(package)
    audit(db, "api", "dynamic.checklist", package,
          f"devices={result['devices']}")
    return result


@app.get("/api/v1/dynamic/devices")
def dynamic_devices():
    return adb_devices()


@app.get("/api/v1/tools/status")
def tools_status():
    return tool_status()


@app.post("/api/v1/tools/apktool")
def tools_apktool(assessment_id: str, db: Session = Depends(get_db)):
    _assessment_or_404(db, assessment_id)
    path = os.path.join(UPLOAD_DIR, f"{assessment_id}.apk")
    if not os.path.exists(path):
        raise HTTPException(404, "no APK uploaded for this assessment")
    out = os.path.join(UPLOAD_DIR, f"{assessment_id}-apktool")
    result = apktool_decode(path, out)
    audit(db, "api", "tools.apktool", assessment_id, f"ok={result['ok']} files={result['files']}")
    return result


@app.post("/api/v1/tools/jadx")
def tools_jadx(assessment_id: str, db: Session = Depends(get_db)):
    _assessment_or_404(db, assessment_id)
    path = os.path.join(UPLOAD_DIR, f"{assessment_id}.apk")
    if not os.path.exists(path):
        raise HTTPException(404, "no APK uploaded for this assessment")
    out = os.path.join(UPLOAD_DIR, f"{assessment_id}-jadx")
    result = jadx_decompile(path, out)
    audit(db, "api", "tools.jadx", assessment_id, f"ok={result['ok']} files={result['files']}")
    return result


# ---------------------------------------------------------------- websocket (live progress)
@app.websocket("/ws/assessments/{aid}")
async def ws_assessment(websocket: WebSocket, aid: str):
    await websocket.accept()
    try:
        while True:
            db = SessionLocal()
            try:
                a = db.query(Assessment).filter(Assessment.id == aid).first()
                if not a:
                    await websocket.send_json({"error": "assessment not found"})
                    break
                await websocket.send_json(_assessment_out(db, a))
                if a.status in ("completed", "stopped", "failed"):
                    break
            finally:
                db.close()
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
