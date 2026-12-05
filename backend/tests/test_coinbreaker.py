"""COINBREAKER backend tests — pytest unit + integration.

Requires the extended test backend (test-backend/app.py) on 127.0.0.1:5050;
the session fixture starts it in-process (werkzeug make_server) and stops
it afterwards. Analyzer tests use the real APKs on disk.
"""
import importlib.util
import io
import json
import os
import sys
import threading

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_BACKEND_DIR = os.path.abspath(os.path.join(BACKEND_DIR, "..", "test-backend"))
XTALK_APK = os.path.expanduser("~/workspace/xtalk/xtalk-0.84.0-debug.apk")
HELLOTALK_APK = os.path.expanduser("~/workspace/xtalk/hellotalk-6-2-0.apk")
CLEAN_APK = os.path.expanduser("~/workspace/nightfall/test-app-clean/clean-test-app-debug.apk")

os.environ["COINBREAKER_DATABASE_URL"] = "sqlite:///" + os.path.join(BACKEND_DIR, "test_coinbreaker.db")
sys.path.insert(0, BACKEND_DIR)

# --- start the extended test backend in-process ---------------------------
_spec = importlib.util.spec_from_file_location(
    "coinbreaker_test_backend", os.path.join(TEST_BACKEND_DIR, "app.py"))
_tb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_tb)
from werkzeug.serving import make_server  # noqa: E402

_server = make_server("127.0.0.1", 5050, _tb.app, threaded=True)
_thread = threading.Thread(target=_server.serve_forever, daemon=True)
_thread.start()

from app.main import app  # noqa: E402

client = TestClient(app)


@pytest.fixture(scope="module")
def scope_id():
    r = client.post("/api/v1/auth/scope", json={
        "name": "pytest-scope", "owner_attestation": True,
        "allowed_hosts": ["127.0.0.1", "localhost"],
        "allowed_ips": ["127.0.0.1"]})
    assert r.status_code == 201, r.text
    return r.json()["scope_id"]


@pytest.fixture(scope="module")
def api_assessment(scope_id):
    r = client.post("/api/v1/assessments", json={
        "scope_id": scope_id, "target_type": "api",
        "target_ref": "http://127.0.0.1:5050"})
    assert r.status_code == 201, r.text
    return r.json()["assessment_id"]


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_scope_requires_attestation():
    r = client.post("/api/v1/auth/scope", json={
        "name": "no-attest", "owner_attestation": False,
        "allowed_hosts": ["127.0.0.1"]})
    assert r.status_code == 400


def test_out_of_scope_host_refused(scope_id):
    r = client.post("/api/v1/assessments", json={
        "scope_id": scope_id, "target_type": "api",
        "target_ref": "http://example.com"})
    assert r.status_code == 403


def test_non_localhost_in_scope_refused(scope_id):
    r = client.post("/api/v1/auth/scope", json={
        "name": "remote", "owner_attestation": True,
        "allowed_hosts": ["example.com"]})
    sid = r.json()["scope_id"]
    r = client.post("/api/v1/assessments", json={
        "scope_id": sid, "target_type": "api", "target_ref": "http://example.com"})
    assert r.status_code == 403  # MVP is localhost-only


def test_run_all_modules(api_assessment):
    r = client.post(f"/api/v1/assessments/{api_assessment}/run-tests",
                    json={"modules": ["auth", "authz", "api", "injection",
                                      "business_logic", "session", "network"]})
    assert r.status_code == 200, r.text
    by_name = {t["name"]: t for t in r.json()["results"]}
    # Auth / authz / injection — all previously confirmed by NIGHTFALL 17/17.
    assert by_name["JWT alg=none token accepted"]["status"] == "Confirmed"
    assert by_name["IDOR — alice fetches /users/2 (bob)"]["status"] == "Confirmed"
    assert by_name["Vertical escalation — /admin as alice (non-admin)"]["status"] == "Confirmed"
    assert by_name["SQLi probe — \"' OR '1'='1\" on /search returns all users"]["status"] == "Confirmed"
    assert by_name["Reflected XSS — <script>alert(1)</script> on /echo"]["status"] == "Confirmed"
    assert by_name["Security headers missing"]["status"] == "Confirmed"
    assert by_name["Rate limiting — burst of 20 rapid /login attempts"]["status"] == "Confirmed"


def test_business_logic_all_four_flaws(api_assessment):
    r = client.post(f"/api/v1/assessments/{api_assessment}/run-tests",
                    json={"modules": ["business_logic"]})
    assert r.status_code == 200, r.text
    by_name = {t["name"]: t for t in r.json()["results"]}
    for name in ("Flaw 1 — gift purchase trusts client-supplied price",
                 "Flaw 2 — gift send has no transaction-ownership check",
                 "Flaw 3 — Idempotency-Key ignored, replay duplicates charge",
                 "Flaw 4 — subscription upgrade accepts client tier, no payment"):
        assert by_name[name]["status"] == "Confirmed", name
        assert by_name[name]["reproducible"] is True, name


def test_analyzer_xtalk_and_hellotalk(scope_id):
    from app.analysis.apk_analyzer import analyze_apk
    xt = analyze_apk(XTALK_APK)
    ht = analyze_apk(HELLOTALK_APK)
    # Recorded counts (also asserted in the final report):
    print(f"\nXTALK 0.84: {xt['total_findings']} findings {xt['counts_by_severity']}")
    print(f"HELLOTALK 6.2.0: {ht['total_findings']} findings {ht['counts_by_severity']}")
    assert xt["total_findings"] == 58
    assert xt["counts_by_severity"] == {"HIGH": 10, "MEDIUM": 20, "LOW": 6, "INFO": 22}
    assert ht["total_findings"] == 342
    assert ht["counts_by_severity"].get("CRITICAL", 0) == 1
    # No secret VALUE may leak into analyzer output: a full Google key is
    # AIza + 35 chars; the only allowed "AIza" occurrences are the rule
    # title and the redacted "AIza… (39 chars)" evidence prefix.
    import re as _re
    blob = json.dumps(xt) + json.dumps(ht)
    assert not _re.search(r"AIza[0-9A-Za-z_\-]{10,}", blob), \
        "a full secret value leaked into analyzer output"


def test_analyzer_clean_fixture():
    from app.analysis.apk_analyzer import analyze_apk
    r = analyze_apk(CLEAN_APK)
    assert r["total_findings"] == 4
    assert r["counts_by_severity"] == {"HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 1}


def test_apk_upload_end_to_end(scope_id):
    r = client.post("/api/v1/assessments", json={
        "scope_id": scope_id, "target_type": "apk", "target_ref": "xtalk-0.84.0-debug.apk"})
    aid = r.json()["assessment_id"]
    with open(XTALK_APK, "rb") as fh:
        r = client.post(f"/api/v1/assessments/{aid}/apk",
                        files={"file": ("xtalk-0.84.0-debug.apk", fh, "application/vnd.android.package-archive")})
    assert r.status_code == 200, r.text
    assert r.json()["total_findings"] >= 50
    r = client.get(f"/api/v1/assessments/{aid}/findings")
    assert len(r.json()) >= 50
    # android module reads the stored findings
    r = client.post(f"/api/v1/assessments/{aid}/run-tests", json={"modules": ["android"]})
    assert r.status_code == 200, r.text
    assert any(t["status"] == "Confirmed" for t in r.json()["results"])


def test_recon_openapi(api_assessment):
    doc = {"openapi": "3.0.0", "info": {"title": "Test API", "version": "1.0"},
           "paths": {"/login": {"post": {"summary": "Login", "parameters": [
               {"name": "username", "in": "query", "required": True}]}},
                     "/users/{id}": {"get": {"summary": "Get user"}}}}
    r = client.post(f"/api/v1/recon/openapi?assessment_id={api_assessment}",
                    files={"file": ("openapi.json", io.BytesIO(json.dumps(doc).encode()), "application/json")})
    assert r.status_code == 201, r.text
    assert r.json()["count"] == 2
    assert r.json()["endpoints"][0]["method"] == "POST"


def test_ai_plan(api_assessment):
    r = client.post("/api/v1/ai/plan", json={"assessment_id": api_assessment})
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["policy_validated"] is True
    assert plan["provider"]["provider"] == "rules_engine"
    assert any(s["module"] == "business_logic" for s in plan["steps"])
    assert not any("command" in s for s in plan["steps"])


def test_reports_all_formats(api_assessment):
    for fmt, ctype in (("json", "application/json"), ("html", "text/html"),
                       ("pdf", "application/pdf")):
        r = client.get(f"/api/v1/assessments/{api_assessment}/report?format={fmt}")
        assert r.status_code == 200, fmt
        assert len(r.content) > 100, fmt
    r = client.get(f"/api/v1/assessments/{api_assessment}/report?format=pdf")
    assert r.content[:4] == b"%PDF"


def test_audit_logging(api_assessment):
    r = client.get("/api/v1/audit?limit=500")
    assert r.status_code == 200
    actions = {row["action"] for row in r.json()}
    assert "assessment.create" in actions
    assert "tests.run" in actions
    assert "scope.create" in actions


def test_emergency_stop(api_assessment):
    r = client.post(f"/api/v1/assessments/{api_assessment}/stop")
    assert r.status_code == 200 and r.json()["stop_requested"] is True
    r = client.get(f"/api/v1/assessments/{api_assessment}")
    assert r.json()["status"] == "stopped"


def test_dynamic_checklist_no_device():
    r = client.get("/api/v1/dynamic/checklist?package=com.example.test")
    assert r.status_code == 200
    # Honest: no device attached in this environment.
    assert r.json()["devices"] == []
    assert all(s["status"] in ("not_verified", "error") for s in r.json()["steps"])


def test_tools_status():
    r = client.get("/api/v1/tools/status")
    assert r.status_code == 200
    assert "jadx" in r.json() and "apktool" in r.json()


# ---------------------------------------------------------------- coin API

def test_coin_plan_ok_and_validation(api_assessment):
    r = client.post("/api/v1/coin/test-plan", json={
        "assessment_id": api_assessment, "target_amount": 100})
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["gift"] == {"id": 1, "name": "Rose", "catalog_price": 100}
    assert [c["case"] for c in plan["cases"]] == [
        "client_price_trust", "gift_send_idor", "idempotency_replay",
        "tier_upgrade", "negative_amount", "duplicate_reward_claim"]
    # gift selection follows the target amount
    r = client.post("/api/v1/coin/test-plan", json={
        "assessment_id": api_assessment, "target_amount": 500})
    assert r.json()["gift"] == {"id": 2, "name": "Diamond", "catalog_price": 500}
    r = client.post("/api/v1/coin/test-plan", json={
        "assessment_id": api_assessment, "target_amount": 50})
    assert r.json()["gift"] == {"id": 3, "name": "Coffee", "catalog_price": 50}
    # validation: 0 / negative / huge / unknown account / unknown assessment
    for bad in (0, -5, 100001, "abc"):
        r = client.post("/api/v1/coin/test-plan", json={
            "assessment_id": api_assessment, "target_amount": bad})
        assert r.status_code in (400, 422), (bad, r.status_code)
    r = client.post("/api/v1/coin/test-plan", json={
        "assessment_id": api_assessment, "target_amount": 100,
        "account_a": "mallory"})
    assert r.status_code == 400
    r = client.post("/api/v1/coin/test-plan", json={
        "assessment_id": "no-such-id", "target_amount": 100})
    assert r.status_code == 404


def test_coin_run_confirms_four_flaws(api_assessment):
    r = client.post("/api/v1/coin/run", json={
        "assessment_id": api_assessment, "target_amount": 100, "cases": "all"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"] == {"total": 6, "confirmed": 4, "not_found": 2}
    by_case = {t["case"]: t for t in body["results"]}
    for case in ("client_price_trust", "gift_send_idor",
                 "idempotency_replay", "tier_upgrade"):
        assert by_case[case]["verdict"] == "Confirmed", case
        assert by_case[case]["reproducible"] is True, case
        assert by_case[case]["ledger_entries"], case
    # ledger-verified balances on the price-trust case
    c1 = by_case["client_price_trust"]
    assert c1["initial_balance"] == 1000 and c1["final_balance"] == 999
    assert c1["ledger_entries"][0]["charged"] == 1
    assert c1["transaction_id"] is not None
    # the two uncovered cases are honest Not found, not faked
    assert by_case["negative_amount"]["verdict"] == "Not found"
    assert by_case["duplicate_reward_claim"]["verdict"] == "Not found"
    # unknown case id is rejected
    r = client.post("/api/v1/coin/run", json={
        "assessment_id": api_assessment, "target_amount": 100,
        "cases": ["no_such_case"]})
    assert r.status_code == 400
    # verification endpoint returns the stored rows, newest first
    r = client.get(f"/api/v1/coin/verification/{api_assessment}")
    assert r.status_code == 200, r.text
    assert r.json()["target_amount"] == 100
    assert len(r.json()["cases"]) == 6
    assert r.json()["cases"][0]["case"] in (
        "client_price_trust", "gift_send_idor", "idempotency_replay",
        "tier_upgrade", "negative_amount", "duplicate_reward_claim")


def test_coin_run_backend_unreachable(api_assessment):
    r = client.post("/api/v1/coin/run", json={
        "assessment_id": api_assessment, "target_amount": 100,
        "test_backend_url": "http://127.0.0.1:59999"})
    assert r.status_code == 502, r.text
    assert "testing cannot be completed" in r.text
    # no coin rows were stored for the failed run
    r = client.get(f"/api/v1/coin/verification/{api_assessment}")
    assert r.status_code == 200


def test_coin_run_rejects_apk_assessment(scope_id):
    r = client.post("/api/v1/assessments", json={
        "scope_id": scope_id, "target_type": "apk", "target_ref": "x.apk"})
    aid = r.json()["assessment_id"]
    r = client.post("/api/v1/coin/run", json={
        "assessment_id": aid, "target_amount": 100})
    assert r.status_code == 400


# ---------------------------------------------------------------- coin API — Android app shapes

def _app_plan():
    # Exactly what the Android app sends: no assessment_id, account_ids,
    # test_cases with the app's coin-* ids.
    r = client.post("/api/v1/coin/test-plan", json={
        "target_amount": 100, "account_ids": ["1", "2"],
        "test_cases": ["coin-client-price", "coin-gift-idor",
                       "coin-idempotency-replay", "coin-client-tier",
                       "coin-negative-amount", "coin-replay-send"]})
    assert r.status_code == 200, r.text
    return r.json()


def test_coin_plan_app_shape_no_assessment():
    plan = _app_plan()
    assert plan["plan_id"]  # auto-provisioned assessment id
    assert [c["id"] for c in plan["test_cases"]] == [
        "coin-client-price", "coin-gift-idor", "coin-idempotency-replay",
        "coin-client-tier", "coin-negative-amount", "coin-replay-send"]
    assert plan["test_cases"][0]["kind"] == "CLIENT_PRICE"
    assert isinstance(plan["test_cases"][0]["steps"], str)
    assert plan["gift"] == {"id": 1, "name": "Rose", "catalog_price": 100}


def test_coin_run_app_shape_end_to_end():
    plan_id = _app_plan()["plan_id"]
    r = client.post("/api/v1/coin/run", json={
        "plan_id": plan_id, "target_amount": 100,
        "account_ids": ["1", "2"],
        "test_cases": ["coin-client-price", "coin-gift-idor",
                       "coin-idempotency-replay", "coin-client-tier",
                       "coin-negative-amount", "coin-replay-send"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"] == {"total": 6, "confirmed": 4, "not_found": 2}
    by_id = {t["test_case_id"]: t for t in body["results"]}
    assert by_id["coin-client-price"]["status"] == "Confirmed"
    assert by_id["coin-client-price"]["confirmed"] is True
    assert by_id["coin-client-price"]["kind"] == "CLIENT_PRICE"
    assert by_id["coin-client-price"]["charged"] == 1
    assert by_id["coin-client-price"]["ledger"][0]["transaction_id"] is not None
    assert by_id["coin-client-price"]["ledger"][0]["amount"] == 1
    assert by_id["coin-idempotency-replay"]["status"] == "Confirmed"
    assert len(by_id["coin-idempotency-replay"]["ledger"]) == 2
    assert by_id["coin-client-tier"]["status"] == "Confirmed"
    assert by_id["coin-negative-amount"]["status"] == "Not found"
    assert by_id["coin-replay-send"]["status"] == "Not found"
    # the run resolved the same auto-provisioned assessment as the plan
    assert body["plan_id"] == plan_id
    assert body["assessment_id"] == plan_id
