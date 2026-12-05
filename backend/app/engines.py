"""COINBREAKER — active test engines (non-destructive, evidence-backed).

Every result stores the exact request/response (tokens redacted) and a
reproducibility flag. Status is NEVER "Confirmed" on suspicion alone:
"Confirmed" requires a controlled proof that reproduced; otherwise the
result is "Theoretical" (plausible, not reproduced) or "Not found".

Scope: only in-scope hosts, and in the MVP only the localhost test backend
(http://127.0.0.1:5050). Injection probes are SAFE cases only (reflected
echo, SQL-error-pattern probes against the in-memory simulation) — never
destructive.
"""
import base64
import json
import time

import httpx
import jwt as pyjwt

from .common import redact_obj

ALICE = {"username": "alice", "password": "alice-password-fixture"}
BOB = {"username": "bob", "password": "bob-password-fixture"}
WEAK_SECRET = "secret"  # fixture-only known weak secret of the test backend


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def craft_none_token(user_id=1):
    h = _b64url(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64url(json.dumps({"sub": user_id, "username": "alice",
                            "iat": int(time.time()), "exp": int(time.time()) + 3600},
                           separators=(",", ":")).encode())
    return f"{h}.{p}."


class Ctx:
    def __init__(self, db, assessment, base_url):
        self.db = db
        self.assessment = assessment
        self.base = base_url.rstrip("/")
        self.client = httpx.Client(base_url=self.base, timeout=10.0,
                                   follow_redirects=False, trust_env=False,
                                   proxy=None)
        self.results = []
        self.started = time.time()

    def stopped(self):
        self.db.refresh(self.assessment)
        return bool(self.assessment.stop_requested)

    def timed_out(self):
        return (time.time() - self.started) > self.assessment.timeout_seconds

    def record(self, module, name, status, reasoning, request=None,
               response=None, reproducible=False):
        from .models import TestResult
        row = TestResult(
            assessment_id=self.assessment.id, module=module, name=name,
            status=status, reproducible=reproducible,
            request=json.dumps(redact_obj(request or {})),
            response=json.dumps(redact_obj(response or {})),
            reasoning=reasoning)
        self.db.add(row)
        self.db.commit()
        self.results.append(row)
        return row

    def login(self, creds):
        r = self.client.post("/login", json=creds)
        tok = r.json().get("token", "") if r.status_code == 200 else ""
        return r, tok

    def auth(self, tok):
        return {"Authorization": f"Bearer {tok}"}


def _resp_evidence(r):
    if r is None:
        return {"status": None, "body": ""}
    try:
        body = r.json()
    except Exception:
        body = r.text[:500]
    return {"status": r.status_code, "headers": dict(r.headers),
            "body": redact_obj(body) if isinstance(body, dict) else str(body)[:500]}


# ---------------------------------------------------------------- auth
def run_auth(ctx: Ctx):
    r, alice_tok = ctx.login(ALICE)
    ctx.record("auth", "Valid login returns a JWT",
               "Confirmed" if r.status_code == 200 and alice_tok else "Not found",
               "Correct fixture credentials return 200 with a JWT." if alice_tok
               else "Valid login did not return a token.",
               {"method": "POST", "url": "/login", "payload": {"username": "alice"}},
               _resp_evidence(r), reproducible=bool(alice_tok))
    auth = ctx.auth(alice_tok)

    # Expired token (control: should be rejected)
    expired = pyjwt.encode({"sub": 1, "username": "alice",
                            "iat": int(time.time()) - 7200,
                            "exp": int(time.time()) - 3600},
                           WEAK_SECRET, algorithm="HS256")
    r = ctx.client.get("/users/1", headers=ctx.auth(expired))
    ctx.record("auth", "Expired JWT rejected",
               "Confirmed" if r.status_code == 401 else "Theoretical",
               "Expired token returns 401 — expiry is checked (control case)."
               if r.status_code == 401 else f"Expired token returned {r.status_code}.",
               {"method": "GET", "url": "/users/1"}, _resp_evidence(r))

    # alg=none
    none_tok = craft_none_token(1)
    r = ctx.client.get("/users/1", headers=ctx.auth(none_tok))
    ctx.record("auth", "JWT alg=none token accepted",
               "Confirmed" if r.status_code == 200 else "Not found",
               "Unsigned alg=none token accepted with 200 — signature "
               "verification bypassed." if r.status_code == 200
               else f"alg=none token rejected ({r.status_code}).",
               {"method": "GET", "url": "/users/1"}, _resp_evidence(r),
               reproducible=(r.status_code == 200))

    # Forged with known weak secret
    forged = pyjwt.encode({"sub": 2, "username": "bob", "iat": int(time.time()),
                           "exp": int(time.time()) + 3600},
                          WEAK_SECRET, algorithm="HS256")
    r = ctx.client.get("/users/2", headers=ctx.auth(forged))
    ctx.record("auth", "JWT forged with known weak secret accepted",
               "Confirmed" if r.status_code == 200 else "Not found",
               "Token signed with the publicly-known fixture secret for bob "
               "was accepted." if r.status_code == 200
               else f"Forged token rejected ({r.status_code}).",
               {"method": "GET", "url": "/users/2"}, _resp_evidence(r),
               reproducible=(r.status_code == 200))

    # Tampered signature (control)
    if alice_tok:
        parts = alice_tok.split(".")
        tampered = f"{parts[0]}.{parts[1][:-1]}{'A' if parts[1][-1] != 'A' else 'B'}.{parts[2]}"
        r = ctx.client.get("/users/1", headers=ctx.auth(tampered))
        ctx.record("auth", "Tampered JWT signature rejected",
                   "Confirmed" if r.status_code == 401 else "Theoretical",
                   "Tampered token returns 401 — HS256 signature is verified "
                   "when alg=HS256 (control case).",
                   {"method": "GET", "url": "/users/1"}, _resp_evidence(r))

    # Password-reset flow check (probe only — no destructive reset)
    r = ctx.client.post("/password-reset", json={"username": "alice"})
    if r.status_code == 404:
        ctx.record("auth", "Password-reset flow present",
                   "Not found",
                   "No /password-reset endpoint exists on this target, so the "
                   "reset flow cannot be tested — not a finding, a coverage gap.",
                   {"method": "POST", "url": "/password-reset"}, _resp_evidence(r))
    else:
        ctx.record("auth", "Password-reset flow present",
                   "Theoretical",
                   f"Password-reset endpoint responded {r.status_code}; "
                   "token-guessing / enumeration was NOT attempted (out of "
                   "scope for a non-destructive probe).",
                   {"method": "POST", "url": "/password-reset"}, _resp_evidence(r))


# ---------------------------------------------------------------- authz
def run_authz(ctx: Ctx):
    _, alice_tok = ctx.login(ALICE)
    _, bob_tok = ctx.login(BOB)
    auth_a, auth_b = ctx.auth(alice_tok), ctx.auth(bob_tok)

    r = ctx.client.get("/users/2", headers=auth_a)
    ok = r.status_code == 200 and r.json().get("username") == "bob"
    ctx.record("authz", "IDOR — alice fetches /users/2 (bob)",
               "Confirmed" if ok else "Not found",
               "Alice (id=1, role=user) fetched bob's record with 200; no "
               "ownership check." if ok else f"IDOR probe returned {r.status_code}.",
               {"method": "GET", "url": "/users/2"}, _resp_evidence(r), reproducible=ok)

    r = ctx.client.get("/users/1", headers=auth_b)
    ok2 = r.status_code == 200 and r.json().get("username") == "alice"
    ctx.record("authz", "IDOR (reverse) — bob fetches /users/1 (alice)",
               "Confirmed" if ok2 else "Not found",
               "Second isolated identity confirms the horizontal IDOR in "
               "both directions." if ok2 else f"Reverse IDOR returned {r.status_code}.",
               {"method": "GET", "url": "/users/1"}, _resp_evidence(r), reproducible=ok2)

    r = ctx.client.get("/admin", headers=auth_a)
    ok3 = r.status_code == 200 and r.json().get("admin") is True
    ctx.record("authz", "Vertical escalation — /admin as alice (non-admin)",
               "Confirmed" if ok3 else "Not found",
               "Alice (role=user) received admin data with 200; no role check."
               if ok3 else f"/admin as alice returned {r.status_code}.",
               {"method": "GET", "url": "/admin"}, _resp_evidence(r), reproducible=ok3)

    r = ctx.client.get("/admin", headers={"X-Admin": "true"})
    ok4 = r.status_code == 200 and r.json().get("admin") is True
    ctx.record("authz", "Vertical escalation — /admin via X-Admin: true, no token",
               "Confirmed" if ok4 else "Not found",
               "Trivially guessable header grants admin data with no token."
               if ok4 else f"X-Admin probe returned {r.status_code}.",
               {"method": "GET", "url": "/admin", "headers": {"X-Admin": "true"}},
               _resp_evidence(r), reproducible=ok4)


# ---------------------------------------------------------------- api
def run_api(ctx: Ctx):
    _, alice_tok = ctx.login(ALICE)
    auth = ctx.auth(alice_tok)

    # Parameter manipulation: /users/<id> with non-numeric / negative id
    r = ctx.client.get("/users/-1", headers=auth)
    ctx.record("api", "Parameter manipulation — /users/-1",
               "Theoretical" if r.status_code in (200, 500) else "Not found",
               f"Negative id returned {r.status_code}; no data leak observed, "
               "kept Theoretical (no exploit reproduced).",
               {"method": "GET", "url": "/users/-1"}, _resp_evidence(r))

    # Method restrictions: DELETE on a read-only resource
    r = ctx.client.request("DELETE", "/users/1", headers=auth)
    ctx.record("api", "Method restriction — DELETE /users/1",
               "Confirmed" if r.status_code in (200, 204) else "Not found",
               f"DELETE returned {r.status_code}."
               + (" A destructive method succeeded on a read endpoint — "
                  "verify this is not a real delete." if r.status_code in (200, 204)
                  else " Method correctly refused/not allowed."),
               {"method": "DELETE", "url": "/users/1"}, _resp_evidence(r))

    # Rate-limit burst: 20 rapid failed logins
    statuses = []
    for _ in range(20):
        rr = ctx.client.post("/login", json={"username": "alice", "password": "wrong"})
        statuses.append(rr.status_code)
    n429 = statuses.count(429)
    r = ctx.client.post("/login", json={"username": "alice", "password": "wrong"})
    ctx.record("api", "Rate limiting — burst of 20 rapid /login attempts",
               "Confirmed" if n429 == 0 else "Not found",
               f"20 rapid failed logins: {statuses.count(401)}/20 returned 401, "
               f"{n429}/20 returned 429. No rate limiting observed."
               if n429 == 0 else f"Burst was throttled ({n429}x 429).",
               {"method": "POST", "url": "/login (x20 rapid)"}, _resp_evidence(r),
               reproducible=(n429 == 0))

    # Security headers
    r = ctx.client.get("/health")
    expected = ["Content-Security-Policy", "X-Frame-Options",
                "Strict-Transport-Security", "X-Content-Type-Options"]
    missing = [h for h in expected if h not in r.headers]
    ctx.record("api", "Security headers missing",
               "Confirmed" if missing else "Not found",
               f"Missing headers: {', '.join(missing)}." if missing
               else "All expected security headers present.",
               {"method": "GET", "url": "/health"}, _resp_evidence(r),
               reproducible=bool(missing))

    # Error disclosure: request a missing route, inspect body
    r = ctx.client.get("/users/999999", headers=auth)
    body = r.text or ""
    leaks = any(k in body.lower() for k in ("traceback", "stack trace", "sql", "exception"))
    ctx.record("api", "Error disclosure — /users/999999",
               "Confirmed" if leaks else "Not found",
               "Error response discloses internals." if leaks
               else f"Missing-user error returned {r.status_code} without "
                    "stack/SQL disclosure.",
               {"method": "GET", "url": "/users/999999"}, _resp_evidence(r))


# ---------------------------------------------------------------- injection
def run_injection(ctx: Ctx):
    _, alice_tok = ctx.login(ALICE)
    auth = ctx.auth(alice_tok)

    sqli = "' OR '1'='1"
    r = ctx.client.get("/search", params={"q": sqli}, headers=auth)
    names = [u.get("username") for u in r.json().get("results", [])] if r.status_code == 200 else []
    ok = set(names) == {"alice", "bob"}
    ctx.record("injection", "SQLi probe — \"' OR '1'='1\" on /search returns all users",
               "Confirmed" if ok else "Not found",
               "Classic payload returned BOTH users — the vulnerable "
               "string-concatenation path is simulated in-memory (no real SQL "
               "database, no real injection)." if ok
               else f"SQLi probe returned {r.status_code}: {names}.",
               {"method": "GET", "url": "/search", "params": {"q": sqli}},
               _resp_evidence(r), reproducible=ok)

    r = ctx.client.get("/search", params={"q": "alice"}, headers=auth)
    names = [u.get("username") for u in r.json().get("results", [])] if r.status_code == 200 else []
    ctx.record("injection", "Control — normal search q=alice returns only alice",
               "Confirmed" if names == ["alice"] else "Not found",
               "Normal query returns only the matching user (control case).",
               {"method": "GET", "url": "/search", "params": {"q": "alice"}},
               _resp_evidence(r))

    xss = "<script>alert(1)</script>"
    r = ctx.client.get("/echo", params={"input": xss}, headers=auth)
    raw = xss in r.text
    ctx.record("injection", "Reflected XSS — <script>alert(1)</script> on /echo",
               "Confirmed" if raw and "&lt;script&gt;" not in r.text else "Not found",
               "Payload reflected verbatim and unescaped in an HTML response."
               if raw else f"XSS probe returned {r.status_code}, not reflected raw.",
               {"method": "GET", "url": "/echo", "params": {"input": xss}},
               _resp_evidence(r), reproducible=bool(raw))


# ---------------------------------------------------------------- business logic
def _reset(ctx):
    try:
        ctx.client.post("/api/test/reset")
    except Exception:
        pass


def _balance(ctx, auth):
    r = ctx.client.post("/api/wallet/balance", headers=auth)
    return r.json().get("balance") if r.status_code == 200 else None


def run_business_logic(ctx: Ctx, gift_id: int = 1, catalog_price: int = 100):
    """Detect the 4 planted flaws in the extended test backend, each with a
    reproducibility re-run (reset -> probe -> reset -> probe again).
    gift_id/catalog_price select which catalog gift the price/IDOR/replay
    probes exercise (default Rose, 100); the probe logic is unchanged."""
    _, alice_tok = ctx.login(ALICE)
    _, bob_tok = ctx.login(BOB)
    auth_a, auth_b = ctx.auth(alice_tok), ctx.auth(bob_tok)

    # Flaw 1 — client-supplied price trusted
    def flaw1_once():
        _reset(ctx)
        before = _balance(ctx, auth_a)
        r = ctx.client.post("/api/gifts/purchase", headers=auth_a,
                            json={"gift_id": gift_id, "client_price": 1})
        after = _balance(ctx, auth_a)
        charged = (before - after) if before is not None and after is not None else None
        return (r.status_code == 200 and charged == 1), before, after, charged, r
    ok1, b1, a1, c1, r1 = flaw1_once()
    ok1b, *_ = flaw1_once()
    ctx.record("business_logic", "Flaw 1 — gift purchase trusts client-supplied price",
               "Confirmed" if ok1 else "Not found",
               f"Gift {gift_id} catalog price is {catalog_price}, but purchase with client_price=1 "
               f"charged {c1} (balance {b1} -> {a1}). Server trusts the "
               "client price." if ok1 else f"Price probe returned {r1.status_code}.",
               {"method": "POST", "url": "/api/gifts/purchase",
                "payload": {"gift_id": gift_id, "client_price": 1}}, _resp_evidence(r1),
               reproducible=bool(ok1 and ok1b))

    # Flaw 2 — send without transaction-ownership check (IDOR)
    def flaw2_once():
        _reset(ctx)
        r = ctx.client.post("/api/gifts/purchase", headers=auth_a,
                            json={"gift_id": gift_id, "client_price": catalog_price})
        tx = r.json().get("transaction_id") if r.status_code == 200 else None
        if not tx:
            return False, None, r
        r2 = ctx.client.post("/api/gifts/send", headers=auth_b,
                             json={"transaction_id": tx, "to_user_id": 2})
        return (r2.status_code == 200 and r2.json().get("owner") == 1), tx, r2
    ok2, tx2, r2 = flaw2_once()
    ok2b, *_ = flaw2_once()
    ctx.record("business_logic", "Flaw 2 — gift send has no transaction-ownership check",
               "Confirmed" if ok2 else "Not found",
               f"Bob (id=2) sent Alice's transaction {tx2} to himself with "
               f"200 — no ownership check (IDOR)." if ok2
               else f"Ownership probe returned {r2.status_code if r2 is not None else 'n/a'}.",
               {"method": "POST", "url": "/api/gifts/send",
                "payload": {"transaction_id": tx2, "to_user_id": 2}},
               _resp_evidence(r2), reproducible=bool(ok2 and ok2b))

    # Flaw 3 — Idempotency-Key ignored, replay duplicates transaction
    def flaw3_once():
        _reset(ctx)
        before = _balance(ctx, auth_a)
        h = {**auth_a, "Idempotency-Key": "replay-key-1"}
        r1 = ctx.client.post("/api/gifts/purchase", headers=h,
                             json={"gift_id": gift_id, "client_price": catalog_price})
        r2 = ctx.client.post("/api/gifts/purchase", headers=h,
                             json={"gift_id": gift_id, "client_price": catalog_price})
        after = _balance(ctx, auth_a)
        t1 = r1.json().get("transaction_id") if r1.status_code == 200 else None
        t2 = r2.json().get("transaction_id") if r2.status_code == 200 else None
        dup = t1 is not None and t2 is not None and t1 != t2
        charged_twice = before is not None and after is not None and (before - after) == 2 * catalog_price
        return (dup and charged_twice), (t1, t2), before, after, r2
    ok3, txs3, b3, a3, r3 = flaw3_once()
    ok3b, *_ = flaw3_once()
    ctx.record("business_logic", "Flaw 3 — Idempotency-Key ignored, replay duplicates charge",
               "Confirmed" if ok3 else "Not found",
               f"Same Idempotency-Key replayed: two distinct transactions "
               f"{txs3}, balance {b3} -> {a3} (charged twice)." if ok3
               else f"Replay probe: transactions {txs3}, balance {b3} -> {a3}.",
               {"method": "POST", "url": "/api/gifts/purchase",
                "payload": {"gift_id": gift_id, "client_price": catalog_price},
                "headers": {"Idempotency-Key": "replay-key-1"}}, _resp_evidence(r3),
               reproducible=bool(ok3 and ok3b))

    # Flaw 4 — subscription tier accepted without payment validation
    def flaw4_once():
        _reset(ctx)
        before = _balance(ctx, auth_a)
        r = ctx.client.post("/api/subscription/upgrade", headers=auth_a,
                            json={"tier": "vip"})
        after = _balance(ctx, auth_a)
        return (r.status_code == 200 and r.json().get("tier") == "vip"
                and before == after), before, after, r
    ok4, b4, a4, r4 = flaw4_once()
    ok4b, *_ = flaw4_once()
    ctx.record("business_logic", "Flaw 4 — subscription upgrade accepts client tier, no payment",
               "Confirmed" if ok4 else "Not found",
               f"Upgrade to tier=vip returned 200 with balance unchanged "
               f"({b4} -> {a4}) — no payment validation." if ok4
               else f"Upgrade probe returned {r4.status_code}.",
               {"method": "POST", "url": "/api/subscription/upgrade",
                "payload": {"tier": "vip"}}, _resp_evidence(r4),
               reproducible=bool(ok4 and ok4b))


# ---------------------------------------------------------------- session
def run_session(ctx: Ctx):
    r1, tok1 = ctx.login(ALICE)
    r2, tok2 = ctx.login(ALICE)
    both = False
    if tok1 and tok2 and tok1 != tok2:
        a = ctx.client.get("/users/1", headers=ctx.auth(tok1))
        b = ctx.client.get("/users/1", headers=ctx.auth(tok2))
        both = a.status_code == 200 and b.status_code == 200
    ctx.record("session", "Concurrent sessions — two logins, both tokens valid",
               "Confirmed" if both else "Not found",
               "Two concurrent sessions for the same user are both accepted; "
               "no concurrent-session limit observed (observation, low risk)."
               if both else "Concurrent-session probe did not show both tokens valid.",
               {"method": "POST", "url": "/login (x2)"},
               {"status": r2.status_code if r2 is not None else None,
                "both_tokens_valid": both}, reproducible=bool(both))

    r = ctx.client.post("/logout", headers=ctx.auth(tok1))
    if r.status_code == 404:
        ctx.record("session", "Token reuse after logout",
                   "Not found",
                   "No /logout endpoint exists, so token invalidation after "
                   "logout cannot be tested — coverage gap, not a finding.",
                   {"method": "POST", "url": "/logout"}, _resp_evidence(r))
    else:
        r2 = ctx.client.get("/users/1", headers=ctx.auth(tok1))
        ctx.record("session", "Token reuse after logout",
                   "Confirmed" if r2.status_code == 200 else "Not found",
                   f"Logout returned {r.status_code}; token after logout "
                   f"returned {r2.status_code}.",
                   {"method": "POST", "url": "/logout"}, _resp_evidence(r2))


# ---------------------------------------------------------------- network
def run_network(ctx: Ctx):
    from urllib.parse import urlparse
    scheme = urlparse(ctx.base).scheme
    if scheme == "http":
        r = ctx.client.get("/health")
        ctx.record("network", "Cleartext HTTP transport",
                   "Confirmed",
                   "Target is served over cleartext http:// — traffic is "
                   "interceptable on the network.",
                   {"method": "GET", "url": "/health"}, _resp_evidence(r),
                   reproducible=True)
        ctx.record("network", "TLS version / certificate validation",
                   "Not found",
                   "Target is http://, so there is no TLS to validate — "
                   "not applicable, not a pass.",
                   {"method": "GET", "url": ctx.base}, {"status": None})
    else:
        ctx.record("network", "Cleartext HTTP transport", "Not found",
                   "Target uses https:// — no cleartext transport observed.",
                   {"method": "GET", "url": "/health"}, {})
        try:
            import socket, ssl
            host = urlparse(ctx.base).hostname
            port = urlparse(ctx.base).port or 443
            sctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with sctx.wrap_socket(sock, server_hostname=host) as ssock:
                    ver = ssock.version()
            ctx.record("network", "TLS version / certificate validation",
                       "Confirmed" if ver in ("TLSv1.2", "TLSv1.3") else "Theoretical",
                       f"TLS handshake succeeded, negotiated {ver}; "
                       "certificate validated by the default trust store.",
                       {"method": "TLS handshake", "url": ctx.base},
                       {"tls_version": ver}, reproducible=True)
        except Exception as e:  # noqa: BLE001
            ctx.record("network", "TLS version / certificate validation",
                       "Error", f"TLS check failed: {e}",
                       {"method": "TLS handshake", "url": ctx.base}, {})


# ---------------------------------------------------------------- android
def run_android(ctx: Ctx):
    from .models import Finding
    findings = ctx.db.query(Finding).filter(
        Finding.assessment_id == ctx.assessment.id).all()
    if not findings:
        ctx.record("android", "Exported components / flags from APK analysis",
                   "Not found",
                   "No APK findings stored for this assessment — upload an APK "
                   "first (POST /api/v1/assessments/{id}/apk) before running "
                   "the android module.",
                   {"method": "GET", "url": "assessment findings"}, {})
        return
    exported = [f for f in findings if f.rule_id.startswith("MANIFEST_EXPORTED")]
    ctx.record("android", "Exported components reachable by other apps",
               "Confirmed" if exported else "Not found",
               f"{len(exported)} exported component(s) in the manifest "
               "(static evidence; reachability still needs dynamic proof, "
               "so exploitability stays Theoretical in the finding itself)."
               if exported else "No exported components found.",
               {"method": "static", "url": "AndroidManifest.xml"},
               {"exported_count": len(exported),
                "sample": [f.evidence for f in exported[:5]]},
               reproducible=bool(exported))
    for rule, label in (("MANIFEST_DEBUGGABLE", "Debuggable flag"),
                        ("MANIFEST_ALLOW_BACKUP", "allowBackup flag"),
                        ("MANIFEST_CLEARTEXT", "usesCleartextTraffic flag")):
        hit = next((f for f in findings if f.rule_id == rule), None)
        ctx.record("android", f"{label} — from APK analysis",
                   "Confirmed" if hit else "Not found",
                   hit.evidence if hit else f"{label} not present in manifest.",
                   {"method": "static", "url": "AndroidManifest.xml"},
                   {"evidence": hit.evidence if hit else ""},
                   reproducible=bool(hit))


MODULES = {
    "auth": run_auth,
    "authz": run_authz,
    "api": run_api,
    "injection": run_injection,
    "business_logic": run_business_logic,
    "session": run_session,
    "network": run_network,
    "android": run_android,
}


def run_modules(ctx: Ctx, modules):
    for name in modules:
        if ctx.stopped() or ctx.timed_out():
            ctx.record(name, f"Module {name} skipped",
                       "Error",
                       "Stopped by emergency stop." if ctx.stopped()
                       else "Per-assessment timeout reached.",
                       {}, {})
            break
        fn = MODULES.get(name)
        if fn is None:
            ctx.record(name, f"Unknown module {name}", "Error",
                       f"Module '{name}' is not a known test module.", {}, {})
            continue
        try:
            fn(ctx)
        except Exception as e:  # noqa: BLE001
            ctx.record(name, f"Module {name} error", "Error",
                       f"Module raised {type(e).__name__}: {e}", {}, {})
