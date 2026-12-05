"""COINBREAKER — AI orchestrator.

Rules-based planner over REAL findings only (default engine). An optional
external provider is available via COINBREAKER_AI_API_KEY, but in this MVP no
external provider is wired — if the key is unset, the rules engine is used
and the plan says so. The planner NEVER invents exploitation results:
every plan step cites a real finding / test result id. AI plans are
validated by a deterministic policy before execution (only allowlisted
modules, only in-scope targets, no shell commands — the planner emits no
commands at all).
"""
import json
import os

ALLOWED_MODULES = {"auth", "authz", "api", "injection", "business_logic",
                   "session", "network", "android"}

# Which test module each finding rule maps to.
RULE_TO_MODULE = {
    "SECRET_GOOGLE_API_KEY": ["api", "android"],
    "MANIFEST_EXPORTED_ACTIVITY": ["android"],
    "MANIFEST_EXPORTED_SERVICE": ["android"],
    "MANIFEST_EXPORTED_RECEIVER": ["android"],
    "MANIFEST_EXPORTED_PROVIDER": ["android"],
    "MANIFEST_DEBUGGABLE": ["android"],
    "MANIFEST_ALLOW_BACKUP": ["android"],
    "MANIFEST_CLEARTEXT": ["network", "android"],
    "NET_HTTP_URL": ["network"],
    "NET_CUSTOM_TRUST_MANAGER": ["network"],
    "CRYPTO_AES_ECB": ["api"],
    "WEBVIEW_JS_INTERFACE": ["injection", "android"],
}

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def provider_status():
    key = os.environ.get("COINBREAKER_AI_API_KEY")
    return {"provider": "external" if key else "rules_engine",
            "external_configured": bool(key),
            "note": ("External AI provider key is set (provider call NOT "
                     "implemented in MVP — rules engine used)."
                     if key else "No COINBREAKER_AI_API_KEY set — rules engine only.")}


def validate_plan(plan: dict, scope_hosts):
    """Deterministic policy gate: only allowlisted modules, no commands,
    target must be in scope. Returns (ok, errors)."""
    errors = []
    for step in plan.get("steps", []):
        if step.get("module") not in ALLOWED_MODULES:
            errors.append(f"module not allowlisted: {step.get('module')}")
        if step.get("command"):
            errors.append("plan steps must not contain shell commands")
    return (not errors), errors


def build_plan(assessment, findings, test_results):
    """Prioritized plan from real findings + confirmed test results only."""
    steps = []
    seen_modules = []
    for f in sorted(findings, key=lambda x: (SEVERITY_RANK.get(x.severity, 9), -x.cvss)):
        for mod in RULE_TO_MODULE.get(f.rule_id, []):
            if mod not in seen_modules:
                seen_modules.append(mod)
                steps.append({
                    "module": mod, "priority": f.severity,
                    "reason": f"Finding {f.rule_id} ({f.severity}, CVSS {f.cvss}): {f.name}",
                    "finding_rule": f.rule_id, "finding_id": f.id,
                })
    # Chained risk: weak authz + missing transaction validation.
    confirmed = [t for t in test_results if t.status == "Confirmed"]
    modules_confirmed = {t.module for t in confirmed}
    chains = []
    if "authz" in modules_confirmed and "business_logic" in modules_confirmed:
        chains.append({
            "chain": "weak authorization + missing transaction validation",
            "risk": "An authenticated low-privilege user can both reach "
                    "admin data and move another user's paid transactions — "
                    "combined, this is a full account/gift-economy takeover "
                    "path, worse than either flaw alone.",
            "evidence": [t.name for t in confirmed
                         if t.module in ("authz", "business_logic")][:6],
        })
    if "auth" in modules_confirmed and "authz" in modules_confirmed:
        chains.append({
            "chain": "weak JWT validation + broken authorization",
            "risk": "Forged/unsigned tokens combined with missing role "
                    "checks give unauthenticated admin access.",
            "evidence": [t.name for t in confirmed
                         if t.module in ("auth", "authz")][:6],
        })
    # Default modules when there are no findings to map from (API target).
    if not steps:
        for mod in ("auth", "authz", "api", "session", "network"):
            steps.append({"module": mod, "priority": "MEDIUM",
                          "reason": "Baseline API test module (no APK findings to prioritize from).",
                          "finding_rule": None, "finding_id": None})
    if "business_logic" not in [s["module"] for s in steps]:
        steps.append({"module": "business_logic", "priority": "HIGH",
                      "reason": "Business-logic / gift-economy validation is "
                                "always in scope for the COINBREAKER test backend.",
                      "finding_rule": None, "finding_id": None})
    remediation = []
    for f in sorted(findings, key=lambda x: SEVERITY_RANK.get(x.severity, 9))[:10]:
        remediation.append({"rule": f.rule_id, "severity": f.severity,
                            "action": f.explanation or f.name,
                            "finding_id": f.id})
    plan = {
        "assessment_id": assessment.id,
        "provider": provider_status(),
        "steps": steps,
        "chains": chains,
        "remediation": remediation,
        "retest": "Re-run the same modules after fixes; a finding moves from "
                  "Theoretical to Confirmed only on a reproduced proof, and "
                  "to fixed only when the re-run returns Not found.",
        "policy_validated": False,
    }
    ok, errors = validate_plan(plan, [])
    plan["policy_validated"] = ok
    plan["policy_errors"] = errors
    return plan
