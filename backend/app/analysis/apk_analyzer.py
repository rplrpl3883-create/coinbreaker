#!/usr/bin/env python3
"""
COINBREAKER — APK static analyzer (adapted from the NIGHTFALL AI analyzer).

Derived from ~/workspace/nightfall/evidence/apk-analysis/analyzer.py
(NIGHTFALL AI, proven on x talk 0.84.0 -> 58 findings / 0 critical and
HelloTalk 6.2.0 -> 342 findings / 1 critical Maps key). Adaptations for
COINBREAKER: AAPT2 path configurable via COINBREAKER_AAPT2 env var, an
``analyze_apk(path)`` entry point returning the result dict, and OWASP
Mobile Top 10 mapping per finding. All other behaviour (ZIP/DEX string
scan, binary-AXML manifest parsing via aapt2, redacted secret evidence:
pattern + offset + length ONLY, never a secret value) is unchanged.
"""
import os as _os
_os.environ.setdefault("COINBREAKER_AAPT2", _os.path.expanduser(
    "~/workspace/xtalk/toolchain/android-sdk/build-tools/36.0.0/aapt2"))
"""
Given an APK path, performs real static analysis:
  * aapt2 manifest dump (badging + xmltree): package, versionCode/versionName,
    min/target SDK, permissions, application flags (debuggable, allowBackup,
    usesCleartextTraffic), exported components (activities/services/receivers/
    providers with android:exported=true).
  * DEX + resources.arsc printable-string scan for secrets, crypto, WebView,
    cleartext endpoints and known-library evidence.
  * Native .so inventory.

Outputs JSON findings. Each finding has: id, name, severity, cvss (score),
file, location, evidence (REDACTED for secrets — pattern + length only, never
the matched value), explanation.

SECURITY: secret values are NEVER written to output. Evidence for a secret
finding shows only the pattern name, a short prefix (<=4 chars, e.g. "AIza")
and the matched length.

CVSS-style scoring (documented mapping, simplified — this tool does NOT query
NVD; scores are fixed per rule, not per-CVE):
  CRITICAL  9.0 - 10.0   (exploitable secret / cleartext of sensitive data)
  HIGH      7.0 - 8.9    (exported component, cleartext traffic, weak crypto)
  MEDIUM    4.0 - 6.9    (dangerous permission, JS interface, ECB/MD5/SHA1)
  LOW       0.1 - 3.9    (informational hygiene: logging, file access)
  INFO      0.0          (inventory / observations, no direct risk)

Usage:
  python3 analyzer.py <apk> [--json out.json] [--md out.md]
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from collections import Counter, defaultdict

AAPT2 = os.environ.get("COINBREAKER_AAPT2") or os.path.expanduser(
    "~/workspace/xtalk/toolchain/android-sdk/build-tools/36.0.0/aapt2")

# ---------------------------------------------------------------------------
# Severity / score mapping (fixed per rule; see module docstring)
# ---------------------------------------------------------------------------
RULES = {
    # secrets
    "SECRET_GOOGLE_API_KEY":   ("CRITICAL", 9.1, "Google API key (AIza...) hardcoded in APK"),
    "SECRET_AWS_ACCESS_KEY":   ("CRITICAL", 9.1, "AWS access key ID hardcoded in APK"),
    "SECRET_AWS_SECRET_KEY":   ("CRITICAL", 9.1, "AWS secret access key hardcoded in APK"),
    "SECRET_GITHUB_TOKEN":     ("CRITICAL", 9.1, "GitHub personal access token hardcoded in APK"),
    "SECRET_SLACK_TOKEN":      ("CRITICAL", 9.1, "Slack token hardcoded in APK"),
    "SECRET_GENERIC_TOKEN":    ("HIGH",     7.5, "Generic high-entropy token / API key literal"),
    "SECRET_JWT":              ("HIGH",     7.5, "JSON Web Token literal in APK strings"),
    "SECRET_HARDCODED_PWD":    ("HIGH",     7.5, "Hardcoded password assignment in strings"),
    # manifest
    "MANIFEST_DEBUGGABLE":     ("HIGH",     7.5, "Application is debuggable"),
    "MANIFEST_ALLOW_BACKUP":   ("MEDIUM",   5.5, "Application allows backup (allowBackup=true)"),
    "MANIFEST_CLEARTEXT":      ("HIGH",     7.4, "Cleartext traffic allowed (usesCleartextTraffic=true)"),
    "MANIFEST_EXPORTED_ACTIVITY": ("HIGH",  7.5, "Exported activity (android:exported=true)"),
    "MANIFEST_EXPORTED_SERVICE":  ("HIGH",  7.5, "Exported service (android:exported=true)"),
    "MANIFEST_EXPORTED_RECEIVER": ("HIGH",  7.5, "Exported broadcast receiver (android:exported=true)"),
    "MANIFEST_EXPORTED_PROVIDER": ("HIGH",  7.5, "Exported content provider (android:exported=true)"),
    "MANIFEST_DANGEROUS_PERMISSION": ("MEDIUM", 5.0, "Dangerous permission requested"),
    "MANIFEST_NO_NETSEC_CONFIG": ("LOW",    3.1, "No networkSecurityConfig declared"),
    # crypto
    "CRYPTO_AES_ECB":          ("HIGH",     7.4, "AES/ECB cipher mode referenced (no IV, deterministic)"),
    "CRYPTO_DES":              ("HIGH",     7.4, "DES cipher referenced (broken, 56-bit)"),
    "CRYPTO_MD5":              ("MEDIUM",   5.9, "MD5 hash referenced (collision-broken)"),
    "CRYPTO_SHA1":             ("MEDIUM",   5.9, "SHA-1 hash referenced (collision-broken)"),
    "CRYPTO_WEAK_RANDOM":      ("MEDIUM",   5.3, "java.util.Random referenced (not cryptographically secure)"),
    # webview / network
    "WEBVIEW_JS_ENABLED":      ("MEDIUM",   6.1, "WebView JavaScript enabled (setJavaScriptEnabled)"),
    "WEBVIEW_JS_INTERFACE":    ("HIGH",     8.8, "WebView JavascriptInterface exposed (addJavascriptInterface)"),
    "WEBVIEW_FILE_ACCESS":     ("LOW",      3.3, "WebView file access enabled (setAllowFileAccess)"),
    "WEBVIEW_JS_EVAL":         ("MEDIUM",   6.1, "WebView JavaScript evaluation (evaluateJavascript / javascript: URL)"),
    "NET_HTTP_URL":            ("MEDIUM",   5.9, "Cleartext http:// endpoint referenced in code"),
    "NET_RUNTIME_EXEC":        ("HIGH",     7.0, "Runtime.exec / ProcessBuilder referenced"),
    "NET_DYNAMIC_LOADING":     ("LOW",      3.7, "Dynamic code loading (DexClassLoader / PathClassLoader)"),
    "NET_DESERIALIZATION":     ("MEDIUM",   5.3, "Java deserialization (ObjectInputStream.readObject)"),
    "NET_CUSTOM_TRUST_MANAGER":("HIGH",     7.4, "Custom X509TrustManager / TrustManager referenced"),
    "NET_LOG_SENSITIVE":       ("LOW",      3.7, "Logging API referenced (Log.*) — verify no sensitive data is logged"),
    # inventory (INFO, score 0.0)
    "INV_NATIVE_LIBS":         ("INFO",     0.0, "Native libraries (.so) present in APK"),
    "INV_LIBRARY":             ("INFO",     0.0, "Known third-party library detected"),
}

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS",
    "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG", "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
    "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_CONNECT",
    "android.permission.POST_NOTIFICATIONS", "android.permission.USE_FULL_SCREEN_INTENT",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
}

# ---------------------------------------------------------------------------
# String extraction
# ---------------------------------------------------------------------------
ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{4,}")

def extract_strings(data: bytes):
    """Yield (offset, str) for printable ASCII runs >= 4 chars."""
    for m in ASCII_STR_RE.finditer(data):
        try:
            yield m.start(), m.group().decode("ascii")
        except UnicodeDecodeError:
            continue

# ---------------------------------------------------------------------------
# Secret patterns — matched value is NEVER emitted; only pattern + length.
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("SECRET_GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("SECRET_AWS_ACCESS_KEY", re.compile(r"(?:A3T|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16}")),
    ("SECRET_AWS_SECRET_KEY", re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")),
    ("SECRET_GITHUB_TOKEN",   re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}")),
    ("SECRET_SLACK_TOKEN",    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("SECRET_JWT",            re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("SECRET_HARDCODED_PWD",  re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,64}['\"]")),
]

# AWS 40-char base64 heuristic is extremely noisy on its own (DEX type
# descriptors such as "Landroidx/compose/..." are 40 chars of the same
# alphabet, and words like "DrawScope" contain "aws"). Only count it when
# the string names an AWS secret explicitly.
def _aws_secret_context_ok(s: str) -> bool:
    low = s.lower()
    return ("aws_secret" in low or "awssecret" in low
            or "secretaccesskey" in low or "secret_access_key" in low)

CODE_PATTERNS = [
    ("CRYPTO_AES_ECB", re.compile(r"AES/ECB")),
    # NOTE: DEX string tables hold bare algorithm names ("SHA-1", "MD5"),
    # not Java source with quotes — so match the bare names too. "DES" alone
    # is too noisy (DESIGN/DESCRIPTION), so only DES/ECB and DESede count.
    ("CRYPTO_DES", re.compile(r"DES/ECB|DESede")),
    ("CRYPTO_MD5", re.compile(r"MD5")),
    ("CRYPTO_SHA1", re.compile(r"SHA-1|SHA1")),
    ("CRYPTO_WEAK_RANDOM", re.compile(r"java/util/Random|java\.util\.Random")),
    ("WEBVIEW_JS_ENABLED", re.compile(r"setJavaScriptEnabled")),
    ("WEBVIEW_JS_INTERFACE", re.compile(r"addJavascriptInterface")),
    ("WEBVIEW_FILE_ACCESS", re.compile(r"setAllowFileAccess")),
    ("WEBVIEW_JS_EVAL", re.compile(r"evaluateJavascript|javascript:")),
    ("NET_RUNTIME_EXEC", re.compile(r"Ljava/lang/Runtime;->exec|Ljava/lang/ProcessBuilder")),
    ("NET_DYNAMIC_LOADING", re.compile(r"DexClassLoader|PathClassLoader")),
    # NOTE: DEX stores class/method/proto separately, so the smali form
    # "Ljava/io/ObjectInputStream;->readObject" rarely appears as one string;
    # the class string is what the string table holds.
    ("NET_DESERIALIZATION", re.compile(r"ObjectInputStream;->readObject|Ljava/io/ObjectInputStream;")),
    ("NET_CUSTOM_TRUST_MANAGER", re.compile(r"X509TrustManager|checkServerTrusted|TrustManager")),
    # Same DEX-layout note: the Log class string is what appears, not the
    # "L...;->d(...)" smali form.
    ("NET_LOG_SENSITIVE", re.compile(r"Landroid/util/Log;")),
]

HTTP_URL_RE = re.compile(r"http://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")

# Well-known XML namespace / DTD / schema identifier hosts. These appear as
# http:// strings but are identifiers, never fetched as endpoints.
NAMESPACE_HOSTS = {
    "schemas.android.com", "www.w3.org", "schemas.xmlsoap.org",
    "ns.adobe.com", "purl.org", "www.cs.caltech.edu", "pest.w3.org",
    "www.wapforum.org", "www.openmobilealliance.org", "www.omg.org",
    "java.sun.com", "xml.apache.org", "www.ietf.org",
}

LIBRARIES = [
    ("OkHttp", re.compile(r"okhttp3?/|Lokhttp3|com\.squareup\.okhttp")),
    ("Retrofit", re.compile(r"retrofit2/|Lretrofit2")),
    ("Glide", re.compile(r"com\.bumptech\.glide")),
    ("Facebook SDK", re.compile(r"com\.facebook\.|Lcom/facebook")),
    ("Google Play Services", re.compile(r"com\.google\.android\.gms")),
    ("Firebase", re.compile(r"com\.google\.firebase")),
    ("RxJava", re.compile(r"io\.reactivex|io\..reactivex")),
    ("Gson", re.compile(r"com\.google\.gson")),
    ("Volley", re.compile(r"com\.android\.volley")),
    ("Picasso", re.compile(r"com\.squareup\.picasso")),
    ("ExoPlayer", re.compile(r"com\.google\.android\.exoplayer")),
    ("WebRTC", re.compile(r"org\.webrtc")),
    ("Agora RTC", re.compile(r"io\.agora")),
    ("Socket.IO", re.compile(r"io\.socket")),
    ("Kotlin stdlib", re.compile(r"kotlin\.jvm\.internal|kotlin/")),
    ("AndroidX", re.compile(r"androidx\.|Landroidx/")),
    ("Apache HttpClient", re.compile(r"org\.apache\.http")),
    ("Jackson", re.compile(r"com\.fasterxml\.jackson")),
    ("Bugly / Tencent", re.compile(r"com\.tencent\.bugly")),
    ("Umeng", re.compile(r"com\.umeng")),
    ("WeChat SDK", re.compile(r"com\.tencent\.mm\.opensdk")),
    ("Huawei HMS", re.compile(r"com\.huawei\.hms")),
    ("Adjust", re.compile(r"com\.adjust\.sdk")),
    ("AppsFlyer", re.compile(r"com\.appsflyer")),
    ("Branch", re.compile(r"io\.branch")),
    ("Coil", re.compile(r"coil3?/|io\.coil")),
    ("Room", re.compile(r"androidx\.room")),
    ("WorkManager", re.compile(r"androidx\.work")),
    ("Jetpack Compose", re.compile(r"androidx\.compose")),
    ("Protobuf", re.compile(r"com\.google\.protobuf")),
    ("EventBus", re.compile(r"org\.greenrobot\.eventbus")),
    ("Lottie", re.compile(r"com\.airbnb\.lottie")),
]

# ---------------------------------------------------------------------------
# aapt2 helpers
# ---------------------------------------------------------------------------
def run_aapt2(args, timeout=600):
    p = subprocess.run([AAPT2] + args, capture_output=True, text=True,
                       timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"aapt2 {' '.join(args)} failed: {p.stderr[:500]}")
    return p.stdout

ATTR_RE = re.compile(
    r"^\s*A:\s+(?:http://schemas\.android\.com/apk/res/android:)?"
    r"([\w.]+)\(0x[0-9a-f]+\)=(.*)$")
ATTR_PLAIN_RE = re.compile(r"^\s*A:\s+([\w.]+)=\"([^\"]*)\"")
ELEM_RE = re.compile(r"^\s*E:\s+([\w.\-]+)\s+\(line=(\d+)\)")

def _attr_value(raw: str):
    """Decode an aapt2 xmltree attribute value to a Python value."""
    raw = raw.strip()
    m = re.match(r'^"(.*)"\s*\(Raw:.*\)$', raw)
    if m:
        return m.group(1)
    m = re.match(r'^"(.*)"$', raw)
    if m:
        return m.group(1)
    m = re.match(r"^\(type 0x12\)(0x[0-9a-f]+)$", raw)
    if m:
        return m.group(1) in ("0xffffffff", "0x1", "1")
    if raw in ("true", "0xffffffff"):
        return True
    if raw in ("false", "0x0"):
        return False
    m = re.match(r"^\(type 0x10\)(0x[0-9a-f]+)$", raw)
    if m:
        return int(m.group(1), 16)
    m = re.match(r"^0x([0-9a-f]+)$", raw)
    if m:
        return int(m.group(1), 16)
    return raw

def parse_xmltree(text: str):
    """Parse aapt2 dump xmltree into a list of (depth, tag, line, attrs)."""
    elements = []
    stack = []  # (depth, element dict)
    for line in text.splitlines():
        em = ELEM_RE.match(line)
        if em:
            depth = (len(line) - len(line.lstrip())) // 2
            el = {"tag": em.group(1), "line": int(em.group(2)),
                  "attrs": {}, "children": []}
            while stack and stack[-1][0] >= depth:
                stack.pop()
            if stack:
                stack[-1][1]["children"].append(el)
            elements.append(el)
            stack.append((depth, el))
            continue
        am = ATTR_RE.match(line)
        if am and stack:
            stack[-1][1]["attrs"][am.group(1)] = _attr_value(am.group(2))
            continue
        pm = ATTR_PLAIN_RE.match(line)
        if pm and stack:
            stack[-1][1]["attrs"][pm.group(1)] = pm.group(2)
    return elements

def parse_badging(text: str):
    meta = {"permissions": []}
    for line in text.splitlines():
        if line.startswith("package:"):
            m = re.search(r"name='([^']+)'", line)
            if m: meta["package"] = m.group(1)
            m = re.search(r"versionCode='([^']+)'", line)
            if m: meta["versionCode"] = m.group(1)
            m = re.search(r"versionName='([^']+)'", line)
            if m: meta["versionName"] = m.group(1)
        elif line.startswith("minSdkVersion:"):
            meta["minSdk"] = line.split(":", 1)[1].strip().strip("'")
        elif line.startswith("targetSdkVersion:"):
            meta["targetSdk"] = line.split(":", 1)[1].strip().strip("'")
        elif line.startswith("uses-permission:"):
            m = re.search(r"name='([^']+)'", line)
            if m: meta["permissions"].append(m.group(1))
        elif line.startswith("application-label:"):
            m = re.search(r"application-label:'([^']*)'", line)
            if m: meta["label"] = m.group(1)
    return meta

# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------
class Analyzer:
    def __init__(self, apk_path: str):
        self.apk_path = apk_path
        self.findings = []
        self.meta = {}
        self._seen = set()

    def add(self, rule_id, file, location, evidence, explanation):
        sev, score, title = RULES[rule_id]
        key = (rule_id, file, location)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "id": rule_id, "name": title, "severity": sev, "cvss": score,
            "file": file, "location": str(location),
            "evidence": evidence, "explanation": explanation,
        })

    # -- manifest -----------------------------------------------------------
    def analyze_manifest(self):
        badging = run_aapt2(["dump", "badging", self.apk_path])
        self.meta.update(parse_badging(badging))
        xml = run_aapt2(["dump", "xmltree", "--file", "AndroidManifest.xml",
                         self.apk_path])
        elements = parse_xmltree(xml)
        self.meta["manifest_elements"] = len(elements)

        # find application element
        app = None
        for el in elements:
            if el["tag"] == "application":
                app = el
                break
        if app is not None:
            a = app["attrs"]
            if a.get("debuggable") is True:
                self.add("MANIFEST_DEBUGGABLE", "AndroidManifest.xml",
                         f"line {app['line']}",
                         "android:debuggable=true",
                         "A debuggable app allows anyone with adb access to "
                         "inspect memory, read files and execute code in the "
                         "app process. Release builds must set debuggable=false.")
            if a.get("allowBackup") is True:
                self.add("MANIFEST_ALLOW_BACKUP", "AndroidManifest.xml",
                         f"line {app['line']}",
                         "android:allowBackup=true",
                         "Backup allows app data (including tokens/databases) "
                         "to be extracted via adb backup on older devices or "
                         "by backup agents.")
            if a.get("usesCleartextTraffic") is True:
                self.add("MANIFEST_CLEARTEXT", "AndroidManifest.xml",
                         f"line {app['line']}",
                         "android:usesCleartextTraffic=true",
                         "The app explicitly permits cleartext HTTP traffic, "
                         "exposing data to network interception.")
            if "networkSecurityConfig" not in a:
                self.add("MANIFEST_NO_NETSEC_CONFIG", "AndroidManifest.xml",
                         f"line {app['line']}",
                         "no android:networkSecurityConfig attribute",
                         "Without a network security config there is no "
                         "declarative pinning / cleartext policy; rely on "
                         "defaults only.")

        # components
        comp_counts = Counter()
        for el in elements:
            tag = el["tag"]
            if tag not in ("activity", "activity-alias", "service",
                           "receiver", "provider"):
                continue
            comp_counts[tag] += 1
            exported = el["attrs"].get("exported")
            name = el["attrs"].get("name", "?")
            if exported is True:
                rule = {
                    "activity": "MANIFEST_EXPORTED_ACTIVITY",
                    "activity-alias": "MANIFEST_EXPORTED_ACTIVITY",
                    "service": "MANIFEST_EXPORTED_SERVICE",
                    "receiver": "MANIFEST_EXPORTED_RECEIVER",
                    "provider": "MANIFEST_EXPORTED_PROVIDER",
                }[tag]
                self.add(rule, "AndroidManifest.xml", f"line {el['line']}",
                         f"android:exported=true, android:name={name}",
                         f"Exported {tag} '{name}' is reachable by any other "
                         "app on the device. Verify it validates its caller "
                         "and inputs; exported providers can leak data.")
        self.meta["components"] = dict(comp_counts)
        self.meta["exported_components"] = sum(
            1 for f in self.findings if f["id"].startswith("MANIFEST_EXPORTED"))

        # dangerous permissions (location includes the permission name so
        # each permission yields its own finding)
        for perm in self.meta.get("permissions", []):
            if perm in DANGEROUS_PERMISSIONS:
                self.add("MANIFEST_DANGEROUS_PERMISSION", "AndroidManifest.xml",
                         f"uses-permission {perm}",
                         f"uses-permission android:name={perm}",
                         f"Dangerous permission '{perm}' grants access to "
                         "sensitive user data or device capabilities.")

    # -- dex / resources strings --------------------------------------------
    def analyze_strings(self):
        with zipfile.ZipFile(self.apk_path) as zf:
            names = zf.namelist()
            self.meta["zip_entries"] = len(names)
            self.meta["dex_files"] = [n for n in names if n.endswith(".dex")]
            self.meta["native_libs"] = [n for n in names if n.endswith(".so")]
            self.meta["apk_size_bytes"] = os.path.getsize(self.apk_path)
            if self.meta["native_libs"]:
                abis = sorted({n.split("/")[1] for n in self.meta["native_libs"]
                               if n.count("/") >= 2})
                self.add("INV_NATIVE_LIBS", "lib/ (APK)",
                         f"{len(self.meta['native_libs'])} .so files",
                         f"{len(self.meta['native_libs'])} native libraries, "
                         f"ABIs: {', '.join(abis) if abis else 'unknown'}",
                         "Native libraries are opaque to DEX analysis; "
                         "dangerous native calls (system, exec) need native "
                         "analysis to confirm.")
            targets = [n for n in names
                       if n.endswith(".dex") or n == "resources.arsc"]
            for entry in targets:
                data = zf.read(entry)
                self._scan_blob(entry, data)

    def _scan_blob(self, entry: str, data: bytes):
        secret_hits = defaultdict(list)   # rule -> [(offset, length, prefix)]
        code_hits = defaultdict(list)     # rule -> [offsets]
        http_hosts = Counter()
        lib_hits = defaultdict(set)       # lib -> evidence strings
        for offset, s in extract_strings(data):
            for rule_id, rx in SECRET_PATTERNS:
                m = rx.search(s)
                if not m:
                    continue
                if rule_id == "SECRET_AWS_SECRET_KEY" and not _aws_secret_context_ok(s):
                    continue
                val = m.group(0)
                # evidence: pattern prefix (<=4 chars) + length only — NEVER the value
                secret_hits[rule_id].append((offset, len(val), val[:4]))
            for rule_id, rx in CODE_PATTERNS:
                if rx.search(s):
                    code_hits[rule_id].append(offset)
            for m in HTTP_URL_RE.finditer(s):
                host = re.sub(r"^http://", "", m.group(0)).split("/")[0].split(":")[0]
                if host.lower() in NAMESPACE_HOSTS:
                    continue  # XML namespace/DTD identifier, not an endpoint
                http_hosts[host] += 1
            for lib_name, rx in LIBRARIES:
                m = rx.search(s)
                if m:
                    lib_hits[lib_name].add(m.group(0)[:80])
        # secrets: one finding per (rule, file), first offset + count
        for rule_id, hits in secret_hits.items():
            off, length, prefix = hits[0]
            self.add(rule_id, entry, f"string offset {off}",
                     f"pattern {prefix}… ({length} chars), "
                     f"{len(hits)} match(es) in {entry}",
                     "A literal matching a credential pattern is embedded in "
                     "the APK. Anyone who downloads the APK can extract it. "
                     "Move the secret server-side and rotate the exposed value.")
        for rule_id, offs in code_hits.items():
            sev, score, title = RULES[rule_id]
            self.add(rule_id, entry, f"string offset {offs[0]}",
                     f"pattern referenced {len(offs)} time(s) in {entry}; "
                     f"first at string offset {offs[0]}",
                     self._code_explanation(rule_id))
        if http_hosts:
            total = sum(http_hosts.values())
            sample = ", ".join(f"{h} (x{c})" for h, c in http_hosts.most_common(8))
            self.add("NET_HTTP_URL", entry, f"{total} http:// reference(s)",
                     f"{total} cleartext http:// URL reference(s); top hosts: {sample}",
                     "Cleartext HTTP endpoints expose request/response data "
                     "to network interception. Prefer https:// everywhere.")
        for lib_name, evs in lib_hits.items():
            sample = sorted(evs)[0]
            self.add("INV_LIBRARY", entry, "string scan",
                     f"library evidence string: {sample}",
                     f"Third-party library '{lib_name}' detected in the APK "
                     "string table. Inventory only — check its version for "
                     "known CVEs separately.")
        self.meta.setdefault("http_hosts_total", 0)
        self.meta["http_hosts_total"] += sum(http_hosts.values())
        self.meta.setdefault("libraries", set()).update(lib_hits.keys())

    @staticmethod
    def _code_explanation(rule_id: str) -> str:
        return {
            "CRYPTO_AES_ECB": "AES in ECB mode encrypts identical plaintext "
                "blocks to identical ciphertext blocks and uses no IV; "
                "use AES/GCM instead.",
            "CRYPTO_DES": "DES (56-bit) is broken by brute force; use AES/GCM.",
            "CRYPTO_MD5": "MD5 is collision-broken; use SHA-256 or better.",
            "CRYPTO_SHA1": "SHA-1 is collision-broken; use SHA-256 or better.",
            "CRYPTO_WEAK_RANDOM": "java.util.Random is predictable; use "
                "java.security.SecureRandom for security-sensitive values.",
            "WEBVIEW_JS_ENABLED": "JavaScript in WebView widens the attack "
                "surface; only enable for trusted content.",
            "WEBVIEW_JS_INTERFACE": "addJavascriptInterface exposes Java "
                "objects to web content; on old Android versions this allowed "
                "remote code execution, and any loaded page can call it.",
            "WEBVIEW_FILE_ACCESS": "WebView file access can let web content "
                "read local files via file:// URLs.",
            "WEBVIEW_JS_EVAL": "JavaScript evaluation / javascript: URLs in "
                "WebView can execute script in the page context.",
            "NET_RUNTIME_EXEC": "Runtime.exec / ProcessBuilder executes OS "
                "commands; verify inputs are not attacker-controlled.",
            "NET_DYNAMIC_LOADING": "Dynamic class loading can load code from "
                "outside the APK; verify the source is trusted.",
            "NET_DESERIALIZATION": "Java deserialization API "
                "(ObjectInputStream) is referenced; verify untrusted data is "
                "never deserialized — that can lead to remote code execution.",
            "NET_CUSTOM_TRUST_MANAGER": "A custom TrustManager may disable "
                "certificate validation; verify it still validates the chain.",
            "NET_LOG_SENSITIVE": "Logging calls present; verify no passwords, "
                "tokens or PII are written to logcat (readable by other apps "
                "on older Android / via adb).",
        }.get(rule_id, "")

    def run(self):
        self.analyze_manifest()
        self.analyze_strings()
        libs = self.meta.pop("libraries", set())
        self.meta["libraries"] = sorted(libs)
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        self.findings.sort(key=lambda f: (sev_order[f["severity"]], f["id"], f["file"]))
        return {
            "tool": "coinbreaker-apk-analyzer",
            "derived_from": "nightfall-apk-analyzer 1.0",
            "version": "1.0",
            "apk": os.path.basename(self.apk_path),
            "apk_sha256": hashlib.sha256(open(self.apk_path, "rb").read()).hexdigest()
            if os.path.getsize(self.apk_path) < 300_000_000 else self._sha256_stream(),
            "apk_size_bytes": os.path.getsize(self.apk_path),
            "meta": self.meta,
            "counts_by_severity": dict(Counter(f["severity"] for f in self.findings)),
            "total_findings": len(self.findings),
            "cvss_mapping": "CRITICAL 9.0-10.0, HIGH 7.0-8.9, MEDIUM 4.0-6.9, "
                            "LOW 0.1-3.9, INFO 0.0 (fixed per-rule scores; "
                            "not NVD CVE scores)",
            "findings": self.findings,
        }

    def _sha256_stream(self):
        h = hashlib.sha256()
        with open(self.apk_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------
def render_md(result: dict) -> str:
    lines = []
    lines.append(f"# APK Static Analysis — {result['apk']}")
    lines.append("")
    lines.append(f"- SHA-256: `{result['apk_sha256']}`")
    lines.append(f"- Size: {result['apk_size_bytes']:,} bytes")
    m = result["meta"]
    lines.append(f"- Package: `{m.get('package', '?')}` — versionCode "
                 f"{m.get('versionCode', '?')} / versionName "
                 f"{m.get('versionName', '?')}")
    lines.append(f"- minSdk {m.get('minSdk', '?')} / targetSdk {m.get('targetSdk', '?')}")
    lines.append(f"- Permissions declared: {len(m.get('permissions', []))}")
    lines.append(f"- DEX files: {', '.join(m.get('dex_files', [])) or 'none'}")
    lines.append(f"- Components: {m.get('components', {})}")
    lines.append(f"- Exported components (explicit exported=true): "
                 f"{m.get('exported_components', 0)}")
    lines.append(f"- Native libraries: {len(m.get('native_libs', []))} .so files")
    lines.append(f"- Libraries detected: {', '.join(m.get('libraries', [])) or 'none'}")
    lines.append(f"- Cleartext http:// references in DEX/resources: "
                 f"{m.get('http_hosts_total', 0)}")
    lines.append("")
    lines.append(f"## Summary — {result['total_findings']} findings")
    lines.append("")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        n = result["counts_by_severity"].get(sev, 0)
        lines.append(f"- **{sev}**: {n}")
    lines.append("")
    lines.append("CVSS-style scores are fixed per rule (see analyzer.py header); "
                 "they are not NVD CVE scores.")
    lines.append("")
    lines.append("## Findings (with evidence)")
    lines.append("")
    for f in result["findings"]:
        lines.append(f"### [{f['severity']}] {f['name']} — CVSS {f['cvss']}")
        lines.append("")
        lines.append(f"- Rule: `{f['id']}`")
        lines.append(f"- File: `{f['file']}` — location: {f['location']}")
        lines.append(f"- Evidence: `{f['evidence']}`")
        lines.append(f"- Explanation: {f['explanation']}")
        lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="NIGHTFALL APK static analyzer")
    ap.add_argument("apk", help="path to APK")
    ap.add_argument("--json", dest="json_out", default=None)
    ap.add_argument("--md", dest="md_out", default=None)
    args = ap.parse_args()
    an = Analyzer(args.apk)
    result = an.run()
    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump(result, fh, indent=2)
        print(f"Wrote {args.json_out}: {result['total_findings']} findings")
    if args.md_out:
        with open(args.md_out, "w") as fh:
            fh.write(render_md(result))
        print(f"Wrote {args.md_out}")
    if not args.json_out and not args.md_out:
        print(json.dumps(result, indent=2))
    print("Counts:", result["counts_by_severity"])


if __name__ == "__main__":
    main()

# ---------------------------------------------------------------------------
# COINBREAKER additions: OWASP Mobile Top 10 (2024) mapping + entry point
# ---------------------------------------------------------------------------
OWASP_MAPPING = {
    "SECRET_GOOGLE_API_KEY": "M9: Insecure Data Storage",
    "SECRET_AWS_ACCESS_KEY": "M9: Insecure Data Storage",
    "SECRET_AWS_SECRET_KEY": "M9: Insecure Data Storage",
    "SECRET_GITHUB_TOKEN": "M9: Insecure Data Storage",
    "SECRET_SLACK_TOKEN": "M9: Insecure Data Storage",
    "SECRET_GENERIC_TOKEN": "M9: Insecure Data Storage",
    "SECRET_JWT": "M9: Insecure Data Storage",
    "SECRET_HARDCODED_PWD": "M9: Insecure Data Storage",
    "MANIFEST_DEBUGGABLE": "M8: Security Misconfiguration",
    "MANIFEST_ALLOW_BACKUP": "M9: Insecure Data Storage",
    "MANIFEST_CLEARTEXT": "M3: Insecure Communication",
    "MANIFEST_EXPORTED_ACTIVITY": "M1: Improper Credential Usage / M8: Security Misconfiguration",
    "MANIFEST_EXPORTED_SERVICE": "M8: Security Misconfiguration",
    "MANIFEST_EXPORTED_RECEIVER": "M8: Security Misconfiguration",
    "MANIFEST_EXPORTED_PROVIDER": "M8: Security Misconfiguration",
    "MANIFEST_DANGEROUS_PERMISSION": "M8: Security Misconfiguration",
    "MANIFEST_NO_NETSEC_CONFIG": "M3: Insecure Communication",
    "CRYPTO_AES_ECB": "M5: Insecure Communication / M10: Insufficient Cryptography",
    "CRYPTO_DES": "M10: Insufficient Cryptography",
    "CRYPTO_MD5": "M10: Insufficient Cryptography",
    "CRYPTO_SHA1": "M10: Insufficient Cryptography",
    "CRYPTO_WEAK_RANDOM": "M10: Insufficient Cryptography",
    "WEBVIEW_JS_ENABLED": "M4: Insufficient Input/Output Validation",
    "WEBVIEW_JS_INTERFACE": "M4: Insufficient Input/Output Validation",
    "WEBVIEW_FILE_ACCESS": "M4: Insufficient Input/Output Validation",
    "WEBVIEW_JS_EVAL": "M4: Insufficient Input/Output Validation",
    "NET_HTTP_URL": "M3: Insecure Communication",
    "NET_RUNTIME_EXEC": "M4: Insufficient Input/Output Validation",
    "NET_DYNAMIC_LOADING": "M7: Insufficient Binary Protections",
    "NET_DESERIALIZATION": "M4: Insufficient Input/Output Validation",
    "NET_CUSTOM_TRUST_MANAGER": "M3: Insecure Communication",
    "NET_LOG_SENSITIVE": "M9: Insecure Data Storage",
    "INV_NATIVE_LIBS": "M7: Insufficient Binary Protections",
    "INV_LIBRARY": "M2: Inadequate Supply Chain Security",
}


def analyze_apk(apk_path: str) -> dict:
    """COINBREAKER entry point: run the analyzer and add OWASP mapping."""
    result = Analyzer(apk_path).run()
    for f in result["findings"]:
        f["owasp"] = OWASP_MAPPING.get(f["id"], "M8: Security Misconfiguration")
        f["status"] = "Theoretical"  # static string/manifest presence only;
        # never "Confirmed" without a demonstrated exploit / dynamic proof.
    return result
