"""COINBREAKER — jadx / apktool wrappers (subprocess, honest failure reporting).

jadx 1.5.7 and apktool 3.0.3 live in ~/workspace/nightfall/tools/ and need
the JDK at ~/workspace/xtalk/toolchain/jdk17. Calls are bounded by timeout;
OOM / non-zero exit is recorded as a failed step, never faked output.
Full-APK jadx is known to OOM on this 6 GiB VM (NIGHTFALL evidence);
per-dex jadx is the supported path.
"""
import os
import shutil
import subprocess

TOOLS_DIR = os.path.expanduser("~/workspace/nightfall/tools")
JDK_BIN = os.path.expanduser("~/workspace/xtalk/toolchain/jdk17/bin")
JADX_BIN = os.path.join(TOOLS_DIR, "jadx-1.5.7", "bin", "jadx")
APKTOOL_JAR = os.path.join(TOOLS_DIR, "apktool_3.0.3.jar")


def _env():
    env = dict(os.environ)
    env["PATH"] = JDK_BIN + os.pathsep + env.get("PATH", "")
    env["JAVA_HOME"] = os.path.dirname(JDK_BIN)
    return env


def tool_status():
    return {
        "jadx": {"path": JADX_BIN, "present": os.path.exists(JADX_BIN)},
        "apktool": {"path": APKTOOL_JAR, "present": os.path.exists(APKTOOL_JAR)},
        "java": {"path": os.path.join(JDK_BIN, "java"),
                 "present": os.path.exists(os.path.join(JDK_BIN, "java"))},
    }


def apktool_decode(apk_path: str, out_dir: str, timeout: int = 600) -> dict:
    """Run apktool decode. Returns dict with ok / files / stdout / error."""
    java = os.path.join(JDK_BIN, "java")
    if not os.path.exists(APKTOOL_JAR) or not os.path.exists(java):
        return {"ok": False, "tool": "apktool", "error": "apktool or java not found",
                "files": 0}
    try:
        p = subprocess.run([java, "-jar", APKTOOL_JAR, "d", "-f", "-o", out_dir,
                            apk_path], capture_output=True, text=True,
                           timeout=timeout, env=_env())
        nfiles = sum(len(fs) for _, _, fs in os.walk(out_dir)) if os.path.isdir(out_dir) else 0
        return {"ok": p.returncode == 0, "tool": "apktool", "files": nfiles,
                "stdout": (p.stdout or "")[-2000:], "stderr": (p.stderr or "")[-2000:],
                "error": None if p.returncode == 0 else f"exit {p.returncode}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": "apktool", "error": f"timeout after {timeout}s", "files": 0}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "tool": "apktool", "error": str(e), "files": 0}


def jadx_decompile(apk_path: str, out_dir: str, timeout: int = 900) -> dict:
    """Run jadx on one APK (per-dex recovery is done by the caller if this
    OOMs: jadx --show-bad-code on a single dex). Returns honest status."""
    if not os.path.exists(JADX_BIN):
        return {"ok": False, "tool": "jadx", "error": "jadx not found", "files": 0}
    try:
        p = subprocess.run([JADX_BIN, "-d", out_dir, apk_path],
                           capture_output=True, text=True, timeout=timeout,
                           env=_env())
        nfiles = sum(len(fs) for _, _, fs in os.walk(out_dir)) if os.path.isdir(out_dir) else 0
        err = (p.stderr or "")[-2000:]
        oom = "OutOfMemory" in err or "OutOfMemory" in (p.stdout or "")
        return {"ok": p.returncode == 0, "tool": "jadx", "files": nfiles,
                "stdout": (p.stdout or "")[-2000:], "stderr": err,
                "oom": oom,
                "error": ("OOM killed / out of memory — full-APK jadx needs "
                          ">=16 GiB RAM; use per-dex decompile" if oom else
                          (None if p.returncode == 0 else f"exit {p.returncode}"))}
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": "jadx", "error": f"timeout after {timeout}s", "files": 0}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "tool": "jadx", "error": str(e), "files": 0}
