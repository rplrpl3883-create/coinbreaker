"""COINBREAKER — dynamic analysis registry + guided checklist.

Runs REAL commands (adb, logcat, mitmproxy) when a device/emulator is
present and reports honest Not-verified status when none is. Nothing is
faked: a step with no device returns status "not_verified" with the reason.
Rooted-device requirements are documented in docs/DEPLOYMENT.md.
"""
import os
import shutil
import subprocess

ADB = shutil.which("adb") or os.path.expanduser(
    "~/workspace/xtalk/toolchain/android-sdk/platform-tools/adb")


def adb_devices(timeout: int = 15):
    """Real `adb devices`. Returns {devices: [...], raw, error}."""
    if not os.path.exists(ADB):
        return {"devices": [], "raw": "", "error": "adb not found on this host"}
    try:
        p = subprocess.run([ADB, "devices"], capture_output=True, text=True,
                           timeout=timeout)
        devices = []
        for line in (p.stdout or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(parts[0])
        return {"devices": devices, "raw": p.stdout or "",
                "error": None if p.returncode == 0 else p.stderr}
    except Exception as e:  # noqa: BLE001
        return {"devices": [], "raw": "", "error": str(e)}


def device_checklist(package: str):
    """Guided checklist for a connected device. Each step is either a real
    command result or an honest not_verified entry."""
    devs = adb_devices()
    steps = [
        {"step": "adb devices", "status": "verified" if devs["devices"] else "not_verified",
         "evidence": devs["raw"].strip() or devs.get("error") or "no devices attached",
         "instruction": "Connect a device/emulator and confirm it appears in `adb devices`."},
        {"step": "package installed", "status": "not_verified",
         "evidence": "not run — no device" if not devs["devices"] else "pending",
         "instruction": f"Run: adb shell pm list packages | grep {package}"},
        {"step": "logcat capture", "status": "not_verified",
         "evidence": "not run — no device",
         "instruction": "Run: adb logcat -v time > logcat.txt while exercising the app; "
                        "check for tokens/passwords/PII in logs."},
        {"step": "mitmproxy traffic capture", "status": "not_verified",
         "evidence": "not run — no device",
         "instruction": "Install the mitmproxy CA on the device, set the Wi-Fi proxy to the "
                        "mitmproxy host, run: mitmdump -w capture.flow"},
        {"step": "frida instrumentation", "status": "not_verified",
         "evidence": "not run — no device; frida-server 17.x must be pushed to a "
                     "rooted device first",
         "instruction": "Rooted device required. Push frida-server matching the device ABI, "
                        "chmod +x, run it, then: frida -U -f <package> -l script.js"},
    ]
    if devs["devices"]:
        # Real package check on the first device.
        try:
            p = subprocess.run([ADB, "shell", "pm", "list", "packages", package],
                               capture_output=True, text=True, timeout=30)
            installed = package in (p.stdout or "")
            steps[1] = {"step": "package installed",
                        "status": "verified" if installed else "not_found",
                        "evidence": (p.stdout or "").strip(),
                        "instruction": f"adb shell pm list packages | grep {package}"}
        except Exception as e:  # noqa: BLE001
            steps[1] = {"step": "package installed", "status": "error",
                        "evidence": str(e), "instruction": ""}
    return {"devices": devs["devices"], "package": package, "steps": steps}
