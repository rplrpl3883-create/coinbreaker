package com.coinbreaker.app.analysis

import com.coinbreaker.app.model.Finding
import com.coinbreaker.app.model.ScanResult
import com.coinbreaker.app.model.Severity
import com.coinbreaker.app.model.Verification
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * Engine A — real on-device APK static analysis.
 * Reads the APK as a ZIP, parses AndroidManifest.xml with the binary AXML
 * parser, and scans DEX / resources.arsc strings for secrets, weak crypto,
 * WebView misconfiguration, cleartext endpoints and known-vulnerable
 * libraries. Secret values are never stored in findings — only pattern
 * names, offsets and lengths.
 */
object ApkAnalyzer {

    private val dangerousPermissions = setOf(
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_PHONE_STATE",
        "android.permission.BODY_SENSORS",
        "android.permission.REQUEST_INSTALL_PACKAGES"
    )

    private val httpUrlRegex = Regex("http://[A-Za-z0-9._\\-/:?&=+%#]+")
    private val ignoredHttpHosts = setOf("schemas.android.com", "www.w3.org", "schemas.microsoft.com")

    fun analyze(input: InputStream, fileName: String): ScanResult {
        val findings = mutableListOf<Finding>()
        var idCounter = 0
        fun nextId(): String = "F-${++idCounter}"

        val entries = mutableListOf<String>()
        var manifestBytes: ByteArray? = null
        val textSources = mutableListOf<Pair<String, String>>() // (source name, latin-1 text)

        try {
            ZipInputStream(input).use { zip ->
                var entry = zip.nextEntry
                while (entry != null) {
                    entries.add(entry.name)
                    if (!entry.isDirectory && entry.size < 64L * 1024 * 1024) {
                        val data = zip.readBytes()
                        when {
                            entry.name == "AndroidManifest.xml" -> manifestBytes = data
                            entry.name.endsWith(".dex") || entry.name == "resources.arsc" ->
                                textSources.add(entry.name to String(data, Charsets.ISO_8859_1))
                        }
                    }
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
            }
        } catch (e: Exception) {
            findings.add(
                finding(
                    nextId(), "NOT_AN_APK", "File is not a valid APK", "الملف ليس APK صالحاً",
                    Severity.HIGH, 7.5, "M8", fileName,
                    "ZIP parsing failed: ${e.message}",
                    "The uploaded file could not be read as an APK (ZIP) archive.",
                    "تعذّر قراءة الملف كأرشيف APK.",
                    "Pick a valid .apk file.",
                    "No analysis is possible without a valid APK.",
                    "Upload a real APK file built by Android tooling.",
                    Verification.CONFIRMED
                )
            )
            return ScanResult(fileName, null, null, Cvss.overallScore(findings), findings)
        }

        if (entries.isEmpty() || manifestBytes == null) {
            findings.add(
                finding(
                    nextId(), "NO_MANIFEST", "AndroidManifest.xml not found", "ملف AndroidManifest.xml غير موجود",
                    Severity.HIGH, 7.5, "M1", fileName,
                    "APK has ${entries.size} entries and no AndroidManifest.xml",
                    "Every Android app must contain AndroidManifest.xml. Its absence means the file is not a real APK.",
                    "كل تطبيق أندرويد يجب أن يحتوي على AndroidManifest.xml.",
                    "Pick a valid .apk file.",
                    "The app cannot be identified or installed without a manifest.",
                    "Upload a real APK file.",
                    Verification.CONFIRMED
                )
            )
            return ScanResult(fileName, null, null, Cvss.overallScore(findings), findings)
        }

        // ---- Manifest findings ----
        val manifest: ManifestParser.ManifestInfo? = try {
            ManifestParser(manifestBytes!!).parse()
        } catch (e: Exception) {
            findings.add(
                finding(
                    nextId(), "MANIFEST_UNREADABLE", "AndroidManifest.xml could not be parsed",
                    "تعذّرت قراءة AndroidManifest.xml",
                    Severity.MEDIUM, 5.0, "M1", "AndroidManifest.xml",
                    "Binary AXML parse failed: ${e.message}",
                    "The manifest is present but its binary XML could not be parsed.",
                    "الملف موجود لكن تعذّر تحليل XML الثنائي.",
                    "Rebuild the APK or inspect the manifest with apktool.",
                    "Package, permissions and exported components could not be verified.",
                    "Use a standard Android build to produce the APK.",
                    Verification.CONFIRMED
                )
            )
            null
        }

        if (manifest != null) {
            if (manifest.debuggable) {
                findings.add(
                    finding(
                        nextId(), "DEBUGGABLE", "Debuggable application", "التطبيق قابل للتصحيح",
                        Severity.HIGH, 7.0, "M1", "AndroidManifest.xml",
                        "application android:debuggable=\"true\"",
                        "A debuggable app lets anyone with ADB read its memory, logs and data on a connected device.",
                        "التطبيق القابل للتصحيح يسمح لأي شخص متصل بـ ADB بقراءة الذاكرة والبيانات.",
                        "Build the APK with debuggable=false.",
                        "Full access to app data and runtime state on a debugged device.",
                        "Set android:debuggable=\"false\" in release builds.",
                        Verification.CONFIRMED,
                        "android:debuggable=\"true\"",
                        "android:debuggable=\"false\""
                    )
                )
            }
            if (manifest.allowBackup) {
                findings.add(
                    finding(
                        nextId(), "ALLOW_BACKUP", "Backup allowed", "النسخ الاحتياطي مسموح",
                        Severity.MEDIUM, 5.0, "M2", "AndroidManifest.xml",
                        "application android:allowBackup=\"true\"",
                        "allowBackup lets app data be extracted with adb backup on older devices.",
                        "يسمح باستخراج بيانات التطبيق عبر adb backup.",
                        "Set allowBackup=false unless backups are required.",
                        "Local data exposure through backups.",
                        "Set android:allowBackup=\"false\".",
                        Verification.CONFIRMED,
                        "android:allowBackup=\"true\"",
                        "android:allowBackup=\"false\""
                    )
                )
            }
            if (manifest.usesCleartextTraffic == true) {
                findings.add(
                    finding(
                        nextId(), "CLEARTEXT", "Cleartext HTTP traffic enabled", "الترافيك غير المشفّر مفعّل",
                        Severity.HIGH, 7.5, "M3", "AndroidManifest.xml",
                        "application android:usesCleartextTraffic=\"true\"",
                        "The app may send data over plain HTTP, readable and modifiable on the same network.",
                        "قد يرسل التطبيق بيانات عبر HTTP غير مشفّر.",
                        "Set usesCleartextTraffic=false and use HTTPS everywhere.",
                        "Session tokens and personal data exposed on the network.",
                        "Set android:usesCleartextTraffic=\"false\" and add a network security config.",
                        Verification.CONFIRMED,
                        "android:usesCleartextTraffic=\"true\"",
                        "android:usesCleartextTraffic=\"false\""
                    )
                )
            }
            val dangerous = manifest.permissions.filter { it in dangerousPermissions }
            if (dangerous.isNotEmpty()) {
                findings.add(
                    finding(
                        nextId(), "DANGEROUS_PERMISSIONS", "Dangerous permissions requested",
                        "أذونات خطيرة مطلوبة",
                        Severity.MEDIUM, 4.0, "M1", "AndroidManifest.xml",
                        "Permissions: ${dangerous.joinToString(", ")}",
                        "The app requests permissions that access sensitive user data or hardware.",
                        "التطبيق يطلب أذونات تصل لبيانات حساسة.",
                        "Review each permission and request it at runtime only when needed.",
                        "Broader access than the app may need.",
                        "Remove unused dangerous permissions; request the rest at runtime.",
                        Verification.CONFIRMED
                    )
                )
            }
            for (c in manifest.components) {
                if (c.exported) {
                    findings.add(
                        finding(
                            nextId(), "EXPORTED_COMPONENT", "Exported ${c.type} without protection",
                            "مكوّن ${c.type} مفتوح بدون حماية",
                            Severity.MEDIUM, 6.5, "M1", "AndroidManifest.xml",
                            "Component ${c.name} (${c.type}) android:exported=\"true\"",
                            "Any app on the device can start this component and pass it data.",
                            "أي تطبيق على الجهاز يمكنه تشغيل هذا المكوّن.",
                            "Set exported=false unless another app must reach it.",
                            "Other apps can trigger privileged flows inside the app.",
                            "Set android:exported=\"false\" or protect it with a signature permission.",
                            Verification.CONFIRMED,
                            "android:exported=\"true\"",
                            "android:exported=\"false\""
                        )
                    )
                }
            }
        }

        // ---- String scans over DEX / resources.arsc ----
        for ((source, text) in textSources) {
            // Secrets (values never stored)
            val hits = SecretScanner.scanText(text)
            val grouped = hits.groupBy { it.patternName }
            for ((pattern, list) in grouped) {
                val first = list.first()
                val severity = when (pattern) {
                    "GOOGLE_API_KEY", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "PRIVATE_KEY" -> Severity.CRITICAL
                    else -> Severity.HIGH
                }
                val cvss = when (severity) {
                    Severity.CRITICAL -> 9.8
                    else -> 7.5
                }
                val extra = if (list.size > 1) " (+${list.size - 1} more matches in $source)" else ""
                findings.add(
                    finding(
                        nextId(), "HARDCODED_SECRET", "Hardcoded secret: $pattern",
                        "سرّ مكتوب في الكود: $pattern",
                        severity, cvss, "M9", source,
                        SecretScanner.evidenceFor(first, source) + extra,
                        "A string matching a credential pattern was found compiled into the app. Anyone who extracts the APK can use it.",
                        "تم العثور على نص يطابق نمط بيانات اعتماد داخل التطبيق.",
                        "Extract the APK and search its strings for credential patterns.",
                        "The credential can be abused on the account that owns it until it is rotated.",
                        "Move the value to a secret store or backend, rotate it, and add a pre-commit secret scan.",
                        Verification.CONFIRMED,
                        "val apiKey = \"<hardcoded>\" // never do this",
                        "val apiKey = BuildConfig.API_KEY // injected at build time from CI secrets"
                    )
                )
            }
            // Weak crypto
            val ecbAt = text.indexOf("AES/ECB")
            if (ecbAt >= 0) {
                findings.add(
                    finding(
                        nextId(), "WEAK_CRYPTO_ECB", "Insecure cipher: AES/ECB", "تشفير ضعيف: AES/ECB",
                        Severity.MEDIUM, 5.9, "M10", source,
                        "String \"AES/ECB\" at offset $ecbAt in $source",
                        "ECB mode encrypts identical plaintext blocks identically, leaking patterns.",
                        "وضع ECB يشفّر الكتل المتطابقة بنفس الشكل.",
                        "Search the code for AES/ECB usage.",
                        "Encrypted data patterns can leak information.",
                        "Use AES/GCM/NoPadding with a random IV.",
                        Verification.CONFIRMED,
                        "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
                        "Cipher.getInstance(\"AES/GCM/NoPadding\")"
                    )
                )
            }
            // WebView
            val jsAt = text.indexOf("setJavaScriptEnabled")
            if (jsAt >= 0) {
                findings.add(
                    finding(
                        nextId(), "WEBVIEW_JS", "WebView JavaScript enabled", "جافاسكريبت مفعّلة في WebView",
                        Severity.MEDIUM, 6.1, "M4", source,
                        "String \"setJavaScriptEnabled\" at offset $jsAt in $source",
                        "JavaScript in a WebView widens the attack surface if untrusted content is loaded.",
                        "الجافاسكريبت في WebView توسّع سطح الهجوم.",
                        "Inspect WebView settings in the app.",
                        "Script injection if untrusted pages are loaded.",
                        "Keep JavaScript off unless required; never load untrusted content.",
                        Verification.THEORETICAL,
                        "webView.settings.javaScriptEnabled = true",
                        "webView.settings.javaScriptEnabled = false"
                    )
                )
            }
            val bridgeAt = text.indexOf("addJavascriptInterface")
            if (bridgeAt >= 0) {
                findings.add(
                    finding(
                        nextId(), "WEBVIEW_BRIDGE", "WebView JavaScript bridge", "جسر جافاسكريبت في WebView",
                        Severity.HIGH, 7.4, "M4", source,
                        "String \"addJavascriptInterface\" at offset $bridgeAt in $source",
                        "A JavaScript bridge exposes native methods to web content; a malicious page can call them.",
                        "الجسر يعرّض دوالاً أصلية لمحتوى الويب.",
                        "Inspect addJavascriptInterface usage.",
                        "Web content may invoke native app methods.",
                        "Remove the bridge or expose only annotated, minimal methods and validate the origin.",
                        Verification.THEORETICAL,
                        "webView.addJavascriptInterface(Bridge(), \"bridge\")",
                        "// remove the bridge; use postMessage with origin checks"
                    )
                )
            }
            // World-readable storage
            val wrAt = text.indexOf("MODE_WORLD_READABLE")
            if (wrAt >= 0) {
                findings.add(
                    finding(
                        nextId(), "WORLD_READABLE", "World-readable file mode", "وضع ملف مقروء للجميع",
                        Severity.MEDIUM, 5.5, "M2", source,
                        "String \"MODE_WORLD_READABLE\" at offset $wrAt in $source",
                        "Files created world-readable can be read by any app on the device.",
                        "الملفات المقروءة للجميع يمكن لأي تطبيق قراءتها.",
                        "Search the code for MODE_WORLD_READABLE.",
                        "Local data exposure to other apps.",
                        "Use MODE_PRIVATE for all app files.",
                        Verification.CONFIRMED,
                        "openFileOutput(name, MODE_WORLD_READABLE)",
                        "openFileOutput(name, MODE_PRIVATE)"
                    )
                )
            }
            // Cleartext endpoints
            val urls = httpUrlRegex.findAll(text)
                .map { it.value }
                .filter { u -> ignoredHttpHosts.none { h -> u.contains(h) } }
                .distinct()
                .take(5)
                .toList()
            if (urls.isNotEmpty()) {
                val hosts = urls.map { it.substringAfter("http://").substringBefore("/").substringBefore("?") }
                findings.add(
                    finding(
                        nextId(), "HTTP_ENDPOINT", "Cleartext HTTP endpoints embedded",
                        "عناوين HTTP غير مشفّرة مضمّنة",
                        Severity.MEDIUM, 5.3, "M3", source,
                        "Cleartext hosts: ${hosts.joinToString(", ")} (paths redacted)",
                        "The app embeds plain-HTTP endpoints. Traffic to them is readable on the network.",
                        "التطبيق يحتوي على عناوين HTTP غير مشفّرة.",
                        "Search DEX strings for http:// URLs.",
                        "Data sent to these endpoints is exposed in transit.",
                        "Migrate every endpoint to HTTPS.",
                        Verification.CONFIRMED,
                        "\"http://api.example.com/data\"",
                        "\"https://api.example.com/data\""
                    )
                )
            }
            // Known-vulnerable libraries (bundled list, offline)
            for (fp in CveDb.fingerprints) {
                if (text.contains(fp, ignoreCase = true)) {
                    val entry = CveDb.lookup(fp)
                    if (entry != null) {
                        findings.add(
                            finding(
                                nextId(), "VULN_LIBRARY", "Vulnerable library: ${entry.library} ${entry.version}",
                                "مكتبة ضعيفة: ${entry.library} ${entry.version}",
                                Severity.HIGH, 7.5, "M8", source,
                                "Library string \"$fp\" found in $source — ${entry.cve} (bundled offline list, not a live OSV lookup)",
                                entry.summary,
                                entry.summary,
                                "Check the app's dependency list for ${entry.library} ${entry.version}.",
                                "Known public vulnerability in a bundled library.",
                                "Upgrade ${entry.library} to a fixed version and rebuild.",
                                Verification.CONFIRMED
                            )
                        )
                    }
                }
            }
        }

        val score = Cvss.overallScore(findings)
        return ScanResult(fileName, manifest?.packageName, manifest?.versionName, score, findings)
    }

    @Suppress("LongParameterList")
    private fun finding(
        id: String, type: String, title: String, titleAr: String,
        severity: Severity, cvss: Double, owasp: String, target: String,
        evidence: String, explanation: String, explanationAr: String,
        repro: String, impact: String, remediation: String,
        status: Verification, vulnCode: String = "", fixedCode: String = ""
    ) = Finding(
        id, type, title, titleAr, severity, cvss, owasp, target, evidence,
        explanation, explanationAr, repro, impact, remediation, status, vulnCode, fixedCode
    )
}
