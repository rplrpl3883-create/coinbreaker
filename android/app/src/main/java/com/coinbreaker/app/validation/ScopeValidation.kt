package com.coinbreaker.app.validation

/** Pure, unit-testable authorization/scope validation. No Android APIs. */
object ScopeValidation {

    data class ValidationResult(val ok: Boolean, val errorKey: String? = null)

    private val hostRegex = Regex("^[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?)*$")

    fun isValidHost(host: String): Boolean {
        val h = host.trim().lowercase()
        if (h.isEmpty() || h.length > 253) return false
        if (h == "localhost") return true
        // Allow plain IPv4 addresses.
        if (Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(h)) {
            return h.split(".").all { (it.toIntOrNull() ?: 256) in 0..255 }
        }
        return hostRegex.matches(h) && h.contains(".")
    }

    /** Split a comma/space/newline separated scope field into clean hosts. */
    fun parseHosts(raw: String): List<String> =
        raw.split(",", " ", "\n", ";").map { it.trim().lowercase() }
            .map { it.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":") }
            .filter { it.isNotEmpty() }.distinct()

    /**
     * Creating an assessment requires: a non-blank name, at least one valid
     * scope host, and the ownership attestation checkbox ticked.
     */
    fun validateAssessment(name: String, targetRef: String, hostsRaw: String, attested: Boolean): ValidationResult {
        if (!attested) return ValidationResult(false, "attestRequired")
        if (name.isBlank()) return ValidationResult(false, "assessmentNameRequired")
        if (targetRef.isBlank()) return ValidationResult(false, "targetRefRequired")
        val hosts = parseHosts(hostsRaw)
        if (hosts.isEmpty()) return ValidationResult(false, "scopeRequired")
        if (hosts.any { !isValidHost(it) }) return ValidationResult(false, "scopeInvalid")
        return ValidationResult(true)
    }

    /** True when [host] is covered by one of the authorized scope hosts. */
    fun isInScope(host: String, scopes: Set<String>): Boolean {
        val h = host.trim().lowercase()
        return scopes.any { s ->
            val scope = s.trim().lowercase()
            scope.isNotEmpty() && (h == scope || h.endsWith(".$scope"))
        }
    }
}
