# COINBREAKER

Autonomous Android application security testing platform focused on virtual currency integrity.

- Native Android app (Kotlin + Jetpack Compose, Material 3, dark UI with purple accent)
- APK analysis engine (on-device + server-side)
- API discovery (OpenAPI/Swagger import)
- Coin security testing with target-amount config (50 / 100 / 500 / 1000 / custom)
- Ledger-based verification — the server ledger is the source of truth
- JSON / HTML / PDF reporting

See COINBREAKER-STATUS-REPORT.md for the implementation status and BUILD.md for build instructions.

Testing is authorization-gated and limited to the owner's own staging environment and dedicated test accounts.
