# 509 — Shared CRM login proof (.NET 10 on Linux)

Saberes MCP task #509. A minimal ASP.NET Core .NET 10 app proves that the legacy CRM's Forms authentication cookie
can be read on Linux, through a read-only route under `saberes.com.ar/autogestion/`. Deploy only with Maxi's OK.

## Specs

- S1 — Maxi's request (21/12): «podriamos montar un contenedor con el net nuevo y aunque sea probar que el sistema de logins si se mantiene creando una ruta en el autogestion?»
- S2 — Route `/autogestion/<ruta-prueba>` (chosen: `/autogestion/core-prueba`): «si la cookie es válida, «Hola, <usuario>»; si no, redirección al login del CRM». Read-only: «la página solo muestra quién sos».
- S3 — «tests de la validación de la cookie con un ticket generado con claves de prueba».
- S4 — «Dockerfile y compose».
- S5 — «el machineKey es un secreto: va como secreto en el VPS, NUNCA en el repo, el chat ni la memoria». No real cookies or personal data in repo or logs.
- S6 — Publication: «Cloudflare manda `saberes.com.ar/autogestion/<ruta-prueba>` al contenedor, solo lectura» (deploy step, needs Maxi's OK through the root).

CRM facts (read-only analysis, repo sabetesterra_48): cookie `.ASPXAUTH`, path `/`, no domain; ticket Name = lowercased
email, empty UserData; machineKey `validation="SHA1"`, decryption Auto with a 24-byte key (AES), both keys explicit hex
with `,IsolateApps`; no `httpRuntime targetFramework` (legacy Framework20SP1 crypto). Login page
`/modulos/publico/index.aspx` honors `from` (absolute URL, same root domain), not `ReturnUrl`. IIS app virtual path `/`,
`InvariantCultureIgnoreCase.GetHashCode("/")` = 1320851634 on the prod server (not a secret).

## Tasks

- T1 — S2,S3,S5 — ticket reader (plain keys and IsolateApps-derived keys, expiry) + endpoint + tests — inline — commit: f0e1e28
- T2 — S4,S5 — Dockerfile, compose, .env example, README deploy/rollback notes — inline — commit: f0e1e28
- T3 — S2,S3,S5 — independent verification (Risk: item 2, authentication) — gentle-ai-verify — PASS (no blockers; IsolateApps open until smoke) — probes commit below
- T4 — S6 — deploy (VPS secret, container, Caddy, Cloudflare Worker, smoke with Maxi) — done 21/12 — commit: 2de8541 (docs)

## Log

- L1 — User request: prompt `/home/max/.herdr/prompts/core-509-login-compartido.md` (root intercom 01a2989f-8e84-766c), task #509, Maxi 21/12: «podriamos montar un contenedor con el net nuevo y aunque sea probar que el sistema de logins si se mantiene creando una ruta en el autogestion?». Decisions: new repo saberes-core; «Ruta real en producción».
- L2 — 21/12 root: prod IIS app «saberes.com.ar/» virtual path `/`, hash 1320851634. Remote will be saberesterratecnologia/saberes-core (private), root adds it; local commits only meanwhile.
- L3 — 21/12: T1+T2 in one slice f0e1e28 (568 lines; tests, Dockerfile and docs of one behavior). 19 tests green; local container smoke with random test keys: 302 without cookie, 200 «Hola» with a valid ticket, refuses to start without keys.
- L4 — 21/12: verifier PASS S2/S3/S5 (Framework-format independent issuer). Merged to main f961764. Maxi OK «Sí, ahora» to deploy; keys «Copia directa por script» by the root to /etc/saberes-core/legacy-auth. Container up on VPS (sudo docker compose: env_file is root 600). ACME failed behind Cloudflare (secondary validation over IPv6); waiting for an Origin CA cert from the root.
- L5 — 21/12: public smoke OK. Without cookie → 302 to the CRM login; Maxi logged in → ticket Valid (Hola) with LegacyAuth__IsolateAppsPathHash=1320851634 active. Finding: .NET Framework applies IsolateApps to EXPLICIT machineKey keys too (first 4 bytes = path hash). Ticket read only; CRM SQL session not involved.
