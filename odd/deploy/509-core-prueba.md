# 509 — core-prueba deploy (21/12/2026)

Maxi's OK: «Sí, ahora». Keys copied by the root from the production CRM Web.config, by script, never shown.

## VPS (`ssh librechat-vps`, 187.41.98.240)

- Code: `/opt/saberes-core` = `git archive` of main `f961764` (file `DEPLOYED_COMMIT`).
- Keys: `/etc/saberes-core/legacy-auth` (root:root, dir 700, file 600), env format, keys without `,IsolateApps`,
  plus `LegacyAuth__IsolateAppsPathHash=1320851634`.
- Container `saberes-core-autogestion-1`, `127.0.0.1:8509`, started with `sudo docker compose up -d`.
- Caddy: `/etc/caddy/509-core.caddy` imported at the end of `/etc/caddy/Caddyfile`
  (backup `Caddyfile.bak-20261221182708-pre509`); Origin CA cert `/etc/caddy/certs/core-origen.saberes.com.ar.{crt,key}`
  (root:caddy 640, CF id 28019774911521643648046224386537622976088271646, expires 17/12/2041).
  ACME failed (secondary validation over Cloudflare IPv6).

## Cloudflare (zone ed9fd895df8cc411c125cbbaf9a3993a)

- DNS A `core-origen.saberes.com.ar` → 187.41.98.240, proxied: `5796095b44d262da737ffb809a2f0172`.
- Worker `saberes-core-prueba-509`, route `saberes.com.ar/autogestion/core-prueba*`: `71488ed9fadb46aaabc97b2fea256e9e`.
  Forwards method, headers (cookie), path and query to `https://core-origen.saberes.com.ar`, manual redirects, no-store.
  (Free plan: Origin Rules cannot override host or DNS.)
- Config Rule SSL Full (strict) for host core-origen: `48389d5f99164cc1bf76fa1b9705b624`.
- Rules on `E = (http.host eq "saberes.com.ar" and starts_with(http.request.uri.path, "/autogestion/core-prueba"))`:
  SSL strict `b8e6d53f…`, cache bypass `6d6c207f…`.

## Smoke

- 21/12: Maxi logged in → `ticket Valid` with the IsolateApps variant (hash 1320851634). The plain-key variant is not needed.

## Rollback

1. Delete Worker route `71488ed9fadb46aaabc97b2fea256e9e` (immediate).
2. Optionally delete the Worker, the Config/Cache rules and the DNS record.
3. VPS: `cd /opt/saberes-core && sudo docker compose down`; remove the import line and `509-core.caddy`, `caddy validate`, reload.
