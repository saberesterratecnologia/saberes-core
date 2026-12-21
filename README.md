# saberes-core

New C# (.NET 10) core of Saberes/Terra: Pagos.Core and the new screens and services that run on Linux next to the legacy CRM (see CRM #477).

## Saberes.Autogestion — shared CRM login proof (#509)

`GET /autogestion/core-prueba` reads the CRM's Forms authentication cookie (`.ASPXAUTH`) and answers
`Hola, <usuario>` (the ticket name). Without a valid, unexpired ticket it redirects to the CRM login
(`/modulos/publico/index.aspx?from=<PublicUrl>/autogestion/core-prueba`). It never issues or clears cookies, and every
response is `Cache-Control: no-store, private`. Logs record only the outcome (`Missing`, `Invalid`, `Expired`, `Valid`).

It only reads the ticket. The CRM additionally requires its SQL session, so a page here may greet a user whose CRM
session already expired.

### Configuration (environment)

| Key | Meaning |
| --- | --- |
| `LegacyAuth__ValidationKey` | CRM `machineKey validationKey` hex, without `,IsolateApps`. Secret. |
| `LegacyAuth__DecryptionKey` | CRM `machineKey decryptionKey` hex, without `,IsolateApps`. Secret. |
| `LegacyAuth__IsolateAppsPathHash` | Optional. Applies the legacy IsolateApps derivation with this app path hash (`1320851634` for `/` on the CRM server). |
| `PublicUrl` | Public origin used in the login `from` parameter. Default `https://saberes.com.ar`. |

The app refuses to start without both keys. Keys live only on the server (`/etc/saberes-core/legacy-auth`, mode 600, see
`deploy/legacy-auth.example`), never in the repo, chat, logs or memory.

### Build and test

```sh
docker run --rm -v "$PWD:/w" -w /w mcr.microsoft.com/dotnet/sdk:10.0 dotnet test
docker compose build   # the image build also runs the tests
```

### Deploy and rollback

Deployed 21/12/2026 with Maxi's OK; details and Cloudflare ids in `odd/deploy/509-core-prueba.md`.
The Free plan has no Origin Rule host/DNS override, so a Cloudflare Worker forwards the path to the origin host.

1. VPS (LibreChat, user ops): `/opt/saberes-core` (a `git archive` of main), key file `/etc/saberes-core/legacy-auth`
   (root 600, so run `sudo docker compose up -d --build`); listens on `127.0.0.1:8509` only.
2. Caddy: `/etc/caddy/509-core.caddy` (imported from the Caddyfile), site `core-origen.saberes.com.ar` with a
   Cloudflare Origin CA cert in `/etc/caddy/certs/` and `reverse_proxy 127.0.0.1:8509`. ACME does not work behind
   Cloudflare here.
3. Cloudflare (zone saberes.com.ar): proxied A record `core-origen`; Worker route `saberes.com.ar/autogestion/core-prueba*`
   forwarding method, headers, path and query to `https://core-origen.saberes.com.ar` with manual redirects; SSL
   Full (strict) for the origin host and the path; cache bypass on the path.
4. Rollback: delete the Worker route (immediate; the path goes back to the CRM), then the Worker and rules,
   `sudo docker compose down`, remove the Caddy import and reload, delete the DNS record.
