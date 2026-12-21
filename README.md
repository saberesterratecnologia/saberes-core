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

### Deploy and rollback (needs Maxi's OK)

1. VPS: `/opt/saberes-core` with this repo, key file in `/etc/saberes-core/legacy-auth`, `docker compose up -d --build`
   (listens on `127.0.0.1:8509` only).
2. Caddy: a site for the origin host (for example `core-origen.saberes.com.ar`) with `reverse_proxy 127.0.0.1:8509`.
3. Cloudflare (zone saberes.com.ar): proxied DNS record for the origin host, an Origin Rule for
   `http.host eq "saberes.com.ar" and starts_with(http.request.uri.path, "/autogestion/core-prueba")` that overrides
   the DNS record and the Host header to the origin host, and a Cache Rule that bypasses cache on that path.
4. Rollback: disable the Origin Rule (immediate; everything goes back to the CRM), then `docker compose down`, remove the
   Caddy site and the DNS record.
