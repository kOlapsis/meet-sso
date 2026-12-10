# meet-sso

Signs Jitsi Meet hosts in with an OpenID Connect provider and hands them a
Jitsi token. Guests join with the bare meeting link; the host clicks
"I am the host", signs in with the provider and comes back to the room as a
moderator.

Jitsi reads the token from the URL fragment (`#jwt="<token>"`), so it never
reaches a proxy or its access log. The token is limited to the room and lasts
12 hours by default. The host comes back to the room under the name Jitsi uses
on the server (lower case, encoded), and goes through the pre-join screen.

A login in progress is sealed in a cookie with a key drawn at start: nothing is
kept on the server, and a restart only asks the hosts signing in at that moment
to start again.

## Jitsi side

```
ENABLE_AUTH=1
AUTH_TYPE=jwt
ENABLE_GUESTS=1
JWT_APP_ID=<same as below>
JWT_APP_SECRET=<same as below>
JWT_ACCEPTED_AUDIENCES=jitsi
TOKEN_AUTH_URL=<PUBLIC_URL>/authenticate?state={state}
```

## Settings

| Variable | |
|---|---|
| `OIDC_ISSUER` | issuer URL, https |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | confidential client, redirect URI `<PUBLIC_URL>/callback` |
| `PUBLIC_URL` | URL this service is reached at, https; its path prefixes `/authenticate` and `/callback` |
| `JITSI_URL` | URL of Jitsi Meet, https |
| `JWT_APP_ID`, `JWT_APP_SECRET` | Jitsi token issuer and HS256 secret |
| `JWT_AUDIENCE` | default `jitsi` |
| `JWT_SUBJECT` | XMPP domain, default `meet.jitsi` |
| `JWT_TTL` | default `12h`, at most `24h` |
| `LISTEN` | default `:8080` |

The provider must offer the authorization code flow with PKCE (S256) and
`client_secret_basic`. To trust a private authority, mount its PEM file and set
`SSL_CERT_FILE`.

`/healthz` answers 200; `meet-sso healthcheck` checks it from inside the
container.

## Bulwark

meet-sso also serves a [Bulwark](https://bulwarkmail.org) plugin, and the API
it calls. The plugin adds a Jitsi meeting to a calendar event ("Add Jitsi
meeting", then "Join as host") and to the message being written. Bulwark only
lets a plugin post to its own host, so the proxy must send `/api/jitsi` and
everything below it, on the webmail's host, to meet-sso.

| Request | Answer |
|---|---|
| `GET /api/jitsi/bulwark/manifest.json`, `GET /api/jitsi/bulwark/index.js` | the plugin, to write into Bulwark's plugin registry |
| `POST /api/jitsi {"eventTitle": "…"}` | `{"url": "<JITSI_URL>/<title>-<8 hex>-<16 hex>"}`, a new room that cannot be guessed |
| `POST /api/jitsi {"action": "join", "url": "<meeting link>"}` | `{"url": "<PUBLIC_URL>/authenticate?state=…"}`, the host's own sign-in to that room |

Both POST calls need the `Authorization: Bearer` header Bulwark adds: an
access token of `OIDC_ISSUER`, checked at its user info endpoint on each call,
so a withdrawn access stops at once. The meeting link holds no token, since it
goes to every attendee. The host joins through the same sign-in as from Jitsi,
so the provider applies its own rules for Jitsi.

## Image

`ghcr.io/kolapsis/meet-sso` is published for `linux/amd64` and `linux/arm64`.
It holds only the binary and the root certificates, and runs as a non-root
user. Each release image is built by the `release` workflow of this
repository, signed with Sigstore, and carries its build provenance and SBOM:

```sh
cosign verify ghcr.io/kolapsis/meet-sso:0.2.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/kOlapsis/meet-sso/.github/workflows/release.yml@refs/tags/v0.2.1
gh attestation verify oci://ghcr.io/kolapsis/meet-sso:0.2.1 --owner kOlapsis
```

## License

meet-sso is released under the [Apache License 2.0](LICENSE).
