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

## Image

`ghcr.io/kolapsis/meet-sso` is published for `linux/amd64` and `linux/arm64`.
It holds only the binary and the root certificates, and runs as a non-root
user. Each release image is built by the `release` workflow of this
repository, signed with Sigstore, and carries its build provenance and SBOM:

```sh
cosign verify ghcr.io/kolapsis/meet-sso:0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/kOlapsis/meet-sso/.github/workflows/release.yml@refs/tags/v0.1.0
gh attestation verify oci://ghcr.io/kolapsis/meet-sso:0.1.0 --owner kOlapsis
```

## License

meet-sso is released under the [Apache License 2.0](LICENSE).
