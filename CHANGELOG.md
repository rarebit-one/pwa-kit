# Changelog

## 0.4.0

- **creds** (new export `@rarebit-one/pwa-kit/creds`): rotate DigitalOcean OAuth grants into
  GitHub Actions secrets.
  - `createDoOAuth`: authorization-code flow for a confidential client, HMAC-signed state bound
    to the actor and team, PKCE S256, refresh and revoke.
  - `createCreds`: one AES-256-GCM-encrypted record per team on a compare-and-set backend
    (`memoryBackend` included), a policy hook `can(actor, action, team)` on every entry point,
    `grantedBy`, a capped audit trail, alert recipients per team, and a leased rotation that
    persists each new refresh token before pushing anywhere.
  - `createGithubSecretWriter` / `githubPushers`: GitHub App JWT, narrowed installation tokens,
    repository and organization secrets (preserving an org secret's visibility and selected
    repositories).
  - `sealedBox` / `openSealedBox`: libsodium sealed boxes on `tweetnacl` + `blakejs`.
  - Deadline-aware: `deadline` on rotate/rotateAll/connectCallback, a minimum window before any
    refresh, timeouts on every network call, backoff on saves, deferred pushes. Only a verified
    token is pushed; only `400 invalid_grant` ends a chain; grants are revoked in full.
- **Dependencies:** the kit's first runtime dependencies, `tweetnacl@1.0.3` and `blakejs@1.2.1`
  (exact pins; neither has install scripts or dependencies), used only by `creds`.

## 0.3.0 and earlier

See the git history.
