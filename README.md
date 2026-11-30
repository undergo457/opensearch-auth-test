# OpenSearch Auth Test Environment

A Docker Compose environment for testing JWT auth in OpenSearch. It covers:

- **Keycloak** as the identity provider, with 2000 flat groups `A1000`–`A2999`.
- A **token exchange service** (Go + Echo) that follows RFC 8693. It adds `session_id`, downscopes groups and serves a proxied JWKS.
- **OpenSearch** 3.10. It trusts JWTs from both Keycloak and the token exchange service and applies **Document Level Security** (DLS) by group.
- **OpenSearch Dashboards**, with OIDC login through Keycloak.
- An **OpenSearch gateway** that puts the JWT's session id into OpenSearch audit log lines.

See [REQUIREMENTS.md](REQUIREMENTS.md) for the original brief.

```
            password / auth-code                    RFC 8693 exchange
 client ───────────────────────────► Keycloak    client ───────────────► token-exchange :8081
   │                                 :8080         ▲  (subject_token, groups,      │
   │◄──── Keycloak JWT ──────────────────┘          │   session_id)                │
   │                                                └──── TES JWT ─────────────────┘
   │                                                                               │ fetches Keycloak
   │  Bearer <Keycloak JWT | TES JWT>                                              │ JWKS, re-publishes
   ▼                                                                               ▼ merged JWKS
 opensearch-gateway :9201 ──(adds X-Session-Id)──► OpenSearch :9200 ──openid_connect_url──► TES /.well-known/...
                                                       ▲               (jwks_uri = merged JWKS)
 OpenSearch Dashboards :5601 ── id_token ──► gateway ──┘
        └── OIDC login ──► Keycloak
```

## Quick start

```bash
cp .env.example .env              # then set the two test passwords in .env
docker compose up -d --build      # first start takes ~1-2 min
docker compose ps                 # all healthy, seed "Exited (0)"
./scripts/demo.sh alice           # end-to-end walkthrough (needs curl + jq)
```

| URL | What | Credentials |
|---|---|---|
| http://localhost:5601 | OpenSearch Dashboards | Choose **Log in with single sign-on** and sign in as a Keycloak user (see below), or use the internal user `admin` |
| http://localhost:8080 | Keycloak (admin console at `/admin`) | `admin` / `admin` |
| http://localhost:8081 | Token exchange service | Clients: `test-client:test-client-secret`, `opensearch-dashboards:dashboards-secret` |
| http://localhost:9201 | OpenSearch through the gateway. Use this for JWT clients. | Bearer JWT |
| https://localhost:9200 | OpenSearch directly (demo TLS certs, use `-k`) | `admin` / value of `OPENSEARCH_ADMIN_PASSWORD` in `.env` |

Tear down with `docker compose down -v`. The `-v` flag also drops the OpenSearch data and the token exchange signing key.

### Test users

Every user's password is `password`.

| User | Groups | Docs visible in `documents` |
|---|---|---|
| alice | A1000–A1199 (200) | 24 |
| bob | A1100–A1299 (200) | 23 |
| carol | A1000–A1999 (1000). Large-token stress test (~11.7 KB JWT). | 106 |
| dave | A1000 | 3 |
| erin | none | none (403, no role mapping) |

To change groups or users, edit `keycloak/generate-realm.py` and run it. Then recreate Keycloak, because the realm is only imported when it doesn't exist yet:

```bash
python3 keycloak/generate-realm.py && docker compose up -d --force-recreate keycloak
```

### Sample data

`seed/seed.sh` runs once as the `seed` service. It creates the `documents` index (`groups` is a `keyword` field) with 208 documents:

- 8 hand-picked documents: `a1000`, `a1050`, `a1150`, `a1250`, `a1500`, `a2500`, `a1000-1250` (groups A1000 *or* A1250) and `nogroup` (visible to nobody).
- 200 generated documents, `gen-A1000`, `gen-A1010` … `gen-A2990`, one for every 10th group.

## Token Exchange Service

The source is in [`token-exchange/`](token-exchange). It's written in Go with Echo v4 and golang-jwt v5. Unit tests run during the Docker build (`go test ./...`).

### Endpoints

| Method / path | Purpose |
|---|---|
| `POST /oauth2/token` (alias `/token`) | RFC 8693 token exchange |
| `GET /.well-known/jwks.json` (alias `/jwks`) | **Proxied JWKS**: Keycloak's keys plus this service's signing key |
| `GET /.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | RFC 8414 metadata. OpenSearch reads `jwks_uri` from here. |
| `GET /healthz` | Liveness |

### Token request

`POST /oauth2/token`, sent as `application/x-www-form-urlencoded`. The client authenticates with `client_secret_basic` (HTTP Basic) or `client_secret_post`.

| Parameter | RFC 8693 | Notes |
|---|---|---|
| `grant_type` | required | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | required | A JWT from Keycloak (`TES_KEYCLOAK_ISSUER`) or from this service, so you can re-exchange to narrow further |
| `subject_token_type` | required | `…:token-type:access_token`, `…:jwt` or `…:id_token` |
| `requested_token_type` | optional | `…:access_token` (default) or `…:jwt` |
| `audience` | optional, repeatable | Becomes `aud`. Defaults to `TES_DEFAULT_AUDIENCE`. Can be restricted with `TES_ALLOWED_AUDIENCES`. |
| `resource` | optional, repeatable | Must be an absolute URI. Added to `aud`. |
| `scope` | optional | Must be a subset of the subject token's scope, or the request fails with `invalid_scope` |
| `actor_token` / `actor_token_type` | optional | Delegation. Produces an `act` claim (`{sub, iss, act…}`). |
| **`session_id`** | extension | Copied into the `session_id` claim. If omitted, the subject token's `session_id` carries forward. |
| **`groups`** | extension | Downscoping. A comma- or space-separated list, and the parameter can repeat. It is an **upper bound**: the new token gets `subject groups ∩ requested groups`. Groups the subject doesn't hold are silently dropped. Omit the parameter to keep all groups. |
| **`metadata`** | extension | A JSON object (max 4 KB) whose keys become extra top-level claims. Reserved claim names are rejected. |

Example:

```bash
curl -s localhost:8081/oauth2/token -u test-client:test-client-secret \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$KEYCLOAK_ACCESS_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=opensearch \
  -d groups=A1000,A1150 \
  -d session_id=my-session-123
```

```json
{"access_token":"eyJ…","issued_token_type":"urn:ietf:params:oauth:token-type:access_token",
 "token_type":"Bearer","expires_in":898,"scope":"openid profile email"}
```

The issued JWT is RS256, with `kid` set to the RFC 7638 thumbprint. Its claims are:

- `iss` (`TES_ISSUER`), `sub`, `aud`, `iat`, `nbf`, `exp`, `jti`
- `preferred_username`, `email`, `name`, `given_name` and `family_name`, copied from the subject token
- `groups`, `scope`, `session_id`, `client_id`
- `subject_issuer` (the issuer of the subject token), `act`, and any `metadata` keys

`exp` is the earlier of now + `TES_TOKEN_TTL` and the subject token's own `exp`.

Errors follow RFC 6749 §5.2 (`{"error":…,"error_description":…}`):

| Error | Status | When |
|---|---|---|
| `invalid_request` | 400 | Missing or invalid parameter |
| `unsupported_grant_type` | 400 | `grant_type` isn't token exchange |
| `invalid_grant` | 400 | Bad, expired or untrusted subject or actor token |
| `invalid_scope` | 400 | Requested scope goes beyond the subject token's |
| `invalid_target` | 400 | Audience or resource not allowed |
| `invalid_client` | 401 | Client authentication failed. The response includes `WWW-Authenticate`. |

Responses carry `Cache-Control: no-store`.

### Proxied JWKS

`/.well-known/jwks.json` returns Keycloak's JWKS (fetched from `TES_KEYCLOAK_JWKS_URL` and cached for `TES_JWKS_CACHE_TTL`) with this service's public key appended. Keycloak's keys pass through unchanged, including its `enc` key. If Keycloak is unreachable, the last good copy is served. The discovery document's `jwks_uri` points here. That lets OpenSearch use a **single** `openid` auth domain to trust both issuers.

The signing key is generated on first start and saved to `/data/signing-key.pem` in the `tes-data` volume, so tokens survive restarts. To use your own key, mount a PEM RSA key (PKCS#1 or PKCS#8) at `TES_SIGNING_KEY_FILE`.

### Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `TES_LISTEN` | `:8080` | Listen address |
| `TES_ISSUER` | `http://token-exchange:8080` | `iss` of minted tokens. Also the base for `token_endpoint` and `jwks_uri`, so OpenSearch must be able to reach it. |
| `TES_KEYCLOAK_ISSUER` | `http://localhost:8080/realms/opensearch` | Trusted upstream issuer, matched exactly against `iss` |
| `TES_KEYCLOAK_JWKS_URL` | `http://keycloak:8080/realms/opensearch/protocol/openid-connect/certs` | Upstream JWKS |
| `TES_JWKS_CACHE_TTL` | `5m` | Upstream JWKS cache. An unknown `kid` forces a refresh, at most once every 10s. |
| `TES_SIGNING_KEY_FILE` | `/data/signing-key.pem` | Own RSA key, created if missing |
| `TES_TOKEN_TTL` | `15m` | Maximum lifetime of issued tokens |
| `TES_DEFAULT_AUDIENCE` | `opensearch` | `aud` when the request has no `audience` or `resource` |
| `TES_ALLOWED_AUDIENCES` | *(any)* | Comma-separated allow-list |
| `TES_SUBJECT_AUDIENCES` | *(any)* | If set, the subject token must contain one of these audiences |
| `TES_CLIENTS` | | `id:secret,id:secret` |
| `TES_REQUIRE_CLIENT_AUTH` | `true` | If `false`, anonymous and public clients are allowed |

Logs are JSON, one line per request, including `client_id`, `sub`, `session_id`, `groups_issued` and `oauth_error`.

## OpenSearch configuration

The security config is in [`opensearch/security/`](opensearch/security). Its files are mounted into the image and loaded when the security index is first initialised. The remaining security files come from the image's demo config.

- **`config.yml`** has two auth domains:
  1. An `openid` domain whose `openid_connect_url` is the token exchange service's discovery document, so it validates against the merged JWKS. It sets `subject_key: preferred_username` and `roles_key: groups`, so every JWT group becomes a **backend role**.
  2. A `basic` domain backed by the internal user database (`admin`, `kibanaserver`).
- **`roles.yml`** defines `group_dls_reader`, which grants read access on `documents*` with this DLS query:

  ```json
  {"terms": {"groups": [${user.roles}]}}
  ```

  `${user.roles}` expands to the user's backend roles (the JWT groups) as a quoted list, so a document is visible when any of its `groups` matches any of the token's groups. A downscoped token therefore sees fewer documents.
- **`roles_mapping.yml`** maps backend roles `A*` to `group_dls_reader` and `kibana_user`. A user with no `A*` group gets no data access.
- **`audit.yml`** enables REST audit logging to log4j, with `GRANTED_PRIVILEGES` disabled to reduce noise. Docker Compose sets `plugins.security.audit.type=log4j`, so audit lines appear in `docker compose logs opensearch`.
- `http.max_header_size: 64kb` lets the 1000-group token (~12 KB `Authorization` header) through.

**Changing security config.** These files only seed the security index on first boot. After editing them, either run `docker compose down -v && docker compose up -d`, or push the change live with `securityadmin.sh`:

```bash
docker compose exec opensearch bash -c 'plugins/opensearch-security/tools/securityadmin.sh \
  -cd config/opensearch-security -icl -nhnv -cacert config/root-ca.pem \
  -cert config/kirk.pem -key config/kirk-key.pem'
```

## Session id in OpenSearch logs

The requirement was: *"If possible with OpenSearch, return the session id in the log line if it is in the JWT."*

**OpenSearch can't do this alone.** The security plugin turns every JWT claim into a user attribute: `GET /_plugins/_security/authinfo` lists `attr.jwt.session_id`. However, the audit log format in 3.10 has no field for user attributes or JWT claims. I checked the field list in the plugin's `AuditMessage` class. The audit log *does* record REST request headers (`audit_rest_request_headers`), and only `Authorization` is redacted.

**What this environment does.** `opensearch-gateway` is the same Go binary started as `token-exchange gateway`. It is a reverse proxy in front of OpenSearch. On each request it:

1. Removes any `X-Session-Id` header the client sent.
2. Decodes the Bearer JWT payload without verifying it. OpenSearch still authenticates the token, so a forged token gets a 401.
3. Sets `X-Session-Id` from the `session_id` claim, or from Keycloak's `sid` claim when `session_id` is absent.

As a result, OpenSearch's **own** audit line includes the session id:

```
[INFO ][audit] [opensearch] {"audit_category":"AUTHENTICATED","audit_request_effective_user":"alice",
  "audit_rest_request_path":"/documents/_search","audit_request_auth_method":"jwt-key-by-oidc",
  "audit_rest_request_headers":{"X-Session-Id":["demo-1796025169-25310"], …}, …}
```

```bash
docker compose logs opensearch | grep '"X-Session-Id"'
```

Dashboards is configured to reach OpenSearch through the gateway. Its requests are made with the user's Keycloak `id_token`, so they are logged with Keycloak's session id (`sid`). The gateway also writes its own JSON access log with `session_id`.

**Caveat:** a client that connects directly to `:9200` skips the gateway. Its audit lines then have no `X-Session-Id`, unless the client sets the header itself, and a client-set header is not trustworthy. In a real deployment, only expose OpenSearch through the gateway, or through an equivalent proxy rule (nginx/Envoy/Lua).

## Notes and gotchas

- **Keycloak hostname.** `KC_HOSTNAME=http://localhost:8080` together with `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true` means tokens always have `iss=http://localhost:8080/realms/opensearch`. Browsers use localhost, while containers reach token and JWKS endpoints at `keycloak:8080`. If you change the browser-facing URL, update `TES_KEYCLOAK_ISSUER` to match.
- **OpenSearch doesn't check the issuer.** The `openid` domain accepts any token signed by a key in the merged JWKS, from either issuer. Add `required_issuer` or `required_audience` to `config.yml` if you want OpenSearch to accept only exchanged tokens.
- **Big tokens.** Keycloak (`QUARKUS_HTTP_LIMITS_MAX_HEADER_SIZE=64K`), OpenSearch (`http.max_header_size=64kb`) and Dashboards (`NODE_OPTIONS=--max-http-header-size=65536`) all have raised header limits. A Dashboards login as carol (1000 groups) has been tested and works.
- **TLS.** OpenSearch uses the security plugin's demo certificates. Everything else runs over plain HTTP. This setup is for testing only.
- **Images** are pulled through the `harbor.example.com` proxy and Go modules through `cache.example.com`. To pull from upstream directly, set `REGISTRY_DOCKERIO=docker.io`, `REGISTRY_QUAY=quay.io` and `GOPROXY=https://proxy.golang.org,direct` in `.env`.

## Layout

```
docker-compose.yml               all services
.env.example                     versions, registries, test passwords (copy to .env)
keycloak/generate-realm.py       realm generator (groups, users, clients)
keycloak/realm-opensearch.json   generated realm, imported at startup
token-exchange/                  Go service (token exchange + gateway mode), Dockerfile, tests
opensearch/security/             config.yml, roles.yml, roles_mapping.yml, audit.yml
opensearch-dashboards/           opensearch_dashboards.yml (OIDC + basic auth)
seed/seed.sh                     creates and loads the documents index
scripts/demo.sh                  end-to-end walkthrough
```
