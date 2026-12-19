# Local mode

One process on one port: the broker, stand-ins for Google, Facebook, X, Sign
in with Apple and GitHub, and an Amazon Cognito user pool emulator. For
development and tests only. It calls nothing outside the process except an
optional SMTP server.

## Run

| Command                                                   | What                                          |
| --------------------------------------------------------- | --------------------------------------------- |
| `make local`                                              | Run at <https://localhost:9443>, state in `.local/state` |
| `make dev`                                                | Same, rebuilt on change (needs [air](https://github.com/air-verse/air)) |
| `make demo`                                               | Run the `local` image with Docker Compose     |
| `docker build --target local -t oidc-broker-local .`      | Build the image                               |

```bash
docker run --rm -p 127.0.0.1:9443:9443 -v broker-local:/var/lib/broker-local oidc-broker-local
```

Open <https://localhost:9443> for links to everything. The certificate is
self-signed unless you mount one; the [debug page](https://localhost:9443/debug/login)
signs in through each broker provider and through Cognito.

```
browser ──HTTPS──┐
app, SDK ─HTTP───┤  :9443  (TLS and plain HTTP on the same port)
                 ▼
 /oauth2/*, /login, /logout    Cognito managed login ─┐
 POST /  (X-Amz-Target)        cognito-idp API         │ in-process
 /{pool}/.well-known/*         pool metadata, JWKS     │ HTTP calls
 /providers/*, /auth/*         broker ◀────────────────┤
 /debug/*                      broker debug pages      │
 /idp/{provider}/*             provider stand-ins ◀────┘
 /admin/*                      admin JSON
```

The production `broker` binary and image are unchanged: local mode is its own
binary, `broker-local`, and its own image target, `local`.

## Settings

| Variable                                    | Default                                   | Meaning                                         |
| ------------------------------------------- | ----------------------------------------- | ----------------------------------------------- |
| `LOCAL_PUBLIC_URL`                          | `https://localhost:{port}`                | Origin browsers use; its port may differ from `LOCAL_PORT` |
| `LOCAL_PORT`                                | `9443`                                    | Listen port                                     |
| `LOCAL_LISTEN_HOST`                         | `127.0.0.1`; image `0.0.0.0`              | Listen address                                  |
| `LOCAL_CONFIG_FILE`, or `-config`           | built-in defaults                         | [Config file](#config-file)                     |
| `LOCAL_STATE_DIR`                           | memory; image `/var/lib/broker-local`     | Users, people, keys and certificate             |
| `LOCAL_TLS_CERT_FILE`, `LOCAL_TLS_KEY_FILE` | self-signed for the public host, kept     | Certificate to serve, such as one from mkcert   |
| `LOCAL_SMTP_ADDR`, `LOCAL_SMTP_FROM`        | none, `no-reply@localhost`                | SMTP server for emailed codes, such as Mailpit  |
| `LOCAL_LOG_LEVEL`                           | `info`                                    | `debug`, `info`, `warn` or `error`              |

A trusted certificate:

```bash
mkcert -cert-file .local/cert.pem -key-file .local/key.pem localhost 127.0.0.1
LOCAL_TLS_CERT_FILE=.local/cert.pem LOCAL_TLS_KEY_FILE=.local/key.pem make local
```

## Defaults

| What                | Default                                                                       |
| ------------------- | ----------------------------------------------------------------------------- |
| User pool           | `us-east-1_LocalPool`; people sign in with email, so a native username is its `sub` |
| App client          | `local-web-client`, public, every scope, identity providers `COGNITO`, `Google`, `Facebook`, `SignInWithApple`, `Twitter` |
| Callback URLs       | Any loopback URL (`localhost`, `127.0.0.1`, `[::1]`), for every client        |
| Cognito IdPs        | `Google`, `Facebook`, `SignInWithApple` (stand-ins); `Twitter` (OIDC, the broker's `twitter`) |
| Broker providers    | `twitter`, `github`, `google`, `facebook`, `apple` at `{public URL}/providers/{name}` |
| People              | `alice`, `bob`, `carol` at `example.com`; `carol` has no email at Facebook   |
| Stand-in apps       | One `web` app each; Facebook also `mobile`, both in business `example`        |
| Built-in clients    | Broker `local-cognito` (Cognito's OIDC IdPs) and `local-debug`; Cognito `local-debug-client` on the first pool |

Secrets of the built-in apps and clients are fixed strings ending in
`not-for-production`.

## Config file

One JSON object with up to four sections. A section in the file replaces the
default section; the others keep their defaults. Unknown fields are errors.

```json
{
  "people": [
    {"key": "alice", "name": "Alice Example", "email": "alice@example.com"},
    {"key": "carol", "name": "Carol Example", "email": "carol@example.com", "emails": {"facebook": ""}}
  ],
  "apps": {
    "google":   [{"name": "web", "client_id": "1-local.apps.googleusercontent.com", "client_secret": "local-secret"}],
    "facebook": [{"name": "web", "client_id": "100000000000001", "client_secret": "local-secret", "business": "example"}],
    "apple":    [{"name": "web", "client_id": "com.example.web", "team_id": "TEAM000001", "key_id": "KEY0000001"}],
    "twitter":  [{"name": "web", "client_id": "local-x", "client_secret": "local-secret"}]
  },
  "broker": {
    "providers": [{"name": "twitter"}, {"name": "facebook", "apps": ["web"]}],
    "clients": [{"client_id": "my-app", "client_secret": "at-least-32-characters-of-secret!", "redirect_uris": ["http://localhost:3000/callback"]}]
  },
  "cognito": {
    "pools": [{
      "id": "us-east-1_LocalPool",
      "clients": [{"client_id": "web", "identity_providers": ["COGNITO", "Google", "Twitter"], "logout_urls": ["https://app.localhost/"]}],
      "identity_providers": [
        {"name": "Google", "type": "Google", "app": "web"},
        {"name": "Twitter", "type": "OIDC", "broker_provider": "twitter",
         "attribute_mapping": {"username": "sub", "name": "name", "preferred_username": "preferred_username"}}
      ]
    }]
  }
}
```

| Field                                 | Notes                                                                |
| ------------------------------------- | -------------------------------------------------------------------- |
| `people[].key`                        | IDs at every provider are derived from it, so they are stable everywhere |
| `people[].emails`                     | Per-provider email; `""` means none there                            |
| `people[].id`                         | Fixed ID at Google, X and GitHub                                      |
| `apps.{provider}[]`                   | `google`, `facebook`, `apple`, `twitter`, `github`; first app is the default |
| `broker.providers[].type`             | `twitter`, `github`, `google`, `facebook` or `apple`; defaults to `name` |
| `broker.providers[].apps`             | Stand-in apps to use; defaults to all of the type                    |
| `broker.providers[].prefix_subject`   | `false` makes `sub` the provider's own user ID instead of `name:id`  |
| `cognito.pools[].username_attributes` | `["email"]` (default) or `[]` for plain usernames                    |
| `cognito.pools[].case_sensitive`      | Default `false`                                                      |
| `cognito.pools[].keep_original_until_verified` | Keep the old email until a new one is verified             |
| `clients[].client_secret`             | Makes the client confidential                                        |
| `clients[].scopes`                    | Default every standard scope and `aws.cognito.signin.user.admin`     |
| `clients[].*_validity_*`              | `id_token_validity_minutes`, `access_token_validity_minutes`, `refresh_token_validity_days` |
| `identity_providers[].type`           | `Google`, `Facebook`, `SignInWithApple` (with `app`) or `OIDC` (with `broker_provider`) |
| `identity_providers[].attribute_mapping` | Pool attribute to provider claim; `username` names the ID claim. Defaults per type |
| `identity_providers[].attributes_request_method` | OIDC userinfo request method: `GET` (default) or `POST` |

No field takes a URL: local mode derives every endpoint, so nothing can point
at a real provider.

## Using it

| From                 | Use                                                                    |
| -------------------- | ---------------------------------------------------------------------- |
| Cognito domain       | `https://localhost:9443`                                               |
| Token issuer         | `https://cognito-idp.us-east-1.amazonaws.com/us-east-1_LocalPool` (not served) |
| JWKS                 | `{public URL}/us-east-1_LocalPool/.well-known/jwks.json`, also over plain HTTP |
| cognito-idp API      | Endpoint `http://localhost:9443`, any region and credentials           |
| Broker issuer        | `{public URL}/providers/{name}`                                        |
| Browser apps         | Any origin can use `/oauth2/*`, pool metadata and user APIs. `/admin/`, `Admin*` and `ListUsers` are same-origin only. |

```go
api := cognitoidentityprovider.New(cognitoidentityprovider.Options{
	Region:       "us-east-1",
	BaseEndpoint: aws.String("http://localhost:9443"),
	Credentials:  credentials.NewStaticCredentialsProvider("local", "local", ""),
})
```

cognito-idp actions: `AdminDisableUser`, `AdminEnableUser`, `AdminGetUser`,
`AdminUpdateUserAttributes`, `ConfirmSignUp`, `GetTokensFromRefreshToken`,
`GetUser`, `GetUserAttributeVerificationCode`, `GlobalSignOut`,
`InitiateAuth` (`USER_AUTH` with `EMAIL_OTP`, `REFRESH_TOKEN_AUTH`),
`ListUsers`, `ResendConfirmationCode`, `RespondToAuthChallenge`, `RevokeToken`,
`SignUp`, `VerifyUserAttribute`. Others answer `UnknownOperationException`.
To add one, write a method in `internal/local/cognito/actions.go` and list it
in `apiActions`.

Native sign-up: `SignUp` → code → `ConfirmSignUp` (returns a `Session`) →
`InitiateAuth` `USER_AUTH` with that `Session` → tokens. Later sign-ins:
`InitiateAuth` `USER_AUTH` → `SELECT_CHALLENGE` → `EMAIL_OTP` → code.

## Admin routes

JSON, no authentication. Local mode listens on loopback unless told otherwise.

| Route                                           | Does                                                     |
| ----------------------------------------------- | -------------------------------------------------------- |
| `GET /admin/people`                             | People with their ID at each provider and app           |
| `POST /admin/people`                            | Add or replace a person: `{"key", "name", "email", ...}` |
| `GET /admin/cognito/pools/{pool}/users`         | Pool users with attributes and status                    |
| `GET /admin/cognito/pools/{pool}/codes?user=`   | Unused emailed codes, newest first; `user` is a username or email |
| `POST /admin/cognito/pools/{pool}/sessions`     | Tokens for `{"email", "client_id", "scope", "issued_at"}`; creates a confirmed user |
| `GET`, `PUT /admin/faults`                      | `{"cognito": ["ListUsers"], "providers": {"google": ["token"]}}` |
| `POST /admin/reset`                             | Empty the pools and added people, rotate keys; keeps the certificate |

`issued_at` is an RFC 3339 time, such as `2026-01-31T00:00:00Z`; it backdates
the tokens, to test expiry.

Provider faults: `token`, `userinfo`, and `rate_limit` (Facebook Graph
lookups). Cognito faults make the listed actions answer
`TooManyRequestsException`.

## Stand-ins

| Provider        | Paths under `/idp`                                                 | Notes                                     |
| --------------- | ------------------------------------------------------------------ | ----------------------------------------- |
| Google          | `/google/o/oauth2/v2/auth`, `/google/token`, `/google/v1/userinfo` | ID token signed RS256                     |
| Facebook        | `/facebook[/vNN.N]/dialog/oauth`, `/oauth/access_token`, `/me`, `/{id}` | Per-app IDs, shared `token_for_business`, checks `appsecret_proof` when sent |
| X               | `/twitter/i/oauth2/authorize`, `/twitter/2/oauth2/token`, `/twitter/2/users/me` | PKCE required, no email |
| Sign in with Apple | `/apple/auth/authorize`, `/apple/auth/token`, `/apple/auth/keys` | `form_post`, ES256 client secret checked, name on first sign-in only, private relay |
| GitHub          | `/github/login/oauth/authorize`, `/github/login/oauth/access_token`, `/github/user` |                                |

The sign-in page lists the people, offers "someone new", a box to withhold the
email (Facebook, Apple) and Cancel, which returns the provider's own error.

## Differences from the real services

Cognito:

- One origin serves every pool; real pools each have a domain.
- The issuer has the real form but is not served; fetch keys from the local
  JWKS URL.
- Every client accepts any loopback callback or logout URL.
- Managed login only lists identity providers: no password or native sign-in
  page, no account linking, no session cookie (every sign-in shows the
  stand-in's page), and `/logout` only redirects.
- Only `response_type=code`; no implicit flow, `idp_identifier`,
  `client_credentials`, custom scopes or resource servers.
- Request signatures and IAM are not checked; passwords are accepted and
  ignored; no SMS, MFA, SRP, `USER_PASSWORD_AUTH`, custom auth or Lambda
  triggers.
- Groups: only the group Cognito makes for each identity provider.
- Refresh tokens are never rotated.
- No quotas: throttling happens only through the fault switch.
- Error messages are close to Cognito's but not verbatim.
- Not verified against Cognito, assumed: `invalid_client` at the token
  endpoint answers 400; `ResendConfirmationCode` for a confirmed user answers
  `InvalidParameterException`; the API answers `NotAuthorizedException`
  "User is disabled." for a disabled user; a provider's `access_denied`
  reaches the client as `access_denied`.
- Attribute mappings default per provider type when none is configured.

Stand-ins:

- A person picker replaces each provider's sign-in and consent screens.
- IDs are derived from the person's key: stable, but not real IDs.
- Only the endpoints and fields the broker and Cognito use; no refresh at
  Google, Facebook, X or GitHub.
- Apple private relay addresses do not deliver mail; Apple's "first sign-in"
  is remembered per app and person in the state directory.
