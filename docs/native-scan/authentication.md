# Authenticated Scanning

Vigolium supports multi-session authenticated scanning via two repeatable flags, `--auth-file` and `--auth`. This enables scanning behind login walls and detecting authorization bypass vulnerabilities (IDOR/BOLA).

Auth files can be written in **YAML or JSON** — the format is auto-detected by file extension (`.json`) or by content sniffing (leading `{` or `[`).

## Quick Start

```bash
# Inline session (simplest)
vigolium scan https://app.com --auth "admin:Cookie:session_id=abc123"

# Single-session file (YAML or JSON)
vigolium scan https://app.com --auth-file ./admin-session.yaml
vigolium scan https://app.com --auth-file ./admin-session.json

# Bare name resolved against scanning_strategy.session.session_dir
vigolium scan https://app.com --auth-file admin-session

# Bundle file with multiple sessions
vigolium scan https://app.com --auth-file ./auth-config.yaml
vigolium scan https://app.com --auth-file ./auth-config.json

# Mix and match — both flags are repeatable
vigolium scan https://app.com --auth-file admin --auth "compare:Cookie:sid=xyz"
```

## The Auth Flags

| Flag | Accepts | Repeatable |
|------|---------|------------|
| `--auth-file <path>` | YAML/JSON file (single session **or** `sessions:` bundle), or a bare name resolved against `scanning_strategy.session.session_dir` | yes |
| `--auth <name:Header:value>` | Inline session — name and header injected as static headers | yes |

If no session is explicitly marked as `primary`, the first session loaded is used as the primary.

## Session Roles

Each session has a **role** that determines how it is used during the scan:

- **`primary`** — The main session. Used for discovery, spidering, and as the default requester during the dynamic-assessment phase. There should be exactly one primary session.
- **`compare`** — Comparison sessions for IDOR/BOLA testing. During the dynamic-assessment phase, every request made by the primary session is replayed with each compare session's credentials. If a compare session can access resources it shouldn't, the `authz-compare` module flags it.

## Inline Sessions

The `--auth` flag accepts inline sessions in `name:Header:value` format:

```bash
# Single session with a cookie
vigolium scan https://app.com --auth "admin:Cookie:session_id=abc123"

# Bearer token
vigolium scan https://app.com --auth "user1:Authorization:Bearer eyJhbGciOi..."

# Multiple sessions for IDOR testing
vigolium scan https://app.com \
  --auth "admin:Cookie:session=admin_token" \
  --auth "regular:Cookie:session=user_token"
```

Values containing colons in the `value` part are handled correctly — only the first two colons are used as delimiters.

## Session Files

For sessions with multiple headers or login flows, use files. Both YAML and JSON formats are supported. A file may contain a single session at the top level **or** a `sessions:` list — the loader auto-detects the shape.

### Static Headers

**YAML:**

```yaml
name: admin
role: primary
headers:
  Cookie: "session_id=abc123"
  Authorization: "Bearer mytoken"
```

**JSON:**

```json
{
  "name": "admin",
  "role": "primary",
  "headers": {
    "Cookie": "session_id=abc123",
    "Authorization": "Bearer mytoken"
  }
}
```

Use with:

```bash
vigolium scan https://app.com --auth-file ./admin-session.yaml
vigolium scan https://app.com --auth-file ./admin-session.json
```

Session files are resolved from the configured `session_dir` (default `~/.vigolium/sessions/`) if the path is not absolute. See [Session Strategy Configuration](#session-strategy-configuration) below.

### Login Flows

Session files can define automated login flows. The scanner executes the login request at scan start and extracts credentials from the response.

**YAML:**

```yaml
name: admin
role: primary
login:
  url: "https://app.com/api/auth/login"
  method: POST
  content_type: "application/json"
  body: '{"username":"${ADMIN_USER}","password":"${ADMIN_PASS}"}'
  extract:
    - source: json
      path: "$.token"
      apply_as: "Authorization: Bearer {value}"
```

**JSON:**

```json
{
  "name": "admin",
  "role": "primary",
  "login": {
    "url": "https://app.com/api/auth/login",
    "method": "POST",
    "content_type": "application/json",
    "body": "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}",
    "extract": [
      {
        "source": "json",
        "path": "$.token",
        "apply_as": "Authorization: Bearer {value}"
      }
    ]
  }
}
```

### Extraction Sources

| Source | Description | Example |
|--------|-------------|---------|
| `json` | Extract a value from the JSON response body using dot-notation. | `path: "$.token"` |
| `cookie` | Extract cookies from `Set-Cookie` response headers. Omit `name` to extract all cookies. | `name: "session_id"` |
| `header` | Extract a value from a response header. | `name: "X-Auth-Token"` |

The `apply_as` field defines how the extracted value is applied as a request header. Use `{value}` as a placeholder.

## Bundle Files

A bundle file defines multiple sessions in one place under a top-level `sessions:` key. Pass it via `--auth-file`.

### YAML Format

```yaml
sessions:
  # Primary session: JSON API login
  - name: admin
    role: primary
    login:
      url: "https://app.com/api/auth/login"
      method: POST
      content_type: "application/json"
      body: '{"username":"${ADMIN_USER}","password":"${ADMIN_PASS}"}'
      extract:
        - source: json
          path: "$.token"
          apply_as: "Authorization: Bearer {value}"

  # Compare session: form-based login
  - name: regular_user
    role: compare
    login:
      url: "https://app.com/login"
      method: POST
      content_type: "application/x-www-form-urlencoded"
      body: "username=${USER_NAME}&password=${USER_PASS}"
      extract:
        - source: cookie

  # Compare session: static API key (no login needed)
  - name: api_key_user
    role: compare
    headers:
      X-API-Key: "${API_KEY}"
```

### JSON Format

```json
{
  "sessions": [
    {
      "name": "admin",
      "role": "primary",
      "login": {
        "url": "https://app.com/api/auth/login",
        "method": "POST",
        "content_type": "application/json",
        "body": "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}",
        "extract": [
          {
            "source": "json",
            "path": "$.token",
            "apply_as": "Authorization: Bearer {value}"
          }
        ]
      }
    },
    {
      "name": "regular_user",
      "role": "compare",
      "login": {
        "url": "https://app.com/login",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "username=${USER_NAME}&password=${USER_PASS}",
        "extract": [
          {
            "source": "cookie"
          }
        ]
      }
    },
    {
      "name": "api_key_user",
      "role": "compare",
      "headers": {
        "X-API-Key": "${API_KEY}"
      }
    }
  ]
}
```

Use with:

```bash
vigolium scan https://app.com --auth-file ./auth-config.yaml
vigolium scan https://app.com --auth-file ./auth-config.json
```

### When to Use JSON

JSON is a good choice when:

- **AI agents generate session configs** — most LLMs produce cleaner JSON than YAML, and agent modes (swarm, autopilot) already output session config as JSON natively.
- **Programmatic generation** — scripts, CI pipelines, or tools that build session configs are often simpler in JSON.
- **Embedding in other JSON payloads** — e.g., the REST API `POST /api/agent/run/autopilot` body includes session config as a nested JSON object.

YAML remains convenient for hand-written configs where comments and multi-line strings help readability.

### Format Detection

The format is detected automatically:

1. **File extension** — `.json` files are parsed as JSON; `.yaml` / `.yml` as YAML.
2. **Content sniffing** — if the extension is ambiguous (or missing), content starting with `{` or `[` (after whitespace trimming) is parsed as JSON.
3. **Fallback** — everything else is parsed as YAML.

This means extensionless files work too — pipe JSON directly and it will be detected:

```bash
# Generate config from a script, write to a temp file, scan
./gen-auth-config.sh > /tmp/auth-config
vigolium scan https://app.com --auth-file /tmp/auth-config
```

## Session Config Schema Reference

Both YAML and JSON use the same field names. Here is the full schema:

```
SessionConfig
├── sessions[]              # Array of session definitions
│   ├── name                # (string, required) Unique session name
│   ├── role                # (string) "primary" or "compare"
│   ├── headers             # (map) Static headers, e.g. {"Cookie": "sid=abc"}
│   ├── login               # (object) Automated login flow
│   │   ├── url             # (string, required) Login endpoint URL
│   │   ├── method          # (string, required) HTTP method (POST, GET, etc.)
│   │   ├── content_type    # (string) Request Content-Type
│   │   ├── body            # (string) Request body
│   │   └── extract[]       # (array, required) Credential extraction rules
│   │       ├── source      # (string) "json", "cookie", or "header"
│   │       ├── name        # (string) Cookie/header name to extract
│   │       ├── path        # (string) JSONPath for json source
│   │       └── apply_as    # (string) Header template, e.g. "Authorization: Bearer {value}"
│   └── login_request       # (string) Raw HTTP request for login (alternative to login)
```

Only one of `headers`, `login`, or `login_request` can be set per session.

## Environment Variables

Session files (both YAML and JSON) support `${VAR}` syntax for secrets. This keeps credentials out of config files:

```bash
export ADMIN_USER=admin
export ADMIN_PASS=s3cret
vigolium scan https://app.com --auth-file ./auth-config.json
```

All `${VAR}` references are expanded from the environment at load time, before format parsing.

## IDOR/BOLA Testing

To test for authorization bypass vulnerabilities, define at least two sessions — one primary and one or more compare sessions.

**YAML:**

```yaml
sessions:
  - name: admin
    role: primary
    headers:
      Cookie: "${ADMIN_SESSION_COOKIE}"

  - name: regular_user
    role: compare
    headers:
      Cookie: "${USER_SESSION_COOKIE}"

  # Optional: unauthenticated session
  - name: unauthenticated
    role: compare
```

**JSON:**

```json
{
  "sessions": [
    {
      "name": "admin",
      "role": "primary",
      "headers": {
        "Cookie": "${ADMIN_SESSION_COOKIE}"
      }
    },
    {
      "name": "regular_user",
      "role": "compare",
      "headers": {
        "Cookie": "${USER_SESSION_COOKIE}"
      }
    },
    {
      "name": "unauthenticated",
      "role": "compare"
    }
  ]
}
```

The built-in `authz-compare` module automatically activates when compare sessions are present. It replays primary session requests with compare session credentials and flags responses that indicate broken access control.

### How Detection Works

1. The primary session makes a request and gets a response (e.g., `GET /api/users/42` -> 200 OK with user data).
2. The same request is replayed with each compare session's credentials.
3. If a compare session also receives a successful response with similar content, the module reports a potential IDOR/BOLA finding with **High** severity.

### Filtering to Auth Modules Only

To run only authorization testing without other active modules:

```bash
vigolium scan https://app.com \
  --auth-file ./auth-config.json \
  --module-tag access-control
```

## How Sessions Affect Scan Phases

| Phase | Session Usage |
|-------|---------------|
| Discovery / Spidering | Primary session only (controlled by `use_in_discovery`) |
| DynamicAssessment | Primary session for main scanning; compare sessions for IDOR/BOLA replay (controlled by `compare_enabled`) |

## Apps behind a third-party identity provider (SSO/OAuth)

Vigolium cannot complete a browser OAuth consent screen, and it is not meant to.
Two deliberate limits are in play:

- **Scripted `login:` flows are plain `net/http`.** The login executor
  (`pkg/authentication/login.go`) builds an `http.Request` and sends it — there is
  no JavaScript engine, no PKCE challenge, no `state`/`nonce` round-trip, and no
  redirect-chain consent handling. It works for a first-party
  `POST /api/auth/login` that returns a token or sets a cookie. It does not work
  for a hosted IdP's authorization endpoint.
- **The browser spider refuses to enter credentials at an off-host form.**
  `loginActionInScope` (`pkg/spitolas/internal/crawler/login_creds.go`) only
  submits a login form whose `action` targets the page host, the configured
  target, or an adopted host. A form that posts to an external IdP is skipped on
  purpose — typing credentials into a third party's login page is not something a
  scanner should do on its own.

So when the start URL bounces off-host to an IdP, the crawler classifies the
landing as a login wall, stays in scope, and tells you to supply authentication
instead of spidering the provider's infrastructure.

### The supported approach

Obtain a session **out-of-band** — with a direct API call to the IdP, or by
copying one from a logged-in browser — and hand it to vigolium as static
credentials via `--auth` or a session file's `headers:` map. Everything after that
is a normal authenticated scan.

```bash
vigolium scan https://app.example.com --auth "user:Cookie:session_token=<token>"
```

### Worked example: Stytch

Stytch's own guidance for end-to-end test harnesses is to authenticate with
**password auth** rather than to automate an OAuth flow. Create a dedicated test
user in the project, then exchange its credentials for a session server-side:

```bash
curl -s -u "$STYTCH_PROJECT_ID:$STYTCH_SECRET" \
  -X POST https://test.stytch.com/v1/passwords/authenticate \
  -H 'Content-Type: application/json' \
  -d '{
        "email": "scanner@example.com",
        "password": "'"$STYTCH_TEST_PASSWORD"'",
        "session_duration_minutes": 480
      }'
```

The response carries both a `session_token` (opaque) and a `session_jwt`. Feed one
of them to the scan the way your app expects it — as a cookie, or as a bearer
token:

```bash
vigolium scan https://app.example.com \
  --auth "user:Cookie:stytch_session=<session_token>"
```

Two gotchas that bite in practice:

- **Omitting `session_duration_minutes` returns HTTP 200 with no session.** Stytch
  treats the call as a credential check rather than a session mint, so you get a
  success response with empty session fields. Nothing errors — the scan just runs
  unauthenticated and looks like vigolium mishandled the credentials. Always pass
  the duration explicitly.
- **Prefer the opaque `session_token` over `session_jwt` for a long scan.** The JWT
  is short-lived by design and will expire mid-run; the opaque token lives for the
  `session_duration_minutes` you asked for. Vigolium has no token refresh (see the
  note in [Field Reference](#field-reference)), so ask for a duration that outlasts
  the scan.

**Exclude the IdP's session endpoints from the scan.** A scanner fuzzing
`/v1/sessions/revoke` (or the app's own logout route) will log itself out partway
through and every later request will come back unauthenticated:

```bash
vigolium scope set path.exclude "*/logout*,*/sessions/revoke*"
```

Patterns are globs matched against the whole request path (`matchGlob` in
`internal/config/scope_matcher.go`), and excludes are evaluated before includes.

### The same shape applies elsewhere

Auth0, Okta, WorkOS, Descope, Frontegg, Clerk, Kinde and friends all work the
same way: use the provider's server-side API (a management/test-credential grant,
a resource-owner password grant, or a client-credentials token) to mint a session
outside the scan, then inject it as a header. Vigolium never needs to see the
consent screen.

### Limitation: cookies only, no localStorage

Session credentials reach the browser spider as **cookies plus request headers** —
`InitialCookies` and `ExtraHeaders` in the spider config. There is no way to seed
`localStorage` or `sessionStorage`. An SPA that reads its access token out of
`localStorage` on boot will therefore render its unauthenticated shell during the
spidering phase even when the cookies and headers you supplied are correct. The
HTTP-level phases (dynamic assessment) still scan authenticated, because they send
the headers directly; only the browser crawl is affected.

## Session Strategy Configuration

Session behavior is configured under `scanning_strategy.session` in `vigolium-configs.yaml` (see `public/vigolium-configs.example.yaml` for the full annotated example).

```yaml
scanning_strategy:
  session:
    # Directory where session files are stored.
    # When --auth-file receives a bare name (e.g. "myapp"), the scanner
    # resolves it as <session_dir>/myapp.yaml (or .yml, .json).
    # Default: ~/.vigolium/sessions/
    session_dir: ~/.vigolium/sessions/

    # Apply primary session headers during discovery and spidering phases.
    # When false, those phases run unauthenticated and credentials are only
    # used during the dynamic-assessment phase.
    # Default: true
    use_in_discovery: true

    # Enable cross-session IDOR/BOLA replay with compare sessions.
    # When true and multiple sessions are defined, the authz-compare module
    # replays primary-session requests with each compare session's credentials.
    # When false, compare sessions are ignored even if defined.
    # Default: true
    compare_enabled: true

    # NOT IMPLEMENTED — accepted by the config parser, never read by the
    # scanner. The three keys below are reserved for a planned re-auth
    # feature; setting them today has no effect. See the note under the
    # field reference.
    reauth_interval: ""
    reauth_on_status: []
    validate_url: ""
```

### Field Reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `session_dir` | string | `~/.vigolium/sessions/` | Directory for session file lookup. `--auth-file myapp` (bare name) resolves to `<session_dir>/myapp.yaml` (tries `.yaml`, `.yml`, `.json` in order). Supports `~` expansion. |
| `use_in_discovery` | bool | `true` | When `true`, the primary session's headers are injected into the requester used for discovery and spidering. When `false`, those phases run unauthenticated — useful for mapping the public attack surface first, then scanning authenticated. |
| `compare_enabled` | bool | `true` | When `true`, compare sessions are created and the `authz-compare` module is activated for IDOR/BOLA testing. When `false`, compare sessions are ignored even if defined — handy when you only need authenticated scanning without authorization comparison. |
| `reauth_interval` | duration | `""` | **Not implemented.** Reserved for periodic re-execution of login flows. |
| `reauth_on_status` | []int | `[]` | **Not implemented.** Reserved for reactive re-authentication on a mid-scan 401/403. |
| `validate_url` | string | `""` | **Not implemented.** Reserved for a post-login credential-validation request. |

> **`reauth_interval`, `reauth_on_status` and `validate_url` are not implemented.**
> They are declared on `SessionStrategyConfig` (`internal/config/scanning_strategy.go`)
> and are accepted by the config parser without error, but nothing in the scanner
> reads them. Sessions log in exactly once, at scan start; there is no periodic
> refresh, no re-login on a mid-scan 401/403, and no post-login validation request.
> Do not build a scan strategy around them. For a session that expires mid-scan,
> mint a long-lived token out-of-band and supply it as a static header (see
> [Apps behind a third-party identity provider](#apps-behind-a-third-party-identity-provider-ssooauth)).

### Session Directory Resolution

When `--auth-file` receives a bare name (no path separators, no extension, fewer than 3 colon-separated parts), the scanner resolves it from `session_dir`. Extensions are tried in order: `.yaml`, `.yml`, `.json`.

```bash
# These are all equivalent when session_dir is ~/.vigolium/sessions/
vigolium scan https://app.com --auth-file myapp
vigolium scan https://app.com --auth-file ~/.vigolium/sessions/myapp.yaml
vigolium scan https://app.com --auth-file ~/.vigolium/sessions/myapp.json
```

If the bare name has no matching file with any extension, `.yaml` is appended as the default. Absolute paths and relative paths with directory separators (e.g. `./sessions/myapp.json`) bypass `session_dir` and are used as-is.

To change the lookup directory:

```yaml
scanning_strategy:
  session:
    session_dir: /opt/vigolium/shared-sessions/
```

### Common Patterns

**Unauthenticated discovery, authenticated scanning:**

```yaml
scanning_strategy:
  session:
    use_in_discovery: false
```

Crawls the public-facing site first, then applies session headers only during the dynamic-assessment phase. This is useful when you want to see what an unauthenticated attacker can discover before testing the authenticated surface.

**Authenticated scanning without IDOR testing:**

```yaml
scanning_strategy:
  session:
    compare_enabled: false
```

Useful when you only need to scan behind a login wall but don't have multiple user roles to compare. The primary session's credentials are applied to all phases, but no compare requesters are created and the `authz-compare` module stays inactive.

**Long-running scan with token refresh — not available:**

There is no built-in token refresh. `reauth_interval`, `reauth_on_status` and
`validate_url` are declared in config but unread by the scanner (see the note in
[Field Reference](#field-reference)). For a scan that outlives its session, request
a token with a lifetime longer than the scan and pass it as a static header, or
split the run into shorter scans with a freshly minted session each.

**Team shared sessions directory:**

```yaml
scanning_strategy:
  session:
    session_dir: /shared/team/vigolium-sessions/
```

Point all team members to a shared directory so `--auth-file staging-admin` resolves the same file for everyone.

Scanning profiles (`~/.vigolium/profiles/`) can also override session strategy values — useful for having a "quick unauthenticated" profile alongside a "deep authenticated" profile.

## Using Session Config with Agent Modes

Agent modes (`swarm`, `autopilot`) can prepare authentication from source
analysis or explicit credentials. Swarm persists generated native-session
configuration as `auth-config.yaml` in its session directory.

With `--source`, Swarm can discover login flows and feed the generated config
into recon, discovery, and native scanning automatically.

Swarm's equivalent of native `--auth-file` is `--auth-config`:

```bash
# Swarm with pre-configured auth
vigolium agent swarm \
  --target https://app.com \
  --auth-config ./auth-config.yaml
```

## Examples

### Scan a REST API with Bearer Token

```bash
vigolium scan https://api.example.com \
  --auth "admin:Authorization:Bearer eyJhbG..."
```

### Scan with Cookie-Based Auth

```bash
vigolium scan https://app.example.com \
  --auth "user:Cookie:PHPSESSID=abc123; csrftoken=xyz"
```

### Full IDOR Test with Login Automation (YAML)

```bash
export ADMIN_USER=admin ADMIN_PASS=admin123
export USER_NAME=user1 USER_PASS=user123

vigolium scan https://app.example.com \
  --auth-file ./auth-config.yaml \
  --module-tag access-control
```

### Full IDOR Test with Login Automation (JSON)

```bash
export ADMIN_USER=admin ADMIN_PASS=admin123
export USER_NAME=user1 USER_PASS=user123

vigolium scan https://app.example.com \
  --auth-file ./auth-config.json \
  --module-tag access-control
```

### Combine with Other Scan Options

Auth flags work with all other scan options:

```bash
vigolium scan https://app.example.com \
  --auth-file ./auth-config.json \
  --strategy lite \
  --only dynamic-assessment \
  --concurrency 10 \
  --format html -o report.html
```

### One-Liner JSON Auth Config

For quick testing or CI scripts, you can write a JSON config inline:

```bash
echo '{"sessions":[{"name":"admin","role":"primary","headers":{"Authorization":"Bearer '"$TOKEN"'"}}]}' > /tmp/auth.json
vigolium scan https://app.com --auth-file /tmp/auth.json
```

### Agent-Generated Session Config

When an AI agent discovers auth flows in source code, it produces JSON like:

```json
{
  "sessions": [
    {
      "name": "default_user",
      "role": "primary",
      "login": {
        "url": "https://app.com/api/login",
        "method": "POST",
        "content_type": "application/json",
        "body": "{\"email\":\"test@test.com\",\"password\":\"testpassword\"}",
        "extract": [
          {
            "source": "json",
            "path": "$.token",
            "apply_as": "Authorization: Bearer {value}"
          }
        ]
      }
    }
  ]
}
```

This can be saved and reused across scans:

```bash
vigolium scan https://app.com --auth-file ./agent-generated-auth.json
```
