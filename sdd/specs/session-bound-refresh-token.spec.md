---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [basic-auth, refresh-token, session, bearer]
docs:
  policy: none
  pages: []
  api_modules: [navigator_auth.auth]
---

# Feature Specification: Session-bound refresh token for BasicAuth

**Feature ID**: not reserved — run `parrot sdd ids reserve --kind feature` before `/sdd-task`
**Date**: 2026-12-23
**Author**: Cesar Armas (navigator-svelte; drafted with Claude Code)
**Status**: draft
**Target version**: unreleased
**Replaces**: the withdrawn draft `session-recreate-full-userdata` (rebuilding a session from a bearer token —
closed as won't fix, maintainer decision 2026-12-23)

---

## 1. Motivation & Business Requirements

### Problem Statement

A stored session that ends must be followed by a new login. A session is never rebuilt from a bearer token.
navigator-svelte follows that rule since 2026-12-23 (FEAT-1163 there): a 401, or a session body without the
`session` object, sends the user to login.

What the front does not have is a way to keep a **live** session alive while the user works, so an active user
is not sent to login in the middle of a task. The OAuth2 provider of this repository already has it (rotation,
reuse detection, absolute expiry: `RefreshTokenStorage`, `navigator_auth/backends/oauth2/code_backend.py:148`).
BasicAuth has an unfinished version, added in commit `4a1694e` (2026-03-07, "refresh token for basic auth"):

- the login returns `refresh_token` (`navigator_auth/backends/basic.py:285`);
- `finalize_login` indexes it in Redis (`navigator_auth/auth.py:587`);
- `POST /api/v1/auth/token` exchanges it for a new bearer (`navigator_auth/auth.py:427`, route at `:781`).

No client uses it, and it cannot be used as it is:

| # | Gap | Evidence |
|---|---|---|
| 1 | The Redis record does not map the token to the user. | `redis.setex(key, 7776000, str(user_id))` (`auth.py:465`, `:587`) against asyncdb's `setex(key, value, timeout)`. Recorded as a strict xfail in `tests/test_mfa_e2e.py:829`. With that driver the exchange answers 401. |
| 2 | The new bearer is not tied to the session. | Its payload is `user_id`, `username`, `user` (`auth.py:460`). The login payload also carries the session key and the session id (`basic.py:242-248`), which `RedisStorage.load_session` needs to find the stored session. Without them nothing is found and `_auth_middleware` goes to "recreating from Token" (`auth.py:1231`) on every request. |
| 3 | The exchange ignores the session. | `api_refresh_token` never loads it: it neither requires it nor extends it. |
| 4 | The route is behind the auth middleware. | `/api/v1/auth/token` is not in `EXCLUDE_DEFAULTS` (`conf.py:70`). An expired bearer is a 401 before the handler runs. A valid bearer with no stored session gets the session recreated before the handler runs. |
| 5 | Revocation does not cover it. | The login records the bearer's `jti` (`basic.py:261-279`); the exchange does not. `api_logout` (`auth.py:354`) and `SessionRevoker` (`handlers/recovery/revoke.py:49`) do not delete refresh tokens. |

Gaps 2 to 4 were read from the code at `8fd8694`. They were not reproduced against a running server.

### Goals

- **G1** — A BasicAuth login returns a refresh token bound to the user and to the session that login created.
- **G2** — Exchanging it returns a new bearer for the **same** session, and a new refresh token (rotation).
- **G3** — The exchange extends the lifetime of the stored Session Data.
- **G4** — The exchange works only from a live session. With no stored session it answers 401 and creates nothing.
- **G5** — A refresh token is single use, ends with its session (logout, password reset) and has an absolute
  lifetime.
- **G6** — The response of the exchange keeps today's shape, so the front adopts it with one contract.

### Non-Goals (explicitly out of scope)

- Rebuilding a session from a bearer token. Withdrawn; won't fix.
- Deferred: the "recreating from Token" branch of `_auth_middleware` (`auth.py:1231`). Not changed here; see Q5.
- Deferred: external backends (ADFS, Azure, Google, Okta, GitHub), TrocToken, TokenAuth and API keys; see Q4.
- Deferred: a grace window for a refresh token that was just rotated; see Q3.
- The refresh grant of the OAuth2 provider: unchanged.
- navigator-session: unchanged. The exchange uses the existing `save_session`.
- The front-end change. It is a separate feature in navigator-svelte and starts when this contract is agreed.

---

## Governing Decisions

Not rendered. Run `parrot sdd spec consequences sdd/specs/session-bound-refresh-token.spec.md --render` before
approval.

---

## 2. Architectural Design

### Overview

The refresh token becomes a credential of one session. The login stores, next to the token, the session it
belongs to and the claims of the bearer it issued. The exchange takes that record (single use), loads the
stored session without creating one, and only then issues a bearer with the same claims, extends the session
and writes the next record.

**Contract** (request and success response are the ones `api_refresh_token` already has):

```
POST /api/v1/auth/token
Content-Type: application/json
{"refresh_token": "<token>"}

200  {"token": "<jwt>", "refresh_token": "<new token>", "expires_in": <int>, "expires_at": <int>, "token_type": "Bearer"}
400  body is not JSON, or has no refresh_token
401  unknown, used or expired refresh token · no live session · disabled user · bearer of another session
```

**Exchange, in order:**

1. Read `refresh_token` from the body.
2. Take the record and delete it in the same step. No record: 401.
3. Load the stored session by the record's `session_id` with `new=False`. No session, or a session without the
   `AUTH_SESSION_OBJECT` block: 401. Nothing is created; the record stays deleted.
4. Load the user with `user_from_id`. Missing or disabled (`user_is_active`): 401.
5. If the request carries a bearer, its `session_id` must be the record's. Otherwise: 401.
6. Issue the bearer with the record's `claims`, and record its `jti` as the login does.
7. Save the session so its TTL starts again, and renew the TTL of `user:<identity>`.
8. Write the new record with the same `absolute_expires_at`, and answer 200.

A "live session" is a stored session that holds the `AUTH_SESSION_OBJECT` block. This is the same rule
navigator-svelte applies to `GET /api/v1/user/session`, so a session recreated from a token never counts.

### Component Diagram

```
BasicAuth.open_session ──► finalize_login ──► Redis  auth:refresh_token:<token>
                                                     auth:refresh_token:session:<session_id>

front ── POST /api/v1/auth/token ──► api_refresh_token
            take record ──► load session (new=False) ──► none ──► 401
                                                     └─► live ──► new bearer (same claims)
                                                                  save_session (TTL starts again)
                                                                  new record ──► 200

api_logout · SessionRevoker.revoke_user ──► delete the session's refresh token
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `AuthHandler.finalize_login` (`auth.py:545`) | modifies | writes the record; replaces the `setex` call of gap 1 |
| `AuthHandler.api_refresh_token` (`auth.py:427`) | modifies | the exchange above |
| `AuthHandler.api_logout` (`auth.py:354`) | modifies | deletes the session's refresh token |
| `SessionRevoker.revoke_user` (`handlers/recovery/revoke.py:55`) | modifies | deletes the user's refresh tokens |
| `EXCLUDE_DEFAULTS` (`conf.py:70`) | modifies | adds `/api/v1/auth/token` (Q1) |
| `IdentityProvider.create_token` (`backends/idp/__init__.py:391`) | uses | unchanged |
| `RedisStorage.load_session` / `save_session` (navigator-session 1.1.1) | uses | unchanged |
| `BasicAuth.access_token_storage`, `_index_user_jti` (`basic.py:78`, `:177`) | uses | `jti` record of the new bearer |

### Data Models

```python
# Redis  auth:refresh_token:<token>   JSON, TTL = seconds left until absolute_expires_at
{
    "user_id": 123,
    "session_id": "<SESSION_ID of the session the login created>",
    "identity": "<SESSION_KEY value; the username for BasicAuth>",
    "claims": {...},                    # non-reserved claims of the bearer issued at login
    "absolute_expires_at": 1774569600,  # set at login, copied unchanged on every rotation
}

# Redis  auth:refresh_token:session:<session_id> = "<token>"   same TTL
# Lets api_logout and SessionRevoker delete the token without knowing it.
```

`claims` holds what `BasicAuth.open_session` puts in the login bearer (`basic.py:242-252`): the user id, the
username, `user_id`, the session key, the session id, and the `_JWT_EXTRA_KEYS` present at login (`auth_method`,
`auth_origin`, `external_expires_at`, `mfa`, `amr`). They are copied, never derived again, as
`OauthRefreshToken` does for `mfa` and `amr` (`backends/oauth2/models.py:255`).

### New Public Interfaces

None. The route, the handler name, the request and the 200 response stay the same.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Refresh-token record | R7 | `finalize_login` — verified: `navigator_auth/auth.py:545`; `IdentityProvider.decode_token` — verified: `navigator_auth/backends/idp/__init__.py:450`. Nothing stores the session with the token: Does NOT Exist `session_id` in the `auth:refresh_token:` record (query: `grep -rn "auth:refresh_token" navigator_auth/`) | G1, G5, AC1, AC13 | write, take and delete the record and its per-session index | ~40 |
| M2: Session-bound exchange | R7 | `create_token` — verified: `navigator_auth/backends/idp/__init__.py:391`; `expiry_fields` — verified: `navigator_auth/libs/expiry.py:16`; `_index_user_jti` — verified: `navigator_auth/backends/basic.py:177`; `RedisStorage.load_session`, `save_session` (navigator-session 1.1.1). Nothing checks the session in the exchange: Does NOT Exist a `get_session` / `load_session` call in `api_refresh_token` (query: `sed -n '427,479p' navigator_auth/auth.py`) | G2, G3, G4, G6, AC2–AC8, AC10–AC12 | body of `api_refresh_token` | ~60 |
| M3: Revocation | R6 | `api_logout` — verified: `navigator_auth/auth.py:354`; `SessionRevoker.revoke_user` — verified: `navigator_auth/handlers/recovery/revoke.py:55` | G5, AC9 | one delete call at each site | ~15 |
| M4: Route exclusion | R6 | `EXCLUDE_DEFAULTS` — verified: `navigator_auth/conf.py:70` | G4, AC12 | one list entry | ~1 |

Totals: 4 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 2 · new 2 · deferred 3 · est. new LOC 116

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | record shape in §2 | Q2 (lifetimes) and Q6 (Redis client) are open |
| M2 | no | exchange order in §2 | Q1 (who may call it) is open |
| M3 | yes | delete by `auth:refresh_token:session:<session_id>` | — |
| M4 | no | — | depends on Q1 |

### Module 1: Refresh-token record
- **Path**: `navigator_auth/auth.py`
- **Responsibility**: Store the record of §2 at login, take it once at the exchange, delete it on revocation.
  Fixes gap 1.
- **Depends on**: nothing
- **Interface Skeleton**:
  ```python
  # navigator_auth/auth.py  (modifies navigator_auth/auth.py:545)
  async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:  # verified: auth.py:545
      """Unchanged contract. Stores the refresh-token record of the session just created.

      A failure to store the record is logged and never fails the login.
      """
  ```

### Module 2: Session-bound exchange
- **Path**: `navigator_auth/auth.py`
- **Responsibility**: The exchange of §2. Fixes gaps 2 and 3.
- **Depends on**: Module 1
- **Interface Skeleton**:
  ```python
  # navigator_auth/auth.py  (modifies navigator_auth/auth.py:427)
  async def api_refresh_token(self, request: web.Request) -> web.Response:  # verified: auth.py:427
      """Exchange a BasicAuth refresh token for a new bearer of the same session.

      Single use: the record is taken before anything else, so a second request with the same token
      gets 401. Requires a live stored session, loaded with ``new=False`` and never created here.
      Extends the session TTL and records the new bearer's ``jti``.

      Raises:
          web.HTTPBadRequest: the body is not JSON or has no ``refresh_token``.
          web.HTTPUnauthorized: unknown, used or expired token; no live session; disabled user;
              or a bearer that belongs to another session.
      """
  ```

### Module 3: Revocation
- **Path**: `navigator_auth/auth.py`, `navigator_auth/handlers/recovery/revoke.py`
- **Responsibility**: Logout and password reset delete the refresh token of the sessions they end. Fixes gap 5.
- **Depends on**: Module 1
- **Interface Skeleton**: no signature changes.

### Module 4: Route exclusion
- **Path**: `navigator_auth/conf.py`
- **Responsibility**: `/api/v1/auth/token` joins `EXCLUDE_DEFAULTS`, next to `/api/v1/login`. The middleware
  then never recreates a session for this route: on an excluded route it loads the session with `new=False`
  (`auth.py:1182`). Fixes gap 4.
- **Depends on**: Module 2 (the handler must do its own checks before the route is opened)
- **Interface Skeleton**: no signature changes.

---

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| `test_login_stores_session_bound_record` | M1 | the record resolves to the user and the session id; TTL above 30 days |
| `test_exchange_returns_same_session_bearer` | M2 | new bearer has the login's session key, session id, `mfa`, `amr` |
| `test_exchange_extends_session_ttl` | M2 | TTL of `session:<id>` and `user:<identity>` is back to the session timeout |
| `test_exchange_rotates_token` | M2 | second exchange with the old token: 401 |
| `test_exchange_without_session_is_401` | M2 | stored session deleted: 401, no `session:*` key created |
| `test_exchange_recreated_session_is_401` | M2 | session without the `AUTH_SESSION_OBJECT` block: 401 |
| `test_exchange_records_jti` | M2 | the new bearer's `jti` is in the user's index |
| `test_exchange_rejects_foreign_bearer` | M2 | bearer of another session: 401 |
| `test_rotation_keeps_absolute_expiry` | M1 | the rotated record has the login's `absolute_expires_at` |
| `test_logout_deletes_refresh_token` | M3 | exchange after logout: 401 |
| `test_password_reset_deletes_refresh_token` | M3 | exchange after `SessionRevoker.revoke_user`: 401 |

### Integration Tests

| Test | Description |
|---|---|
| `test_refresh_token_key_maps_to_user` | existing strict xfail (`tests/test_mfa_e2e.py:838`); the xfail is removed and it passes |
| `test_exchange_then_user_session` | login, exchange, `GET /api/v1/user/session` with the new bearer: same stored session, with the `session` object |

### Validation Contract

tests:
- tests/test_basic_refresh_token.py
- tests/test_mfa_e2e.py::test_refresh_token_key_maps_to_user
- tests/test_mfa_e2e.py::test_mfa_verify_finalizes_session
- tests/test_basic_open_session.py
- tests/test_oauth2_refresh.py
markers: none

### Test Data / Fixtures

`tests/test_basic_refresh_token.py` is new. The `live` fixture of `tests/test_mfa_e2e.py` already logs a user in
over HTTP and reads Redis.

---

## 5. Acceptance Criteria

- [ ] **AC1** — After a BasicAuth login, `auth:refresh_token:<token>` resolves to the logged-in user and to the
  session id of that login, with a TTL above 30 days.
- [ ] **AC2** — `POST /api/v1/auth/token` with that token and the session still stored answers 200 with `token`,
  `refresh_token`, `expires_in`, `expires_at` and `token_type`.
- [ ] **AC3** — The new bearer has the same session key and session id as the login bearer, and keeps `mfa`,
  `amr` and `auth_method` when the login bearer had them.
- [ ] **AC4** — `GET /api/v1/user/session` with the new bearer returns the session stored before the exchange,
  including the `session` object. The log has no "recreating from Token" line for that request.
- [ ] **AC5** — After the exchange, the TTL of `session:<id>` and of `user:<identity>` is back to the session
  timeout.
- [ ] **AC6** — The exchanged refresh token is gone: a second exchange with it answers 401.
- [ ] **AC7** — With the stored session deleted, the exchange answers 401 and creates no `session:*` key.
- [ ] **AC8** — A stored session without the `AUTH_SESSION_OBJECT` block is not live: the exchange answers 401.
- [ ] **AC9** — After `/api/v1/logout`, and after a password reset, the refresh token of that session answers 401.
- [ ] **AC10** — The `jti` of a bearer issued by the exchange is recorded as a login's is: a password reset
  revokes it.
- [ ] **AC11** — For a disabled user the exchange answers 401 and issues nothing.
- [ ] **AC12** — The exchange works with an expired bearer, or with none, while the session is live. A bearer of
  another session answers 401.
- [ ] **AC13** — A rotated refresh token never outlives the absolute lifetime set at login.
- [ ] **AC14** — `tests/test_basic_auth.py`, `tests/test_basic_open_session.py`, `tests/test_oauth2_refresh.py`
  and `tests/test_mfa_e2e.py` stay green.

---

## 6. Codebase Contract

Verified against `origin/dev` at `8fd8694` (navigator-auth 0.30.0) and navigator-session 1.1.1.

### Verified Imports

```python
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID   # navigator_auth/auth.py:21
from .libs.expiry import expiry_fields                                                # navigator_auth/auth.py:42
from .abstract import BaseAuthBackend, user_is_active                                 # navigator_auth/backends/basic.py:17
```

### Existing Class Signatures

```python
# navigator_auth/auth.py
async def api_logout(self, request: web.Request) -> web.Response            # :354
async def api_refresh_token(self, request: web.Request) -> web.Response     # :427
async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response   # :545
async def verify_exceptions(self, request: web.Request) -> bool             # :1051

# navigator_auth/backends/idp/__init__.py
async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity     # :125
def create_refresh_token(self) -> str                                       # :313  secrets.token_urlsafe(32)
def create_token(self, data: dict = None, issuer: str = None,
                 expiration: int = None, audience: str = None) -> tuple     # :391  (jwt, refresh_token, exp, scheme)

# navigator_auth/backends/basic.py
_JWT_EXTRA_KEYS = ("auth_method", "auth_origin", "external_expires_at", "mfa", "amr")   # :175
async def _index_user_jti(self, user_id, jti: str, ttl: int) -> None        # :177

# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:                                                       # :49
    async def revoke_user(self, request, user, *, strict: bool = False) -> int   # :55

# navigator_auth/conf.py
EXCLUDE_DEFAULTS: list[str]                                                 # :70
AUTH_SESSION_OBJECT = config.get("AUTH_SESSION_OBJECT", fallback="session") # :355
OAUTH_REFRESH_TOKEN_TTL      # :836  30 days, sliding (OAuth2 provider)
OAUTH_REFRESH_ABSOLUTE_TTL   # :839  90 days, absolute (OAuth2 provider)

# navigator_session/storages/redis.py  (1.1.1)
async def load_session(self, request, userdata: dict = None, response=None, new: bool = False,
                       ignore_cookie: bool = True, merge_userdata: bool = False) -> SessionData   # :111
async def save_session(self, request, response, session: SessionData) -> None                     # :247
```

### Integration Points

- `load_session` resolves the session id from `userdata[SESSION_ID]`, then from `user:<userdata[SESSION_KEY]>`.
  With `new=False` it returns `None` when nothing is stored.
- `save_session` writes `session:<id>` with the TTL of `session.max_age`, or the storage `max_age`. It does not
  touch `user:<identity>`; that key is written only by `new_session`.
- On an excluded route `_auth_middleware` loads the session with `new=False` and never recreates it (`auth.py:1182`).

### Does NOT Exist (Anti-Hallucination)

- A session check in `api_refresh_token`.
- The session id in the `auth:refresh_token:<token>` record.
- A `touch` / `extend` / `renew` method in navigator-session's storages. Extending means saving again.
- Deletion of refresh tokens in `api_logout` or in `SessionRevoker`.
- A test of a successful exchange. `auth:refresh_token` is referenced only in `navigator_auth/auth.py`.
- `/api/v1/auth/token` in `EXCLUDE_DEFAULTS`.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `async def api_refresh_token(self, request: web.Request) -> web.Response:` | `auth.py:427` | 1 |
| `navigator_auth/auth.py` | MODIFY | `payload = {"user_id": user.id, "username": user.username, "user": user.id}` | `auth.py:460` | 1 |
| `navigator_auth/auth.py` | MODIFY | `await redis.setex(f"auth:refresh_token:{new_refresh_token}", 7776000, str(user.id))` | `auth.py:465` | 1 |
| `navigator_auth/auth.py` | MODIFY | `await redis.setex(f"auth:refresh_token:{refresh_token}", 7776000, str(user_id))` | `auth.py:587` | 1 |
| `navigator_auth/auth.py` | MODIFY | `await self._session.storage.forgot(request, response)` | `auth.py:360` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `async def revoke_user(self, request, user, *, strict: bool = False) -> int:` | `revoke.py:55` | 1 |
| `navigator_auth/conf.py` | MODIFY | `"/api/v1/logout",` | `conf.py:73` | 1 |
| `tests/test_mfa_e2e.py` | MODIFY | `async def test_refresh_token_key_maps_to_user(live):` | `test_mfa_e2e.py:838` | 1 |
| `tests/test_basic_refresh_token.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow

- The OAuth2 provider is the model: `RefreshTokenStorage` (`backends/oauth2/code_backend.py:148`) and
  `OauthRefreshToken` (`backends/oauth2/models.py:255`) — rotation, absolute expiry, `mfa` / `amr` copied.
- `RefreshTokenStorage` and `AccessTokenStorage` own a `redis.asyncio` client. `app["redis"]` is the driver
  whose `setex` signature caused gap 1 (Q6).
- A failure to store or rotate the record never fails a login. It fails the exchange: a bearer without a
  stored refresh token would leave the client with nothing to rotate.

### Known Risks / Gotchas

- **Two requests, one token.** The second one gets 401. A front with several server replicas can send two
  exchanges at once for the same user, and the loser would log the user out (Q3).
- **`user:<identity>` is not renewed by `save_session`.** If only `session:<id>` is extended, the identity
  index expires first and any lookup by identity misses.
- **Login with `expiration`.** `open_session` can set a session TTL different from the storage default
  (`basic.py:290-303`). A session loaded later carries the storage default, so the exchange must decide which
  TTL it restores (Q2).
- **The session lifetime becomes sliding.** Without the absolute limit a session could be extended forever.
- **Order matters in the exchange.** The session check comes before the bearer is issued, and the old record
  is deleted before the new one is written.

### External Dependencies

None.

---

## Consequences

Not rendered. Generated by `parrot sdd spec consequences … --render`.

---

## 8. Open Questions

- [ ] **Q1 — Who may call the exchange?** Proposed: the refresh token alone (route excluded, like
  `/api/v1/login`), so it also works when the bearer has just expired but the session is live; a bearer of
  another session is rejected. Alternative: keep the route behind the middleware and require a bearer that has
  not expired. — *Owner: Jesus Lara*
- [ ] **Q2 — Lifetimes.** Proposed: each exchange restores the full session timeout; the refresh token keeps
  the absolute limit set at login (90 days today, hard-coded at `auth.py:587`). Should BasicAuth reuse
  `OAUTH_REFRESH_TOKEN_TTL` / `OAUTH_REFRESH_ABSOLUTE_TTL` or get its own settings? What is `SESSION_TIMEOUT` in
  production? — *Owner: Jesus Lara*
- [ ] **Q3 — Grace window.** Should a refresh token that was rotated a few seconds ago still answer (with the
  bearer already issued), so two simultaneous exchanges do not log the user out? navigator-svelte will exchange
  only from its server, but that server may run as more than one replica. — *Owner: Jesus Lara*
- [ ] **Q4 — SSO logins.** External backends also return a navigator refresh token
  (`backends/external.py:1248-1251`). navigator-svelte tenants also sign in through ADFS and Azure; with BasicAuth
  only, those users keep being sent to login when the session ends. Same exchange for them, or a later feature?
  — *Owner: Jesus Lara*
- [ ] **Q5 — The "recreating from Token" branch.** Once the front exchanges refresh tokens, should
  `auth.py:1231` (commit `58d5db9`) be removed so a missing session is a 401? navigator-svelte already treats
  both a 401 and a session without the `session` object as "go to login". — *Owner: Jesus Lara*
- [ ] **Q6 — Redis client.** Is `app["redis"]` the asyncdb driver in navigator-api production? If so, the
  stored record cannot be resolved to a user there. — *Owner: Jesus Lara*

---

## 9. Design Research Cross-Check

Status: skipped (spec written from outside the repository's SDD session; no `codex` seat was run).

---

## 10. Documentation

`docs.policy: none`. The exchange is an existing route; the maintainers decide whether a page is needed once
Q1 to Q4 are answered.

---

## Worktree Strategy

- One feature worktree.
- Module graph: M2 → M1 (M2 reads the record M1 writes). M3 → M1 (M3 deletes by the per-session index M1
  writes). M4 → M2 (the route opens only after the handler checks the session itself).
- Shared files: `navigator_auth/auth.py` is modified by M1, M2 and M3; their tasks are serialized.
- Exclusive resources: none.
- Cross-feature dependencies: none. navigator-svelte's adoption waits for this feature.
