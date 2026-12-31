# ReleaseShield Backend API Guide

Plain-English reference for every HTTP endpoint in `packages/backend`.

- **Default base URL:** `http://localhost:4000` (controlled by `PORT`)
- **Frontend CORS origin:** `FRONTEND_URL` (default `http://localhost:3000`) with cookies enabled
- **Rate limit:** 120 requests / minute across all `/api/*` routes
- **JSON body limit:** `10mb`

> **Important for frontend `fetch` calls:** Login stores a JWT in an HttpOnly cookie named `rs_session` (valid for 7 days). Always send `credentials: 'include'` on API calls. (`Authorization: Bearer <token>` also works as a fallback for manual testing.)

---

## Quick Overview

| # | Method | Path | Who calls it | Auth required | Status |
|---|---|---|---|---|---|
| 1 | `GET` | `/health` | Anyone / monitoring | None | Live |
| 2 | `GET` | `/api/v1/auth/github` | Frontend (redirect) | None | Live |
| 3 | `GET` | `/api/v1/auth/github/callback` | GitHub OAuth redirect | `rs_oauth_state` cookie | Live |
| 4 | `GET` | `/api/v1/auth/me` | Frontend | User cookie | Live |
| 5 | `POST` | `/api/v1/auth/logout` | Frontend | None | Live |
| 6 | `GET` | `/api/v1/repos` | Frontend | User cookie | Live |
| 7 | `POST` | `/api/v1/repos/sync` | Frontend | User cookie | Live |
| 8 | `GET` | `/api/v1/scans/:scanId/findings` | Frontend | User cookie + repo access | Live |
| 9 | `GET` | `/api/v1/findings/:occurrenceId/ai-suggestion` | Frontend | User cookie | Stub (`501`) |
| 10 | `GET` | `/api/v1/org/:orgId/overview` | Frontend | User cookie + org owner | Live |
| 11 | `GET` | `/api/v1/org/:orgId/issues-by-developer` | Frontend | User cookie + org owner | Live |
| 12 | `POST` | `/api/v1/scans/start` | GitHub Actions CI | GitHub OIDC Bearer JWT | Live |
| 13 | `POST` | `/api/v1/scans/:scanId/complete` | GitHub Actions CI | GitHub OIDC Bearer JWT | Live |
| 14 | `POST` | `/api/v1/scans/:scanId/fail` | GitHub Actions CI | GitHub OIDC Bearer JWT | Live |

---

## 1. Health Check

### `GET /health`
Checks if the server and PostgreSQL database are up.

- **Expects from frontend:** Nothing.
- **Returns:**
  - `200` `{ status: "ok", database: "connected", timestamp }`
  - `503` `{ status: "degraded", database: "unreachable", timestamp }`

```js
fetch('http://localhost:4000/health');
```

---

## 2. Authentication (for Frontend)

### `GET /api/v1/auth/github`
Starts "Continue with GitHub" login. Sets a temporary `rs_oauth_state` cookie (10 min) and redirects the user to GitHub's login page.

- **Expects from frontend:** Navigate the browser directly (do **not** use `fetch`).
- **Returns:** Redirect (`302`) to GitHub OAuth. (`500` if `GITHUB_CLIENT_ID` is not configured.)

```js
window.location.href = 'http://localhost:4000/api/v1/auth/github';
```

### `GET /api/v1/auth/github/callback`
GitHub redirects back here automatically after login. Saves the user + GitHub org memberships in the database, sets the `rs_session` HttpOnly cookie, and redirects the browser to `${FRONTEND_URL}/dashboard`.

- **Expects from frontend:** Nothing (called by GitHub).
- **Query params (sent by GitHub):** `code`, `state` (must match `rs_oauth_state` cookie).
- **Returns:** Redirect (`302`) to `${FRONTEND_URL}/dashboard`, or `400` if state/code is invalid.

### `GET /api/v1/auth/me`
Gets the currently logged-in user and the GitHub organizations they belong to.

- **Expects from frontend:** `rs_session` cookie (`credentials: 'include'`).
- **Returns (`200`):**
  ```json
  {
    "user": {
      "user_id": "...",
      "github_user_id": 12345,
      "username": "...",
      "name": "...",
      "email": "...",
      "avatar_url": "...",
      "created_at": "..."
    },
    "organizations": [
      {
        "organisation_id": "...",
        "github_org_id": 67890,
        "name": "...",
        "role": "owner",
        "synced_at": "..."
      }
    ]
  }
  ```
- **Errors:** `401` not logged in / expired session, `404` user not found.

```js
fetch('http://localhost:4000/api/v1/auth/me', { credentials: 'include' });
```

### `POST /api/v1/auth/logout`
Clears the `rs_session` cookie to log the user out.

- **Expects from frontend:** No body needed.
- **Returns (`200`):** `{ ok: true }`

```js
fetch('http://localhost:4000/api/v1/auth/logout', {
  method: 'POST',
  credentials: 'include',
});
```

---

## 3. Repositories (for Frontend)

### `GET /api/v1/repos`
Lists all repositories the logged-in user can access, grouped by branch with their most recent scans. Auto-syncs permissions from GitHub if the last sync is older than 10 minutes. Also marks scans running longer than 30 minutes as `timed_out`.

- **Expects from frontend:** `rs_session` cookie.
- **Optional query params:**
  - `sync`: `"true"` | `"false"` (force a fresh GitHub permission sync right now)
  - `limit`: integer `1`–`10`, default `5` (how many recent scans to return per branch)
- **Returns (`200`):**
  ```json
  {
    "repositories": [
      {
        "repository_id": "...",
        "github_repo_id": 123,
        "organisation_id": "... or null",
        "owner_name": "...",
        "name": "...",
        "default_branch": "main",
        "is_private": true,
        "role": "admin | write | read",
        "has_scans": true,
        "branches": [
          {
            "branch_name": "main",
            "scans": [
              {
                "scan_id": "...",
                "branch_name": "main",
                "commit_hash": "...",
                "commit_message": "... or null",
                "pushed_by": "... or null",
                "run_url": "... or null",
                "status": "running | completed | failed | timed_out",
                "error_message": "... or null",
                "issue_count": 0,
                "occurrence_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
                "started_at": "...",
                "completed_at": "... or null"
              }
            ]
          }
        ]
      }
    ]
  }
  ```
- **Errors:** `400` invalid query params, `401` not logged in.

```js
fetch('http://localhost:4000/api/v1/repos?sync=false&limit=5', {
  credentials: 'include',
});
```

### `POST /api/v1/repos/sync`
Forces an immediate sync of the user's repository permissions from GitHub, then returns the updated repository list.

- **Expects from frontend:** `rs_session` cookie. No body needed.
- **Returns (`200`):** `{ repositories: [...] }` (same shape as `GET /api/v1/repos`).
- **Errors:** `401` not logged in.

```js
fetch('http://localhost:4000/api/v1/repos/sync', {
  method: 'POST',
  credentials: 'include',
});
```

---

## 4. Scan Findings (for Frontend)

### `GET /api/v1/scans/:scanId/findings`
Gets the details of one scan plus a paginated, filterable list of all its finding occurrences. Only works if the user has access to the repository (or is an owner of its organization).

- **Expects from frontend:**
  - `rs_session` cookie
  - **Path param:** `scanId` (valid UUID)
  - **Optional query params:**
    - `severity`: `"high"` | `"medium"` | `"low"`
    - `status`: `"open"` | `"resolved"` | `"unresolved"`
    - `tool`: string, length `1`–`50` (e.g. `"trivy"`, `"semgrep"`, `"gitleaks"`)
    - `page`: integer ≥ `1`, default `1`
    - `limit`: integer `1`–`200`, default `50`
- **Returns (`200`):**
  ```json
  {
    "scan": {
      "scan_id": "...",
      "repository_id": "...",
      "organisation_id": "... or null",
      "owner_name": "...",
      "repo_name": "...",
      "branch_name": "main",
      "commit_hash": "...",
      "commit_message": "... or null",
      "pushed_by": "... or null",
      "run_url": "... or null",
      "status": "completed",
      "issue_count": 0,
      "occurrence_count": 0,
      "high_count": 0,
      "medium_count": 0,
      "low_count": 0,
      "started_at": "...",
      "completed_at": "... or null"
    },
    "pagination": {
      "page": 1,
      "limit": 50,
      "total": 120,
      "total_pages": 3
    },
    "findings": [
      {
        "occurrence_id": "...",
        "issue_id": "...",
        "normalized_rule_id": "...",
        "file_path": "...",
        "start_line": 10,
        "end_line": 12,
        "start_column": 1,
        "end_column": 20,
        "severity": "high | medium | low",
        "title": "...",
        "message": "... or null",
        "status": "open | resolved | unresolved",
        "code_fingerprint": "... or null",
        "fingerprint": "... or null",
        "cross_scan_fingerprint": "... or null",
        "evidence": "... or null",
        "author_name": "... or null",
        "author_email": "... or null",
        "created_at": "...",
        "tools": ["trivy", "semgrep"]
      }
    ]
  }
  ```
- **Errors:** `400` invalid `scanId` or query params, `401` not logged in, `403` no access to repo, `404` scan not found.

```js
fetch(
  'http://localhost:4000/api/v1/scans/<scanId>/findings?severity=high&status=open&page=1&limit=50',
  { credentials: 'include' }
);
```

### `GET /api/v1/findings/:occurrenceId/ai-suggestion` *(Not implemented yet)*
Reserved placeholder endpoint for future AI fix suggestions.

- **Expects from frontend:**
  - `rs_session` cookie
  - **Path param:** `occurrenceId` (valid UUID)
- **Returns:** Always `501`:
  ```json
  {
    "status": "not_implemented",
    "occurrence_id": "...",
    "message": "AI suggestions endpoint is reserved for future implementation"
  }
  ```
- **Errors:** `400` invalid UUID, `401` not logged in.

---

## 5. Organization Owner Views (for Frontend)

Both endpoints require the logged-in user to have `role = 'owner'` for `:orgId`.

### `GET /api/v1/org/:orgId/overview`
Returns summary counts and every repository in the org with the latest scan per branch.

- **Expects from frontend:**
  - `rs_session` cookie
  - **Path param:** `orgId` (valid UUID)
- **Returns (`200`):**
  ```json
  {
    "organization": {
      "organisation_id": "...",
      "github_org_id": 67890,
      "name": "...",
      "created_at": "..."
    },
    "summary": {
      "total_repositories": 5,
      "scanned_repositories": 4,
      "high_count": 12,
      "medium_count": 30,
      "low_count": 8,
      "total_issues": 50
    },
    "repositories": [
      {
        "repository_id": "...",
        "github_repo_id": 123,
        "owner_name": "...",
        "name": "...",
        "default_branch": "main",
        "is_private": true,
        "latest_scans": [
          {
            "scan_id": "...",
            "branch_name": "main",
            "commit_hash": "...",
            "pushed_by": "... or null",
            "status": "completed",
            "run_url": "... or null",
            "high_count": 3,
            "medium_count": 5,
            "low_count": 1,
            "total_occurrences": 9,
            "started_at": "...",
            "completed_at": "... or null"
          }
        ]
      }
    ]
  }
  ```
- **Errors:** `400` invalid `orgId`, `401` not logged in, `403` not an org owner, `404` org not found.

```js
fetch('http://localhost:4000/api/v1/org/<orgId>/overview', {
  credentials: 'include',
});
```

### `GET /api/v1/org/:orgId/issues-by-developer`
Groups all `open` and `unresolved` findings (from the latest **completed** scan of each repo/branch in the org) by developer email. Sorted by highest `high_count`, then `total_count`.

- **Expects from frontend:**
  - `rs_session` cookie
  - **Path param:** `orgId` (valid UUID)
  - **Optional query params:**
    - `severity`: `"high"` | `"medium"` | `"low"`
    - `repositoryId`: valid UUID (filter to one repo)
- **Returns (`200`):**
  ```json
  {
    "organisation_id": "...",
    "developer_count": 2,
    "developers": [
      {
        "author_email": "dev@example.com",
        "author_name": "Dev Name",
        "high_count": 4,
        "medium_count": 2,
        "low_count": 1,
        "total_count": 7,
        "occurrences": [
          {
            "occurrence_id": "...",
            "issue_id": "...",
            "normalized_rule_id": "...",
            "scan_id": "...",
            "repository_id": "...",
            "repository_name": "...",
            "branch_name": "main",
            "commit_hash": "...",
            "pushed_by": "... or null",
            "file_path": "...",
            "start_line": 10,
            "end_line": 10,
            "severity": "high",
            "title": "...",
            "author_name": "...",
            "author_email": "...",
            "cross_scan_fingerprint": "... or null",
            "tools": ["gitleaks"]
          }
        ]
      }
    ]
  }
  ```
- **Errors:** `400` invalid `orgId` or query params, `401` not logged in, `403` not an org owner.

```js
fetch(
  'http://localhost:4000/api/v1/org/<orgId>/issues-by-developer?severity=high',
  { credentials: 'include' }
);
```

---

## 6. Scan Ingestion Endpoints (for GitHub Actions CI — NOT Frontend)

These endpoints are called by the GitHub Actions scanner runner, **not** by the web frontend. They require a real GitHub Actions OIDC token in `Authorization: Bearer <github-oidc-jwt>` (audience `OIDC_AUDIENCE`, default `https://api.releaseshield.io`). Repo, owner, branch, commit SHA, actor, and run ID are pulled automatically from the verified token.

### `POST /api/v1/scans/start`
Creates the org (if `is_org` is true), upserts the repo, and inserts a new scan with status `running`.

- **Optional JSON body:**
  - `default_branch`: string (1–255 chars)
  - `commit_message`: string (max 4000 chars)
  - `is_private`: boolean
  - `is_org`: boolean
- **Returns (`201`):** `{ scan_id, repository_id }`
- **Errors:** `400` invalid body, `401` missing/invalid OIDC token.

### `POST /api/v1/scans/:scanId/complete`
Saves all findings and occurrences for a `running` scan, marks previously open occurrences on the same repo/branch that are missing from this scan as `resolved`, closes issues with no open occurrences left, and marks the scan `completed`.

- **Path param:** `scanId` (valid UUID)
- **Required JSON body:**
  ```json
  {
    "issues": [
      {
        "normalized_rule_id": "string (required)",
        "severity": "high | medium | low (defaults to medium if invalid)",
        "title": "string (optional)",
        "description": "string (optional)",
        "occurrences": [
          {
            "file_path": "string (required)",
            "start_line": 10,
            "end_line": 12,
            "start_col": 1,
            "end_col": 5,
            "start_column": 1,
            "end_column": 5,
            "severity": "high | medium | low (defaults to medium if invalid)",
            "title": "string (required)",
            "message": "string | null (optional)",
            "description": "string | null (optional)",
            "code_fingerprint": "string | null (optional)",
            "fingerprint": "string | null (optional)",
            "cross_scan_fingerprint": "string | null (optional)",
            "evidence": "string | null (optional)",
            "author_name": "string | null (optional, max 255)",
            "author_email": "string | null (optional, max 255)",
            "tools": ["trivy"]
          }
        ]
      }
    ]
  }
  ```
  *(Each occurrence must have at least 1 tool name in `tools`.)*
- **Returns (`200`):** `{ scan_id, status: "completed", issue_count, occurrence_count, high_count, medium_count, low_count }`
- **Errors:** `400` invalid `scanId`/body, `401` bad OIDC token, `403` token repo doesn't match scan, `404` scan not found, `409` scan is no longer `running`.

### `POST /api/v1/scans/:scanId/fail`
Marks a `running` scan as `failed`.

- **Path param:** `scanId` (valid UUID)
- **Optional JSON body:** `{ error_message?: string (max 4000) }`
- **Returns (`200`):** `{ scan_id, status: "failed" }`
- **Errors:** `400` invalid `scanId`/body, `401` bad OIDC token, `403` token repo doesn't match scan, `404` scan not found, `409` scan is no longer `running`.

---

## Integration Notes for Current Frontend

1. **OAuth callback redirect mismatch:** `/api/v1/auth/github/callback` redirects to `${FRONTEND_URL}/dashboard` (path routing), while `packages/web-frontend/src/App.tsx` currently switches pages using hash routing (`#dashboard`, `#signin`).
2. **CLI pairing code API does not exist yet:** The backend has no endpoint for generating or validating a CLI code (the button in `DashboardPage.tsx` currently generates a random string on the client).
3. **Common error format:** Most failures return `{ "error": "..." }` (and Zod validation failures also include `details`). Unhandled errors return `500` `{ "error": "Internal server error" }`.
