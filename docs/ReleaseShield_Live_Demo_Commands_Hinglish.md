# ReleaseShield — Live Scanning, Backend & AI Remediation Guide (Hinglish)

> **Branch:** `feat/ai-remediation` | **Real Scanners:** `Trivy` + `Semgrep` + `Gitleaks` + **Gemini AI** + **GitHub Draft PR**

### Core Architecture Rules (Team & Mentors ko batane ke liye)
1. **On-Demand Single Issue:** Poore scan ke 50+ issues par ek saath AI nahi chalate — sirf jis **1 issue** par user click kare uska fix banta hai (fast + low cost).
2. **No Full Clone on Backend:** AI fix ke liye backend sirf **1 file** GitHub Contents API se laata hai (~200 ms) aur DB me cache karta hai.
3. **Cloud-Only Docker:** User ke laptop par Docker nahi chahiye — Scanning (`docker/scanner/Dockerfile`) aur Post-Fix PR Verification (`Option 1` Draft PR) dono **GitHub Actions Cloud Servers** par chalte hain. Hardened sandbox (`docker/sandbox.Dockerfile`) dedicated cloud workers / CLI ke liye ready hai.

---

## Phase 1: Setup & Server Start (Terminal 1)

### Step 1A: Core AI & Backend Build + DB Migrate + Automated Tests
```powershell
npm run build; npm --workspace @releaseshield/backend run build
npm --workspace @releaseshield/backend run migrate
npx vitest run test/unit/llm-client.test.ts test/unit/redactor.test.ts test/unit/patch-generator.test.ts test/backend/remediationService.test.ts test/integration/sandbox-patch.test.ts
```
- **Kya hota hai:** `@releaseshield/core` (AI engine) aur backend compile hote hain, Supabase ke `public` schema me saare 14 tables & constraints apply hote hain, aur `50` automated safety tests verify hote hain.
- **Frontend Replacement:** Yeh developer/CI deployment step hai — user ko UI me kuch nahi dikhta.

### Step 1B: Backend Server Start Karna
```powershell
npm --workspace @releaseshield/backend run dev
```
- **Kya hota hai:** Express API `http://localhost:4000` par start hota hai aur Supabase PostgreSQL se connect hota hai. Is terminal ko chalu rehne do.
- **Frontend Replacement:** Hosted backend API URL (e.g. `https://api.releaseshield.io`) jisse React app saare calls karta hai.

---

## Phase 2: Health, GitHub Login & Repo Sync (Browser + Terminal 2)

### Step 2: Server Health & DB Connection Check
```powershell
$ErrorActionPreference = "Stop"
Invoke-RestMethod http://localhost:4000/health
```
- **Kya hota hai:** Confirm karta hai ki server zinda hai aur `database: "connected"` hai.
- **Frontend Replacement:** Background API uptime check.

### Step 3: GitHub OAuth Login & Session Token
*(Pehle Chrome me open karke GitHub authorize karein: `http://localhost:4000/api/v1/auth/github`)*

```powershell
$TOKEN = (@'
import dotenv from 'dotenv';
dotenv.config({ path: 'packages/backend/.env' });
const { pool } = await import('./packages/backend/src/db/pool.js');
const { signSessionToken } = await import('./packages/backend/src/utils/jwt.js');
const res = await pool.query('SELECT user_id, github_user_id, username FROM users ORDER BY created_at DESC LIMIT 1');
const u = res.rows[0];
process.stdout.write(await signSessionToken({ userId: u.user_id, githubUserId: Number(u.github_user_id), username: u.username }));
await pool.end();
'@ | npx tsx -).Trim()

$HEADERS = @{ Authorization = "Bearer $TOKEN" }
Invoke-RestMethod http://localhost:4000/api/v1/auth/me -Headers $HEADERS
```
- **Kya hota hai:** GitHub OAuth user ko DB me save karta hai aur uska GitHub token AES-encrypt karke rakhta hai. PowerShell script testing ke liye matching JWT header banati hai aur `/auth/me` se profile check karti hai.
- **Frontend Replacement:** **"Continue with GitHub"** Login button (`rs_session` cookie automatically browser me set ho jaati hai) + Navbar me User Avatar & Organizations list.

### Step 4: GitHub Repositories & Permissions Sync
```powershell
$REPOS = Invoke-RestMethod "http://localhost:4000/api/v1/repos?sync=true" -Headers $HEADERS
$REPOS.repositories | ForEach-Object { "$($_.owner_name)/$($_.name) | role=$($_.role) | id=$($_.repository_id)" }
```
- **Kya hota hai:** GitHub se user ke saare accessible repos aur unke RBAC roles (`admin` / `write` / `read`) fetch karke Supabase me sync karta hai.
- **Frontend Replacement:** **Repositories Dashboard Screen** + **"Sync GitHub Repos"** refresh button.

---

## Phase 3: Real Scanning Pipeline (No Seeding!)

### Step 5: Real Repo Clone + Real Scanners (Trivy, Semgrep, Gitleaks) + Backend DB Ingestion
```powershell
$SCAN_DIR = Join-Path $env:TEMP ("rs-real-scan-" + [guid]::NewGuid().ToString("N").Substring(0,8))
git clone --depth 1 https://github.com/Krishna-1551/Explainable-AI-Rainfall-Prediction-model.git $SCAN_DIR
$COMMIT_SHA = (git -C $SCAN_DIR rev-parse HEAD).Trim()

# Real CLI scanners + 4-stage deduplication run karna:
node packages/cli/dist/index.js scan $SCAN_DIR --tools all --json

$env:REAL_SCAN_DIR = $SCAN_DIR
$env:REAL_COMMIT_SHA = $COMMIT_SHA

$SCAN_ID = (@'
import dotenv from 'dotenv';
dotenv.config({ path: 'packages/backend/.env' });
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
const { pool } = await import('./packages/backend/src/db/pool.js');
const { startScan, completeScan } = await import('./packages/backend/src/services/scanIngestion.js');

const scanDir = path.resolve(process.env.REAL_SCAN_DIR!);
const commitHash = process.env.REAL_COMMIT_SHA || 'HEAD';
const repoRes = await pool.query(
  `SELECT github_repo_id, owner_name, name, default_branch, is_private
   FROM repositories WHERE repository_id = '426ac81b-03fc-40e9-bfcd-223751836123'`
);
const repo = repoRes.rows[0];
const candidates = [
  'packages/core/src/cross_tool_deduplication/deduplicated_unique_issue_and_occurrences.json',
  'packages/core/dist/cross_tool_deduplication/deduplicated_unique_issue_and_occurrences.json',
];
const jsonPath = candidates.find((p) => existsSync(p));
if (!jsonPath) throw new Error('Deduplicated scanner output JSON not found');

const raw = JSON.parse(readFileSync(jsonPath, 'utf8'));
const issues = (raw.issues || []).map((iss: any) => ({
  ...iss,
  occurrences: (iss.occurrences || []).map((occ: any) => {
    let fp = String(occ.file_path || '');
    if (path.isAbsolute(fp)) fp = path.relative(scanDir, fp);
    return { ...occ, file_path: fp.replace(/\\/g, '/').replace(/^\.\//, '') };
  }),
}));

const claims = {
  githubRepoId: Number(repo.github_repo_id),
  githubOrgId: null,
  ownerName: repo.owner_name,
  repoName: repo.name,
  branchName: repo.default_branch || 'main',
  commitHash,
  pushedBy: repo.owner_name,
  githubRunId: `local-${Date.now()}`,
  runUrl: '',
};
const { scan_id } = await startScan(claims, {
  default_branch: repo.default_branch || 'main',
  is_private: repo.is_private,
  is_org: false,
});
await completeScan(scan_id, claims, { issues });
process.stdout.write(scan_id);
await pool.end();
'@ | npx tsx -).Trim()

Remove-Item -Recurse -Force $SCAN_DIR
Write-Host "Real Scan Ingested! SCAN_ID=$SCAN_ID" -ForegroundColor Green
```
- **Kya hota hai:** Asli repo clone hota hai, real **Trivy + Semgrep + Gitleaks** scan chal kar deduplication pipeline JSON banate hain, aur backend ke `startScan` + `completeScan` se real vulnerabilities Supabase DB me save hoti hain (koi fake/seed data nahi).
- **Frontend Replacement:** **Zero user button — 100% Automatic on `git push`!** Production me GitHub Actions workflow (`.github/workflows/releaseshield.yml`) cloud container me yahi CLI chalata hai aur OIDC token ke saath `/api/v1/scans/start` & `/complete` call karta hai.

### Step 6: Real Scan Findings Dekhna & Ek Issue Select Karna
```powershell
$FINDINGS_RES = Invoke-RestMethod "http://localhost:4000/api/v1/scans/$SCAN_ID/findings" -Headers $HEADERS
$FINDINGS_RES.findings | Select-Object occurrence_id, @{N='tools';E={$_.tools -join ','}}, severity, file_path, start_line, title | Format-Table -AutoSize

$PICKED = $FINDINGS_RES.findings | Where-Object { $_.tools -notcontains 'gitleaks' } | Select-Object -First 1
$OCC_ID = $PICKED.occurrence_id
Write-Host "Selected Real Finding: $OCC_ID -> $($PICKED.file_path):$($PICKED.start_line)" -ForegroundColor Cyan

$GITLEAKS_OCC = ($FINDINGS_RES.findings | Where-Object { $_.tools -contains 'gitleaks' } | Select-Object -First 1).occurrence_id
```
- **Kya hota hai:** DB se is scan ki saari real vulnerabilities fetch hoti hain aur unme se ek fixable finding (`$OCC_ID`) select hoti hai.
- **Frontend Replacement:** Scan row par click karne par khulne wali **Findings Table** (Severity / Tool / Status filters ke saath).

---

## Phase 4: Zero-Trust Security + AI Remediation Loop + Cloud Draft PR

### Step 7: Zero-Trust Gitleaks Secret Block Test (`422`)
```powershell
if ($GITLEAKS_OCC) {
  try {
    Invoke-RestMethod -Method Post -Uri "http://localhost:4000/api/v1/findings/$GITLEAKS_OCC/ai-suggestion" -Headers $HEADERS -ContentType "application/json" -Body '{"mode":"cloud"}'
  } catch {
    $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
    Write-Host "GITLEAKS BLOCKED (HTTP $([int]$_.Exception.Response.StatusCode)):" $reader.ReadToEnd() -ForegroundColor Yellow
  }
} else {
  Write-Host "No gitleaks secrets found in this repo scan." -ForegroundColor Green
}
```
- **Kya hota hai:** Gitleaks secret finding par backend turant `422 REDACTION_BLOCKED` return karta hai — secrets rotate karne hote hain, AI ko nahi bhejne.
- **Frontend Replacement:** Gitleaks finding par **"Generate AI Fix" button disabled** rehta hai aur warning banner dikhta hai.

### Step 8: Cache Check Before Generating
```powershell
Invoke-RestMethod "http://localhost:4000/api/v1/findings/$OCC_ID/ai-suggestion" -Headers $HEADERS
```
- **Kya hota hai:** Pehle DB check hota hai (`status: "not_generated", cached: False`).
- **Frontend Replacement:** **Finding Detail Drawer** kholte hi UI background me yeh `GET` check karta hai.

### Step 9: On-Demand AI Fix Generate Karna (Single Issue Only)
```powershell
$FIX = Invoke-RestMethod -Method Post -Uri "http://localhost:4000/api/v1/findings/$OCC_ID/ai-suggestion" -Headers $HEADERS -ContentType "application/json" -Body '{"mode":"cloud"}'
$FIX | Format-List
$PATCH_ID = $FIX.patch_id
```
- **Kya hota hai:** RBAC check → GitHub API se sirf **1 file** fetch → secret redaction → untrusted code isolation → `gemini-3.5-flash-lite` se JSON diff → header recount + `git apply --check` → Supabase me transactional save (`issues.status` untouched).
- **Frontend Replacement:** User **"Generate AI Fix"** button dabata hai → Diff Viewer, Explanation (`rationale`), aur Confidence `%` dikhta hai.

### Step 10: Instant DB Cache Hit Verify Karna
```powershell
Invoke-RestMethod "http://localhost:4000/api/v1/findings/$OCC_ID/ai-suggestion" -Headers $HEADERS | Format-List
```
- **Kya hota hai:** Dubara Gemini call nahi hota — seedha Supabase se `cached: True` return hota hai (`$0` LLM cost).
- **Frontend Replacement:** Teammate same finding dubara khole toh diff turant load ho jaata hai.

### Step 11: Human Approval Gate
```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:4000/api/v1/patches/$PATCH_ID/approve" -Headers $HEADERS
```
- **Kya hota hai:** Sirf `write`/`admin`/org `owner` user approve kar sakta hai — `human_approved = True` save hota hai.
- **Frontend Replacement:** **"Approve Fix"** button (read-only users ke liye disabled).

### Step 12: GitHub Draft PR Open Karna & Cloud CI Verify Poll Karna
```powershell
$PR = Invoke-RestMethod -Method Post -Uri "http://localhost:4000/api/v1/patches/$PATCH_ID/create-pr" -Headers $HEADERS -ContentType "application/json" -Body '{"draft":true}'
$PR | Format-List
Start-Process $PR.pr_url

Start-Sleep -Seconds 20
Invoke-RestMethod "http://localhost:4000/api/v1/patches/$PATCH_ID/verify-status" -Headers $HEADERS | ConvertTo-Json -Depth 5
```
- **Kya hota hai:** Memory me patch apply hota hai (`[REDACTED_*]` leakage aur file drift check ke saath), GitHub par nayi branch + **Draft PR** khulti hai, Chrome me PR open hoti hai, aur GitHub Actions Check Runs poll hokar `validation_runs` (`sandbox_mode: github_actions`) update hote hain.
- **Frontend Replacement:** **"Open Draft PR"** button → clickable PR link + auto-polling **CI Status Pill** (`Pending CI` → `Verified Safe` / `Failed`).

### Step 13: Demo Cleanup (Optional Reset)
```powershell
@'
import dotenv from 'dotenv';
dotenv.config({ path: 'packages/backend/.env' });
const { pool } = await import('./packages/backend/src/db/pool.js');
await pool.query(`DELETE FROM remediation_jobs WHERE repository_id = '426ac81b-03fc-40e9-bfcd-223751836123'`);
await pool.query(`DELETE FROM scans WHERE repository_id = '426ac81b-03fc-40e9-bfcd-223751836123'`);
await pool.query(`DELETE FROM issues WHERE repository_id = '426ac81b-03fc-40e9-bfcd-223751836123'`);
console.log('Scan and remediation rows cleaned up.');
await pool.end();
'@ | npx tsx -
```

---

## Frontend Integration Summary (Which Command Replaces What)

| PowerShell / CLI Action | Backend Endpoint / Service | Frontend UI Button / Screen |
| :--- | :--- | :--- |
| Browser OAuth URL + `$TOKEN` script | `GET /api/v1/auth/github` | **"Sign in with GitHub"** button (`rs_session` cookie auto-set) |
| `GET /api/v1/auth/me` | `GET /api/v1/auth/me` | **Navbar Profile Avatar & Org Switcher** |
| `GET /api/v1/repos?sync=true` | `GET /api/v1/repos?sync=true` | **Repositories Dashboard** + **"Sync Repos"** button |
| `cli scan` + `startScan` / `completeScan` | `POST /api/v1/scans/start` & `/:id/complete` | **Zero User Button — Auto on `git push`** via GitHub Actions |
| `GET /scans/$SCAN_ID/findings` | `GET /api/v1/scans/:scanId/findings` | **Findings Table** (click any scan row) |
| `POST .../ai-suggestion` (Gitleaks) | `POST /api/v1/findings/:occurrenceId/ai-suggestion` | **"Generate AI Fix" disabled** + warning banner (`422`) |
| `GET .../ai-suggestion` | `GET /api/v1/findings/:occurrenceId/ai-suggestion` | **Finding Detail Drawer** cache check on open |
| `POST .../ai-suggestion` (Cloud) | `POST /api/v1/findings/:occurrenceId/ai-suggestion` | **"Generate AI Fix"** button → Diff + Rationale + Confidence % |
| `POST /patches/$PATCH_ID/approve` | `POST /api/v1/patches/:patchId/approve` | **"Approve Fix"** button (`write`/`admin`/`owner` only) |
| `POST /patches/$PATCH_ID/create-pr` | `POST /api/v1/patches/:patchId/create-pr` | **"Open Draft PR"** button → GitHub PR link |
| `GET /patches/$PATCH_ID/verify-status` | `GET /api/v1/patches/:patchId/verify-status` | **Auto-Polling CI Status Pill** (`Pending CI` → `Verified Safe`) |
