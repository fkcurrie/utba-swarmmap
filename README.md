<!-- Copyright (c) 2026 Frank Currie (frank@sfle.ca) -->

# BeeSwarmMap

BeeSwarmMap is a multi-club web app for reporting and collecting bee swarms. Members of the public can report a swarm in seconds from a phone or desktop, with optional photos and video. Verified beekeeping clubs manage their own reports, assign catchers, and keep club data strictly separated.

Live platform: [https://www.beeswarmmap.org](https://www.beeswarmmap.org)  
Documentation: [docs.beeswarmmap.org](https://docs.beeswarmmap.org) ([Reporting](https://docs.beeswarmmap.org/reporting-a-swarm/) · [Club onboarding](https://docs.beeswarmmap.org/onboarding-a-club/) · [Collector & admin guide](https://docs.beeswarmmap.org/collector-and-admin-guide/) · [Self-hosting](https://docs.beeswarmmap.org/self-hosting/))

## Key features

- **Global live map (`/map`)**: Starts with a worldwide view and plots verified clubs alongside swarm pins. Uses MapLibre GL JS with free OpenFreeMap tiles by default, and optionally supports Mapbox GL JS v3, Geoapify, or Nominatim for geocoding.
- **Public swarm reporting**: Mobile-friendly report modal with manual pin placement fallback if location permission is denied, plus optional photo and video uploads.
- **Pre-submit wasp and lookalike check (`POST /api/media/classify`)**: Optional non-blocking Vertex AI Gemini check (`GEMINI_VISION_MODEL`, default `gemini-4-neon`) that warns reporters when a photo looks like wasps, hornets, or bumblebees while respecting each club's `DisableGlobalAI` opt-out and the platform `DisableAI` switch.
- **Multi-club isolation**: Every swarm report, user, and session carries an `orgID`. Club admins (`collector_admin`) and catchers (`collector`) see only their own club's data.
- **Admin-to-catcher dispatch**: Club and site admins can assign and reassign open or claimed reports to approved catchers in the same club from `/dashboard` (`POST /assign_swarm` with `collectorID`), or unassign them.
- **Privacy-preserving global heatmap (`GET /api/stats/heatmap`)**: Publishes zero-PII integer counts aggregated by coarse geohash-4 cells with `k >= 3` suppression and `Cache-Control: public, max-age=900`.
- **Self-service club applications**: Clubs can apply via the landing page (`POST /api/organizations/apply`). Platform admins review and verify clubs on `/platform` (Google OAuth only, gated by `PLATFORM_ADMIN_EMAILS`).
- **Regional hosting and country pods**: Supports three macro-regions (`nam`, `eur`, `apj`) plus isolated single-project country pods (for example South Africa `db-za` / `swarmmap-c-za` in `africa-south1`).
- **Security hardening**: HttpOnly/Secure signed sessions with `token_version` revocation, CSRF protection on mutating routes, per-IP rate limits, `X-Forwarded-For` rightmost-IP extraction, Uniform Bucket-Level Access (UBLA) private GCS buckets with hour-aligned V4 signed GET URLs, 30-day TTL expiry, and 10-shard daily visit counters.

## Architecture

```text
/backend               Go API, auth, templates, store (Firestore + GCS), and CLI tools
  /cmd/seed_e2e        CLI-only E2E seeder (refuses production unless emulator/staging flags are set)
  /handlers            HTTP handlers (public map, auth, admin dispatch, stats, species check, platform)
  /i18n                Embedded message catalogues (en.json)
  /media               Image resizing and validation
  /models              Domain models (SwarmReport, User, Session, Organization, aggregates)
  /orgs                Country-to-region routing and pure-Go geohash-4 encoding
  /releasenotes        Embedded release notes loader and monthly grouping
  /service             Swarm listing, scoping, and privacy-stripping service layer
  /store               Firestore, GCS, signed media URL, and aggregate store implementations
  /templates           Server-rendered HTML templates (Bootstrap 5)
/frontend              Lightweight Go static-asset server
  /static/js           helpers.js (unit-tested pure helpers) and main.js
/e2e                   Playwright E2E, WCAG 2.1 AA axe-core, resilience, isolation, and device matrix
/scripts               smoke-check-release.sh, staging-rate-limit-check.sh, and gemini-qa/
/.github/workflows     CI, staging QA, canary promotion, country pod provisioning, and live-pod canary
```

## Tech stack

- **Backend**: Go (standard library `net/http`, `html/template`, `log/slog`)
- **Frontend**: Go static server, HTML, CSS, vanilla JavaScript, Bootstrap 5, Chart.js, MapLibre GL JS (or optional Mapbox GL JS v3)
- **Database and storage**: Google Cloud Firestore (Native mode) and Google Cloud Storage (private, UBLA + public access prevention enforced)
- **Optional AI**: Vertex AI Gemini (`gemini-4-neon` default; Gemini 4.0+ minimum floor)
- **CI and testing**: GitHub Actions, Go `-race` tests (`>= 55%` coverage floor), `node --test`, Playwright (Desktop Chrome, iPhone 15 WebKit, Pixel 7, plus iPhone SE and iPad pre-GA), `@axe-core/playwright`, `gosec`, `govulncheck`, Trivy, Opengrep, `shellcheck`, `hadolint`, `yamllint`, `markdownlint`, `actionlint`, and `commitlint`

## Running locally

The local stack uses Docker Compose with the Firestore emulator (`localhost:8081`) and `fake-gcs-server` (`localhost:4443`). No Google Cloud account or API keys are required.

### Prerequisites

- [Docker](https://www.docker.com/) with Docker Compose
- [Go](https://go.dev/) (matching `backend/go.mod`) and Node.js 24+ (for JS tests and Playwright)

### Start the stack and seed test clubs

```bash
cp -r frontend/static backend/static
docker compose up -d --build

# Seed two verified QA clubs (Toronto and Cape Town), 5 users, and 2 sample swarms
cd backend
FIRESTORE_EMULATOR_HOST=localhost:8081 GCP_PROJECT_ID=utba-swarmmap go run ./cmd/seed_e2e
```

Open:

- Landing page: [http://localhost:8085](http://localhost:8085)
- Live map: [http://localhost:8085/map](http://localhost:8085/map)
- Sign in: [http://localhost:8085/login](http://localhost:8085/login)
- Static assets server: [http://localhost:8082](http://localhost:8082)

Default emulator credentials seeded by `backend/cmd/seed_e2e` (override with `E2E_SEED_PASSWORD`):

| Email | Role | Club |
| --- | --- | --- |
| `qa-site-admin@example.org` | `site_admin` | All clubs (`/admin`; `/platform` requires Google OAuth) |
| `qa-admin-a@example.org` | `collector_admin` | `qa-club-a` (Toronto) |
| `qa-collector-a@example.org` | `collector` | `qa-club-a` (Toronto) |
| `qa-admin-b@example.org` | `collector_admin` | `qa-club-b` (Cape Town) |
| `qa-collector-b@example.org` | `collector` | `qa-club-b` (Cape Town) |

Password for emulator accounts: `QaTestPassword123!`.

### Run tests locally

```bash
# Backend unit, race, and coverage check (CI enforces >= 55%)
cd backend && go vet ./... && go test -race -cover ./...

# Frontend and QA runner unit tests (zero extra npm dependencies)
node --test "frontend/static/js/*.test.js" "scripts/gemini-qa/*.test.mjs"

# Full Playwright suite against the running local emulator stack
npm ci
npx playwright install --with-deps chromium webkit
DEPLOYED_URL=http://localhost:8085 E2E_EMULATOR_FULL=true npx playwright test -c e2e/playwright.config.js
```

## Deploying on your own infrastructure

**Yes, you can deploy BeeSwarmMap yourself**, with one important distinction:

- **Your own Google Cloud project (fully supported today)**: Fork this repository and deploy both Docker images to Cloud Run with your own Firestore database, Cloud Storage bucket, secrets, and `SITE_*` branding variables. Free-tier quotas cover small and medium clubs when running `max-instances=1` and `256Mi`.
- **Your own Docker host, VPS, or Kubernetes cluster (hybrid today)**: The backend and frontend are standard container images, so you can run them anywhere.
  - For **local development or demos**, `docker-compose.yml` is completely self-contained (Firestore emulator + `fake-gcs-server`).
  - For **production outside Cloud Run**, you can run the containers on your own server or Kubernetes cluster while pointing them at a GCP Firestore database and GCS bucket via Application Default Credentials.
  - **Zero-GCP production** (for example PostgreSQL/SQLite + S3/MinIO) is **not supported out of the box yet**: `backend/store` currently depends directly on `cloud.google.com/go/firestore` and `cloud.google.com/go/storage`. Adding database and object-storage adapters behind `store.Storer` would remove that dependency.

See [docs/self-hosting.md](docs/self-hosting.md) for the full hybrid Docker/VPS/Kubernetes guide and the zero-GCP adapter blueprint (exact interfaces, `firestore.Update` decoupling points, and all 8 collection-to-SQL table mappings).

### Minimal Google Cloud deployment checklist

1. Create a GCP project, enable Cloud Run, Artifact Registry, Firestore (Native mode), Cloud Storage, and Secret Manager.
2. Create a private GCS bucket with Uniform Bucket-Level Access and public access prevention enforced.
3. Grant a dedicated least-privilege runtime service account access to that Firestore database, that bucket (`roles/storage.objectAdmin`), self-only `roles/iam.serviceAccountTokenCreator` (for V4 signed GET URLs), and `roles/logging.logWriter`.
4. Build and deploy `frontend/` first, then build and deploy `backend/` with `FRONTEND_ASSETS_URL`, `GCP_PROJECT_ID`, `GCS_BUCKET_NAME`, `SESSION_SECRET`, and your `SITE_*` branding variables.
5. Configure optional services only as needed: Google OAuth (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL`, `PLATFORM_ADMIN_EMAILS`), Cloudflare Turnstile, Mapbox or Geoapify, GitHub feedback issues, and Vertex AI (`roles/aiplatform.user`).

### Manual Cloud Run commands

```bash
# 1. Deploy the static frontend service
cd frontend
docker build -t REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/frontend:latest .
docker push REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/frontend:latest
gcloud run deploy swarmmap-frontend \
  --image REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/frontend:latest \
  --platform managed --region REGION --allow-unauthenticated

# 2. Deploy the backend service (set FRONTEND_ASSETS_URL to the frontend URL above)
cd ../backend
docker build -t REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/backend:latest .
docker push REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/backend:latest
gcloud run deploy swarmmap-backend \
  --image REGION-docker.pkg.dev/PROJECT_ID/swarmmap-repo/backend:latest \
  --platform managed --region REGION --allow-unauthenticated \
  --min-instances=0 --max-instances=1 --memory=256Mi --cpu=1 --cpu-throttling \
  --set-env-vars="GCP_PROJECT_ID=PROJECT_ID,GCS_BUCKET_NAME=BUCKET_NAME,FRONTEND_ASSETS_URL=https://FRONTEND_URL"
```

## Environment variables

Every `os.Getenv` / `getEnv` variable read by `backend/main.go` and `backend/handlers/` is listed below. CI checks that new variables are documented here.

### Core and infrastructure

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port for the backend server (`8085` in `docker-compose.yml`). |
| `GCP_PROJECT_ID` | `utba-swarmmap` | GCP project hosting Firestore and Cloud Storage. |
| `FIRESTORE_DATABASE_ID` | `(default)` | Named Firestore database ID (for example `db-za` for an isolated country pod). |
| `GCS_BUCKET_NAME` | `utba-swarmmap-media` | Private GCS bucket for swarm photos and videos. |
| `FRONTEND_ASSETS_URL` | `""` | Base URL for the standalone frontend static-asset server. |
| `CANONICAL_HOST` | `""` | Enforces 301 canonical host redirect (for example `www.beeswarmmap.org`). |
| `REGION_HOST_NAM` | `""` | Regional redirect target host for North America (`nam`). |
| `REGION_HOST_EUR` | `""` | Regional redirect target host for Europe (`eur`). |
| `REGION_HOST_APJ` | `""` | Regional redirect target host for Asia-Pacific (`apj`). |
| `SEED_TEST_ORGS` | `false` | When `true`, seeds the 3 regional test clubs on startup (keep `false` on public pods). |
| `FIRESTORE_EMULATOR_HOST` | `""` | Points Firestore client at a local emulator (for example `localhost:8081`). |
| `STORAGE_EMULATOR_HOST` | `""` | Points Storage client at a local emulator (for example `localhost:4443`). |

### Auth, security, and anti-abuse

| Variable | Default | Purpose |
| --- | --- | --- |
| `SESSION_SECRET` | `""` | Primary HMAC key for signed `HttpOnly` `Secure` session cookies (recommended 32+ bytes). |
| `SESSION_SECRET_PREVIOUS` | `""` | Optional previous key for zero-downtime secret rotation. |
| `GOOGLE_CLIENT_ID` | `""` | Google OAuth 2.0 client ID. |
| `GOOGLE_CLIENT_SECRET` | `""` | Google OAuth 2.0 client secret. |
| `GOOGLE_REDIRECT_URL` | `""` | OAuth callback URL (`https://YOUR_HOST/auth/google/callback`). |
| `PLATFORM_ADMIN_EMAILS` | `""` | Comma-separated emails allowed onto `/platform` (requires Google OAuth login). |
| `TURNSTILE_SITE_KEY` | `""` | Optional Cloudflare Turnstile public site key for bot protection. |
| `TURNSTILE_SECRET_KEY` | `""` | Optional Cloudflare Turnstile server secret key. |

### Branding and contact

| Variable | Default | Purpose |
| --- | --- | --- |
| `SITE_NAME` | `SwarmMap` | Application display name. |
| `SITE_TAGLINE` | (built-in) | Short subtitle shown in page metadata and headers. |
| `SITE_ORIGIN_LABEL` | (built-in) | Footer attribution label. |
| `SITE_CONTACT_EMAIL` | (built-in) | Public contact address (for example `contact@beeswarmmap.org`). |
| `SITE_DSAR_EMAIL` | `SITE_CONTACT_EMAIL` | Privacy / data-subject request address displayed on `/privacy`. |
| `SITE_DEFAULT_LAT` | (built-in) | Default map centre latitude. |
| `SITE_DEFAULT_LNG` | (built-in) | Default map centre longitude. |
| `SITE_DEFAULT_ZOOM` | (built-in) | Default map zoom level. |

### Maps, feedback, and optional AI

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAPBOX_ACCESS_TOKEN` | `""` | Optional Mapbox token for tiles and geocoding (falls back to free OpenFreeMap / Nominatim). |
| `GEOAPIFY_API_KEY` | `""` | Optional Geoapify API key for geocoding fallback. |
| `GEOIP_CITY_DB_PATH` | `""` | Optional path to an offline MaxMind GeoLite2 City `.mmdb` file for anonymous Country/Region/City counters (no raw IPs stored). |
| `GEOIP_ASN_DB_PATH` | `""` | Optional path to an offline MaxMind GeoLite2 ASN `.mmdb` file for anonymous ISP counters (no raw IPs stored). |
| `RESEND_API_KEY` | `""` | Optional Resend API key for 1-click reporter email confirmation links. |
| `EMAIL_FROM` | `""` | Verified sender address used with `RESEND_API_KEY` (for example `noreply@beeswarmmap.org`). |
| `TWILIO_ACCOUNT_SID` | `""` | Optional Twilio Account SID for carrier/line-type phone lookup (`voip` flagging and invalid-number checks). |
| `TWILIO_AUTH_TOKEN` | `""` | Optional Twilio Auth Token paired with `TWILIO_ACCOUNT_SID`. |
| `TWILIO_VERIFY_SERVICE_SID` | `""` | Optional Twilio Verify Service SID for adaptive SMS OTP checks on higher-risk reports (no photo, VoIP, or possible duplicate). |
| `GITHUB_TOKEN` | `""` | Optional GitHub token used to file structured issues from in-app feedback. |
| `GITHUB_REPO` | `fkcurrie/utba-swarmmap` | Repository where feedback issues are created. |
| `GEMINI_PROJECT_ID` | `gca-gke-2025` | GCP project used for Vertex AI Gemini calls (via ADC / workload IAM). |
| `GEMINI_MODEL` | `gemini-4-neon` | Vertex AI Gemini model for feedback tidying (Gemini 4.0+ minimum floor). |
| `GEMINI_VISION_MODEL` | `GEMINI_MODEL` | Vertex AI Gemini model for optional pre-submit wasp/honeybee photo checks. |
| `GEMINI_LOCATION` | `global` | Vertex AI location (`global` required for `gemini-4-neon`). |
| `MAX_AI_SPECIES_CHECKS_PER_DAY` | (built-in) | Optional daily cap on pre-submit AI species photo checks. |

## Quality assurance and CI/CD workflows

All workflows live under `.github/workflows/`:

| Workflow | Purpose |
| --- | --- |
| `pr-checks.yaml` | Blocks PRs on Go (`gofmt`, `go vet`, `-race`, `>= 55%` coverage, `gosec`, `govulncheck`), JS (`node --test`, ESLint, Prettier, HTMLHint, Stylelint, `npm audit`), infra/security (secret scan, Opengrep, Trivy, `actionlint`, `yamllint`, `markdownlint`, `shellcheck`, `hadolint`, `misspell`, `commitlint`), **README env-var parity check**, and multi-device Playwright (`desktop-chrome`, `iphone-15` WebKit, `pixel-7` + `axe-core` + resilience + unmocked Docker emulator E2E). |
| `e2e-startup.yaml` | Verifies full `docker compose` startup and core HTTP health routes on PRs. |
| `deploy.yml` | Builds and deploys to Cloud Run on pushes to `main` (staging) and `v*` tags, with smoke checks and automatic rollback on failure. |
| `staging-qa.yml` | Runs after `Deploy to Cloud Run` succeeds on `main` (and manually): 5-device Playwright matrix (`FULL_DEVICE_MATRIX=true`), bounded `scripts/staging-rate-limit-check.sh`, and `scripts/gemini-qa/run.mjs` (Pass 2 double-check on any `CRITICAL`/`HIGH` finding). Opens/updates a deduplicated `qa-report` GitHub Issue. |
| `promote-release.yml` | Requires the `qa-gate` check to pass (or explicit logged `override_qa_gate`), runs a pre-promotion Trivy gate, and rolls out via canary across `NAM -> EUR -> APJ -> Core + ZA`. |
| `prod-canary.yml` | Runs every 6 hours across all 6 live pods (`www.`, `ca.`, `be.`, `sg.`, `staging.`, `swarmmap-c-za`), with daily internal link integrity and TLS certificate expiry checks. |
| `provision-country-pod.yml` | Provisions isolated single-project country pods (`db-<cc>`, media bucket, and Cloud Run service). |
| `nightly-scan.yml` | Scheduled `govulncheck`, `npm audit`, Trivy filesystem, and Opengrep scans. |
| `draft-release-notes.yml` / `release-please.yml` | Release drafting and automated release PRs. |

## Keeping this README current

- Every PR should follow `.github/pull_request_template.md` and check whether `README.md` needs updating.
- `PR Checks/General & Infrastructure` fails automatically if a backend environment variable read via `os.Getenv` / `getEnv` is missing from `README.md`, and warns when `backend/main.go`, `docker-compose.yml`, or `.github/workflows/*` change without a `README.md` update.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
