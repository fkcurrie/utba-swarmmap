<!-- Copyright (c) 2026 Frank Currie (frank@sfle.ca) -->

# Self-Hosting & Custom Infrastructure Guide

This guide covers every way to run **Bee Swarm Map** on your own infrastructure, what works today, and what is still being built.

| Option | Status today | Best for | External accounts needed |
| --- | --- | --- | --- |
| **1. Your own Google Cloud (Cloud Run)** | Supported | Production clubs wanting near-zero ops on GCP's free tier | GCP project |
| **2. Hybrid (Docker / VPS / Kubernetes + GCP data)** | Supported | Running the container on your own server while keeping Firestore & GCS | GCP project (data only) |
| **3. Local emulator stack (`docker-compose.yml`)** | Supported (dev/demos only) | Trying the app locally, demos, and automated testing | None |
| **4. Zero-GCP single container (SQLite + local disk)** | **Planned next** | Small clubs on a $5 VPS or Raspberry Pi with no cloud account | None |

> For the full list of environment variables, see [README.md](../README.md#environment-variables).

---

## Important: why the local emulators are not for production

`docker-compose.yml` uses the Firestore emulator and `fake-gcs-server` so anyone can run the app offline with zero setup. They are **intentionally limited to local testing and demos**:

- They do not enforce IAM authentication, encryption at rest, or V4 signed URL checks.
- Data is not backed up or durable across container upgrades.
- They are designed for developer machines, not public internet traffic.

If you want a **production** deployment with **zero Google Cloud account**, we are replacing that gap with a dedicated **SQLite + local disk** single-container mode (plus published container images on GHCR). See [Section 5](#5-zero-gcp-roadmap-sqlite--local-disk-and-postgresql--s3) below.

---

## 1. Your own Google Cloud project (Cloud Run)

This is the simplest production option today. Small and medium clubs generally stay inside Google Cloud's free tier with `max-instances=1` and `256Mi` memory.

1. Create a GCP project (for example `myclub-swarmmap`) and enable **Cloud Run**, **Artifact Registry**, **Firestore** (Native mode), **Cloud Storage**, and **Secret Manager**.
2. Create a private GCS bucket in your chosen region with:
   - **Uniform Bucket-Level Access (UBLA)** enabled.
   - **Public Access Prevention** set to `enforced`.
   - **Lifecycle rules**: delete `staging/` objects after 1 day, and swarm media after 30 days (or your club's retention period).
   - **CORS policy** (required for browser direct-to-GCS uploads via `POST /api/uploads/sign`):

   ```json
   [
     {
       "origin": ["https://swarms.example.org"],
       "method": ["POST", "GET", "HEAD", "OPTIONS"],
       "responseHeader": ["Content-Type", "ETag"],
       "maxAgeSeconds": 3600
     }
   ]
   ```

   Apply it with:

   ```bash
   gcloud storage buckets update gs://myclub-swarmmap-media --cors-file=cors.json
   ```

3. Deploy `firestore.indexes.json` from this repository (`firebase deploy --only firestore:indexes` or create the equivalent composite indexes in Cloud Console) and enable a **Firestore TTL policy** on `swarms.expireAt`.
4. Create a least-privilege runtime service account (for example `swarmmap-runtime@myclub-swarmmap.iam.gserviceaccount.com`) with:
   - `roles/datastore.user` (scoped via IAM condition to your database, such as `databases/(default)`).
   - `roles/storage.objectAdmin` (scoped to your bucket only).
   - `roles/iam.serviceAccountTokenCreator` granted on **itself** (required to sign V4 upload policies and short-lived GET URLs).
   - `roles/logging.logWriter`.
5. Store a strong `SESSION_SECRET` (`openssl rand -base64 32`) in Secret Manager, copy `frontend/static` into `backend/static`, and deploy `backend/Dockerfile` to Cloud Run (port `8080`, `--max-instances=1`, `--memory=256Mi`).
   - **One container is enough:** the backend image serves `/static/` directly when `FRONTEND_ASSETS_URL` is left unset. Only deploy `frontend/Dockerfile` separately if you want a dedicated asset domain or CDN.
6. Set `SITE_NAME`, `SITE_CONTACT_EMAIL`, `SITE_DSAR_EMAIL`, `CANONICAL_HOST=swarms.example.org`, `GCS_BUCKET_NAME`, `GCP_PROJECT_ID`, and `SEED_TEST_ORGS=false`.

---

## 2. Hybrid production (Docker host / VPS / Kubernetes + GCP data)

You can run the container on your own Linux server, VPS, or Kubernetes cluster while keeping Firestore and Cloud Storage in a GCP project. Follow steps 1–4 from Section 1 first to provision Firestore, the private GCS bucket (with CORS), indexes, TTL policy, and the runtime service account.

> **Pre-built GHCR images are not published yet.** Build directly from `backend/Dockerfile` (and optionally `frontend/Dockerfile`) from your checkout of this repository.

### Service account key permissions (non-root container)

If running outside GCP without Workload Identity Federation, mount a service-account JSON key read-only inside the container. The backend image runs as non-root **UID/GID `10001`** (`app:app`), so a host-root-only `0600` file will fail to load:

```bash
sudo install -o 10001 -g 10001 -m 0400 /path/to/gcp-sa.json /etc/swarmmap/gcp-sa.json
```

Prefer Workload Identity Federation where your platform supports it, and never commit key files to git.

### Docker Compose (single backend container serving static assets)

```bash
cp -r frontend/static backend/static
```

Create `docker-compose.prod.yml`:

```yaml
services:
  backend:
    build:
      context: ./backend
    restart: unless-stopped
    environment:
      - PORT=8080
      - GCP_PROJECT_ID=myclub-swarmmap
      - FIRESTORE_DATABASE_ID=(default)
      - GCS_BUCKET_NAME=myclub-swarmmap-media
      - GOOGLE_APPLICATION_CREDENTIALS=/secrets/gcp-sa.json
      - CANONICAL_HOST=swarms.example.org
      - SESSION_SECRET=${SESSION_SECRET}
      - SITE_NAME=My Club Swarm Map
      - SITE_CONTACT_EMAIL=swarms@example.org
      - SITE_DSAR_EMAIL=privacy@example.org
      - SEED_TEST_ORGS=false
    volumes:
      - /etc/swarmmap/gcp-sa.json:/secrets/gcp-sa.json:ro
    ports:
      - "127.0.0.1:8085:8080"
```

Generate a strong session key and start the container:

```bash
export SESSION_SECRET="$(openssl rand -base64 32)"
docker compose -f docker-compose.prod.yml up -d --build
```

### Reverse proxy and TLS

Terminate HTTPS in front of `127.0.0.1:8085` with Caddy, nginx, or Traefik:

- **HTTPS is mandatory:** session cookies use `HttpOnly; Secure; SameSite=Lax`, so browsers will not send them over plain HTTP outside `localhost`.
- **`X-Forwarded-For`:** the backend uses the **rightmost** IP in `X-Forwarded-For` for per-IP rate limiting. Configure your proxy to append the real client IP without allowing untrusted clients to spoof rightmost entries.

Example `Caddyfile`:

```caddyfile
swarms.example.org {
    reverse_proxy 127.0.0.1:8085
}
```

### Kubernetes outline

- Build and push `backend/Dockerfile` (container port `8080`) to your registry.
- Provide `SESSION_SECRET` from a Kubernetes `Secret` and mount the service-account key (or use Workload Identity Federation / External Secrets) read-only at `/secrets/gcp-sa.json`.
- Configure readiness probe `GET /readyz` on port `8080`.
- Expose `swarms.example.org` via your Ingress or Gateway API with TLS.

---

## 3. First admin account and current self-hosting caveats

- **Email delivery is not wired up yet:** there is currently no SMTP or transactional email integration in `backend/`. Password registration creates accounts with `emailVerified: false`, and password sign-in requires `emailVerified: true` (so verification and password-reset emails are not sent automatically).
- **Recommended way to create the first admin:**
  1. Configure Google OAuth (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL`) and set `PLATFORM_ADMIN_EMAILS=you@example.org`. Signing in via Google marks your account verified automatically and grants access to `/platform`.
  2. If you do not configure Google OAuth, register a password account and set `emailVerified: true` and `role: "site_admin"` (or `"collector_admin"` with your club's `orgID`) directly on the user document in Firestore.
- **Optional integrations:** `MAPBOX_ACCESS_TOKEN`, `TURNSTILE_SITE_KEY`, `GITHUB_TOKEN`, and Vertex AI IAM are all optional. OpenFreeMap/Nominatim maps and core swarm reporting work without them.

---

## 4. Local stack for development and demos (`docker-compose.yml`)

No cloud account or API keys are needed to run the app locally:

```bash
cp -r frontend/static backend/static
docker compose up -d --build

# Optional: seed 2 QA clubs (Toronto & Cape Town), 5 users, and 2 sample swarms
cd backend
FIRESTORE_EMULATOR_HOST=localhost:8081 GCP_PROJECT_ID=utba-swarmmap go run ./cmd/seed_e2e
```

Local ports:

- Backend: `http://localhost:8085`
- Frontend static assets: `http://localhost:8082`
- Firestore emulator: `localhost:8081`
- GCS emulator (`fake-gcs-server`): `localhost:4443`

---

## 5. Zero-GCP roadmap (SQLite + local disk, and PostgreSQL + S3)

Today, running **without** GCP in production is not supported out of the box because `backend/store` calls `cloud.google.com/go/firestore` and `cloud.google.com/go/storage` directly. The planned first zero-GCP target is a **single container using SQLite + local disk media storage** (with HMAC-signed media URLs served by Go), followed optionally by PostgreSQL + S3/MinIO/R2 for multi-replica associations.

### Interfaces to implement

| Interface | File | Responsibility |
| --- | --- | --- |
| `store.Storer` | `backend/store/store.go` | Users, sessions, swarms, visit counters, and media upload |
| `store.OrgStorer` | `backend/store/organizations.go` | Club records, verification status, and service areas |
| `store.PlatformStorer` | `backend/store/platform.go` | Platform feature switches (`DisableAI`) and audit logs |
| `store.AggregateStorer` | `backend/store/aggregates.go` | Zero-PII daily geohash-4 counts (`k >= 3` heatmap) |
| `handlers.SignedPostPolicyGenerator` | `backend/handlers/uploads.go` | Upload authorisation (direct POST policy or signed local upload token) |
| `handlers.MediaGetSigner` | `backend/handlers/uploads.go` | Short-lived signed GET URLs for private media |

### Implementation steps

1. **Decouple `firestore.Update` from `handlers/`:** replace `[]firestore.Update` on `UpdateUser`, `UpdateSwarm`, and `MutateSwarm` in `store.Storer` (currently imported by `handlers/{admin,swarm,uploads}.go` and three test files) with a backend-agnostic patch type.
2. **Map the 8 collections to SQL tables:**
   - `swarms` (indexes on `(org_id, status)`, `(org_id, assigned_collector_id)`, `expire_at`; JSON/JSONB media lists; periodic expiry cleanup job replacing Firestore TTL).
   - `users` (unique lowercase `email`; indexes on `org_id`, `verification_token`, `reset_token`; `token_version` integer).
   - `sessions` (used only when `SESSION_SECRET` is unset).
   - `daily_visits` (single row per day with atomic upsert, replacing the 10 sharded Firestore docs).
   - `organizations` (unique `slug`; JSON/JSONB `service_area`, `default_center`, `intake_config`).
   - `platform_config` (single-row config table).
   - `audit_logs` (append-only, indexed by `created_at`).
   - `swarm_aggregates` (primary key `(day, geohash4)` with atomic `reported` / `captured` increments — zero PII).
3. **Add local-disk media storage** (default for SQLite mode) storing files outside `/static/` behind HMAC-signed upload/download routes with the existing extension + magic-byte checks, plus periodic cleanup for unconfirmed `staging/` uploads and retention expiry.
4. **Select drivers at startup (`backend/main.go`)** via `STORE_DRIVER` (`firestore` | `sqlite`) and `STORAGE_DRIVER` (`gcs` | `local`), and publish official release images to GHCR (`ghcr.io/fkcurrie/utba-swarmmap-backend`) on release tags.
5. **Verify parity:** run `go test -race ./...`, `E2E_EMULATOR_FULL=true npx playwright test -c e2e/playwright.config.js`, and `scripts/staging-rate-limit-check.sh` against the new driver.
