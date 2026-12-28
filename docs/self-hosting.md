<!-- Copyright (c) 2026 Frank Currie (frank@sfle.ca) -->

# Self-Hosting & Custom Infrastructure Guide

This guide covers all three ways to run BeeSwarmMap outside Cloud Run:

1. **Offline local stack** (`docker-compose.yml` with emulators) — works today, zero cloud account required.
2. **Hybrid production** (your own Docker host, VPS, or Kubernetes cluster pointing at GCP Firestore and Cloud Storage) — works today.
3. **Zero-GCP production** (PostgreSQL/SQLite + S3/MinIO) — exact architecture blueprint for adding non-GCP adapters.

> For a quick overview of all 37 environment variables, see [README.md](../README.md#environment-variables).

---

## 1. Offline local stack (emulators)

Use the repository's `docker-compose.yml` for local development, demos, or CI testing. No Google Cloud account or API keys are needed.

```bash
cp -r frontend/static backend/static
docker compose up -d --build

# Optional: seed 2 QA clubs (Toronto & Cape Town), 5 users, and 2 sample swarms
cd backend
FIRESTORE_EMULATOR_HOST=localhost:8081 GCP_PROJECT_ID=utba-swarmmap go run ./cmd/seed_e2e
```

Ports exposed locally:

- Backend: `http://localhost:8085`
- Frontend static assets: `http://localhost:8082`
- Firestore emulator: `localhost:8081`
- GCS emulator (`fake-gcs-server`): `localhost:4443`

> **Do not use the Firestore emulator or `fake-gcs-server` for production.** Neither enforces IAM, encryption-at-rest policies, backups, or V4 signed URL security.

---

## 2. Hybrid production (Docker host / VPS / Kubernetes + GCP data)

You can run the backend and frontend containers on any Linux server, VPS, or Kubernetes cluster while storing data in a dedicated Google Cloud project's Firestore database and private GCS bucket.

### Step A — Provision minimal GCP data resources

1. Create a GCP project (for example `myclub-swarmmap`).
2. Enable **Firestore** (Native mode) and **Cloud Storage**.
3. Create a private GCS bucket in your chosen region with:
   - **Uniform Bucket-Level Access (UBLA)** enabled
   - **Public Access Prevention** set to `enforced`
   - Lifecycle rules: delete `staging/` objects after 1 day, and swarm media after 30 days (or your club's retention period)
4. Create a least-privilege service account (for example `swarmmap-runtime@myclub-swarmmap.iam.gserviceaccount.com`) with:
   - `roles/datastore.user` (scoped via IAM condition to your database, such as `databases/(default)`)
   - `roles/storage.objectAdmin` (scoped to your bucket only)
   - `roles/iam.serviceAccountTokenCreator` (granted on **itself** so it can sign hour-aligned V4 GET URLs and POST upload policies)
5. Export a JSON key only if running outside GCP without Workload Identity Federation, store it with `chmod 0600` outside any git directory, and rotate it regularly. (Prefer Workload Identity Federation where your platform supports it.)

### Step B — Run with Docker Compose on a VPS

Create a `docker-compose.prod.yml` (do not commit secrets or key files):

```yaml
services:
  frontend:
    image: ghcr.io/YOUR_ORG/swarmmap-frontend:latest
    restart: unless-stopped
    environment:
      - PORT=8080
    ports:
      - "127.0.0.1:8082:8080"

  backend:
    image: ghcr.io/YOUR_ORG/swarmmap-backend:latest
    restart: unless-stopped
    environment:
      - PORT=8080
      - GCP_PROJECT_ID=myclub-swarmmap
      - FIRESTORE_DATABASE_ID=(default)
      - GCS_BUCKET_NAME=myclub-swarmmap-media
      - GOOGLE_APPLICATION_CREDENTIALS=/secrets/gcp-sa.json
      - FRONTEND_ASSETS_URL=https://assets.example.org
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

Generate a strong session key before starting:

```bash
export SESSION_SECRET="$(openssl rand -base64 32)"
docker compose -f docker-compose.prod.yml up -d
```

### Step C — Reverse proxy and TLS

Terminate HTTPS in front of both loopback ports (`127.0.0.1:8085` and `127.0.0.1:8082`) using Caddy, nginx, or Traefik:

- **HTTPS is mandatory**: session cookies are set with `HttpOnly; Secure; SameSite=Lax`, so browsers will refuse to send them over plain HTTP (except `localhost`).
- **Append `X-Forwarded-For` cleanly**: the backend reads the **rightmost** IP in `X-Forwarded-For` for per-IP rate limiting to prevent header spoofing. Configure your proxy to overwrite or append the real client IP without letting clients inject bogus rightmost entries.
- **Keep `/secrets/gcp-sa.json` read-only** and owned by the host root/deploy user (`0600` or `0440`).

Example `Caddyfile`:

```caddyfile
swarms.example.org {
    reverse_proxy 127.0.0.1:8085
}

assets.example.org {
    reverse_proxy 127.0.0.1:8082
}
```

### Step D — Running on Kubernetes (minimal outline)

- Build and push `backend/Dockerfile` and `frontend/Dockerfile` (both listen on container port `8080`).
- Mount your service-account key (or use Workload Identity Federation / External Secrets) at `/secrets/gcp-sa.json` with `readOnly: true`, and put `SESSION_SECRET` in a Kubernetes `Secret`.
- Set readiness probe `GET /readyz` on port `8080` and `minReplicas: 1` (or `0` with scale-to-zero if using Knative).
- Route `swarms.example.org` → `backend:8080` and `assets.example.org` → `frontend:8080` via your Ingress or Gateway API with TLS.

### Step E — Operational notes for hybrid self-hosting

- **Firestore composite indexes**: deploy `firestore.indexes.json` to your GCP project (`firebase deploy --only firestore:indexes` or `gcloud firestore indexes composite create`).
- **30-day TTL expiry**: enable a Firestore TTL policy on `swarms.expireAt` so old reporter contact details are removed automatically.
- **Optional features**: leave `GOOGLE_CLIENT_ID`, `MAPBOX_ACCESS_TOKEN`, `TURNSTILE_SITE_KEY`, `GITHUB_TOKEN`, and Vertex AI IAM unset if you do not need them. Password login, free OpenFreeMap/Nominatim maps, and the core swarm workflow work without them.

---

## 3. Zero-GCP production roadmap (PostgreSQL/SQLite + S3/MinIO)

Today, running **without** GCP in production is not supported out of the box because `backend/store` calls `cloud.google.com/go/firestore` and `cloud.google.com/go/storage` directly. The codebase already separates most persistence behind Go interfaces, so porting it is straightforward.

### Interfaces to implement

| Interface | File | Responsibility |
| --- | --- | --- |
| `store.Storer` | `backend/store/store.go` | Users, sessions, swarms, visit counters, and media upload |
| `store.OrgStorer` | `backend/store/organizations.go` | Club records, verification status, and service areas |
| `store.PlatformStorer` | `backend/store/platform.go` | Platform feature switches (`DisableAI`) and audit logs |
| `store.AggregateStorer` | `backend/store/aggregates.go` | Zero-PII daily geohash-4 counts (`k >= 3` heatmap) |
| `handlers.SignedPostPolicyGenerator` | `backend/handlers/uploads.go` | Presigned browser direct-upload policies (maps to S3 POST policy) |
| `handlers.MediaGetSigner` | `backend/handlers/uploads.go` | Hour-aligned presigned GET URLs for private media (maps to S3 presign GET) |

### Step 1 — Decouple `firestore.Update` from `handlers/`

Before writing a SQL adapter, remove the Firestore SDK type leak from `store.Storer`:

- `UpdateUser`, `UpdateSwarm`, and `MutateSwarm` currently accept/return `[]firestore.Update`.
- This forces `cloud.google.com/go/firestore` imports into:
  - `backend/handlers/admin.go`
  - `backend/handlers/swarm.go`
  - `backend/handlers/uploads.go`
  - `backend/handlers/e2e_lifecycle_test.go`
  - `backend/handlers/handlers_test.go`
  - `backend/service/service_test.go`
- Replace `[]firestore.Update` with a small backend-agnostic patch type (for example `type FieldPatch map[string]any` or explicit typed methods such as `SetSwarmStatus` and `AssignSwarm`). Keep the Firestore implementation translating that patch type internally.

### Step 2 — Map the 8 Firestore collections to SQL tables

| Firestore collection | Suggested SQL table | Key notes |
| --- | --- | --- |
| `swarms` | `swarms` | Index `(org_id, status)`, `(org_id, assigned_collector_id)`, and `expire_at`; store media URL lists as JSONB/JSON; run a periodic `DELETE FROM swarms WHERE expire_at < NOW()` job to replace Firestore TTL |
| `users` | `users` | Unique lowercase `email`; index `org_id`, `verification_token`, and `reset_token`; keep `token_version` integer |
| `sessions` | `sessions` | Needed only when `SESSION_SECRET` is unset (signed stateless cookies bypass this table) |
| `visits` | `daily_visits` | Replace the 10-shard `{YYYY-MM-DD}_shard_{0..9}` counters with a single `(day)` row using atomic `INSERT ... ON CONFLICT (day) DO UPDATE SET count = count + 1` |
| `organizations` | `organizations` | Unique `slug`; store `service_area`, `default_center`, and `intake_config` as JSONB/JSON |
| `platform` | `platform_config` | Single-row config table (`disable_ai`, etc.) |
| `audit_logs` | `audit_logs` | Append-only event log indexed by `created_at` |
| `swarm_aggregates` | `swarm_aggregates` | Primary key `(day, geohash4)` with atomic `reported` / `captured` increments — zero PII |

### Step 3 — Replace Cloud Storage with S3 / MinIO / Cloudflare R2

- Implement `UploadToGCS` (consider renaming to `UploadMedia`), `SignedPostPolicyGenerator`, and `MediaGetSigner` using `aws-sdk-go-v2/service/s3`.
- Keep the bucket **private** with hour-aligned presigned GET URLs so browser caching and privacy guarantees match the GCS implementation.
- Preserve the `staging/` prefix lifecycle rule (delete unconfirmed uploads after 1 day) and media retention rule (30 days).

### Step 4 — Select the backend at startup (`backend/main.go`)

- Add a `STORE_DRIVER` environment variable (default `firestore`) and `STORAGE_DRIVER` (default `gcs`) wired in `backend/main.go` lines 63–105.
- Update `backend/cmd/seed_e2e` to accept the same adapter interfaces so CI can run `e2e/full-lifecycle.spec.js` and `e2e/isolation.spec.js` against both Firestore and SQL drivers.

### Step 5 — Verify parity with the existing test suite

Any new adapter should pass:

1. `go test -race ./...` (including `handlers/batch_b_isolation_test.go`, `handlers/dispatch_test.go`, `handlers/e2e_lifecycle_test.go`, and `service/service_test.go`).
2. `E2E_EMULATOR_FULL=true npx playwright test -c e2e/playwright.config.js` (multi-role lifecycle, admin dispatch, cross-club isolation, and failure-mode resilience).
3. `scripts/staging-rate-limit-check.sh` against your running container.
