<!-- Copyright (c) 2026 Frank Currie (frank@sfle.ca) -->

# Collector & Club Admin Guide

Each verified club runs in its own isolated workspace. Collectors and club admins only ever see swarms and members belonging to their own club.

## Collector workflow

1. **Sign in** at `/login` (email and password or Google Sign-In). New volunteers apply via `/register` and wait for approval from their club admin.
2. **Dashboard (`/dashboard`):** Shows **Available Swarms** in your club's service area and **My Assignments** for swarms you have claimed.
3. **Claiming:** Only one collector can claim a swarm at a time (concurrent clicks return HTTP `409 Conflict` to the second collector).
4. **Swarm list (`/swarmlist`):** Compact table view of club-scoped reports with status tracking and media preview.

![Collector dashboard showing available swarms and assignments](images/collector-dashboard-desktop.png)

## Club admin dispatch

Users with the `collector_admin` role see two extra controls:

- **Direct dispatch on `/dashboard`:** Choose an approved catcher from the **Catcher…** dropdown next to any available swarm and click **Assign**.
- **Collector administration (`/collector_admin`):** Review pending volunteer applications (with experience, equipment, and notes), approve or reject accounts, and view the club's active roster.

![Club admin dashboard with Claim and direct catcher Assign controls](images/club-admin-dashboard-desktop.png)

![Club admin pending collector approvals and active roster](images/club-admin-approvals-desktop.png)

## Multi-club isolation & site admin

- Regular collectors and club admins receive HTTP `403` when accessing another club's records or higher-privilege routes.
- Global `site_admin` accounts use `/admin` for cross-club operational counts and visit metrics, while platform owners use `/platform` (Google OAuth + `PLATFORM_ADMIN_EMAILS` allowlist) to verify new clubs and manage global switches.

![Site admin overview dashboard](images/site-admin-desktop.png)
