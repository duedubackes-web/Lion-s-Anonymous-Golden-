# AURION — Cross-platform defense roadmap

## Architecture

AURION is split into a local endpoint agent and a cloud control plane. The local agent owns device inspection and enforcement; the cloud console stores only explicitly approved, minimized reports. A browser page is never treated as an endpoint sensor.

## Current baseline

- Linux: bounded file triage, endpoint inventory, YARA opt-in, Guardian polling, maintenance inspection, SHA-256 integrity manifests, reversible quarantine and Android ADB metadata collection.
- Android: owner-authorized ADB/bugreport inspection. This is not a mobile antivirus and does not bypass Android sandboxing.
- Windows: native endpoint agent is not yet implemented. Do not label Windows as protected until process, filesystem, event-log and Defender integration have been implemented and tested.
- Cloud: static HTML console; it does not remotely scan devices or receive telemetry by itself.

## Browser cache maintenance

`aurion_browser_cache.py` inventories only allowlisted cache folders for Chrome, Chromium, Brave and Edge on Linux. It never touches cookies, passwords, history, extensions, bookmarks, sessions or profile databases. Applying a plan requires the browser to be closed and the exact confirmation token. Files are moved to a private recoverable quarantine, not permanently deleted.

## Server maintenance

Server cache cleanup is intentionally report-only until the operator identifies the exact service, cache path, retention policy, backup and maintenance window. Blind deletion of Redis, database, package, CDN or application caches can cause downtime or data loss. AURION should first inspect service health and produce a change plan.

## Performance optimization

The optimizer should measure CPU load, thermal state, memory pressure, disk pressure and top resource consumers, then recommend reversible user-level changes. It must not overclock, undervolt, change kernel governors, kill processes, disable security controls or drop kernel caches automatically. Linux page cache is useful memory, not junk.

## Cloud deployment

Vercel Hobby team was detected. Linking the GitHub repository requires the Vercel GitHub App to be installed and granted access to this repository. The attempted project creation was rejected because that integration is not installed. No paid plan or custom domain was purchased. After the user connects the GitHub integration, create a static project rooted at `web/`; the free `*.vercel.app` hostname can be used before buying a domain.

## Release gates

1. All CI tests pass on supported Python versions.
2. Local endpoint agent remains read-only by default.
3. Cleanup is dry-run first, allowlisted, reversible and user-approved.
4. Cloud reports are minimized, authenticated and encrypted in transit.
5. Platform support is declared only after native tests on that OS.
