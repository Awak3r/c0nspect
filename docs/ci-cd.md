# CI/CD: GitHub Actions → GHCR → Infinix release gate

Repository: <https://github.com/Awak3r/c0nspect>. Workflow: `.github/workflows/ci.yml`.

**CI only. Production activation is blocked.** A full run on `main` can publish and test a candidate, but **Deploy production must fail**. A verified backup of the live Infinix installation is mandatory and unavailable to this workflow. No backup is created, scheduled or accepted on the strength of a flag. There is no SSH or installation step. Do not retry an old VPS workflow: it runs the code of that older commit.

## Normal updates

Keep updates (including remote MCP) in the committed Actions → GHCR → `deploy/release.py` path. Never compensate for a blocked release with SSH/SCP, a locally built binary, an old volume, or a tag-based deployment.

### Local gate: syntax and formatting, not a CI rehearsal

Run `python3 .github/scripts/preflight.py` from the checkout, review the diff, explicitly stage intended paths, then commit/push when authorized. The script checks Git whitespace, Go formatting, Python AST and JSON syntax. It covers staged blobs, working changes, untracked source and outgoing commits against the **locally known upstream**. It is read-only and makes no network requests; use `--base REF` for a different local baseline. Without an upstream it reports a HEAD fallback, so outgoing-commit coverage then requires an explicit base. Fetch separately when needed; the script never fetches or autoformats.

Do **not** start Docker/PostgreSQL, run all Go race tests/vet/build, all deployment tests or image smoke as an additional release prerequisite. Those are CI gates below. Use a small targeted local test when reproducing/fixing a bug, and reserve a full disposable rehearsal for an explicit request or a failure that requires it. Missing local Docker/DB is not a reason to delay a push or invent a manual server deployment.

If the unchanged tree already passed its local gate during the implementation task, do not repeat it when the user says “deploy”. Reuse a completed Actions run only for its exact SHA; a previous green revision never validates new code. After an authorized push, find the run by commit SHA and watch it through completion. Report **pushed**, **CI passed**, and **production healthy** as separate facts. If a job fails, inspect that job and reproduce/rerun the relevant failure instead of launching every local suite again.

### CI: complete checks once, in the supported environment

On each push/PR, **Checks** always runs. A small **Plan image and release** job runs alongside it and decides whether image/release work is necessary. For application/deployment changes, Actions retains the two expensive paths in parallel (image waits only for the planner, not for Checks):

1. **Checks:** formatting, vet, race tests against disposable PostgreSQL 17, all Go entrypoints, Python deployment/transport tests, and OpenAPI JSON parsing. Production credentials/database are never used for tests.
2. **Image:** builds and loads `linux/amd64` using Docker Buildx, publishes `ghcr.io/awak3r/c0nspect:<full-commit-sha>` on main, then smoke-tests that same image with disposable PostgreSQL 17. The smoke check enables remote MCP and verifies readiness, OAuth discovery, canonical issuer/resource/endpoints, PKCE S256, and an unauthenticated `POST /mcp` returning `401` with its discovery challenge. It uses random test credentials, a temporary Docker network and only loopback port 18080; containers/network are cleaned even on failure. No production configuration or data is used. Chromium then uses the same disposable app to sign in, import a note, copy its public link via the native clipboard, read the note anonymously, and verify that the trash icon opens confirmation without deleting. A failed smoke check blocks deployment even if the image was already published. Both build layers and the Go compiler cache survive ephemeral runners. Only Go source/embedded assets and module metadata enter the build context.

### One image, two binaries

The Dockerfile builds `./cmd/conspect` twice from the same checkout. The `linux/amd64` entrypoint stays `/usr/local/bin/conspect`. The image also carries `/opt/conspect/android-arm64/conspect` built with `GOOS=android GOARCH=arm64 CGO_ENABLED=0 -buildmode=pie`. This is a Termux payload, **not** a Linux arm64 image. No separate MCP binary, package, or mutable phone tag is published.

Before smoke, `.github/scripts/verify_infinix.py`:

1. On a main push or main dispatch, requires Buildx's `sha256` digest and pulls `ghcr.io/awak3r/c0nspect@sha256:…` using the runner's GHCR login. A missing digest or failed pull is fatal. Only unpublished PR and non-main dispatch builds use the locally loaded SHA tag.
2. Checks the OCI revision label against the full workflow SHA, creates a stopped container without pulling again and extracts the phone executable into a disposable runner directory. `readelf` checks ELF64/AArch64, DYN and `/system/bin/linker64`; `go version -m -json` checks the entrypoint, Android, arm64, PIE and disabled cgo. CI logs the binary SHA-256, removes the container and discards the file. The checksum is diagnostic, not authority to deploy.
3. Passes that same image reference to the PostgreSQL/MCP/Chromium smoke test. Smoke executes the Linux binary, **not Android**. Neither passing smoke nor publishing the digest proves a phone restart or public readiness.

Only after Image and Checks succeed does the main-only `production` job invoke `deploy/release.py infinix` with this digest and revision. It rejects invalid references and then stops at the mandatory backup gate with nonzero status, before reading credentials or touching either host. No successful deployment is recorded. Keep the whole main pipeline serialized; PRs never deploy. The timings job reports checks, build, verification and smoke, not phone downtime.

### Docs-only fast path: prove it or build

`.github/scripts/plan_ci.py` may skip **only Image and Deploy**, never Checks. Its exact allowlist is `README.md`, `AGENTS.md`, `DESIGN.md`, `PRODUCT.md`, `SPEC.md`, `docs/ci-cd.md`, `docs/MCP.md`, and `docs/performance.md`. There is no workflow-level `paths-ignore` or blanket `*.md` exception: Markdown under `internal/` can be embedded application input. Any unknown path, executable/symlink/type change, mixed change or inspection error requires the full path. The plan prints `build_image` and a short reason; unavailable job outputs never authorize skipping.

- **PR:** compare the complete diff from its merge base, not just the last commit; no production metadata is needed.
- **Main push:** compare the current SHA against the latest recorded **production deployment**, which must have a successful latest status and an ancestor SHA. The planner reads GitHub deployment metadata with `deployments: read`; it does not connect to the VPS. It never falls back to an older success when the latest deployment is failed, pending or unknown. Unavailable metadata/history also means full build.
- **Manual dispatch:** always full, including docs-only revisions.

Comparing only `event.before` or `HEAD~1` is unsafe: a pending code push can be replaced by a later docs push, or its CI may have failed. The production-baseline comparison includes any such undelivered application changes and forces a release. Repeated docs-only pushes can safely leave the runtime revision unchanged. A green docs-only run means **documentation checked**, not “a new production revision deployed”. GitHub metadata is not a live health probe; after manual recovery or uncertain production state, use a reviewed full manual-dispatch/recovery path, not a docs-only skip.

## Production prerequisites — not implemented or authorized by this workflow

The live target is an Infinix X676B running Termux, not the retired Compose project. `main` terminates HTTPS with Caddy, forwarding `https://conspect.awak3r.ru` through private loopback `18096` to phone port `8096`. Preserve the exact public Host and forwarded HTTPS scheme for MCP/OAuth; do not loosen Host/Origin checks. Management is a separate reverse tunnel, **never** a Caddy route.

Before enabling activation, a separately reviewed change must meet **all** of these requirements:

- Restrict the `production` environment to protected `main`. Independently pin **both** SSH host keys. Limit the jump identity on `main` to forwarding to `127.0.0.1:18022` (phone `8023`) only; use a separate forced-command identity on the phone without shell, PTY, agent or forwarding. Reject changed keys, unexpected target identity and stale revisions. No personal/root credentials, runtime trust-on-first-use, arbitrary commands or file transfer. Keep the registry token off both hosts.
- Under a release lock, require a verified consistent backup of the live phone state before activation. A retired VPS snapshot or a CI test database is not evidence. Under `~/projects/conspect`, `live/db` identifies the database, `socket` is the private PostgreSQL 18.7 Unix socket and `live/data/uploads` holds the attachments. Preserve private application settings and the stable `APP_SECRET`. Do not run Compose restore, provisioning, or timers against this state.
- Bind the approved digest, revision and Android payload to the restricted release operation. Atomically replace only `bin/conspect` and restart only `phone-conspect` under runit (`SVDIR=$PREFIX/var/service`). Preserve the existing Termux launcher, `phone-pg`, tunnel and Caddy. Never run Docker on the phone or expose PostgreSQL over TCP.
- Require phone readiness **and** public HTTPS `/healthz`, both OAuth discovery documents and the unauthenticated `POST /mcp` challenge via `deploy/check_mcp.py`. Verify scoped authenticated MCP discovery separately without logging credentials. Record success only after acceptance. On failure, prevent concurrent updates and investigate under explicit recovery authorization: startup may have migrated the database, so a binary downgrade alone is unsafe.

## Legacy boundary

The old `.github/scripts/deploy.py` CLI refuses even valid VPS settings. Do not use `.github/scripts/configure_production.py` for Infinix or reuse `DEPLOY_*` secrets. Previously published workflows and authorized keys are outside the reach of a checkout edit; review their retirement separately. The explicit `legacy-compose` target, Compose recovery tools and host-nginx examples in the README apply only to independent legacy installations. They cannot release to or restore this phone. See [MCP configuration and security](MCP.md) for client-side setup.
