# Airlock CLI Runner (`images/airlock-runner`)

Stateless sleeping VM / container image for executing allowlisted infrastructure CLIs (`hcloud`, `wrangler`, `aws`, `flyctl`, `terraform`, `kubectl`, `ssh`) on behalf of Ensemble's Airlock service.

## Security model (Airlock invariant 2, `product-docs/specs/production/airlock.md` § 7)

- **Zero AI and zero customer code** inside the runner.
- **Zero persistent credentials:** Ensemble's API decrypts only the single target's read (or human-approved write) credentials per request and sends them over internal authenticated HTTP.
- **One disposable sandbox per run:** each run is a fresh process under its own uid (a pool of 64, `61000`–`61063`, never two live runs on one), in its own process group, with its own throwaway home (mode 0700, also its `TMPDIR` and cwd). When it ends, the group and every remaining process of that uid are killed and the home is deleted before the uid is reused. The server starts as root only to do this; without root it runs nothing.
- **Internal-only bind:** `AIRLOCK_RUNNER_HOST` (default `127.0.0.1`) must be loopback, RFC 1918, the tailnet's 100.64/10 or IPv6 ULA; `0.0.0.0`, `::` and public addresses are refused at start. No bearer token, no start.
- **No shell interpolation:** `spawn(bin, args, { shell: false })` against a per-provider binary allow-list (no `psql`). The API checks subcommands, flags and env names first (`apps/api/src/services/airlock/cli-policy.ts`).
- **Environment:** the target's env first (loader and interpreter hooks dropped), then the runner's own `PATH`, `HOME`, `TMPDIR` and `NO_COLOR` on top.
- **ssh:** every ssh command is an approved write. The target's `SSH_KNOWN_HOSTS` goes to the run's own `known_hosts`, and ssh runs with runner-set options ahead of the caller's: `-F /dev/null`, `StrictHostKeyChecking=yes` against that file only, batch mode, no proxy, local command, agent or port forwarding. Caller-set ssh options are refused.
- **Caps:** run timeout 500 ms–30 s; output cap 1–256 KiB per stream, past which the run is stopped.
- **Pinned tools:** `hcloud` at an exact version with its SHA-256 checked per architecture; `wrangler` at an exact version from `tools/package-lock.json` (every package with its integrity hash), installed with `npm ci --ignore-scripts`.

Run the container with only the capabilities it needs (see the `Dockerfile` header). Tests: `node --test images/airlock-runner/server.test.mjs`.

## Wiring Ensemble API to this runner

Set these environment variables on `apps/api`:

```
AIRLOCK_ENABLED=on
AIRLOCK_RUNNER_URL=http://airlock-runner.internal:8787
AIRLOCK_RUNNER_TOKEN=<shared-bearer-token>
```

Airlock is off unless `AIRLOCK_ENABLED` is set on, in every environment (off, its routes answer 404
`airlock_disabled`). There is no local fallback: without a runner, CLI targets are refused (503
`runner_not_configured`) and CLI commands never run on the API host. Postgres targets work without a runner.
