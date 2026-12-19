#!/usr/bin/env node
/**
 * Airlock CLI Runner (`images/airlock-runner/server.mjs`), Airlock invariant 2 (product-docs/specs/production/airlock.md § 7).
 *
 * Runs inside a small sleeping VM / container with zero AI, zero customer code, and zero persistent credentials.
 * Ensemble's API has already checked each command against its allow-lists (apps/api/src/services/airlock/cli-policy.ts);
 * this runner checks again what it can, and isolates every run:
 *
 * - **One disposable sandbox per run:** a fresh process under its own uid (from a pool no two live runs share), in its
 *   own throwaway home (0700, also its TMPDIR and cwd), in its own process group. When the run ends (exit, timeout or
 *   output cap), the group is killed, every remaining process of that uid is killed, and the home is deleted before
 *   the uid is used again. Nothing is shared between runs or tenants.
 * - **Fails closed:** without root (needed to start each run under its own uid) or without a bearer token, it runs
 *   nothing.
 * - **Internal-only bind:** `AIRLOCK_RUNNER_HOST` (default `127.0.0.1`) must be a loopback or private address, never a
 *   wildcard (`0.0.0.0`, `::`) or a public one.
 * - **Environment:** the target's env first (forbidden names dropped), then the runner's own `PATH`, `HOME`, `TMPDIR`,
 *   `NO_COLOR` and `AWS_EC2_METADATA_DISABLED=true` on top, so a target can never override them (and a run never
 *   reaches the host's instance role through IMDS).
 * - **ssh:** the target's pinned host keys (`SSH_KNOWN_HOSTS`) go to the run's own `known_hosts`, and ssh runs with
 *   options set here, before the caller's: `-F /dev/null`, `StrictHostKeyChecking=yes`, that file only, batch mode,
 *   no proxy, local command, agent or port forwarding. `SSH_PRIVATE_KEY`, if set, goes to a 0600 file in the run's home.
 * - **Caps:** a run timeout (500 ms to 30 s) and an output cap per stream (1 KiB to 256 KiB); past the cap the run is
 *   stopped.
 */
import http from "node:http";
import { spawn as nodeSpawn } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import { chownSync, chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const SAFE_PATH = process.env.AIRLOCK_RUNNER_PATH || "/usr/local/bin:/usr/bin:/bin";
/** Run uids: a pool of `UID_COUNT` ids from `UID_BASE`, no passwd entries needed. Also the cap on concurrent runs. */
export const UID_BASE = 61000;
export const UID_COUNT = 64;

export const ALLOWED_BINARIES = {
  hetzner: new Set(["hcloud"]),
  cloudflare: new Set(["wrangler"]),
  aws: new Set(["aws"]),
  fly: new Set(["flyctl", "fly"]),
  ssh: new Set(["ssh"]),
  custom_cli: new Set(["hcloud", "wrangler", "aws", "flyctl", "fly", "terraform", "kubectl", "ssh"]),
};

export const FORBIDDEN_ENV_RE =
  /^(PATH|HOME|TMPDIR|SHELL|IFS|ENV|BASH_ENV|PS4|PROMPT_COMMAND|NODE_OPTIONS|NODE_PATH|LD_.*|DYLD_.*|PYTHON.*|PERL.*|RUBY.*|GIT_.*|.*_OPTIONS|.*_CONFIG_FILE|.*_ENDPOINT.*|SSL_CERT_.*|.*_CA_BUNDLE|HTTPS?_PROXY|ALL_PROXY|NO_PROXY)$/i;

/** Set by the runner, before the caller's arguments (ssh keeps the first value it sees for each option). */
export function sshRunnerOptions(knownHostsFile, identityFile) {
  return [
    "-F", "/dev/null",
    "-o", "StrictHostKeyChecking=yes",
    "-o", `UserKnownHostsFile=${knownHostsFile}`,
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "UpdateHostKeys=no",
    "-o", "BatchMode=yes",
    "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "ProxyCommand=none",
    "-o", "ProxyJump=none",
    "-o", "PermitLocalCommand=no",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
    "-o", "ClearAllForwardings=yes",
    "-o", "ControlMaster=no",
    "-o", "ControlPath=none",
    ...(identityFile ? ["-o", "IdentitiesOnly=yes", "-i", identityFile] : ["-o", "IdentitiesOnly=yes", "-o", "IdentityFile=none"]),
  ];
}

const KNOWN_HOSTS_LINE =
  /^(?:@(?:cert-authority|revoked)\s+)?\S+\s+(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]+(?:\s+\S.*)?$/;

export class RunRefused extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/**
 * The address to listen on: `AIRLOCK_RUNNER_HOST`, default loopback. Only loopback, RFC 1918, CGNAT (100.64/10, the
 * tailnet) or IPv6 unique-local addresses; never a wildcard or a public address.
 */
export function resolveBindAddress(env = process.env) {
  const host = (env.AIRLOCK_RUNNER_HOST ?? "").trim() || "127.0.0.1";
  const v = isIP(host);
  if (v === 4) {
    const [a, b] = host.split(".").map(Number);
    const internal = a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
    if (internal) return host;
  } else if (v === 6) {
    const h = host.toLowerCase();
    if (h === "::1" || /^f[cd][0-9a-f]{2}:/.test(h)) return host;
  }
  throw new Error(`AIRLOCK_RUNNER_HOST=${host} is not an internal address (loopback, private or tailnet only; never 0.0.0.0, :: or public)`);
}

/** Checks the request and returns the command, the env and the files to write in the run's home. Pure. */
export function planRun(payload, home) {
  const { provider, argv, env } = payload ?? {};
  const allowed = ALLOWED_BINARIES[provider];
  if (!allowed) throw new RunRefused(400, `Unknown provider "${provider}"`);
  if (!Array.isArray(argv) || argv.length === 0 || !argv.every((a) => typeof a === "string" && !a.includes("\0"))) {
    throw new RunRefused(400, "argv must be a non-empty string array");
  }
  const bin = argv[0];
  if (bin.includes("/") || bin.includes("\\") || !allowed.has(bin)) {
    throw new RunRefused(400, `Binary "${bin}" not allowed for provider "${provider}"`);
  }

  const targetEnv = {};
  if (env && typeof env === "object") {
    for (const [k, v] of Object.entries(env)) {
      if (/^[A-Z][A-Z0-9_]{0,63}$/.test(k) && typeof v === "string" && !FORBIDDEN_ENV_RE.test(k)) targetEnv[k] = v;
    }
  }

  const files = [];
  let args = argv.slice(1);
  if (bin === "ssh") {
    // The API refuses these already; refuse again rather than trust it.
    const end = args.indexOf("--");
    const opts = end === -1 ? args : args.slice(0, end);
    if (args.some((a) => /proxycommand|proxyjump|localcommand|knownhostscommand/i.test(a)) || opts.some((a) => /^-[A-Za-z0-9]*[oFJiLRDWSEMOwBbcm]/.test(a))) {
      throw new RunRefused(400, "ssh options are set by the runner, not the caller");
    }
    const lines = (targetEnv.SSH_KNOWN_HOSTS ?? "").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    if (lines.length === 0 || !lines.every((l) => KNOWN_HOSTS_LINE.test(l))) {
      throw new RunRefused(400, "ssh needs the target's pinned host keys (SSH_KNOWN_HOSTS)");
    }
    const knownHosts = join(home, ".ssh", "known_hosts");
    files.push({ path: knownHosts, content: `${lines.join("\n")}\n` });
    let identity = null;
    if (targetEnv.SSH_PRIVATE_KEY?.trim()) {
      identity = join(home, ".ssh", "id");
      files.push({ path: identity, content: `${targetEnv.SSH_PRIVATE_KEY.trim()}\n` });
    }
    delete targetEnv.SSH_KNOWN_HOSTS;
    delete targetEnv.SSH_PRIVATE_KEY;
    args = [...sshRunnerOptions(knownHosts, identity), ...args];
  }

  return {
    bin,
    args,
    // Target env first, the runner's own on top. `AWS_EC2_METADATA_DISABLED` keeps the aws CLI (and any AWS SDK) off
    // the instance metadata service, so a run never falls through to the runner host's own role.
    env: { ...targetEnv, PATH: SAFE_PATH, HOME: home, TMPDIR: home, NO_COLOR: "1", AWS_EC2_METADATA_DISABLED: "true" },
    files,
    timeoutMs: Math.min(Math.max(Number(payload.timeoutMs) || 8000, 500), 30000),
    maxBytes: Math.min(Math.max(Number(payload.maxOutputBytes) || 65536, 1024), 256 * 1024),
  };
}

/** Kills every process still owned by `uid` (Linux /proc), so nothing outlives its run. */
export function killUidProcesses(uid) {
  let pids;
  try {
    pids = readdirSync("/proc").filter((d) => /^\d+$/.test(d));
  } catch {
    return;
  }
  for (const pid of pids) {
    try {
      const status = readFileSync(`/proc/${pid}/status`, "utf8");
      const m = /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/m.exec(status);
      if (m && m.slice(1).some((u) => Number(u) === uid)) process.kill(Number(pid), "SIGKILL");
    } catch {
      // gone already
    }
  }
}

const defaultDeps = () => ({
  isRoot: () => typeof process.getuid === "function" && process.getuid() === 0,
  spawn: nodeSpawn,
  kill: (pid, signal) => process.kill(pid, signal),
  killUid: killUidProcesses,
  mkdtemp: () => mkdtempSync(join(tmpdir(), "airlock-run-")),
  prepareHome: (home, uid, files) => {
    chmodSync(home, 0o700);
    for (const f of files) {
      mkdirSync(join(f.path, ".."), { recursive: true, mode: 0o700 });
      writeFileSync(f.path, f.content, { mode: 0o600 });
      chownSync(join(f.path, ".."), uid, uid);
      chownSync(f.path, uid, uid);
    }
    chownSync(home, uid, uid);
  },
  removeHome: (home) => rmSync(home, { recursive: true, force: true }),
});

/** A runner: tracks which run uids are live, so no two runs share one. */
export function createRunner(overrides = {}) {
  const deps = { ...defaultDeps(), ...overrides };
  const live = new Set();
  let next = 0;

  function takeUid() {
    for (let i = 0; i < UID_COUNT; i++) {
      const uid = UID_BASE + ((next + i) % UID_COUNT);
      if (!live.has(uid)) {
        next = (next + i + 1) % UID_COUNT;
        live.add(uid);
        return uid;
      }
    }
    return null;
  }

  async function run(payload) {
    if (!deps.isRoot()) {
      throw new RunRefused(503, "Runner must start as root to give each run its own uid; refusing to run as a shared user");
    }
    const home = deps.mkdtemp();
    let plan;
    try {
      plan = planRun(payload, home);
    } catch (err) {
      deps.removeHome(home);
      throw err;
    }
    const uid = takeUid();
    if (uid === null) {
      deps.removeHome(home);
      throw new RunRefused(429, "Runner is at its concurrent run limit");
    }

    const finish = () => {
      try {
        deps.killUid(uid);
      } finally {
        try {
          deps.removeHome(home);
        } finally {
          live.delete(uid);
        }
      }
    };

    try {
      deps.prepareHome(home, uid, plan.files);
    } catch (err) {
      finish();
      throw new RunRefused(500, "Runner could not prepare the run's home");
    }

    const started = Date.now();
    return await new Promise((resolve) => {
      let child;
      try {
        child = deps.spawn(plan.bin, plan.args, {
          shell: false,
          stdio: ["ignore", "pipe", "pipe"],
          cwd: home,
          env: plan.env,
          uid,
          gid: uid,
          detached: true, // its own process group, killed whole
        });
      } catch {
        finish();
        resolve({ status: 502, body: { error: "Runner spawn failed" } });
        return;
      }

      const out = [];
      const err = [];
      let outBytes = 0;
      let errBytes = 0;
      let truncated = false;
      let timedOut = false;
      let done = false;

      const stopGroup = () => {
        try {
          if (child.pid) deps.kill(-child.pid, "SIGKILL");
        } catch {
          // already gone
        }
      };
      const timer = setTimeout(() => {
        timedOut = true;
        stopGroup();
      }, plan.timeoutMs);

      const collect = (chunks, add) => (c) => {
        const used = add(0);
        if (used < plan.maxBytes) {
          chunks.push(c.subarray(0, plan.maxBytes - used));
          add(Math.min(c.length, plan.maxBytes - used));
        }
        if (used + c.length > plan.maxBytes) {
          // Past the cap: stop the run rather than keep a process producing output nobody reads.
          truncated = true;
          stopGroup();
        }
      };
      child.stdout.on("data", collect(out, (n) => (outBytes += n)));
      child.stderr.on("data", collect(err, (n) => (errBytes += n)));

      const settle = (result) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        stopGroup();
        finish();
        resolve(result);
      };

      child.on("error", (e) => settle({ status: 502, body: { error: e && e.code === "ENOENT" ? `Binary "${plan.bin}" not installed` : "Runner spawn failed" } }));
      child.on("close", (code) => {
        if (timedOut) {
          settle({ status: 408, body: { error: `Command timed out after ${plan.timeoutMs}ms` } });
          return;
        }
        settle({
          status: 200,
          body: {
            exitCode: code ?? 1,
            stdout: Buffer.concat(out).toString("utf8"),
            stderr: Buffer.concat(err).toString("utf8"),
            truncated,
            durationMs: Date.now() - started,
          },
        });
      });
    });
  }

  return { run, liveUids: () => new Set(live) };
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) });
  res.end(payload);
}

function readJson(req, maxBytes = 128 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

export function createServer({ token, runner = createRunner() }) {
  const authorized = (req) => {
    if (!token) return false;
    const a = Buffer.from(req.headers.authorization || "");
    const b = Buffer.from(`Bearer ${token}`);
    return a.length === b.length && timingSafeEqual(a, b);
  };
  return http.createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") {
      sendJson(res, 200, { ok: true, service: "airlock-runner" });
      return;
    }
    if (req.method === "POST" && req.url === "/v1/run") {
      if (!authorized(req)) {
        sendJson(res, 401, { error: "Unauthorized" });
        return;
      }
      try {
        const result = await runner.run(await readJson(req));
        sendJson(res, result.status, result.body);
      } catch (err) {
        sendJson(res, err instanceof RunRefused ? err.status : 400, { error: err instanceof Error ? err.message : "Bad request" });
      }
      return;
    }
    sendJson(res, 404, { error: "Not found" });
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const token = process.env.AIRLOCK_RUNNER_TOKEN || "";
  if (!token) {
    console.error("AIRLOCK_RUNNER_TOKEN is required");
    process.exit(1);
  }
  const host = resolveBindAddress(process.env);
  const port = Number.parseInt(process.env.PORT || "8787", 10);
  createServer({ token }).listen(port, host, () => {
    console.log(`airlock-runner listening on ${host}:${port}`);
  });
}
