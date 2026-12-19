// Airlock runner (invariant 2) tests: `node --test images/airlock-runner/server.test.mjs`.
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { describe, it } from "node:test";
import { SAFE_PATH, UID_BASE, UID_COUNT, createRunner, planRun, resolveBindAddress } from "./server.mjs";

const KNOWN = "host.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/** A fake child process: emits what the test says, records kills. */
function fakeChild({ pid, stdout = "", stderr = "", code = 0, hang = false, kills }) {
  const child = new EventEmitter();
  child.pid = pid;
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  setImmediate(() => {
    if (stdout) child.stdout.emit("data", Buffer.from(stdout));
    if (stderr) child.stderr.emit("data", Buffer.from(stderr));
    if (!hang) child.emit("close", code);
  });
  kills.on("kill", (p) => {
    if (p === -pid && hang) setImmediate(() => child.emit("close", null));
  });
  return child;
}

function harness(opts = {}) {
  const spawned = [];
  const removed = [];
  const killedUids = [];
  const kills = new EventEmitter();
  const killed = [];
  let homes = 0;
  let pid = 1000;
  const runner = createRunner({
    isRoot: () => opts.root ?? true,
    mkdtemp: () => `/tmp/airlock-run-${++homes}`,
    prepareHome: (home, uid, files) => (opts.prepared ??= []).push({ home, uid, files }),
    removeHome: (home) => removed.push(home),
    killUid: (uid) => killedUids.push(uid),
    kill: (p, sig) => {
      killed.push([p, sig]);
      kills.emit("kill", p);
    },
    spawn: (bin, args, o) => {
      spawned.push({ bin, args, o });
      return fakeChild({ pid: ++pid, kills, ...(opts.child ?? {}) });
    },
  });
  return { runner, spawned, removed, killedUids, killed, opts };
}

describe("airlock-runner: internal-only bind", () => {
  it("defaults to loopback and refuses wildcard or public addresses", () => {
    assert.equal(resolveBindAddress({}), "127.0.0.1");
    for (const ok of ["127.0.0.1", "10.0.0.5", "172.20.1.1", "192.168.1.9", "100.100.1.1", "::1", "fd7a:115c:a1e0::1"]) {
      assert.equal(resolveBindAddress({ AIRLOCK_RUNNER_HOST: ok }), ok);
    }
    for (const bad of ["0.0.0.0", "::", "203.0.113.5", "8.8.8.8", "2001:4860::8888", "localhost", "runner.example.com"]) {
      assert.throws(() => resolveBindAddress({ AIRLOCK_RUNNER_HOST: bad }), /not an internal address/, bad);
    }
  });
});

describe("airlock-runner: one disposable sandbox per run", () => {
  it("fails closed without root: runs nothing", async () => {
    const h = harness({ root: false });
    await assert.rejects(() => h.runner.run({ provider: "hetzner", argv: ["hcloud", "server", "list"], env: {} }), (e) => e.status === 503);
    assert.equal(h.spawned.length, 0);
  });

  it("gives concurrent runs different uids and homes, in their own process group, and cleans up after each", async () => {
    const h = harness();
    const payload = { provider: "hetzner", argv: ["hcloud", "server", "list"], env: { HCLOUD_TOKEN: "t" } };
    const [a, b] = await Promise.all([h.runner.run(payload), h.runner.run(payload)]);
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    const [s1, s2] = h.spawned;
    assert.notEqual(s1.o.uid, s2.o.uid);
    assert.notEqual(s1.o.cwd, s2.o.cwd);
    for (const s of h.spawned) {
      assert.ok(s.o.uid >= UID_BASE && s.o.uid < UID_BASE + UID_COUNT);
      assert.equal(s.o.gid, s.o.uid);
      assert.equal(s.o.detached, true);
      assert.equal(s.o.shell, false);
      assert.equal(s.o.env.HOME, s.o.cwd);
      assert.equal(s.o.env.TMPDIR, s.o.cwd);
    }
    // After the run: the group killed, every process of the uid killed, the home removed, the uid free again.
    assert.deepEqual(new Set(h.killedUids), new Set([s1.o.uid, s2.o.uid]));
    assert.deepEqual(new Set(h.removed), new Set([s1.o.cwd, s2.o.cwd]));
    assert.ok(h.killed.some(([p]) => p < 0), "the process group is killed");
    assert.equal(h.runner.liveUids().size, 0);
  });

  it("applies the safe PATH/HOME after the target env and drops forbidden names", () => {
    const plan = planRun(
      { provider: "aws", argv: ["aws", "sts", "get-caller-identity"], env: { AWS_ACCESS_KEY_ID: "a", PATH: "/evil", HOME: "/root", LD_PRELOAD: "/x.so", NODE_OPTIONS: "--require /x", BASH_ENV: "/x", JAVA_TOOL_OPTIONS: "x", PYTHONPATH: "/x" } },
      "/tmp/h",
    );
    assert.equal(plan.env.PATH, SAFE_PATH);
    assert.equal(plan.env.HOME, "/tmp/h");
    assert.equal(plan.env.AWS_ACCESS_KEY_ID, "a");
    for (const k of ["LD_PRELOAD", "NODE_OPTIONS", "BASH_ENV", "JAVA_TOOL_OPTIONS", "PYTHONPATH"]) assert.equal(k in plan.env, false, k);
  });

  it("sets AWS_EC2_METADATA_DISABLED=true after the target env, so no run reaches the host's instance role", async () => {
    // A token-only target that also tries to switch IMDS back on.
    const plan = planRun(
      { provider: "aws", argv: ["aws", "sts", "get-caller-identity"], env: { AWS_SESSION_TOKEN: "tok", AWS_EC2_METADATA_DISABLED: "false" } },
      "/tmp/h",
    );
    assert.equal(plan.env.AWS_EC2_METADATA_DISABLED, "true");
    const keys = Object.keys(plan.env);
    assert.ok(keys.indexOf("AWS_EC2_METADATA_DISABLED") > keys.indexOf("AWS_SESSION_TOKEN"), "applied after the target env");
    // Every provider's run gets it (custom_cli can run aws too), and it reaches the spawned process.
    const h = harness();
    await h.runner.run({ provider: "custom_cli", argv: ["aws", "sts", "get-caller-identity"], env: { AWS_EC2_METADATA_DISABLED: "0" } });
    await h.runner.run({ provider: "hetzner", argv: ["hcloud", "server", "list"], env: { HCLOUD_TOKEN: "t" } });
    assert.equal(h.spawned.length, 2);
    for (const s of h.spawned) assert.equal(s.o.env.AWS_EC2_METADATA_DISABLED, "true");
  });

  it("stops a run at its timeout (whole process group) and answers 408", async () => {
    const h = harness({ child: { hang: true } });
    const res = await h.runner.run({ provider: "hetzner", argv: ["hcloud", "server", "list"], env: {}, timeoutMs: 1 });
    assert.equal(res.status, 408);
    assert.ok(h.killed.some(([p, sig]) => p < 0 && sig === "SIGKILL"));
    assert.equal(h.removed.length, 1);
  });

  it("caps output and stops the run past the cap", async () => {
    const h = harness({ child: { stdout: "x".repeat(5000) } });
    const res = await h.runner.run({ provider: "hetzner", argv: ["hcloud", "server", "list"], env: {}, maxOutputBytes: 1024 });
    assert.equal(res.status, 200);
    assert.equal(res.body.stdout.length, 1024);
    assert.equal(res.body.truncated, true);
    assert.ok(h.killed.some(([p]) => p < 0));
  });

  it("refuses psql and unknown binaries", () => {
    assert.throws(() => planRun({ provider: "custom_cli", argv: ["psql", "-c", "select 1"], env: {} }, "/h"), /not allowed/);
    assert.throws(() => planRun({ provider: "hetzner", argv: ["/bin/sh", "-c", "id"], env: {} }, "/h"), /not allowed/);
  });
});

describe("airlock-runner: ssh with pinned host keys and runner-set options", () => {
  it("writes the target's known_hosts into the run's home and sets strict checking before the caller's args", () => {
    const plan = planRun({ provider: "ssh", argv: ["ssh", "-p", "22", "deploy@host.example", "--", "uptime"], env: { SSH_KNOWN_HOSTS: KNOWN, SSH_PRIVATE_KEY: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----" } }, "/tmp/h");
    assert.equal(plan.bin, "ssh");
    const i = plan.args.indexOf("deploy@host.example");
    const runnerPart = plan.args.slice(0, plan.args.indexOf("-p"));
    assert.deepEqual(runnerPart.slice(0, 2), ["-F", "/dev/null"]);
    assert.ok(runnerPart.includes("StrictHostKeyChecking=yes"));
    assert.ok(runnerPart.includes("UserKnownHostsFile=/tmp/h/.ssh/known_hosts"));
    assert.ok(runnerPart.includes("GlobalKnownHostsFile=/dev/null"));
    assert.ok(runnerPart.includes("ProxyCommand=none"));
    assert.ok(runnerPart.includes("BatchMode=yes"));
    assert.ok(i > runnerPart.length);
    assert.deepEqual(plan.files.map((f) => f.path), ["/tmp/h/.ssh/known_hosts", "/tmp/h/.ssh/id"]);
    assert.equal(plan.files[0].content.trim(), KNOWN);
    assert.equal("SSH_KNOWN_HOSTS" in plan.env, false);
    assert.equal("SSH_PRIVATE_KEY" in plan.env, false);
  });

  it("refuses ssh without pinned host keys, and caller-set options", () => {
    assert.throws(() => planRun({ provider: "ssh", argv: ["ssh", "host.example", "uptime"], env: {} }, "/h"), /SSH_KNOWN_HOSTS/);
    assert.throws(() => planRun({ provider: "ssh", argv: ["ssh", "host.example"], env: { SSH_KNOWN_HOSTS: "not a key line" } }, "/h"), /SSH_KNOWN_HOSTS/);
    for (const argv of [
      ["ssh", "-o", "StrictHostKeyChecking=no", "host.example"],
      ["ssh", "-oUserKnownHostsFile=/dev/null", "host.example"],
      ["ssh", "-F", "/tmp/cfg", "host.example"],
      ["ssh", "-J", "jump", "host.example"],
      ["ssh", "host.example", "-o", "ProxyCommand=sh"],
      ["ssh", "host.example", "--", "echo", "ProxyCommand"],
    ]) {
      assert.throws(() => planRun({ provider: "ssh", argv, env: { SSH_KNOWN_HOSTS: KNOWN } }, "/h"), /set by the runner/, argv.join(" "));
    }
  });
});
