/**
 * Airlock CLI policy: what a CLI target may run, with which arguments and which environment.
 *
 * Deny by default, at three levels:
 * 1. **Binary** per provider (`ALLOWED_BINARIES_BY_PROVIDER`).
 * 2. **Subcommand** per binary (`CLI_POLICIES`): `argv[1..]` must *start* with an allowed subcommand path, with no
 *    flags before it (global flags in front of the subcommand are how `aws --profile x configure ...` or
 *    `terraform -chdir=... output` would slip past a prefix check). Reads may only use the `read` list; an approved
 *    write may use `read` or `write`. A `secretBearing` list is refused first, by name, with its own message: those
 *    subcommands print credentials or secret values back (`aws configure export-credentials`, `fly auth token`,
 *    `hcloud server reset-password`, `kubectl config view --raw`, `terraform output`, ...). Flags in `deniedFlags`
 *    (they point the CLI at another config, endpoint or identity, or turn on debug output that echoes headers) are
 *    refused anywhere in argv.
 * 3. **Environment** per provider (`ALLOWED_ENV_BY_PROVIDER`): only the credential and region names a provider
 *    needs. Loader and interpreter hooks (`PATH`, `LD_*`, `DYLD_*`, `*_OPTIONS`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`,
 *    `PYTHON*`, ...) are refused by name.
 *
 * `ssh` has its own argument parser (`assertAllowedSshArgv`): only `-4 -6 -T -q -n -x -a -C -p <port> -l <user>`;
 * `-o`, `-F`, `-J`, forwarding and file options are refused, and so is any `ProxyCommand` / `ProxyJump` /
 * `LocalCommand` / `PermitLocalCommand` / `KnownHostsCommand` anywhere in argv. **ssh is write-only:** the remote
 * command is run by the remote login shell, so a "read" could run anything; every ssh command is a proposal a person
 * approves. It also needs the target's pinned host keys (`SSH_KNOWN_HOSTS`, `assertSshKnownHosts`), which the runner
 * enforces with `StrictHostKeyChecking=yes`.
 *
 * The lists are deliberately read-mostly: listing and describing infrastructure, plus a few operational writes
 * (restart, start/stop, scale) that a person approves. Widen a list here, with a reason, rather than loosening a check.
 */
import type { AirlockCliProvider } from "@ensemble-airlock/contracts";
import { AirlockError } from "./errors.js";

export type CliProvider = AirlockCliProvider;
export type CliMode = "read" | "write";

export const ALLOWED_BINARIES_BY_PROVIDER: Record<CliProvider, ReadonlySet<string>> = {
  hetzner: new Set(["hcloud"]),
  cloudflare: new Set(["wrangler"]),
  aws: new Set(["aws"]),
  fly: new Set(["flyctl", "fly"]),
  ssh: new Set(["ssh"]),
  // No `psql`: Postgres goes through the `postgres` target kind (read-only SQL guard, row caps, column redaction).
  custom_cli: new Set(["hcloud", "wrangler", "aws", "flyctl", "fly", "terraform", "kubectl", "ssh"]),
};

interface BinaryPolicy {
  /** Subcommand paths a read may run. Space-separated tokens; a token ending in `*` matches by prefix. */
  read: readonly string[];
  /** Extra subcommand paths an approved write may run. */
  write: readonly string[];
  /** Refused first, by name: these print credentials or secret values. Matched on the leading positional tokens. */
  secretBearing: readonly string[];
  /** Flags refused anywhere in argv (`--flag`, `--flag=value`). */
  deniedFlags: readonly string[];
  /** Further per-argument checks (`kubectl get secrets`, ...). */
  checkArgs?: (args: readonly string[]) => void;
}

const HCLOUD_RESOURCES = [
  "server",
  "volume",
  "network",
  "firewall",
  "load-balancer",
  "floating-ip",
  "primary-ip",
  "image",
  "ssh-key",
  "location",
  "datacenter",
  "server-type",
  "load-balancer-type",
  "certificate",
  "placement-group",
  "iso",
];

/** `kubectl get secrets`, `get secret/x`, `get pods,secrets`: secret values come back base64, i.e. in the clear. */
function refuseKubectlSecrets(args: readonly string[]): void {
  for (const a of args) {
    if (a.startsWith("-")) continue;
    for (const part of a.toLowerCase().split(",")) {
      if (/^secrets?(\/|$)/.test(part) || /^secrets?\./.test(part)) {
        throw new AirlockError("cli_not_allowed", "Airlock never reads Kubernetes secrets: their values come back in the clear.");
      }
    }
  }
}

const POLICIES: Record<string, BinaryPolicy> = {
  // Hetzner Cloud: list/describe every resource; power operations and firewall/LB membership as approved writes.
  hcloud: {
    read: ["version", ...HCLOUD_RESOURCES.flatMap((r) => [`${r} list`, `${r} describe`]), "server metrics", "load-balancer metrics"],
    write: [
      "server reboot",
      "server reset",
      "server shutdown",
      "server poweron",
      "server poweroff",
      "firewall add-rule",
      "firewall delete-rule",
      "load-balancer add-target",
      "load-balancer remove-target",
    ],
    // reset-password and enable-rescue print a root password; request-console prints a VNC password.
    secretBearing: ["context", "server reset-password", "server enable-rescue", "server request-console"],
    deniedFlags: ["--config", "--context", "--endpoint", "--debug", "--debug-file"],
  },
  // Cloudflare: identity, deployments and resource listings; rollback, KV writes and D1 statements as approved writes.
  wrangler: {
    read: [
      "whoami",
      "deployments list",
      "deployments status",
      "versions list",
      "versions view",
      "d1 list",
      "d1 info",
      "kv namespace list",
      "kv key list",
      "r2 bucket list",
      "r2 bucket info",
      "pages project list",
      "pages deployment list",
      "queues list",
      "secret list",
    ],
    write: ["rollback", "kv key put", "kv key delete", "d1 execute"],
    secretBearing: ["auth", "login", "logout"],
    deniedFlags: ["--config", "-c", "--env-file", "--file", "--path"],
  },
  // AWS: caller identity and describe/list across the usual services; start/stop/reboot/scale as approved writes.
  // Audited 2026-12-08 for commands that return environment variables, user data or config values (often secrets):
  // the ec2, rds, ecs, eks, autoscaling and cloudformation wildcards are replaced by explicit lists, and Lambda is gone
  // from reads (`list-functions` and `list-versions-by-function` return every function's `Environment.Variables`).
  // Rechecked for Rook's review of #1857: cloudformation `describe-stack-events`, `describe-stack-resource` and
  // `list-exports` and the cloudfront distribution reads (`OriginCustomHeaders`) are refused; cloudformation lists are
  // exactly `list-stacks` and `list-stack-resources`, and cloudfront has no reads.
  // Adding a service (apprunner, elasticbeanstalk, batch, ...)? Check its describe/list output for env and config first.
  aws: {
    read: [
      "sts get-caller-identity",
      "ec2 describe-instances",
      "ec2 describe-instance-status",
      "ec2 describe-instance-types",
      "ec2 describe-volumes",
      "ec2 describe-snapshots",
      "ec2 describe-images",
      "ec2 describe-security-groups",
      "ec2 describe-security-group-rules",
      "ec2 describe-vpcs",
      "ec2 describe-subnets",
      "ec2 describe-route-tables",
      "ec2 describe-internet-gateways",
      "ec2 describe-nat-gateways",
      "ec2 describe-addresses",
      "ec2 describe-network-interfaces",
      "ec2 describe-key-pairs",
      "ec2 describe-launch-templates",
      "ec2 describe-regions",
      "ec2 describe-availability-zones",
      "ec2 describe-tags",
      "s3 ls",
      "s3api list-*",
      "s3api get-bucket-*",
      "s3api head-bucket",
      "s3api head-object",
      "rds describe-db-instances",
      "rds describe-db-clusters",
      "rds describe-db-snapshots",
      "rds describe-db-cluster-snapshots",
      "rds describe-events",
      "rds describe-pending-maintenance-actions",
      "ecs describe-clusters",
      "ecs describe-services",
      "ecs describe-container-instances",
      "ecs list-*",
      "eks describe-cluster",
      "eks describe-nodegroup",
      "eks describe-addon",
      "eks describe-fargate-profile",
      "eks list-*",
      "elbv2 describe-*",
      "elb describe-*",
      "autoscaling describe-auto-scaling-groups",
      "autoscaling describe-auto-scaling-instances",
      "autoscaling describe-scaling-activities",
      "autoscaling describe-policies",
      "cloudwatch describe-*",
      "cloudwatch get-metric-data",
      "cloudwatch get-metric-statistics",
      "cloudwatch list-metrics",
      "logs describe-*",
      "logs filter-log-events",
      "logs get-log-events",
      "route53 list-*",
      "route53 get-hosted-zone",
      "iam list-*",
      "iam get-role",
      "iam get-user",
      "dynamodb describe-*",
      "dynamodb list-*",
      "sqs list-queues",
      "sqs get-queue-attributes",
      "sns list-*",
      "elasticache describe-*",
      "acm list-certificates",
      "acm describe-certificate",
      "cloudformation describe-stack-resources",
      "cloudformation list-stacks",
      "cloudformation list-stack-resources",
      "ce get-cost-and-usage",
    ],
    write: [
      "ec2 reboot-instances",
      "ec2 start-instances",
      "ec2 stop-instances",
      "ecs update-service",
      "rds reboot-db-instance",
      "autoscaling set-desired-capacity",
      "cloudfront create-invalidation",
    ],
    secretBearing: [
      // Credentials themselves.
      "configure",
      "sso",
      "sso-oidc",
      "sts get-session-token",
      "sts assume-role",
      "sts assume-role-with-saml",
      "sts assume-role-with-web-identity",
      "sts get-federation-token",
      "ecr get-login-password",
      "ecr get-authorization-token",
      "ecr-public get-login-password",
      "ecr-public get-authorization-token",
      "codeartifact get-authorization-token",
      "eks get-token",
      "rds generate-db-auth-token",
      "redshift get-cluster-credentials",
      "redshift get-cluster-credentials-with-iam",
      "iam create-access-key",
      "iam create-login-profile",
      "iam create-service-specific-credential",
      "iam reset-service-specific-credential",
      "cognito-identity get-credentials-for-identity",
      "cognito-identity get-open-id-token",
      "s3 presign",
      "ec2 get-password-data",
      "lightsail get-instance-access-details",
      "ec2-instance-connect send-ssh-public-key",
      // Secret values.
      "secretsmanager get-secret-value",
      "secretsmanager batch-get-secret-value",
      "ssm get-parameter",
      "ssm get-parameters",
      "ssm get-parameters-by-path",
      "kms decrypt",
      // Reads that return environment variables, user data or config values (often secrets).
      "lambda list-functions",
      "lambda list-versions-by-function",
      "lambda get-function",
      "lambda get-function-configuration",
      "ec2 describe-instance-attribute",
      "ec2 describe-launch-template-versions",
      "ec2 describe-spot-instance-requests",
      "ec2 describe-spot-fleet-requests",
      "ec2 describe-vpn-connections",
      "ecs describe-task-definition",
      "ecs describe-tasks",
      "autoscaling describe-launch-configurations",
      "cloudformation describe-stacks",
      "cloudformation get-template",
      // `ResourceProperties` (the Lambda and ECS env, non-NoEcho passwords), cfn-init `Metadata`, and the stack Outputs.
      "cloudformation describe-stack-events",
      "cloudformation describe-stack-resource",
      "cloudformation list-exports",
      // `OriginCustomHeaders`, usually the origin-verify secret. All cloudfront reads are off the read list.
      "cloudfront get-distribution",
      "cloudfront get-distribution-config",
      "cloudfront list-distributions",
      "cloudfront list-distributions-by-*",
      // Shells into the account's machines.
      "ssm start-session",
      "ecs execute-command",
    ],
    deniedFlags: ["--profile", "--endpoint-url", "--debug", "--ca-bundle", "--no-verify-ssl", "--cli-input-json", "--cli-input-yaml"],
  },
  // Fly.io: status and listings; machine restart/start/stop and scale as approved writes.
  flyctl: {
    read: [
      "version",
      "auth whoami",
      "status",
      "apps list",
      "machine list",
      "machines list",
      "machine status",
      "machines status",
      "releases",
      "regions list",
      "volumes list",
      "ips list",
      "certs list",
      "certs show",
      "scale show",
      "config show",
      "secrets list",
      "checks list",
      "platform status",
      "orgs list",
    ],
    write: [
      "machine restart",
      "machines restart",
      "machine start",
      "machines start",
      "machine stop",
      "machines stop",
      "apps restart",
      "scale count",
    ],
    secretBearing: [
      "auth token",
      "auth login",
      "auth signup",
      "auth docker",
      "tokens",
      "ssh",
      "wireguard",
      "wg",
      "proxy",
      "console",
      "postgres",
      "pg",
      "redis",
      "mysql",
      "machine exec",
      "machines exec",
    ],
    deniedFlags: ["--config", "-c", "--debug"],
  },
  // Terraform (custom CLI): state listing, validate and plan; apply as an approved write. `output`, `show`,
  // `state pull` and `console` can print sensitive values in the clear.
  terraform: {
    read: ["version", "providers", "state list", "validate", "plan"],
    write: ["apply"],
    secretBearing: ["output", "show", "state pull", "state show", "console", "login", "logout"],
    deniedFlags: ["-chdir", "-var-file", "-state", "-state-out", "-backup", "-plugin-dir"],
  },
  // Kubernetes (custom CLI): get/describe/logs/top; rollout restart/undo, scale, cordon as approved writes. Never
  // secrets, never another kubeconfig, server or identity, never `--raw`.
  kubectl: {
    read: ["version", "get", "describe", "logs", "top", "api-resources", "api-versions", "cluster-info", "events", "rollout status", "rollout history"],
    write: ["rollout restart", "rollout undo", "scale", "cordon", "uncordon"],
    secretBearing: ["config", "create token", "exec", "attach", "port-forward", "proxy", "cp", "debug"],
    deniedFlags: [
      "--kubeconfig",
      "--token",
      "--server",
      "-s",
      "--as",
      "--as-group",
      "--as-uid",
      "--username",
      "--password",
      "--client-key",
      "--client-certificate",
      "--certificate-authority",
      "--insecure-skip-tls-verify",
      "--raw",
      "-f",
      "--filename",
      "-k",
      "--kustomize",
      "--context",
      "--cluster",
      "--user",
    ],
    checkArgs: refuseKubectlSecrets,
  },
};
/** Subcommand policy per binary (`fly` is `flyctl`). */
export const CLI_POLICIES: Readonly<Record<string, BinaryPolicy>> = { ...POLICIES, fly: POLICIES.flyctl! };

/** Arguments that make a CLI read a local file (`aws ... file:///proc/self/environ`) and echo it in an error. */
const LOCAL_FILE_ARG_RE = /(?:file|fileb):\/\/|\/proc\/|\/dev\/fd\//i;

function tokenMatches(pattern: string, token: string): boolean {
  return pattern.endsWith("*") ? token.startsWith(pattern.slice(0, -1)) && token.length > pattern.length - 1 : token === pattern;
}

/** Whether `tokens` begin with the space-separated `path`. */
function startsWithPath(tokens: readonly string[], path: string): boolean {
  const parts = path.split(" ");
  if (tokens.length < parts.length) return false;
  return parts.every((p, i) => tokenMatches(p, tokens[i]!));
}

function flagName(arg: string): string {
  const eq = arg.indexOf("=");
  return eq > 0 ? arg.slice(0, eq) : arg;
}

const SSH_FORBIDDEN_WORDS = /proxycommand|proxyjump|localcommand|permitlocalcommand|knownhostscommand/i;
/** ssh options without an argument that Airlock lets through. */
const SSH_FLAGS = new Set(["4", "6", "T", "q", "n", "x", "a", "C"]);
/** ssh options with an argument that Airlock lets through, and the shape the argument must have. */
const SSH_VALUE_FLAGS: Record<string, RegExp> = {
  p: /^[0-9]{1,5}$/,
  l: /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/,
};

/**
 * `ssh [opts] destination [opts] [-- command...]`. Every `-` token before `--` is parsed as an ssh option (OpenSSH
 * parses options again after the destination, and GNU getopt permutes), so a remote command with its own flags goes
 * after `--`. Only `-4 -6 -T -q -n -x -a -C -p <port> -l <user>` pass.
 */
export function assertAllowedSshArgv(argv: readonly string[]): void {
  for (const a of argv) {
    if (SSH_FORBIDDEN_WORDS.test(a)) {
      throw new AirlockError("cli_not_allowed", "ssh ProxyCommand, ProxyJump, LocalCommand and similar options are not allowed in Airlock.");
    }
  }
  let destination: string | null = null;
  let i = 1;
  for (; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") {
      i++;
      break;
    }
    if (a.startsWith("-") && a.length > 1) {
      // A cluster such as `-Tq` or `-p22`: each letter must be allowed; a value flag takes the rest or the next token.
      for (let j = 1; j < a.length; j++) {
        const c = a[j]!;
        if (SSH_FLAGS.has(c)) continue;
        const shape = SSH_VALUE_FLAGS[c];
        if (!shape) {
          throw new AirlockError(
            "cli_not_allowed",
            `ssh option -${c} is not allowed in Airlock (allowed: -4 -6 -T -q -n -x -a -C -p <port> -l <user>; -o, -F and -J never).`,
          );
        }
        const value = j + 1 < a.length ? a.slice(j + 1) : argv[++i];
        if (value === undefined || !shape.test(value)) {
          throw new AirlockError("cli_not_allowed", `ssh option -${c} needs a valid value.`);
        }
        break;
      }
      continue;
    }
    if (destination === null) {
      destination = a;
      continue;
    }
    // First command word: the rest is the remote command (still checked for `-` options up to `--`).
  }
  if (destination === null) {
    // `ssh ... -- host cmd`: the destination came after `--`.
    destination = argv[i] ?? null;
  }
  if (!destination || destination.startsWith("-") || /\s/.test(destination)) {
    throw new AirlockError("cli_not_allowed", "ssh needs a destination host.");
  }
}

/**
 * Checks a CLI argv against the provider's binaries and the binary's subcommand, flag and argument rules.
 * `mode` is `read` for reads and target tests, `write` for an approved write.
 */
export function assertAllowedCliCommand(provider: CliProvider, argv: readonly string[], mode: CliMode = "read"): void {
  if (argv.length === 0) {
    throw new AirlockError("invalid_input", "CLI command argv cannot be empty.");
  }
  const bin = argv[0]!.trim();
  if (bin !== argv[0] || bin.includes("/") || bin.includes("\\") || bin.includes("..")) {
    throw new AirlockError("cli_not_allowed", "CLI binary must be a bare executable name, not a path.");
  }
  const allowed = ALLOWED_BINARIES_BY_PROVIDER[provider];
  if (!allowed || !allowed.has(bin)) {
    throw new AirlockError(
      "cli_not_allowed",
      `Binary "${bin}" is not allowed for Airlock provider "${provider}" (allowed: ${allowed ? [...allowed].join(", ") : "none"}).`,
    );
  }
  if (argv.some((a) => a.includes("\0"))) {
    throw new AirlockError("cli_not_allowed", "CLI arguments cannot contain NUL bytes.");
  }

  if (bin === "ssh") {
    // An ssh remote command goes to the remote login shell (`$SHELL -c` on the joined argv), so no argument list can
    // be called read-only: `uptime; rm -rf ~` is one "uptime". Every ssh command is an approved write.
    if (mode !== "write") {
      throw new AirlockError(
        "cli_not_allowed",
        "ssh commands run only as an approved write: the remote shell can run anything, so there is no read-only ssh. Propose it instead.",
      );
    }
    assertAllowedSshArgv(argv);
    return;
  }

  const policy = CLI_POLICIES[bin];
  if (!policy) {
    throw new AirlockError("cli_not_allowed", `Binary "${bin}" has no Airlock subcommand policy.`);
  }
  const args = argv.slice(1);

  // Secret-bearing subcommands first (on positional tokens, wherever flags sit), so the refusal says why.
  const positional = args.filter((a) => !a.startsWith("-"));
  const secret = policy.secretBearing.find((p) => startsWithPath(positional, p));
  if (secret) {
    throw new AirlockError(
      "cli_not_allowed",
      `"${bin} ${secret}" is refused by Airlock: it prints credentials or secret values, or opens a session on the account.`,
    );
  }

  for (const a of args) {
    if (!a.startsWith("-")) continue;
    const name = flagName(a);
    if (policy.deniedFlags.includes(name)) {
      throw new AirlockError("cli_not_allowed", `Flag "${name}" is not allowed for ${bin} in Airlock.`);
    }
  }
  for (const a of args) {
    if (LOCAL_FILE_ARG_RE.test(a)) {
      throw new AirlockError("cli_not_allowed", "Airlock CLI arguments cannot refer to local files on the runner.");
    }
  }

  const paths = mode === "write" ? [...policy.read, ...policy.write] : policy.read;
  if (!paths.some((p) => startsWithPath(args, p))) {
    const what = args.filter((a) => !a.startsWith("-")).slice(0, 3).join(" ") || "(none)";
    throw new AirlockError(
      "cli_not_allowed",
      mode === "write"
        ? `"${bin} ${what}" is not on Airlock's allow-list for ${bin}. Put the subcommand first, before any flags.`
        : `"${bin} ${what}" is not on Airlock's read allow-list for ${bin}. Writes go through a proposal; put the subcommand first, before any flags.`,
    );
  }
  policy.checkArgs?.(args);
}

// ── Environment ─────────────────────────────────────────────────────────────────────────────────────────────────

/** Never allowed in a target's environment: loader, shell and interpreter hooks, and the process's own paths. */
const FORBIDDEN_ENV_RE =
  /^(PATH|HOME|SHELL|IFS|ENV|BASH_ENV|PS4|PROMPT_COMMAND|NODE_OPTIONS|NODE_PATH|LD_.*|DYLD_.*|PYTHON.*|PERL.*|RUBY.*|GIT_.*|.*_OPTIONS|.*_CONFIG_FILE|.*_ENDPOINT.*|SSL_CERT_.*|.*_CA_BUNDLE|HTTPS?_PROXY|ALL_PROXY|NO_PROXY)$/i;

const AWS_ENV = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_REGION", "AWS_REGION"];
const HETZNER_ENV = ["HCLOUD_TOKEN"];
const CLOUDFLARE_ENV = ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL"];
const FLY_ENV = ["FLY_API_TOKEN", "FLY_ACCESS_TOKEN", "FLY_APP"];
const SSH_ENV = ["SSH_PRIVATE_KEY", "SSH_KNOWN_HOSTS"];

/** Env names a target of each provider may set. Anything else is refused. */
export const ALLOWED_ENV_BY_PROVIDER: Record<CliProvider, { names: ReadonlySet<string>; prefixes: readonly string[] }> = {
  hetzner: { names: new Set(HETZNER_ENV), prefixes: [] },
  cloudflare: { names: new Set(CLOUDFLARE_ENV), prefixes: [] },
  aws: { names: new Set(AWS_ENV), prefixes: [] },
  fly: { names: new Set(FLY_ENV), prefixes: [] },
  ssh: { names: new Set(SSH_ENV), prefixes: [] },
  // Terraform variables and registry tokens are data to terraform; `TF_CLI_ARGS*` (argument injection) is not let in.
  custom_cli: { names: new Set([...AWS_ENV, ...HETZNER_ENV, ...CLOUDFLARE_ENV, ...FLY_ENV, ...SSH_ENV]), prefixes: ["TF_VAR_", "TF_TOKEN_"] },
};

/**
 * An ssh command needs the target's pinned host keys (`SSH_KNOWN_HOSTS`, `known_hosts` lines). The runner writes them
 * to the run's own `known_hosts` file and runs ssh with `StrictHostKeyChecking=yes` against it; the caller can't set
 * either (`-o` is refused).
 */
export function assertSshKnownHosts(argv: readonly string[], env: Record<string, string> | undefined | null): void {
  if (argv[0] !== "ssh") return;
  const lines = (env?.SSH_KNOWN_HOSTS ?? "").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  if (lines.length === 0) {
    throw new AirlockError(
      "credentials_missing",
      "This ssh target has no pinned host keys: set SSH_KNOWN_HOSTS (known_hosts lines) in its credentials.",
    );
  }
  // `<hosts> <keytype> <base64>`, optionally after a `@marker`; nothing else is let in.
  const shape = /^(?:@(?:cert-authority|revoked)\s+)?\S+\s+(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]+(?:\s+\S.*)?$/;
  if (!lines.every((l) => shape.test(l))) {
    throw new AirlockError("invalid_input", "SSH_KNOWN_HOSTS must be known_hosts lines (host, key type, base64 key).");
  }
}

/**
 * An aws target must carry its own key pair: both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. With a session token
 * alone, or a key id without its secret, the aws CLI finds no complete key pair in the env and falls through its
 * credential chain to the instance metadata service, running as the runner host's own role. The runner also sets
 * `AWS_EC2_METADATA_DISABLED=true` on every run; this check refuses the target at save. A `custom_cli` target that sets
 * any AWS credential is held to the same rule.
 */
export function assertAwsKeyPair(provider: CliProvider, env: Record<string, string> | undefined | null): void {
  if (provider !== "aws" && provider !== "custom_cli") return;
  const has = (name: string) => Boolean(env?.[name]?.trim());
  const anyAws = has("AWS_ACCESS_KEY_ID") || has("AWS_SECRET_ACCESS_KEY") || has("AWS_SESSION_TOKEN");
  if (provider === "custom_cli" && !anyAws) return;
  if (!has("AWS_ACCESS_KEY_ID") || !has("AWS_SECRET_ACCESS_KEY")) {
    throw new AirlockError(
      "invalid_input",
      "AWS credentials need both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (plus AWS_SESSION_TOKEN for temporary credentials). A session token or a key on its own is refused.",
    );
  }
}

/** Throws unless every name in `env` is on the provider's allow-list. */
export function assertAllowedCliEnv(provider: CliProvider, env: Record<string, string> | undefined | null): void {
  if (!env) return;
  const allowed = ALLOWED_ENV_BY_PROVIDER[provider];
  for (const name of Object.keys(env)) {
    if (FORBIDDEN_ENV_RE.test(name)) {
      throw new AirlockError("invalid_input", `Environment variable "${name}" is never allowed on an Airlock target.`);
    }
    if (!allowed || !(allowed.names.has(name) || allowed.prefixes.some((p) => name.startsWith(p) && name.length > p.length))) {
      throw new AirlockError(
        "invalid_input",
        `Environment variable "${name}" is not allowed for Airlock provider "${provider}" (allowed: ${allowed ? [...allowed.names, ...allowed.prefixes.map((p) => `${p}*`)].join(", ") : "none"}).`,
      );
    }
  }
}
