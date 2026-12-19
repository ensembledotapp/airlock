/**
 * Airlock PostgreSQL SSRF + DNS-rebinding protection:
 * refuses private/loopback/link-local addresses by default (unless explicitly opted into for
 * self-hosted private-VPC deployments via `allowPrivate: true`) and pins the socket to the
 * checked IP address while preserving TLS SNI.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import { connect as netConnect, isIP, type Socket } from "node:net";
import { isPublicAddress } from "./public-address.js";
import { AirlockError } from "./errors.js";

export type HostLookup = (host: string) => Promise<Array<{ address: string; family: number }>>;

export interface PgTargetGuardOptions {
  lookup?: HostLookup;
  /** Set true ONLY for self-hosted private-network deployments or local tests. Defaults to false (public IPs only). */
  allowPrivate?: boolean;
}

export interface CheckedPgTarget {
  host: string;
  port: number;
  address: string;
}

const REFUSED_QUERY_PARAMS = new Set(["host", "hostaddr", "hostname", "path", "port", "socket"]);

export function parsePgTarget(connectionString: string): { host: string; port: number } {
  const raw = connectionString.trim();
  const m = /^(postgres(?:ql)?):\/\/([^/?#]*)/i.exec(raw);
  if (!m) throw new AirlockError("invalid_input", "A PostgreSQL target needs a postgres:// connection URL.");
  const authority = decodeURIComponent(m[2]!.slice(m[2]!.lastIndexOf("@") + 1));
  if (authority.includes(",")) {
    throw new AirlockError("invalid_input", "A PostgreSQL target connects to one host (no multi-host connection strings).");
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new AirlockError("invalid_input", "The PostgreSQL connection string is not a valid URL.");
  }
  for (const key of url.searchParams.keys()) {
    if (REFUSED_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new AirlockError("invalid_input", `The "${key}" connection parameter is not allowed on an Airlock target.`);
    }
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.includes("/") || host.includes("%")) {
    throw new AirlockError("invalid_input", "A PostgreSQL target needs a network host name or address.");
  }
  const port = url.port ? Number(url.port) : 5432;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new AirlockError("invalid_input", "The PostgreSQL port is not valid.");
  }
  return { host, port };
}

export async function checkPgTarget(connectionString: string, opts: PgTargetGuardOptions = {}): Promise<CheckedPgTarget> {
  const { host, port } = parsePgTarget(connectionString);
  const answers = isIP(host)
    ? [{ address: host, family: isIP(host) }]
    : await (opts.lookup ?? ((h: string) => dnsLookup(h, { all: true, verbatim: true })))(host).catch(() => []);
  if (answers.length === 0) {
    throw new AirlockError("address_not_allowed", `The database host "${host}" does not resolve.`);
  }
  if (!opts.allowPrivate && answers.some((a) => !isPublicAddress(a.address))) {
    throw new AirlockError(
      "address_not_allowed",
      `The database host "${host}" resolves to a private, loopback, link-local or reserved address. Set allowPrivate for private-VPC self-hosting.`,
    );
  }
  return { host, port, address: answers[0]!.address };
}

export function pinnedSocket(target: CheckedPgTarget): Socket {
  const socket = netConnect({ host: target.address, port: target.port });
  (socket as Socket & { host?: string }).host = target.host;
  return socket;
}
