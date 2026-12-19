/**
 * Outbound SSRF protection: checks whether an IP address is globally routable unicast.
 * Fails closed on loopback, RFC1918, CGNAT, link-local/metadata (169.254/16), ULA, multicast,
 * documentation, and IPv4-embedded IPv6 forms (::ffff:, NAT64 64:ff9b::, 6to4 2002::).
 */
import { isIP } from "node:net";

const V4_REFUSED: readonly (readonly [string, number])[] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

function v4Number(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const b = Number(p);
    if (b > 255) return null;
    n = n * 256 + b;
  }
  return n;
}

const V4_RANGES = V4_REFUSED.map(([base, bits]) => ({
  base: v4Number(base)!,
  size: 2 ** (32 - bits),
}));

function publicV4(n: number): boolean {
  return !V4_RANGES.some((r) => n >= r.base && n < r.base + r.size);
}

function v6Groups(address: string): number[] | null {
  if (address.includes("%")) return null;
  let s = address.toLowerCase();
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (dotted) {
    const n = v4Number(dotted[2]!);
    if (n === null) return null;
    s = `${dotted[1]}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const side = (h: string): number[] | null => {
    if (h === "") return [];
    const out: number[] = [];
    for (const g of h.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = side(halves[0]!);
  const tail = halves.length === 2 ? side(halves[1]!) : [];
  if (!head || !tail) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const fill = 8 - head.length - tail.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...tail];
}

const v4Of = (hi: number, lo: number) => hi * 65536 + lo;

function publicV6(g: number[]): boolean {
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) return publicV4(v4Of(g[6]!, g[7]!));
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return publicV4(v4Of(g[6]!, g[7]!));
  if ((g[0]! & 0xe000) !== 0x2000) return false;
  if (g[0] === 0x2002) return publicV4(v4Of(g[1]!, g[2]!));
  if (g[0] === 0x2001 && g[1]! < 0x0200) return false;
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false;
  if (g[0] === 0x3fff && g[1]! < 0x1000) return false;
  return true;
}

export function isPublicAddress(address: string): boolean {
  const v = isIP(address);
  if (v === 4) {
    const n = v4Number(address);
    return n !== null && publicV4(n);
  }
  if (v === 6) {
    const g = v6Groups(address);
    return g !== null && publicV6(g);
  }
  return false;
}
