import { lookup as dnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { BudgetTracker, type RequestCategory } from "./budget.js";
import { evaluateScopePolicy, type ScopePolicy } from "./policy.js";

export interface ResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type DnsResolver = (hostname: string) => Promise<ResolvedAddress[]>;

export interface PinnedTransportRequest {
  readonly url: URL;
  readonly pinnedAddress: string;
  readonly family: 4 | 6;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: Buffer | string;
  readonly signal: AbortSignal;
  readonly maxResponseBytes?: number;
}

export interface TransportResponse {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: Buffer;
}

export type PinnedTransport = (
  req: PinnedTransportRequest,
) => Promise<TransportResponse>;

export interface ConstrainedFetchOptions {
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly category?: RequestCategory;
  readonly method?: string;
  readonly headers?: Record<string, string>;
  readonly maxResponseBytes?: number;
  readonly body?: Buffer | string;
  readonly followRedirects?: boolean;
  readonly maxRedirects?: number;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
}

export type ConstrainedFetchResult =
  | {
      readonly outcome: "completed";
      readonly status: number;
      readonly headers: Record<string, string | string[] | undefined>;
      readonly body: Buffer;
      readonly finalUrl: string;
      readonly pinnedAddress: string;
      readonly redirectsFollowed: number;
    }
  | {
      readonly outcome: "not-tested" | "scanner-error";
      readonly reason: string;
    };

export type IpClassification =
  | "loopback"
  | "private"
  | "link-local"
  | "cgnat"
  | "multicast"
  | "reserved"
  | "public";

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    value = (value << 8) | num;
  }
  return value >>> 0;
}

function classifyIpv4Int(addr: number): IpClassification {
  const b0 = (addr >>> 24) & 0xff;
  const b1 = (addr >>> 16) & 0xff;
  const b2 = (addr >>> 8) & 0xff;

  // 0.0.0.0/8 (this network)
  if (b0 === 0) return "reserved";
  // 10.0.0.0/8 (RFC 1918)
  if (b0 === 10) return "private";
  // 100.64.0.0/10 (CGNAT RFC 6598)
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return "cgnat";
  // 127.0.0.0/8 (loopback)
  if (b0 === 127) return "loopback";
  // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
  if (b0 === 169 && b1 === 254) return "link-local";
  // 172.16.0.0/12 (RFC 1918)
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return "private";
  // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
  if (b0 === 192 && b1 === 0 && (b2 === 0 || b2 === 2)) return "reserved";
  // 192.168.0.0/16 (RFC 1918)
  if (b0 === 192 && b1 === 168) return "private";
  // 198.18.0.0/15 (benchmarking)
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return "reserved";
  // 198.51.100.0/24 (TEST-NET-2) & 203.0.113.0/24 (TEST-NET-3)
  if (
    (b0 === 198 && b1 === 51 && b2 === 100) ||
    (b0 === 203 && b1 === 0 && b2 === 113)
  ) {
    return "reserved";
  }
  // 224.0.0.0/4 (multicast)
  if (b0 >= 224 && b0 <= 239) return "multicast";
  // 240.0.0.0/4 (reserved / broadcast)
  if (b0 >= 240) return "reserved";

  return "public";
}

function expandIpv6Hextets(ip: string): number[] | null {
  const zoneIdx = ip.indexOf("%");
  const clean = zoneIdx === -1 ? ip : ip.slice(0, zoneIdx);
  const lower = clean.toLowerCase();

  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i]!;
      if (token.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = ipv4ToInt(token);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0] ?? "");
  if (left === null) return null;

  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(doubleColonParts[1] ?? "");
  if (right === null) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function classifyIpAddress(rawIp: string): IpClassification {
  const stripped =
    rawIp.startsWith("[") && rawIp.endsWith("]") ? rawIp.slice(1, -1) : rawIp;

  const v4 = ipv4ToInt(stripped);
  if (v4 !== null) {
    return classifyIpv4Int(v4);
  }

  const hextets = expandIpv6Hextets(stripped);
  if (hextets === null) {
    return "reserved";
  }

  const isAllZeroPrefix = (count: number) =>
    hextets.slice(0, count).every((h) => h === 0);

  // :: (unspecified)
  if (isAllZeroPrefix(8)) return "reserved";
  // ::1 (loopback)
  if (isAllZeroPrefix(7) && hextets[7] === 1) return "loopback";

  // ::ffff:0:0/96 (IPv4-mapped IPv6) or ::0:0/96 (IPv4-compatible)
  if (isAllZeroPrefix(5) && (hextets[5] === 0xffff || hextets[5] === 0)) {
    const mappedV4 = ((hextets[6]! << 16) | hextets[7]!) >>> 0;
    return classifyIpv4Int(mappedV4);
  }

  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    hextets[0] === 0x0064 &&
    hextets[1] === 0xff9b &&
    hextets.slice(2, 6).every((h) => h === 0)
  ) {
    const embeddedV4 = ((hextets[6]! << 16) | hextets[7]!) >>> 0;
    return classifyIpv4Int(embeddedV4);
  }

  // fc00::/7 (Unique Local Address)
  if ((hextets[0]! & 0xfe00) === 0xfc00) return "private";
  // fe80::/10 (Link-local)
  if ((hextets[0]! & 0xffc0) === 0xfe80) return "link-local";
  // ff00::/8 (Multicast)
  if ((hextets[0]! & 0xff00) === 0xff00) return "multicast";
  // 2001:db8::/32 (Documentation)
  if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return "reserved";
  // 2001::/32 (Teredo) or 2002::/16 (6to4) - disallow tunneling prefixes
  if (
    (hextets[0] === 0x2001 && hextets[1] === 0x0000) ||
    hextets[0] === 0x2002
  ) {
    return "reserved";
  }

  return "public";
}

export function validateResolvedAddress(
  ip: string,
  policy: ScopePolicy,
):
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: string } {
  const classification = classifyIpAddress(ip);
  if (policy.mode === "fixture") {
    if (classification !== "loopback") {
      return {
        allowed: false,
        reason: `Fixture mode requires loopback IP, rejected '${ip}' (${classification})`,
      };
    }
    return { allowed: true };
  }

  if (classification !== "public") {
    return {
      allowed: false,
      reason: `Address '${ip}' (${classification}) is forbidden in '${policy.mode}' mode`,
    };
  }
  return { allowed: true };
}

export const defaultDnsResolver: DnsResolver = async (hostname: string) => {
  const cleanHost =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;

  const ipType = net.isIP(cleanHost);
  if (ipType === 4 || ipType === 6) {
    return [{ address: cleanHost, family: ipType }];
  }

  const results = await dnsLookup(cleanHost, { all: true, verbatim: true });
  return results.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
};

/**
 * Default Node HTTP/HTTPS transport that pins the socket connection
 * directly to the pre-validated IP address without re-resolving DNS.
 */
export const defaultPinnedTransport: PinnedTransport = (req) =>
  new Promise((resolve, reject) => {
    const isHttps = req.url.protocol === "https:";
    const client = isHttps ? https : http;
    const defaultPort = isHttps ? 443 : 80;
    const port = req.url.port ? Number(req.url.port) : defaultPort;

    const bodyBuf =
      req.body === undefined
        ? undefined
        : Buffer.isBuffer(req.body)
          ? req.body
          : Buffer.from(req.body, "utf8");
    const headers: Record<string, string> = { ...req.headers };
    if (
      bodyBuf !== undefined &&
      !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")
    ) {
      headers["Content-Length"] = String(bodyBuf.byteLength);
    }

    const clientReq = client.request(
      {
        hostname: req.url.hostname.replace(/^\[|\]$/g, ""),
        port,
        path: `${req.url.pathname}${req.url.search}`,
        method: req.method,
        headers,
        signal: req.signal,
        lookup: (_hostname, options, callback) => {
          if (options.all) {
            callback(null, [
              { address: req.pinnedAddress, family: req.family },
            ]);
          } else {
            callback(null, req.pinnedAddress, req.family);
          }
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let receivedBytes = 0;
        res.on("data", (chunk: Buffer) => {
          receivedBytes += chunk.byteLength;
          if (
            req.maxResponseBytes !== undefined &&
            receivedBytes > req.maxResponseBytes
          ) {
            res.destroy(new Error("Response exceeds remaining byte budget"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
        res.on("error", reject);
      },
    );

    clientReq.on("error", reject);
    if (bodyBuf !== undefined) {
      clientReq.write(bodyBuf);
    }
    clientReq.end();
  });

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export async function constrainedFetch(
  targetUrl: string,
  options: ConstrainedFetchOptions,
): Promise<ConstrainedFetchResult> {
  const {
    policy,
    budget,
    category = "navigation",
    method = "GET",
    headers = {},
    body,
    followRedirects = true,
    maxRedirects = 5,
    resolver = defaultDnsResolver,
    transport = defaultPinnedTransport,
  } = options;

  if (!policy) {
    return {
      outcome: "not-tested",
      reason: "Scope policy unavailable (fail closed)",
    };
  }

  let currentUrl = targetUrl;
  let redirectsFollowed = 0;

  while (true) {
    const policyDecision = evaluateScopePolicy(policy, currentUrl);
    if (!policyDecision.allowed) {
      return {
        outcome: "not-tested",
        reason: policyDecision.reason,
      };
    }

    const requestCategory: RequestCategory =
      redirectsFollowed > 0 ? "redirect" : category;
    const budgetCheck = budget.reserveRequest(requestCategory);
    if (!budgetCheck.allowed) {
      return {
        outcome: budgetCheck.outcome,
        reason: budgetCheck.reason,
      };
    }

    let resolvedAddresses: ResolvedAddress[];
    try {
      resolvedAddresses = await resolver(policyDecision.url.hostname);
    } catch (err) {
      return {
        outcome: "scanner-error",
        reason: `DNS resolution failed for '${policyDecision.url.hostname}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }

    if (resolvedAddresses.length === 0) {
      return {
        outcome: "scanner-error",
        reason: `DNS resolution returned no addresses for '${policyDecision.url.hostname}'`,
      };
    }

    // Validate EVERY resolved address to resist DNS rebinding / mixed records
    for (const entry of resolvedAddresses) {
      const addrCheck = validateResolvedAddress(entry.address, policy);
      if (!addrCheck.allowed) {
        return {
          outcome: "not-tested",
          reason: addrCheck.reason,
        };
      }
    }

    const pinned = resolvedAddresses[0]!;
    let response: TransportResponse;
    try {
      response = await transport({
        url: policyDecision.url,
        pinnedAddress: pinned.address,
        family: pinned.family,
        method,
        headers,
        ...(body !== undefined && redirectsFollowed === 0 ? { body } : {}),
        signal: budget.signal,
        maxResponseBytes: Math.min(
          budget.remainingBytes,
          options.maxResponseBytes ?? budget.remainingBytes,
        ),
      });
    } catch (err) {
      return {
        outcome: budget.cancelled ? "not-tested" : "scanner-error",
        reason: `Transport error for '${policyDecision.normalized}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }

    const byteCheck = budget.recordBytes(response.body.byteLength);
    if (!byteCheck.allowed) {
      return {
        outcome: byteCheck.outcome,
        reason: byteCheck.reason,
      };
    }

    if (REDIRECT_STATUSES.has(response.status) && followRedirects) {
      const rawLocation = response.headers.location;
      const location = Array.isArray(rawLocation)
        ? rawLocation[0]
        : rawLocation;
      if (!location) {
        return {
          outcome: "scanner-error",
          reason: `Redirect status ${response.status} missing Location header`,
        };
      }
      if (redirectsFollowed >= maxRedirects) {
        return {
          outcome: "not-tested",
          reason: `Maximum redirect hops (${maxRedirects}) exceeded`,
        };
      }

      try {
        currentUrl = new URL(location, policyDecision.url).toString();
      } catch {
        return {
          outcome: "not-tested",
          reason: `Malformed redirect Location '${location}'`,
        };
      }
      redirectsFollowed += 1;
      continue;
    }

    return {
      outcome: "completed",
      status: response.status,
      headers: response.headers,
      body: response.body,
      finalUrl: policyDecision.normalized,
      pinnedAddress: pinned.address,
      redirectsFollowed,
    };
  }
}
