#!/usr/bin/env node
/**
 * portwatch v5.0 — Zero-dependency local TCP/TLS/HTTP recon engine & workbench server.
 * Security policy: binds to 127.0.0.1 and enforces RFC1918/loopback targets unless --allow-external is set.
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import dns from "node:dns";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const SCANNER_VERSION = "5.1.0";

export const PORT_PROFILES = {
  common: [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443,
    8888, 9200, 27017,
  ],
  web: [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000],
  db: [1433, 1521, 3306, 5432, 6379, 9200, 27017],
  admin: [21, 22, 23, 135, 139, 445, 3389, 5900, 5985, 5986],
  top100: [
    21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900,
    2000, 2001, 2049, 2121, 2375, 2376, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5601, 5631, 5666,
    5800, 5900, 5985, 5986, 6000, 6001, 6379, 6646, 7070, 8000, 8008, 8009,
    8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 11211, 27017,
  ],
};

export const HTTP_SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
];

const TLS_PORTS = new Set([443, 465, 587, 636, 990, 993, 995, 2376, 3389, 5986, 8443]);
const HTTP_PORTS = new Set([
  80, 81, 443, 2375, 2376, 3000, 3001, 4000, 5000, 5173, 5601, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 10000,
]);
const NON_HTTP_PORTS = new Set([
  21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 445, 465, 554, 587, 636, 993, 995,
  1433, 1521, 3306, 3389, 5432, 5900, 6379, 11211, 27017,
]);

export const PORT_KNOWLEDGE = {
  21: { service: "ftp", risk: "High", mitre: "T1040 / T1078", cwe: "CWE-319", note: "Cleartext FTP transmits credentials unencrypted; migrate to SFTP or FTPS." },
  22: { service: "ssh", risk: "Medium", mitre: "T1021.004", cwe: "CWE-287", note: "SSH exposed; enforce key-only authentication, disable root login, and rate-limit." },
  23: { service: "telnet", risk: "Critical", mitre: "T1040", cwe: "CWE-319", note: "Cleartext Telnet exposes credentials and sessions; disable immediately and replace with SSH." },
  25: { service: "smtp", risk: "Medium", mitre: "T1114", cwe: "CWE-200", note: "Verify SMTP relay restrictions and enforce STARTTLS." },
  53: { service: "domain", risk: "Low", mitre: "T1071.004", cwe: "CWE-284", note: "DNS service open; restrict zone transfers (AXFR) and recursion to trusted subnets." },
  80: { service: "http", risk: "Medium", mitre: "T1190", cwe: "CWE-319", note: "Plaintext HTTP open; redirect to HTTPS and configure security headers." },
  110: { service: "pop3", risk: "High", mitre: "T1040", cwe: "CWE-319", note: "Cleartext POP3; enforce POP3S (995) or STARTTLS." },
  111: { service: "rpcbind", risk: "Medium", mitre: "T1135", cwe: "CWE-284", note: "RPC portmapper reveals RPC services; block externally and segment NFS." },
  135: { service: "msrpc", risk: "High", mitre: "T1021", cwe: "CWE-284", note: "Windows RPC endpoint mapper exposed; restrict to management VLAN." },
  139: { service: "netbios-ssn", risk: "High", mitre: "T1021.002", cwe: "CWE-200", note: "Legacy NetBIOS session service exposed; disable NetBIOS over TCP/IP where unused." },
  143: { service: "imap", risk: "High", mitre: "T1040", cwe: "CWE-319", note: "Cleartext IMAP; enforce IMAPS (993) or STARTTLS." },
  443: { service: "https", risk: "Info", mitre: "T1190", cwe: "CWE-295", note: "HTTPS service detected; verify TLS 1.2+/1.3, valid cert chain, and HSTS." },
  445: { service: "microsoft-ds", risk: "Critical", mitre: "T1021.002", cwe: "CWE-284", note: "SMB reachable over network; enforce SMB signing, disable SMBv1, and isolate subnets." },
  465: { service: "smtps", risk: "Info", mitre: "T1071.003", cwe: "CWE-295", note: "Implicit TLS SMTP detected; verify strong cipher suite and auth policies." },
  587: { service: "submission", risk: "Low", mitre: "T1071.003", cwe: "CWE-319", note: "Mail submission port; enforce STARTTLS and authenticated relay." },
  993: { service: "imaps", risk: "Info", mitre: "T1114", cwe: "CWE-295", note: "Encrypted IMAP detected; verify certificate validity." },
  995: { service: "pop3s", risk: "Info", mitre: "T1114", cwe: "CWE-295", note: "Encrypted POP3 detected; verify certificate validity." },
  1433: { service: "ms-sql-s", risk: "High", mitre: "T1190", cwe: "CWE-284", note: "Microsoft SQL Server exposed; restrict firewall rules and enforce TLS encryption." },
  1521: { service: "oracle", risk: "High", mitre: "T1190", cwe: "CWE-284", note: "Oracle TNS listener exposed; isolate database tier and enforce network ACLs." },
  2375: { service: "docker-api", risk: "Critical", mitre: "T1610", cwe: "CWE-306", note: "Unencrypted Docker Engine API exposed; immediate root-equivalent container escape risk. Bind Unix socket or enforce mTLS (2376)." },
  2376: { service: "docker-tls", risk: "Medium", mitre: "T1610", cwe: "CWE-295", note: "Docker TLS API open; enforce mutual TLS client certificate verification and firewall source restrictions." },
  3000: { service: "http-dev", risk: "Medium", mitre: "T1190", cwe: "CWE-489", note: "Node/Grafana/React dev port open; verify authentication and reverse proxy." },
  3306: { service: "mysql", risk: "High", mitre: "T1190", cwe: "CWE-284", note: "MySQL listening on network interface; bind to 127.0.0.1 or restrict via firewall." },
  3389: { service: "ms-wbt-server", risk: "Critical", mitre: "T1021.001", cwe: "CWE-284", note: "RDP exposed; enforce Network Level Authentication (NLA) and place behind VPN/bastion." },
  5000: { service: "upnp/flask", risk: "Medium", mitre: "T1190", cwe: "CWE-489", note: "App/Flask port open; verify production WSGI server and authentication." },
  5432: { service: "postgresql", risk: "High", mitre: "T1190", cwe: "CWE-284", note: "PostgreSQL exposed; tighten pg_hba.conf, enforce SCRAM-SHA-256 and SSL." },
  5601: { service: "kibana", risk: "Medium", mitre: "T1190", cwe: "CWE-284", note: "Kibana UI exposed; require authentication and place behind TLS proxy." },
  5900: { service: "vnc", risk: "Critical", mitre: "T1021.005", cwe: "CWE-319", note: "VNC remote desktop exposed; tunnel over SSH and enforce strong auth." },
  5985: { service: "wsman-http", risk: "High", mitre: "T1021.006", cwe: "CWE-319", note: "Cleartext WinRM HTTP exposed; prefer HTTPS (5986) and restrict to admin hosts." },
  5986: { service: "wsman-https", risk: "Medium", mitre: "T1021.006", cwe: "CWE-284", note: "WinRM HTTPS management port; restrict source IPs to jump hosts." },
  6379: { service: "redis", risk: "Critical", mitre: "T1190", cwe: "CWE-306", note: "Redis exposed; bind locally, enable ACL passwords, and rename dangerous commands." },
  8000: { service: "http-alt", risk: "Medium", mitre: "T1190", cwe: "CWE-489", note: "Alternate HTTP service; verify auth and ensure debug mode is disabled." },
  8008: { service: "http-alt", risk: "Medium", mitre: "T1190", cwe: "CWE-693", note: "Alternate HTTP endpoint; verify TLS redirect and security headers." },
  8080: { service: "http-proxy", risk: "Medium", mitre: "T1190", cwe: "CWE-489", note: "HTTP proxy/app port open; place behind TLS reverse proxy and harden headers." },
  8081: { service: "http-alt", risk: "Medium", mitre: "T1190", cwe: "CWE-693", note: "Alternate web/admin port open; verify access control." },
  8443: { service: "https-alt", risk: "Info", mitre: "T1190", cwe: "CWE-295", note: "Alternate HTTPS service; verify certificate chain and access policy." },
  8888: { service: "http-alt", risk: "Medium", mitre: "T1190", cwe: "CWE-489", note: "Alternate HTTP/notebook port open; enforce token authentication." },
  9000: { service: "cslistener", risk: "Medium", mitre: "T1190", cwe: "CWE-284", note: "App/SonarQube/Portainer port open; restrict management interface." },
  9090: { service: "prometheus", risk: "Medium", mitre: "T1046", cwe: "CWE-200", note: "Prometheus / metrics endpoint open; restrict scrape/admin UI behind auth." },
  9200: { service: "elasticsearch", risk: "High", mitre: "T1190", cwe: "CWE-306", note: "Elasticsearch REST port exposed; enable xpack security and bind internally." },
  11211: { service: "memcached", risk: "High", mitre: "T1190", cwe: "CWE-306", note: "Memcached unauthenticated cache exposed; bind to loopback and disable UDP amplification." },
  27017: { service: "mongodb", risk: "Critical", mitre: "T1190", cwe: "CWE-306", note: "MongoDB exposed; enable SCRAM auth, TLS, and bind to internal interface." },
};

const RISK_WEIGHTS = { Critical: 25, High: 15, Medium: 8, Low: 3, Info: 1 };
const RISK_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };

export function isValidIPv4(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255 && String(Number(p)) === p);
}

export function ipToInt(ip) {
  const [a, b, c, d] = ip.split(".").map(Number);
  return (((a << 24) >>> 0) | (b << 16) | (c << 8) | d) >>> 0;
}

export function intToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

export function isLabIPv4(ip) {
  if (!isValidIPv4(ip)) return false;
  const [a, b] = ip.split(".").map(Number);
  return (
    a === 127 ||
    a === 10 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254)
  );
}

export function parsePorts(portSpec = "common") {
  const raw = String(portSpec ?? "common").trim().toLowerCase();
  if (!raw) throw new Error("No ports specified.");
  if (PORT_PROFILES[raw]) return [...PORT_PROFILES[raw]];

  const set = new Set();
  for (const token of raw.split(/[,\s]+/).filter(Boolean)) {
    if (PORT_PROFILES[token]) {
      for (const p of PORT_PROFILES[token]) set.add(p);
      continue;
    }
    if (token.includes("-")) {
      const parts = token.split("-");
      if (parts.length !== 2 || !/^\d+$/.test(parts[0]) || !/^\d+$/.test(parts[1])) {
        throw new Error(`Invalid port range: '${token}' (must be 1-65535)`);
      }
      const start = Number(parts[0]);
      const end = Number(parts[1]);
      if (start < 1 || end > 65535 || start > end) {
        throw new Error(`Invalid port range: '${token}' (must be 1-65535)`);
      }
      for (let p = start; p <= end; p++) {
        set.add(p);
        if (set.size > 65535) break;
      }
    } else {
      if (!/^\d+$/.test(token)) throw new Error(`Invalid port: '${token}' (must be 1-65535)`);
      const p = Number(token);
      if (p < 1 || p > 65535) throw new Error(`Invalid port: '${token}' (must be 1-65535)`);
      set.add(p);
    }
  }
  if (!set.size) throw new Error("No valid ports specified.");
  return Array.from(set).sort((a, b) => a - b);
}

export function parseTargets(targetSpec, { allowExternal = false, maxHosts = 256 } = {}) {
  const tokens = String(targetSpec || "")
    .trim()
    .split(/[,\s]+/)
    .filter(Boolean);
  if (!tokens.length) throw new Error("Enter at least one IP, IP range, or CIDR subnet.");

  const resolved = [];
  const pushIp = (ip) => {
    resolved.push(ip);
    if (resolved.length > maxHosts * 2) {
      throw new Error(`Target expands beyond safe limit (${maxHosts} hosts per scan).`);
    }
  };

  for (const tok of tokens) {
    if (tok.toLowerCase() === "localhost") {
      pushIp("127.0.0.1");
      continue;
    }
    if (tok.includes("/")) {
      const parts = tok.split("/");
      if (parts.length !== 2) throw new Error(`Invalid CIDR target: '${tok}'`);
      const [base, maskStr] = parts;
      const mask = Number(maskStr);
      if (!isValidIPv4(base) || !/^\d+$/.test(maskStr) || mask < 16 || mask > 32) {
        throw new Error(`Invalid CIDR target: '${tok}' (use IPv4 /16 to /32)`);
      }
      const hostCount = 2 ** (32 - mask);
      if (mask <= 30 && hostCount - 2 > maxHosts) {
        throw new Error(`CIDR '${tok}' expands to ${hostCount - 2} hosts (max ${maxHosts} per scan; use /24 or smaller).`);
      }
      const maskInt = mask === 0 ? 0 : (0xffffffff << (32 - mask)) >>> 0;
      const netInt = (ipToInt(base) & maskInt) >>> 0;
      const bcastInt = (netInt | (~maskInt >>> 0)) >>> 0;
      if (mask === 32) {
        pushIp(intToIp(netInt));
      } else if (mask === 31) {
        pushIp(intToIp(netInt));
        pushIp(intToIp(bcastInt));
      } else {
        for (let cur = netInt + 1; cur < bcastInt; cur++) {
          pushIp(intToIp(cur >>> 0));
        }
      }
      continue;
    }

    if (tok.includes("-")) {
      const dashIdx = tok.indexOf("-");
      const left = tok.slice(0, dashIdx);
      const right = tok.slice(dashIdx + 1);
      if (!isValidIPv4(left)) throw new Error(`Invalid IP range start: '${tok}'`);
      const startInt = ipToInt(left);
      let endInt;
      if (right.includes(".")) {
        if (!isValidIPv4(right)) throw new Error(`Invalid IP range end: '${tok}'`);
        endInt = ipToInt(right);
      } else {
        if (!/^\d{1,3}$/.test(right) || Number(right) > 255) {
          throw new Error(`Invalid IP range end octet: '${tok}'`);
        }
        const octs = left.split(".").map(Number);
        endInt = ipToInt(`${octs[0]}.${octs[1]}.${octs[2]}.${Number(right)}`);
      }
      if (endInt < startInt) throw new Error(`Invalid IP range '${tok}': end precedes start.`);
      if (endInt - startInt + 1 > maxHosts) {
        throw new Error(`IP range '${tok}' exceeds max ${maxHosts} hosts per scan.`);
      }
      for (let cur = startInt; cur <= endInt; cur++) {
        pushIp(intToIp(cur >>> 0));
      }
      continue;
    }

    if (isValidIPv4(tok)) {
      pushIp(tok);
      continue;
    }

    throw new Error(
      `Invalid target '${tok}'. Use IPv4 (192.168.1.10), range (192.168.1.10-15), CIDR (192.168.1.0/24), or localhost.`
    );
  }

  const unique = Array.from(new Set(resolved));
  if (unique.length > maxHosts) {
    throw new Error(`Resolved ${unique.length} unique hosts (max ${maxHosts} per scan).`);
  }

  if (!allowExternal) {
    const external = unique.filter((ip) => !isLabIPv4(ip));
    if (external.length) {
      throw new Error(
        `Blocked non-lab IP(s): ${external.slice(0, 5).join(", ")}. Only RFC1918/loopback targets are allowed unless launched with --allow-external.`
      );
    }
  }
  return unique;
}

function cleanBanner(buf) {
  return buf
    .toString("utf8")
    .replace(/\r/g, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, " ")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 6)
    .join(" | ")
    .slice(0, 400);
}

async function grabBanner(ip, port, timeoutMs = 480, signal) {
  return new Promise((resolve) => {
    let done = false;
    let probeTimer = null;
    const chunks = [];
    const sock = net.createConnection({ host: ip, port });

    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(hardTimer);
      clearTimeout(probeTimer);
      signal?.removeEventListener("abort", onAbort);
      try { sock.destroy(); } catch {}
      const raw = Buffer.concat(chunks);
      resolve(raw.length ? cleanBanner(raw) : "");
    };

    const onAbort = () => finish();
    signal?.addEventListener("abort", onAbort, { once: true });

    const hardTimer = setTimeout(finish, timeoutMs);

    sock.on("connect", () => {
      probeTimer = setTimeout(() => {
        if (done) return;
        try {
          if (port === 6379) {
            sock.write("PING\r\n");
          } else if (port === 11211) {
            sock.write("version\r\n");
          } else if (port === 554) {
            sock.write(`OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n`);
          } else if (!TLS_PORTS.has(port) && !NON_HTTP_PORTS.has(port)) {
            sock.write(`HEAD / HTTP/1.0\r\nHost: ${ip}\r\nConnection: close\r\n\r\n`);
          }
        } catch {}
      }, 150);
    });

    sock.on("data", (d) => {
      chunks.push(d);
      if (Buffer.concat(chunks).length >= 512) finish();
    });
    sock.on("end", finish);
    sock.on("error", finish);
  });
}

async function probeTls(ip, port, timeoutMs = 1100, signal) {
  const attempt = (rejectUnauthorized) =>
    new Promise((resolve, reject) => {
      let settled = false;
      const socket = tls.connect({
        host: ip,
        port,
        servername: net.isIP(ip) ? undefined : ip,
        rejectUnauthorized,
      });

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { socket.destroy(); } catch {}
          reject(new Error("TLS handshake timeout"));
        }
      }, timeoutMs);

      const onAbort = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          try { socket.destroy(); } catch {}
          reject(new Error("Aborted"));
        }
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      socket.on("secureConnect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        try {
          const cert = socket.getPeerCertificate(true);
          const cipher = socket.getCipher() || {};
          const protocol = socket.getProtocol() || "unknown";
          let daysUntilExpiry = null;
          if (cert && cert.valid_to) {
            const expMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expMs)) {
              daysUntilExpiry = Math.floor((expMs - Date.now()) / 86400000);
            }
          }
          const fp = cert && cert.raw
            ? crypto.createHash("sha256").update(cert.raw).digest("hex")
            : null;
          const subjectCn = cert?.subject?.CN || (Array.isArray(cert?.subject?.CN) ? cert.subject.CN[0] : "") || "";
          const issuerCn = cert?.issuer?.CN || cert?.issuer?.O || "";
          const selfSigned = Boolean(
            cert?.subject &&
            cert?.issuer &&
            JSON.stringify(cert.subject) === JSON.stringify(cert.issuer)
          );
          const sanList = cert?.subjectaltname
            ? String(cert.subjectaltname).split(",").map((s) => s.trim()).slice(0, 8)
            : [];
          const info = {
            verified: rejectUnauthorized && socket.authorized,
            verify_error: rejectUnauthorized ? null : (socket.authorizationError || "unverified"),
            self_signed: selfSigned,
            protocol,
            cipher: cipher.name || "unknown",
            key_bits: cert?.bits || null,
            subject_cn: subjectCn,
            issuer_cn: issuerCn,
            san: sanList,
            valid_to: cert?.valid_to || null,
            days_until_expiry: daysUntilExpiry,
            sha256_fingerprint: fp,
          };
          socket.end();
          resolve(info);
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      });

      socket.on("error", (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        try { socket.destroy(); } catch {}
        reject(err);
      });
    });

  try {
    return await attempt(true);
  } catch (err) {
    if (signal?.aborted) return { error: "aborted" };
    try {
      const info = await attempt(false);
      info.verify_error = err?.code || err?.message || "self-signed or untrusted CA";
      return info;
    } catch (err2) {
      return { error: err2?.message || "TLS handshake failed" };
    }
  }
}

async function auditHttp(ip, port, useHttps, timeoutMs = 1100, signal) {
  const client = useHttps ? https : http;
  const doRequest = (method) =>
    new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(new Error("aborted"));
      const req = client.request(
        {
          hostname: ip,
          port,
          path: "/",
          method,
          agent: false,
          timeout: timeoutMs,
          rejectUnauthorized: false,
          headers: {
            "User-Agent": `portwatch/${SCANNER_VERSION}`,
            Connection: "close",
          },
        },
        (res) => {
          res.resume();
          const hdrs = {};
          for (const [k, v] of Object.entries(res.headers || {})) {
            hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
          }
          const present = [];
          const missing = [];
          for (const h of HTTP_SECURITY_HEADERS) {
            if (hdrs[h]) present.push(h);
            else missing.push(h);
          }
          const rawCookies = Array.isArray(res.headers?.["set-cookie"])
            ? res.headers["set-cookie"]
            : res.headers?.["set-cookie"]
            ? [String(res.headers["set-cookie"])]
            : [];
          const cookieIssues = [];
          for (const rawC of rawCookies) {
            const name = rawC.split("=")[0].trim() || "(unnamed)";
            const low = rawC.toLowerCase();
            const gaps = [];
            if (!low.includes("httponly")) gaps.push("missing HttpOnly");
            if (useHttps && !low.includes("secure")) gaps.push("missing Secure");
            if (!low.includes("samesite=")) gaps.push("missing SameSite");
            if (low.includes("samesite=none") && !low.includes("secure")) gaps.push("SameSite=None without Secure");
            if (gaps.length) cookieIssues.push({ name, issues: gaps });
          }
          resolve({
            status_code: res.statusCode || null,
            server: hdrs["server"] || "",
            x_powered_by: hdrs["x-powered-by"] || "",
            redirect_to: hdrs["location"] || "",
            cors_wildcard: hdrs["access-control-allow-origin"] === "*",
            cookie_count: rawCookies.length,
            cookie_issues: cookieIssues,
            present_security_headers: present,
            missing_security_headers: missing,
          });
        }
      );
      req.on("timeout", () => { req.destroy(new Error("HTTP timeout")); });
      req.on("error", reject);
      const onAbort = () => req.destroy(new Error("aborted"));
      signal?.addEventListener("abort", onAbort, { once: true });
      req.on("close", () => signal?.removeEventListener("abort", onAbort));
      req.end();
    });

  try {
    const res = await doRequest("HEAD");
    if (res.status_code === 405 || res.status_code === 501) {
      return await doRequest("GET");
    }
    return res;
  } catch {
    return null;
  }
}

function tcpConnect(ip, port, timeoutMs = 750, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(null);
    let settled = false;
    const t0 = process.hrtime.bigint();
    const sock = net.createConnection({ host: ip, port });

    const done = (open) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      const latencyMs = Number(((Number(process.hrtime.bigint() - t0)) / 1e6).toFixed(2));
      try { sock.destroy(); } catch {}
      resolve(open ? latencyMs : null);
    };

    const onAbort = () => done(false);
    signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => done(false), timeoutMs);

    sock.on("connect", () => done(true));
    sock.on("error", () => done(false));
  });
}

function classifyFinding(port, latencyMs, banner, tlsInfo, httpAudit) {
  const base = PORT_KNOWLEDGE[port] || {
    service: `tcp-${port}`,
    risk: port < 1024 ? "Medium" : "Low",
    mitre: "T1046",
    cwe: "CWE-284",
    note: `TCP port ${port} is open; verify service ownership and restrict exposure if unintended.`,
  };

  let risk = base.risk;
  let note = base.note;
  let service = base.service;

  if (banner) {
    const bLower = banner.toLowerCase();
    if (port === 6379 && banner.includes("+PONG")) {
      risk = "Critical";
      note = "Redis responded +PONG without authentication; bind locally and enforce ACL password immediately.";
    } else if (port === 11211 && bLower.includes("version")) {
      risk = "High";
      note = "Memcached responded to unauthenticated VERSION probe; bind to 127.0.0.1 and disable UDP.";
    } else if (bLower.includes("werkzeug") || bLower.includes("simplehttp") || bLower.includes("flask")) {
      if (RISK_ORDER[risk] > RISK_ORDER.Medium) risk = "Medium";
      note = "Development HTTP server detected; avoid exposing debug/dev servers on network interfaces.";
    } else if (bLower.startsWith("http/") && service.startsWith("tcp-")) {
      service = "http-custom";
    } else if (bLower.startsWith("ssh-") && service.startsWith("tcp-")) {
      service = "ssh";
      risk = "Medium";
    }
  }

  if (httpAudit?.cookie_issues?.length && RISK_ORDER[risk] > RISK_ORDER.Medium) {
    risk = "Medium";
  }

  if (tlsInfo && !tlsInfo.error) {
    if (tlsInfo.days_until_expiry !== null && tlsInfo.days_until_expiry < 0) {
      risk = "High";
      note = `TLS certificate expired ${Math.abs(tlsInfo.days_until_expiry)} day(s) ago; renew certificate immediately.`;
    } else if (!tlsInfo.verified && RISK_ORDER[risk] > RISK_ORDER.Medium) {
      risk = "Medium";
      note = `TLS certificate is self-signed or untrusted (${tlsInfo.verify_error || "unverified"}); deploy CA-signed certificate.`;
    } else if (/TLSv1(\.0|\.1)?$/i.test(tlsInfo.protocol || "") && !/1\.[23]/.test(tlsInfo.protocol || "")) {
      risk = "High";
      note = `Deprecated TLS protocol (${tlsInfo.protocol}) negotiated; enforce TLS 1.2+ / 1.3.`;
    }
  }

  if (httpAudit && !banner && httpAudit.server) {
    banner = `HTTP ${httpAudit.status_code || ""} | Server: ${httpAudit.server}`.trim();
  }

  return {
    port,
    protocol: "tcp",
    state: "open",
    latency_ms: latencyMs,
    service,
    risk,
    mitre: base.mitre,
    cwe: base.cwe,
    banner: banner || "",
    ...(tlsInfo ? { tls: tlsInfo } : {}),
    ...(httpAudit ? { http_audit: httpAudit } : {}),
    security_note: note,
  };
}

async function resolvePtr(ip, timeoutMs = 400) {
  try {
    const result = await Promise.race([
      dns.promises.reverse(ip),
      new Promise((_, rej) => setTimeout(() => rej(new Error("PTR timeout")), timeoutMs)),
    ]);
    return Array.isArray(result) && result.length ? result[0] : "";
  } catch {
    return ip === "127.0.0.1" ? "localhost" : "";
  }
}

export async function scanTargets({
  targets,
  ports = "common",
  banner = true,
  http_audit = true,
  tls: enableTls = true,
  allowExternal = false,
  timeoutMs = 700,
  concurrency = 48,
  signal = null,
  onProgress = null,
  onPortOpen = null,
}) {
  const tStart = Date.now();
  const ips = parseTargets(targets, { allowExternal });
  const portList = parsePorts(ports);

  const tasks = [];
  for (const ip of ips) {
    for (const port of portList) {
      tasks.push({ ip, port });
    }
  }
  if (tasks.length > 100000) {
    throw new Error(`Probe matrix (${tasks.length} probes) exceeds safety limit of 100,000.`);
  }

  const hostMap = new Map(ips.map((ip) => [ip, { ip, hostname: "", open_ports: [] }]));
  const ptrPromises = ips.map(async (ip) => {
    const h = await resolvePtr(ip);
    const entry = hostMap.get(ip);
    if (entry) entry.hostname = h;
  });

  let idx = 0;
  let completed = 0;
  const total = tasks.length;

  const worker = async () => {
    while (true) {
      if (signal?.aborted) return;
      const myIdx = idx++;
      if (myIdx >= total) return;
      const { ip, port } = tasks[myIdx];

      const latencyMs = await tcpConnect(ip, port, timeoutMs, signal);
      completed++;

      if (latencyMs !== null && !signal?.aborted) {
        let grabbed = "";
        let tlsInfo = null;
        let httpAudit = null;

        const likelyTls = TLS_PORTS.has(port);
        if (banner && !likelyTls) {
          grabbed = await grabBanner(ip, port, Math.min(480, timeoutMs), signal);
        }
        if (enableTls && (likelyTls || (grabbed && /tls|ssl/i.test(grabbed)))) {
          tlsInfo = await probeTls(ip, port, Math.min(1200, timeoutMs + 400), signal);
        }
        const looksHttp = HTTP_PORTS.has(port) || /^HTTP\//i.test(grabbed);
        if (http_audit && looksHttp) {
          const isHttps = Boolean(tlsInfo && !tlsInfo.error) || port === 443 || port === 8443;
          httpAudit = await auditHttp(ip, port, isHttps, Math.min(1100, timeoutMs + 400), signal);
        }

        const finding = classifyFinding(port, latencyMs, grabbed, tlsInfo, httpAudit);
        const hostEntry = hostMap.get(ip);
        if (hostEntry) hostEntry.open_ports.push(finding);
        onPortOpen?.(ip, finding);
      }

      if (completed % 10 === 0 || completed === total || latencyMs !== null) {
        onProgress?.(completed, total, ip);
      }
    }
  };

  const workers = Array.from({ length: Math.min(concurrency, Math.max(1, total)) }, () => worker());
  await Promise.all([...workers, ...ptrPromises]);

  const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  let totalOpen = 0;
  const hosts = [];

  for (const h of hostMap.values()) {
    h.open_ports.sort((a, b) => a.port - b.port);
    let score = 0;
    for (const p of h.open_ports) {
      totalOpen++;
      severityCounts[p.risk] = (severityCounts[p.risk] || 0) + 1;
      score += RISK_WEIGHTS[p.risk] || 1;
      if (p.http_audit?.missing_security_headers?.length >= 3) score += 2;
    }
    score = Math.min(100, score);
    const rating =
      score >= 50 ? "Critical" : score >= 25 ? "High" : score >= 10 ? "Medium" : score > 0 ? "Low" : "Minimal";
    hosts.push({
      ip: h.ip,
      hostname: h.hostname,
      open_port_count: h.open_ports.length,
      exposure_score: score,
      exposure_rating: rating,
      open_ports: h.open_ports,
    });
  }

  return {
    scanner_version: SCANNER_VERSION,
    engine: "node",
    target_input: String(targets),
    port_input: String(ports),
    timestamp_utc: new Date().toISOString(),
    duration_seconds: Number(((Date.now() - tStart) / 1000).toFixed(2)),
    cancelled: Boolean(signal?.aborted),
    summary: {
      targets_expanded: ips.length,
      hosts_scanned: hosts.length,
      ports_per_host: portList.length,
      total_open_ports: totalOpen,
      severity_counts: severityCounts,
    },
    hosts,
  };
}

export function computeDiff(baseline, current) {
  const bHosts = Object.fromEntries((baseline.hosts || []).map((h) => [h.ip, h]));
  const cHosts = Object.fromEntries((current.hosts || []).map((h) => [h.ip, h]));
  const ips = Array.from(new Set([...Object.keys(bHosts), ...Object.keys(cHosts)])).sort();

  const newOpen = [];
  const closed = [];
  const changed = [];
  const deltas = [];

  for (const ip of ips) {
    const bp = Object.fromEntries((bHosts[ip]?.open_ports || []).map((p) => [p.port, p]));
    const cp = Object.fromEntries((cHosts[ip]?.open_ports || []).map((p) => [p.port, p]));

    for (const k of Object.keys(cp)) {
      if (!bp[k]) {
        newOpen.push({ ip, port: cp[k].port, service: cp[k].service, risk: cp[k].risk });
      } else if (bp[k].risk !== cp[k].risk || (bp[k].banner || "") !== (cp[k].banner || "")) {
        changed.push({
          ip,
          port: cp[k].port,
          service: cp[k].service,
          prev_risk: bp[k].risk,
          curr_risk: cp[k].risk,
          prev_banner: bp[k].banner || "",
          curr_banner: cp[k].banner || "",
        });
      }
    }
    for (const k of Object.keys(bp)) {
      if (!cp[k]) closed.push({ ip, port: bp[k].port, service: bp[k].service, risk: bp[k].risk });
    }
    const bs = bHosts[ip]?.exposure_score || 0;
    const cs = cHosts[ip]?.exposure_score || 0;
    if (bs !== cs || Object.keys(bp).length !== Object.keys(cp).length) {
      deltas.push({ ip, baseline_score: bs, current_score: cs, score_delta: cs - bs });
    }
  }

  return {
    baseline_id: baseline.scan_id,
    current_id: current.scan_id,
    baseline_timestamp: baseline.timestamp_utc,
    current_timestamp: current.timestamp_utc,
    new_open_ports: newOpen,
    closed_ports: closed,
    changed_ports: changed,
    host_deltas: deltas,
    has_changes: Boolean(newOpen.length || closed.length || changed.length || deltas.length),
  };
}

class HistoryStore {
  constructor(filePath = null) {
    this.filePath = filePath;
    this.scans = [];
    this.nextId = 1;
    if (filePath && fs.existsSync(filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
        if (Array.isArray(parsed)) {
          this.scans = parsed;
          const maxId = parsed.reduce((m, r) => Math.max(m, Number(r.scan_id) || 0), 0);
          this.nextId = maxId + 1;
        }
      } catch {
        this.scans = [];
      }
    }
  }
  save(report) {
    const id = this.nextId++;
    const stored = { scan_id: id, ...report };
    this.scans.unshift(stored);
    if (this.scans.length > 50) this.scans = this.scans.slice(0, 50);
    this.#flush();
    return stored;
  }
  list() {
    return this.scans.map((r) => ({
      id: r.scan_id,
      timestamp_utc: r.timestamp_utc,
      target_input: r.target_input,
      port_input: r.port_input || "common",
      hosts_scanned: r.summary?.hosts_scanned || 0,
      total_open_ports: r.summary?.total_open_ports || 0,
      critical_count: r.summary?.severity_counts?.Critical || 0,
      high_count: r.summary?.severity_counts?.High || 0,
      duration_seconds: r.duration_seconds,
      cancelled: Boolean(r.cancelled),
    }));
  }
  get(id) {
    return this.scans.find((r) => r.scan_id === id) || null;
  }
  delete(id) {
    const before = this.scans.length;
    this.scans = this.scans.filter((r) => r.scan_id !== id);
    if (this.scans.length !== before) this.#flush();
    return this.scans.length !== before;
  }
  #flush() {
    if (!this.filePath) return;
    try {
      fs.writeFileSync(this.filePath, JSON.stringify(this.scans, null, 2), "utf8");
    } catch {}
  }
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on("data", (c) => {
      len += c.length;
      if (len > maxBytes) {
        req.destroy();
        reject(new Error("Request payload too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error("Invalid JSON request body"));
      }
    });
    req.on("error", reject);
  });
}

function safeTokenMatch(actual, expected) {
  if (!actual || !expected) return false;
  const a = Buffer.from(String(actual));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createWorkbenchServer({
  htmlPath = path.join(__dirname, "networkportscan.html"),
  historyPath = path.join(__dirname, ".portwatch-history.json"),
  allowExternal = false,
  sessionToken = crypto.randomBytes(24).toString("hex"),
} = {}) {
  const history = new HistoryStore(historyPath);
  const activeScans = new Map();
  let pendingTempId = 10000;

  const sendJson = (res, status, data) => {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    });
    res.end(body);
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const pathname = url.pathname;

    if ((req.method === "GET" || req.method === "HEAD") && (pathname === "/" || pathname === "/networkportscan.html")) {
      try {
        let html = fs.readFileSync(htmlPath, "utf8");
        html = html.replace(
          /window\.__PORTWATCH_TOKEN__\s*=\s*"__SESSION_TOKEN__";/,
          `window.__PORTWATCH_TOKEN__ = "${sessionToken}";`
        );
        html = html.replace(
          /window\.__PORTWATCH_ALLOW_EXTERNAL__\s*=\s*(false|true);/,
          `window.__PORTWATCH_ALLOW_EXTERNAL__ = ${Boolean(allowExternal)};`
        );
        html = html.replace(
          /window\.__PORTWATCH_ENGINE__\s*=\s*"[^"]*";/,
          `window.__PORTWATCH_ENGINE__ = "node";`
        );
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
          "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        });
        res.end(req.method === "HEAD" ? undefined : html);
      } catch (err) {
        sendJson(res, 500, { error: `Failed to load UI: ${err.message}` });
      }
      return;
    }

    if (req.method === "GET" && pathname === "/api/health") {
      sendJson(res, 200, {
        ok: true,
        engine: "node",
        version: SCANNER_VERSION,
        allow_external: allowExternal,
        active_scans: activeScans.size,
      });
      return;
    }

    if (pathname.startsWith("/api/")) {
      const token = req.headers["x-netscan-token"];
      if (!safeTokenMatch(token, sessionToken)) {
        sendJson(res, 401, { error: "Unauthorized: invalid session token." });
        return;
      }
    }

    if (req.method === "POST" && pathname === "/api/scan/stream") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
        return;
      }

      const targets = body.targets || "";
      const ports = body.ports || "common";
      try {
        parseTargets(targets, { allowExternal });
        parsePorts(ports);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
        return;
      }

      const streamKey = ++pendingTempId;
      const ac = new AbortController();
      activeScans.set(streamKey, ac);
      req.on("close", () => {
        if (!res.writableEnded) ac.abort();
      });

      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      });

      const writeEvent = (evt, data) => {
        if (res.writableEnded || res.destroyed) return;
        res.write(`event: ${evt}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      writeEvent("started", { scan_id: streamKey });

      try {
        const report = await scanTargets({
          targets,
          ports,
          banner: body.banner !== false,
          http_audit: body.http_audit !== false,
          tls: body.tls !== false,
          allowExternal,
          signal: ac.signal,
          onProgress: (completed, total, currentIp) => {
            writeEvent("progress", { completed, total, current_ip: currentIp });
          },
          onPortOpen: (ip, finding) => {
            writeEvent("port_open", { ip, finding });
          },
        });
        const saved = history.save(report);
        writeEvent(report.cancelled ? "cancelled" : "done", { report: saved });
      } catch (err) {
        writeEvent("error", { error: err.message });
      } finally {
        activeScans.delete(streamKey);
        if (!res.writableEnded) res.end();
      }
      return;
    }

    if (req.method === "POST" && pathname === "/api/scan/cancel") {
      try {
        const body = await readJsonBody(req);
        const scanId = Number(body.scan_id);
        const ac = activeScans.get(scanId);
        if (ac) {
          ac.abort();
          sendJson(res, 200, { cancelled: true, scan_id: scanId });
        } else {
          sendJson(res, 404, { error: "Scan not active" });
        }
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    if (req.method === "GET" && pathname === "/api/history") {
      sendJson(res, 200, { scans: history.list() });
      return;
    }

    const histMatch = pathname.match(/^\/api\/history\/(\d+)$/);
    if (histMatch) {
      const id = Number(histMatch[1]);
      if (req.method === "GET") {
        const found = history.get(id);
        if (!found) sendJson(res, 404, { error: "Scan not found" });
        else sendJson(res, 200, found);
        return;
      }
      if (req.method === "DELETE") {
        if (history.delete(id)) sendJson(res, 200, { deleted: id });
        else sendJson(res, 404, { error: "Scan not found" });
        return;
      }
    }

    if (req.method === "GET" && pathname === "/api/diff") {
      const baseId = Number(url.searchParams.get("baseline"));
      const currId = Number(url.searchParams.get("current"));
      const b = history.get(baseId);
      const c = history.get(currId);
      if (!b || !c) {
        sendJson(res, 404, { error: "Baseline or current scan not found" });
        return;
      }
      sendJson(res, 200, computeDiff(b, c));
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  return { server, history, sessionToken };
}

function openBrowser(url) {
  const cmd =
    process.platform === "win32"
      ? ["cmd", ["/c", "start", "", url]]
      : process.platform === "darwin"
      ? ["open", [url]]
      : ["xdg-open", [url]];
  execFile(cmd[0], cmd[1], () => {});
}

async function runCli() {
  const args = process.argv.slice(2);
  const hasFlag = (f) => args.includes(f);
  const getArg = (f, fallback = null) => {
    const idx = args.indexOf(f);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
  };

  const allowExternal = hasFlag("--allow-external");

  if (hasFlag("--scan") || (!hasFlag("--ui") && args.length > 0 && !args[0].startsWith("--"))) {
    const target = getArg("--scan") || (args[0] && !args[0].startsWith("--") ? args[0] : "127.0.0.1");
    const ports = getArg("-p") || getArg("--ports") || "common";
    const report = await scanTargets({
      targets: target,
      ports,
      banner: !hasFlag("--no-banner"),
      http_audit: !hasFlag("--no-http-audit"),
      tls: !hasFlag("--no-tls"),
      allowExternal,
    });
    if (hasFlag("--json")) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`portwatch v${SCANNER_VERSION} | target="${target}" | ports=${ports} | ${report.duration_seconds}s`);
      for (const h of report.hosts) {
        console.log(`\nHost ${h.ip} (${h.hostname || "no PTR"}) — Exposure ${h.exposure_score}/100 [${h.exposure_rating}]`);
        if (!h.open_ports.length) {
          console.log("  (no open ports discovered)");
        }
        for (const p of h.open_ports) {
          console.log(`  ${String(p.port).padEnd(6)} tcp  ${p.service.padEnd(14)} ${p.risk.padEnd(9)} ${p.latency_ms}ms  ${p.banner || ""}`);
        }
      }
    }
    return;
  }

  const port = Number(getArg("--port") || process.env.PORT || 8787);
  const { server } = createWorkbenchServer({ allowExternal });
  server.listen(port, "127.0.0.1", () => {
    const addr = server.address();
    const url = `http://127.0.0.1:${addr.port}/`;
    console.log(`portwatch v${SCANNER_VERSION} live workbench -> ${url}`);
    console.log(`policy: ${allowExternal ? "external targets enabled (--allow-external)" : "lab targets only (RFC1918 / loopback)"}`);
    if (!hasFlag("--no-open")) openBrowser(url);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runCli().catch((err) => {
    console.error(`portwatch error: ${err.message}`);
    process.exit(1);
  });
}
