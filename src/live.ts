/**
 * Live TLS handshake: fetch the presented chain for a host.
 *
 * Node tls does not use env proxies, so when an HTTP(S)_PROXY is
 * set we open the tunnel ourselves with an HTTP CONNECT request and
 * then run tls.connect over it. rejectUnauthorized is false on
 * purpose: p256gate judges the chain itself (including whether the
 * anchor is a known public CA root) instead of asking the OS to
 * trust it. Timeout 10s. Never sends anything except the handshake.
 */
import net from "node:net";
import tls from "node:tls";
import { X509Certificate } from "node:crypto";
import { inspectCert } from "./certs.js";
import type { CertInfo } from "./types.js";

const TIMEOUT_MS = 10000;

function proxyFor(host: string): URL | null {
  const noProxy = (process.env.NO_PROXY ?? process.env.no_proxy ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (
    noProxy.some(
      (n) => host.toLowerCase() === n || host.toLowerCase().endsWith(`.${n}`),
    )
  ) {
    return null;
  }
  const raw =
    process.env.HTTPS_PROXY ??
    process.env.https_proxy ??
    process.env.HTTP_PROXY ??
    process.env.http_proxy ??
    "";
  if (!raw) return null;
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

function connectDirect(host: string, port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, host);
    sock.setTimeout(TIMEOUT_MS);
    sock.once("connect", () => resolve(sock));
    sock.once("timeout", () => {
      sock.destroy();
      reject(new Error(`connection to ${host}:${port} timed out`));
    });
    sock.once("error", reject);
  });
}

function connectViaProxy(
  host: string,
  port: number,
  proxy: URL,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(Number(proxy.port || 8080), proxy.hostname);
    sock.setTimeout(TIMEOUT_MS);
    let buf = Buffer.alloc(0);
    let settled = false;
    const fail = (e: Error) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(e);
    };
    sock.once("timeout", () =>
      fail(new Error(`proxy connect to ${host}:${port} timed out`)),
    );
    sock.once("error", fail);
    sock.on("connect", () => {
      const headers: string[] = [
        `CONNECT ${host}:${port} HTTP/1.1`,
        `Host: ${host}:${port}`,
      ];
      if (proxy.username) {
        const auth = Buffer.from(
          `${proxy.username}:${decodeURIComponent(proxy.password)}`,
        ).toString("base64");
        headers.push(`Proxy-Authorization: Basic ${auth}`);
      }
      headers.push("Connection: close", "", "");
      sock.write(headers.join("\r\n"));
    });
    sock.on("data", (d: Buffer) => {
      if (settled) return;
      buf = Buffer.concat([buf, d]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      const head = buf.subarray(0, idx).toString();
      if (!/^HTTP\/1\.[01] 200/.test(head)) {
        fail(
          new Error(`proxy refused CONNECT: ${head.split("\r\n")[0] ?? head}`),
        );
        return;
      }
      settled = true;
      resolve(sock);
    });
  });
}

/**
 * Return the presented chain as CertInfo, leaf first.
 * Throws on connect/handshake failure or an empty chain.
 */
export async function fetchChain(host: string): Promise<CertInfo[]> {
  const port = 443;
  const proxy = proxyFor(host);
  const sock = proxy
    ? await connectViaProxy(host, port, proxy)
    : await connectDirect(host, port);
  return new Promise((resolve, reject) => {
    const secure = tls.connect({
      socket: sock,
      servername: host,
      rejectUnauthorized: false,
    });
    secure.setTimeout(TIMEOUT_MS);
    secure.once("timeout", () => {
      secure.destroy();
      reject(new Error(`TLS handshake with ${host} timed out`));
    });
    secure.once("error", (e) => {
      secure.destroy();
      reject(new Error(`TLS handshake with ${host} failed: ${e.message}`));
    });
    secure.once("secureConnect", () => {
      try {
        const raw = secure.getPeerCertificate(true);
        const pems: string[] = [];
        const seen = new Set<string>();
        let cur: Record<string, unknown> | undefined = raw as unknown as Record<
          string,
          unknown
        >;
        while (
          cur &&
          typeof cur === "object" &&
          Object.keys(cur).length > 0 &&
          pems.length < 10
        ) {
          const fp = cur["fingerprint256"];
          if (typeof fp !== "string" || seen.has(fp)) break;
          seen.add(fp);
          const cert = new X509Certificate(cur["raw"] as Buffer);
          pems.push(cert.toString());
          const next = cur["issuerCertificate"] as
            Record<string, unknown> | undefined;
          if (!next || next === cur) break;
          cur = next;
        }
        secure.destroy();
        if (pems.length === 0) {
          reject(new Error(`no certificate presented by ${host}`));
          return;
        }
        resolve(pems.map((p, i) => inspectCert(p, i)));
      } catch (e) {
        secure.destroy();
        reject(e);
      }
    });
  });
}
