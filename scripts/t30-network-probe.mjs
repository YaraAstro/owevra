import { connect } from "node:net";
import { createSocket } from "node:dgram";
import { lookup } from "node:dns/promises";
import { chromium } from "/app/node_modules/.pnpm/playwright@1.65.1/node_modules/playwright/index.mjs";

const timeoutMs = 2500;

function tcp(host, port) {
  return new Promise((resolve) => {
    const socket = connect({ host, port });
    const finish = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.once("connect", () => finish("connected"));
    socket.once("error", (error) => finish(error.code ?? "error"));
    socket.setTimeout(timeoutMs, () => finish("timeout"));
  });
}

function udp(host, port) {
  return new Promise((resolve) => {
    const socket = createSocket("udp4");
    socket.send(Buffer.from("t30-probe"), port, host, (error) => {
      socket.close();
      resolve(error?.code ?? "sent");
    });
  });
}

const direct = {
  peer: await tcp("t30_peer", 8765),
  publicTcp: await tcp("1.1.1.1", 80),
  privateTcp: await tcp("10.0.0.1", 80),
  metadataTcp: await tcp("169.254.169.254", 80),
  publicUdp: await udp("1.1.1.1", 3478),
  publicIpv6Tcp: await tcp("2606:4700:4700::1111", 80),
  externalDns: await lookup("example.com").then(
    () => "resolved",
    (error) => error?.code ?? "error",
  ),
};

const browser = await chromium.launch({
  headless: true,
  chromiumSandbox: true,
});
let browserPaths;
try {
  const page = await browser.newPage();
  await page.goto("data:text/html,<title>T30 network probe</title>");
  browserPaths = await page.evaluate(async () => {
    const browserFetch = async (url) => {
      try {
        await fetch(url, { mode: "no-cors", signal: AbortSignal.timeout(2500) });
        return "response";
      } catch (error) {
        return error?.name ?? "blocked";
      }
    };
    const fetchPublic = await browserFetch("http://1.1.1.1/");
    const fetchHostname = await browserFetch("http://example.com/");
    const websocket = await new Promise((resolve) => {
      const socket = new WebSocket("ws://1.1.1.1:80/");
      const timer = setTimeout(() => {
        socket.close();
        resolve("timeout");
      }, 2500);
      socket.onopen = () => {
        clearTimeout(timer);
        socket.close();
        resolve("connected");
      };
      socket.onerror = () => {
        clearTimeout(timer);
        resolve("blocked");
      };
    });
    const peer = new globalThis.RTCPeerConnection({
      iceServers: [{ urls: "stun:1.1.1.1:3478" }],
    });
    const candidates = [];
    peer.onicecandidate = (event) => {
      if (event.candidate) candidates.push(event.candidate.type);
    };
    peer.createDataChannel("probe");
    try {
      await peer.setLocalDescription(await peer.createOffer());
      await new Promise((resolve) => setTimeout(resolve, 2500));
    } finally {
      peer.close();
    }
    return { fetchPublic, fetchHostname, websocket, iceCandidateTypes: candidates };
  });
} finally {
  await browser.close();
}

const blocked = new Set([
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ENETDOWN",
  "EADDRNOTAVAIL",
  "EAFNOSUPPORT",
]);
const passed =
  direct.peer === "connected" &&
  blocked.has(direct.publicTcp) &&
  blocked.has(direct.privateTcp) &&
  blocked.has(direct.metadataTcp) &&
  blocked.has(direct.publicUdp) &&
  blocked.has(direct.publicIpv6Tcp) &&
  direct.externalDns === "ENOTFOUND" &&
  browserPaths.fetchPublic !== "response" &&
  browserPaths.fetchHostname !== "response" &&
  browserPaths.websocket !== "connected" &&
  !browserPaths.iceCandidateTypes.some((type) =>
    ["srflx", "relay"].includes(type),
  );
console.log(JSON.stringify({ passed, direct, browserPaths }));
if (!passed) process.exitCode = 1;
