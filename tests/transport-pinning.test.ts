import { createServer } from "node:http";
import {
  getDefaultAutoSelectFamily,
  setDefaultAutoSelectFamily,
} from "node:net";
import { afterEach, expect, it } from "vitest";
import { defaultPinnedTransport } from "../packages/scope/dist/index.js";

const servers: Array<ReturnType<typeof createServer>> = [];

afterEach(async () => {
  await Promise.all(
    servers
      .splice(0)
      .map(
        (server) =>
          new Promise<void>((resolve) => server.close(() => resolve())),
      ),
  );
});

it("pins an address when Node requests all DNS answers", async () => {
  const server = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end();
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("Expected TCP address");

  const prior = getDefaultAutoSelectFamily();
  setDefaultAutoSelectFamily(true);
  try {
    const result = await defaultPinnedTransport({
      url: new URL(`http://unresolvable.example:${address.port}/`),
      pinnedAddress: "127.0.0.1",
      family: 4,
      method: "HEAD",
      headers: {},
      signal: new AbortController().signal,
    });
    expect(result.status).toBe(200);
  } finally {
    setDefaultAutoSelectFamily(prior);
  }
});

it("stops buffering a response at the byte ceiling", async () => {
  const server = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("a".repeat(2048));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("Expected TCP address");
  await expect(
    defaultPinnedTransport({
      url: new URL(`http://unresolvable.example:${address.port}/`),
      pinnedAddress: "127.0.0.1",
      family: 4,
      method: "GET",
      headers: {},
      signal: new AbortController().signal,
      maxResponseBytes: 1024,
    }),
  ).rejects.toThrow(/byte budget/);
});
