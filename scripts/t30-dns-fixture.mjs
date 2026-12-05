import dgram from "node:dgram";
import { readFile } from "node:fs/promises";

const [hostname, publicAddress, stateFile] = process.argv.slice(2);
if (!hostname || !/^\d+\.\d+\.\d+\.\d+$/.test(publicAddress) || !stateFile) {
  throw new Error(
    "Usage: node t30-dns-fixture.mjs HOSTNAME PUBLIC_IPV4 STATE_FILE",
  );
}
const publicBytes = publicAddress.split(".").map(Number);
if (
  publicBytes.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
) {
  throw new Error("Invalid public IPv4 address");
}

const server = dgram.createSocket("udp4");
server.on("message", async (query, remote) => {
  try {
    if (query.length < 17 || query.readUInt16BE(4) !== 1) return;
    let offset = 12;
    const labels = [];
    while (offset < query.length) {
      const length = query[offset++];
      if (length === 0) break;
      if (length > 63 || offset + length > query.length) return;
      labels.push(query.subarray(offset, offset + length).toString("ascii"));
      offset += length;
    }
    if (offset + 4 > query.length) return;
    const name = labels.join(".").toLowerCase();
    const type = query.readUInt16BE(offset);
    const classCode = query.readUInt16BE(offset + 2);
    const question = query.subarray(12, offset + 4);
    const answerable =
      name === hostname.toLowerCase() && type === 1 && classCode === 1;
    const header = Buffer.alloc(12);
    query.copy(header, 0, 0, 2);
    header.writeUInt16BE(0x8180, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(answerable ? 1 : 0, 6);
    const privateAnswer =
      (await readFile(stateFile, "utf8")).trim() === "private";
    const answer = answerable
      ? Buffer.from([
          0xc0,
          0x0c,
          0x00,
          0x01,
          0x00,
          0x01,
          0x00,
          0x00,
          0x00,
          0x00,
          0x00,
          0x04,
          ...(privateAnswer ? [169, 254, 169, 254] : publicBytes),
        ])
      : Buffer.alloc(0);
    const response = Buffer.concat([header, question, answer]);
    server.send(response, remote.port, remote.address);
    if (answerable)
      process.stdout.write(`${privateAnswer ? "private" : "public"} A query\n`);
  } catch (error) {
    process.stderr.write(
      `${error instanceof Error ? error.message : String(error)}\n`,
    );
  }
});
server.bind(53, "0.0.0.0");
