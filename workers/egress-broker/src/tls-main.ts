import { readFile } from "node:fs/promises";
import { createTlsConnectBroker } from "./tls-connect.js";

const registrationFile = process.env.OWERA_TLS_BROKER_REGISTRATION_FILE;
if (!registrationFile) {
  process.stderr.write("TLS broker registration file is required\n");
  process.exitCode = 1;
} else {
  const broker = createTlsConnectBroker({
    loadRegistration: async () => JSON.parse(await readFile(registrationFile, "utf8")),
  });
  broker.listen(8444, "0.0.0.0");
  broker.once("error", () => {
    process.stderr.write("TLS broker failed to start\n");
    process.exitCode = 1;
  });
}
