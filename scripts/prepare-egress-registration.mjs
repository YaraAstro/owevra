import { createHash, randomBytes } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";

const [jobPath, approvalPath, outputDirectory] = process.argv.slice(2);
if (!jobPath || !approvalPath || !outputDirectory) {
  process.stderr.write(
    "Usage: node scripts/prepare-egress-registration.mjs JOB.json LIVE_APPROVAL.json OUTPUT_DIR\n",
  );
  process.exit(2);
}

const job = JSON.parse(await readFile(jobPath, "utf8"));
const liveApproval = JSON.parse(await readFile(approvalPath, "utf8"));
if (
  !job ||
  job.workerType !== "browser" ||
  !job.approvalSnapshot ||
  job.approvalSnapshot.jobId !== job.jobId ||
  liveApproval.approvalId !== job.approvalSnapshot.record?.approvalId
) {
  throw new Error("Job and live approval identifiers do not match");
}
const token = randomBytes(32).toString("base64url");
const tokenSha256 = createHash("sha256").update(token).digest("hex");
await mkdir(outputDirectory, { recursive: true, mode: 0o700 });
const registrationFile = path.join(outputDirectory, "registration.json");
const tokenFile = path.join(outputDirectory, "token");
await writeFile(
  registrationFile,
  `${JSON.stringify({ job, liveApproval, tokenSha256 })}\n`,
  { flag: "wx", mode: 0o600 },
);
await writeFile(tokenFile, `${token}\n`, { flag: "wx", mode: 0o600 });
process.stdout.write(
  `Broker registration: ${registrationFile}\nBrowser token file: ${tokenFile}\n`,
);
