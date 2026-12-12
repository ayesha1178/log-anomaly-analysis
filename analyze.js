const fs = require("fs");

const MAX_FAILS = 5;                  // failures that count as suspicious
const WINDOW_MS = 10 * 60 * 1000;     // ...within 10 minutes
const NIGHT_END_HOUR = 5;             // 00:00-04:59 is "off hours"

const rows = fs.readFileSync(process.argv[2] || "sample_logs.csv", "utf8")
  .trim().split(/\r?\n/).slice(1)     // drop header
  .map((line) => {
    const [timestamp, user, ip, event] = line.split(",");
    return { timestamp, user, ip, event, time: Date.parse(timestamp) };
  })
  .sort((a, b) => a.time - b.time);

const findings = [];
const fails = {};                     // ip -> times of recent failures
const flagged = new Set();            // ips that crossed the threshold

function report(row, severity, reason, action) {
  findings.push([row.timestamp, severity, row.user, row.ip, reason, action]);
}

for (const row of rows) {
  if (Number.isNaN(row.time)) throw new Error("Bad timestamp: " + row.timestamp);
  const recent = (fails[row.ip] || []).filter((t) => row.time - t <= WINDOW_MS);

  if (row.event === "LOGIN_FAILED") {
    recent.push(row.time);
    if (recent.length === MAX_FAILS) {
      flagged.add(row.ip);
      report(row, "MEDIUM", "Repeated login failures", "Check source; consider blocking");
    }
  }
  fails[row.ip] = recent;

  if (row.event === "LOGIN_SUCCESS") {
    if (flagged.has(row.ip) && recent.length >= MAX_FAILS)
      report(row, "HIGH", "Success after repeated failures", "Reset password; review session");
    if (Number(row.timestamp.slice(11, 13)) < NIGHT_END_HOUR)
      report(row, "LOW", "Off-hours login", "Confirm with the user");
  }
  if (row.event === "USER_CREATED")
    report(row, "MEDIUM", "New account created", "Verify it was approved");
  if (row.event === "LOG_CLEARED")
    report(row, "HIGH", "Log was cleared", "Investigate; restore from backup");
}

const header = ["timestamp", "severity", "user", "source_ip", "reason", "follow_up"];
fs.writeFileSync("findings.csv", [header, ...findings].map((r) => r.join(",")).join("\n") + "\n");

console.log(`Events analysed: ${rows.length}\nFindings: ${findings.length}\n`);
console.table(findings.map((f) => Object.fromEntries(header.slice(0, 5).map((h, i) => [h, f[i]]))));
