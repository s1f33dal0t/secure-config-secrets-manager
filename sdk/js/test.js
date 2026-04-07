const fs = require("fs");
const { SecureConfig } = require("./index");

function run() {
  const mode = process.argv[2];
  const sdk = new SecureConfig();

  if (mode === "encrypt") {
    const envelope = sdk.encryptString("FROM_JS=yes\n", { source: "js-test" });
    process.stdout.write(JSON.stringify(envelope));
    return;
  }

  if (mode === "decrypt") {
    const filePath = process.argv[3];
    if (!filePath) {
      throw new Error("decrypt mode requires a JSON envelope file path");
    }
    const envelope = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const plaintext = sdk.decryptEnvelope(envelope);
    process.stdout.write(plaintext.trim());
    return;
  }

  throw new Error("Unknown mode. Use: encrypt | decrypt");
}

run();
