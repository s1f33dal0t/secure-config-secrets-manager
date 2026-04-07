const assert = require("assert");
const { SecureConfig } = require("./index");

const sdk = new SecureConfig();
const keyId = sdk.initKey(`k-js-${Date.now()}`);
assert.ok(keyId.startsWith("k-js-"));

const envelope = sdk.encryptString("HELLO=world\n");
const plaintext = sdk.decryptEnvelope(envelope);
assert.strictEqual(plaintext, "HELLO=world\n");

console.log("JS SDK tests passed");
