const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

function defaultKeyFile() {
  return path.join(os.homedir(), ".securecfg", "keys.json");
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

function b64(data) {
  return Buffer.from(data).toString("base64");
}

function fromB64(value) {
  return Buffer.from(value, "base64");
}

class SecureConfig {
  constructor(opts = {}) {
    this.keyFile = opts.keyFile || process.env.SECURECFG_KEY_FILE || defaultKeyFile();
  }

  initKey(keyId) {
    const id = keyId || `k-${Date.now()}`;
    let keys = { active: null, keys: {} };
    if (fs.existsSync(this.keyFile)) {
      keys = readJson(this.keyFile);
    }
    if (keys.keys[id]) {
      throw new Error(`Key already exists: ${id}`);
    }
    keys.keys[id] = {
      material_b64: b64(crypto.randomBytes(32)),
      created_at: new Date().toISOString(),
    };
    keys.active = id;
    writeJson(this.keyFile, keys);
    return id;
  }

  getActiveKey() {
    if (!fs.existsSync(this.keyFile)) {
      throw new Error("No keyring found. Initialize a key first.");
    }
    const keys = readJson(this.keyFile);
    const keyId = keys.active;
    if (!keyId || !keys.keys[keyId]) {
      throw new Error("No active key configured.");
    }
    return { keyId, key: fromB64(keys.keys[keyId].material_b64) };
  }

  encryptString(plaintext, metadata = {}) {
    const { keyId, key } = this.getActiveKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      version: 1,
      algorithm: "AES-256-GCM",
      key_id: keyId,
      nonce: b64(iv),
      ciphertext: b64(ciphertext),
      tag: b64(tag),
      created_at: new Date().toISOString(),
      metadata,
    };
  }

  decryptEnvelope(envelope) {
    const keys = readJson(this.keyFile);
    const rec = keys.keys[envelope.key_id];
    if (!rec) {
      throw new Error(`Unknown key id: ${envelope.key_id}`);
    }

    const key = fromB64(rec.material_b64);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, fromB64(envelope.nonce));
    decipher.setAuthTag(fromB64(envelope.tag));
    const plaintext = Buffer.concat([
      decipher.update(fromB64(envelope.ciphertext)),
      decipher.final(),
    ]);
    return plaintext.toString("utf8");
  }
}

module.exports = { SecureConfig };
