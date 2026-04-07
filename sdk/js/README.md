# securecfg-sdk (JS)

Node.js SDK for the `securecfg` envelope format.

## Install

```bash
cd sdk/js
npm install
```

## Usage

```js
const { SecureConfig } = require("./index");

const sdk = new SecureConfig();
sdk.initKey();

const envelope = sdk.encryptString("API_KEY=123\n", { source: ".env" });
const plaintext = sdk.decryptEnvelope(envelope);
console.log(plaintext);
```

The key file format is compatible with the Python implementation at `~/.securecfg/keys.json`.
