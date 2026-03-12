# Proof-of-Play Verifier

Standalone tools to verify Trillboards proof-of-play signatures. Advertisers can independently verify that their ads were actually displayed on screens using Ed25519 cryptographic proofs.

## How It Works

Every impression on the Trillboards network generates a cryptographic proof:
1. The server signs a payload using Ed25519: `v2.{timestamp}.{adId}.{impressionId}.{screenId}.{deviceId}`
2. The signature is returned as `ed25519={hex_signature}`
3. Anyone can verify the signature using the public key from `/.well-known/public-key`

## Node.js

```bash
cd node
npm install
node verify.js
```

```javascript
const { verifyProof, fetchPublicKey } = require('./verify');

const publicKey = await fetchPublicKey();
const result = verifyProof({
  signature: 'ed25519=abc123...',
  timestamp: 1705401600000,
  adId: 'campaign-123',
  impressionId: 'imp-456',
  screenId: 'screen-789',
  deviceId: 'device-abc',
  publicKeyHex: publicKey
});

console.log(result.valid); // true or false
```

## Python

```bash
cd python
pip install -r requirements.txt
python verify.py
```

```python
from verify import verify_proof, fetch_public_key

public_key = fetch_public_key()
result = verify_proof(
    signature='ed25519=abc123...',
    timestamp=1705401600000,
    ad_id='campaign-123',
    impression_id='imp-456',
    screen_id='screen-789',
    device_id='device-abc',
    public_key_hex=public_key
)

print(result['valid'])  # True or False
```

## API Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/v1/advertiser/proof/.well-known/public-key` | GET | None | Get Ed25519 public key |
| `/v1/advertiser/proof/verify-proof` | POST | None | Server-side verification |
| `/v1/advertiser/proof/signature-info` | GET | None | Signature format documentation |

## Signature Format

```
Payload: v2.{timestamp}.{adId}.{impressionId}.{screenId}.{deviceId}
Signature: ed25519={64-byte-hex-signature}
Algorithm: Ed25519
```

## Related

- [API Documentation](https://api.trillboards.com/docs/proof-of-play)
- [DOOH Agent Example](https://github.com/trillboards/dooh-agent-example) -- build a DOOH advertising agent with MCP or REST
- [MCP Server (Streamable HTTP)](https://api.trillboards.com/mcp/)
- [Smithery Listing](https://smithery.ai/servers/trillboards/dooh-advertising)
- [NPM SDK](https://www.npmjs.com/package/@trillboards/ads-sdk)

## License

MIT
