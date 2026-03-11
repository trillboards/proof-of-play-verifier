#!/usr/bin/env node
/**
 * Trillboards Proof-of-Play Verifier (Node.js)
 *
 * Verifies Ed25519 signatures on proof-of-play records.
 * No API key required — verification is fully public.
 */

const crypto = require('crypto');
const https = require('https');

const PUBLIC_KEY_URL = 'https://api.trillboards.com/v1/advertiser/proof/.well-known/public-key';

// Ed25519 DER prefix for public keys (30 2a 30 05 06 03 2b 65 70 03 21 00)
const ED25519_PUBLIC_DER_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/**
 * Fetch the public key from the Trillboards API
 * @returns {Promise<string>} Public key hex string
 */
function fetchPublicKey() {
  return new Promise((resolve, reject) => {
    https.get(PUBLIC_KEY_URL, res => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const json = JSON.parse(data);
          resolve(json.publicKey);
        } catch (err) {
          reject(new Error('Failed to parse public key response'));
        }
      });
    }).on('error', reject);
  });
}

/**
 * Convert a hex public key to a Node.js KeyObject
 * @param {string} hexKey - 32-byte hex public key
 * @returns {crypto.KeyObject}
 */
function hexToPublicKey(hexKey) {
  const keyBytes = Buffer.from(hexKey, 'hex');
  const derKey = Buffer.concat([ED25519_PUBLIC_DER_PREFIX, keyBytes]);
  return crypto.createPublicKey({ key: derKey, format: 'der', type: 'spki' });
}

/**
 * Verify a proof-of-play signature
 * @param {Object} proof
 * @param {string} proof.signature - Full signature string (e.g., "ed25519=abc123...")
 * @param {number|string} proof.timestamp - Unix timestamp (ms) or ISO string
 * @param {string} proof.adId - Ad/campaign ID
 * @param {string} proof.impressionId - Impression ID
 * @param {string} proof.screenId - Screen ID
 * @param {string} proof.deviceId - Device ID
 * @param {string} proof.publicKeyHex - 32-byte hex public key
 * @returns {{ valid: boolean, version: string, reason: string|null }}
 */
function verifyProof({ signature, timestamp, adId, impressionId, screenId, deviceId, publicKeyHex }) {
  // Parse signature prefix
  let version, sigValue;
  if (signature.startsWith('ed25519=')) {
    version = 'v2';
    sigValue = signature.slice(8);
  } else if (signature.startsWith('sha256=')) {
    return { valid: false, version: 'v1', reason: 'v1_hmac_not_supported_for_external_verification' };
  } else {
    return { valid: false, version: 'unknown', reason: 'unrecognized_signature_prefix' };
  }

  // Reconstruct payload
  const payload = `${version}.${timestamp}.${adId || ''}.${impressionId || ''}.${screenId || ''}.${deviceId || ''}`;

  try {
    const publicKey = hexToPublicKey(publicKeyHex);
    const signatureBytes = Buffer.from(sigValue, 'hex');
    const isValid = crypto.verify(null, Buffer.from(payload), publicKey, signatureBytes);

    return {
      valid: isValid,
      version,
      reason: isValid ? null : 'signature_mismatch'
    };
  } catch (err) {
    return { valid: false, version, reason: `verification_error: ${err.message}` };
  }
}

// ── CLI Demo ──
async function main() {
  console.log('=== Trillboards Proof-of-Play Verifier ===\n');

  // Fetch public key
  console.log('Fetching public key...');
  const publicKeyHex = await fetchPublicKey();
  console.log(`Public key: ${publicKeyHex.substring(0, 16)}... (${publicKeyHex.length / 2} bytes)\n`);

  // Example: verify a proof from the API
  console.log('To verify a proof, call verifyProof() with:');
  console.log('  - signature: "ed25519=<hex>" from the proof record');
  console.log('  - timestamp, adId, impressionId, screenId, deviceId');
  console.log('  - publicKeyHex: the key fetched above\n');

  // You can also use the server-side verification endpoint:
  console.log('Or use server-side verification:');
  console.log('  POST https://api.trillboards.com/v1/advertiser/proof/verify-proof');
  console.log('  { signature, timestamp, adId, impressionId, screenId, deviceId }\n');

  // Demo with a generated signature
  console.log('Generating demo proof...');
  const demoTimestamp = Date.now();
  const demoPayload = `v2.${demoTimestamp}.demo-ad.demo-imp.demo-screen.demo-device`;

  // Generate a throwaway key pair for demo
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const demoSig = crypto.sign(null, Buffer.from(demoPayload), privateKey);
  const demoSigHex = `ed25519=${demoSig.toString('hex')}`;

  // Export the demo public key as hex
  const demoKeyDer = publicKey.export({ type: 'spki', format: 'der' });
  const demoPubHex = demoKeyDer.slice(ED25519_PUBLIC_DER_PREFIX.length).toString('hex');

  const result = verifyProof({
    signature: demoSigHex,
    timestamp: demoTimestamp,
    adId: 'demo-ad',
    impressionId: 'demo-imp',
    screenId: 'demo-screen',
    deviceId: 'demo-device',
    publicKeyHex: demoPubHex
  });

  console.log(`Result: ${JSON.stringify(result, null, 2)}\n`);

  // Tamper test
  const tampered = verifyProof({
    signature: demoSigHex,
    timestamp: demoTimestamp,
    adId: 'TAMPERED-ad',
    impressionId: 'demo-imp',
    screenId: 'demo-screen',
    deviceId: 'demo-device',
    publicKeyHex: demoPubHex
  });

  console.log(`Tampered result: ${JSON.stringify(tampered, null, 2)}`);
}

if (require.main === module) {
  main().catch(err => {
    console.error('Error:', err.message);
    process.exit(1);
  });
}

module.exports = { verifyProof, fetchPublicKey, hexToPublicKey };
