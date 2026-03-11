#!/usr/bin/env python3
"""
Trillboards Proof-of-Play Verifier (Python)

Verifies Ed25519 signatures on proof-of-play records.
No API key required — verification is fully public.
"""

import json
import sys
from typing import Optional

import nacl.signing
import nacl.exceptions
import requests

PUBLIC_KEY_URL = "https://api.trillboards.com/v1/advertiser/proof/.well-known/public-key"


def fetch_public_key() -> str:
    """Fetch the public key from the Trillboards API."""
    resp = requests.get(PUBLIC_KEY_URL, timeout=10)
    resp.raise_for_status()
    return resp.json()["publicKey"]


def verify_proof(
    signature: str,
    timestamp,
    ad_id: str = "",
    impression_id: str = "",
    screen_id: str = "",
    device_id: str = "",
    public_key_hex: str = "",
) -> dict:
    """
    Verify a proof-of-play Ed25519 signature.

    Args:
        signature: Full signature string (e.g., "ed25519=abc123...")
        timestamp: Unix timestamp (ms) or ISO string
        ad_id: Ad/campaign ID
        impression_id: Impression ID
        screen_id: Screen ID
        device_id: Device ID
        public_key_hex: 32-byte hex public key

    Returns:
        dict with 'valid' (bool), 'version' (str), 'reason' (str or None)
    """
    # Parse signature prefix
    if signature.startswith("ed25519="):
        version = "v2"
        sig_value = signature[8:]
    elif signature.startswith("sha256="):
        return {"valid": False, "version": "v1", "reason": "v1_hmac_not_supported"}
    else:
        return {"valid": False, "version": "unknown", "reason": "unrecognized_prefix"}

    # Reconstruct payload
    payload = f"{version}.{timestamp}.{ad_id}.{impression_id}.{screen_id}.{device_id}"

    try:
        public_key_bytes = bytes.fromhex(public_key_hex)
        verify_key = nacl.signing.VerifyKey(public_key_bytes)
        sig_bytes = bytes.fromhex(sig_value)

        # Ed25519 verify — raises BadSignatureError if invalid
        verify_key.verify(payload.encode(), sig_bytes)
        return {"valid": True, "version": version, "reason": None}
    except nacl.exceptions.BadSignatureError:
        return {"valid": False, "version": version, "reason": "signature_mismatch"}
    except Exception as e:
        return {"valid": False, "version": version, "reason": f"verification_error: {e}"}


def main():
    print("=== Trillboards Proof-of-Play Verifier (Python) ===\n")

    # Fetch public key
    print("Fetching public key...")
    try:
        public_key_hex = fetch_public_key()
        print(f"Public key: {public_key_hex[:16]}... ({len(public_key_hex) // 2} bytes)\n")
    except Exception as e:
        print(f"Could not fetch public key: {e}")
        print("Continuing with demo using generated keys...\n")
        public_key_hex = None

    # Demo with generated key pair
    print("Generating demo proof...")
    import time

    signing_key = nacl.signing.SigningKey.generate()
    verify_key = signing_key.verify_key
    demo_pub_hex = verify_key.encode().hex()

    demo_timestamp = int(time.time() * 1000)
    payload = f"v2.{demo_timestamp}.demo-ad.demo-imp.demo-screen.demo-device"
    signed = signing_key.sign(payload.encode())
    demo_sig = f"ed25519={signed.signature.hex()}"

    result = verify_proof(
        signature=demo_sig,
        timestamp=demo_timestamp,
        ad_id="demo-ad",
        impression_id="demo-imp",
        screen_id="demo-screen",
        device_id="demo-device",
        public_key_hex=demo_pub_hex,
    )
    print(f"Result: {json.dumps(result, indent=2)}\n")

    # Tamper test
    tampered = verify_proof(
        signature=demo_sig,
        timestamp=demo_timestamp,
        ad_id="TAMPERED-ad",
        impression_id="demo-imp",
        screen_id="demo-screen",
        device_id="demo-device",
        public_key_hex=demo_pub_hex,
    )
    print(f"Tampered result: {json.dumps(tampered, indent=2)}")


if __name__ == "__main__":
    main()
