"""Verify the published starter registry against its pinned trust anchors."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

INDEX_SHA256 = "7ebc94b8580e18d44cc88e06494d760b747a144833139ac5fbdba05c70ad45fe"
PUBLISHER_FINGERPRINT = "eb3931cc71c8b0cac6afa189f10427be31c72ea68ac216104a28b4576e49af65"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(root):
    index_bytes = (root / "index.json").read_bytes()
    require(digest(index_bytes) == INDEX_SHA256, "index hash mismatch")
    require((root / "index.sha256").read_text().split() == [INDEX_SHA256, "index.json"],
            "index checksum sidecar mismatch")
    index = json.loads(index_bytes)
    key = root / "PUBLISHER_PUBLIC_KEY.pem"
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"])
    require(der.startswith(ED25519_SPKI_PREFIX) and len(der) == len(ED25519_SPKI_PREFIX) + 32,
            "publisher key is not an Ed25519 public key")
    raw_key = der[len(ED25519_SPKI_PREFIX):]
    require(digest(raw_key) == PUBLISHER_FINGERPRINT, "publisher fingerprint mismatch")
    packages = index["packages"]
    require(len(packages) == 2, "unexpected starter package count")
    for package in packages:
        package_path = root / package["package_path"]
        descriptor = json.loads((root / package["signature_path"]).read_bytes())
        package_hash = digest(package_path.read_bytes())
        require(package_hash == package["sha256"] == descriptor["sha256"], "package hash mismatch")
        require(descriptor["algorithm"] == "Ed25519", "unexpected signature algorithm")
        require(package["fingerprint"] == descriptor["fingerprint"] == PUBLISHER_FINGERPRINT,
                "signature fingerprint mismatch")
        require(base64.b64decode(descriptor["public_key"], validate=True) == raw_key, "signature key mismatch")
        signature = base64.b64decode(descriptor["signature"], validate=True)
        require(len(signature) == 64, "invalid Ed25519 signature length")
        with tempfile.TemporaryDirectory() as tmp:
            sig_path = Path(tmp) / "signature.bin"
            sig_path.write_bytes(signature)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key),
                            "-rawin", "-in", str(package_path), "-sigfile", str(sig_path)], check=True)
        print(f"Verified {package['name']} {package['version']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    verify(parser.parse_args().registry)
