"""Generate DKIM key pair + SPF/DKIM/DMARC records. Writes keys/, zone.json and zone.txt (BIND format).

Usage:  python setup_lab.py --domain example.lab --ip 203.0.113.10 --dmarc monitor
        python setup_lab.py --domain example.lab --ip 203.0.113.10 --dmarc enforce   # phase 2
"""
import argparse
import base64
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DMARC_POLICY = {"monitor": "none", "quarantine": "quarantine", "enforce": "reject"}


def generate_dkim_keys(key_dir, selector, bits=2048):
    """Create the RSA key pair once (re-running keeps the same key). Returns the public key as base64 DER."""
    os.makedirs(key_dir, exist_ok=True)
    priv_path = os.path.join(key_dir, f"{selector}.private.pem")
    if os.path.exists(priv_path):
        with open(priv_path, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        with open(priv_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        os.chmod(priv_path, 0o600)  # private key must never be world-readable
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_b64 = base64.b64encode(der).decode()
    with open(os.path.join(key_dir, f"{selector}.public.txt"), "w") as f:
        f.write(pub_b64)
    return pub_b64


def build_records(domain, selector, ip, pub_b64, dmarc_mode):
    policy = DMARC_POLICY[dmarc_mode]
    return {
        domain: {"TXT": [f"v=spf1 ip4:{ip} -all"], "A": [ip], "MX": [[10, f"mail.{domain}"]]},
        f"mail.{domain}": {"A": [ip]},
        f"{selector}._domainkey.{domain}": {"TXT": [f"v=DKIM1; k=rsa; p={pub_b64}"]},
        f"_dmarc.{domain}": {"TXT": [f"v=DMARC1; p={policy}; adkim=r; aspf=r; pct=100; rua=mailto:dmarc@{domain}"]},
    }


def to_bind(records):
    lines = []
    for name, rr in records.items():
        for txt in rr.get("TXT", []):
            chunks = " ".join(f'"{txt[i:i + 255]}"' for i in range(0, len(txt), 255))  # TXT strings max 255 chars
            lines.append(f"{name}. IN TXT {chunks}")
        for a in rr.get("A", []):
            lines.append(f"{name}. IN A {a}")
        for pref, host in rr.get("MX", []):
            lines.append(f"{name}. IN MX {pref} {host}.")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="example.lab")
    ap.add_argument("--selector", default="s1")
    ap.add_argument("--ip", default="203.0.113.10", help="authorized sending IP")
    ap.add_argument("--dmarc", choices=DMARC_POLICY, default="monitor")
    a = ap.parse_args()

    recs = build_records(a.domain, a.selector, a.ip, generate_dkim_keys("keys", a.selector), a.dmarc)
    json.dump(recs, open("zone.json", "w"), indent=2)
    open("zone.txt", "w").write(to_bind(recs))
    print(f"keys/{a.selector}.private.pem created (keep secret)\nzone.json + zone.txt written (DMARC mode: {a.dmarc})\n")
    print(to_bind(recs))
