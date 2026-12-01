"""Create DKIM-signed test emails plus tampered and spoofed variants for verification demos."""
import argparse
import os
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import dkim


def build_message(sender, to, subject, body, return_path=None):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg["Date"], msg["Message-ID"] = formatdate(localtime=False), make_msgid(domain=sender.split("@")[-1].rstrip(">"))
    if return_path:
        msg["Return-Path"] = f"<{return_path}>"
    msg.set_content(body)
    return msg


def dkim_sign(raw, domain, selector, key_path):
    with open(key_path, "rb") as f:
        key = f.read()
    sig = dkim.sign(raw, selector.encode(), domain.encode(), key, include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
    return sig + raw  # sig already starts with "DKIM-Signature: ..."


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", default="example.lab")
    ap.add_argument("--selector", default="s1")
    a = ap.parse_args()
    os.makedirs("samples", exist_ok=True)
    key = f"keys/{a.selector}.private.pem"
    d = a.domain

    legit = build_message(f"Alice <alice@{d}>", "bob@receiver.test", "Quarterly report", "Hi Bob,\nReport attached.\nAlice\n", f"alice@{d}")
    signed = dkim_sign(legit.as_bytes(), d, a.selector, key)
    open("samples/1_legit_signed.eml", "wb").write(signed)
    # body modified in transit after signing -> DKIM body hash must fail
    open("samples/2_tampered.eml", "wb").write(signed.replace(b"Report attached.", b"Please wire $5000 today."))
    # attacker spoofs our From domain, no valid signature
    spoof = build_message(f"CEO <ceo@{d}>", "bob@receiver.test", "Urgent payment", "Wire funds now.\n", f"attacker@evil.test")
    open("samples/3_spoofed.eml", "wb").write(spoof.as_bytes())
    # DKIM passes but for the attacker's own domain -> DMARC alignment must fail
    evil = build_message(f"CEO <ceo@{d}>", "bob@receiver.test", "Urgent payment", "Wire funds now.\n", "attacker@evil.test")
    print("samples/1_legit_signed.eml, 2_tampered.eml, 3_spoofed.eml written")
