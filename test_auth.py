import pytest
from fastapi.testclient import TestClient

import setup_lab
from authcheck import analyze
from dns_lab import LabZone
from web_app import app

IP_OK, IP_BAD = "203.0.113.10", "198.51.100.99"
read = lambda n: open(f"samples/{n}.eml", "rb").read()
zone = LabZone("zone.json")


def test_legit_passes_everything():
    r = analyze(read("1_legit_signed"), IP_OK, zone)
    assert (r["spf"]["result"], r["dkim"][0]["result"], r["dmarc"]["result"]) == ("pass", "pass", "pass")


def test_tampered_body_breaks_dkim():
    r = analyze(read("2_tampered"), IP_OK, zone)
    assert r["dkim"][0]["result"] == "fail" and r["dmarc"]["spf_aligned"] and not r["dmarc"]["dkim_aligned"]


def test_spoof_fails_dmarc():
    assert analyze(read("3_spoofed"), IP_BAD, zone)["dmarc"]["result"] == "fail"


def test_unauthorized_ip_fails_spf():
    assert analyze(read("1_legit_signed"), IP_BAD, zone)["spf"]["result"] == "fail"


def test_enforce_policy_rejects_spoof(tmp_path, monkeypatch):
    recs = setup_lab.build_records("example.lab", "s1", IP_OK, open("keys/s1.public.txt").read(), "enforce")
    import json
    p = tmp_path / "z.json"; p.write_text(json.dumps(recs))
    assert analyze(read("3_spoofed"), IP_BAD, LabZone(str(p)))["dmarc"]["action"] == "reject"


def test_web_api():
    c = TestClient(app)
    r = c.post("/api/analyze", json={"raw_email": read("1_legit_signed").decode(), "sender_ip": IP_OK}).json()
    assert r["dmarc"]["result"] == "pass"
    assert c.get("/").status_code == 200
    assert "PASS" in c.post("/analyze", data={"raw": read("1_legit_signed").decode(), "ip": IP_OK}).text
