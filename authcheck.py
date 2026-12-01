"""Core SPF / DKIM / DMARC analysis + CLI.

  python authcheck.py samples/1_legit_signed.eml --ip 203.0.113.10 --zone zone.json
  python authcheck.py message.eml --ip 1.2.3.4 --live        # real DNS
"""
import argparse
import email
import json
import re
from email.utils import parseaddr

import dkim
import spf

from dns_lab import LabZone, LiveDNS


# ---------- helpers ----------
def domain_of(addr):
    return parseaddr(addr)[1].rpartition("@")[2].lower()


def org_domain(domain):
    """Naive organizational domain (last two labels). Production code should use the Public Suffix List."""
    return ".".join(domain.split(".")[-2:])


def aligned(d1, d2, mode):
    return d1 == d2 if mode == "s" else org_domain(d1) == org_domain(d2)


def parse_tags(record):
    return {k.strip(): v.strip() for k, _, v in (p.partition("=") for p in record.split(";") if "=" in p)}


def first_public_ip(msg):
    """Fallback: sender IP from the bottom-most Received header."""
    for hdr in reversed(msg.get_all("Received", [])):
        m = re.search(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?", hdr)
        if m:
            return m.group(1)
    return None


# ---------- SPF ----------
def check_spf(resolver, ip, mailfrom, helo):
    def lookup(name, qtype, *_, **__):
        out = []
        for r in resolver.lookup(name, qtype):
            if qtype == "TXT":
                r = [r.encode()]
            elif qtype == "MX":
                r = tuple(r)
            out.append(((name, qtype), r))
        return out

    spf.DNSLookup = lookup  # route pyspf through our resolver (lab zone or live DNS)
    result, explanation = spf.check2(ip, mailfrom, helo)
    return {"result": result, "domain": domain_of(mailfrom), "explanation": explanation}


# ---------- DKIM ----------
def check_dkim(resolver, raw):
    def dnsfunc(name, timeout=5):
        name = name.decode() if isinstance(name, bytes) else name
        txt = resolver.txt(name)
        return txt[0].encode() if txt else None

    msg = email.message_from_bytes(raw)
    results = []
    for i, header in enumerate(msg.get_all("DKIM-Signature", [])):
        tags = parse_tags(re.sub(r"\s+", "", header))
        try:
            ok = dkim.DKIM(raw).verify(idx=i, dnsfunc=dnsfunc)
            reason = "signature verified" if ok else "signature invalid"
        except dkim.DKIMException as e:
            ok, reason = False, str(e)
        results.append({"result": "pass" if ok else "fail", "domain": tags.get("d", "?"),
                        "selector": tags.get("s", "?"), "reason": reason})
    return results or [{"result": "none", "domain": None, "selector": None, "reason": "no DKIM-Signature header"}]


# ---------- DMARC ----------
def check_dmarc(resolver, from_domain, spf_res, dkim_res):
    record = None
    for cand in (from_domain, org_domain(from_domain)):
        txts = [t for t in resolver.txt(f"_dmarc.{cand}") if t.startswith("v=DMARC1")]
        if txts:
            record = txts[0]
            break
    if not record:
        return {"result": "none", "policy": None, "reason": "no DMARC record published"}
    tags = parse_tags(record)
    spf_aligned = spf_res["result"] == "pass" and aligned(spf_res["domain"], from_domain, tags.get("aspf", "r"))
    dkim_aligned = any(d["result"] == "pass" and d["domain"] and aligned(d["domain"], from_domain, tags.get("adkim", "r"))
                       for d in dkim_res)
    passed = spf_aligned or dkim_aligned
    policy = tags.get("sp", tags.get("p", "none")) if from_domain != org_domain(from_domain) and "sp" in tags else tags.get("p", "none")
    action = "deliver" if passed else {"none": "deliver (monitor only)", "quarantine": "quarantine", "reject": "reject"}.get(policy, "deliver")
    return {"result": "pass" if passed else "fail", "policy": policy, "spf_aligned": spf_aligned,
            "dkim_aligned": dkim_aligned, "action": action, "record": record,
            "reason": "aligned SPF or DKIM pass" if passed else "no aligned SPF/DKIM pass"}


# ---------- reported header parsing ----------
def parse_authentication_results(raw):
    """Parse an existing Authentication-Results header (what the receiving server claims)."""
    msg = email.message_from_bytes(raw)
    out = []
    for hdr in msg.get_all("Authentication-Results", []):
        hdr = re.sub(r"\s+", " ", hdr)
        out.append({"authserv_id": hdr.split(";")[0].strip(),
                    "results": {m.group(1).lower(): m.group(2).lower()
                                for m in re.finditer(r"\b(spf|dkim|dmarc)=(\w+)", hdr)},
                    "raw": hdr})
    return out


# ---------- top level ----------
def analyze(raw, ip=None, resolver=None):
    resolver = resolver or LiveDNS()
    msg = email.message_from_bytes(raw)
    from_domain = domain_of(msg.get("From", ""))
    mailfrom = parseaddr(msg.get("Return-Path", ""))[1] or parseaddr(msg.get("From", ""))[1]
    ip = ip or first_public_ip(msg)
    spf_res = check_spf(resolver, ip, mailfrom, domain_of(mailfrom)) if ip else \
        {"result": "none", "domain": domain_of(mailfrom), "explanation": "no sender IP supplied"}
    dkim_res = check_dkim(resolver, raw)
    dmarc_res = check_dmarc(resolver, from_domain, spf_res, dkim_res)
    return {"from": msg.get("From"), "envelope_from": mailfrom, "sender_ip": ip, "spf": spf_res,
            "dkim": dkim_res, "dmarc": dmarc_res, "reported_by_server": parse_authentication_results(raw)}


def format_report(r):
    d, p = r["dmarc"], r["dmarc"].get("policy")
    lines = [f"From: {r['from']}   Envelope: {r['envelope_from']}   IP: {r['sender_ip']}",
             f"SPF   : {r['spf']['result'].upper():9s} (domain {r['spf']['domain']})"]
    lines += [f"DKIM  : {k['result'].upper():9s} (d={k['domain']}, s={k['selector']}) {k['reason']}" for k in r["dkim"]]
    lines.append(f"DMARC : {d['result'].upper():9s} policy={p}  -> {d.get('action', '-')}  [{d['reason']}]")
    for h in r["reported_by_server"]:
        lines.append(f"Server-reported ({h['authserv_id']}): {h['results']}")
    return "\n".join(lines)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Check SPF/DKIM/DMARC of a raw email (.eml)")
    ap.add_argument("file")
    ap.add_argument("--ip", help="connecting server IP (default: from Received header)")
    ap.add_argument("--zone", default="zone.json", help="lab zone file")
    ap.add_argument("--live", action="store_true", help="use real DNS instead of lab zone")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = analyze(open(a.file, "rb").read(), a.ip, LiveDNS() if a.live else LabZone(a.zone))
    print(json.dumps(res, indent=2) if a.json else format_report(res))
