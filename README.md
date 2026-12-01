# Secure Email Authentication Gateway (SPF + DKIM + DMARC)

Lab implementation: generates keys and DNS records, signs test emails, and analyses raw emails with a CLI and a web tool.
Everything runs **offline** against a local lab zone (`zone.json`); add `--live` / the "live DNS" checkbox to use real DNS for a domain you own.

## Quick start
```bash
pip install -r requirements.txt
python setup_lab.py --domain example.lab --ip 203.0.113.10 --dmarc monitor   # keys + DNS records (phase 1)
python sign_email.py                                                          # signed / tampered / spoofed samples
python authcheck.py samples/1_legit_signed.eml --ip 203.0.113.10             # CLI check
uvicorn web_app:app --reload                                                  # web tool: http://127.0.0.1:8000
pytest -q                                                                     # 6 tests
```

## Phases (requirement mapping)
| Requirement | Where |
|---|---|
| SPF record | `v=spf1 ip4:<ip> -all` (only the authorized IP may send; `-all` = hard fail) |
| DKIM key pair + DNS + signing | `setup_lab.py` (RSA-2048, private key chmod 600, public key as `s1._domainkey` TXT), `sign_email.py` |
| DMARC monitor → enforce | `--dmarc monitor` (`p=none`) first, read `rua` reports, then `--dmarc quarantine` → `--dmarc enforce` (`p=reject`) |
| Header analysis tool | `authcheck.py` (CLI) and `web_app.py` (web UI + JSON API `/api/analyze`) |

Publishing for a real domain: copy the lines from `zone.txt` into your DNS provider (TXT records for the domain, `s1._domainkey`, `_dmarc`).

## How the three protocols fit together
- **SPF**: is this *IP* allowed to send for the envelope (Return-Path) domain?
- **DKIM**: was the message *signed by the domain's key* and unmodified (headers + body hash)?
- **DMARC**: does an SPF or DKIM **pass align with the visible From domain**? If not, apply the domain owner's policy (none / quarantine / reject). SPF and DKIM alone don't check the From header users see; DMARC closes that gap.

## Sample results (lab zone, `p=none` unless stated)
| Sample | SPF | DKIM | DMARC |
|---|---|---|---|
| 1_legit_signed (IP 203.0.113.10) | PASS | PASS | **PASS** |
| 2_tampered — body altered in transit | PASS | **FAIL** (body hash mismatch) | PASS (SPF aligned still saves it) |
| 3_spoofed — attacker, From: ceo@example.lab, IP 198.51.100.99 | NONE | NONE | **FAIL** → delivered (monitor mode) |
| 3_spoofed with `p=reject` | NONE | NONE | **FAIL → reject** |

Sample 2 shows why both mechanisms exist: DMARC passes if *either* aligned check passes.

## Web tool / CLI
Paste raw email (headers + body) and optional sender IP. Output: SPF, DKIM (per signature, with reason), DMARC (alignment + policy + action), and anything an existing `Authentication-Results` header claims (shown separately from our own verification). If no IP is given it is read from the bottom-most `Received` header.

## Limitations
- Organizational domain = last two labels (breaks for `.co.uk`); production should use the Public Suffix List.
- DMARC `pct`, `ruf`, and aggregate-report processing are not implemented (`rua` is published only).
- ARC / forwarded-mail handling and DKIM key rotation are out of scope.
