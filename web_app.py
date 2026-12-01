"""Web tool: paste a raw email (headers + body) -> SPF/DKIM/DMARC summary.
Run: uvicorn web_app:app --reload      UI: http://127.0.0.1:8000     API docs: /docs
"""
import html
import os

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from authcheck import analyze
from dns_lab import LabZone, LiveDNS

ZONE_FILE = os.getenv("ZONE_FILE", "zone.json")
app = FastAPI(title="Email Authentication Analyzer")

PAGE = """<!doctype html><meta charset=utf-8><title>Email Auth Analyzer</title>
<style>body{{font-family:system-ui;max-width:900px;margin:2rem auto;padding:0 1rem}}
textarea{{width:100%;height:260px;font-family:monospace}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}
td,th{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left}}.pass{{background:#d4edda}}.fail{{background:#f8d7da}}.none{{background:#fff3cd}}</style>
<h1>Email Authentication Analyzer</h1>
<form method=post action=/analyze>
<p>Raw email (full headers + body):</p><textarea name=raw required>{raw}</textarea>
<p>Sender IP: <input name=ip value="{ip}" placeholder="203.0.113.10">
&nbsp;<label><input type=checkbox name=live value=1 {live}> use live DNS (default: lab zone.json)</label></p>
<button>Analyze</button></form>{result}"""


def esc(x):
    return html.escape(str(x))


def render_result(r):
    rows = [("SPF", r["spf"]["result"], f"domain: {r['spf']['domain']}")]
    rows += [("DKIM", k["result"], f"d={k['domain']} s={k['selector']} — {k['reason']}") for k in r["dkim"]]
    d = r["dmarc"]
    rows.append(("DMARC", d["result"], f"policy={d.get('policy')} → {d.get('action', '-')} ({d['reason']})"))
    body = "".join(f"<tr class='{esc(res)}'><td>{esc(n)}</td><td><b>{esc(res.upper())}</b></td><td>{esc(det)}</td></tr>"
                   for n, res, det in rows)
    reported = "".join(f"<li>{esc(h['authserv_id'])}: {esc(h['results'])}</li>" for h in r["reported_by_server"])
    return (f"<h2>Result</h2><p>From: <b>{esc(r['from'])}</b> | Envelope: {esc(r['envelope_from'])} | IP: {esc(r['sender_ip'])}</p>"
            f"<table><tr><th>Check</th><th>Result</th><th>Details</th></tr>{body}</table>"
            + (f"<h3>Reported by receiving server (Authentication-Results)</h3><ul>{reported}</ul>" if reported else ""))


def run(raw: str, ip: str, live: bool):
    return analyze(raw.replace("\r\n", "\n").encode(), ip or None, LiveDNS() if live else LabZone(ZONE_FILE))


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE.format(raw="", ip="", live="", result="")


@app.post("/analyze", response_class=HTMLResponse)
def analyze_form(raw: str = Form(...), ip: str = Form(""), live: str = Form("")):
    return PAGE.format(raw=esc(raw), ip=esc(ip), live="checked" if live else "", result=render_result(run(raw, ip, bool(live))))


class AnalyzeRequest(BaseModel):
    raw_email: str
    sender_ip: str | None = None
    live_dns: bool = False


@app.post("/api/analyze")
def analyze_api(req: AnalyzeRequest):
    """JSON API: returns the full SPF/DKIM/DMARC analysis."""
    return run(req.raw_email, req.sender_ip, req.live_dns)
