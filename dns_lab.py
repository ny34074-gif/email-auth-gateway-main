"""DNS access: a local 'lab zone' (JSON) so everything works offline, or live DNS via dnspython."""
import json

import dns.exception
import dns.resolver


class LabZone:
    """Resolver backed by zone.json: {"name": {"TXT": [...], "A": [...], "MX": [...]}}."""

    def __init__(self, path):
        with open(path) as f:
            self.records = json.load(f)

    def lookup(self, name, rtype):
        return self.records.get(name.rstrip(".").lower(), {}).get(rtype, [])

    def txt(self, name):
        return self.lookup(name, "TXT")


class LiveDNS:
    """Real DNS lookups (use when your domain is actually published)."""

    def lookup(self, name, rtype):
        try:
            ans = dns.resolver.resolve(name, rtype, lifetime=5)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
        if rtype == "TXT":
            return ["".join(s.decode() for s in r.strings) for r in ans]
        if rtype == "MX":
            return [(r.preference, str(r.exchange).rstrip(".")) for r in ans]
        return [r.address for r in ans]

    def txt(self, name):
        return self.lookup(name, "TXT")
