"""Host, path, and method policy for the HTTP forward proxy."""
from __future__ import annotations


class Firewall:
    """Apply deny-list rules to a destination host and URL path."""

    def __init__(self, rules: dict):
        self.blocked_domains = [d.lower().lstrip(".") for d in rules.get("blocked_domains", [])]
        self.blocked_paths = [p.lower() for p in rules.get("blocked_paths", [])]
        self.blocked_methods = {m.upper() for m in rules.get("blocked_methods", [])}

    def check(self, host: str, path: str, method: str) -> tuple[bool, str]:
        host = host.lower().rstrip(".")
        for domain in self.blocked_domains:
            if host == domain or host.endswith("." + domain):
                return False, f"domain '{domain}' is blocked"

        lowered_path = path.lower()
        for fragment in self.blocked_paths:
            if fragment in lowered_path:
                return False, f"URL contains blocked path text '{fragment}'"

        method = method.upper()
        if method in self.blocked_methods:
            return False, f"HTTP method '{method}' is blocked"

        return True, "allowed"
