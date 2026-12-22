"""Curated OctaStrike tool wrappers exposed to the LLM as LangChain tools.

Each wrapper is a thin client over an OctaStrike server endpoint. Responses are
redacted and an engagement scope is enforced before any call. Internal details
are intentionally terse.
"""

from __future__ import annotations

import json
import os
import tempfile
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import requests
from langchain_core.tools import tool

from redaction import HITS_HEADER, count_hits, redact  # reuse the existing redaction engine

from . import config


# ---------------------------------------------------------------------------
# Scope enforcement + HTTP helper
# ---------------------------------------------------------------------------

class ScopeError(Exception):
    """Raised when a requested target is outside the engagement scope."""


def _host_of(target: str) -> str:
    """Extract a bare hostname from a URL or host[:port] string."""
    t = target.strip()
    if "://" not in t:
        t = "//" + t  # let urlparse find the netloc
    return (urllib.parse.urlparse(t).hostname or "").lower()


def _check_scope(target: str) -> None:
    host = _host_of(target)
    if host not in config.SCOPE:
        raise ScopeError(
            f"Target host {host!r} is not in scope {sorted(config.SCOPE)}. "
            f"Refusing to run. (Set OCTASTRIKE_SCOPE to authorize more hosts.)"
        )


def _host_port(target: str) -> Tuple[str, str]:
    """Split a URL / host[:port] into (bare_host, port_or_empty)."""
    t = target.strip()
    if "://" not in t:
        t = "//" + t
    parsed = urllib.parse.urlparse(t)
    return (parsed.hostname or target.strip()), (str(parsed.port) if parsed.port else "")


def _server_is_local() -> bool:
    """True when the OctaStrike server shares this filesystem (localhost)."""
    return _host_of(config.SERVER_URL) in {"localhost", "127.0.0.1", "::1", ""}


def _post(endpoint: str, payload: Dict[str, Any], scope_field: str = "target",
          scope_value: Optional[str] = None) -> Dict[str, Any]:
    """POST to an OctaStrike tool endpoint and return a redacted result dict.

    The scope check uses scope_value when given, else payload[scope_field]. This
    lets a wrapper scope-check the real URL even when the payload field carries a
    normalized value (e.g. a bare host, or a temp-file path for httpx -l).

    The result carries a "redactions" list: how many values each redaction rule
    replaced, on the server and here (counts and rule names only).
    """
    target = str(scope_value if scope_value is not None else payload.get(scope_field, ""))
    try:
        _check_scope(target)
    except ScopeError as e:
        return _finish({"success": False, "error": str(e), "out_of_scope": True}, {})

    url = f"{config.SERVER_URL}/{endpoint.lstrip('/')}"
    try:
        resp = requests.post(url, json=payload, timeout=config.TOOL_TIMEOUT)
        resp.raise_for_status()
        return _finish(resp.json(), _server_hits(resp))
    except requests.exceptions.RequestException as e:
        return _finish({"success": False, "error": f"Request failed: {e}"}, {})
    except ValueError as e:  # non-JSON body
        return _finish({"success": False, "error": f"Bad response: {e}"}, {})


def _server_hits(resp: "requests.Response") -> Optional[Dict[str, int]]:
    """Per-rule counts the server reported, or None if it did not report any."""
    raw = resp.headers.get(HITS_HEADER)
    if raw is None:
        return None  # older server without redaction reporting
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return {str(k): int(v) for k, v in data.items()
            if isinstance(v, int) and not isinstance(v, bool)}


def _finish(result: Any, server_hits: Optional[Dict[str, int]]) -> Any:
    with count_hits() as local_hits:
        result = redact(result)
    if not isinstance(result, dict):
        return result
    hits = dict(server_hits or {})
    for name, n in local_hits.items():
        hits[name] = hits.get(name, 0) + n
    # A list of {"rule", "count"} rather than {rule: count}: rule names such as
    # "password_flag" would make the redactor treat the counts as secret values.
    result["redactions"] = [{"rule": k, "count": v} for k, v in sorted(hits.items())]
    result["redactions_reported"] = server_hits is not None
    return result


# ---------------------------------------------------------------------------
# Throttling: cap each scanner's request rate so a run cannot exhaust the target.
# ---------------------------------------------------------------------------

def _throttle_flags(tool_name: str, rate: int) -> List[Tuple[Tuple[str, ...], str]]:
    """(flag aliases, flag+value to add) per tool, for about `rate` requests/s."""
    return {
        "httpx": [(("-rl", "-rate-limit"), f"-rl {rate}")],
        "katana": [(("-rl", "-rate-limit"), f"-rl {rate}"),
                   (("-c", "-concurrency"), "-c 5")],
        "nuclei": [(("-rl", "-rate-limit"), f"-rl {rate}"),
                   (("-c", "-concurrency"), "-c 10")],
        "ffuf": [(("-rate",), f"-rate {rate}"),
                 (("-t",), "-t 10")],
        # gobuster/dalfox have no rate flag: few workers, each pausing between requests.
        "gobuster": [(("-t", "--threads"), "-t 5"),
                     (("--delay",), f"--delay {max(1, 5000 // rate)}ms")],
        "dalfox": [(("-w", "--worker"), "-w 10"),
                   (("--delay",), f"--delay {max(1, 10000 // rate)}")],
    }.get(tool_name, [])


def _throttle(tool_name: str, additional_args: str) -> str:
    """Append rate-limit flags to additional_args, unless the caller set them."""
    rate = config.RATE_LIMIT
    if rate <= 0:
        return additional_args
    tokens = additional_args.split()
    added = []
    for aliases, flag in _throttle_flags(tool_name, rate):
        if not any(t == a or t.startswith(a + "=") for t in tokens for a in aliases):
            added.append(flag)
    return " ".join([additional_args.strip(), *added]).strip()


# ---------------------------------------------------------------------------
# The curated web tool subset. Docstrings are what the LLM reads to choose.
# ---------------------------------------------------------------------------

@tool
def httpx_probe(target: str, tech_detect: bool = True, status_code: bool = True,
                title: bool = True, web_server: bool = True,
                additional_args: str = "") -> Dict[str, Any]:
    """Probe a URL with httpx for liveness, HTTP status, page title, web server
    and technology fingerprints. Use this FIRST to learn what the target is."""
    # The server runs `httpx -l {target}`, where -l expects a FILE of hosts. We
    # normalize by writing the URL to a temp file and passing its path, so a
    # single URL works as expected. (Requires a local server; see _server_is_local.)
    def _payload(tgt: str) -> Dict[str, Any]:
        return {
            "target": tgt, "tech_detect": tech_detect, "status_code": status_code,
            "title": title, "web_server": web_server,
            "additional_args": _throttle("httpx", additional_args),
        }

    if not _server_is_local():
        # Best effort for a remote server: pass the URL directly.
        return _post("api/tools/httpx", _payload(target), scope_value=target)

    fd, path = tempfile.mkstemp(prefix="octastrike_httpx_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(target.strip() + "\n")
        return _post("api/tools/httpx", _payload(path), scope_value=target)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


@tool
def nmap_scan(target: str, scan_type: str = "-sV", ports: str = "",
              additional_args: str = "-T4 -Pn") -> Dict[str, Any]:
    """Run an nmap port/service scan to find open ports and service versions.
    scan_type e.g. '-sV' (version), '-sC' (default scripts). ports e.g. '80,443,3000'.
    A URL target is accepted and reduced to its host; the URL's port is scanned
    unless you pass ports explicitly."""
    # nmap wants a host, not a URL. Normalize http://host:3000/path -> host, and
    # carry the URL port into `ports` when the caller didn't set one.
    host, url_port = _host_port(target)
    effective_ports = ports or url_port
    return _post("api/tools/nmap", {
        "target": host, "scan_type": scan_type, "ports": effective_ports,
        "additional_args": additional_args,
    }, scope_value=target)


@tool
def katana_crawl(url: str, depth: int = 3, js_crawl: bool = True,
                 form_extraction: bool = True, additional_args: str = "") -> Dict[str, Any]:
    """Crawl a web app with katana to enumerate URLs, endpoints and forms
    (including JavaScript-discovered routes). Use to map attack surface. Request rate is capped automatically; don't add rate flags."""
    return _post("api/tools/katana", {
        "url": url, "depth": depth, "js_crawl": js_crawl,
        "form_extraction": form_extraction, "output_format": "json",
        "additional_args": _throttle("katana", additional_args),
    }, scope_field="url")


@tool
def gobuster_dir(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
                 mode: str = "dir", additional_args: str = "") -> Dict[str, Any]:
    """Brute-force directories/files (mode='dir') or DNS/vhosts on a target with
    gobuster to discover hidden paths. Request rate is capped automatically; don't add rate flags."""
    return _post("api/tools/gobuster", {
        "url": url, "mode": mode, "wordlist": wordlist,
        "additional_args": _throttle("gobuster", additional_args),
    }, scope_field="url")


@tool
def ffuf_fuzz(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt",
              mode: str = "directory", match_codes: str = "200,204,301,302,307,401,403",
              additional_args: str = "") -> Dict[str, Any]:
    """Fuzz with ffuf. mode: 'directory' (FUZZ in path), 'vhost', 'parameter'.
    Faster/more flexible alternative to gobuster for content discovery. Request rate is capped automatically; don't add rate flags."""
    return _post("api/tools/ffuf", {
        "url": url, "wordlist": wordlist, "mode": mode,
        "match_codes": match_codes, "additional_args": _throttle("ffuf", additional_args),
    }, scope_field="url")


@tool
def nuclei_scan(target: str, severity: str = "critical,high,medium", tags: str = "",
                template: str = "", additional_args: str = "") -> Dict[str, Any]:
    """Run nuclei's templated vulnerability checks against a URL. Narrow with
    severity (e.g. 'critical,high') or tags (e.g. 'cve,exposure,xss'). The main
    broad vulnerability scanner — run after you know the target is live. Request rate is capped automatically; don't add rate flags."""
    return _post("api/tools/nuclei", {
        "target": target, "severity": severity, "tags": tags,
        "template": template, "additional_args": _throttle("nuclei", additional_args),
    })


@tool
def nikto_scan(target: str, additional_args: str = "") -> Dict[str, Any]:
    """Run nikto to find common web-server misconfigurations, dangerous files and
    outdated components."""
    return _post("api/tools/nikto", {"target": target, "additional_args": additional_args})


@tool
def sqlmap_test(url: str, data: str = "", additional_args: str = "") -> Dict[str, Any]:
    """Test a specific URL (and optional POST 'data') for SQL injection with
    sqlmap. Use when you have found a parameter or login/search endpoint worth
    testing — not for broad scanning."""
    return _post("api/tools/sqlmap", {
        "url": url, "data": data, "additional_args": additional_args,
    }, scope_field="url")


@tool
def dalfox_xss(url: str, blind: bool = False, mining_dom: bool = True,
               mining_dict: bool = True, custom_payload: str = "",
               additional_args: str = "") -> Dict[str, Any]:
    """Test a URL for XSS with dalfox (DOM mining + parameter analysis). Use when
    you have found reflected parameters or input fields. Request rate is capped automatically; don't add rate flags."""
    return _post("api/tools/dalfox", {
        "url": url, "blind": blind, "mining_dom": mining_dom,
        "mining_dict": mining_dict, "custom_payload": custom_payload,
        "additional_args": _throttle("dalfox", additional_args),
    }, scope_field="url")


# The list the graph binds to the model.
TOOLS = [
    httpx_probe, nmap_scan, katana_crawl, gobuster_dir, ffuf_fuzz,
    nuclei_scan, nikto_scan, sqlmap_test, dalfox_xss,
]

TOOLS_BY_NAME = {t.name: t for t in TOOLS}
