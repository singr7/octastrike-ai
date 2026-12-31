"""Preflight for the PentAGI engine: check everything a run needs, spending nothing.

    python -m orchestrator.pentagi_check [--target http://juice-shop:3000]

Checks, in order: PentAGI reachable, API token accepted, at least one LLM provider
enabled (and PENTAGI_PROVIDER found, if set), the target in OCTASTRIKE_SCOPE. Then
prints the budget caps a run would use. No flow is created, so no LLM spend.

Exit 0 when every check passes, 1 otherwise. Used by scripts/stack.sh.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Tuple

from . import config
from .engines.pentagi import PentAGIClient, PentAGIError, host_port

OK, FAIL, WARN = "✔", "✘", "!"


def run_checks(client: Optional[PentAGIClient] = None,
               target: Optional[str] = None) -> List[Tuple[str, str, str]]:
    """(mark, check, detail) rows. Stops at the first failure that blocks the rest."""
    rows: List[Tuple[str, str, str]] = []
    if client is None:
        if not config.PENTAGI_TOKEN:
            return [(FAIL, "API token", "PENTAGI_TOKEN is not set "
                                        "(PentAGI → Settings → API Tokens)")]
        client = PentAGIClient(config.PENTAGI_URL, config.PENTAGI_TOKEN,
                               config.PENTAGI_GRAPHQL_PATH, config.PENTAGI_VERIFY_TLS,
                               timeout=15)
    try:
        providers = client.providers()
    except PentAGIError as exc:
        msg = str(exc)
        check = "API token" if "token" in msg else "PentAGI reachable"
        return rows + [(FAIL, check, msg)]
    rows.append((OK, "PentAGI reachable", client.endpoint))
    rows.append((OK, "API token", "accepted"))

    names = [p["name"] for p in providers]
    if not names:
        rows.append((FAIL, "LLM provider", "none enabled: add a key to PentAGI's .env "
                                           "and `docker compose up -d`"))
    elif config.PENTAGI_PROVIDER and config.PENTAGI_PROVIDER not in names:
        rows.append((WARN, "LLM provider", f"PENTAGI_PROVIDER={config.PENTAGI_PROVIDER!r} "
                                           f"not found; a run would use {names[0]!r} "
                                           f"(enabled: {', '.join(names)})"))
    else:
        rows.append((OK, "LLM provider", config.PENTAGI_PROVIDER or f"{names[0]} (auto)"))

    if target:
        host, _ = host_port(target)
        if host in config.SCOPE:
            rows.append((OK, "Target in scope", host))
        else:
            rows.append((FAIL, "Target in scope", f"{host!r} not in OCTASTRIKE_SCOPE "
                                                  f"{sorted(config.SCOPE)}"))
    return rows


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="PentAGI engine preflight (no LLM spend)")
    p.add_argument("--target", help="Target URL to scope-check")
    args = p.parse_args(argv)

    rows = run_checks(target=args.target)
    width = max(len(r[1]) for r in rows)
    for mark, check, detail in rows:
        print(f"  {mark} {check:<{width}}  {detail}")
    print(f"\n  budget: {config.describe_pentagi()}")
    print("  (a provider key with no credit can't be seen here: a run reports it as "
          "a failed engine within seconds of starting)")
    return 1 if any(r[0] == FAIL for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
