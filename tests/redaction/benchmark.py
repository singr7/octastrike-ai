"""Time redaction on synthetic scan output. Run from the repository root:

    python -m tests.redaction.benchmark [megabytes]
"""

import logging
import random
import statistics
import sys
import time

from redaction import get_redactor
from redaction.logfilter import RedactingLogFilter

SCAN_SECONDS = 8 * 60  # the scan length assumed in design spec section 12.1


def scan_output(megabytes: float, seed: int = 1) -> str:
    """nmap- and nuclei-style lines; about 1 in 200 holds something to redact."""
    rng = random.Random(seed)
    lines, size = [], 0
    while size < megabytes * 1_000_000:
        ip = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
        kind = rng.random()
        if kind < 0.005:
            line = rng.choice([
                f"| password: s3cr3t{rng.randrange(10000)}x",
                f"contact admin{rng.randrange(100)}@example.com",
                '{"api_key": "abcdef0123456789"}',
                "token=abcdef0123456789abcd",
            ])
        elif kind < 0.2:
            line = f"Nmap scan report for host-{rng.randrange(10000)}.example.net ({ip})"
        elif kind < 0.7:
            line = f"{rng.randrange(1, 65536)}/tcp   open     http       nginx 1.{rng.randrange(26)}"
        else:
            line = (
                f"[2026-12-20 10:11:{rng.randrange(10, 60)}] [CVE-2021-{rng.randrange(1000, 9999)}] "
                f"[http] [medium] http://{ip}:8080/path/{rng.randrange(100000)}?id={rng.randrange(1000)}"
            )
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)


def timed(function, *args):
    start = time.perf_counter()
    result = function(*args)
    return time.perf_counter() - start, result


def main() -> None:
    megabytes = float(sys.argv[1]) if len(sys.argv) > 1 else 20
    redactor = get_redactor()
    text = scan_output(megabytes)

    first, result = timed(redactor.redact_text, text)
    again, _ = timed(redactor.redact_text, result.text)
    redactor.ruleset.clean_texts.clear()  # the MCP client is a separate process
    client, _ = timed(redactor.redact_text, result.text)

    log_filter = RedactingLogFilter(redactor)
    lines = text.splitlines()
    sample = lines[:20_000]
    per_line = timed(lambda: [
        log_filter.filter(logging.makeLogRecord({"msg": line})) for line in sample
    ])[0] / len(sample)
    logs = per_line * len(lines)

    small = [timed(redactor.redact_text, scan_output(0.1, seed))[0] for seed in range(2, 42)]
    total = first + again + client
    print(f"output                        {len(text) / 1e6:8.1f} MB, {len(lines):,} lines")
    print(f"first pass, server            {first:8.2f} s  {sum(result.hits.values()):,} redactions")
    print(f"later passes, server          {again * 1000:8.2f} ms")
    print(f"first pass, MCP client        {client:8.2f} s")
    print(f"log filter                    {per_line * 1e6:8.0f} us/line, {logs:.1f} s for this output")
    print(f"100 KB output, p95            {statistics.quantiles(small, n=20)[-1] * 1000:8.0f} ms")
    print(f"share of an 8-minute scan     {total / (SCAN_SECONDS + total):8.1%} results, "
          f"{(total + logs) / (SCAN_SECONDS + total + logs):.1%} with logging")


if __name__ == "__main__":
    main()
