"""Assessment phases, for Annexure C (phase-by-phase activity per engine).

Every act/report step is placed in one phase:

    recon    recon & mapping (probing, crawling, content discovery, port scans)
    scan     vulnerability scanning
    exploit  exploitation-style checks (injection/XSS verification, payloads)
    report   reporting

How a step's phase is decided, first match wins:
1. the record's own ``phase`` field (PentAGI steps carry one, from S2);
2. ``node == "report"``: report;
3. the OctaStrike tool -> phase map below;
4. keywords in the tool name / rationale (PentAGI Task/Subtask titles land in the
   rationale);
5. the previous step's phase (tools run in order: an unknown step most likely
   continues what came before), else recon.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

PHASES: List[Tuple[str, str]] = [
    ("recon", "Recon & mapping"),
    ("scan", "Scanning"),
    ("exploit", "Exploitation-style checks"),
    ("report", "Reporting"),
]
PHASE_IDS = [p for p, _ in PHASES]
PHASE_LABELS = dict(PHASES)

#: OctaStrike tool -> phase (orchestrator/tools.py).
TOOL_PHASE = {
    "httpx_probe": "recon",
    "nmap_scan": "recon",
    "katana_crawl": "recon",
    "gobuster_dir": "recon",
    "ffuf_fuzz": "recon",
    "nuclei_scan": "scan",
    "nikto_scan": "scan",
    "sqlmap_test": "exploit",
    "dalfox_xss": "exploit",
}

# Checked in this order: the more specific intent wins (an "exploit the SQL
# injection found by the scan" task is exploitation, a "port scan" is recon).
_KEYWORDS = [
    ("report", re.compile(r"\b(final report|write[- ]?up|summari[sz]e findings|reporting)\b", re.I)),
    ("exploit", re.compile(r"exploit|inject|sqlmap|dalfox|\bxss\b|payload|bypass|brute|"
                           r"privilege|escalat|\bverify\b|proof of concept|\bpoc\b", re.I)),
    ("recon", re.compile(r"recon|enumerat|discover|\bmap|crawl|spider|fingerprint|"
                         r"\bports?\b|subdomain|\bprobe|\bhttpx\b|\bnmap\b|whois|\bdns\b", re.I)),
    ("scan", re.compile(r"scan|vulnerab|nuclei|nikto|\baudit|\bcve\b|misconfig", re.I)),
]


def infer_phase(text: str) -> Optional[str]:
    for phase, pat in _KEYWORDS:
        if pat.search(text or ""):
            return phase
    return None


def phase_of(record: Dict[str, Any], previous: Optional[str] = None) -> Optional[str]:
    """Phase of one decision record, or None if it is not an activity step
    (planning without a tool, engine outcome, unify/compare)."""
    if record.get("phase") in PHASE_IDS:
        return record["phase"]
    node = record.get("node")
    if node == "report":
        return "report"
    if node != "act":
        return None
    tool = record.get("tool_selected") or ""
    if tool in TOOL_PHASE:
        return TOOL_PHASE[tool]
    return (infer_phase(f"{tool} {record.get('llm_rationale') or ''}")
            or previous or "recon")


def group_by_phase(decisions: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """One engine's records -> {phase: [records in run order]} (every phase present)."""
    groups: Dict[str, List[Dict[str, Any]]] = {p: [] for p in PHASE_IDS}
    previous: Optional[str] = None
    for d in decisions:
        phase = phase_of(d, previous)
        if phase is None:
            continue
        groups[phase].append(d)
        if phase != "report":
            previous = phase
    return groups
