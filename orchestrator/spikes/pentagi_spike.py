"""S0 spike: confirm PentAGI's GraphQL API end to end and record sample responses.

Throwaway tooling for PENTAGI_INTEGRATION_PLAN.md Session 0. It needs a running
PentAGI (docker compose) and an API token; nothing here is imported by the
orchestrator. Queries are built from the server's own introspection, so the
script follows the real field/argument names instead of guessing them, and it
records where the schema differs from what the plan assumed.

Every response is passed through ``redaction.redact()`` (inside
``count_hits()``) before it is written, because these samples become S2's test
fixtures and are committed. The API token is never written anywhere.

    export PENTAGI_URL=https://localhost:8443 PENTAGI_TOKEN=...
    python -m orchestrator.spikes.pentagi_spike introspect      # schema + summary + drift check
    python -m orchestrator.spikes.pentagi_spike probe           # auth, providers, REST routes
    python -m orchestrator.spikes.pentagi_spike run --provider openai \\
        --input "Recon only: map http://<in-scope-host>:3000. No exploitation." \\
        --stop-after 300 --observe-after-stop 90             # flow + live stats + stopFlow
    python -m orchestrator.spikes.pentagi_spike fetch --flow-id 12   # dump an existing flow
    python -m orchestrator.spikes.pentagi_spike subs --flow-id 12    # subscription transport

Outputs land in ``orchestrator/spikes/samples/`` (override with --out).
Fill in ``PENTAGI_S0_NOTES.md`` from what they show.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from redaction import count_hits, redact

HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "samples"

# What the plan assumes exists (PENTAGI_INTEGRATION_PLAN.md, "GraphQL surface").
EXPECTED = {
    "Query": ["flow", "flows", "tasks", "messageLogs", "toolCallLogs", "terminalLogs",
              "screenshots", "flowFiles", "flowStatsByFlow", "usageStatsByFlow",
              "toolcallsStatsByFlow", "providers"],
    "Mutation": ["createFlow", "putUserInput", "stopFlow", "finishFlow", "deleteFlow",
                 "renameFlow", "createAPIToken", "createProvider", "updateProvider"],
    "Subscription": [],  # whatever exists is recorded by `introspect`
}
STATS_FIELDS = ("usageStatsByFlow", "flowStatsByFlow", "toolcallsStatsByFlow")
DATA_FIELDS = ("flow", "tasks", "messageLogs", "toolCallLogs", "terminalLogs",
               "screenshots", "flowFiles")
TERMINAL_STATUSES = {"finished", "failed"}
REST_CANDIDATES = ["/api/v1/info", "/api/v1/flows", "/api/v1/flows/", "/api/v1/providers",
                   "/api/v1/tokens", "/api/v1/user", "/api/v1/graphql"]

INTROSPECTION = """
query S0Introspect {
  __schema {
    queryType { name } mutationType { name } subscriptionType { name }
    types {
      kind name
      fields(includeDeprecated: true) {
        name
        args { name type { ...T } defaultValue }
        type { ...T }
      }
      inputFields { name type { ...T } defaultValue }
      enumValues(includeDeprecated: true) { name }
    }
  }
}
fragment T on __Type {
  kind name
  ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
}
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class GraphQLError(RuntimeError):
    pass


class Client:
    def __init__(self, url: str, path: str, token: Optional[str], verify: bool,
                 timeout: float = 60.0):
        self.base = url.rstrip("/")
        self.endpoint = self.base + path
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.token = token
        self.verify = verify
        self.http = httpx.Client(headers=headers, verify=verify, timeout=timeout)

    def gql(self, query: str, variables: Optional[dict] = None) -> dict:
        r = self.http.post(self.endpoint, json={"query": query, "variables": variables or {}})
        if r.status_code >= 400:
            raise GraphQLError(f"HTTP {r.status_code}: {r.text[:300]}")
        body = r.json()
        if body.get("errors"):
            raise GraphQLError(json.dumps(body["errors"])[:600])
        return body.get("data") or {}


# ---------------------------------------------------------------------------
# Schema helpers: build queries from introspection
# ---------------------------------------------------------------------------

def _unwrap(t: dict) -> dict:
    while t and t.get("kind") in ("NON_NULL", "LIST"):
        t = t["ofType"]
    return t or {}


def _type_sig(t: dict) -> str:
    if t["kind"] == "NON_NULL":
        return _type_sig(t["ofType"]) + "!"
    if t["kind"] == "LIST":
        return "[" + _type_sig(t["ofType"]) + "]"
    return t["name"]


class Schema:
    def __init__(self, raw: dict):
        s = raw["__schema"]
        self.raw = raw
        self.types = {t["name"]: t for t in s["types"]}
        self.roots = {
            "Query": (s.get("queryType") or {}).get("name"),
            "Mutation": (s.get("mutationType") or {}).get("name"),
            "Subscription": (s.get("subscriptionType") or {}).get("name"),
        }

    def root_fields(self, root: str) -> Dict[str, dict]:
        name = self.roots.get(root)
        t = self.types.get(name) if name else None
        return {f["name"]: f for f in (t or {}).get("fields") or []}

    def field(self, root: str, name: str) -> Optional[dict]:
        return self.root_fields(root).get(name)

    def selection(self, type_name: str, depth: int = 2, _seen: Tuple[str, ...] = ()) -> str:
        """Scalars/enums of a type, recursing into object fields without required
        args up to `depth` levels (cycles skipped)."""
        t = self.types.get(type_name) or {}
        if t.get("kind") in ("SCALAR", "ENUM"):
            return ""
        parts: List[str] = []
        for f in t.get("fields") or []:
            if any(a["type"]["kind"] == "NON_NULL" for a in f.get("args") or []):
                continue
            inner = _unwrap(f["type"])
            if inner.get("kind") in ("SCALAR", "ENUM"):
                parts.append(f["name"])
            elif inner.get("kind") in ("OBJECT", "INTERFACE") and depth > 0 \
                    and inner["name"] not in _seen:
                sub = self.selection(inner["name"], depth - 1, _seen + (type_name,))
                if sub:
                    parts.append(f"{f['name']} {sub}")
        return "{ " + " ".join(parts) + " }" if parts else ""

    def build(self, root: str, name: str, args: Dict[str, Any],
              depth: int = 2) -> Tuple[str, dict]:
        """Return (document, variables) for one root field, mapping our arg values
        onto the field's real argument names/types."""
        f = self.field(root, name)
        if f is None:
            raise GraphQLError(f"{root}.{name} is not in the schema")
        decls, call, variables = [], [], {}
        for a in f.get("args") or []:
            if a["name"] in args:
                decls.append(f"${a['name']}: {_type_sig(a['type'])}")
                call.append(f"{a['name']}: ${a['name']}")
                variables[a["name"]] = args[a["name"]]
            elif a["type"]["kind"] == "NON_NULL" and a.get("defaultValue") is None:
                raise GraphQLError(
                    f"{root}.{name} needs argument {a['name']}: {_type_sig(a['type'])} "
                    f"(have {sorted(args)})")
        op = {"Query": "query", "Mutation": "mutation", "Subscription": "subscription"}[root]
        sel = self.selection(_unwrap(f["type"])["name"], depth)
        doc = (f"{op} S0{name[0].upper()}{name[1:]}"
               f"{'(' + ', '.join(decls) + ')' if decls else ''} "
               f"{{ {name}{'(' + ', '.join(call) + ')' if call else ''} {sel} }}")
        return doc, variables

    def flow_arg(self, root: str, name: str) -> Optional[str]:
        """Name of the flow-id argument of a per-flow field (flowId / id)."""
        f = self.field(root, name)
        for a in (f or {}).get("args") or []:
            if a["name"] in ("flowId", "id"):
                return a["name"]
        return None

    def summary(self) -> str:
        lines = ["# PentAGI GraphQL schema summary (generated by pentagi_spike.py)", ""]
        for root in ("Query", "Mutation", "Subscription"):
            fields = self.root_fields(root)
            lines.append(f"## {root} ({len(fields)} fields)\n")
            for n, f in sorted(fields.items()):
                args = ", ".join(f"{a['name']}: {_type_sig(a['type'])}" for a in f.get("args") or [])
                lines.append(f"- `{n}({args}): {_type_sig(f['type'])}`")
            lines.append("")
        for enum in ("StatusType", "ProviderType", "MessageLogType", "ResultFormat"):
            t = self.types.get(enum)
            if t and t.get("enumValues"):
                vals = ", ".join(v["name"] for v in t["enumValues"])
                lines.append(f"- enum `{enum}`: {vals}")
        return "\n".join(lines) + "\n"

    def drift(self) -> Dict[str, Dict[str, List[str]]]:
        """Plan-assumed fields that are missing, and present fields not in the plan."""
        out: Dict[str, Dict[str, List[str]]] = {}
        for root, expected in EXPECTED.items():
            have = set(self.root_fields(root))
            out[root] = {"missing_vs_plan": sorted(set(expected) - have),
                         "present": sorted(have)}
        return out


# ---------------------------------------------------------------------------
# Sample writer (always redacted)
# ---------------------------------------------------------------------------

class Samples:
    def __init__(self, out: Path, raw: bool = False):
        self.out = out
        self.raw = raw
        self.hits: Dict[str, int] = {}
        out.mkdir(parents=True, exist_ok=True)

    def clean(self, obj: Any) -> Any:
        if self.raw:
            return obj
        with count_hits() as hits:
            cleaned = redact(obj)
        for k, v in hits.items():
            self.hits[k] = self.hits.get(k, 0) + v
        return cleaned

    def save(self, name: str, obj: Any) -> Path:
        p = self.out / name
        p.write_text(json.dumps(self.clean(obj), indent=2, ensure_ascii=False) + "\n",
                     encoding="utf-8")
        print(f"  saved {p.relative_to(Path.cwd()) if p.is_relative_to(Path.cwd()) else p}")
        return p

    def save_text(self, name: str, text: str) -> Path:
        p = self.out / name
        p.write_text(self.clean(text), encoding="utf-8")
        print(f"  saved {p}")
        return p


def _schema(client: Client, samples: Optional[Samples] = None) -> Schema:
    raw = client.gql(INTROSPECTION)
    if samples is not None:
        samples.save("schema.json", raw)  # schema has no target data; redaction is a no-op
    return Schema(raw)


def _try(client: Client, schema: Schema, root: str, name: str, args: dict,
         depth: int = 2) -> Tuple[Optional[Any], Optional[str]]:
    try:
        doc, variables = schema.build(root, name, args, depth)
        return client.gql(doc, variables).get(name), None
    except (GraphQLError, httpx.HTTPError) as exc:
        return None, str(exc)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_introspect(client: Client, samples: Samples, _args) -> int:
    schema = _schema(client, samples)
    samples.save_text("schema_summary.md", schema.summary())
    drift = schema.drift()
    samples.save("schema_drift.json", drift)
    for root, d in drift.items():
        if d["missing_vs_plan"]:
            print(f"  ! {root}: plan expects but schema lacks: {', '.join(d['missing_vs_plan'])}")
    print(f"  subscriptions: {', '.join(drift['Subscription']['present']) or '(none)'}")
    return 0


def cmd_probe(client: Client, samples: Samples, _args) -> int:
    result: Dict[str, Any] = {"ts": _now(), "graphql_endpoint": client.endpoint}
    schema = _schema(client)
    result["auth_ok"] = True  # introspection needs a valid token on PentAGI

    for name in ("providers", "flows", "settings", "settingsProviders"):
        if schema.field("Query", name):
            data, err = _try(client, schema, "Query", name, {}, depth=1)
            result[name] = data if err is None else {"error": err}

    # REST surface: status codes and content types only (bodies may hold data).
    rest = {}
    for path in REST_CANDIDATES:
        try:
            r = client.http.get(client.base + path)
            rest[path] = {"status": r.status_code,
                          "content_type": r.headers.get("content-type", "")}
        except httpx.HTTPError as exc:
            rest[path] = {"error": str(exc)}
    result["rest_probe"] = rest

    no_auth = httpx.Client(verify=client.verify, timeout=15)
    try:
        r = no_auth.post(client.endpoint, json={"query": "{ __typename }"})
        result["unauthenticated_graphql_status"] = r.status_code
    except httpx.HTTPError as exc:
        result["unauthenticated_graphql_status"] = str(exc)
    samples.save("probe.json", result)
    return 0


def _flow_id_of(created: Any) -> Optional[str]:
    if isinstance(created, dict):
        return str(created.get("id")) if created.get("id") is not None else None
    return None


def _stats(client: Client, schema: Schema, flow_id: str) -> Dict[str, Any]:
    tick: Dict[str, Any] = {"ts": _now()}
    for name in STATS_FIELDS:
        arg = schema.flow_arg("Query", name)
        if not arg:
            tick[name] = {"error": "not in schema / no flow-id arg"}
            continue
        data, err = _try(client, schema, "Query", name, {arg: flow_id}, depth=2)
        tick[name] = data if err is None else {"error": err}
    return tick


def _flow_status(client: Client, schema: Schema, flow_id: str) -> Tuple[Optional[str], Any]:
    arg = schema.flow_arg("Query", "flow") or "flowId"
    data, err = _try(client, schema, "Query", "flow", {arg: flow_id}, depth=1)
    if err:
        return None, {"error": err}
    return (data or {}).get("status"), data


def _fetch_all(client: Client, schema: Schema, samples: Samples, flow_id: str,
               prefix: str = "") -> None:
    for name in DATA_FIELDS:
        arg = schema.flow_arg("Query", name)
        if not arg:
            samples.save(f"{prefix}{name}.json", {"error": "not in schema / no flow-id arg"})
            continue
        data, err = _try(client, schema, "Query", name, {arg: flow_id}, depth=3)
        samples.save(f"{prefix}{name}.json", data if err is None else {"error": err})
        if name == "messageLogs" and isinstance(data, list):
            reports = [m for m in data if isinstance(m, dict)
                       and str(m.get("type", "")).lower() == "report"]
            types = sorted({str(m.get("type")) for m in data if isinstance(m, dict)})
            samples.save(f"{prefix}messageLog_types.json",
                         {"types_seen": types, "report_entries": len(reports)})
            if reports:
                body = reports[-1].get("result") or reports[-1].get("message") or ""
                samples.save_text(f"{prefix}report_from_messageLog.md", str(body))


def cmd_run(client: Client, samples: Samples, args) -> int:
    schema = _schema(client)
    create = schema.field("Mutation", "createFlow")
    if not create:
        print("createFlow is not in the schema; run `introspect` and update the plan.")
        return 1
    arg_names = [a["name"] for a in create.get("args") or []]
    values = {"modelProvider": args.provider, "input": args.input}
    # Map onto whatever the real names are (e.g. provider vs modelProvider).
    if "modelProvider" not in arg_names:
        for alt in ("provider", "providerName", "modelProviderName"):
            if alt in arg_names:
                values[alt] = values.pop("modelProvider")
                break
    print(f"▶ createFlow args in schema: {arg_names}")
    doc, variables = schema.build("Mutation", "createFlow", values, depth=1)
    t0 = time.monotonic()
    created = client.gql(doc, variables).get("createFlow")
    samples.save("createFlow.json", created)
    flow_id = _flow_id_of(created)
    if not flow_id:
        print("could not read a flow id from createFlow's response")
        return 1
    print(f"  flow id {flow_id}")

    timeline: List[Dict[str, Any]] = []
    stopped_at: Optional[float] = None
    stop_result: Any = None
    while True:
        elapsed = time.monotonic() - t0
        status, flow = _flow_status(client, schema, flow_id)
        tick = {"elapsed_s": round(elapsed, 1), "status": status,
                **_stats(client, schema, flow_id)}
        timeline.append(tick)
        print(f"  t={tick['elapsed_s']:>6}s status={status} "
              f"usage={json.dumps(tick.get('usageStatsByFlow'))[:140]}")

        if stopped_at is None and args.stop_after and elapsed >= args.stop_after:
            arg = schema.flow_arg("Mutation", "stopFlow") or "flowId"
            stop_result, err = _try(client, schema, "Mutation", "stopFlow", {arg: flow_id}, 1)
            stop_result = stop_result if err is None else {"error": err}
            stopped_at = elapsed
            print(f"  ■ stopFlow at {elapsed:.0f}s -> {json.dumps(stop_result)[:200]}")
        if stopped_at is not None and elapsed - stopped_at >= args.observe_after_stop:
            break
        if stopped_at is None and status in TERMINAL_STATUSES:
            break
        if status == "waiting" and stopped_at is None and not args.stop_after:
            print("  flow is waiting for user input; ending spike run")
            break
        if elapsed >= args.max_wait:
            print("  max wait reached")
            break
        time.sleep(args.poll)

    samples.save("stats_timeline.json", {
        "flow_id": flow_id, "stop_after": args.stop_after, "stopped_at_s": stopped_at,
        "stopFlow_response": stop_result, "ticks": timeline,
        "questions": {
            "usage_updates_mid_run": "compare usageStatsByFlow across ticks before the end",
            "stopFlow_halts_spend": "after stopped_at_s, do toolcall/usage totals stop growing?",
        },
    })
    _fetch_all(client, schema, samples, flow_id)
    _print_hits(samples)
    return 0


def cmd_fetch(client: Client, samples: Samples, args) -> int:
    schema = _schema(client)
    samples.save("stats_snapshot.json", _stats(client, schema, args.flow_id))
    _fetch_all(client, schema, samples, args.flow_id)
    _print_hits(samples)
    return 0


async def _subs_async(client: Client, args) -> Dict[str, Any]:
    import ssl

    import websockets

    parsed = urllib.parse.urlparse(client.endpoint)
    ws_url = parsed._replace(scheme="wss" if parsed.scheme == "https" else "ws").geturl()
    ctx = None
    if ws_url.startswith("wss"):
        ctx = ssl.create_default_context()
        if not args.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    headers = {"Authorization": f"Bearer {client.token}"} if client.token else {}
    out: Dict[str, Any] = {"ws_url": ws_url, "attempts": []}
    for proto in ("graphql-transport-ws", "graphql-ws"):
        attempt: Dict[str, Any] = {"subprotocol": proto}
        try:
            async with websockets.connect(ws_url, subprotocols=[proto], ssl=ctx,
                                          additional_headers=headers, open_timeout=15) as ws:
                attempt["accepted_subprotocol"] = ws.subprotocol
                await ws.send(json.dumps({"type": "connection_init",
                                          "payload": {"Authorization": headers.get("Authorization")}}))
                attempt["init_reply"] = json.loads(await asyncio.wait_for(ws.recv(), 10))
                if args.flow_id:
                    start = "subscribe" if proto == "graphql-transport-ws" else "start"
                    await ws.send(json.dumps({
                        "id": "1", "type": start,
                        # flowUpdated takes no args (S0); messageLogAdded is per-flow.
                        "payload": {"query": "subscription { messageLogAdded(flowId: %s) { id type flowId taskId subtaskId createdAt } }"
                                             % json.dumps(args.flow_id)}}))
                    deadline = time.monotonic() + args.listen
                    events: List[Any] = []
                    try:
                        while len(events) < 5:
                            msg = json.loads(await asyncio.wait_for(
                                ws.recv(), max(0.1, deadline - time.monotonic())))
                            if msg.get("type") in ("ka", "ping", "pong"):
                                continue  # keep-alives are not events
                            events.append(msg)
                    except asyncio.TimeoutError:
                        pass
                    attempt["events"] = events or f"(no event within {args.listen}s)"
        except Exception as exc:  # noqa: BLE001 - spike: record whatever happens
            attempt["error"] = f"{type(exc).__name__}: {exc}"
        out["attempts"].append(attempt)
    return out


def cmd_subs(client: Client, samples: Samples, args) -> int:
    try:
        import websockets  # noqa: F401
    except ImportError:
        print("pip install websockets to probe the subscription transport")
        return 1
    samples.save("subscriptions_probe.json", asyncio.run(_subs_async(client, args)))
    return 0


def _print_hits(samples: Samples) -> None:
    if samples.raw:
        print("  ⚠ --raw: samples were NOT redacted; do not commit them")
    elif samples.hits:
        print(f"  redacted before saving: {samples.hits}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="PentAGI API spike (S0)")
    p.add_argument("--url", default=os.environ.get("PENTAGI_URL", "https://localhost:8443"))
    p.add_argument("--graphql-path", default=os.environ.get("PENTAGI_GRAPHQL_PATH", "/api/v1/graphql"))
    p.add_argument("--verify-tls", action="store_true",
                   default=os.environ.get("PENTAGI_VERIFY_TLS", "0").lower() in ("1", "true", "yes"),
                   help="verify TLS (PentAGI ships a self-signed cert; off by default)")
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p.add_argument("--raw", action="store_true", help="skip redaction (never commit the output)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("introspect")
    sub.add_parser("probe")
    r = sub.add_parser("run")
    r.add_argument("--provider", default=os.environ.get("PENTAGI_PROVIDER", "openai"))
    r.add_argument("--input", required=True, help="flow objective; keep it narrow")
    r.add_argument("--poll", type=float, default=10.0)
    r.add_argument("--stop-after", type=float, default=0, help="call stopFlow after N seconds")
    r.add_argument("--observe-after-stop", type=float, default=60.0)
    r.add_argument("--max-wait", type=float, default=1800.0)
    f = sub.add_parser("fetch")
    f.add_argument("--flow-id", required=True)
    s = sub.add_parser("subs")
    s.add_argument("--flow-id")
    s.add_argument("--listen", type=float, default=30.0)
    args = p.parse_args(argv)

    token = os.environ.get("PENTAGI_TOKEN")
    if not token:
        print("PENTAGI_TOKEN is not set (create one in PentAGI: Settings -> API Tokens)")
        return 1
    client = Client(args.url, args.graphql_path, token, verify=args.verify_tls)
    samples = Samples(args.out, raw=args.raw)
    print(f"▶ {args.cmd} against {client.endpoint} (verify_tls={args.verify_tls}) -> {args.out}")
    handler = {"introspect": cmd_introspect, "probe": cmd_probe, "run": cmd_run,
               "fetch": cmd_fetch, "subs": cmd_subs}[args.cmd]
    try:
        return handler(client, samples, args)
    except (GraphQLError, httpx.HTTPError) as exc:
        print(f"✗ {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
