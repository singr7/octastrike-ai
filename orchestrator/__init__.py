"""LLM-orchestrated pentesting over OctaStrike, using LangGraph.

A purely additive package: it drives the existing OctaStrike REST server
(hexstrike_server.py) via an LLM agent loop and logs every decision. Nothing in
the server, the MCP shim, or the redaction package is modified.
"""

__all__ = ["config", "tools", "logging", "graph", "engines"]
