#!/usr/bin/env python3
"""
Ghost AI CLI — Command-line interface for the Ghost AI security platform.
Extends the base CLI with Ghost AI security orchestration commands.

Usage:
    python ghost_cli.py run "scan /opt/app for secrets"
    python ghost_cli.py chat
    python ghost_cli.py scan gitleaks --path /opt/app
    python ghost_cli.py tools
"""
import argparse
import asyncio
import json
import os
import sys


GHOST_API = os.environ.get("GHOST_API_URL", "http://localhost:8000")


def _api_post(endpoint: str, payload: dict) -> dict:
    import urllib.request
    import urllib.error
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{GHOST_API}{endpoint}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read())
    except urllib.error.URLError as exc:
        print(f"[Ghost AI] Cannot reach backend at {GHOST_API}: {exc}", file=sys.stderr)
        print(f"[Ghost AI] Start backend with: uvicorn ghost_api:app --port 8000", file=sys.stderr)
        sys.exit(1)


def _api_get(endpoint: str) -> dict:
    import urllib.request
    import urllib.error
    try:
        with urllib.request.urlopen(f"{GHOST_API}{endpoint}", timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.URLError as exc:
        print(f"[Ghost AI] Cannot reach backend: {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_run(goal: str) -> None:
    """Autonomously plan and execute a security goal."""
    print(f"[Ghost AI] Goal: {goal}")
    print("[Ghost AI] Planning and executing tasks...\n")
    result = _api_post("/agent/run", {"goal": goal})
    print(f"Session: {result['session_id']}")
    print(f"\nTasks executed:")
    for task in result.get("tasks", []):
        status_sym = {"complete": "✓", "error": "✗", "running": "▶", "idle": "○"}.get(task["status"], "?")
        print(f"  {status_sym} [{task['tool']}] {task['name']}: {task['status']}")
        if task.get("error"):
            print(f"    Error: {task['error']}")
    print(f"\n--- AI Assessment ---\n{result.get('summary', '')}")


def cmd_chat() -> None:
    """Start an interactive chat session with Ghost AI."""
    print("[Ghost AI] Interactive session started. Type 'quit' to exit.\n")
    session_id = None
    while True:
        try:
            msg = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if msg.lower() in ("quit", "exit", "q"):
            break
        if not msg:
            continue
        payload = {"message": msg}
        if session_id:
            payload["session_id"] = session_id
        result = _api_post("/agent/chat", payload)
        session_id = result["session_id"]
        print(f"Ghost: {result['response']}\n")


def cmd_scan(tool: str, params: dict) -> None:
    """Run a specific security tool scan."""
    print(f"[Ghost AI] Running {tool} scan with params: {params}")
    result = _api_post("/scan", {"tool": tool, "params": params})
    print(json.dumps(result, indent=2))


def cmd_tools() -> None:
    """List all available Ghost AI security tools."""
    data = _api_get("/tools")
    print("Ghost AI Tool Arsenal:\n")
    for tool in data.get("tools", []):
        status_sym = "●" if tool["status"] == "online" else "○"
        print(f"  {status_sym} {tool['name']:<15} [{tool['category']}]")
        print(f"     {tool['description']}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="ghost", description="Ghost AI Security CLI")
    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser("run", help="Execute a security goal autonomously")
    run_p.add_argument("goal", help="Security goal description")

    sub.add_parser("chat", help="Start interactive chat with Ghost AI")
    sub.add_parser("tools", help="List available security tools")

    scan_p = sub.add_parser("scan", help="Run a specific tool scan")
    scan_p.add_argument("tool", choices=["gitleaks", "trufflehog", "commix", "w3af", "threat_intel"])
    scan_p.add_argument("--path",   help="Path to scan (gitleaks/trufflehog)")
    scan_p.add_argument("--target", help="Target URL or path")
    scan_p.add_argument("--url",    help="Target URL (commix/w3af)")
    scan_p.add_argument("--query",  help="Search query (threat_intel)")

    args = parser.parse_args()

    if args.command == "run":
        cmd_run(args.goal)
    elif args.command == "chat":
        cmd_chat()
    elif args.command == "tools":
        cmd_tools()
    elif args.command == "scan":
        params: dict = {}
        if args.tool in ("gitleaks",):    params["path"]   = args.path or "."
        if args.tool in ("trufflehog",):  params["target"] = args.target or args.path or "."
        if args.tool in ("commix", "w3af"): params["url"]  = args.url or ""
        if args.tool == "threat_intel":   params["query"]  = args.query or ""
        cmd_scan(args.tool, params)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
