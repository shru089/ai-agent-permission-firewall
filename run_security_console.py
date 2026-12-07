"""
Adaptive Agentic Security Firewall (AASF) - Interactive Security Console Launcher.
Starts the local runtime console web server connecting directly to FirewallCore.
Usage:
    python run_security_console.py [--port 8000] [--host 127.0.0.1]
"""

import argparse
import os
import sys
from typing import Optional

import uvicorn

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MIN_ADMIN_KEY_LEN = 16


def is_loopback_host(host: str) -> bool:
    """Return True if host is strictly a local loopback interface."""
    return host.strip().lower() in LOOPBACK_HOSTS


def validate_console_security(host: str, admin_key: Optional[str]) -> bool:
    """
    Validate console binding and authentication configuration (SEC-05).
    Returns True if running in network mode, False if running in local-demo mode.
    Raises ValueError (fail-closed) when non-loopback binding lacks a strong admin key.
    """
    if is_loopback_host(host):
        return False

    resolved_key = admin_key or os.environ.get("AASF_ADMIN_KEY", "")
    if len(resolved_key) < MIN_ADMIN_KEY_LEN:
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}' without an admin key of at least "
            f"{MIN_ADMIN_KEY_LEN} characters (--admin-key or AASF_ADMIN_KEY)."
        )
    return True


def print_startup_banner(host: str, port: int) -> None:
    line = "=" * 80
    print(line)
    print("      ADAPTIVE AGENTIC SECURITY FIREWALL (AASF) - RUNTIME SECURITY CONSOLE")
    print(line)
    print(" * Architecture: In-Process Controlled Interception (FirewallCore)")
    print(" * Enforced Security Invariants: INV-01 through INV-12")
    print(" * Real Components: PolicyEngine, Decision Combinator, State Fold Phi,")
    print("                    ControlledExecutor, TokenStore, AuditStore, ReviewService")
    print(" * Cryptographic Engine: SHA-256 State Hashing | Single-Use Capability Tokens")
    print("-" * 80)
    print(f" -> Access Interactive Console at: http://{host}:{port}")
    print(" -> Four Live Consoles Available:")
    print("    [A] Agent Simulator       - Custom action request generation & dispatch")
    print("    [B] Firewall Inspector    - 9-Stage execution trace & sub-ms latency")
    print("    [C] Human Review Console  - Real-time review queue, approvals & TOCTOU defense")
    print("    [D] Audit Explorer        - Cryptographic hash-chain & tamper simulation")
    print(" -> 10 Preset Scenarios (SCEN-01 to SCEN-10) selectable via top ribbon")
    print(line)
    print(" Press Ctrl+C to terminate the console server.\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="AASF Interactive Security Console")
    parser.add_argument(
        "--host", type=str, default="127.0.0.1", help="Host interface (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=8000, help="Port number (default: 8000)"
    )
    parser.add_argument(
        "--admin-key",
        type=str,
        default=None,
        help="Admin API key (>= 16 chars) required when binding a non-loopback host.",
    )
    args = parser.parse_args()

    try:
        network_mode = validate_console_security(args.host, args.admin_key)
    except ValueError as exc:
        print(f"SECURITY ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    if network_mode:
        resolved_key = args.admin_key or os.environ.get("AASF_ADMIN_KEY", "")
        os.environ["AASF_CONSOLE_NETWORK_MODE"] = "1"
        os.environ["AASF_ADMIN_KEY"] = resolved_key
    else:
        os.environ.pop("AASF_CONSOLE_NETWORK_MODE", None)

    print_startup_banner(args.host, args.port)

    # Start Uvicorn ASGI server
    uvicorn.run(
        "console.server:app",
        host=args.host,
        port=args.port,
        log_level="info",
        access_log=True,
    )


if __name__ == "__main__":
    main()

