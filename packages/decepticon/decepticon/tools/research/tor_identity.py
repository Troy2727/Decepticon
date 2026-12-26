"""Tor identity rotation — force a fresh circuit (and exit IP) on an interval.

Drives Tor's control port from *inside the sandbox*, as a background tmux
session — the same mechanism every other long-running sandbox tool uses
(``decepticon.tools.bash.bash.get_sandbox``). Tor itself runs in the sandbox
container, not the agent's own process, so this cannot be a local
socket/subprocess call here.

This does not route any traffic by itself: prefix a sandbox command with
``torsocks`` (e.g. ``torsocks curl https://target/``) or point a client at
the SOCKS proxy directly (``socks5://127.0.0.1:9050``) to actually use the
rotating identity.

Tor rate-limits NEWNYM itself to roughly once per 10 seconds — asking for a
shorter interval is accepted but has no additional effect, so it's clamped
here. Also worth knowing before reaching for this: a single rotating Tor
identity changes who you look like to the *target*, not whether you're
detectable — public Tor exit nodes are a common WAF/IDS blocklist category,
and a session that keeps changing IP mid-scan is itself unusual. See the
``opsec`` skill before using this for anything but a specific
rate-limit/IP-ban problem.
"""

from __future__ import annotations

import json
import shlex
from functools import partial
from typing import Any

from anyio import to_thread
from langchain_core.tools import tool

from decepticon.tools.bash.bash import get_sandbox

_MIN_INTERVAL_SECONDS = 10
_SESSION = "tor-rotate"
_SOCKS_PROXY = "socks5://127.0.0.1:9050"

# Runs inside the sandbox: bring up tor if it isn't already, wait for the
# control port, then signal NEWNYM every $1 seconds until killed.
_ROTATE_SCRIPT = """
pgrep -x tor >/dev/null || tor --RunAsDaemon 1
for _try in $(seq 1 30); do
    (exec 3<>/dev/tcp/127.0.0.1/9051) 2>/dev/null && exec 3>&- && break
    sleep 1
done
exec python3 - "$1" <<'PY'
import sys
import time

from stem import Signal
from stem.control import Controller

interval = int(sys.argv[1])
with Controller.from_port(port=9051) as controller:
    controller.authenticate()
    while True:
        time.sleep(interval)
        controller.signal(Signal.NEWNYM)
PY
""".strip()


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


@tool
async def start_tor_identity_rotation(interval_seconds: int = 10) -> str:
    """Start rotating the sandbox's Tor exit identity on a fixed interval.

    Runs inside the sandbox as a background session: brings up a local Tor
    daemon (SOCKS proxy on 127.0.0.1:9050) if one isn't already running,
    then signals NEWNYM — a fresh circuit and exit IP — every
    ``interval_seconds``. This does not route any traffic by itself:
    prefix sandbox commands with ``torsocks`` (e.g.
    ``torsocks curl https://target/``) or point a client at the SOCKS
    proxy to actually use the rotating identity. Calling this again
    restarts the loop with the new interval.

    Args:
        interval_seconds: Seconds between identity rotations. Tor itself
            rate-limits NEWNYM to roughly once per 10s, so values below
            that are clamped up to 10 and have no additional effect.

    Returns:
        JSON with the effective interval and the SOCKS proxy address.
    """
    sandbox = get_sandbox()
    if sandbox is None:
        return _json({"error": "HTTPTransportSandbox not initialized"})

    effective = max(interval_seconds, _MIN_INTERVAL_SECONDS)
    try:
        await to_thread.run_sync(partial(sandbox.kill_session, _SESSION))
    except Exception:  # noqa: BLE001 — no prior rotation to clear is expected
        pass

    command = f"bash -c {shlex.quote(_ROTATE_SCRIPT)} _ {effective}"
    await to_thread.run_sync(partial(sandbox.start_background, command, _SESSION))
    return _json(
        {
            "status": "rotating",
            "interval_seconds": effective,
            "requested_interval_seconds": interval_seconds,
            "socks_proxy": _SOCKS_PROXY,
            "session": _SESSION,
            "note": "wrap commands with torsocks, or use the socks proxy directly, to route through this identity",
        }
    )


@tool
async def stop_tor_identity_rotation() -> str:
    """Stop the identity-rotation loop started by start_tor_identity_rotation.

    Leaves the Tor daemon itself running (the SOCKS proxy stays up); only
    stops the periodic NEWNYM signal.
    """
    sandbox = get_sandbox()
    if sandbox is None:
        return _json({"error": "HTTPTransportSandbox not initialized"})
    await to_thread.run_sync(partial(sandbox.kill_session, _SESSION))
    return _json({"status": "stopped", "session": _SESSION})


TOR_IDENTITY_TOOLS = [start_tor_identity_rotation, stop_tor_identity_rotation]
