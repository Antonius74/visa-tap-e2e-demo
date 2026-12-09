"""Launch the loopback web UI and local FastMCP mock together."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROCESSES: list[subprocess.Popen] = []


def _start(module: str, port: int) -> subprocess.Popen:
    command = [
        sys.executable, "-m", "uvicorn", f"{module}:app",
        "--app-dir", str(HERE), "--host", "127.0.0.1", "--port", str(port),
        "--log-level", "warning",
    ]
    return subprocess.Popen(command, cwd=HERE, env=os.environ.copy())


def _wait(url: str, process: subprocess.Popen, label: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{label} stopped during startup (exit {process.returncode})")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError):
            time.sleep(0.25)
    raise TimeoutError(f"{label} did not become ready at {url}")


def main() -> None:
    web_port = int(os.getenv("VISA_DEMO_WEB_PORT", "8084"))
    mcp_port = int(os.getenv("VISA_DEMO_MCP_PORT", "8085"))
    if web_port == mcp_port:
        raise ValueError("web and MCP ports must differ")
    os.environ["VISA_DEMO_MCP_URL"] = f"http://127.0.0.1:{mcp_port}/mcp"
    mcp = _start("visa_mock_mcp", mcp_port)
    PROCESSES.append(mcp)
    web = _start("demo_web", web_port)
    PROCESSES.append(web)
    try:
        _wait(f"http://127.0.0.1:{mcp_port}/healthz", mcp, "local FastMCP mock")
        _wait(f"http://127.0.0.1:{web_port}/api/health", web, "demo UI")
        print(f"Visa Agentic Commerce local demo: http://127.0.0.1:{web_port}/", flush=True)
        print(f"Mock FastMCP endpoint: http://127.0.0.1:{mcp_port}/mcp", flush=True)
        print("Loopback only · no Visa/Nexi/issuer traffic · Ctrl+C to stop", flush=True)
        while True:
            if mcp.poll() is not None or web.poll() is not None:
                raise RuntimeError("a local demo process stopped unexpectedly")
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for process in reversed(PROCESSES):
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
        for process in reversed(PROCESSES):
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)


if __name__ == "__main__":
    main()
