#!/usr/bin/env python3
"""
VibeShield Disposable Repository Scanner Worker (Execution Plane).
Designed to run inside an unprivileged container (--network=none, --cap-drop=ALL, read-only rootfs).
Never receives control-plane DB credentials or multi-tenant secrets.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

MAX_OUTPUT_CHARS = 5 * 1024 * 1024  # 5 MB cap per scanner stdout/stderr

SCRUBBED_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
}


def apply_posix_limits() -> None:
    """Apply CPU and address-space limits on POSIX platforms."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ImportError, ValueError, OSError):
        pass


def run_tool(cmd: list[str], cwd: str) -> dict:
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=SCRUBBED_ENV,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            preexec_fn=apply_posix_limits if os.name == "posix" else None,
        )
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout[:MAX_OUTPUT_CHARS],
            "stderr": proc.stderr[:MAX_OUTPUT_CHARS],
        }
    except FileNotFoundError:
        return {"exit_code": -1, "error": f"{cmd[0]} not installed"}
    except subprocess.TimeoutExpired:
        return {"exit_code": -2, "error": f"{cmd[0]} timed out"}


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Usage: worker.py <target_dir>"}))
        return 1

    target_dir = str(Path(sys.argv[1]).resolve())
    if not os.path.isdir(target_dir):
        print(json.dumps({"error": f"Invalid target directory: {target_dir}"}))
        return 1

    results = {
        "target_dir": target_dir,
        "semgrep": run_tool(["semgrep", "--config", "auto", "--json", "--quiet", target_dir], target_dir),
        "gitleaks": run_tool(
            ["gitleaks", "detect", "--source", target_dir, "--no-git", "--report-format", "json", "--report-path", "-"],
            target_dir,
        ),
    }
    print(json.dumps(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
