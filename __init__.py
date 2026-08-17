"""Hermes security guard plugin.

A conservative pre-tool-call policy for the terminal tool. It blocks only
commands that are destructive to the host/disks or clearly expose sensitive
files through Git or network transfer tools.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

SENSITIVE_PATH = re.compile(
    r"(^|/|\s)(?:\.env(?:\.[^/]+)?|\.envrc|id_(?:rsa|ecdsa|ed25519)|"
    r"[^/]+\.(?:pem|key|p12|pfx)|credentials(?:\.[^/]+)?|"
    r"secrets?(?:\.[^/]+)?|\.aws|\.ssh)(?:/|\s|$)",
    re.IGNORECASE,
)


def _block(message: str) -> dict[str, str]:
    return {"action": "block", "message": f"Blocked by Hermes security guard: {message}"}


def _has_sensitive_path(text: str) -> bool:
    return any(SENSITIVE_PATH.search(line.strip()) for line in text.splitlines())


def _git_output(cwd: str, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=cwd, text=True, capture_output=True, timeout=3, check=False
        )
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _is_git_repo(cwd: str) -> bool:
    return _git_output(cwd, "rev-parse", "--is-inside-work-tree").strip() == "true"


def guard(tool_name: str, args: dict[str, Any], **kwargs: Any) -> dict[str, str] | None:
    if tool_name != "terminal":
        return None

    command = str(args.get("command", ""))
    compact = command.lower()

    if re.search(r"(?:^|[\s;|&])rm\s+(?:-[A-Za-z]*[rf][A-Za-z]*\s+)*(?:/|/\*|~|\$home)(?:\s|;|\||&|$)", compact):
        return _block("destructive recursive deletion of a root or home path is not permitted.")
    if re.search(r"(?:^|[\s;|&])mkfs(?:\.[\w+-]+)?\s", compact):
        return _block("filesystem creation is not permitted.")
    if re.search(r"(?:^|[\s;|&])dd\s+.*(?:of=|>\s*)/dev/(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+|mapper/)", compact):
        return _block("writing directly to a disk device is not permitted.")
    if re.search(r"(?:^|[\s;|&])(?:shutdown|reboot|poweroff|halt)(?:\s|;|\||&|$)|systemctl\s+(?:reboot|poweroff|halt)", compact):
        return _block("host power-state commands are not permitted.")

    if ("git push" in compact or re.search(r"git\s+-[^\n]*\s+push\b", compact)) and (
        "--force" in compact or re.search(r"\spush\s+-f(?:\s|$)", compact)
    ):
        return _block("force-push requires an explicit manual action.")

    if re.search(r"(?:^|[\s;|&])(?:curl|scp)\s", compact) and _has_sensitive_path(command):
        return _block("the command appears to transfer a sensitive file or directory.")

    cwd = str(args.get("workdir") or kwargs.get("cwd") or os.getcwd())
    if not Path(cwd).is_dir() or not _is_git_repo(cwd):
        return None

    if re.search(r"(?:^|[\s;|&])git\s+(?:add|commit|push)(?:\s|$)", compact) and _has_sensitive_path(command):
        return _block("the Git operation names a sensitive file or directory.")

    if re.search(r"(?:^|[\s;|&])git\s+add\s+.*(?:^|\s)(?:\.|-a|--all|\*)(?:\s|$)", compact):
        if _has_sensitive_path(_git_output(cwd, "status", "--porcelain", "--untracked-files=all")):
            return _block("broad git add could include a sensitive path; stage reviewed files explicitly.")

    if re.search(r"(?:^|[\s;|&])git\s+commit(?:\s|$)", compact):
        if _has_sensitive_path(_git_output(cwd, "diff", "--cached", "--name-only")):
            return _block("staged changes include a sensitive path; unstage it before committing.")

    if re.search(r"(?:^|[\s;|&])git\s+push(?:\s|$)", compact):
        changed = _git_output(cwd, "diff", "--name-only", "@{upstream}...HEAD")
        if not changed:
            changed = _git_output(cwd, "diff", "--name-only", "HEAD~1..HEAD")
        if _has_sensitive_path(changed):
            return _block("commits selected for push include a sensitive path; review history before pushing.")

    return None


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", guard)
