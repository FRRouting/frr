#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a mechanical review packet for one or more FRR pull requests.

The packet is the work a reviewer would otherwise redo with git, checkpatch,
and clang-format. It does not check out a branch and it does not edit the
source tree. One pull request is processed at a time.

Output goes to review/<number>/ under the repository (or --out):

    README.txt         index and the mechanical totals
    meta.txt           ids, mode, head, prior SHA, merge-base
    commits.txt        git log --format=fuller, oldest first
    diffstat.txt
    names.txt          git diff --name-status
    diff.txt           full diff from the merge-base to the head
    range-diff.txt     what changed since the previous Reviewed-SHA
    checkpatch.txt     tools/checkpatch.pl --terse over that range
    clang-format.txt   clang-format-diff of the changed C/C++ lines
    signoff.txt        sign-off, noreply, subject prefix and length
    scan.txt           new CLI macros, test sleeps, direct system commands
    prior-review.txt   copy of review_pr_<N>.txt, when one already exists

Usage:
    tools/prep_review.py 24601 24612
    tools/prep_review.py 1 --head HEAD --master master    # local branch, no PR
    tools/prep_review.py --select
    tools/prep_review.py --select --hours 24 --gh-data gh.data
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

C_EXTS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}

CLI_MACROS = (
    "DEFPY_YANG_HIDDEN",
    "DEFPY_YANG_NOSH",
    "DEFPY_HIDDEN",
    "DEFPY_NOSH",
    "DEFPY_YANG",
    "DEFPY_ATTR",
    "DEFPY",
    "DEFUN_YANG_HIDDEN",
    "DEFUN_YANG_NOSH",
    "DEFUN_HIDDEN",
    "DEFUN_NOSH",
    "DEFUN_YANG",
    "DEFUN_ATTR",
    "DEFUN",
    "DEFUNSH_HIDDEN",
    "DEFUNSH_ATTR",
    "DEFUNSH",
)
CLI_RE = re.compile(r"^\s*(%s)\b" % "|".join(CLI_MACROS))

# Direct system use in tests. `ip` and `ss` are only counted as commands,
# so a variable named ip_addr is left alone.
TEST_CMD_RE = re.compile(
    r"("
    r"time\.sleep\s*\("
    r"|\bsleep\s*\("
    r"|subprocess\."
    r"|os\.system\s*\("
    r"|\bPopen\s*\("
    r"|\bgetent\b"
    r"|(?<![\w.])ip\s+(-[46]\s+)?(link|route|addr|neigh|rule|monitor|-6|-4)\b"
    r"|(?<![\w.])ss\s+"
    r")"
)

EVENT_RE = re.compile(r"\bevent_add_[A-Za-z0-9_]+\s*\([^;]*\)\s*;")
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"](?:lib/)?(?:linklist|hash)\.h[>"]')
PRINTF_RE = re.compile(
    r"(?<![A-Za-z_])(?:printf|fprintf|sprintf|snprintf|dprintf|vprintf|vfprintf|vsprintf|vsnprintf)\s*\("
)
LLM_RE = re.compile(
    r"(?i)(generated with|co-authored-by:.*(claude|chatgpt|gpt-|copilot|cursor|gemini|openai|anthropic))"
)
SOB_RE = re.compile(r"^Signed-off-by:\s*(.+?)\s*<([^>]+)>\s*$", re.M)
EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")


def git(repo: Path, args: list[str], timeout: int = 180, text: bool = True):
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_PAGER"] = "cat"
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True,
        text=text,
        timeout=timeout,
        env=env,
    )


def run(
    cmd: list[str], timeout: int, cwd: Path | None = None, input_text: str | None = None
):
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


def load_commit_types(repo: Path) -> list[str]:
    path = repo / ".github" / "commitlint.config.js"
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"'type-enum'\s*:\s*\[\s*2\s*,\s*'always'\s*,\s*\[(.*?)\]",
        text,
        re.S,
    )
    if not match:
        return []
    return re.findall(r"'([^']+)'", match.group(1))


def load_gh(path: Path) -> dict[int, dict]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {int(item["number"]): item for item in data}


def prior_sha(repo: Path, number: int) -> str | None:
    path = repo / f"review_pr_{number}.txt"
    if not path.is_file():
        return None
    first = path.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
    if not first:
        return None
    match = re.match(r"Reviewed-SHA:\s*([0-9a-fA-F]{7,64})\s*$", first[0])
    if not match:
        return ""
    return match.group(1)


def classify(
    has_file: bool,
    prior: str | None,
    head: str,
    updated_at: str,
    now: datetime,
    hours: int,
) -> str:
    """Return NEW, UPDATED, UNCHANGED, or OLD.

    OLD means a pull request with no review file whose updatedAt is outside
    the window. UNCHANGED means the saved Reviewed-SHA is the current head.
    """
    if prior and prior == head:
        return "UNCHANGED"
    if not has_file:
        if not updated_at:
            return "NEW"
        stamp = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        if stamp >= now - timedelta(hours=hours):
            return "NEW"
        return "OLD"
    return "UPDATED"


def parse_diff_paths(line: str) -> tuple[str, str] | None:
    rest = line[len("diff --git ") :].rstrip("\n")
    parts: list[str] = []
    i = 0
    while i < len(rest):
        if rest[i] == '"':
            j = i + 1
            buf: list[str] = []
            while j < len(rest):
                if rest[j] == "\\" and j + 1 < len(rest):
                    buf.append(rest[j + 1])
                    j += 2
                    continue
                if rest[j] == '"':
                    j += 1
                    break
                buf.append(rest[j])
                j += 1
            parts.append("".join(buf))
            i = j
            while i < len(rest) and rest[i] == " ":
                i += 1
        else:
            j = rest.find(" ", i)
            if j < 0:
                parts.append(rest[i:])
                break
            parts.append(rest[i:j])
            i = j + 1
            while i < len(rest) and rest[i] == " ":
                i += 1
    if len(parts) < 2:
        return None
    old = parts[0][2:] if parts[0].startswith("a/") else parts[0]
    new = parts[1][2:] if parts[1].startswith("b/") else parts[1]
    return old, new


def filter_diff(diff_text: str, paths: set[str]) -> str:
    chunks: list[str] = []
    keep = False
    current: list[str] = []

    def flush() -> None:
        nonlocal current
        if keep and current:
            chunks.append("".join(current))
        current = []

    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            flush()
            parsed = parse_diff_paths(line)
            keep = parsed is not None and (parsed[0] in paths or parsed[1] in paths)
        if keep:
            current.append(line)
    flush()
    return "".join(chunks)


def parse_name_status(text: str) -> list[tuple[str, str, str | None]]:
    rows: list[tuple[str, str, str | None]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0]
        if status.startswith(("R", "C")) and len(parts) >= 3:
            rows.append((status, parts[2], parts[1]))
        elif len(parts) >= 2:
            rows.append((status, parts[1], None))
    return rows


def iter_added(diff_text: str):
    path = None
    lineno = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            parsed = parse_diff_paths(line)
            path = parsed[1] if parsed else None
            lineno = None
            continue
        if line.startswith("@@"):
            match = re.search(r"\+(\d+)", line)
            lineno = int(match.group(1)) if match else None
            continue
        if line.startswith("+") and not line.startswith("+++"):
            yield path, lineno, line[1:]
            if lineno is not None:
                lineno += 1
            continue
        if line.startswith("-") or line.startswith("\\"):
            continue
        if lineno is not None:
            lineno += 1


def commit_records(repo: Path, base: str, head: str) -> tuple[str, list[dict]]:
    log = git(
        repo,
        ["log", "--reverse", "--format=fuller", f"{base}..{head}"],
        timeout=180,
    )
    if log.returncode != 0:
        raise RuntimeError(log.stderr.strip() or "git log failed")
    raw = git(
        repo,
        [
            "log",
            "--reverse",
            "--format=%H%x1f%an%x1f%ae%x1f%s%x1f%b%x1e",
            f"{base}..{head}",
        ],
        timeout=180,
    )
    if raw.returncode != 0:
        raise RuntimeError(raw.stderr.strip() or "git log failed")
    records = []
    for piece in raw.stdout.split("\x1e"):
        piece = piece.strip("\n")
        if not piece:
            continue
        sha, author, email, subject, body = (
            piece.split("\x1f") + ["", "", "", "", ""]
        )[:5]
        records.append(
            {
                "sha": sha,
                "author": author,
                "email": email,
                "subject": subject,
                "body": body,
            }
        )
    return log.stdout, records


def check_signoff(records: list[dict], types: list[str]) -> tuple[str, int]:
    lines = [
        "Sign-off and subject checks.",
        "A hit is something the review checklist treats as a blocker or a should-fix.",
        "checkpatch.pl also reports a missing or mismatched Signed-off-by; this file",
        "adds the FRR rules for noreply addresses, a single-token name, an LLM trailer,",
        "and the commitlint subject prefix.",
        "",
    ]
    issues = 0
    allowed = set(types)
    if not records:
        lines.append("No commits in the range.")
        return "\n".join(lines) + "\n", 0
    for rec in records:
        short = rec["sha"][:12]
        lines.append(f"commit {short} {rec['subject']}")
        subject = rec["subject"]
        if len(subject) > 72:
            issues += 1
            lines.append(
                f"ISSUE {short} subject is {len(subject)} characters (limit 72)"
            )
        if subject.endswith("."):
            issues += 1
            lines.append(f"ISSUE {short} subject ends with a period")
        if ":" not in subject:
            issues += 1
            lines.append(f"ISSUE {short} subject has no type prefix")
        else:
            kind, rest = subject.split(":", 1)
            # workflow.rst allows several subsystems, e.g. "lib,bgpd: ...".
            names = [name.strip() for name in kind.split(",")]
            bad = [name for name in names if allowed and name not in allowed]
            if bad:
                issues += 1
                lines.append(
                    f"ISSUE {short} type {', '.join(repr(b) for b in bad)} "
                    "is not in .github/commitlint.config.js"
                )
            if not rest.strip():
                issues += 1
                lines.append(f"ISSUE {short} subject is empty after the type prefix")
        sobs = SOB_RE.findall(rec["body"])
        author_sob = (rec["author"], rec["email"])
        if not sobs:
            issues += 1
            lines.append(f"ISSUE {short} no Signed-off-by line")
        elif author_sob not in [(name, email) for name, email in sobs]:
            issues += 1
            lines.append(
                f"ISSUE {short} Signed-off-by does not match author "
                f"{rec['author']} <{rec['email']}>"
            )
        for name, email in sobs:
            if "noreply" in email.lower():
                issues += 1
                lines.append(f"ISSUE {short} noreply sign-off address <{email}>")
            if not EMAIL_RE.match(email):
                issues += 1
                lines.append(
                    f"ISSUE {short} sign-off address is not a plain email <{email}>"
                )
            tokens = [tok for tok in name.split() if tok]
            if len(tokens) < 2:
                issues += 1
                lines.append(
                    f"ISSUE {short} sign-off name {name!r} is not a first and last name"
                )
        for match in LLM_RE.finditer(rec["body"]):
            issues += 1
            lines.append(f"ISSUE {short} LLM trailer: {match.group(0).strip()}")
        lines.append("")
    lines.append(f"issues: {issues}")
    return "\n".join(lines).rstrip() + "\n", issues


def scan_diff(
    diff_text: str, names: list[tuple[str, str, str | None]]
) -> tuple[str, int]:
    lines = [
        "Mechanical scan of added lines. Each HIT is a place to look, not a verdict.",
        "",
        "CLI macros: DEFPY / DEFUN family, so the command string can be searched under tests/topotests/.",
        "Tests: sleep, and direct system commands (ip, ss, getent, subprocess, os.system, Popen)",
        "under tests/. Checklist (j) wants those waits and commands in tests/topotests/lib/ helpers.",
        "event_add: a whole call on one added line that does not pass an address with &.",
        "includes: a new #include of linklist.h or hash.h.",
        "printf: a printf-family call. snprintfrr / asprintfrr are not flagged.",
        "",
    ]
    hits = 0

    new_tests = [
        path
        for status, path, _old in names
        if status.startswith("A") and path.startswith("tests/topotests/")
    ]
    lines.append("## New topotest paths")
    if new_tests:
        for path in new_tests:
            hits += 1
            lines.append(f"HIT new test path {path}")
    else:
        lines.append("none")
    lines.append("")

    lines.append("## New CLI macros")
    cli_hits = 0
    pending: list[str] = []
    pending_at: tuple[str | None, int | None] | None = None

    def flush_cli() -> None:
        nonlocal cli_hits, hits, pending, pending_at
        if not pending or pending_at is None:
            pending = []
            pending_at = None
            return
        path, lineno = pending_at
        where = f"{path}:{lineno}" if lineno else str(path)
        snippet = " ".join(part.strip() for part in pending if part.strip())
        snippet = re.sub(r"\s+", " ", snippet)[:240]
        cli_hits += 1
        hits += 1
        lines.append(f"HIT {where} {snippet}")
        pending = []
        pending_at = None

    added = list(iter_added(diff_text))
    for index, (path, lineno, text) in enumerate(added):
        if pending_at is not None:
            same = path == pending_at[0]
            if same and len(pending) < 6:
                pending.append(text)
                if '"' in text and len(pending) >= 3:
                    flush_cli()
                continue
            flush_cli()
        if text and CLI_RE.match(text):
            pending = [text]
            pending_at = (path, lineno)
            if '"' in text:
                flush_cli()
    flush_cli()
    if cli_hits == 0:
        lines.append("none")
    lines.append("")

    lines.append("## Test sleeps and direct system commands")
    test_hits = 0
    for path, lineno, text in added:
        if not path or not path.startswith("tests/"):
            continue
        if TEST_CMD_RE.search(text):
            test_hits += 1
            hits += 1
            where = f"{path}:{lineno}" if lineno else path
            lines.append(f"HIT {where} {text.strip()[:200]}")
    if test_hits == 0:
        lines.append("none")
    lines.append("")

    lines.append("## event_add_ calls on one added line with no &")
    event_hits = 0
    for path, lineno, text in added:
        if not path or Path(path).suffix not in C_EXTS:
            continue
        if EVENT_RE.search(text) and "&" not in text:
            event_hits += 1
            hits += 1
            where = f"{path}:{lineno}" if lineno else path
            lines.append(f"HIT {where} {text.strip()[:200]}")
    if event_hits == 0:
        lines.append("none")
    lines.append("")

    lines.append("## New linklist.h or hash.h includes")
    inc_hits = 0
    for path, lineno, text in added:
        if INCLUDE_RE.match(text):
            inc_hits += 1
            hits += 1
            where = f"{path}:{lineno}" if lineno else path
            lines.append(f"HIT {where} {text.strip()}")
    if inc_hits == 0:
        lines.append("none")
    lines.append("")

    lines.append("## printf-family calls in added lines")
    printf_hits = 0
    for path, lineno, text in added:
        if not path or Path(path).suffix not in C_EXTS:
            continue
        if PRINTF_RE.search(text):
            printf_hits += 1
            hits += 1
            where = f"{path}:{lineno}" if lineno else path
            lines.append(f"HIT {where} {text.strip()[:200]}")
    if printf_hits == 0:
        lines.append("none")
    lines.append("")
    lines.append(f"hits: {hits}")
    return "\n".join(lines).rstrip() + "\n", hits


def clang_format_report(
    repo: Path, base: str, head: str, diff_text: str, c_files: list[str]
) -> tuple[str, str]:
    header = "clang-format-diff over the changed C and C++ lines, using the repository .clang-format.\n"
    if not c_files:
        return header + "no C or C++ files in the diff\nstatus: skipped\n", "skipped"
    tool = shutil.which("clang-format-diff") or shutil.which("clang-format-diff-18")
    if not tool:
        return (
            header + "clang-format-diff is not installed\nstatus: unavailable\n",
            "unavailable",
        )
    style = repo / ".clang-format"
    if not style.is_file():
        return (
            header
            + ".clang-format is missing from the repository root\nstatus: unavailable\n",
            "unavailable",
        )
    wanted = set(c_files)
    filtered = filter_diff(diff_text, wanted)
    if not filtered.strip():
        return header + "no changed lines in C or C++ files\nstatus: clean\n", "clean"
    try:
        with tempfile.TemporaryDirectory(prefix="frr-clang-") as temp:
            root = Path(temp)
            shutil.copy(style, root / ".clang-format")
            for path in c_files:
                shown = git(repo, ["show", f"{head}:{path}"], timeout=60, text=False)
                if shown.returncode != 0:
                    continue
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(shown.stdout)
            proc = run(
                [tool, "-p1", "-style", "file"],
                timeout=300,
                cwd=root,
                input_text=filtered,
            )
    except subprocess.TimeoutExpired:
        return header + "timed out after 300s\nstatus: timeout\n", "timeout"
    body = proc.stdout or ""
    err = proc.stderr.strip()
    if proc.returncode != 0 and not body:
        return (
            header
            + f"clang-format-diff exit {proc.returncode}\n{err}\nstatus: failed\n",
            "failed",
        )
    if not body.strip():
        note = f"\nstderr:\n{err}\n" if err else ""
        return header + note + "status: clean\n", "clean"
    # clang-format-diff prints "--- path" / "+++ path", not a git diff header.
    files = len(re.findall(r"(?m)^\+\+\+ ", body))
    status = f"{files} file(s)" if files else "see clang-format.txt"
    return (
        header + body + (f"\nstderr:\n{err}\n" if err else "") + f"status: {status}\n",
        status,
    )


def checkpatch_report(repo: Path, base: str, head: str) -> tuple[str, str]:
    tool = repo / "tools" / "checkpatch.pl"
    header = (
        f"tools/checkpatch.pl --no-tree --terse --show-types --color=never --mailback "
        f"-g {base}..{head}\n"
    )
    if not tool.is_file():
        return header + "tools/checkpatch.pl is missing\n", "unavailable"
    try:
        proc = run(
            [
                "perl",
                str(tool),
                "--no-tree",
                "--terse",
                "--show-types",
                "--color=never",
                "--mailback",
                "-g",
                f"{base}..{head}",
            ],
            timeout=300,
            cwd=repo,
        )
    except subprocess.TimeoutExpired:
        return header + "timed out after 300s\n", "timeout"
    # --terse lines look like "<sha>:<line>: WARNING:TYPE: message", not "WARNING:"
    # at column 0. The trailing "total:" line is a summary and is not counted.
    errors = len(re.findall(r": ERROR:", proc.stdout))
    warnings = len(re.findall(r": WARNING:", proc.stdout))
    checks = len(re.findall(r": CHECK:", proc.stdout))
    body = proc.stdout.strip()
    err = proc.stderr.strip()
    text = (
        header
        + f"exit: {proc.returncode}\nerrors: {errors}\nwarnings: {warnings}\nchecks: {checks}\n"
    )
    if body:
        text += "\n" + body + "\n"
    else:
        text += "\nclean\n"
    if err:
        text += "\nstderr:\n" + err + "\n"
    return text, f"{errors} errors, {warnings} warnings, {checks} checks"


def range_diff_report(
    repo: Path, master: str, prior: str | None, head: str, base: str
) -> str:
    if prior is None:
        return "No existing review file. This is a new review; range-diff does not apply.\n"
    if prior == "":
        return (
            "The existing review file has no Reviewed-SHA line, so there is no prior\n"
            "commit to compare. Review the full diff in diff.txt.\n"
        )
    if prior == head:
        return "The previous Reviewed-SHA is the current head. Nothing to range-diff.\n"
    have = git(repo, ["cat-file", "-e", f"{prior}^{{commit}}"])
    if have.returncode != 0:
        return f"Previous Reviewed-SHA {prior} is not in this repository.\n"
    old_base_run = git(repo, ["merge-base", master, prior])
    if old_base_run.returncode != 0:
        return f"merge-base of {master} and {prior} failed:\n{old_base_run.stderr}\n"
    old_base = old_base_run.stdout.strip()
    proc = git(
        repo,
        ["range-diff", "--no-color", f"{old_base}..{prior}", f"{base}..{head}"],
        timeout=180,
    )
    header = (
        f"git range-diff {old_base}..{prior} {base}..{head}\n"
        f"prior: {prior}\n"
        f"prior merge-base with {master}: {old_base}\n\n"
    )
    if proc.returncode != 0:
        return header + f"range-diff exit {proc.returncode}\n{proc.stderr}\n"
    if not proc.stdout.strip():
        return header + "empty range-diff\n"
    return header + proc.stdout


def prep_one(
    repo: Path,
    out_root: Path,
    number: int,
    meta_in: dict | None,
    master: str,
    types: list[str],
    mode: str,
    ref: str | None = None,
) -> dict:
    ref = ref or f"origin/pr/{number}"
    head_run = git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if head_run.returncode != 0:
        raise RuntimeError(f"{ref} is not in this repository")
    head = head_run.stdout.strip()
    base_run = git(repo, ["merge-base", master, head])
    if base_run.returncode != 0:
        raise RuntimeError(base_run.stderr.strip() or "merge-base failed")
    base = base_run.stdout.strip()

    review_path = repo / f"review_pr_{number}.txt"
    prior = prior_sha(repo, number)
    title = (meta_in or {}).get("title") or ""
    if not title:
        subj = git(repo, ["log", "-1", "--format=%s", head])
        title = subj.stdout.strip() if subj.returncode == 0 else ""

    commits_text, records = commit_records(repo, base, head)
    diff_run = git(repo, ["diff", "--no-color", f"{base}..{head}"], timeout=300)
    if diff_run.returncode != 0:
        raise RuntimeError(diff_run.stderr.strip() or "git diff failed")
    diff_text = diff_run.stdout
    stat_run = git(repo, ["diff", "--stat", f"{base}..{head}"], timeout=180)
    names_run = git(repo, ["diff", "--name-status", f"{base}..{head}"], timeout=180)
    short_run = git(repo, ["diff", "--shortstat", f"{base}..{head}"], timeout=180)
    names = parse_name_status(names_run.stdout if names_run.returncode == 0 else "")
    c_files = [
        path
        for status, path, _old in names
        if not status.startswith("D") and Path(path).suffix in C_EXTS
    ]

    signoff_text, signoff_n = check_signoff(records, types)
    scan_text, scan_n = scan_diff(diff_text, names)
    check_text, check_summary = checkpatch_report(repo, base, head)
    clang_text, clang_summary = clang_format_report(
        repo, base, head, diff_text, c_files
    )
    range_text = range_diff_report(repo, master, prior, head, base)

    dest = out_root / str(number)
    dest.mkdir(parents=True, exist_ok=True)
    write(dest / "commits.txt", commits_text or "No commits in the range.\n")
    write(
        dest / "diffstat.txt",
        (stat_run.stdout or "") + ("" if stat_run.returncode == 0 else stat_run.stderr),
    )
    write(dest / "names.txt", names_run.stdout or names_run.stderr)
    write(dest / "diff.txt", diff_text or "(empty diff)\n")
    write(dest / "range-diff.txt", range_text)
    write(dest / "checkpatch.txt", check_text)
    write(dest / "clang-format.txt", clang_text)
    write(dest / "signoff.txt", signoff_text)
    write(dest / "scan.txt", scan_text)
    if review_path.is_file():
        shutil.copyfile(review_path, dest / "prior-review.txt")

    authors = []
    for rec in records:
        who = f"{rec['author']} <{rec['email']}>"
        if who not in authors:
            authors.append(who)
    prior_display = "none"
    if prior:
        prior_display = prior
    elif prior == "":
        prior_display = "missing (review file has no Reviewed-SHA line)"
    meta_lines = [
        f"number: {number}",
        f"title: {title}",
        f"draft: {(meta_in or {}).get('isDraft', '')}",
        f"updatedAt: {(meta_in or {}).get('updatedAt', '')}",
        f"mode: {mode}",
        f"ref: {ref}",
        f"head: {head}",
        f"prior: {prior_display}",
        f"master: {master}",
        f"merge-base: {base}",
        f"commits: {len(records)}",
        f"files: {len(names)}",
        f"shortstat: {(short_run.stdout or '').strip()}",
        "authors:",
    ]
    if authors:
        meta_lines.extend(f"  {who}" for who in authors)
    else:
        meta_lines.append("  none")
    write(dest / "meta.txt", "\n".join(meta_lines) + "\n")

    diff_bytes = len(diff_text.encode("utf-8", errors="replace"))
    readme = [
        f"PR {number}  {mode}",
        title,
        "",
        f"head:       {head}",
        f"prior:      {prior_display}",
        f"merge-base: {base}",
        f"commits:    {len(records)}",
        f"files:      {len(names)}",
        f"diff.txt:   {diff_bytes} bytes",
        "",
        "Mechanical results (open the matching file for the evidence):",
        f"  checkpatch:    {check_summary}",
        f"  clang-format:  {clang_summary}",
        f"  sign-off:      {signoff_n} issue(s)",
        f"  scan:          {scan_n} hit(s)",
        "",
        "Files:",
        "  meta.txt commits.txt diffstat.txt names.txt diff.txt",
        "  range-diff.txt checkpatch.txt clang-format.txt signoff.txt scan.txt",
    ]
    if review_path.is_file():
        readme.append("  prior-review.txt")
    if diff_bytes > 2_000_000:
        readme.append("")
        readme.append(
            "diff.txt is large. Search it, or start from diffstat.txt and names.txt."
        )
    readme.append("")
    write(dest / "README.txt", "\n".join(readme))
    return {
        "number": number,
        "mode": mode,
        "title": title,
        "head": head,
        "check": check_summary,
        "clang": clang_summary,
        "signoff": signoff_n,
        "scan": scan_n,
    }


def update_index(out_root: Path, rows: list[dict]) -> None:
    index = out_root / "INDEX.txt"
    existing: dict[int, str] = {}
    if index.is_file():
        for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#"):
                continue
            number = line.split("\t", 1)[0]
            if number.isdigit():
                existing[int(number)] = line
    for row in rows:
        existing[row["number"]] = (
            f"{row['number']}\t{row['mode']}\t{row['head'][:12]}\t"
            f"checkpatch={row['check']}\tclang={row['clang']}\t"
            f"signoff={row['signoff']}\tscan={row['scan']}\t{row['title']}"
        )
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = [
        f"# prep_review.py {stamp}",
        "# pr mode head checkpatch clang signoff scan title",
    ]
    for number in sorted(existing):
        body.append(existing[number])
    write(index, "\n".join(body) + "\n")


def select_numbers(
    repo: Path, gh: dict[int, dict], hours: int
) -> list[tuple[int, str]]:
    now = datetime.now(timezone.utc)
    chosen: list[tuple[int, str]] = []
    for number in sorted(gh, reverse=True):
        item = gh[number]
        path = repo / f"review_pr_{number}.txt"
        prior = prior_sha(repo, number)
        head = str(item.get("headRefOid") or "")
        mode = classify(
            path.is_file(), prior, head, str(item.get("updatedAt") or ""), now, hours
        )
        if mode in ("NEW", "UPDATED"):
            chosen.append((number, mode))
    return chosen


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("prs", nargs="*", type=int, help="pull request numbers to prep")
    parser.add_argument(
        "--repo", type=Path, default=Path(__file__).resolve().parent.parent
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="packet directory (default: <repo>/review)",
    )
    parser.add_argument(
        "--gh-data",
        type=Path,
        default=None,
        help="JSON list of active PRs (default: <repo>/gh.data)",
    )
    parser.add_argument(
        "--master", default="origin/master", help="base ref (default: origin/master)"
    )
    parser.add_argument(
        "--head",
        default=None,
        help="ref to review instead of origin/pr/<number>, e.g. HEAD or a local branch "
        "(single pull request number only; use any number as the packet name)",
    )
    parser.add_argument(
        "--select",
        action="store_true",
        help="prep PRs chosen from gh.data by the review rules",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="updatedAt window for NEW PRs when using --select",
    )
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    out_root = (args.out or (repo / "review")).resolve()
    gh_path = args.gh_data or (repo / "gh.data")
    if not (repo / ".git").exists():
        print(f"{repo} is not a git repository", file=sys.stderr)
        return 2

    if args.head and (len(args.prs) != 1 or args.select):
        print(
            "--head needs exactly one pull request number and no --select",
            file=sys.stderr,
        )
        return 2

    gh = load_gh(gh_path)
    types = load_commit_types(repo)
    jobs: list[tuple[int, str]] = []
    for number in args.prs:
        item = gh.get(number)
        path = repo / f"review_pr_{number}.txt"
        prior = prior_sha(repo, number)
        head = str((item or {}).get("headRefOid") or "")
        if not head:
            rev = git(
                repo,
                [
                    "rev-parse",
                    "--verify",
                    f"{args.head or f'origin/pr/{number}'}^{{commit}}",
                ],
            )
            head = rev.stdout.strip() if rev.returncode == 0 else ""
        mode = classify(
            path.is_file(),
            prior,
            head,
            str((item or {}).get("updatedAt") or ""),
            datetime.now(timezone.utc),
            args.hours,
        )
        if mode == "OLD":
            mode = "NEW"
        jobs.append((number, mode))
    if args.select:
        jobs.extend(select_numbers(repo, gh, args.hours))

    # Explicit numbers stay in the order the user typed. --select follows.
    seen: set[int] = set()
    ordered: list[tuple[int, str]] = []
    for number, mode in jobs:
        if number in seen:
            continue
        seen.add(number)
        ordered.append((number, mode))
    if not ordered:
        parser.print_help()
        return 2

    print(f"Writing packets to {out_root}", file=sys.stderr)
    rows = []
    failed = 0
    for number, mode in ordered:
        title = str((gh.get(number) or {}).get("title") or "")
        print(f"PR {number} {mode} {title}", file=sys.stderr)
        try:
            row = prep_one(
                repo,
                out_root,
                number,
                gh.get(number),
                args.master,
                types,
                mode,
                args.head,
            )
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
            failed += 1
            print(f"PR {number} failed: {exc}", file=sys.stderr)
            dest = out_root / str(number)
            write(dest / "README.txt", f"PR {number} {mode}\nfailed: {exc}\n")
            continue
        rows.append(row)
        print(
            f"  checkpatch {row['check']}; clang {row['clang']}; "
            f"sign-off {row['signoff']}; scan {row['scan']}",
            file=sys.stderr,
        )
    if rows:
        update_index(out_root, rows)
    print(
        f"Done. {len(rows)} packet(s), {failed} failure(s). Index: {out_root / 'INDEX.txt'}",
        file=sys.stderr,
    )
    return 1 if failed and not rows else (1 if failed else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
