#!/usr/bin/env python3
"""Git History MCP Server — ask Claude/Cursor about a local Git repo.

A zero-dependency (Python stdlib only) Model Context Protocol server plus CLI
that answers questions about one local Git repository without uploading it
anywhere and without ever modifying it:

  repo_info       branch, HEAD, totals, branches/tags, remotes, dirty count
  recent_commits  latest commits (optionally by path / author / date range)
  search_commits  search commit messages, or code changes (git pickaxe -S)
  commit_detail   one commit: metadata, body, per-file +/- stats, patch
  file_history    commits that touched a file (follows renames)
  contributors    who commits, how much, first/last active (emails masked)
  hotspots        most-changed files with churn and author counts
  changelog       conventional-commit grouped changelog for a ref range

Safety: strictly read-only. Only a fixed allowlist of read-only git plumbing
commands is run, always as an argument list (never a shell), with pagers,
external diff drivers, textconv filters and optional locks disabled, so repo
config cannot make this tool execute code or write to the repo. Revisions,
paths, dates and limits are validated before they reach git (no option
injection), output is size-capped and time-limited, credential-shaped
strings are redacted from messages and patches, and author e-mails are
masked unless explicitly requested. No API keys, no network calls.

Usage:
  python3 git_history_mcp_server.py --repo /path/to/repo            # MCP stdio
  python3 git_history_mcp_server.py --repo /path/to/repo info       # CLI
  python3 git_history_mcp_server.py --repo /path/to/repo log -n 10
  python3 git_history_mcp_server.py --repo /path/to/repo hotspots
"""

import argparse
import json
import os
import re
import selectors
import subprocess
import sys
import time

__version__ = "1.0.0"

MAX_LIMIT = 500                 # commits/rows returned by one call
MAX_SCAN_COMMITS = 20000        # commits scanned by contributors/hotspots
MAX_PATCH_CHARS = 100000
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
GIT_TIMEOUT_SECONDS = 30

# Read-only git subcommands this tool is allowed to run. Anything else is a
# programming error and is refused before a process is spawned.
_ALLOWED_GIT = {"rev-parse", "log", "show", "shortlog", "for-each-ref",
                "remote", "status", "rev-list", "diff-tree"}

# Global git options prepended to every invocation: no pager, no external
# diff driver, no textconv filter (both can be configured to run commands).
_GIT_BASE = ["git", "-c", "core.pager=cat", "-c", "diff.external=",
             "-c", "core.fsmonitor=false"]


class ToolError(Exception):
    """An error whose message is safe to show to the caller."""


# --------------------------------------------------------------------------
# Redaction — applied to commit text, patches and remote URLs.
# --------------------------------------------------------------------------

_REDACTIONS = [
    (re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|"
                r"secret|token|authorization)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"), "[JWT]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[A-Z0-9]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.DOTALL), "[PRIVATE KEY]"),
]


def redact(text):
    if not text:
        return text
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def mask_email(email):
    """jane.doe@example.com -> j***@example.com (keeps the domain useful)."""
    if not email or "@" not in email:
        return "[EMAIL]" if email else email
    local, domain = email.rsplit("@", 1)
    return "%s***@%s" % (local[:1], domain)


# --------------------------------------------------------------------------
# Input validation — nothing caller-controlled reaches git unchecked.
# --------------------------------------------------------------------------

_REV_RE = re.compile(
    r"^(HEAD|[A-Za-z0-9][A-Za-z0-9._/\-]*?)([~^]\d*)*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?$")


def validate_rev(rev, label="ref"):
    if not isinstance(rev, str) or not rev.strip():
        raise ToolError("%s is required" % label)
    rev = rev.strip()
    if (len(rev) > 200 or rev.startswith("-") or ".." in rev or "@{" in rev
            or not _REV_RE.match(rev) or rev.endswith(("/", ".", ".lock"))):
        raise ToolError("invalid %s: %r" % (label, rev))
    return rev


def validate_path(path):
    if not isinstance(path, str) or not path.strip():
        raise ToolError("path is required")
    path = path.strip().replace("\\", "/")
    if path.startswith(("/", "-")) or "\x00" in path:
        raise ToolError("path must be relative to the repo root: %r" % path)
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ToolError("path must stay inside the repo: %r" % path)
    return "/".join(parts)


def validate_date(value, label):
    if value is None:
        return None
    if not isinstance(value, str) or not _DATE_RE.match(value.strip()):
        raise ToolError("%s must look like YYYY-MM-DD or YYYY-MM-DD HH:MM, got %r"
                        % (label, value))
    return value.strip()


def clamp_limit(value, default=20, maximum=MAX_LIMIT, label="limit"):
    if value is None:
        return default
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ToolError("%s must be an integer" % label)
    if value < 1:
        raise ToolError("%s must be at least 1" % label)
    return min(value, maximum)


# --------------------------------------------------------------------------
# Git runner — argument lists only, read-only allowlist, capped + timed.
# --------------------------------------------------------------------------

class GitRepo:
    def __init__(self, path):
        path = os.path.abspath(os.path.expanduser(path or "."))
        if not os.path.isdir(path):
            raise ToolError("repo directory does not exist: %s" % path)
        self.given = path
        out = self._run_raw(["rev-parse", "--show-toplevel"], cwd=path)
        if out.returncode == 0 and out.stdout.strip():
            self.root = out.stdout.strip()
            self.bare = False
        else:
            bare = self._run_raw(["rev-parse", "--is-bare-repository"],
                                 cwd=path)
            if bare.returncode == 0 and bare.stdout.strip() == "true":
                self.root = path
                self.bare = True
            else:
                raise ToolError("not a git repository: %s" % path)

    def _env(self):
        env = dict(os.environ)
        # Caller environment must not redirect git at another repo/index.
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                    "GIT_COMMON_DIR", "GIT_NAMESPACE"):
            env.pop(key, None)
        env.update({"GIT_PAGER": "cat", "GIT_OPTIONAL_LOCKS": "0",
                    "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
        return env

    def _run_raw(self, args, cwd=None, max_bytes=MAX_OUTPUT_BYTES):
        if not args or args[0] not in _ALLOWED_GIT:
            raise ToolError("internal error: git subcommand not allowed: %r"
                            % (args[:1],))
        cmd = _GIT_BASE + list(args)
        try:
            proc = subprocess.Popen(
                cmd, cwd=cwd or getattr(self, "root", None) or self.given,
                env=self._env(), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
        except FileNotFoundError:
            raise ToolError("git executable not found on PATH")
        out_chunks, err_chunks, total = [], [], 0
        deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
        sel = selectors.DefaultSelector()
        for stream, chunks in ((proc.stdout, out_chunks),
                               (proc.stderr, err_chunks)):
            sel.register(stream, selectors.EVENT_READ, chunks)
        truncated = False
        try:
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    raise ToolError("git %s timed out after %ds"
                                    % (args[0], GIT_TIMEOUT_SECONDS))
                for key, _ in sel.select(min(remaining, 1.0)):
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        sel.unregister(key.fileobj)
                        continue
                    if key.data is out_chunks:
                        total += len(data)
                        if total > max_bytes:
                            truncated = True
                            proc.kill()
                            break
                    key.data.append(data)
                if truncated:
                    break
        finally:
            sel.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        result = subprocess.CompletedProcess(
            cmd, proc.returncode,
            stdout=b"".join(out_chunks).decode("utf-8", "replace"),
            stderr=b"".join(err_chunks).decode("utf-8", "replace"))
        result.truncated = truncated
        return result

    def run(self, args, max_bytes=MAX_OUTPUT_BYTES):
        result = self._run_raw(args, max_bytes=max_bytes)
        if result.returncode != 0 and not result.truncated:
            msg = result.stderr.strip().splitlines()
            raise ToolError("git %s failed: %s"
                            % (args[0], msg[0] if msg else "unknown error"))
        return result

    def has_head(self):
        return self._run_raw(["rev-parse", "--verify", "--quiet",
                              "HEAD^{commit}"]).returncode == 0

    def resolve_commit(self, rev, label="ref"):
        rev = validate_rev(rev, label)
        result = self._run_raw(["rev-parse", "--verify", "--quiet",
                                rev + "^{commit}"])
        if result.returncode != 0:
            raise ToolError("%s not found in this repo: %r" % (label, rev))
        return result.stdout.strip()


# --------------------------------------------------------------------------
# Operations. Commit records use \x1e (record) / \x1f (field) separators so
# subjects containing pipes, quotes or newlines-in-body cannot break parsing.
# --------------------------------------------------------------------------

_COMMIT_FORMAT = "%x1e%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%s"


def _parse_commits(text, include_emails=False):
    commits = []
    for record in text.split("\x1e"):
        record = record.strip("\n")
        if not record.strip():
            continue
        fields = record.split("\x1f")
        if len(fields) < 7:
            continue
        full, short, name, email, date, parents, subject = fields[:7]
        commits.append({
            "hash": full, "short_hash": short,
            "author": redact(name),
            "author_email": email if include_emails else mask_email(email),
            "date": date,
            "is_merge": len(parents.split()) > 1,
            "subject": redact(subject),
        })
    return commits


def _date_args(since, until):
    args = []
    since = validate_date(since, "since")
    until = validate_date(until, "until")
    if since:
        args.append("--since=" + since)
    if until:
        args.append("--until=" + until)
    return args


def repo_info(repo):
    info = {"repo": os.path.basename(repo.root.rstrip("/")) or repo.root,
            "root": repo.root, "bare": repo.bare}
    if not repo.has_head():
        info.update({"empty": True, "total_commits": 0, "current_branch": None,
                     "head": None, "branches": [], "tags": [],
                     "contributors": 0})
        return info
    info["empty"] = False
    branch = repo._run_raw(["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    info["current_branch"] = None if branch == "HEAD" else branch
    info["detached_head"] = branch == "HEAD"
    head = repo.run(["log", "-1", "--pretty=format:" + _COMMIT_FORMAT]).stdout
    info["head"] = _parse_commits(head)[0] if _parse_commits(head) else None
    info["total_commits"] = int(
        repo.run(["rev-list", "--count", "HEAD"]).stdout.strip() or 0)
    first = repo.run(["log", "--reverse", "--pretty=format:%aI",
                      "HEAD"]).stdout.strip().splitlines()
    info["first_commit_date"] = first[0] if first else None
    branches, tags = [], []
    # Per namespace so a branch and tag with one name stay distinct.
    for namespace, bucket in (("refs/heads", branches), ("refs/tags", tags)):
        out = repo.run(["for-each-ref",
                        "--format=%(refname:short)%09%(objectname:short)%09"
                        "%(creatordate:iso-strict)",
                        "--sort=-creatordate", namespace]).stdout
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                bucket.append({"name": parts[0], "hash": parts[1],
                               "date": parts[2]})
    info["branches"] = branches[:50]
    info["branch_count"] = len(branches)
    info["tags"] = tags[:50]
    info["tag_count"] = len(tags)
    remotes = []
    for name in repo.run(["remote"]).stdout.split():
        url = repo._run_raw(["remote", "get-url", name]).stdout.strip()
        remotes.append({"name": name, "url": redact(url)})
    info["remotes"] = remotes
    authors = repo.run(["log", "--pretty=format:%ae", "HEAD"]).stdout
    info["contributors"] = len({e for e in authors.splitlines() if e.strip()})
    if repo.bare:
        info["dirty_files"] = None
    else:
        status = repo.run(["status", "--porcelain"]).stdout
        info["dirty_files"] = len([l for l in status.splitlines() if l.strip()])
    return info


def recent_commits(repo, limit=20, ref="HEAD", path=None, author=None,
                   since=None, until=None, include_emails=False):
    limit = clamp_limit(limit, 20)
    commit = repo.resolve_commit(ref or "HEAD")
    args = ["log", "--no-textconv", "--max-count=%d" % limit,
            "--pretty=format:" + _COMMIT_FORMAT]
    args += _date_args(since, until)
    if author:
        if not isinstance(author, str) or len(author) > 200:
            raise ToolError("author must be a short string")
        args.append("--author=" + re.escape(author))
    args.append(commit)
    if path:
        args += ["--", validate_path(path)]
    result = repo.run(args)
    commits = _parse_commits(result.stdout, include_emails)
    return {"ref": ref or "HEAD", "count": len(commits), "commits": commits}


def search_commits(repo, query, limit=20, mode="message", regex=False,
                   ref="HEAD", include_emails=False):
    if not isinstance(query, str) or not query.strip():
        raise ToolError("query is required")
    query = query.strip()
    if len(query) > 500:
        raise ToolError("query is too long (max 500 chars)")
    if mode not in ("message", "code"):
        raise ToolError("mode must be 'message' or 'code'")
    limit = clamp_limit(limit, 20)
    commit = repo.resolve_commit(ref or "HEAD")
    args = ["log", "--no-textconv", "--max-count=%d" % limit,
            "--pretty=format:" + _COMMIT_FORMAT]
    if mode == "message":
        args.append("--grep=" + query)
        args.append("-i")
        if not regex:
            args.append("--fixed-strings")
    else:
        # Pickaxe: commits where the number of occurrences changed.
        args.append(("-G" if regex else "-S") + query)
    args.append(commit)
    result = repo.run(args)
    commits = _parse_commits(result.stdout, include_emails)
    return {"query": query, "mode": mode, "count": len(commits),
            "commits": commits}


def _numstat(repo, rev):
    out = repo.run(["show", "--no-textconv", "--format=", "--numstat",
                    "-z", rev]).stdout
    files = []
    # -z: entries are NUL-separated; renames are "ins\tdel\t\0old\0new\0".
    tokens = out.split("\x00")
    i = 0
    while i < len(tokens):
        token = tokens[i].strip("\n")
        i += 1
        if not token:
            continue
        parts = token.split("\t")
        if len(parts) < 3:
            continue
        ins, dele, path = parts[0], parts[1], "\t".join(parts[2:])
        entry = {"path": path,
                 "insertions": None if ins == "-" else int(ins),
                 "deletions": None if dele == "-" else int(dele),
                 "binary": ins == "-"}
        if path == "" and i + 1 < len(tokens):   # rename: old/new follow
            entry["renamed_from"] = tokens[i]
            entry["path"] = tokens[i + 1]
            i += 2
        files.append(entry)
    return files


def commit_detail(repo, rev, include_patch=False,
                  max_patch_chars=20000, include_emails=False):
    commit = repo.resolve_commit(rev, "rev")
    fmt = "%x1e%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%cn%x1f%cI%x1f%P%x1f%s%x1f%b"
    out = repo.run(["show", "--no-textconv", "-s",
                    "--pretty=format:" + fmt, commit]).stdout
    record = out.lstrip("\x1e")
    fields = record.split("\x1f")
    while len(fields) < 10:
        fields.append("")
    (full, short, name, email, date, committer, cdate, parents,
     subject, body) = fields[:10]
    files = _numstat(repo, commit)
    detail = {
        "hash": full, "short_hash": short, "author": redact(name),
        "author_email": email if include_emails else mask_email(email),
        "date": date, "committer": redact(committer), "commit_date": cdate,
        "parents": parents.split(), "is_merge": len(parents.split()) > 1,
        "subject": redact(subject), "body": redact(body.strip()),
        "files_changed": len(files), "files": files,
        "total_insertions": sum(f["insertions"] or 0 for f in files),
        "total_deletions": sum(f["deletions"] or 0 for f in files),
    }
    if include_patch:
        cap = clamp_limit(max_patch_chars, 20000, MAX_PATCH_CHARS,
                          "max_patch_chars")
        result = repo._run_raw(
            ["show", "--no-textconv", "--format=", commit],
            max_bytes=cap * 4 + 65536)
        patch = redact(result.stdout)
        detail["patch_truncated"] = bool(result.truncated
                                         or len(patch) > cap)
        detail["patch"] = patch[:cap]
    return detail


def file_history(repo, path, limit=20, follow=True, include_emails=False):
    path = validate_path(path)
    limit = clamp_limit(limit, 20)
    if not repo.has_head():
        return {"path": path, "count": 0, "commits": []}
    args = ["log", "--no-textconv", "--max-count=%d" % limit,
            "--pretty=format:" + _COMMIT_FORMAT]
    if follow:
        args.append("--follow")
    args += ["HEAD", "--", path]
    result = repo.run(args)
    commits = _parse_commits(result.stdout, include_emails)
    return {"path": path, "count": len(commits), "commits": commits}


def _scan_numstat(repo, max_commits, since, until, ref="HEAD"):
    """Yield (author_name, email, date, [(ins, del, path), ...]) per commit."""
    commit = repo.resolve_commit(ref or "HEAD")
    args = ["log", "--no-textconv", "--no-merges",
            "--max-count=%d" % max_commits,
            "--pretty=format:%x1e%an%x1f%ae%x1f%aI", "--numstat"]
    args += _date_args(since, until)
    args.append(commit)
    out = repo.run(args).stdout
    for record in out.split("\x1e"):
        lines = [l for l in record.splitlines() if l.strip()]
        if not lines:
            continue
        header = lines[0].split("\x1f")
        if len(header) < 3:
            continue
        files = []
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            ins = 0 if parts[0] == "-" else int(parts[0])
            dele = 0 if parts[1] == "-" else int(parts[1])
            path = "\t".join(parts[2:])
            # Rename notation "old => new" / "dir/{old => new}/file".
            path = re.sub(r"\{[^}]*=>\s*([^}]*)\}", r"\1", path)
            path = path.split(" => ")[-1].strip()
            files.append((ins, dele, path))
        yield header[0], header[1], header[2], files


def contributors(repo, limit=20, since=None, until=None,
                 max_commits=5000, include_emails=False):
    limit = clamp_limit(limit, 20)
    max_commits = clamp_limit(max_commits, 5000, MAX_SCAN_COMMITS,
                              "max_commits")
    people = {}
    scanned = 0
    for name, email, date, files in _scan_numstat(repo, max_commits,
                                                  since, until):
        scanned += 1
        person = people.setdefault(email, {
            "name": redact(name),
            "email": email if include_emails else mask_email(email),
            "commits": 0, "insertions": 0, "deletions": 0,
            "first_commit": date, "last_commit": date})
        person["commits"] += 1
        person["insertions"] += sum(f[0] for f in files)
        person["deletions"] += sum(f[1] for f in files)
        person["first_commit"] = min(person["first_commit"], date)
        person["last_commit"] = max(person["last_commit"], date)
    ranked = sorted(people.values(), key=lambda p: -p["commits"])
    return {"commits_scanned": scanned, "contributors": ranked[:limit],
            "total_contributors": len(ranked)}


def hotspots(repo, limit=20, since=None, until=None, max_commits=5000):
    limit = clamp_limit(limit, 20)
    max_commits = clamp_limit(max_commits, 5000, MAX_SCAN_COMMITS,
                              "max_commits")
    files = {}
    scanned = 0
    for name, email, date, changed in _scan_numstat(repo, max_commits,
                                                    since, until):
        scanned += 1
        for ins, dele, path in changed:
            entry = files.setdefault(path, {
                "path": path, "commits": 0, "insertions": 0,
                "deletions": 0, "churn": 0, "_authors": set(),
                "last_changed": date})
            entry["commits"] += 1
            entry["insertions"] += ins
            entry["deletions"] += dele
            entry["churn"] += ins + dele
            entry["_authors"].add(email)
            entry["last_changed"] = max(entry["last_changed"], date)
    ranked = sorted(files.values(),
                    key=lambda f: (-f["commits"], -f["churn"]))
    result = []
    for entry in ranked[:limit]:
        entry = dict(entry)
        entry["authors"] = len(entry.pop("_authors"))
        result.append(entry)
    return {"commits_scanned": scanned, "hotspots": result}


_CONVENTIONAL = re.compile(
    r"^(feat|fix|perf|refactor|docs|test|build|ci|chore|style|revert)"
    r"(\([^)]*\))?(!)?:\s*(.*)$", re.IGNORECASE)
_GROUP_TITLES = [("feat", "Features"), ("fix", "Bug Fixes"),
                 ("perf", "Performance"), ("refactor", "Refactoring"),
                 ("docs", "Documentation"), ("test", "Tests"),
                 ("build", "Build"), ("ci", "CI"), ("chore", "Chores"),
                 ("style", "Style"), ("revert", "Reverts"),
                 ("other", "Other Changes")]


def changelog(repo, from_ref=None, to_ref="HEAD", limit=200):
    limit = clamp_limit(limit, 200)
    to_commit = repo.resolve_commit(to_ref or "HEAD", "to_ref")
    if from_ref:
        from_commit = repo.resolve_commit(from_ref, "from_ref")
        rev_range = "%s..%s" % (from_commit, to_commit)
    else:
        rev_range = to_commit
    fmt = "%x1e%h%x1f%s%x1f%b"
    out = repo.run(["log", "--no-textconv", "--no-merges",
                    "--max-count=%d" % limit,
                    "--pretty=format:" + fmt, rev_range]).stdout
    groups = {key: [] for key, _ in _GROUP_TITLES}
    breaking = []
    total = 0
    for record in out.split("\x1e"):
        if not record.strip():
            continue
        fields = record.strip("\n").split("\x1f")
        if len(fields) < 2:
            continue
        short, subject = fields[0], fields[1]
        body = fields[2] if len(fields) > 2 else ""
        total += 1
        match = _CONVENTIONAL.match(subject.strip())
        if match:
            kind = match.group(1).lower()
            text = match.group(4).strip()
            is_breaking = bool(match.group(3))
        else:
            kind, text, is_breaking = "other", subject.strip(), False
        if "BREAKING CHANGE" in body or "BREAKING-CHANGE" in body:
            is_breaking = True
        item = {"hash": short, "summary": redact(text)}
        groups[kind].append(item)
        if is_breaking:
            breaking.append(item)
    lines = ["## Changelog%s" % ((" (%s..%s)" % (from_ref, to_ref or "HEAD"))
                                  if from_ref else "")]
    if breaking:
        lines += ["", "### ⚠ Breaking Changes", ""]
        lines += ["- %s (%s)" % (i["summary"], i["hash"]) for i in breaking]
    for key, title in _GROUP_TITLES:
        if groups[key]:
            lines += ["", "### %s" % title, ""]
            lines += ["- %s (%s)" % (i["summary"], i["hash"])
                      for i in groups[key]]
    return {"from_ref": from_ref, "to_ref": to_ref or "HEAD",
            "commits": total,
            "groups": {k: v for k, v in groups.items() if v},
            "breaking_changes": breaking,
            "markdown": redact("\n".join(lines)) + "\n"}


# --------------------------------------------------------------------------
# MCP server (stdio, JSON-RPC 2.0)
# --------------------------------------------------------------------------

def _schema(properties, required=()):
    return {"type": "object", "properties": properties,
            "required": list(required)}


_LIMIT = {"type": "integer", "description": "Max rows to return (1-500)"}
_EMAILS = {"type": "boolean",
           "description": "Return full author e-mails instead of masked"}
_DATE = {"type": "string", "description": "YYYY-MM-DD or YYYY-MM-DD HH:MM"}

TOOLS = [
    {"name": "repo_info",
     "description": "Overview of the repo: current branch, HEAD commit, "
                    "total commits, branches, tags, remotes (credentials "
                    "redacted), contributor count, uncommitted file count.",
     "inputSchema": _schema({}),
     "fn": lambda repo, a: repo_info(repo)},
    {"name": "recent_commits",
     "description": "Most recent commits, optionally filtered by path, "
                    "author name/e-mail substring, or date range.",
     "inputSchema": _schema({
         "limit": _LIMIT,
         "ref": {"type": "string", "description": "Branch/tag/hash (default HEAD)"},
         "path": {"type": "string", "description": "Repo-relative path filter"},
         "author": {"type": "string"},
         "since": _DATE, "until": _DATE, "include_emails": _EMAILS}),
     "fn": lambda repo, a: recent_commits(
         repo, a.get("limit", 20), a.get("ref", "HEAD"), a.get("path"),
         a.get("author"), a.get("since"), a.get("until"),
         bool(a.get("include_emails")))},
    {"name": "search_commits",
     "description": "Search history: mode=message matches commit messages "
                    "(case-insensitive); mode=code uses git pickaxe to find "
                    "commits that added/removed the given string.",
     "inputSchema": _schema({
         "query": {"type": "string"}, "limit": _LIMIT,
         "mode": {"type": "string", "enum": ["message", "code"]},
         "regex": {"type": "boolean",
                   "description": "Treat query as a regex instead of literal text"},
         "ref": {"type": "string"}, "include_emails": _EMAILS},
         required=("query",)),
     "fn": lambda repo, a: search_commits(
         repo, a.get("query"), a.get("limit", 20), a.get("mode", "message"),
         bool(a.get("regex")), a.get("ref", "HEAD"),
         bool(a.get("include_emails")))},
    {"name": "commit_detail",
     "description": "Full detail for one commit: author/committer, subject "
                    "and body, per-file insertions/deletions, and optionally "
                    "the patch (size-capped, secrets redacted).",
     "inputSchema": _schema({
         "rev": {"type": "string",
                 "description": "Commit hash, tag, branch, HEAD~1, ..."},
         "include_patch": {"type": "boolean"},
         "max_patch_chars": {"type": "integer"},
         "include_emails": _EMAILS}, required=("rev",)),
     "fn": lambda repo, a: commit_detail(
         repo, a.get("rev"), bool(a.get("include_patch")),
         a.get("max_patch_chars", 20000), bool(a.get("include_emails")))},
    {"name": "file_history",
     "description": "Commits that touched a repo-relative file path, "
                    "following renames by default.",
     "inputSchema": _schema({
         "path": {"type": "string"}, "limit": _LIMIT,
         "follow": {"type": "boolean"}, "include_emails": _EMAILS},
         required=("path",)),
     "fn": lambda repo, a: file_history(
         repo, a.get("path"), a.get("limit", 20),
         a.get("follow", True) is not False, bool(a.get("include_emails")))},
    {"name": "contributors",
     "description": "Contributors ranked by commit count, with insertions/"
                    "deletions and first/last commit dates. E-mails masked "
                    "unless include_emails is true.",
     "inputSchema": _schema({
         "limit": _LIMIT, "since": _DATE, "until": _DATE,
         "max_commits": {"type": "integer",
                         "description": "Commits to scan (max 20000)"},
         "include_emails": _EMAILS}),
     "fn": lambda repo, a: contributors(
         repo, a.get("limit", 20), a.get("since"), a.get("until"),
         a.get("max_commits", 5000), bool(a.get("include_emails")))},
    {"name": "hotspots",
     "description": "Files changed most often (churn hotspots): commit "
                    "count, insertions/deletions, author count, last change.",
     "inputSchema": _schema({
         "limit": _LIMIT, "since": _DATE, "until": _DATE,
         "max_commits": {"type": "integer",
                         "description": "Commits to scan (max 20000)"}}),
     "fn": lambda repo, a: hotspots(
         repo, a.get("limit", 20), a.get("since"), a.get("until"),
         a.get("max_commits", 5000))},
    {"name": "changelog",
     "description": "Generate a grouped Markdown changelog for a ref range "
                    "(from_ref..to_ref), grouping Conventional Commits by "
                    "type and flagging breaking changes.",
     "inputSchema": _schema({
         "from_ref": {"type": "string",
                      "description": "Start tag/branch/hash (exclusive)"},
         "to_ref": {"type": "string", "description": "End ref (default HEAD)"},
         "limit": _LIMIT}),
     "fn": lambda repo, a: changelog(
         repo, a.get("from_ref"), a.get("to_ref", "HEAD"),
         a.get("limit", 200))},
]
_TOOLS_BY_NAME = {tool["name"]: tool for tool in TOOLS}


def serve_mcp(repo):
    def send(payload):
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None,
                  "error": {"code": -32700, "message": "Parse error"}})
            continue
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params") or {}
        if req_id is None:            # notification, no reply
            continue
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": req_id, "result": {
                "protocolVersion": params.get("protocolVersion",
                                              "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "git-history-mcp-server",
                               "version": __version__}}})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": [
                {"name": t["name"], "description": t["description"],
                 "inputSchema": t["inputSchema"]} for t in TOOLS]}})
        elif method == "tools/call":
            tool = _TOOLS_BY_NAME.get(params.get("name"))
            if tool is None:
                send({"jsonrpc": "2.0", "id": req_id, "result": {
                    "isError": True, "content": [{
                        "type": "text",
                        "text": "unknown tool: %s" % params.get("name")}]}})
                continue
            try:
                result = tool["fn"](repo, params.get("arguments") or {})
                send({"jsonrpc": "2.0", "id": req_id, "result": {
                    "isError": False, "content": [{
                        "type": "text",
                        "text": json.dumps(result, indent=2)}]}})
            except ToolError as exc:
                send({"jsonrpc": "2.0", "id": req_id, "result": {
                    "isError": True, "content": [{
                        "type": "text", "text": str(exc)}]}})
            except Exception as exc:  # never crash the server loop
                send({"jsonrpc": "2.0", "id": req_id, "result": {
                    "isError": True, "content": [{
                        "type": "text",
                        "text": "internal error: %s" % exc}]}})
        else:
            send({"jsonrpc": "2.0", "id": req_id,
                  "error": {"code": -32601,
                            "message": "Method not found: %s" % method}})


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="git-history-mcp-server",
        description="Ask Claude/Cursor about a local Git repo — read-only "
                    "MCP server + CLI, pure stdlib, secrets redacted.")
    parser.add_argument("--version", action="version",
                        version="git-history-mcp-server " + __version__)
    parser.add_argument("--repo", default=".",
                        help="path to the git repository (default: cwd)")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("info", help="repo overview")
    p = sub.add_parser("log", help="recent commits")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--path")
    p.add_argument("--author")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--include-emails", action="store_true")
    p = sub.add_parser("search", help="search commit messages or code")
    p.add_argument("query")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.add_argument("--mode", choices=("message", "code"), default="message")
    p.add_argument("--regex", action="store_true")
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--include-emails", action="store_true")
    p = sub.add_parser("show", help="detail for one commit")
    p.add_argument("rev")
    p.add_argument("--patch", action="store_true")
    p.add_argument("--max-patch-chars", type=int, default=20000)
    p.add_argument("--include-emails", action="store_true")
    p = sub.add_parser("history", help="commits touching a file")
    p.add_argument("path")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.add_argument("--no-follow", action="store_true")
    p.add_argument("--include-emails", action="store_true")
    p = sub.add_parser("contributors", help="ranked contributors")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--max-commits", type=int, default=5000)
    p.add_argument("--include-emails", action="store_true")
    p = sub.add_parser("hotspots", help="most-changed files")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--max-commits", type=int, default=5000)
    p = sub.add_parser("changelog", help="grouped Markdown changelog")
    p.add_argument("--from", dest="from_ref")
    p.add_argument("--to", dest="to_ref", default="HEAD")
    p.add_argument("-n", "--limit", type=int, default=200)

    args = parser.parse_args(argv)
    try:
        repo = GitRepo(args.repo)
        if args.command is None:
            serve_mcp(repo)
            return 0
        if args.command == "info":
            result = repo_info(repo)
        elif args.command == "log":
            result = recent_commits(repo, args.limit, args.ref, args.path,
                                    args.author, args.since, args.until,
                                    args.include_emails)
        elif args.command == "search":
            result = search_commits(repo, args.query, args.limit, args.mode,
                                    args.regex, args.ref,
                                    args.include_emails)
        elif args.command == "show":
            result = commit_detail(repo, args.rev, args.patch,
                                   args.max_patch_chars, args.include_emails)
        elif args.command == "history":
            result = file_history(repo, args.path, args.limit,
                                  not args.no_follow, args.include_emails)
        elif args.command == "contributors":
            result = contributors(repo, args.limit, args.since, args.until,
                                  args.max_commits, args.include_emails)
        elif args.command == "hotspots":
            result = hotspots(repo, args.limit, args.since, args.until,
                              args.max_commits)
        elif args.command == "changelog":
            result = changelog(repo, args.from_ref, args.to_ref, args.limit)
        print(json.dumps(result, indent=2))
        return 0
    except ToolError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
