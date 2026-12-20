# Git History MCP Server

**Let Claude or Cursor answer questions about your repo's history — read-only, without uploading it anywhere.**

A zero-dependency [Model Context Protocol](https://modelcontextprotocol.io)
server (pure Python stdlib) plus CLI that explores one local Git repository:
recent commits, message/code search, per-file history, contributors, churn
hotspots, and generated changelogs. It only ever runs read-only git plumbing,
so it cannot commit, push, reset, or otherwise touch your repo.

## Buy

**$15** — pay via PayPal: **https://www.paypal.me/FadhlurRahman185/15**

After paying, download/clone this repo and follow the setup below. Questions:
open a GitHub issue on this repo.

## Why

- **Truly read-only** — a fixed allowlist of read-only git commands
  (`log`, `show`, `rev-parse`, `for-each-ref`, …), always run as argument
  lists, never a shell. Pagers, external diff drivers and textconv filters
  are disabled, so repo config can't make it execute code; optional locks
  are off, so it doesn't even write the index.
- **Private by design** — history never leaves your machine. No API keys,
  no network calls, no telemetry. Author e-mails are masked
  (`j***@example.com`) unless you ask for them, credential-shaped strings
  in commit messages and patches are redacted, and remote URLs have any
  embedded password stripped.
- **Answers real questions** — "what changed in `auth.py` lately?", "who
  knows this module best?", "which files churn the most?", "write the
  changelog since v1.2".
- **Works as a CLI too** — same engine, JSON output, scriptable.

## Tools

| Tool | What it does |
|---|---|
| `repo_info` | Branch, HEAD, total commits, branches, tags, remotes, contributor count, uncommitted file count |
| `recent_commits` | Latest commits, filterable by path, author, date range |
| `search_commits` | Search commit messages, or code changes via git pickaxe (`-S`) |
| `commit_detail` | One commit: metadata, body, per-file +/− stats, optional capped patch |
| `file_history` | Commits touching a file, following renames |
| `contributors` | Ranked by commits, with +/− lines and first/last active dates |
| `hotspots` | Most-changed files: commit count, churn, author count, last change |
| `changelog` | Conventional-Commit grouped Markdown changelog for a ref range, breaking changes flagged |

## Setup (MCP)

Requires Python 3.8+ and `git` on PATH. No dependencies to install.

1. Put this folder somewhere permanent and note the path to
   `git_history_mcp_server.py`.
2. Add it to your MCP client config (Claude Desktop / Claude Code / Cursor),
   pointing `--repo` at the repository you want to ask about:

```json
{
  "mcpServers": {
    "git-history": {
      "command": "python3",
      "args": [
        "/absolute/path/to/git_history_mcp_server.py",
        "--repo",
        "/absolute/path/to/your/repo"
      ]
    }
  }
}
```

See `example_config.json`. Restart your client, then ask things like:

- *"What changed in src/auth.py in the last month?"*
- *"Who are the top contributors, and which files churn the most?"*
- *"Find the commit that introduced `MAX_RETRIES`."*
- *"Generate a changelog from v1.2.0 to HEAD."*

One server instance serves one repo; add another entry with a different
`--repo` for a second project.

## CLI usage

```bash
python3 git_history_mcp_server.py --repo /path/to/repo info
python3 git_history_mcp_server.py --repo /path/to/repo log -n 10 --path src/auth.py
python3 git_history_mcp_server.py --repo /path/to/repo search "fix login"
python3 git_history_mcp_server.py --repo /path/to/repo search MAX_RETRIES --mode code
python3 git_history_mcp_server.py --repo /path/to/repo show HEAD --patch
python3 git_history_mcp_server.py --repo /path/to/repo history src/auth.py
python3 git_history_mcp_server.py --repo /path/to/repo contributors
python3 git_history_mcp_server.py --repo /path/to/repo hotspots --since 2026-01-01
python3 git_history_mcp_server.py --repo /path/to/repo changelog --from v1.2.0
```

All CLI output is JSON. `python3 git_history_mcp_server.py --help` shows
every option. Optionally `pip install .` to get a `git-history-mcp-server`
command.

## Safety & limits

- Read-only: only allowlisted read-only git subcommands run, as argument
  lists (no shell), with `core.pager`, `diff.external`, textconv and
  fsmonitor disabled and `GIT_OPTIONAL_LOCKS=0`.
- Revisions, paths and dates are validated before reaching git — option
  injection (`--upload-pack=…`, `-c …`), `..` traversal and absolute paths
  are rejected. Environment variables that could redirect git at another
  repo (`GIT_DIR`, …) are stripped.
- Caps: 500 rows per call, 20,000 commits scanned for
  contributors/hotspots, 100,000 patch chars, 8 MB git output, 30 s per
  git invocation.
- Redaction covers common credential shapes and masks e-mails, but it is a
  safety net, not a guarantee — still treat history output as sensitive.
- Merge commits are excluded from contributors/hotspots/changelog stats
  (their changes are counted on the branch commits themselves).
- Hotspots count paths as named at commit time, so a renamed file's history
  is split across its old and new names (use `file_history`, which follows
  renames, for one file's full story). Regex search uses git's regex syntax.

## License

MIT — see `LICENSE`. Seller: Fadhlur Rahman
(https://github.com/boyreceipt-beep/git-history-mcp-server).
