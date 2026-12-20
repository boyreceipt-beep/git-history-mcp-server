from setuptools import setup

setup(
    name="git-history-mcp-server",
    version="1.0.0",
    description="MCP server + CLI for Claude/Cursor to explore a local Git "
                "repo: commits, file history, contributors, churn hotspots, "
                "changelogs. Read-only, secrets redacted, pure stdlib, "
                "no API keys.",
    author="Fadhlur Rahman",
    url="https://github.com/boyreceipt-beep/git-history-mcp-server",
    py_modules=["git_history_mcp_server"],
    python_requires=">=3.8",
    entry_points={"console_scripts": [
        "git-history-mcp-server=git_history_mcp_server:main"]},
    license="MIT",
)
