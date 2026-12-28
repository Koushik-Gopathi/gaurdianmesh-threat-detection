# GuardianMesh

A security layer for AI agent interactions. Content flowing between an agent and its
MCP servers (GitHub, Gmail, Slack, Database, Filesystem) is scored for prompt injection,
data exfiltration, command and SQL injection, XSS, path traversal, leaked secrets,
phishing and supply-chain attacks.

The same engine (`client/src/threatEngine.ts`) runs in two places: in the browser for the web
app, and in Node for the stdio proxy (`server/proxy/`), which screens live MCP traffic and
writes history and an interaction log to disk under `.guardianmesh/`.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues, via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage roles, each using its default name. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root, neither created yet.
See `docs/agents/domain.md`.
