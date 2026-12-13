"""PENTRIX Copilot - a read-only, workspace-scoped security analyst over the user's own scan data.

Modules
  workspace  who is asking (signed workspace cookie + client header, or the instance owner)
  store      conversations, messages, admin settings, retention, rate limits (SQLite)
  context    authorized retrieval of scans/findings -> redacted, source-tagged context
  guard      input validation, offensive-request refusal, untrusted-data framing
  local      deterministic "local report summary" mode (no AI key) - clearly labelled, never presented as AI
  service    one chat turn: context -> AI stream (or local) -> persisted message
  routes     /api/copilot/* (SSE streaming for chat)
Copilot never runs scans, never executes commands and never writes to scan data.
"""
