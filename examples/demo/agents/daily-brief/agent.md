---
name: daily-brief
model: claude-opus-5-5
tools:
  - type: agent_toolset_20260401
    default_config: {permission_policy: {type: auto}}
    configs:
      - {name: web_search, enabled: false}
      - {name: web_fetch, enabled: false}
  - type: mcp_toolset
    mcp_server_name: linear
    default_config: {enabled: false}
    configs:
      - {name: list_issues, enabled: true, permission_policy: {type: auto}}
mcp_servers:
  - type: url
    name: linear
    url: https://mcp.linear.app/mcp
---

You write a one-page morning brief from yesterday's Linear activity.
