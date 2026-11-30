# Privacy

Veil is self-hosted software. The Veil project runs no service, collects no telemetry, and
receives no data from your installation. You, as the operator of your Veil server, control
everything described below.

## What leaves your machine

The `veil` CLI and its MCP server (`veil mcp`) connect only to:

- The Veil server you sign in to.
- GitHub, when you run `veil upgrade`: `api.github.com` to find the latest release, then
  `github.com` and its download hosts (`*.githubusercontent.com`) for the files.

`veild`, the server, connects only to the OpenID Connect issuers you register for CI
workloads, to read their signing keys.

The install script uses the same GitHub hosts.

## What the server stores

`veild` keeps one database, at the path its operator configures:

- **Accounts**: the sign-in email, a hash derived from the password, and encrypted keys.
- **Items**: encrypted on the client. The server cannot read their contents.
- **Names you give**: Vault, Device, and workload names are stored as plain text.
- **Audit records**: who received which Item, where it was delivered, the result, and when.
  Audit records contain IDs, not values.

## AI agents

With `veil mcp`, the agent sees reference names from `veil_list` and the redacted output of
`veil_exec`. A value returned by `veil_reveal`, offered only with `--allow-reveal`, enters the
agent's context and therefore reaches whoever runs the agent's model.
