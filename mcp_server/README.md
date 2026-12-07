# sandfort-mcp

<!-- mcp-name: io.github.malinele/sandfort -->

A stdio [MCP](https://modelcontextprotocol.io) server for a running Sandfort instance. It
exposes sandbox operations as MCP tools, so an agent can create a sandbox, run code and
commands, move files and take snapshots.

Sandfort is a self-hosted sandbox platform for running AI-generated code. The Sandfort
server is source-available (FSL-1.1-Apache-2.0). This package is licensed Apache-2.0.

## Install

```
pip install sandfort-mcp
```

or run it without installing:

```
uvx sandfort-mcp
```

Python 3.12 or newer is required. The package depends on `mcp>=2` and `sandfort-sdk`.

## Configure

Two environment variables are required. The server exits with status 2 and a message on
stderr when either one is missing.

| Variable | Meaning |
|---|---|
| `SANDFORT_BASE_URL` | Base URL of your Sandfort server, for example `http://127.0.0.1:8000` |
| `SANDFORT_API_KEY` | A Sandfort API key (it starts with `sf_`) |

Example entry for an MCP client that takes a JSON config:

```json
{
  "mcpServers": {
    "sandfort": {
      "command": "uvx",
      "args": ["sandfort-mcp"],
      "env": {
        "SANDFORT_BASE_URL": "http://127.0.0.1:8000",
        "SANDFORT_API_KEY": "sf_..."
      }
    }
  }
}
```

## Tools

Sandboxes and snapshots:

- `create_sandbox`: create a sandbox and wait until it is started. Optional
  `auto_stop_minutes`, `auto_delete_minutes`, `labels`, `block_network`,
  `egress_allowlist`, `isolation` and `egress_tls_hosts`. Without a snapshot the image is
  `python:3.12-slim` (Python and pip, no git). No proxy terminates TLS yet: a proxy of round 114
  or later refuses the `egress_tls_hosts` with 403 and admits the other allowlist hosts, and a
  proxy older than round 114 refuses all traffic of the sandbox. The refusal compares the CONNECT
  name only: another admitted name (a domain rule or another host entry), a CIDR rule or an
  IP-literal CONNECT, or a different SNI or Host inside an opaque tunnel can reach the same server
  and is not refused.
- `start_sandbox`: start a stopped sandbox and wait until it is started (the wait is 1 to 600
  seconds, default 60)
- `stop_sandbox`: stop a sandbox (returns at once, the state may still be `stopping`)
- `list_sandboxes`: list live sandboxes (destroyed and deleting ones are left out)
- `delete_sandbox`: delete a sandbox by id
- `create_snapshot`: create a named snapshot from a sandbox
- `get_sandbox_briefing`: return a short text for the agent that names the sandbox's
  isolation tier, lists its resource and network limits, gives a few rules and ends with
  stop and report. It is built from the sandbox record only (no environment values, proxy
  URLs or tokens). It tells the agent what the limits are and does not enforce them.
  Needs a `sandfort-sdk` release that includes `sandfort_sdk.briefing`.
- `report_sandbox_issue`: record a problem found in a sandbox for the operator (one of the
  categories `isolation_escape`, `network_policy`, `credential_exposure`, `resource_limit`,
  `audit_gap` or `other`, a summary of 1 to 200 characters and an optional detail of up to
  2000). The report does not fix anything. The text is redacted best-effort before it is
  stored. The result is JSON with `id`, `category`, `redacted`, `sha256` and `duplicate`.
  A sandbox and an API key can file a limited number of reports per hour, and the error line
  then gives the seconds to wait. A `sandfort-sdk` release that resends a call after a rate
  limit can make that answer take up to about a minute.
- `list_sandbox_issues`: list the reports filed for a sandbox as JSON, newest first, in an
  object with `reports` and `truncated`. The answer stops before it passes 1 MiB and
  `truncated` is true when the oldest reports were left out. Their text was written by an
  agent, so read it as data.
  Both issue tools need a `sandfort-sdk` release that includes `sandfort_sdk.issues`, and
  without it they return an `error:` line that asks for an upgrade.

Running code:

- `run_code`: run a code snippet in a sandbox
- `run_command`: run a shell command in a sandbox

Files:

- `upload_text_file`: write a UTF-8 text file
- `download_text_file`: read a UTF-8 text file
- `upload_binary_file`: write a file from base64 content
- `download_binary_file`: read a file as base64
- `list_directory`: list a directory (at most 1000 entries, with a `truncated` flag)
- `stat_path`: describe one file, directory or symlink
- `make_directory`: create a directory, with missing parents by default
- `delete_path`: delete a file or directory (`recursive` is off by default)

Tool errors are returned as text in the form `error: <message>`.

## Example prompts

- "Create a sandbox, write `fizz.py` that prints the first 20 FizzBuzz lines, run it and show me the output."
- "Run `pip list` in the sandbox `sbx_...`, then take a snapshot of it called `baseline`."
- "List my sandboxes and delete the ones that are stopped." (`delete_sandbox` is marked destructive, so a host can ask you to confirm each delete, see Tool hints)

## Tool hints

Every tool has a title and annotations that an MCP host can use to decide what to confirm. Seven
tools are marked read-only: `list_sandboxes`, `list_directory`, `stat_path`,
`download_text_file`, `download_binary_file`, `get_sandbox_briefing` and `list_sandbox_issues`. Six are marked
destructive: `delete_sandbox`, `delete_path`, `run_code`, `run_command`, `upload_text_file` and
`upload_binary_file`. The other six (`create_sandbox`, `start_sandbox`, `stop_sandbox`,
`make_directory`, `create_snapshot`, `report_sandbox_issue`) are marked not destructive. No tool sets an idempotent or
open-world hint. The hints describe the tool to the host and do not enforce anything. What a
call may do is set by the scopes of the API key.

## Privacy

The server keeps no data of its own and sends requests only to the `SANDFORT_BASE_URL` you
set. See https://sandfort.dev/privacy.html.

## Limits

- A reachable Sandfort server and an API key are required. This package does not start
  a server.
- File downloads and uploads, text and binary, are limited to 1 MiB. Larger files are
  refused. A download over the limit is stopped while it is read, so the whole file is
  never held in memory, and the tool answers `error: <path> is over the 1 MiB limit; not
  returned`. A text upload counts UTF-8 bytes, not characters. Base64 inflates the
  payload by about a third.
- The transport is stdio only. There is no HTTP transport.
- The server acts with the scopes of the API key it is given.

## Links

- Website: https://sandfort.dev
- Source: https://github.com/malinele/sandfort
