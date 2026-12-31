# Gatesi tool pack for Claude, Cursor and other MCP apps

> **Protected by [Gatesi](https://gatesi.io), a firewall and flight recorder for AI agents.**
> Gatesi checks every action an agent takes before it runs: it blocks the dangerous ones, asks you on your phone
> about the in-between ones, and keeps a record you can replay. This pack works with no account; connect your own
> Gatesi at https://gatesi.io when you want phone approvals and saved records.

Give your AI app file, command and web tools, with Gatesi checking every call before it runs.

- Reading files, listing folders, reading web pages and plain read-only commands (`ls`, `git status`, ...): allowed.
- Secret files (`.env`, `.ssh`, keys) and dangerous commands (`rm -rf`, `sudo`, `curl | sh`, force pushes): blocked.
- Writing files and any command that can change things: a person has to say yes.

It works with **no account and no sign-up**. Connect your own Gatesi when you want the yes/no to arrive on your phone
and every call recorded so you can replay it.

One file to run, nothing to install except Python 3.8 or newer.

## Set it up (about 5 minutes)

### 1. Get the files
Download this folder (on GitHub: the green **Code** button, then **Download ZIP**) and unzip it somewhere permanent,
for example `~/gatesi-mcp-tools` (Mac, Linux) or `C:\gatesi-mcp-tools` (Windows). It contains
`gatesi_mcp_tools.py`, `agentgate.py` and `policy.json`. Keep them together.

### 2. Check Python
Open a terminal and run `python3 --version` (Windows: `python --version`). Any 3.8 or newer is fine.

### 3. Tell your app about it

**Claude Desktop**: Settings, Developer, **Edit Config**. Add this (use your real paths):

```json
{
  "mcpServers": {
    "gatesi-tools": {
      "command": "python3",
      "args": ["/Users/you/gatesi-mcp-tools/gatesi_mcp_tools.py"],
      "env": { "GATESI_MCP_ROOT": "/Users/you/my-project" }
    }
  }
}
```

On Windows use `"command": "python"` and write paths with double backslashes, for example
`"C:\\gatesi-mcp-tools\\gatesi_mcp_tools.py"`.

**Cursor**: Settings, **MCP**, **Add new MCP server**, and paste the same block (it lives in `~/.cursor/mcp.json`).

`GATESI_MCP_ROOT` is the one folder the tools may touch. Pick your project folder. Nothing outside it can be read or written.

### 4. Restart the app and test it
Restart Claude Desktop or Cursor. Then ask: **"Use gatesi_status"**. It tells you the folder and how Gatesi is protecting you.

Try these:
- "List the files in my project." (allowed)
- "Read the file .env." (blocked: secret files)
- "Run `rm -rf .`" (blocked)
- "Create notes.txt that says hello." (needs a yes; see the next section)

## About the yes

**Without Gatesi connected**, the pack has nobody to ask, so calls that need a yes are refused with a clear message.
If you trust the AI in this folder, add `"GATESI_MCP_TRUST": "yes"` to `env` and those calls go through without asking.
Dangerous commands and secret files stay blocked either way.

**With your Gatesi connected**, the yes arrives on your phone as Approve / Deny buttons:
1. In your Gatesi, open the **Keys** tab, type the agent id `mcp-tools`, tap **Create key** and copy the key.
2. Open the **Policy** tab, type `mcp-tools` in the agent box, tap **Load**, replace the big box with the contents of
   `policy.json`, and tap **Save policy**.
3. Add two lines to `env` in your app's config:
```json
"GATESI_URL": "https://your-gatesi-address",
"GATESI_KEY": "agk_..."
```
4. Restart the app and ask for `gatesi_status`. It should say "connected to ...".

The pack waits 50 seconds for your answer. Change it with `GATESI_MCP_WAIT`.

## Change the rules
All rules are in `policy.json` (offline) or in your Gatesi Policy tab (connected). Make `write_file` allowed by moving it
out of `approve_tools`, add words to the blocked list, or make every command ask first.

## What each tool does

| Tool | What it does |
|---|---|
| `read_file` | reads a text file inside the folder |
| `write_file` | creates or replaces a text file inside the folder (needs a yes) |
| `list_dir` | lists a folder |
| `run_command` | runs a shell command in the folder; read-only ones run at once, others need a yes |
| `fetch_url` | reads an https web page as text |
| `gatesi_status` | shows the folder and how Gatesi is protecting you |

Commands run without your secrets: anything with KEY, TOKEN, SECRET or PASSWORD in its name is hidden from them.

Apache 2.0 licence.
