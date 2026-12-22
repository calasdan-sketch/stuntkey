# stuntkey threat model

**Beta: not independently security-reviewed yet. Use at your own risk; MIT, no warranty.**

This page says what stuntkey protects, from whom, and where it stops. It is
written to be checked: each claim names the code that does the work. If the
code and this page disagree, the code wins and this page has a bug (please
report it, see [SECURITY.md](../SECURITY.md)).

## What is being protected

1. **Your API keys** (and two-value keys such as AWS id + secret). They live in
   the operating system's keychain ([keychain.py](../stuntkey/keychain.py)), or,
   only if no keychain works and you agree, in an owner-only `.env` file
   ([store.py](../stuntkey/store.py)).
2. **What a key can do.** Writes, deletes and spending through a key you saved.
3. **The record of what happened.** The activity log in `~/.stuntkey/audit.log`
   ([broker.py](../stuntkey/broker.py), `AuditLog`).
4. **Your permission.** The yes/no you give in a pop-up window
   ([approve.py](../stuntkey/approve.py), [dialog.py](../stuntkey/dialog.py)) and
   the per-project grants for agent key capture
   ([consent.py](../stuntkey/consent.py)).

## Who we assume is attacking

| Attacker | What they can do | In scope? |
|---|---|---|
| **A prompt-injected AI agent** | Reads whatever a web page, issue or file told it to. Calls stuntkey's MCP tools, the local web door (`serve`) or shell commands, with any arguments. | Yes. This is the main one. |
| **A malicious or careless MCP server / plugin** | Runs next to stuntkey in the same AI app; sees the chat and can ask the agent to do things. | Partly. It is treated like a prompt-injected agent when it goes through the agent. Running as you, it is the next row. |
| **Same-user malware** (any program running as your user account, including an agent that can run arbitrary code) | Reads your keychain, files and memory, edits configs, drives the screen. | **No.** See "What stuntkey does not stop". |
| **The network** (Wi-Fi, a hostile DNS answer, a proxy) | Sees and changes traffic, answers DNS. | Partly: HTTPS with certificate checks to the recipe's own host; proxies are ignored for brokered calls. A compromised vendor or certificate authority is out of scope. |
| **A web page in your browser** | Sends requests to `localhost`. | Yes, against `serve` only. |
| **A planted recipe** | A JSON file dropped in your recipes folder. | Yes, for built-in services. |

## What stuntkey stops (when the agent only uses stuntkey)

- **The agent never receives the key.** The agent names a service, a method, a
  path and a body; stuntkey adds the key itself
  ([broker.py](../stuntkey/broker.py), `call`). The MCP tools and `serve` have
  no way to return a stored key.
- **The key is scrubbed from replies.** Responses and `run` output are cleaned
  of the key, including encoded, escaped and split forms
  ([scrub.py](../stuntkey/scrub.py), [redact.py](../stuntkey/redact.py)). A reply
  that still looks like it holds a disguised key is withheld. This is best
  effort, not proof.
- **The key goes only to the service's real address.** The destination comes
  from the recipe, never from the agent. Private and internal addresses are
  refused, the connection is pinned to the address that was checked, redirects
  are not followed and proxies are ignored ([broker.py](../stuntkey/broker.py),
  `resolve_public`, `_Pinned`). A user recipe cannot point a built-in service
  (or its key name) at another server ([recipes.py](../stuntkey/recipes.py)).
- **Writes need your click.** Anything other than GET/HEAD asks you in a pop-up
  window; if no window can be opened the answer is no
  ([approve.py](../stuntkey/approve.py)). A terminal is not treated as proof of a
  person: an agent with a shell can run stuntkey inside a pseudo-terminal, read a
  code and type it back. The terminal question (a 4-digit code) exists only where
  the person turned it on with `stuntkey headless on`
  ([headless.py](../stuntkey/headless.py)): confirmed in a window, or, where the
  computer has no desktop at all, by a warning and a typed sentence. The setting is
  an entry in the signed permission list (HMAC, with a counter), and the hook
  refuses an agent running that command. **Limit:** on a computer with no desktop,
  with that setting on, a program running as you can answer every question; the
  setting is the person's informed choice there, not a barrier. `recipe approve`,
  `allow-agent`, `caps set`, `policy approve`, `resume` and `trust-server` follow
  the same rule. Reads ask
  once per service per AI session ([broker.py](../stuntkey/broker.py),
  `Policy`). Three refusals stop further requests in that session. `stuntkey proxy`
  asks the same way for a read to anything that is not an AI endpoint (from 0.9.3;
  before that such a read went through with no question). AI calls themselves
  (chat, responses, messages, embeddings) are not asked about: a prompt is too long
  to review in a window.
- **Padding tricks.** Long query values and bodies are refused instead of shown
  cut off in the approval window.
- **Credential minting through reads.** For AWS only plain look-ups pass; calls
  that create credentials are refused.
- **Casual log edits.** Each log entry carries the hash of the one before it;
  `stuntkey audit verify` notices edits, deletions and a cut-off end.
- **Web pages against `serve`.** Loopback only, a secret token, an exact Host
  check, Origin refused, no CORS ([httpd.py](../stuntkey/httpd.py)).
- **Claude Code reading `.env` files or running key-using stuntkey commands.**
  The optional hook ([hook.py](../stuntkey/hook.py)) refuses those tool calls.
- **A script that plainly prints a key or sends it to someone else's server**, and a
  command that sends a key variable to a server that is not the key's own. The hook reads
  the script first ([scriptguard.py](../stuntkey/scriptguard.py)); which server a name
  belongs to is a table ([keyhosts.py](../stuntkey/keyhosts.py)). It stops plain cases
  and careless ones, not a script written to hide what it does.

`stuntkey selftest` runs these rules against simulated attacks
([selftest.py](../stuntkey/selftest.py)). It checks the rules, not the live
network layer.

## What stuntkey does not stop

- **An agent misusing a key it is allowed to use.** If you approve reads for
  GitHub, the agent can read anything that key can read, and send what it read
  back to its vendor. Some APIs change things on a GET. A read can also return
  *other* secrets (a settings or tokens listing) that stuntkey does not
  recognise. Limit each key at the provider: read-only, one project, an expiry.
- **A same-user process reading the keychain.** The OS keychain (on Windows, the
  Credential Manager) protects keys from other users and other machines, not from
  other programs running as you; any process running as your user can read it.
  Malware, or an agent that can run arbitrary code as you, can read the
  keychain, the `.env` fallback, the consent secret and the `serve` token, can
  rewrite the activity log so it verifies again, and can click the approval
  window by driving the screen. Run risky agents in a separate account,
  container or VM.
- **`run` and `remote` given to an agent with a shell.** They put the key in a
  program's environment; that program can print it. Scrubbing helps only with
  output that passes through stuntkey.
- **Fail-open cases.** These are the places where something lets a call through
  instead of refusing it:
  - The Claude Code hook fails closed by default (if it breaks, the tool call is
    blocked). If you install it with `hook install --fail-open`, a hook error
    lets the call through.
  - The hook reads the text of a call and of the script it starts. A script it cannot
    read or understand, a command built at run time, a tool the
    hook is not attached to, or an AI app other than Claude Code gets past it.
  - The hook's output mask (PostToolUse) is fail-open by Claude Code's design: if it
    crashes or times out, the model sees the original output. A Read or Grep result
    is masked only in a shape Claude Code does not document (best effort); a pdf or
    image result cannot be masked and is noted in the activity log. Reads and
    searches are therefore also checked BEFORE they run.
  - Windows short (8.3) names such as `STUNTK~1` are expanded to the long name for
    path arguments (Read, Write, Edit, Grep, MCP path-like arguments) and refused in
    shell text on Windows; an MCP tool's `path`, `file`, `uri`, `url`, `source` or
    `directory` argument goes through the same file rules as a Read.
  - Agent key capture (`capture_key`): with no window possible (SSH, a server,
    `STUNTKEY_NO_WINDOW=1`) it falls back to the grant made with the terminal
    command `stuntkey allow-agent`, which is weaker and labelled advisory in
    [consent.py](../stuntkey/consent.py).
  - `STUNTKEY_ENV_FILE` and `STUNTKEY_NO_WINDOW` are read from the MCP server's
    environment, which the AI app's config sets. An agent that can edit that
    config can change them.
- **Telemetry and what the AI vendor sees.** stuntkey itself sends nothing except the calls you ask for
  and has no account or server; it only connects to the services you call,
  their key-test addresses, and, for `find`, a public list on GitHub. But the
  *replies* from those services go to your AI app and so to the AI vendor. The
  key is scrubbed; the data is not. Claude Code's own telemetry, its session transcript and any other hook see the original output of a tool, because the PostToolUse mask runs after the tool has finished and only changes what the model is shown. A key printed by a command can therefore still sit in those records. A cheap extra layer is Claude Code's `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` setting, which removes Anthropic and cloud-provider credentials from the environment of the commands it starts (it does nothing for keys stuntkey holds; check Claude Code's documentation for what it covers in your version).
- **The clipboard and screenshots.** `stuntkey get` empties the clipboard after
  taking the key, but clipboard-history tools and other programs may keep a copy.
  Use `--no-clipboard` if that matters. Nothing covers screenshots or screen
  sharing.
- **Other AI apps.** The hook is built for Claude Code. Codex and Gemini get the same
  checks through a hook adapter (`stuntkey hook install --agent codex`, or `gemini`);
  the Cursor and Copilot adapters are experimental. Claude Desktop and VS Code have no
  hook, so a key in a file they can read is not protected: there stuntkey is only the
  broker (MCP). The benchmark numbers were measured in Claude Code's tool-call shape
  only.
- **Code that leaks by running.** The hook reads code text before it is saved or
  run and blocks obvious leaks; patterns cannot fully stop code that hides what it
  does. A child program has the same environment and files as the command that started
  it: only a sandbox that denies those, or a key the agent's shell never holds, closes
  that (SECURITY.md, "Closing the script gap").
- **The `leakbench` score.** Its fake key is registered with stuntkey first, which
  flatters the result; a key stuntkey has never seen is found by shape only. With a
  key of no known format, 5 of the 64 leak probes leak instead of 0, and in the extended
  set a key that only looks like a key still leaks when printed backwards or spaced
  out (see `leakbench/README.md`).
- **Memory.** Python cannot reliably wipe a secret from memory.
- **A compromised vendor**, or one that logs your key itself.
- **The OAuth token fetch** is checked to be public and ignores proxies, but it
  is not pinned to the checked address (a DNS change in between is possible).

The full list of known limits is in [SECURITY.md](../SECURITY.md).

## Changing this page

Any change that adds a protection should add a selftest attack for it. Any
change that weakens one should add a line under "What stuntkey does not stop".
