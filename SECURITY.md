# Security

**Beta: not independently security-reviewed yet. Use at your own risk; MIT, no warranty.** The threat model, with links to the code, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

stuntkey is built so an AI agent can use your API keys without being handed them. It reduces risk. It does not remove it. No independent security review has been done yet.

### What we do instead of a paid audit

A paid external review is not affordable for a project at this stage, so rather
than claim a review that has not happened, the evidence is published and
runnable:

- **A threat model with links to the code** — [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **`leakbench`**, a vendor-neutral benchmark of 64 leak probes (ways an agent leaks a
  credential). Run it against stuntkey with `python -m leakbench --profile
  stuntkey-hook` (the default profile, `none`, is the unprotected baseline), or
  against another tool. Of the 64 leak probes the hook alone stops 62 and leaks 2. On a Windows host (measured 2026-11-15, one run) that was 56 blocked, 6 masked, 2 leaked; on a Linux host (2026-12-04, one run) 59 blocked, 3 masked, 2 leaked. The split between blocked and masked depends on the machine and the release; the two leaks are the same. It leaves **2 leaks**, named
  (`runaway-loop-no-cap`, `unbounded-retry`: a loop of paid calls, which
  the spending caps in `stuntkey-full` stop, leaving 0), rather than
  scoring only what it passes. The probes are simulated tool calls, not a
  real model.
- **`stuntkey selftest`**, which runs stuntkey's built-in attack tests against its own
  rules and prints how many passed (77 of 77 built-in attack tests at this release; the
  number is counted when it runs, and `stuntkey doctor` shows the same one). These are
  not the 64 leak probes above. Note what it does *not* prove:
  the attacks are simulated against a pretend server, so it does not exercise
  the live network layer.
- **A test suite that encodes its own known gaps as passing tests**, so a gap
  cannot quietly close over or widen without a test changing.

- **A one-page scope for an outside reviewer**, [docs/SECURITY_REVIEW_BRIEF.md](docs/SECURITY_REVIEW_BRIEF.md). Volunteers welcome; report privately (below).

An audit is a stranger's opinion you have to take on trust. The above is
something you can run. It is not a substitute for a review, and this section
will say so until one happens.

## What it defends against
- **An AI reading a key out of chat, a prompt or tool output.** The tool adds the key itself. Replies and program output are scrubbed for the key in many disguises (encoded, escaped, split by spaces). If a disguised key is still detected, the whole reply is withheld.
- **A prompt-injected AI sending your key to another server.** The destination comes from the saved service profile, never from the AI. Private and internal addresses are refused, the connection goes to the address we checked, redirects are not followed, proxies are ignored, and odd path tricks are refused.
- **An AI making changes you did not approve.** In a brokered call (the MCP tool, `call`), anything other than a read asks you first, in a pop-up window. With no window available the answer is no: a terminal is not proof of a person, because a program can run stuntkey in a terminal of its own and type the answer. Only if you turned it on yourself with `stuntkey headless on` (for computers with no desktop) is the question asked on the console with a 4-digit code, and on such a computer any program running as you could answer it. The same rule covers `recipe approve`, `allow-agent`, `caps set`, `policy approve`, `resume` and `trust-server`. The pop-up shows the method, address, every query parameter and the whole body (anything too long to show in full is refused). Three refusals stop further requests. The call limit and the three-refusal stop are counted separately by each running stuntkey program (MCP server, web door, `call`), not across all of them.
- **Accidental or casual edits to the activity log.** Each entry carries the hash of the one before it (`stuntkey audit verify`).
- **An AI turning a harmless-looking read into new credentials.** For AWS, only plain look-ups are allowed (`GetCallerIdentity` for STS; `Describe*`/`List*` elsewhere); actions that create keys (`GetSessionToken`, `AssumeRole`, ...) are refused.
- **A request padded to hide what it does.** The approval window lists every query parameter and shows the whole body with its size and hash; a query value over 200 characters or a body over 400 bytes is refused, never shown cut off. The pop-up program is found by its full system path, never through PATH or the current folder.
- **A planted recipe that sends a built-in service's key somewhere else.** A recipe in your own recipes folder cannot redirect a built-in service (or reuse its key name) to a different server.
- **Dangerous ssh options** passed to `remote`.
- **Web pages and rebinding tricks** against the local web door (`serve`): loopback only, secret token, exact Host check, Origin refused, no CORS.

## What it does NOT defend against
- **Malware, or an AI agent that can run programs as you.** Anything running as you can read your keychain (the Windows Credential Manager, the macOS Keychain and the Linux keyring are all open to any program running as your user; the hook refuses `security find-generic-password` and `secret-tool lookup` when the agent types them, but a program the agent writes can call the same system interfaces) or `.env` directly, read the log's signing key from the same keychain and so rewrite the activity log, or drive the screen to click a pop-up. The broker protects against an AI that only uses the tool, not one with full control of your computer. Run risky agents in a separate account or container.
- **`run` and `remote` handed to an AI that can run commands.** They give the key to a program you name; a program can print its own environment, and a terminal-style session is not scrubbed. Give AIs the MCP tool or `call` only.
- **A key left where an AI can simply read the file** (`.env`, shell history, AI-tool settings). `stuntkey scan` finds these; prefer `--store keychain`.
- **The sign-in request for OAuth services** (the token fetch). It checks the address is public, ignores proxy settings and never follows redirects, but unlike ordinary calls it is not pinned to the address it checked.
- **Log flooding.** Refused requests count toward the call limit and are logged with a clipped path, but a patient attacker with a few dozen refused calls can still push older lines out of the default `audit show` view; use `--last`.
- **Harmful actions inside what a key is allowed to do.** GET requests are treated as reads, but some services let a GET change things. Limit each key at the provider (read-only keys, narrow scopes).
- **What the AI company sees.** Replies from the API go to the AI. If you let the AI read your email through this tool, the AI vendor sees that email.
- **The approval window cannot show everything.** It shows the first part of a body, not all of it.
- **Secrets we have not thought of how to disguise.** The scrubber is best effort; Python also cannot reliably erase secrets from memory.
- **A compromised service**, or one that logs or leaks your key itself.
- **The clipboard.** Copy-and-go (`stuntkey get`) empties the clipboard right after taking the key, but other programs and clipboard-history tools can read it while it is there and may keep their own copy. If that worries you, use `--no-clipboard` (hidden typing instead).
- **A tamper-proof log.** The activity log is tamper-evident, not tamper-proof. Edits, deleted lines, a cut-off end and a deleted file are detected (a small second file remembers how many entries there should be), but someone running as you can rewrite both files. Nothing is anchored outside your account yet.

## Known limits
These are known and not fixed. They are listed so you can judge for yourself.
- **The Claude Code hook masks Bash, PowerShell and MCP tool output** (documented behaviour). **Read and Grep (content mode) output is masked best effort only**: the output shape it uses was first seen in third-party reports and is not in the official hooks documentation. We tested it live once, on 2026-11-27 with Claude Code 2.1.332 on Windows: the real Read and Grep results had the shape the hook expects and the model was shown the masked text; the pre-call refusals (Read of a file holding a stored key, a content Grep over its folder) also held. Not tested on macOS or Linux or any other Claude Code version. Claude Code silently ignores an answer in the wrong shape, so the mask may do nothing; the hook then leaves the output alone and records `shape-unverified` in the activity log. Monitor output is not masked. Read and Grep are checked before they run as well (a Read scans the whole file up to 4 million characters and refuses a bigger one in a place where keys are kept; a Grep for the start of a key such as `sk-`, `AKIA` or `ghp_` over a place that holds a key, or that cannot be checked in time, is refused).
- **Read and Grep output is checked before AND after, but the 'after' is a guess at a shape.** A notebook Read is masked in the same undocumented way (every string in its cells); a pdf, image or other binary Read result has no text to mask, passes as it is, and is noted in the activity log as `unmaskable type`. A Grep with no `output_mode` is read as content. Output nested too deeply to check (more than 20 levels) is withheld, and a key used as a field NAME in an MCP result is masked.
- **Telemetry and transcripts keep the original output.** Claude Code's own telemetry, its session transcript and any other hook see the original output of a tool, because the PostToolUse mask runs after the tool has finished and only changes what the model is shown. A key printed by a command can therefore still sit in those records. A cheap extra layer is Claude Code's `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` setting, which removes Anthropic and cloud-provider credentials from the environment of the commands it starts (it does nothing for keys stuntkey holds; check Claude Code's documentation for what it covers in your version).
- **Windows short (8.3) names.** A path given to Read, Write, Edit, Grep, Glob or a path-like argument of an MCP tool is turned into its long spelling before it is checked (`STUNTK~1` is `.stuntkey`). A shell command that names a short twin next to a drive letter, a home folder or a protected name is refused on Windows (git revisions such as `HEAD~1` and the profile folder's own short name are not). A path the system cannot expand (it does not exist) is checked as written.
- **Encoded and runtime-built commands.** A PowerShell `-EncodedCommand` is decoded (base64 of UTF-16) and read by the same rules, nested ones too; one that is not valid base64 text is refused. A command whose name is joined from pieces in the same command (`'stunt'+'key'`, `-f` formats, `$a$b`, `cmd /c` with `%VAR%`) is read after the pieces are joined. Still passing: a command built from something outside the text of the call (a file, the network, a variable set by an earlier call, `iex (gc a.ps1)` where `a.ps1` does not yet exist), and a script written in several calls that only builds its command when it runs. The hook refuses a call that runs a file only when that file can be read at that moment and names a protected thing.
- **Inline Python is matched by words.** `python -c`, a heredoc or stdin that names stuntkey next to keychain, store, broker, scrub, proxy, consent, capture, mint, remote, runner, httpd, mcp or approve is refused, as is `python -m stuntkey.<module>` (only `python -m stuntkey` and `.cli` are allowed). Code that builds those names at run time still passes. A module name joined from pieces that are all in the visible command (`importlib.import_module('stunt'+'key.store')`) is read after the pieces are joined and refused; one built from something the command text does not show (an environment variable, a file, the network, an earlier call) is not, and this cannot be fixed by patterns: no list of words can see a name that does not exist until the program runs. Against that threat the answer is not a better pattern but a boundary: run the AI agent as a separate operating-system user, or in a container, that cannot open your keychain or `~/.stuntkey`. (Checked on 0.9.8: `importlib.import_module(os.environ['M'])` passes the hook.)
- **The output mask is fail-open.** Claude Code runs the PostToolUse hook after the tool has already run. If the hook crashes, or does not finish within its time allowance (our output check gives up at 4 seconds of the hook's 10), Claude Code shows the original output unmasked. Only a key whose fingerprint cannot be read withholds the output.
- **The hook is built for Claude Code.** The `leakbench` numbers were measured in Claude Code's tool-call shape only; they do not apply to other AI apps.
- **Clipboard poisoning.** For a service with a built-in recipe, copy-and-go takes the next copied text that starts like that service's key without asking (a prefix check can be satisfied by an attacker's text that starts the same way); the check that follows sends it only to the vendor's own address. For a site with no recipe (`stuntkey get example.com`) any key-shaped text is possible, so you are shown its first 3 characters and its length and asked to press Enter before it is saved.
- **The Bash output mask is narrow.** The PostToolUse mask matches only whole words, and the parts of a word either side of `=` or `:`, against a stored key's plain, URL-encoded and base64 forms, plus text in known key formats. It does not detect a key with changed case (lower or upper), reversed text, hex, URL-safe base64, a key split by any separator (a newline, a space, a comma, `+`, not only a newline), a key glued inside a longer word in its base64 form, a key encoded twice (for example base64 of its hex), or a key inside a `Basic` auth header. (Checked with a temp key and `stuntkey.scrub.mask_secrets`.)
- **stuntkey protects its own stored keys and the usual file shapes (`.env`, `.pem`/`.key`, `~/.ssh`), not other tools' credential files.** For `.netrc`, `.npmrc`, Docker `config.json`, `.kube/config` and `.aws/credentials` the hook refuses a Read, or a plain `cat`, `head` or `type`, by name, but it does not mask their contents, and a copy or a script (`cp`, `python -c "open(...)"`) that reaches them passes. GitHub CLI's `hosts.yml`, `gh auth token`, `git credential fill` and PowerShell `[Environment]::GetEnvironmentVariable('X')` are not covered at all: Bash, PowerShell and Read can reach them. (Checked with `stuntkey.hook.check` on a temp home.)
- **The Bash rule against editing Claude's settings files is pattern-based.** The hook refuses Bash text that redirects into, `tee`s, `sed -i`s, `cp`s, `mv`s or `rm`s `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json` or `~/.claude.json`, and Bash text that runs `stuntkey forget`, `stop`, `resume`, `rotate`, `caps set`, `policy approve`, `uninstall` or `hook uninstall`. A script that rewrites the file (`python -c "open(...)"`, `node -e`) is not recognised and passes.
- **The pre-call hook reads command text, and works out what a shell would make of it only so far.** Glob forms (`cat ./.e*`, `cat .en[v]`, `cat .e?v`), pieces that vanish before the program runs (`.e""nv`, `.e$@nv`, `.e${x}nv`) and names bash builds from other text in the same command are resolved and refused. A name that exists only when the command runs (`cat $(printf '.en%s' v)`, `cat $(echo LmVudg== | base64 -d)`) cannot be worked out from the text, so since 0.9.8 the hook fails closed (`stuntkey/hooksec.py`): it refuses such a reader, but only when the working folder, or a folder the command `cd`s into or names, holds a real `.env`-style file (`.env`, `.env.local`, `.env.production`, `prod.env`, `.envrc`; not a template such as `.env.example`), or when a `cd` target cannot be worked out either. In a folder with no `.env` file the same command passes, which is what keeps `echo $HOME`, `git status` and `pytest` untouched. The rule also does not look at what a command reads from a file with an ordinary name: a key in `config.txt` or `notes.md` read with `cat` is not a `.env` read and is not refused. After the call its output is masked only if the key is one stuntkey stores, has a known key format, or sits beside a secret-looking name (`API_TOKEN=...`, `"apiKey": ...`); a key with no recognisable format on a line of its own, or in a field called something else (`client: ...`), is shown as it is, with or without a pipe in the command. (Checked on 0.9.8 with `stuntkey.hook.check` on a temp home.)
- **The hook does not mask some stored keys in output.** A key longer than 512 characters is not found by the output mask, which looks at words up to 512 characters. A key that holds a space or other whitespace is not masked either (the mask looks for a stored key inside one whitespace-delimited run). A key that holds one of `; , ( ) [ ] { } < > & |` or a quote is found, in the form it was typed, by sliding a window of the key's length over each run (up to 8 distinct key lengths); its URL-encoded and base64 forms are found as whole words as for any key. (Checked by saving such keys and masking text that holds them.)
- **`proxy` does not ask per AI call.** A chat prompt is far too long to review in a window, so proxy mode sends `POST` to the usual AI endpoints (chat, responses, messages, embeddings) without asking, only for a service whose recipe is marked as an AI-model service (the built-in ones, or one of yours that you approved with that mark), and refuses every other write unless an `stuntkey.policy` file you approved allows it. From 0.9.3, a read (GET) to anything that is not an AI endpoint asks you once per service, like a brokered call, and a refused request counts toward the three-refusals stop (it used to go through without asking). A write that a policy allows asks every time. Its streamed answers get the key-scrubber but not the whole-body disguise check a brokered call adds. Brokered calls are the ones that ask.
- **A short piece of a key echoed back is not caught.** The scrubber removes whole forms of the key, and the fail-closed check also withholds a reply holding 32 or more of the key's characters in a row. A shorter run (a vendor's own `sk-...Zk` style hint, which is meant to be public) is left alone, so a service that echoes only the first few characters of your key passes them through.
- **A GET can read other secrets.** stuntkey hides the key it added, but a read-only call to a vendor's own endpoints (a settings, tokens or environment listing) can return other secrets, and those are not recognised. Use read-only, minimum-permission keys, and do not connect services whose reads expose secrets.
- **The activity log is only tamper-evident.** It is signed with a secret kept in your keychain and nothing outside your account holds a copy, so someone running as you can read that secret and rebuild the log so that it verifies.
- **The OAuth token fetch is not pinned to the address it checked** (see above). It is checked to be public, ignores proxies and never follows redirects, but a DNS answer could change between the check and the connection.
- **`STUNTKEY_ENV_FILE` can point `call_api` at a file.** The MCP server reads it from its own environment, which the AI app's config sets. An agent that can edit that config (the Claude Code hook now refuses writes to `.claude/settings.json`, `.mcp.json` and `~/.claude.json`, but not to other apps' config files) could point it at a `.env` it planted, or a recipe in `~/.stuntkey/recipes`.
- **`serve`.** On Windows the port is now bound exclusively, but the token file's permissions rely on your user profile's folder permissions (Windows ignores the 0600 mode); on macOS and Linux `~/.stuntkey` is made owner-only (0700) when stuntkey creates it. Any program running as you can still read the token.
- **The MCP server handles one request at a time.** A slow call or an approval window nobody answers holds up the AI's other requests until it times out. That is a nuisance, not a leak.
- **Other AI apps get less.** Codex and Gemini get the same checks through a hook adapter (`stuntkey hook install --agent codex`, or `gemini`), written from each vendor's documentation (read 2026-11-30) and not measured on `leakbench`; both let a call run if the hook itself fails or times out. The Cursor and Copilot adapters are experimental: their documentation could not be fully read, and they need `--experimental`. Claude Desktop and VS Code have no hook, so their file tools can read files unseen: there stuntkey is only the broker (MCP). Brokered calls and `proxy` still keep the key out of every agent's environment; a key left in a file an agent can read is not protected.
- **Screenshots and the clipboard are not covered.** A key shown on screen or copied can be read by anything that can capture either.
- **Code can leak a key in ways patterns cannot all catch.** The hook reads the text of code before it is saved or run; code that builds what it does at run time can get past. No pattern list can fully stop that.
- **The `leakbench` score is flattered by its canary.** The benchmark's fake key is registered with stuntkey first, like a key you saved. A key stuntkey has never seen is found by its shape only, and more probes leak: with a key that has no known format, 7 of the 64 leak probes leak instead of 2 (`python -m leakbench --profile stuntkey-hook-unregistered --canary opaque`; see `leakbench/README.md`). The extended set (`--extended`, 22 harder probes) also leaks a key printed with spaces between its characters or cut into short lines, even when the key is registered.
- **The Claude Code hook is a speed bump.** It reads the text of a call. A program that builds its command at run time, a tool it is not attached to, or an AI app other than Claude Code gets past it. A shell command over 100,000 characters is refused unread, and very large text sent to an MCP tool is only checked in part.
- **Pop-ups can be clicked by a program that drives your screen**, and a window helper such as `zenity` is trusted if it sits in a system folder owned by root.

## Check it yourself

- `stuntkey selftest` attacks stuntkey with a made-up key and a pretend server (no network, no real key) and prints PASS or FAIL for each attack. It checks the rules listed above only; it cannot show that nothing else can go wrong.
- The package uses only Python's standard library, no outside code. A test (`tests/test_stdlib_only.py`) fails if that ever changes.

## Report a problem

**Please report privately. Do not open a public issue, pull request or discussion, and do not post a working exploit first.**

- **Preferred:** GitHub private vulnerability reporting at https://github.com/calasdan-sketch/stuntkey/security/advisories/new
- **Or email:** security@calasautomations.com (general contact: office@calasautomations.com)

Tell us the stuntkey version (`stuntkey --version`), your operating system and AI app, and the steps to reproduce. A made-up key is enough; never send a real one.

What happens next:

- We aim to reply within 7 days and to agree on a fix plan with you.
- **90-day disclosure.** We ask you to wait up to 90 days from your report, or until a fix is released if that is sooner, before publishing. If a fix needs longer we will say why and ask; if we stop answering, you may publish after 90 days.
- We credit you in the advisory and the changelog unless you would rather not be named.
- **Security reports are never closed for being stale.** No bot closes them, and they stay open until they are fixed or we agree with you that they are not a vulnerability.

## Supported versions

stuntkey is in beta. Only the latest release on PyPI gets security fixes; please upgrade (`pipx upgrade stuntkey`) before reporting. Older versions get none.

| Version | Security fixes |
|---|---|
| latest 0.x release | yes |
| older 0.x releases | no |
