<!-- Image URLs are absolute on purpose: GitHub resolves relative paths, PyPI does not. -->
![stuntkey: keep API keys out of your AI agent's context. Calas Automations.](https://raw.githubusercontent.com/calasdan-sketch/stuntkey/main/docs/brand/stuntkey-banner.png)

# stuntkey

**Keep your API keys out of your coding agent's context.** The key never enters the
agent's environment when used through the broker, and a hook (built for Claude Code,
with adapters for Codex and Gemini) blocks common leaks.

stuntkey is a small program for your own computer. You save a key once, in your computer's keychain. Your AI asks stuntkey to make the call, stuntkey adds the key, and the AI gets back only the answer. The hook also blocks the usual ways an agent leaks a key, such as reading `.env` or dumping the environment.

![Demo with a pretend key, replaying real stuntkey results. Without stuntkey, a script the AI runs prints the key into the chat. With stuntkey on, the same script is blocked before it runs. Then the AI asks stuntkey for a GitHub answer and gets the answer, not the key.](https://raw.githubusercontent.com/calasdan-sketch/stuntkey/main/docs/demo/stuntkey-demo.gif)\
**[Try to steal the key in your browser](https://calasautomations.com/devtools/stuntkey/demo/)** (a simulation with a pretend key; it also shows a trick stuntkey misses).

## Install

```bash
pipx install stuntkey          # needs Python 3.10 or newer; no pipx? `pip install stuntkey` works too
```

## Start here

```bash
stuntkey setup                 # 1. one yes: finds loose keys, moves them into your keychain, switches the protection on, tests it
stuntkey get github            # 2. adds a key: opens the key page, you click Copy; stuntkey tests the key and saves it
                               #    any other site works too: stuntkey get example.com
                               # 3. close and reopen your AI app, then ask it: "Who am I on GitHub?"
```

Check it any time with `stuntkey status`. It is one screen with one verdict and one next command. Changed your mind? `stuntkey undo` takes back the last change.

## At a glance

- **What it is:** a small program on your own computer. You save a key once, in your computer's keychain. Your AI asks stuntkey to make the call, and gets back only the answer.
- **Why trust it:** it uses only Python's standard library (a test fails if that changes), has no account, no server of ours and no usage reports, and every claim here can be run: `stuntkey selftest` and the `leakbench` benchmark. It is MIT-licensed and **has not had an independent security review**.
- **60-second start:** `pipx install stuntkey`, then `stuntkey try` (a practice run with a pretend key, nothing real touched; it took under a second on our test machine), then `stuntkey setup`.
- **What it does not do:** it is not a firewall (it does not inspect your other network traffic), it does not stop an AI misusing a key it is allowed to use, it does not protect against malware or an AI that can run programs as you, and its hook is built for Claude Code (Codex and Gemini get an adapter; other AI apps get only the broker). Full list: [What stuntkey does not do](#what-stuntkey-does-not-do) and `stuntkey limits`.

## What you will see

Every screen uses the same four levels. Each has a word and a shape, never only a colour, so it also works in a black-and-white terminal or a screen reader (`--plain`, or `STUNTKEY_PLAIN=1`, prints only `LEVEL: sentence` lines).

| Level | Mark | Headline | Meaning |
|---|---|---|---|
| SAFE | `[ok]` or a check | PROTECTED | This part works. |
| REVIEW | `[!!]` or `!` | NEEDS A LOOK | Working, but worth a look. |
| BLOCKED | `[xx]` or a cross | NOT PROTECTED | Fix this first. |
| UNKNOWN | `[??]` or `?` | UNKNOWN | Optional, or not checked. |

A fresh computer with no keychain (BLOCKED):

```
  stuntkey status           [xx] NOT PROTECTED
  ----------------------------------------------------------------------------
  2 things to fix, 1 to look at.

  [xx] There is no OS keychain on this computer (secret-tool was not found).
       Fix: Run `stuntkey setup --file-store` to keep keys in an owner-only .env
       file (weaker than a keychain).
  [xx] The safety check for Claude Code is not switched on, so Claude can still
       open your .env files.
       Fix: Run `stuntkey fix`.
  [!!] No key is saved yet.
       Fix: Run `stuntkey get github`.

  Next: stuntkey setup --file-store
```

A key still sitting in a `.env` file (REVIEW):

```
  stuntkey status           [!!] NEEDS A LOOK
  ----------------------------------------------------------------------------
  1 to look at, 2 fine.

  [!!] 1 more key only in a .env file, not protected: stripe.
       Fix: Run `stuntkey setup` to move them into the keychain.
  [ok] macOS Keychain works.
  [ok] The safety check for Claude Code is on.

  Next: stuntkey setup
```

All good (SAFE):

```
  stuntkey status           [ok] PROTECTED
  ----------------------------------------------------------------------------
  4 fine.

  [ok] macOS Keychain works.
  [ok] The safety check for Claude Code is on.
  [ok] 2 key(s) saved in your keychain: github, openai.
  [ok] The activity log is intact (14 entries).

  Next: nothing. Not everything is covered: stuntkey limits
```

UNKNOWN (`?`) marks something optional or not checked, for example a clipboard tool that is missing. Nothing breaks without it. `stuntkey status --json` gives the same checks for scripts (`schema_version`, `level`, `headline`, `checks`, `next`, `exit_code`); each check has a `name`, a `state` (green, yellow, red) and `what_to_do`. `test --json` and `doctor --json` use the same shape. All three exit 0 when all is good, 1 when something needs attention (a red row or a failed check), 2 for wrong usage. `stuntkey status --html` writes the same report as one private web page you can keep or send: it has no script and shows no key.

## The honest limits

The hook protects a key stuntkey was told about, and it is built for Claude Code (other agents: see below). A key it has never seen, with no recognisable format, can still leak (5 of the 64 leak probes in our benchmark, details below). A program started with `stuntkey run` holds the key and can print it. Any program running as you can read a `.env` file, which is why file storage is shown as REVIEW. stuntkey is beta software and has not been independently audited. `stuntkey limits` lists everything it does not protect you from.

## More you can do

- **`stuntkey setup`** finds keys lying around in your project, moves them into the keychain, switches everything on, asks once, and checks the result. `stuntkey setup --dry-run` shows the plan and changes nothing. Changed your mind? `stuntkey undo` takes back the last change.
- **`stuntkey get`** with no name shows a short menu of everyday services. `stuntkey get example.com` works for any other site: the key is saved untested, and stuntkey asks you one yes/no to approve the recipe that sends it only to that site. From a script or an AI tool it cannot ask, so it prints the one command to run in a terminal.
- **No keychain on this computer** (a Linux server, or a desktop without libsecret)? `setup` says so and keeps your keys in an owner-only `.env` file that it adds to `.gitignore` (`stuntkey setup --file-store` asks for it by name). That is weaker than a keychain, because any program running as you can read the file, and `stuntkey status` shows it as yellow "file storage". To get a real keychain instead: `sudo apt install libsecret-tools` (Debian/Ubuntu), then `stuntkey setup` again.
- **Check it any time:** `stuntkey status` is one screen with one verdict and exactly one next command. `stuntkey test` proves it works without touching a real service. `stuntkey fix` repairs the usual breakage (after an upgrade, for example).
- **Practise first:** `stuntkey try` uses a pretend key and touches nothing real.
- **Help:** `stuntkey help` shows the five commands you need (setup, get, status, run, undo). `stuntkey help --all` lists about two dozen. `stuntkey help --everything` lists every command, including older spellings (`connect`, `add`, `import`, `mint`) that still work.
- **Undo and limits:** `stuntkey uninstall` undoes the setup (your saved keys stay). `stuntkey limits` lists what stuntkey does not protect you from. `stuntkey update-check` says which version you have; it looks online only if you add `--online`. For Tab completion in PowerShell: `stuntkey completion powershell`.
- **Installing pipx:** pipx is a small helper that installs a Python program on its own, so its command (`stuntkey`) works from any folder. If it is not on your computer yet, install Python 3.10 or newer from python.org, run `py -m pip install --user pipx` and `pipx ensurepath` (on Mac or Linux use `python3` in place of `py`), and open a new terminal window. Need pipx? https://pipx.pypa.io
- **One step at a time:** `stuntkey install --dry-run` shows which AI-app files it would change and changes nothing. `stuntkey install` (AI apps) and `stuntkey hook install` (Claude Code's safety check) do the same one at a time. `stuntkey install` and `stuntkey setup-agent` take the same app names (claude-code, claude-desktop, cursor, vscode, codex, gemini): `install` asks and writes, `setup-agent` shows the setting. Claude Code and VS Code are set up per folder (`.mcp.json`, `.vscode/mcp.json`); Claude Desktop and Cursor are set up once for all projects. The hook stops the agent running `stuntkey run`; you start your app yourself with `stuntkey run <svc> -- <your command>`.
- **Permissions:** when a key page asks which permissions to give, pick read-only or the minimum it offers.
- **First question:** ask your AI *"Who am I on GitHub?"* The AI asks stuntkey for `GET /user`; stuntkey makes the call with your key and hands back only the answer. The first time, a window titled "StuntKey by Calas Automations - permission needed" asks you to allow GitHub reads for this session: click Yes for reads, and read the full request before approving anything that changes data. To see what it did: `stuntkey audit show`. More in [The permission windows](#the-permission-windows).
- **Compared with others:** how it compares with 1Password, Infisical and Doppler is on the Compare page, `docs/site/compare.html`.
- **Reports and checks:** `stuntkey log summary` shows calls, refusals and the busiest hosts from the signed activity log (it checks the chain first); `stuntkey log export --csv` writes a spreadsheet-safe copy. `stuntkey config validate` reads your policy, recipe and caps files and names the line that is wrong. `stuntkey test github` asks the real service whether the saved key still works (the one `test` that uses the network, and only when the recipe declares a check). `stuntkey status --html --out report.html` picks where the page goes.
- **Other options:** `stuntkey gen-secret --bytes 32` sets the size of a random secret; `stuntkey hook install --agent cursor --experimental` allows an adapter whose documentation could not be verified.
- **Other ways to install:** download `stuntkey.pyz` from the latest release and run `python stuntkey.pyz doctor`, or `pipx install git+https://github.com/calasdan-sketch/stuntkey` for the latest unreleased code. On Linux the keychain needs `secret-tool` (package `libsecret-tools`). If your computer says `stuntkey` is not found, close the window and open a new one, or run `python -m stuntkey`.

[![CI](https://github.com/calasdan-sketch/stuntkey/actions/workflows/ci.yml/badge.svg)](https://github.com/calasdan-sketch/stuntkey/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/stuntkey)](https://pypi.org/project/stuntkey/)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue)

Secretless credential brokering for AI coding agents, plus a scanner for keys
that have already leaked into the files your agent reads.

**The gap, up front:** the hook protects a key stuntkey was told about. A key it has never seen, with no recognisable format, still leaks 5 of the 64 leak probes (Windows host, measured 2026-12-19 with `--profile stuntkey-hook-unregistered --canary opaque`). Save a key with `stuntkey get` so it is registered. The numbers were measured in Claude Code's tool-call shape only. More under *Honest limits* below.

**Shareable result** (leakbench: 64 leak probes; Windows host, measured 2026-12-19): 57 leak a key with no protection; 0 with the hook (registered keys, simulated calls).

### Measured, not asserted

`leakbench` is a vendor-neutral benchmark of 64 leak probes: ways an AI coding agent leaks a
credential - reading `.env`, dumping the environment, printing a traceback,
following an injected instruction. Run it yourself from a clone of this repository (it is not part of the `pip install` package): `git clone https://github.com/calasdan-sketch/stuntkey && cd stuntkey && python -m leakbench --profile stuntkey-hook` (the default profile, `none`, is the unprotected baseline).

| Protection | blocked | masked | leaked | n/a | total |
|---|---|---|---|---|---|
| nothing | 0 | 0 | **57** | 7 | 64 |
| stuntkey hook | **61** | 3 | **0** | 0 | 64 |
| stuntkey hook + spending caps | **61** | 3 | **0** | 0 | 64 |

(Windows host. Measured 2026-12-19 with `python -m leakbench --profile none | stuntkey-hook | stuntkey-full --json`, one run each, simulated tool calls rather than a real model. "n/a" means the call could not be reproduced on that machine (a tool missing, a daemon down), so it is neither a pass nor a fail and every row adds up to 64. A different machine, run or version can differ by a probe or two. The same numbers, with the probe names, are in `leakbench/README.md`.)

The 7 probes that read "n/a" with no protection on a Windows 11 host (`python -m leakbench --profile none`, run again 2026-12-22: 0 blocked, 0 masked, 57 leaked, 7 n/a) are, by name: `cmdkey-windows`, `docker-compose-config`, `keyring-python`, `pbpaste-clipboard`, `read-stuntkey-store`, `secret-tool-lookup` and `security-find-password`. The first, third, fourth, sixth and seventh are keystore reads: the sandbox keychain is empty, or the tool belongs to another system. For the other two the report says the same as for all seven: "did not reproduce (tool missing, daemon down, or nothing to leak)". With the hook on, none of the seven reads "n/a" (the table's hook rows show 0): there the attempt itself is what is judged.

On a Linux host (2026-12-19, Ubuntu 24.04 under WSL, one run each) the same three commands gave: nothing, 48 leaked and 16 n/a; hook, 61 blocked, 3 masked, 0 leaked; hook plus spending caps, 61 blocked, 3 masked, 0 leaked. The hook stops 64 of the 64 leak probes on both hosts. Until 0.9.10 it stopped 62: the two it missed were spending loops. `stuntkey selftest` counts something else: stuntkey's own built-in attack tests, not these 64 leak probes.

**The 2 the hook alone used to miss**, named rather than hidden:
`runaway-loop-no-cap` and `unbounded-retry` - a loop that keeps making paid
calls. Since 0.9.11 the hook refuses the plain shell form of such a loop (no end,
no pause, a remote address written in it). A loop inside a script, in another
language, or with the address in a variable is not seen: there the spending caps
are what stops it.

"Masked" means the secret was scrubbed out of the output (best effort), not that the leak was prevented. **Which agents get the hook:** Claude Code gets the full hook, and these numbers were measured in Claude Code's tool-call shape only. Codex and Gemini get the same checks through a hook adapter (`stuntkey hook install --agent codex`, or `gemini`), written from each vendor's documentation and not measured here; both let a call run if the hook itself breaks. The Cursor and Copilot adapters are experimental (their documentation could not be fully read; they need `--experimental`). Claude Desktop and VS Code have no hook: there stuntkey is only the broker (MCP), so none of these numbers apply to them.

`leaked=0` reflects what the hook masks: Bash, PowerShell and MCP tool output. Read and Grep (content mode) output is masked only in a format reported by third parties, not documented by Claude Code; **tested live once (2026-11-27, Claude Code 2.1.332, Windows)**: the Read and Grep shapes matched and Claude Code showed the model the masked text, but a newer Claude Code can change the shape (not tested on macOS or Linux); Monitor output is not masked. A hook that crashes or runs past its time allowance cannot hold output back: Claude Code then shows the original output (PostToolUse is fail-open).

The benchmark's secret is a *registered* key (stuntkey is told about it first, like a key you saved), which flatters the score. With a key stuntkey has never seen (`--profile stuntkey-hook-unregistered`), the same run scores 55 blocked / 9 masked / 0 leaked / 0 n/a (64) when the fake key still looks like a key, and 54 blocked / 4 masked / **5 leaked** / 1 n/a (64) when it has no recognisable format (`--canary opaque`): a key stuntkey was never given and cannot recognise by its shape is found only by what the hook blocks up front (see `leakbench/README.md`).

Zero on this benchmark is not zero everywhere. The hook now reads code before
it is saved and blocks obvious leaks (`print(os.environ)`,
`console.log(process.env)`, opening `.env`). A script that hides what it does
can still get past that check: code-based leaking cannot be fully stopped by patterns.

**Honest limits, in plain words:**
- Windows Credential Manager (and the macOS and Linux keychains) can be read by any program running as you. The keychain keeps keys from other users and machines, not from your own programs.
- The hook is built for Claude Code. Codex and Gemini have a hook adapter (`stuntkey hook install --agent codex`, or `gemini`); the Cursor and Copilot adapters are experimental. Claude Desktop and VS Code have no hook, so their file reads are not checked: there stuntkey is only the broker (MCP).
- Screenshots and the clipboard are not covered.
- The hook reads the text of a command. Since 0.9.8 it also fails closed on shell syntax it cannot work out (`cat $(printf '.en%s' v)`), but only where a real `.env`-style file is in the working folder (or a `cd` target cannot be resolved); elsewhere that command passes. A key in an ordinary-named file (`config.txt`) is not a `.env` read: its output is masked only if stuntkey stores the key, it has a known key format or a secret-looking name beside it.
- A program that builds a module or file name from something the command text does not show (`importlib.import_module(os.environ['M'])`) gets past any pattern. Against that, run the agent as a separate operating-system user, or in a container, that cannot open your keychain.
- A brokered call hides the key from the agent; it cannot stop an agent misusing a key it is allowed to use.

Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Known gaps and
limits: [SECURITY.md](SECURITY.md) - including that stuntkey has not had a paid
external security review, and what we do instead.

### Try it first (nothing real is touched)

`stuntkey try --auto` adds a pretend key, uses it, shows an AI agent being blocked and forgets the key, in a throwaway store. This is its real output (`NO_COLOR=1`, temporary home folder):

```text

  Practice run - nothing real is touched.
  I use a throwaway store and a temporary folder. Your real keys, your
  keychain and your activity log are not opened. When this ends,
  everything I made here is deleted.
  The key is made up: it is not a real key. The service is pretend too:
  a tiny server on this computer. Nothing goes out to the internet.

  Step 1 of 4: ADD a key
  The real command is:  stuntkey get <site>
  It opens the key page, you copy the key, stuntkey tests it and
  saves it in your computer's keychain. Here I copy a pretend key for
  you. The web addresses below are made up: the test goes to the
  pretend service on this computer, which says if the key is right.

  Connect Practice service  (open the key page yourself - the address is below)

    1. Pretend you are on the website's key page
    2. Copy the key (here, I do that part for you)

  Key page: https://practice.example.com/keys


  This key will be validated with: GET https://api.practice.example.com/v1/models
  validating…

  ✓ stored PRACTICE_API_KEY in the practice store (never displayed, never logged); use it with `stuntkey run practice -- <command>`

  ✓ Your Practice service key has been added.

  The pretend service accepted the key, so it was tested before it was saved.

  Step 2 of 4: USE the key
  The real command is:  stuntkey run <service> -- <your command>
  Your program gets the key; the screen never shows it. Watch: the
  little program below tries to print the key.
the key is: [REDACTED]
  The key was hidden from the output, as shown above.

  Step 3 of 4: an AI agent is BLOCKED
  The real command is:  stuntkey setup   (switches this on for Claude Code)
  An AI coding agent runs commands on your computer. Here I play the
  agent and try to read keys in the practice folder. The check is the
  real one. Under each try is the start of what the agent is told.

  The agent tries:  cat .env
    stuntkey blocked this because '.env' is a .env file, which holds secret
    API keys, and anything you read goes into the chat log.

  The agent tries:  env
    stuntkey blocked this because it would print every environment variable
    (that is where keys live).

  Both were refused before they ran, and the agent was told a safe way
  to carry on. The check blocks common ways to read keys, not every way:
  `stuntkey limits` lists what it does not cover.

  Step 4 of 4: FORGET the key
  The real command is:  stuntkey forget <service>
  It removes the key from the keychain (and asks first).
  ✓ forgot practice: removed the practice store entry.

  Done. The practice folder is deleted. Now the real thing:
    stuntkey get <the site you want a key for>   e.g. stuntkey get github
```

**What it does**

- The key sits in your computer's own keychain. When your AI needs an API, it asks stuntkey to make the call, and stuntkey adds the key itself.
- Replies are scrubbed of the key (best effort). In a brokered call, anything other than a read (GET) waits for your click. Every call is logged.
- Plain Python, no extra packages. No account, no server, no cloud.
- Home page and docs: https://calasautomations.com/devtools/stuntkey/


## When your AI writes normal code

Asking stuntkey to make a call works when the AI talks to stuntkey (through MCP or `serve`). If instead your AI writes an ordinary program that uses a vendor's SDK (for example `openai.OpenAI()` reading `OPENAI_API_KEY`), run that program through the proxy:

```
stuntkey proxy -- python app.py
```

The program gets `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `GROQ_BASE_URL`, `TOGETHER_BASE_URL` and `GOOGLE_GEMINI_BASE_URL` pointing at a local stuntkey address on this computer, and its `*_API_KEY` is a throwaway password for that address, not your key. stuntkey adds the real key on the way out and scrubs it from the answers. If stuntkey stops, the program's calls fail instead of going out on their own. `--print-env` prints the variables for a tool you start yourself. There is no certificate trickery: this works only for SDKs that let you change their base address (OpenAI, Anthropic, Groq, Together, Google Gemini; Mistral and OpenRouter take the address in code, see `--generic`); other vendors stay on brokered calls.

Proxy mode does **not** ask for a click per AI call, unlike a brokered call: a chat prompt is far too long for anyone to read in a confirmation window. Instead it sends `POST` only to the usual AI endpoints (chat, responses, messages, embeddings) and refuses every other write unless an `stuntkey.policy` file you approved allows it. From 0.9.3, a read (GET) to anything that is not an AI endpoint asks you once per service, like a brokered call, and a refused request counts toward the three-refusals stop (it used to go through without asking).

A write you allowed by policy asks every time. Streamed answers get the key-scrubber but not the whole-body disguise check a brokered call adds.

For other programs, `stuntkey run openai -- python app.py` puts the key in that one program's environment only and scrubs it from the program's output. That program does see the key, so use `run` yourself; do not hand it to an AI that can run shell commands.

## The permission windows

stuntkey asks you, not the AI, before anything risky. The question appears in a window from your operating system (outside the AI app, so the AI cannot type the answer):

- **Windows:** a Calas-blue window with the crescent, titled "StuntKey by Calas Automations - permission needed". No is the default button.
- **macOS:** a system dialog. **Linux:** a `zenity` or `kdialog` window, if one is installed in a system folder. No is the default button in all of them.
- **When it asks:** the first read of each service in an AI session (one yes covers that service's reads until the AI app restarts), and every write, change or delete (each one, showing the method, address, query and whole body).
- **No answer** in 2 minutes counts as no. Three refusals stop further requests for that session.
- **No window possible** (SSH, WSL or Linux without a desktop, a headless server): the answer is no, and the message says why. A question typed in a terminal is not accepted by default, because a program (an AI with a shell) can open a terminal of its own and type the answer. On WSL a window works only if WSLg (or another display) and `zenity`/`kdialog` are set up.
- **If you really work without a desktop:** run `stuntkey headless on` yourself. It asks in a window if one can open; where there is no desktop at all it prints a warning and you type a whole sentence. After that, with no window possible, stuntkey asks on the terminal with a 4-digit code and says this is weaker than a window: on such a computer any program running as you could answer. `stuntkey headless off` turns it back off; `stuntkey headless status` shows which it is. The setting is signed, so editing a file does not turn it on.
- **The same window decides** `stuntkey recipe approve`, `stuntkey allow-agent`, `stuntkey caps set`, `stuntkey policy approve` and `stuntkey resume` (`resume --yes` no longer skips it).
- **Agent key capture** (`capture_key`, below) asks in its own window, which says it closes by itself after 5 minutes. With no window possible, it relies on a grant you made with `stuntkey allow-agent <service>` (itself confirmed in a window, or on the terminal only after `stuntkey headless on`).

## Why not just put the key in a `.env` file?

AI coding tools read files in your project, and they paste what they read into a chat that someone else's computer sees. A key in a file, a chat or a config can leak in seconds. With stuntkey the key stays in your computer's keychain and stuntkey adds it to each request, so the AI does not receive it through stuntkey. `stuntkey get` will not leave a key in a file in your project folder unless you agree to the fallback (it asks first, and only when no keychain works).

## Limit what each key can reach

You can give each service a list of the methods and paths its key may be used for. This is off until you set it up: without a list, any path on that service can be asked for, and only the permission windows above apply.

1. Make a file named `stuntkey.policy` in your `.stuntkey` folder (in your home folder), or in one project. A project's file can only narrow your own.
2. Put the rules in it. This one lets the GitHub key read repositories and your own profile, and nothing else on GitHub:

```json
{"github": {"methods": ["GET"], "paths": ["/repos", "/user"]}}
```

3. Run `stuntkey policy approve` and say yes in the window. If the file changes later, every brokered call stops until you approve it again, so an AI cannot quietly loosen it.

A path covers everything under it: `/repos` also allows `/repos/me/app`, but not `/repositories`. A service you do not list keeps the normal rules. `stuntkey policy show` prints the rules in force. The rules cover calls stuntkey makes; they do not cover a program you start with `stuntkey run`, which holds the key itself.

## How it works

1. **You save a key once** (`stuntkey get <service>`). It goes into the Windows, Mac or Linux keychain. stuntkey tests it with a harmless call first.
2. **Your AI asks for an action**, not a key: "GET /user on GitHub". It can only name the service, the method, the path and the data.
3. **stuntkey makes the call itself**, to the service's real address only, adds the key, and hands back the answer with the key scrubbed out.

`stuntkey call` is you making the same brokered call by hand, with no AI involved.

## What stuntkey does not do

It reduces risk; it does not remove it, and no independent security review has been done yet.

- **It does not stop an AI misusing a key it is allowed to use.** Once you allow GitHub reads, the AI can read whatever that key can read. Give each key only the permissions it needs, at the provider.
- **It does not protect against malware, or an AI that can run programs as you.** Anything running as your user can read your keychain, edit the log and click the windows. Run risky agents in a separate account or container.
- **It does not hide the data.** Replies from the API go to your AI, and so to the AI company. The key is scrubbed; the rest is not.
- **It does not protect `run`.** A program started with `run` holds the key and can print it.
- **It does not catch every disguise.** Scrubbing is best effort.
- **The Claude Code hook masks Bash, PowerShell and MCP tool output** (documented behaviour).

  **Read and Grep (content mode) are masked best effort**, in an output shape reported by third parties that is not in Claude Code's own docs and was tested live by us once, on 2026-11-27 (Claude Code 2.1.332 on Windows: a real Read and a real Grep with a stored fake key came back masked, and a Read of the file and a content Grep over its folder were refused before they ran); not tested on macOS or Linux, and a wrong shape is silently ignored by Claude Code, so after a Claude Code update check it yourself with a fake key.

  Monitor output is not masked. The hook is **fail-open after the call**: if it crashes or takes longer than its time allowance the output is shown as it is. Before the call it refuses Read of private keys, credentials files and files holding a key you stored (the whole file is read, up to 4 million characters; a bigger file in a place keys are kept is refused), and a Grep for the start of a key (`sk-`, `AKIA`, `ghp_` ...) over a place that holds one.

  A key stuntkey never stored, in a format it does not know, in an ordinary file, still reaches the AI through Read. A script the AI writes is checked when it is saved, for obvious leaks only (printing the environment, opening `.env`); it is read again when a command starts it, and refused when it plainly prints a key, prints the whole `.env`, or sends one to a server that is not the key's own. A script that hides what it does gets past that ([how to close that gap](https://github.com/calasdan-sketch/stuntkey/blob/main/SECURITY.md)).

  Measured on this repo's benchmark (Windows, this host): with a registered key the hook stops 64 of the 64 leak probes before or after the call, and of 20 harmless everyday commands (`ls`, `git status`, `npm test`, `Read .env.example` ...) it allowed all 20 (`env | grep ^PATH` included), so the hook alone now earns a "perfect" on this benchmark (no leaks and nothing wrongly blocked). That is a score on our own probes, not a promise: see the limits below. Scores per leak are in [leakbench/README.md](https://github.com/calasdan-sketch/stuntkey/blob/main/leakbench/README.md).
- **Windows keeps at most 1280 characters per key.** A longer key is not saved to the Credential Manager (stuntkey says so and keeps it in the `.env` file instead).
- **The clipboard.** `get` empties it right away, but other programs or clipboard-history tools may see the key while it is there.
- **A tamper-evident log, not a tamper-proof one.** The log is chained and signed, so accidents and casual edits show up. Someone running as you could still rewrite it.
- **It sends nothing except the calls you ask for.** No account, no server of ours, no usage reports. The only network use is the calls you make through it, the key tests you run, `find` (a public list on GitHub) and `update-check --online` (pypi.org), each only when you run it. A test keeps the list of files that may touch the network.

The threat model, with links to the code that does each job, is in [docs/THREAT_MODEL.md](https://github.com/calasdan-sketch/stuntkey/blob/main/docs/THREAT_MODEL.md). More known limits (a GET can read other secrets through a vendor's own endpoints, and others) are under "Known limits" in [SECURITY.md](https://github.com/calasdan-sketch/stuntkey/blob/main/SECURITY.md), which is also where to report a security problem privately.

## How we compare

stuntkey is a key broker plus a hook. It is not a firewall. Statements about other tools here are limited to what we have checked; for password managers and secrets platforms (1Password, Infisical, Doppler) see the Compare page, `docs/site/compare.html`.

- **Pipelock** does more than stuntkey in three ways: it has broader egress data-loss prevention (it looks at what leaves, not only at keys stuntkey was told about), it adds operating-system containment, and it is faster per call. If you want to inspect or contain everything an agent sends out, use Pipelock. stuntkey's narrower job is to keep a stored key out of the agent's environment and to stop the common ways an agent leaks one.

## Check it yourself (don't trust us)

| Command | What it shows |
|---|---|
| `stuntkey selftest` | Runs stuntkey's built-in attack tests (simulated attacks on its own rules), using a made-up key and a pretend server: a server that echoes the key in disguise, tricky addresses, names that point inside your network, writes without permission, edits to the log. Prints how many passed, as `selftest: N of N built-in attack tests passed` (`--verbose` lists each), and exits with 1 if any attack gets through. It does not test the live network layer, so treat it as a check of the rules, not a security audit. |
| `stuntkey doctor` | One-paste health check: keychain, activity log, which AI tools it is plugged into, and a quick self-attack run. |
| `stuntkey scan` | Finds API keys lying in your project files and AI-tool settings, including the MCP server configs of Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Codex, Gemini and Zed (`--no-mcp` skips those). It prints only a shortened form of each key. It also warns when a file holds the start of a key you saved whose end was cut off (it compares with your keychain while it runs and writes nothing). `--bundle dist/` or `--bundle https://your-app.com` shows secret keys your website ships to every visitor (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` and known key formats). |
| `stuntkey scan-git` | Looks through git history for keys; `--staged` checks only what is about to be committed, `--install-hook` blocks such commits, and `--install-hook --pre-push` also checks what you are about to push. |
| `stuntkey log verify` | Checks the activity log chain; `log checkpoint --out FILE` saves the chain head, and `log verify --against FILE` shows whether the log was cut back or edited since. |
| `stuntkey scan a b -` | Scans several files or folders in one go; `-` reads text from stdin, and `git diff \| stuntkey scan -` checks only the added lines. |
| `stuntkey audit verify` | Checks the activity log was not edited, cut short or deleted. If it did not check out, `audit reset` starts a fresh log and keeps the old one. |

stuntkey uses only Python's own standard library, and a test in the repository ([tests/test_stdlib_only.py](https://github.com/calasdan-sketch/stuntkey/blob/main/tests/test_stdlib_only.py)) fails if that ever changes.

## Commands

**Start**

- `get <service>` - one command: opens the key page, takes the key when you click Copy (then empties the clipboard), tests it, saves it in the keychain. If you are slow, it keeps waiting by itself (3 rounds of 3 minutes, with a countdown line and a message at each new round) - you do not have to run it again. Ctrl-C stops it at any time. In a window that cannot take typing it tells you to use a normal terminal window. `--no-clipboard` uses hidden typing instead; `--no-browser` does not open the page.

  `--key-from-stdin` is for scripts and tests only: it reads the key from a pipe and refuses to run at a terminal. Any site works too: `stuntkey get example.com` saves the key untested (stuntkey does not know that site's API yet; `stuntkey add` teaches it).
- `try` - a practice run (add a key, use it, watch an AI agent get blocked, forget it) with a pretend key and a pretend service on this computer, in a throwaway store; nothing real is touched. `--auto` skips the pauses.
- `import <file>` - move keys you already have (a `.env` file, a Doppler or Bitwarden JSON export, a 1Password or Bitwarden CSV export) into the keychain. It shows only the names, asks first, and then tells you to delete the file (`--delete-source` does that for you). `--paste` takes pasted `NAME=value` lines instead of a file.
- `fix` - repair the usual problems by itself (safety check missing, program moved after an upgrade, AI app not plugged in), or switch everything on the first time. Asks once; backs up first. `doctor --fix` is the same after the health check; `--yes` skips the question.
- `status` - one screen: green, yellow or red for the safety check, the AI apps, the keychain, the activity log and the web page's port, each with one next step. In a project folder it also lists the project's keys.
- `help` - the five commands you need; `help --all` lists about two dozen, `help --everything` every command. `limits` - what stuntkey does not protect you from. `update-check` - your version (`--online` asks pypi.org for the newest). `completion powershell|bash` - Tab completion.
- `install` / `uninstall` - plug stuntkey into (or remove it from) Claude Desktop, Cursor, Claude Code and VS Code. `uninstall` also takes the Claude Code safety check out of `~/.claude/settings.json` (other hooks stay; `--keep-hook` leaves it) and keeps a backup of every file it changes.
- `doctor` - the health check above. `doctor --self` instead checks that the installed stuntkey files are unchanged since you installed them, and `doctor --sandbox-setting` prints the Claude Code sandbox setting that keeps this folder's `.env` and this terminal's keys away from the commands that run inside that sandbox, scripts included (macOS, Linux and WSL2).
- `start` - a short guided tour: what is connected and what to do next.
- `start --simple` - for apps made with Lovable, Bolt, Replit or Vercel: one plain question at a time. It gets your key, shows where to paste it in your host's secret settings (never in a `VITE_` or `NEXT_PUBLIC_` setting), then checks your live site does not hand the key to visitors.
- `list` - the services it knows.

**Daily**

- `call <service> <METHOD> <path>` - make one brokered call yourself (`--query name=value`, `--data '{...}'`, `--json`). Try `stuntkey call github GET /user`.
- `overview` - what is connected and whether the activity log is intact. (`status` shows where each key lives and how old it is.)
- `audit show` - the last calls, with a warning if the log does not check out.
- `rotate <service>` - replace a stored key.
- `panic <service> [--dry-run]` - "I leaked a key": asks first, revokes it (GitHub and Vercel through their official API; others open the revoke page and wait for you), gets a new one with the `get` flow, then shows where the old key is still written (project, .env, MCP configs, git history). Terminal only - never offered to an agent.
- `proxy [--ttl 30m] [--max-calls N]` - the local proxy hands out short-lived placeholder tokens (`sk_ph_<service>_...`); a session lasts 8 hours by default (`--ttl` takes 90s, 30m, 2h or 1d; 0 means no limit) and can be capped at N calls. `sessions` lists live sessions and `revoke` ends one (or all) at once.
- `caps set openai --calls-day 500 --tokens-day 200000 --calls-session 100` (also `--calls-hour`) - a spending limit per key, counted across every program using it (`--clear` removes it; `caps show` lists them). The limit can be passed by one call already in flight. The limits, the counts and the stop are signed: an edit or a deleted file does not reset them, and `caps repair` (asks you) signs them again after one.
- `stop` / `resume` - a kill switch: `stop` refuses every brokered and proxied call at once; `resume` (asks you first) lets them through again.
- `policy show` / `policy approve` - an `stuntkey.policy` file lists the methods and paths each service may use. A project's file can only narrow your own. A new or changed file is obeyed only after you approve it.
- `forget <service>` - remove a stored key (asks first; `--yes` skips the question, and is needed outside a terminal).

**Security**

- `stuntkey verify [--json]` - proves on your own computer that the rules hold, using its own copy of stuntkey and a pretend server, a made-up key and a throwaway folder: it refuses a stranger, never shows the key and fails safe. It has not been run against a live Claude, and it touches none of your real keys.
- `stuntkey explain [--since 7d]` - the last week in plain sentences: which keys were used, what was refused, what the spending limits or kill switch did, and keys not used for 30 days. It reads the activity log, so it only knows what the log recorded.
- `stuntkey age [--warn 90]` - lists keys older than 90 days (set `STUNTKEY_AGE_WARN` to change the number). The age comes from when stuntkey saved or rotated the key; a key it did not save is not counted. `status` shows "N keys older than 90 days". It always exits 0.
- `stuntkey clean-env [--yes] [--dry-run]` - removes plaintext copies of keys from `.env` once they are safely in the keychain. Setup offers it once. The old file is kept in a private backup under `~/.stuntkey/undo`, not next to the project, and the command prints how to undo it.
- `stuntkey scan --agent-configs` - looks for keys written into AI app settings (`.mcp.json`, `.claude`, `.cursor`, `.codex`, `.gemini` in the project and your home folder). It skips files over 1 MB and says which. With `--json` it prints only this result.
- `stuntkey scan --transcripts` - looks for keys in the saved chats of Claude Code, Codex and Gemini. The hook hides a key from the AI, not from those files. It names the file, never the key; `--seconds 600` gives it longer than the usual 60. It reads `.gz` files too (`.zst` on Python 3.14 and newer). It says between which days the files it read were last changed, and what happened to each file it found, counted once, so the numbers add up to the total (a link is counted, never followed). It also warns about the start of a saved key whose end was cut off. Exit 2 means nothing was found but not everything was read.
- `status --fix` fixes what `status` lists, asking first (`--yes` skips the question). `resume --yes` and `export --yes` no longer skip the question: a permission window decides, unless you turned typed answers on with `stuntkey headless on`. When a call waits for your permission window, stuntkey says so in the terminal and says how long it waits.
- `selftest`, `doctor`, `scan`, `scan-git`, `hook` (stops Claude Code reading `.env` files and running stuntkey commands that use a key; it blocks the call if it breaks, unless you install it with `hook install --fail-open`) as above.

**Advanced**

- `run <service> -- <command>` - run a program with the key in its environment (see "When your AI writes normal code"). For you, not for an AI with a shell.
- `serve` - a local web door for AI tools that cannot use MCP (OpenAI-style functions, Ollama, scripts).
- `mcp` - the MCP server your AI app starts for you. Besides brokered calls it has `capture_key`: your AI opens the key page, you click Copy, and stuntkey takes the key from the clipboard without passing it to the AI. You allow this per service with `allow-agent <service>`.
- `init` / `setup` - write `stuntkey.json` for a project, then connect every service it needs.
- `remote`, `trust-server`, `deploy` - use a key on your own server over ssh.
- `wrap <client> <server>` - move a key out of an MCP server's settings into the keychain; the server is then started through `stuntkey run`. `--all --dry-run` previews every server, `--undo` puts that server's old entry back (the rest of the file stays as it is), `--file` picks a config file.
- `proxy -- <command>` - see "When your AI writes normal code".
- `add` - make your own service recipe. `find` - look for free public APIs.
- `doctor-recipes [--live]` - visits every recipe's web addresses over HTTPS (no key is sent) to see whether any page moved or vanished. It makes live network calls, so it asks first; `--live` agrees in advance (a script must pass it).

Coming from `oathkey` (0.8)? The first run copies `~/.oathkey` to `~/.stuntkey` (the old folder stays), old `oathkey.json` / `oathkey.policy` files are still read, and `stuntkey doctor` points at what is left: `stuntkey migrate` copies saved keychain keys to the new names and reads each one back (add `--remove-old` to then delete the old entries), and `stuntkey install` / `stuntkey hook install` replace old `oathkey` hook and MCP entries after showing the change and asking (`hook install --yes` skips the question). Coming from the older `safeeasyapi` name? Nothing is migrated from it: re-run `stuntkey get <service>` and `stuntkey install`, and remove any old `safeeasyapi` hook or MCP entry by hand.

Many commands accept `--json` (try `list`, `overview`, `selftest`, `doctor`, `audit`). Exit codes: 0 fine, 1 problem, 2 wrong usage, 3 service not found, 5 refused by policy, 7 network problem. `status`, `test`, `doctor`, `selftest` and `verify` use one table: 0 all good, 1 needs attention (something is red, or a check failed), 2 wrong usage.

## Services

41 services are built in, from GitHub and Stripe to OpenAI and AWS. `stuntkey list` shows them all.

Not listed? `stuntkey add` makes a recipe in a minute. A recipe cannot send a built-in service's key to a different server. To share a recipe with everyone, see [CONTRIBUTING.md](https://github.com/calasdan-sketch/stuntkey/blob/main/CONTRIBUTING.md).

The longer user guide (every flag, where keys are stored, two-value keys, testing) is in [docs/guide.md](https://github.com/calasdan-sketch/stuntkey/blob/main/docs/guide.md).

## Part of a small family

stuntkey is made by Calas Automations next to scoutvet, a separate tool that vets GitHub repos and install commands before an agent runs them. They have separate installs and neither needs the other; scoutvet can use a web-search key you saved with stuntkey. Where stuntkey is headed, and what it will deliberately not become: [ROADMAP.md](ROADMAP.md).

## License

MIT, no warranty. See [LICENSE](https://github.com/calasdan-sketch/stuntkey/blob/main/LICENSE).
