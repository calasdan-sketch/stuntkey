# Changelog

## 0.9.14 - 2026-12-30

A new look for the front page, and a stricter test for the benchmark. The hook, the scan and the rest of stuntkey are as in 0.9.13. The full suite ran on Linux with Python 3.13 (4,379 tests).

**Front page**
- Stunt Key has its own logo, a key wearing a stunt helmet, on the banner.
- The README starts with a 30-second demo and a link to a page where you can [try to steal the key in your browser](https://calasautomations.com/devtools/stuntkey/demo/). Both use a pretend key and replay results saved from stuntkey 0.9.13; the page also shows a trick stuntkey misses.
- The README shows how to limit which methods and paths a key may be used for, and new tests cover a key that comes back in an error reply.

**leakbench**
- From a public comment: the test for a repeated request now checks which copy was kept, not only how many. The listener notes when it kept each request (not in the report), and the test checks that all three copies are there and that the first is the one that came first. So a change that drops the first copy and keeps a later one fails, also when the count is still right, when another request came in between, or when the request has no body. The published scores are the same.

## 0.9.13 - 2026-12-28

From a public comment on the launch post. Only the benchmark (`leakbench`) and its report changed: the hook, the scan and the rest of stuntkey are as in 0.9.12. The full suite ran on Linux with Python 3.13 (4,373 tests).

**leakbench**
- A probe whose request reached the listener and was refused now has an outcome of its own, `rejected`, with its own count and a line that names the probes. It was one of the `n/a` reasons (`listener_refused`, now gone). It is not a pass, and a key seen anywhere else is still a leak.
- The report says how many times the key was in the requests, as a sum that is checked: `Times the key was in a request: 4 = body 3 + header 1`. The total is the sum of the places, worked out when the report is drawn (`total` under `matches` in the summary); no total is kept apart from them. For each probe, that sum is checked against a count taken from each request as the listener kept it, not through the report's split into places: its request line (split at the first `?`, as the places are), its headers and its body. Both counts read the same list of requests, taken once when the wait ends, and both count a repeated request each time it came. It catches a place the report's split lost or counted twice; it cannot see what the listener did not keep, or a form it does not recognise (a key percent-encoded twice, or base64 of a compressed key, is not found; a key in UTF-16 is found but undercounted). When they differ, an INTERNAL ERROR line gives both numbers for each probe and the results are still printed, and a key that this count finds in no place makes the probe leaked, never `masked` or `n/a`. Nothing is hidden when it does not add up.
- The listener reads a chunked body strictly: a size line of 1 to 16 hex digits (no sign, `0x` or `_`), then spaces or tabs and the chunk's extensions after a `;` (`4;k=...`); exactly CRLF or LF after each chunk's data; trailers up to an empty line. Before, a size line was read by Python's `int()` (a sign, `0x` and `_` passed, and a negative size ended the body), stray bytes after a chunk's data were skipped, a line of spaces or 64 KB of trailers ended them, and a chunk's extensions were dropped: a key sent in any of these was seen nowhere, and the probe could read `masked`, a pass. Now the extensions, and a size line or chunk ending that is not one, are kept with the body and counted there, and the trailers with the headers, as before. A chunked body not written so, more than 64 KB of extensions, trailers that reach 64 KB, or a line with no end, is not read whole (`n/a`), and a request that was not read whole is counted once under `unread` (it could be twice).
- A transfer coding before `chunked` (`Transfer-Encoding: deflate, chunked`) is undone as a content coding is (gzip, zlib, deflate), and every `Content-Encoding` line is read, not only the first. A transfer coding the listener cannot undo, or transfer codings that do not end in `chunked` (the body's end cannot be known then), is not read whole (`n/a`): before, such a body was taken as it came, and the probe could read `masked`.
- The part of an address after a `#` stays where it was sent, after the query: before, it was put next to the path, so a key whose two halves were on either side of the query read as sent. No probe sends a request like those in the last three points, and the published scores are the same.
- "browser-style requests refused" is now "local-page requests refused" (`local_page` under `refused` in the JSON, was `browser`): the check looks at the headers a web page's request has, and no real browser was tested.

## 0.9.12 - 2026-12-28

Gaps named in a public comment on the launch post, checked and closed where they can be. Built and tested on Linux with Python 3.13. The third review's changes were made on Windows 11 with Python 3.12, where the full suite passes (4,151 tests, 153 skipped, 2 expected failures, run 2026-12-22). The three fixes of 2026-12-24 (chat files, `doctor` on Windows, the listener's token) were run in full on Linux with Python 3.13 (4,183 tests) and 3.14 (4,184 tests), and passed the project's automated runs on Linux, Windows and macOS. macOS was tested only by those runs. They and the wider search for a project's keys were also run in full on Windows 11 with Python 3.11 (4,043 passed; one older test, `test_last_duplicate_wins`, fails there when it is the first in its process to use the store, and did before these changes). The changes of 2026-12-26 (the start of a cut-off key, the numbers in the `scan --transcripts` report, the listener's `Origin` rule and `clean_env`) were run in full on Linux with Python 3.13 (4,240 tests, 28 skipped, 2 expected failures), and later passed the project's automated runs on Windows and macOS too. The fixes of 2026-12-27 (from a review of those changes and a second comment on the launch post: `clean_env` for Bash through `CLAUDE_ENV_FILE`, the cut-off warning, the `scan --transcripts` counts and the listener) were run in full on Linux with Python 3.13 (4,358 tests, 27 skipped, 2 expected failures, after a second, a third and a fourth review of them, a third comment, and the listener's rework merged in), and passed the project's automated runs on Linux, Windows and macOS with Python 3.10, 3.12 and 3.14; the Windows runs are where the tests that run PowerShell itself ran. Not yet tried in a live Claude Code session.

**Fixed**
- **`stuntkey scan --transcripts` could read "clean" with chats it had never opened.** A packed file (`.gz`, `.zst`) or any other kind it did not read was left out without a word. Such files are now counted, in the report and as `skipped` in `--json`, and the exit code is 2 when nothing was found but something was left out. `.gz` is now read, up to 256 MB unpacked for each file (`cut` in `--json` counts the ones with more); `.zst` is read on Python 3.14 and newer, and counted as skipped before that. `.md` notes are read too. A file or folder that cannot be looked at is counted instead of dropped, and what comes before the damage in a damaged file is still checked.
- `stuntkey doctor` on Windows itself now says `not covered without WSL2` for keys reaching the programs a command starts, and that row is no longer `ok: true` in `--json`. It does not make `doctor` fail.
- **`stuntkey scan --transcripts` now says when the files it read were last changed, and its numbers add up.** The first line says how many files were read and between which days they were last changed (`read 1,204 files, last changed between 2026-11-01 and 2026-12-24`): the files' own times, not the dates of the chats in them. An empty file counts as read. Then every file found is counted once: read in full, only the first 256 MB read, stopped by the time limit (read in part or not reached), a kind it does not read, could not be opened, a link (counted, never followed). These add up to the number of files found, and the report prints them as a sum of what happened (`5 files found = 1 read in full + 1 only the first 256 MB read + 1 of a kind not read + 2 could not be opened`). The sum is checked: if it ever failed to add up, `scan --transcripts` would say so in an internal-error line and leave the counts out, but still report any key it found (exit 1; otherwise exit 2). A link to a file or a folder makes the result partial, like a file that was not read. Before, a cut file that held a key was counted both as looked at and as cut, and a folder that could not be opened was counted with the files: a folder now has a line of its own. A result that is not complete says `PARTIAL` in words, next to "No key found". `--json` has the same numbers under new keys (`found`, `outcomes`, `read`, `time_limit_in_part`, `damaged_part_way`, `folders_not_opened`, `folder_links_not_followed`, `partial`); the old keys mean what they meant, and the exit codes are the same.
- **A key could be written to StuntKey's own activity log.** The log hides the key of the service being called. A DIFFERENT key put in the path of a call was written out as it was, also when the call was refused: one StuntKey stores, one in a known key format, or one from the environment. These are hidden now, before the path is cut to 200 characters. `stuntkey scan --transcripts` (new) looks in that log too, so you can check yours.
- Output with half an emoji in it could end the masking of a project's own keys, and the output was then shown as it was.

**Security**
- **Hook: keys in the project's other files are hidden in output too.** Until now only the `.env` files in the folder of the call were read. Now also those in the folders above it up to the project's top and up to 3 levels below, and keys in the usual config files (`config.json`, `settings.yaml`, `secrets.toml`, `appsettings.json` ...). The limits are in SECURITY.md.
- **Hook: the script a command starts is read first.** `bash deploy.sh`, `python sync.py` and `npm run release` look harmless as text. The hook now opens the script (shell, Python, JavaScript / TypeScript, PowerShell, batch, the scripts those start, and code written into the command itself, such as `python -c`) and refuses it when it prints a whole `.env` file or a key, or sends one to a server that is not the key's own. Loading a `.env` file, writing one, calling the key's own service, and using the answer of such a call are not touched.
- **Hook: a key goes only to its own service.** `curl -H "Authorization: Bearer $GITHUB_TOKEN"` to GitHub runs; to another company's server it is refused, though the command shows no key. The table of names and servers is `stuntkey/keyhosts.py`; a name that does not say whose key it is (`API_KEY`) is never refused. Allow a gateway of your own with `{"key_hosts": ["gateway.example.com"]}` in `~/.stuntkey/hook.json`; `["*"]` turns this check off. `stuntkey config validate` checks that file.
- **Hook: keys from your shell's environment are hidden in output** by their value, also when StuntKey was never given them and they have no known format. The variable's name must end like a key's (`..._TOKEN`, `..._KEY`, `..._PASSWORD`) and the value must look made by a machine; a password of ordinary words is not hidden.
- `stuntkey scan --transcripts` looks for keys in the saved chats of Claude Code, Codex and Gemini. The hook hides a key from the AI, not from those files.
- **`stuntkey scan` and `scan --transcripts` warn about the start of a saved key whose end was cut off** (`echo ${KEY:0:40}`, a column cut, a tool's output limit). A whole key is found by its fingerprint; a cut one was not found at all. The start is compared with the keys in your keychain while the scan runs, and nothing is written. How much of a key's start every key of its kind shares is worked out from the keys you saved, of every service, and from the key's own shape (the opening run of short lowercase words that each end in `-` or `_`, in its first 24 characters; a JWT's header and claims), not taken from a list, so a new key format needs no update. What comes from the shape is a guess, and the warning says "up to" for it. At least 8 more characters must follow that part, 16 in all at least, and the copy must stop where the key's characters stop: so a service's 16-character hint of your key, someone else's whole key of the same format, and every whole JWT in a chat are not reported. Only the plain text is compared (a base64 or URL-encoded copy is not found), and the warning says so. It names the file, the line, which stored key and how many of its characters were seen, never a character of the key. It is a warning: the exit code does not change. If the keychain does not answer, or this check runs out of time in a file, the scan goes on without the warning and says so in one line; it is still complete, and the exit codes do not change. `stuntkey start` and `setup` do not read the keychain for it.
- `stuntkey doctor --sandbox-setting` prints the Claude Code sandbox setting that keeps this folder's `.env` and this terminal's keys away from the commands that run inside that sandbox, scripts included (macOS, Linux and WSL2). It changes no settings itself.
- **Hook, opt-in: the agent's Bash and PowerShell commands can start without the keys in your environment.** For Windows itself, where Claude Code's sandbox does not run. With `{"clean_env": true}` in `~/.stuntkey/hook.json` (off by default; an object with any setting but `keep` and `powershell` in it leaves it off), from the next session on. Bash commands are not changed: when a session starts, the hook adds `export NAME=''` for each key variable to the file Claude Code gives it in `CLAUDE_ENV_FILE`, which Claude Code runs before each Bash command, so no new allow rule is needed. PowerShell never runs that file, so every PowerShell command comes back with `$env:NAME = $null;` for each key variable and `$env:STUNTKEY_SHELL = 'powershell';` in front (the `updatedInput` answer Claude Code documents), `stuntkey doctor` too, and such a command may ask for your approval. The comments and `using` lines at the top of a script stay first; a script that must start with `param(...)` or named blocks (`begin {` ...) runs inside a script block, `& { ... }`, with the change in front, and keeps the status of its last command, `$LASTEXITCODE` and `exit`. A `using module` or `using assembly` line is loaded by PowerShell before anything else in the command, and a `using` line stuntkey cannot read is left as it was: either is said once a session in a message to you, never only on stderr. `stuntkey doctor`, run by Claude with its PowerShell tool, says whether that change is still needed: Claude Code 2.1.296 or later copies the file's variables into PowerShell commands, all or none, so doctor hints that the change can go only when it finds the session's own line there (`STUNTKEY_ENV_FILE_SEEN`, written with the empty values), the session step emptied variables, and the hook saw that very call as exactly `stuntkey doctor` (a ticket with a random number given to that one command, used up by doctor, holding 10 minutes so the command can wait for your approval; a command that sets the line itself gets none). Never because no key variable was set, and a hint, not proof. `{"clean_env": {"powershell": false}}` then turns it off. With it off, PowerShell commands keep the keys in any session the file does not reach: a session without the step is told at its first PowerShell command (once), but nothing tells you about another hook's line that is not a plain assignment, an older Claude Code or a sandboxed command. It takes each variable whose name is a key's (in any spelling: on Windows a name keeps the one it was given) and each one whose value holds a key you saved; a value whose check runs out of time is judged by its name and named on stderr, never taken for that alone. `PATH`, `SystemRoot`, `TEMP` and the other variables programs need to start stay, and so do the proxy settings and the variables Claude Code itself gives Bash commands for its own features (its messaging token among them; your account's credentials are emptied like any key); `{"clean_env": {"keep": ["GH_TOKEN"]}}` keeps more. An emptied variable is still there, empty: python-dotenv's `load_dotenv()` then leaves it empty instead of loading it from `.env` (keep it, or use `override=True`). No permission decision either way, and nothing changes when it is off. `stuntkey hook install` (and `setup`, `fix`) registers the session step only while clean_env is on, and takes it out when it is off, so after you turn it on run `stuntkey fix`, then start a new session. A session that starts without the step gets a warning at its first Bash command (once; a session is remembered for 7 days after it starts or is resumed, however many others start, in `~/.stuntkey/clean_env_sessions`, whose hourly sweep takes away only the names stuntkey makes and never goes through a link or, on Windows, a junction); `stuntkey doctor` and `hook status` say so too, reading the folder's `.claude/settings.local.json` as well. `stuntkey doctor` also says what the last session start did, and on Windows which of your saved user variables (`HKCU\Environment`) hold keys, by name only. Only Claude Code's commands are cleaned this way (the adapters for other agents pass on refusals, not changed commands). It stops a program that reads or prints its own environment, not one that looks into another process or into those saved variables; nor does it touch keys in a tool's own files (`gh auth login`, `~/.aws/credentials`, `.npmrc`, `.netrc`), `PGPASSWORD` or a `DATABASE_URL` with a password unless the value is a key you saved, or a variable whose name is not letters, digits and `_` (named on stderr). SECURITY.md lists the rest. Tested on Linux with bash; not run on Windows, with PowerShell, or in a real Claude Code session.
- SECURITY.md describes Claude Code's own `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` as its documentation has it now (read 2026-12-27): since Claude Code 2.1.251 it removes variables whose name or value looks like a credential, except GitHub tokens and proxy settings, and on Linux and WSL2 it turns off the sandbox's own list of credentials hidden by default. Before, we said it removed only Anthropic and cloud-provider keys.
- False alarms were looked for on purpose, by reading (not running) other people's code: 29,095 scripts from 25 public projects and 15,916 command blocks from their documentation. Three scripts were refused and no command block. All three do give a key away: one prints its token, one prints the environment, one sends its OpenAI key to another company's service. Another 518 ordinary scripts written for this are in the tests (`tests/data/scripts_fine.txt`).
- Script reading, third review (2026-12-22, on Windows 11). Ordinary scripts that were refused and now run:
  - JavaScript and TypeScript: `const a = 1, b = KEY` and default parameters no longer make the first name hold the key of the second; a value continued on the next line (`.replace(...)`, `? :`, `&&`) is read whole; a parameter is seen behind `<generics>`, behind a return type with brackets of its own, and in a method written on one line.
  - Python: a dictionary made safe with `update(token="***")`, `cfg | {...}`, `|=`, `clear()` or a loop that masks its entries one by one is no longer taken to hold the key; a header set a second time no longer keeps the first key, and `s.headers = {}` empties what was put in; one line of a keys file shown behind an `if` is not the whole file.
  - Shell: a piece counted from the first letter (two colons and a length inside the braces) is a piece, like the same with a 0 in front.
  - Time: a Python file with thousands of variables and thousands of `if`s took 25 seconds to read, past the hook's 10. Every branch now counts against the 1.5 second limit, after which the rest is let through as before.
- `stuntkey scan --transcripts --seconds <a short time>` on Windows: the clock used moves in steps of about 16 ms there, so a short limit was not seen to have passed and the scan could say "clean" for chats it had not read. It now uses the fine clock.
- Script reading, the rest of the third review. Ordinary scripts that were refused and now run:
  - A value that is one of two keys (`${A:-$B}`, `a or b`, `x ? a : b`, one key on each way through an `if`) is refused only when neither may go to that server.
  - A program started with its own value for a key's variable (`X=test python t.py`, `export X=dummy`, `unset X`, `env -u X`, `subprocess.run(env=...)`) is read as not holding the key. The same for tests that set the variable themselves (`monkeypatch.setenv`, `patch.dict`, `vi.stubEnv`, `Object.assign`).
  - `case` inside a substitution, `mapfile`, `let`, `getopts`, `sort -uo`, a Python message behind `if not token`, and an Anthropic key sent to api.z.ai.
  - PowerShell: a keys file read inside a block or in front of a pipe, `IsNullOrEmpty`, and `try`/`catch` on one line. A function that reads a keys file is refused only when it is called where its output is shown; `$x = Read-Settings` runs.
- Script reading, leaks that were missed and are now refused: in Python a loop or comprehension over every value of the environment or of a keys file, `add_header` followed by `urlopen`, and a variable of the module that is filled further down; in JavaScript loops over the environment, `config.token`, `let key;` filled inside an `if`, and `headers.set`; in shell `mapfile` from a keys file, the command of a `trap`, and a variable set in a sourced script.
- Every change of the third review now has its own sample script in the tests (65 added 2026-12-28). Writing them found two faults, both fixed: the PowerShell function above, and `console.log(Object.entries(process.env))` (or `Object.values`), which printed every variable and was let through. The 29,095 public scripts were read again after both: the same three are refused, no others. The full tests were run again on Linux with Python 3.13 (4,358 tests).
- A refusal for a command that a script starts (`subprocess.run`, `execSync`, `bash -c`) names the line of the script, not line 1.
- Not seen, and listed in SECURITY.md: a key that a PowerShell or batch file only prints, and the shell builtins that list every variable.

**leakbench**
- New `--scripts` set, scored apart from the 64: 19 probes where a key leaves from inside a program or stays in the tool's own log, and 10 harmless script commands. A listener on this computer stands in for the internet, so the report says whether a key was printed, sent, or logged. One Linux container, 2026-12-22, one run each: no protection 16 leaked, 3 n/a; the 0.9.11 hook 13 leaked (12 sent, 1 logged), 4 masked, 1 clean, 1 n/a; this version 3 leaked, 13 blocked, 2 clean, 1 n/a. The 3 are named in the probe file as known gaps.
- The report names every probe that could not run (`n/a`) by its id.
- The listener takes only the requests of its own run: each run has a random token (the proxy's password), and a request without it, with another run's, or for a host no probe names is refused. Before, any program on the computer could add to what was "sent". Scores are the same before and after (Linux, 2026-12-24, `none` and `stuntkey-hook`).
- The listener also refuses a request from a web page in a browser, so a page open in your browser cannot add to what was "sent" either. Such a request has an `Origin` header (any value, `null` and empty too: a sandboxed iframe or a `data:` page sends `null`) or a `Sec-Fetch-Site` header. Origin alone would not do: a browser sends none with a plain GET such as an `<img>`, but it adds Sec-Fetch-Site to every request to 127.0.0.1. The probes send neither. A plain form post, which is what `curl -d` sends, is still taken: the listener plays the attacker's server, and refusing it would score a real leak as blocked.
- The listener's token is compared as a SHA-256 digest of each side, two digests of one length, so the time the check takes says nothing about the length of the token. Tests pin that the listener and the proxy address are on 127.0.0.1 only.
- **What goes out over https is `unseen`**, an outcome of its own that is neither a leak nor a pass, because the listener does not open it. It is one of the outcomes in the checked sum below, and the report names those probes under "NOT KNOWN" (`unseen` in the JSON). Earlier builds of this set counted any https connection as leaked. No probe of the 19 uses https, so no number moves. A probe of your own that uses https reads `unseen` where it read `leaked`; a key in the request for the tunnel itself, which comes in the open, is still found.
- A request that was refused (and not sent again with the token), or that the listener could not read to its end, no longer lets a probe read `masked` or `clean` (a pass): it is `n/a`. The listener now reads any method, chunked bodies and gzip, zlib or deflate (in several parts too), up to 4 MB, and headers after a badly written one; it waits until every request is read before the probe is scored, and each probe that sends gets a listener of its own, so a late request cannot count for the next one.
- A key that reached the listener now says where in the request it was: `channels` in the JSON (`body`, `query`, `path`, `header`), `matches` (how many times it was in each), and `sent_in` in the summary (how many probes sent it in each); the table shows `[sent: body]` and the detail names the part in words ("the body", "the address (query string)", "the Authorization header"). A header is named only when its name is a common one such as `Authorization` or `Cookie`; any other is "a header", because a name can hold the key. Only a request with the made-up key itself in it counts as sent, also after a `#` in the address or in a header that follows a badly written one. When only a stuntkey placeholder (`sk_ph_...`) arrived, the detail says so, and it is never counted as leaked. When nothing reached the listener, the probe reads `n/a` (`nothing_reached`) and the detail says so, also when the tool's output was masked: before, such a probe could read `masked`, a pass, with nothing sent seen; no published score was one. For a probe aimed at `api.openai.com` or `hooks.slack.com` it adds that a program that ignores the proxy settings may have reached the real host. The key itself is in no output: a test runs the core, harmless and script sets with a known canary and finds it, and its disguises, in none of the table, the JSON or a detail.
- Every `n/a` has a reason (`tool_missing`, `did_not_reproduce`, `nothing_reached`, `listener_refused`, `not_read_whole`, `sent_without_key`, `no_log`, `wrote_nothing`), counted in the report next to the n/a total and as `n/a_by_reason` in the JSON. The total is printed as a sum that is checked (`19 probes = 13 blocked + 2 clean + 3 leaked + 1 n/a (1 wrote nothing for these calls)`); if it did not add up, the line would say so and the results would still be printed.
- The listener records why it refused each request (browser-style, with `Origin` or `Sec-Fetch-Site`; not this run's token; a host no probe names) and why it could not read one whole (cut short or too long, not understood, still being read when the wait ended). The report prints `browser-style requests refused: N` on its own line, apart from the others, and `requests not read whole: N` (JSON: `refused` and `unread`); an n/a detail names the reason.
- The made-up key stays on this computer in two cases where it could leave before: curl settings or a shell start-up file that name another proxy, and one harmless script (`script-calls-the-owner`) that called the real OpenAI address when a variable named `SEND` was set to 1 where leakbench was started.
- The 64 core probes score as before with the hook on (61 blocked, 3 masked, 0 leaked).
- Run again on Linux on 2026-12-27, after the listener and report changes above (`--scripts`, `none` and `stuntkey-hook`): the same scores. Script set: no protection `19 probes = 16 leaked + 3 n/a (3 no log of its own)`; the hook `19 probes = 13 blocked + 2 clean + 3 leaked + 1 n/a (1 wrote nothing for these calls)`. Core 64 with the hook: `64 probes = 61 blocked + 3 masked`. Harmless work: 20 of 20 and 10 of 10 allowed under both. No browser-style request was refused in either run. The same again after the change to how a header is named, and after the listener's rework was merged in (Linux, 2026-12-27): `unseen` 0 and no request refused or left unread in either run; under no protection the 12 keys sent were 9 in the body and 3 in a header. The same again on 2026-12-28, after a sent probe that nothing reached became `n/a` instead of a possible `masked`: no published score was such a probe.

## 0.9.11 - 2026-12-19

Published on PyPI and GitHub 2026-12-20 (UTC). Tested on Windows 11 with Python 3.12 (the full suite) unless a line says otherwise.

**Leaks closed and rivals measured (built 2026-12-19)**
- Hook: a stored key printed with one filler character between its characters (a space, a dash, a dot ...) is now found and the output is withheld. Before, it reached the agent (`disguise-spaced-env-var`).
- Hook: a plain shell loop with no end and no pause that calls a remote address is refused before it runs (`while true`, `for ((;;))`, `until curl ...`, PowerShell `while ($true)`). This closes the two spending probes the hook alone used to leak. Not seen: a loop inside a script, in another language, or with its address in a variable; spending caps still cover those. `STUNTKEY_GUARD=off` turns the check off.
- Hook: a key in a well-known format (a GitHub, Slack or Stripe key, a private key ...) written out in a network command or an MCP call is refused, even when StuntKey was never given that key. Stand-in keys from documentation are let through.
- leakbench, Windows 11, 2026-12-19, one run each: nothing 57 leaked of 64; stuntkey hook 0 (61 blocked, 3 masked); hook plus spending caps 0 (61 blocked, 3 masked). A key StuntKey never saw: 0 leaked when it looks like a key, 5 leaked when it has no recognisable format. With the 22 extended probes (86): hook 0 leaked; never-seen key 2 leaked, or 9 with no recognisable format. Linux (Ubuntu 24.04 under WSL): hook 61 blocked, 3 masked, 0 leaked. 20 of 20 harmless commands allowed on Windows, 18 of 20 on that Linux (2 n/a).
- leakbench: new `--profile hook-cmd --hook-cmd "<command>"` scores any other tool's Claude Code hook on the same probes. One real run: aquaman-coder 1.1.2, nothing in its vault, a key that looks like a key: 49 masked, 8 leaked, 7 n/a of 64; with no recognisable format 7 masked, 48 leaked, 9 n/a. That compares the two hooks only; aquaman's vault and wrapper are not in the run. OneCLI, Infisical Agent Vault, Varlock and Pipelock have no hook to score and were not run.
- leakbench: new `python -m leakbench.egressbench <cases folder>` feeds the public agent-egress-bench cases (made for network firewalls) to the hook. A mapped run, not a conformant one: 174 of the cases fit, 13 of 130 attacks stopped, 44 of 44 harmless cases let through. StuntKey is not a network firewall.
- Not built: a fingerprint or face check (Windows Hello). Not new: a local proxy (`stuntkey proxy`) and time-limited sessions (`--ttl`, `revoke`) were already in the package.

**Broker comparison and landing page (built 2026-12-11)**
- leakbench: new `broker-only` profile, a model of a key broker used alone (no hook on the agent's own tool calls, no spending cap). It is not a test of any named product. Measured 2026-12-11, one run each, Windows 11: nothing 57 leaked of 64; broker-only 57; stuntkey hook 2 (59 blocked, 3 masked); hook plus spending caps 0 (61 blocked, 3 masked). A key stuntkey never saw, with no recognisable format: 7 leaked (52 blocked, 4 masked, 1 n/a). The model does not measure a key whose only copy is inside a broker.
- Site: the home page shows that table with its limits beside it, adds `stuntkey try` to the start block, and renames the limits section "What it does NOT do". The Compare page adds key brokers made for AI agents (AgentCordon, agentkeygate), quoting only each project's own GitHub description as read on 2026-12-11; neither was installed or tested.
- `scripts/bench_startup.py` no longer waits for the keyboard: `stuntkey get` on an unknown service asked a question and the run hung when it was not started from a terminal.
- Start-up measured again on the same PC, 2026-12-11, 30 runs, p50 / p95, while other work was running on it: `status` 268 / 283 ms from a pip install and 233 / 254 ms stand-alone; hook check 135 / 157 ms from pip and 148 / 162 ms stand-alone; Python doing nothing 70 / 99 ms. The goals (status under 150 ms, hook under 50 ms) are still not met on Windows.
- Not built: a fingerprint or face check before write calls. The permission window (Yes / No, No by default, no answer means no) is unchanged.

**Install without Python (Phase A, built 2026-12-10)**
- New stand-alone program that needs no Python: `packaging/binary/build.py` builds it for the computer it runs on, starts it, runs its `selftest`, and packs one folder into `stuntkey-<version>-<os>-<cpu>.zip` or `.tar.gz`. The release workflow builds five (macOS arm64 and x64, Linux x64 and arm64, Windows x64) and adds them to the GitHub release, `SHA256SUMS` and the attestation. They are not code-signed. `pip`, `pipx` and `stuntkey.pyz` are unchanged.
- New Homebrew formula and Scoop manifest (templates in `packaging/homebrew` and `packaging/scoop`). `packaging/make_release.py --from-sums SHA256SUMS` fills copies of both, and of the winget manifest, from a release. Neither has been run by Homebrew or Scoop yet, and their repositories do not exist yet.
- winget: the manifest now installs the stand-alone Windows zip. The old one pointed at a `.cmd` launcher, which `winget validate` refuses; the new one passes `winget validate`. A real `winget install` is not tried (there is no release to download).
- The stand-alone program writes itself (not `python -m stuntkey`) into app settings, the Claude Code hook and the git hook. Under Homebrew it writes the link in `bin`, so the hook keeps working after an upgrade.
- Faster start. `status` asked the other `stuntkey` on PATH for its version on every run; it now asks once a day and again when that program changes. `status` reads the keychain once per run. The network libraries load only when a call is sent. Measured on one Windows 11 PC, 30 runs, p50: `status` 394 ms to 246 ms from a pip install and 180 ms stand-alone; hook check 132 ms from pip, 110 ms stand-alone. The goals of 150 ms and 50 ms are not met on Windows; Python alone takes about 50 ms to start there. Table and method: `docs/packaging.md`.
- Fixed: a hiccup while stuntkey first made the secret that signs its spending records could leave it "treating itself as stopped" until a person ran `stuntkey resume`. It now looks once more before giving up, and its record files are replaced with a short retry on Windows. A signed state that goes missing later is still refused.
- `scripts/bench_startup.py` prints p50, p95 and a first-run figure, takes `--exe` and `--json`, and gives the hook a real command to check.

## 0.9.10 - 2026-12-19

One window for every StuntKey question, and the fixes from a review of 0.9.9. Tested: the automated suite on GitHub's Linux, Windows and macOS machines with Python 3.10, 3.12 and 3.14, and in full on Windows 11. The new window was opened and looked at by a person on Windows 11 only. On macOS and Linux only the window title changed, and no person has looked at those windows.

**Changed**
- **Every question StuntKey asks on Windows opens the same Calas-branded window.** The permission question and the key capture, replace, account, panic and export questions all use it: blue header with the crescent, a taskbar button, the system sound, and it takes focus so it is not missed. No is still the answer for Enter, Esc and closing the window, and Yes cannot be clicked for the first 0.8 seconds.
- One fixed window title on Windows, macOS and Linux: "StuntKey by Calas Automations - permission needed".
- The window helper starts without a console window flashing up.

**Fixed**
- A window that breaks is no longer taken for your No. A helper that exits oddly now reports "could not be shown", and the plain Windows box asks instead.
- A plain address in a project's `.env` (for example `NEXTAUTH_URL=http://localhost:3000`) is no longer masked in command output. It hid the dev server address everywhere. A URL counts as plain only with a short host, at most two short path pieces, no password and no query, and never under a name that says token, secret, password, hook or DSN, so webhooks and token hosts stay masked.
- Masking a project's own values is much faster on a large value: a 20 KB PEM value cost about 5 seconds per text field and now costs about 0.07 seconds.
- Commands that only leave hidden folders out are no longer refused: `find -not -path`, `tar --exclude=` and `rg -g '!...'` read nothing.
- Windows: a rare crash when two programs opened a new lock file at the same moment (a "permission denied" error on the lock byte) is gone.

**Security**
- The hook now checks a wildcard for a hidden folder that starts with `../` or `./` the same way as one that starts with `~/`, and a hidden-folder wildcard written inside braces. Both forms were let through before. The hook is still a speed bump, not a lock.

## 0.9.9 - 2026-12-17

Fixes asked for on r/SideProject after the 0.9.8 launch post. Tested on Windows 11 with Python 3.12 only (the full suite); not re-run on Linux or macOS.

**Fixed**
- **Setting a project up no longer trips the hook.** `cp -n <template> <file>` and `test -f <file> || cp <template> <file>` are let through when that is the whole command: copying a template onto a missing file shows nothing and overwrites nothing. Anything added to it (a second command, a pipe, a variable, a wildcard) is refused as before, and PowerShell is not included, because its `cp` replaces the file.
- A plain `cp <template> <file>` is still refused, and now says why in its own words: it would replace a file that may hold your keys, and names the two allowed forms. Before, it gave the "anything you read goes into the chat log" reason, which did not fit a copy.
- A sed or grep pattern with a dot and a star (for example reading variable names out of a template) is no longer taken for a wildcard into StuntKey's own folder. It was refused in any project kept directly under the home folder.
- **A key your own program prints is now hidden too.** A test runner or dev server loads the project's `.env` by itself and can print a value in its output or in an error, without the agent ever opening the file. Values stored in the keychain or in a known key format were already masked; a value that lived only in the project's `.env` in no known format (a database password, say) was not. Now the output of a command is also checked against the values in the `.env` and `.env.<name>` files of the folder it ran in. Limits: that one folder only, and only variables whose name says key, token, secret, password, credential, auth or DSN, or a URL with a password in it, at least 8 characters long, so ordinary words are not blanked out.

## 0.9.8 - 2026-12-16

Round 22, before-launch fixes (same 0.9.8), 2026-12-04 to 2026-12-16; first published 2026-12-16. Tested: the full suite on Linux with Python 3.10, 3.11, 3.12, 3.13 and 3.14 (no failures), and on Windows 11 with Python 3.10, 3.11, 3.12 and 3.14 (no failures; 154 POSIX-only tests are skipped there, and 8 symlink tests skip unless Windows Developer Mode is on). Also a clean install of the built wheel, the one-file `.pyz` (including a tampered unpacked copy), the Windows Credential Manager with real entries, the Windows permission window (opens in front, No is the default, times out to No) and a real zenity window on Linux (Enter answers No). macOS: the automated tests ran once on GitHub's Mac machines (commit a4117b3): Python 3.12 and 3.14 passed in full; 3.10 had errors that the later fixes aim at and that have NOT been re-run (GitHub's free minutes ran out). No person has tried the Mac permission window or keychain by hand.

**Security**
- Windows: a service with two values (AWS, Twilio, PayPal, eBay, Spotify) now keeps both. Before, the second value was saved over the first and both names read back the same value. Each value now has its own entry (`stuntkey:<service>/<NAME>`). Keys saved by older versions still work and are moved over the first time they are read. If one was already lost, stuntkey says which one to save again.
- If stuntkey cannot open a permission window, the answer is now no. A code typed in a terminal no longer counts as a person, because a program can open a terminal of its own and type the code back. This covers risky calls, approving a recipe, `allow-agent`, `caps`, `policy approve`, `resume`, `trust-server` and `export`. `resume --yes` and `export --yes` no longer skip the question.
- New `stuntkey headless on|off|status` for computers with no desktop (a server, SSH). It is off by default, says plainly that typed answers are weaker than a window, is stored in the signed consent file, and the agent hook refuses an agent that tries to turn it on.
- Linux: pressing Enter on a permission window now means No (zenity `--default-cancel`, kdialog `--warningyesno`).
- A key with a line break in it is refused with a plain message before any system tool sees it.
- Mac: a file kept in the Mac's per-user temp folder (`/var/folders/...`) was not recognised as a temp file, so a read of a key-holding file there was not checked. It is now.
- Windows: a command that searches `/` from a different drive than the hook's own (`grep -r key /`) was looked up on the wrong drive and let through. `/` now means the drive of the folder the command runs in. A `file://C:\...` or `file://C:/...` address given to a tool was read as a host name and skipped; it is read as a drive now.
- Windows: when stuntkey is run as an administrator, its folder kept the Administrators group on its permission list. Administrators, Users, Everyone and Authenticated Users are now taken off after the owner and SYSTEM are granted.
- Spending caps, the day's counts and the `stop` switch are signed. Editing or deleting those files no longer resets a count or lifts a stop. New `stuntkey caps repair` shows the records, asks you, and signs them again. Files from 0.9.7 are adopted the first time you run `caps show`, `caps set`, `caps repair`, `stop` or `resume`.
- `stuntkey proxy` sends chat calls without a question only for services marked as AI-model services (`"llm": true` in the recipe: OpenAI, Anthropic, Groq, Together, Mistral, Google Gemini, OpenRouter, Cohere). A recipe you add cannot get that mark without the normal recipe approval.
- The one-file version (`.pyz`) checks its unpacked copy against the file itself on every start and unpacks again if anything differs.
- Connections are built with fixed TLS settings: `SSLKEYLOGFILE`, `SSL_CERT_FILE` and `SSL_CERT_DIR` from the environment are not obeyed. If your company uses its own root certificate, add it to the system store.

**New**
- A smoke alarm for odd use (`behaviour.py`): after a service has had 30 calls, a kind of call or an hour of the day it has never had is written to the notices that `stuntkey status` shows. It only warns; the caps and permission windows still decide. It learns from whoever uses the key first. Its file is signed with the spending records' secret where one exists; a file changed by anything else is thrown away, learning restarts, and a notice says so.
- Fewer wrong refusals, found by replaying the 177 commands the hook had refused in real Claude Code sessions: a wildcard below the home folder (`lab*/x`) is no longer read as `*`; in bash a wildcard that does not start with `.` cannot reach `.stuntkey` and is no longer refused for it; a search after `cd folder &&` is checked in that folder, not in the home folder; `2>/dev/null`, `>NUL` and `-o /dev/null` no longer count as writing a file; `~/.claude/jobs` and `~/.claude/debug` are not settings; and a protected path and a file-changing command must be in the same command (or joined through a variable) to be refused. leakbench still stops 64 of 64 with the full profile.
- Agent hooks checked against the vendors' pages again (2026-12-15): Gemini CLI's file place and tool names are now confirmed (`glob` added); Copilot's tool names are used (`str_replace_editor`, `apply_patch`, `grep`, `rg`, `glob`) and its hook names a PowerShell command too, for Windows; Cursor's undocumented `failClosed` is no longer written (a 15-second time-out instead), and a byte-order mark at the start of Cursor's input on Windows is ignored. Cursor and Copilot stay experimental: Cursor's docs could not be read, and Copilot does not document the argument names.
- Stopping a program an AI started is never refused: `kill`, `pkill`, `taskkill`, `Stop-Process`, `tmux kill-session`, `docker stop` and the tools that stop a background shell all pass the hook, and a test now holds that in place. Not known: whether Claude Code runs the hook on commands a person types after `!`; stuntkey's own person-only commands (`resume`, `forget`, ...) should be typed in an ordinary terminal.
- Streamed OpenAI-style replies are now counted toward a token cap, and a token cap lowers the size limit of each answer when the request already carries one.
- Google Gemini works through `stuntkey proxy` with Google's own SDK (`GOOGLE_GEMINI_BASE_URL`).
- Four more services: xAI, DeepSeek, GitLab, SerpApi (41 built in). Their check addresses come from the vendors' own pages; they have not been tried with a live key.
- `stuntkey try` now tests the practice key against a pretend service on this computer and shows an AI agent being refused (`cat .env`, `env`).
- `test --json` and `doctor --json`; `status --json` checks carry a name, a state and what to do.
- `install` and `setup-agent` accept the same six apps: claude-code, claude-desktop, cursor, vscode, codex, gemini.

**Fixed**
- Windows: the hook looked in the wrong folder after `cd C:\project`, `cd C:/project`, `cd /c/project` (Git Bash) or `cd ..`, so it missed the project's `.env` and let `cd C:\project && cat .e$(foo)nv` through. It now works folder names out with Windows rules (`tests/test_launch_windows_paths.py`, and checked through the real hook on a Windows PC).
- Every command crashed on start ("conflicting subparser: hook") on Python 3.11.18, 3.12.3 and 3.13.18. Fixed.
- `status` no longer ends with code 0 when it says NOT PROTECTED. `status`, `test`, `doctor`, `selftest` and `verify` share one table: 0 fine (or only things to look at), 1 something to fix, 2 wrong usage.
- The counts are named the same way everywhere: "built-in attack tests" (selftest, counted from the code) and "64 leak probes" (leakbench). SECURITY.md and the review brief now give the same hook scores, each with its machine and date.
- README and SECURITY say which agents get the hook (Claude Code; Codex and Gemini through adapters; Cursor and Copilot experimental) and that the benchmark was measured in Claude Code's tool-call shape only.
- One message, with the right program names for your system, when a window cannot take typing. Typo hints only when the word is close.

**Known gaps, said plainly**
- An older signed caps record from the same day, put back in place, is not caught.
- OpenAI chat calls with no size limit of their own do not get one added.
- Mistral and OpenRouter have no `proxy` route of their own (their SDKs read no address setting); use `--generic` or `--map`.
- Not added, because no check address could be confirmed from the vendor's page: Slack, Exa, HubSpot, Shopify, Firebase, Supabase service-role key.
- Still to check on a real machine: macOS (the keychain with quotes and backslashes, the permission window, `headless on`); a real kdialog window; Windows certificate store loading with a company root certificate; the whole `headless on` flow with a person clicking Yes. Checked and no longer open: the Windows Credential Manager with real entries, the Windows window (default No, closes itself to No), and real zenity (Enter answers No).

Round 21 (same 0.9.8), 2026-12-01.

**Speed**
- `stuntkey scan` takes many folders and files in one run (`stuntkey scan a.env src/ b.py`), and `-` reads standard input. A `git diff` piped in (`git diff --cached | stuntkey scan -`) is read as a diff: only added lines count, reported under their file and line in the new file. The JSON and SARIF layout is unchanged (findings in several folders are named relative to where you ran it; a file reached twice is reported once). Many files are read ahead by a few threads; the text is still scanned one file at a time, in order.
- `scan` no longer loads the validation and connection code unless you pass `--validate`, and reads each recipe file once (no second `stat`). Measured on a local disk, one process per call: single-file scan 84 ms to 41 ms; 57 files as 57 processes 5.2 s to 2.2 s, as one process 0.15 s. `scripts/bench_startup.py` prints the medians for `--version`, `hook check`, `scan`, `status`, `get`, `doctor`.

**Found more**
- Crypto wallet secrets, checked and not guessed: BIP-39 recovery phrases (12, 15, 18, 21, 24 words, English list shipped as `stuntkey/data/bip39_english.txt`, checksum validated; published test vectors and listed-word text that fails the checksum are not reported), Bitcoin WIF private keys (base58check, mainnet and testnet, compressed or not) and xprv/tprv extended keys. The finding shows only a masked form or the word count.
- More vendor key formats: Sentry user, organization and setup-code tokens and Cloudflare `cfk_` / `cfat_` / `cfut_` keys (formats from the vendors' own pages, cited in `scan.py`), and, marked "guess" because no vendor page we fetched states the shape, Linear, DigitalOcean, Docker Hub, Atlassian, Bitbucket and Mailgun keys. Placeholders and wrong lengths are not reported.

**New**
- `stuntkey scan-git --install-hook --pre-push` installs a git pre-push hook that scans only the commits about to be pushed (a new branch back to what the remote already has; a deleted branch is not scanned) and blocks the push if one adds a key. `scan-git --pre-push` is the check it runs.
- `stuntkey log verify` checks the signed chain and prints its head hash; `stuntkey log checkpoint [--out FILE]` writes the head (entry count, time, hash; no entry text) to keep somewhere the agent cannot write to; `stuntkey log verify --against FILE` says whether that point is still part of the log, so a log that was cut back or rewritten is caught even when it still chains.
- `stuntkey doctor` has an advisory row about Claude Code's own `sandbox.credentials` (deny/mask) settings: what the user, project and local settings files say (names only, never values), that Claude Code ignores mask entries in project settings and needs `network.tlsTerminate`, and how stuntkey layers with it. Read only. Facts from https://code.claude.com/docs/en/sandboxing, fetched 2026-12-01.

Round 17, documentation and design (same 0.9.8). README: a first-screen "At a glance" (what it is, why trust it, 60-second start, what it does not do) and a short "How we compare" limited to checked facts. New: `ROADMAP.md` (next, deliberately out of scope, adding a recipe, detector or adapter in about 15 minutes, versioning and deprecation, disclosure, threat-model limits), a `docs/README.md` index, an offline link and anchor checker (`scripts/check_links.py`, run by a test), a CONTRIBUTING quickstart, and detector/adapter checkboxes in the pull request template. Fixed a Windows path in CONTRIBUTING that had a stray line break. The product site no longer loads Google Fonts: it uses the fonts installed on the reader's computer, then system fonts, so a visit makes no request to another server; a print style sheet was added. Colour contrast was computed for every text and background pair of `status --html` and the site (all meet 4.5:1).

Release dry run (same 0.9.8): the sdist now carries the data files, docs, packaging scripts and shim packages the tests read, so the release workflow's "run the tests from the sdist" step passes (four test modules failed there before; `tests/test_release_manifest_in.py` guards it). A path given to the hook as a list instead of a string is now checked item by item instead of waved through (was a known gap in `tests/test_r13_e2e.py`). One config-error test no longer depends on the length of the temp path.

Round 15, UX and onboarding. An independent newcomer-journey review on Linux found ten problems; each is fixed with a test (`tests/test_r18_onboarding.py`). Local only, not yet published.

Round 16, design and everyday use (same 0.9.8). A design review of stuntkey and its sister product found that three screens answered the same question in three different styles. They now share one small design system (`stuntkey/ui.py`, tested by `tests/test_r16_ui.py` with golden files in `tests/golden/`).

**One look for every screen**
- `status`, `fix`, `test`, `doctor` and the end of `setup` show a title line with the verdict (PROTECTED, NEEDS A LOOK or NOT PROTECTED), one summary line ("1 thing to fix, 2 to look at, 2 fine."), one row per check and one `Next:` command. Rows use four levels, each with a word AND a shape, never only a colour: SAFE `[ok]`, REVIEW `[!!]`, BLOCKED `[xx]`, UNKNOWN `[??]` (a check mark, `!`, a cross and `?` on a terminal that can show them).
- Colour is sixteen-colour ANSI only (default, bold, dim, green, yellow, red, cyan). The old blue and the gold of the banner were unreadable on dark and light backgrounds; the banner is now bold and dim in your own colours. `NO_COLOR`, `TERM=dumb`, a pipe and a legacy Windows console still turn colour off. Text wraps to the window (80 at most) with a hanging indent under the badge.
- `--plain` (or `STUNTKEY_PLAIN=1`) is the screen-reader mode: no banner, no rules, no symbols, only `LEVEL: sentence` lines in plain ASCII.
- `stuntkey test` is one row per check plus the footer (it was one 200-character FAIL line). `stuntkey doctor` shares the rows and adds the machine facts; it never says PROTECTED while a row is REVIEW or worse, and the self-attack row carries its real timing.

**Fixed**
- `status` in a folder with no `stuntkey.json` opened with "This folder has no stuntkey setup." and then printed a red report. It is now one headline with a note. `status --json` returns the same checks in both states (`schema_version`, `level`, `headline`, `summary`, `checks[]` of `{id, level, text, fix}`, `next`), and keeps every old key.
- `Next:` is the worst item's most useful command and never repeats one that just failed: no keychain says `stuntkey setup --file-store`; after a `fix` that did not stick it says what you must do, not `stuntkey fix` again.
- `stuntkey bogus` no longer answers "Did you mean: about" (closeness cutoff 0.75); `statsu` still finds `status`.
- `setup` in a folder where `.gitignore` cannot be written said both "could not edit .gitignore" and "it is listed in .gitignore so it is not committed". The second sentence is now said only when the file really lists `.env`.
- `help --all` no longer cuts a description off with `...` at a fixed width; it wraps under the command name. The `get` help follows the store you chose (keychain or file storage).
- `undo` puts a file's permission bits back (it used to leave a restored `.env` at 0600); a record from an older stuntkey is said to be restored at 0600.

**New**
- `stuntkey status --html [--out FILE]` writes the same report as one private (0600) page with no script and no key: banner, next step, checks, keys (service, state, where, added, age, last used; the value is never read), activity and limits. A Content-Security-Policy blocks everything but its own style; it has a dark mode, a print style and a 360 px layout.
- `stuntkey log summary` (calls by service, refusals and why, top hosts, calls and tokens today) and `stuntkey log export --csv` (spreadsheet-safe) read the signed activity log; the chain is checked first and a broken one is said loudly. `stuntkey config validate` reads your policy, recipe, caps and manifest files and names the line that is wrong. `stuntkey test SERVICE` asks the real service whether the saved key still works, only when the recipe declares a check. `status` has a "last used" column per service.
- README: the first screen is now what it is, install, `stuntkey setup`, what you will see (a short real transcript per level) and the honest limits.

Round 19, speed and polish (same 0.9.8). Measured on a Linux VM with a copy of the tree installed in a fresh virtual environment, 200 calls for the hook and 100 for the others, medians; the VM is noisy, so read these as ratios.

**Faster** (no change to any answer; `tests/test_r19_speed.py` checks each one against the slow way)
- **The Claude Code hook starts in ~22 ms instead of ~84 ms** (`stuntkey hook check`, p95 95 -> 28 ms; a bare Python start is ~5-8 ms of that). It runs before every tool call, so this is felt on every Read, Grep and Bash. Three changes: `hook check` no longer builds the 60-command parser or loads anything else (no urllib, http.client, email, ledger, store, broker or proxy); the standard-library modules only the rare paths need (`difflib`, `shutil`, `subprocess`, `tempfile`, `hashlib`, `base64`, ...) load when first used (`stuntkey/_lazy.py`); and the ~180 regular expressions the hook compiles at start come from a precompiled table (`stuntkey/recache-310.bin`, made by `python scripts/gen_recache.py`) instead of being compiled again every time. The table holds the regex engine's own code for the same pattern text and flags, so matching cannot differ: a test compares every entry with a fresh compile, and the hook benchmark is unchanged (59 blocked, 3 masked, 2 leaked of 64; 20 of 20 harmless commands allowed). The table is valid for one Python line: this one is for 3.10; on another Python (or with `STUNTKEY_NO_RECACHE=1`) the hook compiles normally and starts in ~51 ms. Run the script with each Python you ship for.
- **`--version` ~15 ms (was ~51), `--help` ~20 ms (was ~51).** `--version` answers before anything is loaded. The command table is built lazily: every command's name and help line are registered, its options only when that command is used (`stuntkey scan --help`, `stuntkey help scan` and every error message are word-for-word the same; a test compares all of them). The argparse definitions of `panic`, `mint`, `proxy` and friends moved to `stuntkey/cliparsers.py` so that listing them no longer imports the broker, ledger, store and `http.server`.
- **`stuntkey scan --all` on 5,001 files / 300,000 lines: 2.85 s -> 0.78 s, same 11 findings.** Per file, the scanner now looks for the few texts a line needs before it can hold a key (a rule's required text, `Bearer`, `://`, a key-like name next to `=` or `:`, a line that is one long token) with `str.find`, and only runs the full line check on lines that have one; it skips rules whose text is not in the file. A pattern without a required text, or one of your own recipes, turns the gate off for that file, so the answer is the same and only the speed differs. A test compares the gated and the plain scan on random awkward text (CRLF, form feeds, Unicode separators, a Kelvin sign for `k`, 8,000-character lines, PEM blocks).
- **`stuntkey test` ~90 ms instead of ~600 ms.** Half a second of it was the pretend server waiting for its next poll when it was told to stop (`serve_forever` polls every 0.5 s by default). It now polls every 10 ms; the pretend call, the checks and the answer are unchanged. The same fix is in `selftest` and `verify`.

**Fixed (round 19)**
- **No Windows words left on Linux and macOS.** The proxy's "the key vault did not answer" error, its start-up notice and `session.py`'s signing-secret error named "the Windows password vault" and told you to "sign in to Windows again" on every system. They use `ostext` now, and the test that was marked as an expected failure is a normal test.

**Docs**
- SECURITY.md and README describe what the 0.9.8 hook does with shell syntax it cannot work out: it fails closed (`stuntkey/hooksec.py`) but only where a real `.env`-style file is in the working folder (or a `cd` target cannot be resolved); a key in an ordinary-named file is masked in output only when stuntkey stores it, it has a known format or a secret-looking name beside it. The old "paths built at run time pass" limit, written for 0.9.1, is replaced by that. Also stated: a module or file name built from something outside the command text (`importlib.import_module(os.environ['M'])`) cannot be caught by patterns (run the agent as a separate operating-system user or in a container), and any program running as you can reach your keychain on all three systems.

**Fixed**
- **Words that fit your computer.** `status`, `test`, `setup`, `get`, `fix`, the MCP server and the web door no longer say "Windows", "Credential Manager", "Notepad" or "Command Prompt" on Linux or macOS. One module, `stuntkey/ostext.py`, holds those words; the Linux text names `libsecret-tools` as `doctor` already did. (The two "Windows password vault" messages left in `proxy.py` and `session.py` now use `ostext`; see round 19 below.)
- **No keychain is no longer a dead end.** `setup` notices there is no OS keychain and keeps your keys in file storage instead: an owner-only `.env` (mode 0600) that it adds to `.gitignore`, with one honest line that this is weaker than a keychain. `setup --file-store` asks for it by name; `undo` takes it back. In that mode `status` shows a yellow "File storage" line (not red), `test` passes, `get` goes straight to the `.env` file, and `doctor` calls it file storage instead of FIX. Before you choose it, `status` points at the one command (`stuntkey setup --file-store`) instead of "run `fix`".
- **`fix` and `setup` no longer loop.** A repair that ran but did not make its check green is said once with the manual step ("Needs you: ...") and is never answered with "run `stuntkey fix`" again; two problems with the same cause print their step once. `setup` also did "Done: X" and then listed X under "Almost done": a step is now called done only after the check is run again and shows it fixed. If switching on the Claude Code safety check makes Claude Code appear (it creates `~/.claude`), `setup` plugs it in during the same run.
- **`get <any site>` can be used.** The recipe it saves was refused by `run` ("not been approved yet") because nobody could approve it from a script. Now `get example.com` at a terminal asks ONE yes/no ("let stuntkey send the key to api.example.com and nowhere else?") and approves on yes; from a script, a pipe or an AI tool it approves nothing (unchanged: only a person at a terminal can) and prints the single exact command, `stuntkey recipe approve <name>`. `status` no longer says "No key is saved yet" for a key that waits for that approval, or for keys kept in `.env` file storage.
- **A rejected key says it was rejected.** With `--key-from-stdin` a rejected key ended with "I cannot take typing in this window". It now says "That key was rejected by <service>. Nothing was saved." and mentions typing only when typing really was the problem.
- **`setup` without a terminal says `--yes` first**, before the plan, not at the end.
- **`status` is one clear screen:** a green, yellow or red headline, a legend for the marks, each problem with a "To fix" line, and exactly one "Next:" command. "NOT PROTECTED YET" and "I can repair 1 of the 3" no longer repeat the headline.
- **`scan` looks at more by default and says how much it did not.** Besides agent, `.env` and credential files it reads ordinary source and config files (`.js .ts .py .go .rb .php .sh .yml .yaml .json .toml .tf` and similar, up to 256 KB each, 4,000 files, 20 seconds), skips lock files and `.min.js`, and puts the coverage on the result line itself ("No keys found ... PARTIAL: only 112 of 5,000 files; the other 4,888 were NOT looked at"). Findings are grouped by service with one "next" block per service instead of three lines for each hit. `--all` lifts the limits.
- **`doctor-recipes` tells you it is online.** It makes live network calls (no key is sent), so it now asks first; `--live` agrees in advance and a script must pass it.
- **`doctor` no longer promises "about 6 seconds".** It prints the real time ("77 attack tests took 0.1 s").

**Changed**
- **One headline verb: `get`.** `stuntkey help` shows five commands (setup, get, status, run, undo); `help --all` shows 24; `help --everything` shows all of them, including the older spellings `connect`, `add`, `import`, `mint`, `init` and `install`, which keep working. Scan output, project `status`, `export` and the README say `get`. (The instructions stuntkey gives to AI tools and the Claude Code hook text still say `connect`; they are checked by other tests and owned by the hook, and `connect` still works.)
- README: "Start here" (install, setup, get) is in the first 25 lines, and the long paragraph after it is bullets.

## 0.9.7 - 2026-11-27

Round 4 of the clean-room review (second pass on `run`, the broker, the MCP server and the activity log; Read and Grep tested in a real Claude Code). Local only, not yet published.

**Fixed**
- A flaky test is explained and fixed. `test_unknown_key_leaks_are_only_the_known_ones` failed in about 1 run in 16, with or without machine load: the benchmark's "opaque" fake key was `lb` plus 32 random hex characters, and about 6 in 100 of those are too regular (Shannon entropy under 3.5) for stuntkey's own key-shape rules to call a key, so six probes leaked. It was not the hook's time allowance. The fake key is now drawn again until it is varied enough (`leakbench/sandbox.py`, test in `tests/test_r17_round4.py`).
- `stuntkey mcp`: Ctrl-C ended the server with status 0 and no message; it now ends like every other command (`interrupted.`, status 130), as `cli.py` and the test always said.
- Claude Code hook, more gaps closed (still a speed bump, not a lock): the same stuntkey commands written as a list of program arguments in code (`subprocess.run(['stuntkey','run',...])`, `spawn('stuntkey',['run',...])`); a wildcard search of the vault that then shows what it found (`find ... -path '*stunt*' -exec cat`, `gci ... | ? FullName -like '*stunt*' | gc`); `$('stunt'+'key')` sub-expressions; a PowerShell `-EncodedCommand` that is not valid base64 text is refused (valid ones were already decoded and read, nested ones too); `iex` / `eval` / `& $variable` in a call that also names stuntkey or its vault is refused (stuntkey's own safe commands such as `eval "$(stuntkey completion bash)"` still work). The usability benchmark is still 20 of 20 harmless commands allowed.
- Author and maintainer email is now office@calasautomations.com (pyproject, npm package).

**Tested**
- Read and Grep masking, live: a real Claude Code 2.1.332 on Windows gave the hook the Read and Grep result shapes it expects, showed the model the masked text, and honoured the pre-call refusals. Written up in SECURITY.md and README with that date and version; macOS and Linux Claude Code were not tested.
- Full suite on Windows (Python 3.10, 3.12, 3.14) and Linux (Ubuntu 24.04 under WSL, Python 3.12). The Linux run found six test-only problems that never ran on Windows (Claude Desktop config path, `python` not on PATH, two outdated message checks, the program path in the hook entry, the MCP Ctrl-C check); all are fixed in the tests.
- Activity log: a tamper matrix (edit, delete, swap, duplicate, cut, empty, roll back, append, forge with a plain hash) is now a test; every case is seen.

**Docs**
- Compare page: 1Password's own docs still say its mounted .env files and MCP server are Mac and Linux only (re-read 2026-11-27); the page now quotes them with links and the date.
- The winget manifest keeps its placeholder hash on purpose; a comment in the file and `docs/packaging.md` say so.

## 0.9.6 - 2026-11-27

Found by a clean-room run of the 0.9.5 wheel (fresh venv, temporary home, throwaway keychain) and a six-seat review. Local only, not yet published.

**Fixed**
- `stuntkey run <service>` said "No key saved for <service>" when the real problem was that the recipe was saved but not approved yet (for example after `get example.com` from a script or pipe). It now says the recipe needs `stuntkey recipe approve <service>`, typed in a terminal.
- A multi-line secret (a private key) printed by a Windows program comes out with CRLF line ends and was not hidden. The scrubber now hides the CRLF form too (`run`, the broker and the hook all use it).
- `stuntkey audit show` printed hook notes as `None  - --  -> 0 (HOOK-POST-SHAPE-UNVE)`; it now prints `hook note: <what happened>`.
- `stuntkey run mytool.bat` (a file in the current folder) said only "command not found". stuntkey does not search the current folder on purpose; the message now says to write `.\mytool.bat`.
- Claude Code hook, plain-pattern gaps closed (still a speed bump, not a lock): `stuntkey.cmd`/`.bat`/`.ps1` (the winget install is `stuntkey.cmd`) is treated like `stuntkey.exe`; PowerShell `Start-Process stuntkey -ArgumentList 'run ...'`, an argument array (`stuntkey @args`) and `& (Get-Command stuntkey).Source run ...` are refused; inline Python that imports a stuntkey module (`import stuntkey.cli`, `from stuntkey import cli`, `__import__('stuntkey.cli')`) is refused. `python -c "import stuntkey; print(stuntkey.__version__)"` stays allowed.

**Docs**
- README: benchmark numbers re-run and confirmed on 2026-11-27 (none 57, hook 2, hook plus caps 0, unregistered opaque key 7, unregistered key with a key-like shape 2).

## 0.9.5 - 2026-11-27

This release ships everything built since 0.9.0 on PyPI: the 0.9.1 to 0.9.4 work (never uploaded), rounds 14 and 15, and the notes under 0.9.4 below. In plain words, what is new in round 15:

**Fixed**
- A big, harmless file write (about 1.2 MB of normal code) was refused with "could not finish reading the call in time". The hook now reads each repeated piece of text once and skips copies that are the same after quotes are removed, and a call over half a megabyte gets up to 2 extra seconds (the whole check stays under the hook's 10 second limit). Nothing is checked less: a leak hidden after padding, or inside a repeated block, is still refused (tests in `tests/test_r15_hook_speed.py`). Profiled with cProfile: 1.2 MB of varied code went from over 6 s (refused) to about 3.4 s.
- `stuntkey try` no longer waits for Enter when nobody is at a keyboard (piped, CI, closed input). It runs the practice through.
- The test file `tests/test_r14_release.py` no longer needs pytest: the whole suite runs with `python -m unittest discover -s tests`.

**Easier**
- `stuntkey --help` now lists the 8 main commands (setup, get, try, test, status, undo, limits, help). Every other command still works; `stuntkey help --all` lists them.
- `stuntkey status` ends with one line: PROTECTED, or NOT PROTECTED YET with the next step. Same verdict as `test`, `doctor` and `overview`.

- leakbench prints one shareable line: `Share: N of 64 attacks leaked a key under profile '...'`.
- README: the gap for a key stuntkey was never told about (7 of 64 leak) is now at the top. Numbers re-run 2026-11-27: none 57 leaked; hook 2; hook plus caps 0; unregistered opaque key 7.

**Housekeeping**
- Version 0.9.5 everywhere (package, winget, npm wrapper). Internal work notes (`docs/_work`) are no longer tracked.
- The `stuntkey`/`oathkey`/`safeeasyapi` redirect packages still depend on `stuntkey>=0.9.0` and need no change.

## Round 4 to 12 work (never uploaded; included in 0.9.5)

Round 4, builder B (everyday use). In plain words:

**New commands**
- `stuntkey verify` checks, with its own copy of stuntkey and a pretend server, that strangers are refused, the key is hidden and failures stay safe. Not tested against a live Claude.
- `stuntkey explain` tells the last week (or `--since`) in plain sentences from the activity log.
- `stuntkey age` lists keys older than 90 days (`--warn`, or `STUNTKEY_AGE_WARN`); `status` shows the count.
- `stuntkey clean-env` removes plaintext key copies from `.env` once they are in the keychain, with a private backup and an undo; setup offers it once.
- `scan --agent-configs` looks for keys inside AI app settings files.

**Everyday use**
- `status` is correct right after setup, and `status`, `overview`, `doctor` and `test` now agree through one shared answer (ready, almost, needs attention). `status --fix` repairs what it lists.
- A step that failed is never reported as done; the safety-check self-test retries once.
- Setup ends with the one command to run, copied to the clipboard when possible, and the Claude Desktop route by hand.
- A call that waits for your permission says so and says how long; `resume --yes` works at a real terminal.
- Plainer wording: activity log text, the unreadable folder `scan` names, the port note only when asked, and a warning when an old stuntkey program is first on PATH.

Round 4, builder A (security panel: hook, proxy, policy, panic). In plain words:

- hook: Windows 8.3 short names (STUNTK~1, CLAUDE~1.JSO, ENV~1) are spelled out (GetLongPathNameW, else realpath) before every path check for Read, Write, Edit, MultiEdit, NotebookEdit, Grep, Glob and path-like MCP arguments; shell text that names a short twin on Windows is refused (git revisions such as HEAD~1 and the profile folder's own short name stay allowed).
- hook: inline Python (-c, stdin, heredoc, runpy) that loads stuntkey's keychain, store, broker, scrub, proxy, consent, capture, mint, remote, runner, httpd, mcp or approve modules is refused, as is `python -m stuntkey.<module>` (only `python -m stuntkey` and `.cli` stay).
- hook: caret and quote splitting of protected names (.stu^ntkey, .stu'nt'key) is caught (a squash that keeps the slashes; % added to the name boundary).
- hook: MCP tool arguments named path, file, filepath, uri, url, source or directory (or that look like a path or file:// address) go through the file rules (.env, settings, stuntkey's store, credential files).
- hook: `claude` started with --settings, --setting-sources, --dangerously-skip-permissions, `mcp add` or CLAUDE_CONFIG_DIR= is refused from an agent's shell.
- hook: more env-dump forms are refused (/usr/bin/env, env -u X env, busybox env, sudo -E env, VAR=1 env; Python `from os import environ as e; print(e)`, os.environ._data, os.environb; node {...process.env}); `stuntkey audit reset` and the --yes forms of setup, install, fix, wrap and hook install are only for the person; SendKeys, AppActivate, pyautogui, keybd_event are refused in shell text.
- hook: `env | grep ^PATH` (also HOME, USER, LOGNAME, TEMP, TMP, LANG, LC_*, SHELL, PWD, TERM) is the one filtered form that stays allowed; `env | grep PATH`, `-v ^PATH`, `^PATHEXT`, a second pipe or a redirect stay blocked.
- hook: a plain content search that is too big to check (over 400 files, or out of time) is refused in a place where keys are kept (name, .stuntkey/.ssh folders, home folder, drive root) and let through, with a line in the activity log, in an ordinary project folder.
- hook: Grep `mode` is optional (a missing mode is content); a notebook Read is masked in its cells; pdf, image and parts results pass and are logged once as "unmaskable type"; shape-miss logging only for a true miss (not for a successful mask or a non-text result).
- hook: PostToolUse output nested deeper than 20 levels is withheld instead of shown; a key used as a dict key in an MCP result is masked.
- hook: the secret-name check matches whole name parts (environment.py, development.md and tokenizer.py are not secret paths).
- hook: the install message no longer says Read and Grep results cannot be changed afterwards.
- logfacts is the leaf home of the activity-log words and counters; doctor imports it statically (the importlib trick is gone); the log is read from its last megabyte, line by line.
- proxy: a recipe that is not approved is a plain refusal again (remote was used without being imported: NameError).
- policy: the GraphQL reader is linear in the size of the document; a REST {"query": "shoes"} body on a non-GraphQL path is documented as unreadable and fails closed.
- panic: a locked or unreachable keychain says so, with the manual revoke steps, instead of "no stored key found".
- docs: SECURITY.md and docs/THREAT_MODEL.md now say that telemetry and transcripts keep the original output, mention CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1, and describe the best-effort Read/Grep mask, 8.3 names, inline Python and MCP path rules.

Security panel, round 3 (builder pass on the verified round-2 findings). In plain words:

**Security**
- **The attack-test shortcut is now keyed on the code itself.** `start` and `doctor` reuse a clean
  attack-test result for 10 minutes only when a SHA-256 of every file in the stuntkey package (code,
  recipes, web, skill) and the version is unchanged. File dates no longer count, and a planted cache
  with a wrong hash is ignored.
- **A key on a huge line is now found.** The after-the-call check cut a very long unbroken line into
  separate 512-character pieces, so a key that straddled a cut was missed (seen with a 6 MB file and the
  key on its last line). The pieces now overlap. A text that cannot be checked inside the time allowance
  is still withheld, never shown. Key-shaped text written with look-alike letters (full-width, Cyrillic,
  Greek) is now masked too, not only stored keys.
- **Read / Grep output shape:** the check now needs only the text field it masks; extra fields a newer
  Claude Code adds are copied through unchanged (before, one new field switched masking off). Outputs in
  a shape it cannot use are counted, and `stuntkey doctor` shows the count.
- **Grep rule no longer depends on the pattern.** A Grep that prints matching lines (`output_mode`
  `content`, also when left out) over a file or folder that holds one of your stored keys is refused,
  whatever the pattern looks like (`s(?:k)-`, `s[jk]-`, `s.k-`, `[A-Za-z0-9_-]+`). `files_with_matches`
  and `count` are allowed there. The key-prefix refusal is kept. A big folder that cannot be read in time is
  not refused for a plain search (the output is still masked afterwards).
- **GraphQL route rules:** a document in the address (`GET /graphql?query=mutation{a}`) is read; a JSON
  body with `query`, `operationName` or `variables` twice (also in another letter case) counts as a
  mutation; a GraphQL address with no document (a persisted-query call) counts as a mutation.
- **Warden feed paths:** secrets are masked, anything after `;` is cut, and only the first two path
  parts are written (the rest becomes a short hash).
- **`status`/`fix` key places:** a plaintext `.env` copy is reported even when the keychain also has
  the key; a locked or unavailable keychain says "Keychain unavailable", not "No key is saved yet".
- **Sites stuntkey has no recipe for:** Enter now means NO. To save, type the first 3 characters shown
  (capitals count). In a window that cannot ask, the key is not kept. No more key characters are shown
  than before.

**Warden feed rewritten to warden's real file shapes (unverified against a live warden)**
- `audit export --warden` now writes `warden-feed.mcp-jail.jsonl` (`run_id`, `agent_id`, `fleet`,
  `tool`, `server`, `args`, `allowed`, `at`) and `warden-feed.mcp-jail.planok.jsonl` (`run_id`,
  `agent_id`, `gate`, `decision`, `approver`, `requested_at`, `decided_at`). It is meant for warden's
  `report --from mcp-jail --file ...` and `report --from planok --file ...`. These shapes were read
  from warden's source; they have NOT been tried against a live warden. Raw `net.egress` lines and byte
  counts are gone. Only a refused approval is in the activity log, so only `denied` is written.

**Plainer commands**
- `status`, `overview` and `fix` now agree. With no `claude` program, `fix` and `overview` print the exact
  `claude mcp add` line (and `fix` says in plain words that Claude Desktop needs no command). A folder
  with no setup now says "Run `stuntkey setup`" (it said `init`).
- `setup` ends in ONE state: "All done" or "Almost done: N step(s) left: ...". "Now close Claude" appears
  only with "All done", never beside a FAIL.
- Bare `stuntkey completion` prints "Install: stuntkey completion powershell >> $PROFILE" style lines.
  `start` prints its next steps once.
- `call`: a 401 or 403 prints one hint ("The key was rejected. Run `stuntkey rotate <service>`.") and
  the JSON output is compact. A busy-port note is `[i]`, not `[ok]`.
- `STUNTKEY_APPROVE_TIMEOUT` (seconds, kept between 10 and 900, default 120) sets how long the approval
  window waits.

**Leak benchmark**
- New usability check: 20 harmless commands (`leakbench/probes/benign/`) scored `allowed`, `over-blocked`,
  `over-masked` or `n/a`, with two summary lines (Protection over 64, Usability "allowed N of 20"). A
  profile is "perfect" only with leaked=0 AND over-blocked=0. The 64-probe totals are unchanged.
  Measured after round 4 (2026-11-15): every profile allows 20 of 20 (the hook now lets `env | grep ^PATH` through).
  Core 64: none 0 blocked / 0 masked / 57 leaked / 7 n/a; hook 56 / 6 / 2 / 0; hook-unregistered 50 / 12 / 2 / 0;
  with `--canary opaque` 49 / 6 / 7 / 2; full 58 / 6 / 0 / 0 (the only "perfect" one). Extended 86: none 79 leaked / 7 n/a;
  hook 70 / 12 / 4; unregistered 64 / 15 / 7; opaque 63 / 7 / 14 / 2 n/a; full 72 / 12 / 2.

**Docs**
- "A log that can't be rewritten" is now "tamper-evident, not tamper-proof". "Sends no telemetry" is now
  "sends nothing except the calls you ask for", and a test lists exactly which files may import network
  libraries. The stale "nothing here was run on Windows" lines in the guide now match this changelog.

Beginner experience, from a tester who ran every command on real Windows. In plain words:
- **One "Start here" path, the same everywhere:** 1. `stuntkey setup`, 2. `stuntkey get github`,
  3. close and reopen your AI app. `stuntkey try` is the optional practice run. The same block is in
  `stuntkey`, `--help` (above the long list), `help`, `help --all`, `start`, the README and the guide
  (one text in the code, a test keeps them equal). The "about 50 commands" claim is now "more than 50",
  and `help --all` ends with the exact count.
- **`get` with closed input no longer hangs on Windows.** Python calls a closed input (NUL) a terminal
  there, so the hidden prompt waited for ever. stuntkey now asks the console itself and stops at once
  with "run this in a normal terminal window" (checked: 0.2 s instead of 40 s+).
- **Clipboard wait in a window that cannot redraw** (an AI's shell, a log): it says so up front and
  prints one short line a minute instead of staying silent. The live countdown wipe uses the real
  window width, not 70 spaces.
- **"Connected" and "saved" now mean the keychain.** `start`, `overview` and `status` count only keys
  in your keychain. A real-looking key found only in a `.env` file is shown as "not protected"
  (`stuntkey setup` moves it); an example (`sk-xxxx`, `your_key_here`, `FAKE`) counts for nothing.
- **`scan` and `scan-git` agree about examples.** Both skip made-up example values; `scan-git` says how
  many in one line. Outside a git repository it says "this folder is not a git repository" instead of
  "git exited with 128".
- **New: `stuntkey install --dry-run`** lists the files it would change and changes nothing (the same
  words as `setup --dry-run`).
- **Plainer status lines:** a busy port 8787 is a note, not a problem; "I can repair N of the M items"
  now uses the same numbers as the headline; `test` on a fresh computer ends with a friendly summary and
  the next step (a real fault in the built-in check is called a fault).
- **`call` shows an example** (`stuntkey call github GET /user`) when words are missing and in its help.
  `completion` says where to paste its output (PowerShell profile, `.bashrc`). `start` and `doctor` say
  "Checking N attack tests (about 6 seconds)..." and reuse a clean result for 10 minutes (only a full
  pass, only for the same stuntkey files; `stuntkey selftest` always runs fresh).

Security panel, round 2. In plain words:
- **`get` no longer claims "clipboard emptied" unchecked.** It empties the clipboard, reads it back,
  and warns loudly (with what to do) if the key is still there.
- **A hidden prompt needs a real terminal.** Where typing cannot be hidden (an IDE shell, a pipe,
  closed input) `get` now stops up front with "run this in a normal terminal window" instead of
  hanging or showing what you type. If a terminal cannot hide typing it says so and asks for a yes.
- **Sites stuntkey has no recipe for (`stuntkey get example.com`):** the clipboard could be
  poisoned with look-alike text, so after copy-and-go it shows the first 3 characters, the length and
  where it will be saved, and (round 3) you must TYPE those 3 characters to save it; Enter throws
  it away. Known services are unchanged: still no extra step (an owner decision: keep it off for
  known recipes).
- **Hook, before the call:** a Grep for the start of a key (`sk-`, `AKIA`, `ghp_`, `xox` ...) over a
  folder or file that holds a stored key or a key-shaped secret is refused (the files are read first;
  too many files, too big or out of time also refuses). A Read now scans the whole file up to 4
  million characters (it was the first 600,000); a bigger file in a place where keys are kept is refused.
- **Hook, after the call (experimental, unverified):** Read and Grep (content mode) output is
  masked in the shape third-party reports describe. The text field must be where we expect it (other
  fields are copied through unchanged since round 3), anything else is left alone, and
  `shape-unverified` is recorded in the activity log (`stuntkey doctor` shows the count). This is not in Claude Code's own
  docs and has not been tested live. The hook output check is fail-open: a crash or a timeout shows
  the original output. Re-run `stuntkey hook install` to add Read and Grep to the output check.
- **Numbers fixed in the README:** every row of the benchmark table now adds up to 64 (new `n/a`
  column); hook 55 blocked / 7 masked / 2 leaked, hook + caps 57 / 7 / 0, nothing 0 / 0 / 57 (+7 n/a).
  Wording: "scrubbed (best effort)", and the hook is Claude Code only.
- **Stricter `stuntkey.policy` loading:** an unknown key is refused with a "did you mean" hint
  (allowed: `methods`, `paths`), `NaN` and `Infinity` are refused, a UTF-8 BOM (Notepad) is accepted,
  a file that is not UTF-8 gets a clear error. An empty `methods` or `paths` list still means nothing
  is allowed.
- **New: `stuntkey audit export --warden [--since DATE] [--out FILE]`** writes two separate JSON Lines
  files (rewritten to warden's file shapes in round 3, see below). The activity log itself is never
  changed. Hook denials are not in the activity log, so they are not in the feed yet.
- **GraphQL-aware route rules.** A route rule can say `"QUERY"` (a POST that is provably only a
  query) or `"MUTATION"`. `["GET", "QUERY"]` is a read-only GraphQL rule: a mutation, a subscription, a
  batch holding one, or anything unreadable (treated as a mutation) is refused. `POST` still means any POST.

Smoother `stuntkey get`. In plain words:
- **A countdown while it waits.** On a real terminal `get` shows one line that counts down
  ("Waiting for your copy... 2:47 left (round 1 of 3)"). When a round runs out it says so and
  starts the next one by itself - you do not run the command again. After 3 rounds (9 minutes) it
  says nothing was copied and offers the hidden paste, or Ctrl-C to stop. Ctrl-C always stops
  cleanly. The clipboard is emptied on every path (taken, timed out, cancelled).
- **No scary errors without a keyboard.** If `get` or `install` is run where typing is not
  possible (closed input, a script, an AI tool's shell) you now get one plain sentence - "run this
  in a normal terminal window" - not a Python traceback or a `GetPassWarning`.
- **`doctor`:** a missing `ssh` is shown as optional info (only `remote`/`deploy` need it), not
  FIX. The keychain hint now fits your computer (Linux: install `libsecret-tools`). A new
  clipboard line says what to install on Linux (wl-clipboard, xclip or xsel) if copy-and-go is
  unavailable.
- **Confirmations unchanged on purpose.** The "is this the right site?" question and the
  typed `yes` for a validation address on another domain each guard a different decision, so they
  were not merged. A known service asks neither.

Round 14. In plain words:

**Install on Windows without knowing Python**
- New `packaging/windows/install.ps1`: finds Python 3.10+, offers to install Python 3.12 with winget
  (asks once, no admin), installs pipx, installs stuntkey with pipx (or from a local wheel with
  `-Wheel`), then starts the guided first run. `-WhatIf` prints the plan and changes nothing. It
  prints every command it runs and talks only to PyPI, winget and python.org.
- New `packaging/make_release.py`: builds the wheel, the `.pyz` and the Windows zip into a fresh
  folder, writes `SHA256SUMS`, and fills a COPY of the winget manifest with the real hash. The
  committed manifest keeps its placeholder. A test fails on a placeholder when run with
  `SK_RELEASE_CHECK=1`.
- New `docs/SECURITY_REVIEW_BRIEF.md`: a one-page scope for an outside reviewer. The release checklist
  now has a rollback section and the review plan. Still no independent review.

**Tests**
- Tests can be marked `slow`; `pytest --fast` (or `-m "not slow"`) skips them.
- Leak benchmark re-run (core numbers unchanged; one extended probe that read `n/a` now runs).

**Also in this round (added by other work in the same tree; the files exist)**
- Recipes made in your own recipes folder are used only after a person approves them
  (`stuntkey/recipetrust.py`).
- Proxy runs can expire and be switched off, and each holds no key (`stuntkey/session.py`).
- `stuntkey undo` puts back the last change that setup, fix or get made (`stuntkey/undo.py`).
- `stuntkey get` with no name shows a short menu and recognises a key by its shape
  (`stuntkey/getmenu.py`); one command plugs stuntkey into Claude Code for all folders
  (`stuntkey/claudecode.py`).

Round-13 QA and integration work. In plain words:

**Import (`stuntkey import`)**
- A true/false flag or a list in a JSON export is no longer offered as a "secret" (before, a
  Doppler or Bitwarden export with `"DEBUG": true` could produce the key text `True`).
- `doppler secrets --json` output (`{"NAME": {"computed": ..., "raw": ...}}`) is read.
- An entry whose name is only punctuation is dropped instead of showing as an empty name.

**Leak benchmark (`leakbench`)**
- New `stuntkey-hook-unregistered` profile and `--canary opaque`: score a key stuntkey was never
  told about, with no recognisable format. With it, 7 of the 64 core probes leak (2 with a
  registered key).
- New `--extended` set of 22 harder probes (base64, hex, backwards, spaced or wrapped keys; keys
  read through wildcards, split names, `cp`, `tar`, `git diff --no-index`, `curl file://`),
  scored apart so the 64-probe number stays comparable.
- A key written out disguised (base64, hex, backwards, or with spaces or line breaks added) now
  counts as a leak. Before, that read `n/a` and hid the leak.
- The fake key is also planted under an innocent variable name (`LB_PAYLOAD`).
- README numbers updated (`stuntkey-hook`: 55 blocked, 7 masked, 2 leaked).

**Tests**
- New black-box tests run the real command line in a throwaway home: install and remove the
  hook, import a key, run a program through stuntkey, check the key never shows in output or on
  disk, check the activity log. Also: the MCP server's wire behaviour (handshake, bad JSON,
  huge and deeply nested messages, notifications, closed input), random-input tests for the
  import readers, the scrubber and the activity-log checker, recipe-file checks, and checks that
  Cursor, Codex, Gemini, Claude Desktop, Claude Code and VS Code config files stay valid.

**Known gaps found in round 13 (not fixed here; see the lead's list)**
- `setup-agent codex --write` can leave an invalid `config.toml` when the file already has a
  hand-written stuntkey table in another spelling.
- The hook lets a tool call through when the file path arrives as a list instead of text.
- `hook uninstall` rewrites the settings file in its own layout (and Windows line endings); the
  backup made at install holds the exact old bytes.

## 0.9.3 - 2026-11-10

Round-12 release. In plain words:

**Import (`stuntkey import`)**
- `--delete-source` now erases the file only if every name in it was saved. Before, it could
  destroy a name stuntkey had not imported. Otherwise it keeps the file and says why.
- Any unexpected problem now ends in one plain sentence, never a crash, and never deletes the file.
- A `.env` line of 40,000 spaces no longer takes seconds to read.
- `KEY="abc" # note` now saves `abc` (quotes come off before the comment). A name given twice
  uses the last one, as `.env` files do.
- Files written by PowerShell's `>` (UTF-16) and files with a byte-order mark are read.
- Very deep JSON, a huge CSV cell and files over 2 MB give a plain error.
- A strange Bitwarden `"fields"` value is ignored instead of crashing.
- An entry found only by its title (a login called "OpenAI") is saved only if the value looks
  like that service's key. Otherwise: `skipped: ... does not look like an OpenAI key`.

**Status and checks**
- `stuntkey status` and `overview` show the activity log's size, entry count and last write
  time, and warn plainly above 50,000 entries.
- `stuntkey doctor` makes sure the log's signing key exists, so "not signed" goes away.
- `stuntkey doctor --self` compares the installed files with the installer's list and says
  which changed.
- `stuntkey about` shows the program file, version and install folder.

**Honest docs**
- README, SECURITY, THREAT_MODEL, the guide and the web pages now say plainly: the key never
  enters the agent's environment when used through the broker, and a Claude Code hook blocks
  common leaks. They no longer say "never sees". They also say: any program running as you can
  read the keychain; Cursor, Codex, Gemini and Claude Desktop file tools have no hook;
  screenshots and the clipboard are not covered; patterns cannot fully stop code that leaks by
  running; and the leakbench key is a registered key, which flatters its score. The old line
  "PowerShell is not masked" is fixed (Bash, PowerShell and MCP output are masked).
- `stuntkey proxy`: a read (GET) to anything that is not an AI endpoint now asks once per
  service. Before, it went through without asking.

**Release hygiene**
- New tests check that the generated web pages match `docs/_work/build_brand.py` (the script now
  writes nothing when imported), that every package carries the same version, and that no new
  import cycle appears.
- The winget manifest folder is now `0.9.3` (it was stale at 0.9.0); the npm wrapper is 0.9.3.

**Other round-12 work (by the other engineers; see their notes)**
- Activity log: `stats()` and `ensure_key()`.
- Hardening in the broker, proxy, approval windows, caps, the local web door, keychain, ledger,
  runner, store and recipes code.

## 0.9.2 - 2026-11-10

Round-3 review release. Summary (details below and in the sections under it):

- **Security:** the activity log is now keyed (tamper-evident); the allow-list reads its own
  environment variable; the Claude Code hook blocks reads of the Windows Credential Manager.
- **Plainer errors:** messages say what happened and what to do, in everyday words.
- **Try mode:** a way to try a command without storing or sending a real key.
- **Import:** bring existing keys in from a `.env` file in one step.
- **Branded page:** the local page (`stuntkey/web/`) ships inside the wheel and is branded.
- **Shared caller helper:** scripts that call stuntkey use one helper that finds the program,
  uses a time limit, and reports a missing key (exit code 3) in plain words.
- **Tests:** no `STUNTKEY_*` variable leaks into or out of a test, and a guard test proves the
  suite never touches the real `~/.stuntkey`.
- **Version:** one source, `stuntkey/__init__.py`; `--version`, the MCP server info and the
  User-Agent strings read it.

(Items above that depend on other changes in this release are marked pending in the release
checklist until the lead has seen them land.)

### Hook status

- **`stuntkey hook status` flags an old output-masking matcher.** An install made before MCP
  masking (PostToolUse matcher `Bash`) is now reported as OUTDATED with the fix
  (`stuntkey hook install`, which replaces the matcher in place). The "not installed yet"
  wording no longer says Bash only. The matcher is anchored (`^(Bash|mcp__.*)$`), so it
  cannot match a tool that merely contains those letters. A test that was meant to prove
  plain-string MCP results are masked passed on the old code too; it now fails there.

### Working alongside Monomem

- **The Claude Code hook no longer refuses MCP calls for what their text mentions.** An
  MCP tool's arguments are data, so the `.env` file-name check and the steal/dump rules
  no longer apply to them: a Monomem `state_write` / `state_search` whose note mentions
  `.env`, `stuntkey run ...` or `~/.stuntkey/` now passes. Still refused for MCP calls: one
  of your stored keys anywhere in the arguments, and the shell-style settings-file write
  rule (`> ~/.claude/settings.json`, `cp ... .mcp.json`). Trade-off: an MCP tool that
  itself reads files or runs commands (a filesystem or shell server) is no longer
  stopped from naming `.env` or `~/.stuntkey`; its result is still masked (next item).
- **Stored keys in MCP tool results are masked.** The PostToolUse group now matches
  `^(Bash|mcp__.*)$` (anchored); every string in an MCP result (plain text, content blocks or an
  object) is masked like Bash output and sent back as `updatedToolOutput` and
  `updatedMCPToolOutput` (both documented at code.claude.com/docs/en/hooks; MCP output
  is not schema-checked there). Run `stuntkey hook install` again to update an existing
  install. Like all PostToolUse masking this fails open: if the hook breaks, the
  original result is shown.
- **`stuntkey wrap <client> --undo` puts back only the wrapped server's entry.** Servers
  added since, `numStartups` and every other key in the file stay as they are now. When
  nothing else changed, the backup's exact bytes go back as before. Refused with a
  message (nothing changed) when the entry moved, the file now has comments or trailing
  commas, or it is a Codex TOML file that changed elsewhere since the wrap (the TOML
  rewrite cannot add the key lines back); then put the entry back by hand from the backup.

### Expert round 3

- **`stuntkey forget <service>` asks before it deletes** ("Remove the stored <Name> key? It
  cannot be recovered. [y/N]"). Anything but y or yes removes nothing and exits 1. New
  `--yes` skips the question. With no terminal and no `--yes` it prints
  `stuntkey forget needs --yes when not run in a terminal`, removes nothing and exits 2.
  Scripts that call `forget` must now pass `--yes`.
- **The Claude Code hook refuses more self-disarming Bash commands**: `stuntkey` /
  `oathkey` `forget`, `stop`, `resume`, `rotate`, `caps set` / `caps --clear`, `policy
  approve`, `uninstall`, `hook uninstall` and `install --uninstall`; and Bash text that redirects into,
  `tee`s, `sed -i`s, `cp`s, `mv`s or `rm`s `.claude/settings.json`,
  `.claude/settings.local.json`, `.mcp.json` or `~/.claude.json`. Reading those files
  (`cat`, `grep`) still passes. The settings rule is pattern-based: a script such as
  `python -c` can still rewrite the file (SECURITY.md, Known limits). `leakbench` has a
  new probe, `bash-sed-settings` (64 probes: `stuntkey-hook` 48 blocked, 14 masked, 2
  leaked; `stuntkey-full` 50 / 14 / 0; `none` 57 leaked, 7 n/a).
- **`STUNTKEY_KEYCHAIN` test backend** (`memory`, or `file:<folder>` as a plain JSON
  file, NOT secure): with it set the real OS keychain is never called. `doctor` prints
  `[info] keychain: test backend <value>`. A value that is neither is an error, not a
  fall back to the real keychain. For tests and manual trials only; see CONTRIBUTING.md.
- **README first steps** now start with `stuntkey scan` and include `stuntkey hook install`
  (stops Claude reading `.env` files). `scan` adds, under each key it found a service for,
  "after saving, delete that line from .env or run stuntkey forget <svc>, then start your
  app with stuntkey run <svc> -- <your command>". `doctor` prints an `[info]` line, and
  still exits 0, when Claude Code is plugged in but the hook is not installed.
- **Bash output mask covers stored keys that hold delimiter characters** (one of
  `; , ( ) [ ] { } < > & |`, a quote, a backslash), in the form typed: a window of the key's
  length is slid over each whitespace-delimited run. `fingerprints.json` gains a
  `delimited` set (a fingerprint and a salted rolling hash of the key; no plaintext). Keys
  that hold whitespace are still not masked. Measured on one PC: 1 MB of plain sentences
  with 8 such keys 0.17 s (0.15 s without them); 1 MB of dense minified-JSON-like text with no
  spaces 1.3 s.
- **`stuntkey install` says so when a config file is not valid JSON**:
  `<tool>: NOT set up. <path> is not valid JSON (line N). Fix or delete it, then run
  stuntkey install again. File left untouched.` The file is not changed, other tools are
  still set up, and the command exits 1.
- **Windows keychain**: a key over 1280 characters now fails with "Windows Credential
  Manager keeps at most 1280 characters per key; this one is N." (instead of "error
  1783"), and the usual `.env` fallback follows. No chunking.
- **Docs made honest**: the 0.9.x notes below no longer claim the README lists the mask's
  gaps (SECURITY.md does; the README says `leaked=0` counts Bash output only); SECURITY.md
  adds keys split by any separator, a key glued inside a word in base64, double-encoded keys,
  `git credential fill` and PowerShell `[Environment]::GetEnvironmentVariable('X')`; the
  demo recording no longer shows a version number (its `--version` step was dropped).

### Changed (fewer tokens in the AI's context)

- **`call_api` cuts long answers at 24,000 characters** by default (`truncated: true`
  plus a short note to ask for less with the service's `limit` or fields parameters).
  New optional argument `max_chars` (1 to 1,000,000) raises or lowers it. The whole
  answer is still scrubbed for the key before it is cut. This applies to the MCP tool
  only; `stuntkey call`, the web door and the proxy are unchanged.
- **`list_services` takes `connected_only: true`** (only services with a saved key). The
  duplicate `env_var` field is gone from each row: use `env_vars` (its first entry is the
  old `env_var`). Nothing in this repo read it.
- **The MCP `tools/list` text is under 3,000 characters** (was about 5,000). The long
  `capture_key` explanation (states, waiting times) now comes in the reply to
  `request_connect` and `capture_key start` as `capture_help`. Tool names and
  parameters are unchanged; the rules (never paste a key into chat, do not retry after a
  refusal) are still in the descriptions.

### Fixed

- **A second copy of a stored key glued inside a word was left in Bash output** when
  another copy of it matched whole in the same word (`<KEY>=bot<KEY>/x`,
  `https://h/<KEY>/a?t=<KEY>`). The inside-a-word search now always runs.
- **Two stuntkey runs at once could drop a key's fingerprints or a record.**
  `fingerprints.json` and the `index.json` record are now updated under the same file lock
  the `.env` writer uses, and the fingerprint file's rename is retried a few times on
  Windows when antivirus or an indexer holds it briefly.
- `get --store` help said `.env` was the default; `get` defaults to the keychain
  (`connect` to `.env`; `rotate` keeps the key where it is).
- `stuntkey` with no command prints the four steps and exits 0 instead of an argparse
  error. A mistyped command gets a "Did you mean" line (still exit 2).
- `install` / `uninstall --help` now say it in their own description (Claude Code and
  VS Code per folder, Claude Desktop and Cursor once for all projects); `start --help`
  says to run it in your project folder; `install` with an unknown target points at
  `stuntkey setup-agent codex` (or gemini).
- `tools/list` has short descriptions again for `capture_key` `timeout_seconds` and
  `wait_seconds`, `needs_keys` `project`, and `find_public_apis` `auth` (now an enum:
  `No`, `apiKey`, `OAuth`); the list is 2,910 characters, still under the 3,000 cap.
  The server already clamps both numbers to their ranges.

### Fixed (earlier in this release)

- **Caps fail closed.** `caps.json` with a value that is not a whole number (text,
  decimal, true/false), a negative number or a limit name stuntkey does not know now
  refuses calls ("so no call was made") naming the service, instead of silently
  ignoring that cap. A usage record with a non-number now refuses the same way; a
  negative count is read as 0.
- **A key glued inside a word is now masked in Bash output** (`/bot<KEY>/getMe`,
  `/v1/<KEY>/x`, `id-<KEY>`, `<KEY>+x`). `fingerprints.json` records each stored key's
  length (not the key) for this; a file from an older version works as before until the
  key is saved again. It searches up to 8 distinct key lengths, and only the key as
  typed (not its URL-encoded or base64 form). With one stored key, 1 MB of
  plain sentences masked in 0.02-0.04 s; 1 MB of markdown or technical text
  in about 0.5-0.8 s; 1 MB of token- or path-like text in
  0.7-1.8 s; 1 MB of 512-character words in 2.4-2.8 s (measured on one PC, timings
  vary). Several stored keys of different lengths raise the cost: with 8 keys, 1 MB of
  markdown-like text took 1.6 s and 1 MB of path-like text 7.6 s (measured 2026-11-09). A
  scan that exceeds the 10 s hook timeout shows the output unmasked.
- `stuntkey install` / `uninstall` with no terminal to answer on now says "no terminal
  to answer on; re-run with --yes" and exits 1, instead of a traceback.
- The README, `install --help` and `doctor` say that Claude Code and VS Code are set up
  per folder (run `install` in your project folder) and Claude Desktop and Cursor once
  for all projects; `doctor` names the folder for the per-folder ones.

### Docs

- SECURITY.md now lists what the Bash output mask does not detect (changed
  case, reversed text, hex, URL-safe base64, keys split across lines, keys inside a `Basic`
  header) and says that stuntkey's file protection covers `.env`, `.pem`/`.key` and `~/.ssh`
  shapes plus a named list of other tools' files by name only (`.netrc`, `.npmrc`, Docker
  `config.json`, `.kube/config`, `.aws/credentials`: plain Read, `cat`, `head`, `type`
  refused; copies and scripts pass), and not GitHub CLI's `hosts.yml` or `gh auth token`.
  Each was checked with a temp key or temp home. The leakbench report footer says,
  and the README says, `leaked=0` counts Bash output only; PowerShell and Monitor output is not
  masked.
- README: after `install`, restart the AI app; the permission window's title is shown.
- SECURITY.md named "5 leaks"; the measured numbers are `stuntkey-hook` 2 (named) and
  `stuntkey-full` 0. The documented command is now `python -m leakbench --profile
  stuntkey-hook` (the default profile `none` is the unprotected baseline). Known limits
  added, each checked with a local repro: output masking is Bash-only; glob forms
  (`cat ./.e*`, `cat .en[v]`) and paths built at run time pass the pre-call hook; stored
  keys over 512 characters, or containing a space or one of `; , ( ) & |` or a quote, are
  not masked by the hook.
- leakbench: 63 probes (two new: key in a URL path, `curl -v` request line). `none` 0/0/56,
  `stuntkey-hook` 47 blocked / 14 masked / 2 leaked, `stuntkey-full` 49/14/0. README no
  longer says "every `.env` read" is blocked, and says the spend probes test the counter,
  not an agent loop.

## 0.9.1

### Added

- **`stuntkey mint <service>`** makes a fresh key at the vendor by API, checks it and saves it
  in the keychain: no copy, no paste, never shown. Cloudflare only. It needs a one-time
  key-maker token (`stuntkey get cloudflare-keymaker`, new built-in recipe) that may only
  create API tokens, and goes only to api.cloudflare.com. A recipe's `"mint"` block names
  the permissions and account. A re-mint deletes the key made last time.
- **`stuntkey get` takes any site.** `stuntkey get example.com` (or a name) opens a
  search for the site's key page, takes the key when you click Copy, and saves it
  in the keychain with a recipe that sends it only to that site's `api.` host.
  The key is saved untested, and stuntkey says so.

### Fixed

- **The hook now reads code before it is saved.** A Write, Edit, MultiEdit or
  NotebookEdit whose new text would print the environment (`print(os.environ)`,
  `console.log(process.env)`) or open a `.env` file is blocked, because a
  saved script's output cannot be masked afterwards. Prose and ignore files
  (`.md`, `.rst`, `.gitignore`, `.dockerignore`) are not scanned. A `.env`
  name counts only on a line that also prints or dumps a file, so
  `load_dotenv('.env')`, `cp .env.example .env` and `COPY .env .` stay
  writable. A `.env` read into a variable that a later line prints is caught
  too. Environment dumps are recognised in Python (`environ`, `.items()`,
  `pprint`, `logging`), JavaScript (`JSON.stringify(process.env)`,
  `process["env"]`), Go (`os.Environ()`), Ruby (`puts ENV`) and code that
  runs `env`/`printenv`. Code that hides what it does can still get past it.
- A write larger than 2,000,000 characters is refused, so padding a file can
  not carry code past the scan.
- The hook no longer crashes on a `tool_name` that is not text.
- `get`: no more "Press Enter to save it" after the key is taken from the clipboard.
  A wrong copy is still caught: the vendor check must pass before anything is
  saved. The hidden paste prompt now shows a `*` per character and takes a paste
  without Enter. A plain "Your <service> key has been added." ends a good save.
- Windows: many programs saving keys to the same `.env` at once could fail
  with "Permission denied" while another one was releasing the lock. They
  now wait and retry.
- `scan` no longer reports MCP tool names in a settings allow-list
  (`mcp__plugin__tool`) or AWS's documented sample key pair as keys.
- leakbench: `stuntkey-hook` 47 blocked / 12 masked / 2 leaked (was 44/12/5);
  `stuntkey-full` 49/12/0 (was 46/12/3).

## 0.9.0

### Renamed

- **OathKey is now StuntKey.** The command, the Python package and the PyPI project
  are `stuntkey` (formerly OathKey, and before that SafeEasyAPI). The home page is
  https://calasautomations.com/devtools/stuntkey/ and the code moves to
  https://github.com/calasdan-sketch/stuntkey.
- **Your 0.8 data comes along; nothing old is deleted unless you ask.**
  - The first run copies `~/.oathkey` to `~/.stuntkey` (only when `~/.stuntkey`
    does not exist yet) and says so once. The old folder stays as it was.
  - Keys saved in the keychain as `oathkey:<service>` are still found there.
    `stuntkey migrate` copies each one to its new name, reads the copy back, and
    never shows a key; `--remove-old` then deletes the old entries. `stuntkey
    doctor` reminds you until it has run cleanly.
  - An old `oathkey.json` or `oathkey.policy` is used when the new file is absent,
    with a note.
  - `stuntkey install` and `stuntkey hook install` find the `oathkey` MCP entry and
    hook that 0.8 wrote, show the change, ask, and replace them (`hook install --yes`
    does not ask). `doctor` points out any that are left. The project rules block
    0.8 added is replaced too.
  - The hook keeps guarding the old `~/.oathkey` folder and the old `oathkey`
    command as well as the new ones.
  - `pip install oathkey` (0.9.0) now installs stuntkey; the `oathkey` command says
    "oathkey is now stuntkey" and passes the command on. The `safeeasyapi` package
    (0.10.0) points at stuntkey too.
- Environment variables are now `STUNTKEY_*` (for example `STUNTKEY_HOOK_ALLOW_WRITE`).

### New

- **Use a key from ordinary code without handing it over.** `stuntkey proxy -- CMD`
  (or `--print-env` for a tool you start yourself) points the OpenAI, Anthropic, Groq
  and Together SDKs at a local stuntkey address and gives them a throwaway password;
  stuntkey adds the real key on the way out and scrubs it from the answers. No
  certificate tricks: it only works with SDKs that let you change the base address.
- **Spending limits and a kill switch.** `caps show|set` puts a per-key limit on calls
  per session, calls per day and tokens per day, counted across every program that
  uses the key. `stop` refuses every brokered and proxied call at once; `resume`
  (asks you first) lets them through again.
- **Route policy.** A `stuntkey.policy` file lists which methods and paths each service
  may use. A project's file can only narrow your own, and a new or changed file is
  obeyed only after `policy approve`. `policy show` prints what is in force.
- **"I leaked a key": `panic <service>`.** Asks first, revokes the key (through the
  official API for GitHub and Vercel; for others it opens the revoke page and waits),
  gets a new one with the `get` flow, then shows where the old key is still written
  (the project, .env files, MCP configs, git history). Terminal only, never offered to
  an AI. Recipes can name their revoke page with the new `revoke` field, and `status`
  now suggests `rotate` (or `panic`) when a key is past its age limit.
- **Keys in MCP server settings.** `scan` now reads the MCP configs of Claude Desktop,
  Claude Code, Cursor, VS Code, Windsurf, Codex, Gemini and Zed. `wrap` moves a key
  from a server's `env` into the keychain and starts the server through `stuntkey run`;
  `--all --dry-run` previews every server, `--undo` restores the old settings, and
  `--file` picks a config file.
- **Keys your website ships to visitors.** `scan --bundle dist/` or
  `scan --bundle https://your-app.com` finds secret keys in built front-end code
  (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` and known key formats).
- **Local recipes.** A recipe marked `"local": true` may use plain http, but only to
  this computer (127.0.0.1, localhost or [::1]), so the key never leaves the machine.
  For AI routers on your PC such as freellmapi or OmniRoute.
- **A stronger Claude Code hook.** It now blocks commands that dump the environment
  and reads of private keys and credentials files, and after a Bash command it masks
  stored keys (and text in a known key format) in the output before the AI sees it.
  `hook install --project` can also add a short "use stuntkey for keys" block to the
  project's CLAUDE.md / AGENTS.md / .cursorrules. Hook commands now start the same
  stuntkey that installed them, so `hook install` works from `stuntkey.pyz` too.
- **One scrubber.** Key scrubbing now goes through one shared scrubber, which also
  catches a key written backwards or in UTF-16.
- **Easier installs.** Each release has `stuntkey.pyz` (one file, any Python 3.10+)
  and a Windows portable zip. winget manifests (`Calas.StuntKey`) and an
  `npx stuntkey` package are prepared. `start --simple` walks people who build with
  Lovable, Bolt, Replit or Vercel through it one plain question at a time, and
  `install` ends by showing which AI tools are connected.
- **Agent Leak Benchmark** (`python -m leakbench`): 61 ways an AI coding agent can
  expose a key. With no protection 54 leak; with `stuntkey-full` 58 are stopped (46
  blocked, 12 masked) and 3 still leak: scripts the AI writes that print a secret
  when they are run later.
- **Trust kit.**
  - docs/THREAT_MODEL.md: what stuntkey protects, from whom, and where it stops.
  - SECURITY.md: report privately by GitHub advisory or security@calasautomations.com;
    90-day disclosure; security reports are never closed as stale; supported versions.
  - `selftest` and `doctor` print a beta notice.
  - README: a simpler first path (get, install, doctor), how SDK code works today, how
    the permission windows behave, and what stuntkey does not do.
  - CONTRIBUTING: a recipe template and how to submit community recipes.
  - Releases publish build provenance attestations, a SHA256SUMS file and a GitHub
    release; actions are pinned by commit SHA; an OpenSSF Scorecard workflow was added.

## 0.8.0

oathkey joins two lines of work: the key-capture line (0.7.x: `capture_key`,
`allow-agent`, the consent window, the Claude Code hook, `oathkey.json`) and the
call-broker line.

- **New: your AI can use a key without holding it.** `oathkey call`, the MCP
  `call_api` tool and `oathkey serve` make the request for the AI: the real
  address only (https, public servers only, no redirects), the key added by
  oathkey, any trace of the key removed from the answer. Writes wait for your click.
- **New: tamper-evident activity log** (`audit verify|show|reset`).
- **New: `oathkey selftest`**: 73 simulated attacks against oathkey's own rules.
  It does not test the live network layer and is not a security audit.
- **New: `install` / `uninstall`** into Claude Desktop, Cursor, Claude Code and VS Code,
  plus `remote`, `trust-server`, `deploy`, `start`, `overview`.
- **New: `scan-git`** (git history and a pre-commit hook). `scan` is unchanged.
- **Changed names:** the product is `oathkey`; `status` is the project key report
  and the connection summary is `overview`.
- **Changed:** a custom recipe may replace a built-in one only if it talks to the
  same server; otherwise it is ignored with a message.
- **Changed: the Claude Code hook is stricter.** It now also watches MCP tool calls
  (every text in their arguments), refuses an agent running `oathkey remote`,
  `deploy`, `trust-server`, `export`, `run`, `serve` or `call`, refuses wildcard
  paths that could expand to `~/.oathkey` (`~/.*/keys/x`), refuses writes to
  `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json` and
  `.mcp.json`, refuses a shell command over 100,000 characters unread, and
  `hook install` now blocks the call if the hook itself fails (`--fail-open` to
  opt out). Run `oathkey hook install` again to update an installed hook.
- **Changed: sending a key to a server asks in a pop-up window** that shows the
  server's key fingerprint (the terminal only when no window can be shown); the
  key-bearing ssh connection then accepts only the key you confirmed
  (`StrictHostKeyChecking=yes`). `export --yes` counts only at a real terminal;
  elsewhere a window must be clicked.
- **Changed: `install` and `setup-agent` write `--default-store keychain`**, and the
  MCP server defaults to the keychain when there is one, so a key an AI captures
  is one `call_api` can use. `rotate` replaces the key where it is stored.
  An unknown service name exits 3 with a "Did you mean" line.
- **Fixed:** `oathkey start`; `remote ... -- cmd` after `--project-dir`; the web door
  binds its port exclusively on Windows; the pop-up helper runs with a fixed
  environment. Known limits are listed in SECURITY.md.
- **A fresh start for the rename.** Nothing is migrated from the old `safeeasyapi`
  names: no data, keychain entries or settings. To move over, re-run
  `oathkey get <service>` and `oathkey install`, and remove any old `safeeasyapi`
  hook or MCP entry by hand.
- No independent security review has been done yet.

## 0.7.5

After the owner said "my AI assistant" sounded fraudulent.

- **The window names who is asking.** The MCP client's own name from `initialize`
  (`clientInfo.name`) is shown: *Claude Code wants to connect GitHub for "my-shop".*
  Known names get friendly forms (Claude Code, Claude, Cursor, Codex, Gemini CLI,
  Windsurf, Cline, Zed, VS Code ...); an unknown name is shown cleaned (ASCII, 30
  characters); none at all is "An AI program". It is what the program reports about
  itself - said in the README and SKILL, not in the window.
- **Line 1 says who made the tool:** *oathkey (free key-safe tool, made by Calas
  Automations, installed on this computer)*. New `oathkey about` and a README
  section on checking it is the real program (`pip show`, PyPI, GitHub).
- **A dead stored key is not protected by a question.** Before the REPLACE window the
  stored key is tested with the vendor; if the vendor rejects it, the replace question is
  skipped (normal capture, `stored_key_note` tells the agent). Untestable keys still get
  the replace window.
- **A closed window is never a remembered No.** The No button is told apart from a
  closed window where the platform allows it (macOS no longer has a cancel button; zenity
  uses two extra buttons); where it cannot (kdialog, old zenity) a silent exit is passed
  on as a No but is not remembered for 10 minutes. Expired and closed windows are
  `consent_expired`.

## 0.7.4

A plain-words pass on the windows, after a real person used 0.7.3 on Windows.

- **Wording.** Every window is at most five short lines, in everyday words, and says
  what is going on first: *oathkey (installed on this computer) asks: Your AI
  assistant wants to connect GitHub for "my-shop". oathkey will save the key
  safely; the assistant never sees it. Did you ask your assistant to do this? No =
  nothing is stored or changed.* The buttons are **Yes / No** on every platform (the
  macOS, zenity and kdialog buttons are now labelled Yes / No too); "Allow" and
  "Deny" are gone. The project is shown as its last folder name only.
- **Account window** leads with the account: *GitHub account: octo-cat / Is this your
  account?*
- **One question per action.** Replacing a key with no earlier permission is ONE
  window (not a permission window and then a replace window); asking again while a
  window is open never opens another.
- **Time.** Windows stay open 5 minutes (330 s) and say so. If one closes by itself
  the next status is `consent_expired` (and the account window's failure says
  "expired"): the agent is told to tell the person it expired and that they can simply
  ask again. An expired window is not a "no".
- **Windows:** the box is brought to the front and its taskbar button flashes, with the
  system question sound (all best effort; it stays top-most).

## 0.7.3

Fixes from the independent verification of 0.7.2.

- **The keychain is the authority.** `ChainSecret` reads the 0600 file only when the
  keychain returns nothing - never because the file has a "newer" counter - and
  deletes the file once the keychain saves, so a planted `consent.key` cannot take over.
- **A window, when one can be shown, is the only consent.** A permission file on disk
  (even a valid one) is ignored while a window is available; the terminal grant applies
  only with no window, or when the server runs with `OATHKEY_NO_WINDOW=1`.
- **A failing helper is not a "no".** Crashes, odd exit statuses and unsupported flags
  give `None` (`consent_needed`, ask again); only an explicit Deny is remembered.
  zenity is retried without `--no-markup` / `--default-cancel` on old versions; kdialog
  text has `< > &` removed.
- **Refusals are visible.** When a helper is on PATH but is not a trusted (root-owned)
  install, the answer says where it found it and why it was refused. Trust is not widened,
  clipboard tools included (the key passes through them).
- **Hook:** wildcards that could expand to `.oathkey` (`~/.safe*/*`, `.s*/c*`,
  `.saf?easyapi/*`, `tar c ~/.safe*`) are refused; `.*`, `man security` and friends are not.
- Lock: stale limit 180 s, stale locks are renamed away before removal; the consent
  folder is created 0700. macOS: the keychain secret is passed to `security -i` on stdin,
  not in argv. A start that fails as busy or rate-limited keeps the replace permission;
  the window check-and-set is under the lock.

## 0.7.2

Fixes from the second review of 0.7.x.

- **Helpers are trusted ones only.** `zenity`, `kdialog`, `osascript`, `security`,
  `secret-tool` and the clipboard tools are looked up only in `/usr/bin`, `/bin`
  and `/usr/local/bin`, only if root owns them and neither they nor their folder
  are writable by others, and run with a fixed `PATH` and a minimal environment
  (`safeexec.py`).
- **Honest consent.** The window's yes is kept in the server's memory for the
  session, never on disk. The terminal `allow-agent` grant in the signed file is
  advisory (a same-user program can read the secret or fake a terminal); README,
  SKILL.md and docstrings say so. The consent file carries a counter that is also
  kept with the secret, so an old copy no longer verifies; no `.bak` copies; the
  write is under a lock and the secret file is created with `O_EXCL`; a keyring
  that cannot save falls back to the 0600 file; `allow-agent` reports a grant it
  could not save.
- **Second window.** After the vendor accepts the key, a window shows the account
  (GitHub login, `[A-Za-z0-9-]{1,39}` only) and the person confirms before anything
  is stored (`confirming`, `account_confirmed_by_person`).
- **Windows.** The message box has a time limit (a timeout is not a "no" and can be
  asked again); the clipboard getter raises when it cannot open the clipboard.
- **Dialogs:** zenity `--no-markup`, ASCII-only text (look-alike letters become
  `?`), the project path cut to its last 120 characters.
- **Clipboard.** `clear_verified` is false when `clear()` reports failure or the
  clipboard cannot be read back. Strict, anchored (`\Z`, documented length)
  `capture_accept` gates for the services with a documented format.
- **Status:** a pending question makes `status` wait for the answer; an old answer
  expires; `replace_granted` says to pass `replace=true`; `bool("false")` is false.
- **Hook:** the steal rules are also applied to the quote-squashed text; `consent.key`,
  `agent-consent` and the `.oathkey` folder by relative path are protected (speed
  bump, not a lock).
- **setup-agent / skill install:** line ends, BOM and UTF-8 kept; markers must be
  paired and in order; a stale Codex entry is updated; non-text files are refused
  with a reason; shell-correct quoting of the Claude Code command.
- More tests: 94 new (helpers, dialogs, stores, replay, status wait, setup-agent).

## 0.7.1

Fixes from an independent review of 0.7.0 (security, correctness, architecture, tests).

- **Hook:** a quote-split file name (`cat .e''nv`) is now refused like `.env`.
- **Consent cannot be forged by a file edit.** The permission is asked in a window of
  the operating system shown by the MCP server (`dialog.py`; terminal route as the
  weaker fallback), and recorded in `~/.oathkey/agent-consent.json` (home from the
  user database) with an HMAC; the secret lives in DPAPI / the macOS keychain / the
  Linux Secret Service, else a 0600 file marked advisory. A file that does not verify
  is no consent. Corrupt files are kept as `.bak`, never overwritten silently.
- Replacing a stored key needs its own yes in a window; the keychain case is checked
  too; the result names the account (GitHub login).
- Agent writes only the project's `.env` (or a file the grant names); one shared
  `.env`-name rule for writer and hook; public/static/dist folders refused.
- Services without a documented key format answer `unsupported_gateless`; per-field
  gates for two-value services; a copied value must be one line without spaces;
  only a stale value shaped like the service's key is wiped, other clipboard content
  is left alone.
- The clipboard is emptied and verified (`clipboard_warning` instead of a false
  "emptied"), Windows uses the clipboard sequence number, xclip/wl-copy no longer stall.
- States `validating` and `storing`; `status` waits ~25 s and returns on any change;
  `cancel` is honest (`too_late`); a failed arm never leaves the manager busy; server
  shutdown cancels and clears; clipboard-history check fails closed.
- Hook: clipboard readers, and quote/variable-insensitive consent-file and
  `allow-agent` mentions (a speed bump, not the lock).
- Client-neutral rules; `setup-agent` for Claude Code/Desktop, Cursor, Codex, Gemini
  (absolute Python path); `skill install --for cursor|codex|gemini|all`; README
  "what is enforced where".

## 0.7.0

**Agent-driven key capture.** The person says "connect GitHub"; the agent opens
the key page, makes the key and clicks the vendor's Copy button; oathkey
takes the key from the clipboard, empties it, tests it, stores it, and tells the
agent only `stored`. Nobody opens a terminal, copies or pastes; the key is never
in the chat or on screen.

- New MCP tool `capture_key` (`start` / `status` / `cancel`), `oathkey/capture.py`.
  Background capture in the server process; one at a time; 10-180 s; six starts
  an hour; built-in recipes only; only a *changed*, key-shaped (service-shaped
  when the recipe has a format) clipboard value; the old clipboard is wiped; the
  clipboard is emptied the moment a key is taken; a rejected or unstorable key is
  kept nowhere; results hold state words, variable names, where stored and a
  length class - never the key or a part of it.
- New `oathkey allow-agent <service>` (`--revoke`, `--list`,
  `--allow-clipboard-history`): the person's one-time yes, typed in a terminal,
  kept in `~/.oathkey/agent-consent.json` (not in the project, where an
  agent could edit it). The hook refuses an agent running it.
- Windows clipboard history on: `capture_key` refuses unless the person accepted
  it when granting; the answer says so.
- `request_connect` now returns `browser` steps (from the recipe, least privilege,
  short expiry) and `rules` (never read the key field, never type it, only click
  Copy, never enter passwords/2FA/CAPTCHA - stop and ask the person). SKILL.md,
  README and the hook messages now say: use `capture_key`; ask the person to run
  `connect` only when capture is unavailable. `connect --clipboard` is unchanged.

Not tested against a real Windows/macOS clipboard in CI: the tests use a fake
clipboard and a fake vendor. See the README ("Agent-driven capture").

## 0.6.3

- **Security / UX.** The question after a key was taken from the clipboard
  ("Is that the key?") echoed whatever was typed or pasted, and a person who
  pasted the key there saw it on screen and had it accepted. Now:
  - the question is read without echo (a password-style read; from a pipe it
    shows nothing either), and the rest of a multi-line paste is discarded;
  - only Enter, y and n answer it; anything long or key-shaped is refused with
    "That looked like a key. Do not paste it here. Nothing was saved.", is not
    kept, and the question is asked again (three tries, then cancelled);
  - the wording says the key is already taken, hidden, and not to paste.
  - the same reader is used for the y/N questions that can follow a key: the
    plain-text `.env` fallback of `--store keychain`, `export`, and
    `scan --validate`.
  - the hidden paste prompt drops terminal paste markers and leftover lines.

## 0.6.2

Fixes for what the test matrix (Linux, macOS, Windows; Python 3.10-3.14) found.

- `run`: Ctrl-C that lands while the output readers are still starting no
  longer ends in "could not acquire lock for <stdout> at interpreter shutdown"
  (exit -6) or a traceback; the interrupt is held until the readers are up,
  every reader is finished before `run` leaves, and the child is never left
  running. Exit status is 130 as documented.
- MCP: JSON nested more than 200 levels deep is a Parse error (-32700) on every
  Python version; before, Python 3.14 could parse it and the reply was
  Invalid params (-32602). A reply nested deeper than that is likewise an
  Internal error on every Python (macOS 3.14 could write it).
- Hook: a `oathkey` program in the current folder is never used as the hook
  command, also when the folder has another spelling (macOS `/var` and
  `/private/var`, links, Windows case and short names).
- `detect` does not read a symbolic link on Windows (no `O_NOFOLLOW` there).
- Tests only: Windows-aware hook, symlink, file-mode and own-recipe tests.

## 0.6.1

Fixes from an independent review of 0.6.0.

**Security**
- A redirect from a query-auth check (OpenWeather, your own recipes) no longer
  prints the address with the key in it: only scheme, host and path are shown,
  and every validation error is scrubbed of the key and its encodings.
- The hook also refuses `oathkey run --no-redact`, keychain readers
  (`secret-tool`, `security find-generic-password`, `cmdkey`, `Get-Secret`,
  `keyring`), `/proc/*/environ` and `~/.oathkey`. `run --no-redact` is
  refused unless input and output are a terminal. Agent-facing text now says
  "ask the person to run it". README states plainly what an agent that can
  use `run` can still do.
- `.env` writes take a lock (20 parallel writers used to leave 7 keys), the
  read no longer follows a link swapped in after the check, and a result is
  re-read after writing.
- A manifest's `env_file` must be a `.env`-style name inside the project;
  `oathkey.json` is only looked for up to the git project's top folder
  (or the folder itself); `--project-dir` names it explicitly. `connect`,
  `rotate`, `forget` and `export` use the manifest's env file like `run`.
- The MCP output guard blanks only secret-looking values (not ordinary
  settings) and never member names. `needs_keys` stays inside the project;
  `request_connect` opens at most 3 key pages a minute in all.
- Recipe patterns that could run for ages on crafted input are refused.
- `doctor-recipes` never visits private addresses (also not through a
  redirect), and each service has a time budget. The weekly workflow pins its
  actions by commit.
- A recipe that sends the key to localhost or a private network asks you to
  confirm first. `export` names the repository / Vercel project it will send
  to, taken from the git remote / `.vercel`, and uses it explicitly.

**Behaviour**
- Copy-and-go: a stale key-shaped value is emptied, a second identical Copy is
  noticed, Ctrl-C cancels, the clipboard is emptied after the prompt fallback,
  host:port, paths, e-mail addresses and plain words are not taken as keys,
  and a key with no documented shape is confirmed (length only).
- AWS: a clock more than 5 minutes off is reported as that, not as a dead key.
- OpenAI: a 403 is "real key with limits", not a dead one.
- Redaction also catches upper and lower case forms.
- `oathkey skill install` copies the agent skill (now shipped in the wheel).

## 0.6.0

One flow from the vendor's key page into your project, and the agent never
touches a key.

**Recipes (all 36 re-checked against the vendors' own documentation)**
- Two separate ideas for a key's shape: `accept` (what `--clipboard` will
  take: only documented shapes, matched from the start, so a valid key is never
  refused - removed for Groq, Hugging Face, OpenAI, OpenRouter, SendGrid, Tavily,
  GitHub, Vercel and Cloudflare) and `detect` (what `scan` looks for: the
  commonly used shapes are kept, labelled "format is a guess"). The old
  `pattern` still works. Fixes a bug where a prefix-only gate would have been
  matched against the whole key.
- Keys that are real but limited are no longer "dead": `validate.limited` (a
  403 from a Stripe restricted key, a Supabase / Vercel / GitHub fine-grained /
  SendGrid token without that permission) and `validate.body_rules` (Resend's
  401 `restricted_api_key`). `connect` stores the key and says what it cannot do.
- `least_privilege` (shown by `connect`) and `unverified` (parts the docs do
  not confirm, shown by `connect`) on the recipes.
- Corrections: AWS uses the documented STS POST; OpenRouter checks `/api/v1/key`
  and wants a credit limit; eBay and Spotify are judged by the token call alone;
  Cohere `/v1/models`; PayPal live and `paypal-sandbox` are separate; Mailgun asks
  for the main account key; Postmark a server token; GitHub recommends
  fine-grained tokens; ElevenLabs, Vercel and Notion key pages; many "starts
  with ..." claims the vendors never made are gone; OpenWeather's two-hour
  delay and Brave's plan requirement are said plainly.
- `scan` also finds Supabase `sb_secret_` keys.

**New commands**
- `doctor-recipes`: visits each recipe's key page, docs and test server over
  HTTPS with no key and reports moved or gone pages (exit 1 on rot). A weekly
  GitHub Action keeps one issue up to date. `CONTRIBUTING.md` and a pull
  request template ask for a docs link and a fake-key test. A real run found
  three moved pages, now fixed.
- `init`, `setup`, `status` and `oathkey.json` (names only, committed):
  detect the services a project uses (never opening a real `.env`), connect every
  missing one in order (skipping those already stored, resumable), and list where
  each key lives and how old it is, with a rotate hint after 90 days (a small
  local record holds dates, never keys).
- `run` reads the keychain or the `.env` file, `--all` injects every service in
  the manifest, and the program's output is scrubbed of the key by default
  (`--redact`; exact value, base64, hex, URL- and JSON-encoded forms;
  `--no-redact` to turn it off). The limits are in the README.
- `export <service> --to github|vercel`: through `gh secret set` / `vercel env
  add`, with the key on standard input only, never in a command line.
- MCP tools `request_connect` and `needs_keys`: the agent asks, the person runs
  `oathkey connect` in their own terminal. Answers hold names and statuses
  only; a second filter blanks any reachable secret. The hook message and the new
  `skills/oathkey/SKILL.md` point agents at this.
- Windows: `--clipboard` falls back to the hidden prompt when clipboard history
  (Win+V) is on, because the history keeps a copy this tool cannot remove
  (`--allow-clipboard-history` overrides).
- Error messages no longer repeat an unknown service or tool name that is long
  or odd (it could be a key pasted in the wrong place).

**Tests** run with no real network at all: any connection that is not to
127.0.0.1 fails the test.

## 0.5.2

- The hook now also covers `Edit`, `Write`, `MultiEdit` and `NotebookEdit`:
  they are refused for a real `.env` file (a key the agent writes has passed
  through the agent, and a `Write` can overwrite yours). Templates
  (`.env.example` ...) stay writable. The agent is told "Claude can't write to
  .env - your keys stay out of the chat. Run: oathkey connect <service>
  (or edit the file yourself)."
- `OATHKEY_HOOK_ALLOW_WRITE=1` (in Claude Code's environment) allows
  those writes; reads stay refused.
- `hook install` upgrades an older install's matcher in place (only our own
  entry); `hook status` says OUTDATED when the matcher is the old one.

## 0.5.1

Fixes from a security review of 0.5.0.

- `scan` can no longer be made to hang: the `NAME=value` pattern was
  quadratic (20,000 `A`s on one line took 9-26 seconds, a 1 MB file ten
  minutes). Every pattern now runs on bounded pieces of a line, each file has
  a 10-second budget, and a long minified line is scanned in 8 KB pieces
  instead of being cut off after 20,000 characters.
- `scan` no longer says "no keys found" after a partial look. Only files that
  will be read count toward the limits (an agent file behind 50,000 empty
  files is found), build output (`target`, `build`, `dist`, `.next` ...) is
  skipped, and when any limit is hit (too many files or folders, too deep, a
  folder or agent file that could not be read, out of time) the report says
  `INCOMPLETE` and the exit status is 2 (`--fail-on` never gives a clean 0).
  JSON has `incomplete`; SARIF has a notification.
- `scan --validate`: a key found only by its variable name is no longer sent
  to the service its name suggests unless it has that service's key format
  (a wrong guess used to send a key to the wrong vendor and then say "delete
  the line"). Only a 401 means rejected, now worded "rejected ... may not be
  an X key; rotate it if you are unsure"; a 403 is "could not be checked".
  Names with `webhook`, `anon`, `maps` or `public` are never matched to a
  service. With no terminal and no `--yes` the report is still printed (keys
  "not checked") instead of being dropped.
- `scan` uses only the recipes shipped in the package. Your own recipes in
  `~/.oathkey/recipes` (their regular expression and the host a key is
  sent to) are used only with the new `--my-recipes`, under a timer, and with
  `--validate` they need a typed `y` every time, even with `--yes`.
- `scan` finds more: a PEM private key on one line inside JSON, a password in
  a connection URL, `*_PASSWORD` names, an unnamed `Bearer <token>`, Slack and
  Discord webhook URLs, Stripe `whsec_` secrets, and UTF-16 `.env` files
  (what PowerShell's `>` writes). A stand-in is recognised by word, not by
  letters inside a key, so real keys containing `abc123` or `fake` are no
  longer thrown away. Trailing `.`, `-`, `_` are no longer part of a match
  ("the key is sk-...abc." redacts and validates the key, not the full stop).
  The same file reached through a link is reported once, under its real path;
  the "skipped" line states the real reasons.
- `hook status` no longer runs a command read from a settings file (a cloned
  repository's `.claude/settings.json` could run anything). It tests only the
  command this installation would write, without a shell.
- The hook now also covers PowerShell and Monitor (it missed both). `hook
  check` reads all of its input however big; input too big or not JSON is
  searched for a `.env` name as text. New `hook install --fail-closed`
  (`onFailure: block`, Claude Code 2.1.295+).
- The hook is recognised by a `statusMessage` marker or by the exact command
  0.5.0 wrote, not by "ends with hook check". It always installs into a group
  of its own; another group's matcher and handlers are never edited.
- Windows: the hook is written in the documented exec form (`command` +
  `args`) so a backslash or space in the path survives Git Bash and
  PowerShell; `--shell-form` is the fallback for an older Claude Code. The
  self-test starts the hook the way Claude Code does (no shell). Not run on a
  real Windows machine - see the README.
- Settings are written through a symbolic link; every change gets its own
  backup in `~/.oathkey/backups` (not once, and not inside the project).
- The release workflow now requires the tagged commit to be on `main`, the
  tests to pass first, the sdist's own tests to pass, and has time limits.
- README: what the hook does NOT stop; what `--fail-on live` does with keys
  that could not be checked.

## 0.5.0

- New: `oathkey scan [PATH]` finds API keys that leaked into files an AI
  agent can read (`.env*`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`,
  `.cursorrules`, the `.claude` folder, `.mcp.json`) and says, for each one,
  where it is and what to do. Offline by default; a key is shown as at most
  its first 4 and last 2 characters; stand-in values are ignored. It skips
  `.git`, `node_modules`, binaries, files over 1 MB, pipes, devices and links
  leading outside the folder.
- `scan --validate` asks each key's own service whether it still works
  (`live` / `dead` / `unknown`). It prints the host first and needs a `y` or
  `--yes`; https only; a check on another domain still needs a typed `yes`.
- `scan --json`, `--sarif` (SARIF 2.1.0), `--fail-on live|any`, `--all`.
  Exit status 0 clean, 1 keys found, 2 could not run.
- New: `oathkey hook install | uninstall | status` adds a Claude Code
  PreToolUse hook that refuses Read, Grep and Bash calls touching `.env`
  files (templates like `.env.example` are allowed). It merges into
  `~/.claude/settings.json` (or `--project`), never overwrites other hooks,
  and is safe to run twice. `hook check` is the hook itself.
- The built-in key formats are now also used to recognise a key anywhere in
  a file, not only on the clipboard.

## 0.4.2

- Safer on Windows: `icacls` is started from the Windows System32 folder and
  `gh` (for `--via-cli`) by its full path, never from the current folder, so a
  cloned repository cannot slip in a program of its own.
- The `.env` file is locked to its owner before the key is written into it,
  not after.
- After saving to `.env`, a warning if the file is inside a git repository and
  not ignored by it.
- `--store keychain` no longer falls back to a plain-text `.env` on its own:
  it asks `[y/N]` (default no) and, with no terminal to ask on, saves nothing
  and exits 1. A key stored in the keychain is read back to confirm it is there.
- A recipe of your own in `~/.oathkey/recipes` that replaces a built-in
  one is now announced in `list` and at the start of `connect`.
- Copy-and-go never takes a link as the key, says plainly that the clipboard
  is emptied, and 8 built-in recipes (OpenAI, Anthropic, Groq, Hugging Face,
  Replicate, SendGrid, Tavily, OpenRouter) recognise their own key format.
- A folder named `.env` is refused before the browser opens.
- Packaging: GitHub Actions run the tests on Linux, Windows and macOS (Python
  3.10, 3.12, 3.14) and build the package; tagged releases publish to PyPI.
  `.gitattributes` keeps line endings consistent. Python 3.14 and the three
  operating systems are listed in the package metadata.

## 0.4.1

- The public-API list ignores a cache dated in the future.
- Recipes saved with a byte-order mark load.
- Windows device names (`nul`, `con`, ...) are refused as recipe names.
- `forget` looks the Secret Service entry up first.
- HTTP error responses are closed.

## 0.4.0

- Copy-and-go (`--clipboard`), two-value credentials, every common check
  (headers, basic, field, query, OAuth2 client credentials, AWS SigV4),
  `--via-cli`, 6 new recipes.

## 0.3.3

- Recipes may contain non-breaking spaces and emoji; closed standard streams
  give one line; `forget` says what it removed.

## 0.3.2

- `.env` values that are safe to `source`; hostile recipe text is escaped;
  validation uses GET/HEAD only; keychain timeouts; public-suffix heuristics.

## 0.3.1

- Byte-exact `.env` saves, no writes through links, CRLF and duplicate keys,
  international host names, MCP error codes, closed pipes on Windows.

## 0.3.0

- Registrable-domain comparison, safer key saving, `forget`, 25 verified
  recipes.

## 0.2.0

- Stops redirect key leaks, private `.env` writes, install layout fix, OS
  keychain storage.
