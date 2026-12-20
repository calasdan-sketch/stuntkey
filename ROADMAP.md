# stuntkey roadmap

This is intent, not a promise: stuntkey is beta software built by a small team, and
dates are not committed. Anything shipped is in [CHANGELOG.md](CHANGELOG.md); anything not
there has not shipped.

## Next

1. **Independent review.** No outside security review has been done. The scope for a
   reviewer is one page: [docs/SECURITY_REVIEW_BRIEF.md](docs/SECURITY_REVIEW_BRIEF.md).
2. **Verify the hook outside Windows.** The Read and Grep masking shape was tested live
   once, on Windows. Doing the same on macOS and Linux, and after each Claude Code
   update, is the main open verification item (see "Known limits" in
   [SECURITY.md](SECURITY.md)).
3. **Verify the other agents' hook adapters.** `codex` and `gemini` follow vendor
   documentation read on 2026-11-30; `cursor` and `copilot` are marked experimental
   because their documentation could not be fully read. They move out of experimental
   only after a real run against the agent. Current status:
   `stuntkey hook install --help` and the header of `stuntkey/adapters.py`.
4. **More recipes.** A recipe is one JSON file and the cheapest way to help
   ([CONTRIBUTING.md](CONTRIBUTING.md)).
5. **Spending loops the hook cannot see.** Since 0.9.11 the hook refuses the plain
   shell form of an endless loop of remote calls, which closed the two spending-loop
   probes in `leakbench`. A loop inside a script, in another language, or with its
   address in a variable is still stopped only by spending caps. Open.

## Deliberately out of scope

These are choices, not gaps. If you need them, use a different tool next to stuntkey.

- **A network firewall or general data-loss prevention.** stuntkey is a key broker
  plus a hook. It does not inspect all outbound traffic, and it does not contain a
  process at the operating-system level. Tools that do that exist (see "How we compare"
  in the [README](README.md)).
- **A team secrets platform.** No server, no accounts, no sync, no shared vault. Keys
  stay on one computer, in its keychain.
- **Protecting you from malware or an AI that runs programs as you.** Anything running
  as your user can read your keychain. Run risky agents in a separate account or
  container.
- **Hiding data.** API replies go to your AI. Only the key is scrubbed.
- **Dependencies.** The standard library only. A test fails if that changes.

## Add a recipe, a detector or an adapter in about 15 minutes

Each of the three is a small, local change with a test. Run the suite with
`python -m unittest discover -s tests` (no network, no real keys). Use fake keys only,
and set `STUNTKEY_KEYCHAIN=memory` for manual trials.

**A recipe** (a service stuntkey can add, test and send a key to): copy the template in
[CONTRIBUTING.md](CONTRIBUTING.md) into `stuntkey/recipes/<slug>.json`, cite the
vendor's own docs for every URL and header, then run
`python -m stuntkey doctor-recipes <slug>` and add a test beside the existing ones in
`tests/test_recipes.py`. Anything the docs do not confirm goes under `"unverified"`.

**A detector** (a key format `stuntkey scan` should recognise): add one row to the
pattern table in `stuntkey/scan.py` (service or `None`, label, regular expression,
confidence `known` or `guess`, flag). Use `known` only for a format the vendor
documents. Add a made-up key that matches and a near-miss that must not match to
`tests/test_scan.py`. Keep the expression free of nested repetition; a test times every
pattern.

**An adapter** (the hook for another coding agent): add the agent's name to `AGENTS` in
`stuntkey/adapters.py`, translate its payload into the Claude-shaped one, answer in its
own "no" format, and write the vendor page you read, and the date, into the status
text. If you could not read the page, add the agent to `EXPERIMENTAL`. Test it in
`tests/test_r20_adapters.py` with a payload copied from the vendor's docs.

## Versioning and deprecation

- **Version.** `0.x` means beta: a minor version (`0.9` to `0.10`) may change output and
  flags, and says so in [CHANGELOG.md](CHANGELOG.md). A patch version (`0.9.7` to
  `0.9.8`) fixes bugs and wording.
- **Machine output.** `--json` documents carry `schema_version`. Keys may be added
  without a bump; removing or renaming one needs a bump and a changelog line.
- **Commands.** A command is not removed silently. A renamed command keeps its old
  spelling working (`connect`, `add`, `import` and `mint` still do); the old spelling
  is listed under `stuntkey help --everything`, not removed from it.
- **Security fixes** go only to the latest release on PyPI. Upgrade first
  (`pipx upgrade stuntkey`).
- **Python.** 3.10 to 3.14.

## Reporting a security problem

Privately, please: GitHub private reporting
(<https://github.com/calasdan-sketch/stuntkey/security/advisories/new>) or
security@calasautomations.com. Details, scope and the 90-day disclosure window are in
[SECURITY.md](SECURITY.md).

## Honest limits of the threat model

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and `stuntkey limits`. In short:

- The hook protects a key stuntkey was told about. A key it never saw, in a format it
  does not know, still reached the agent in 5 of the 64 leak probes of the benchmark.
- The hook is built for Claude Code; the adapters for other agents (Codex, Gemini;
  Cursor and Copilot experimental) are listed above with their verification status.
  Claude Desktop and VS Code get only the broker (MCP).
- A program started with `stuntkey run` holds the key and can print it.
- The hook is fail-open after the call: if it crashes or times out, output is shown as
  it is.
- The activity log is tamper-evident, not tamper-proof.
- Any program running as you can read file storage (the fallback when there is no
  keychain).

## Part of a small family

stuntkey is made by Calas Automations next to scoutvet, a separate tool that vets
GitHub repos and install commands before an agent runs them. They are separate
programs with separate installs. scoutvet can use a key kept in stuntkey for web
search, and neither needs the other.
