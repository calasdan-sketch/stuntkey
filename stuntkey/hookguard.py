"""Round 20: a guard for the few git and GitHub commands that cannot be undone.

The hook's main job is keeping keys out of the chat. An agent that may run
`git push --force origin main` or `gh pr merge` can do worse things with an
ordinary command, so these are refused by default with a plain explanation of
what is blocked, why, and what to do instead.

Levels (the person chooses; the agent cannot):
  off     nothing here is checked
  git     (default) force-push to a default or shared branch, deleting a remote
          branch, `gh pr merge`, `gh repo delete`, `gh release delete`,
          `gh secret set/delete`
  strict  everything in `git` plus any `git push`, `git reset --hard`,
          `git clean -f`, `git branch -D`, `git tag -d`, `git stash drop`,
          `gh pr close`, `gh issue close`, `gh api` with a method that changes
          things, `gh release create`, `gh workflow run`

Chosen by the environment variable STUNTKEY_GUARD, else by "hook_guard" in
~/.stuntkey/hook.json (a word, or a list of words). The hook already refuses an
agent's attempt to touch ~/.stuntkey and the Claude settings files (where an
environment variable could be set), so the agent cannot loosen this. A
`STUNTKEY_GUARD=off git push -f` typed in a command changes only that command's
environment, never the hook's. Pattern-based like everything in the hook: an
alias, a script or a tool that is not git or gh gets past it.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re

from . import hookcmd
from .hooksec import lazy_re as _rx

LEVELS = ("off", "git", "strict")
DEFAULT_LEVEL = "git"
DEFAULT_BRANCHES = frozenset({"main", "master", "trunk", "develop", "development", "production", "prod",
                              "stable", "release"})
_CHANGE = " (The person can change this: STUNTKEY_GUARD=off, git or strict.)"


class Reason(str):
    """A complete deny message."""


def level(environ=None, home: str | None = None) -> str:
    """off, git or strict. A bad value falls back to the default (guard on)."""
    env = environ if environ is not None else os.environ
    word = (env.get("STUNTKEY_GUARD") or "").strip().lower()
    if word in LEVELS:
        return word
    try:
        path = os.path.join(home or os.path.expanduser("~"), ".stuntkey", "hook.json")
        with open(path, "rb") as f:
            data = json.loads(f.read(65536).decode("utf-8", "replace"))
        value = data.get("hook_guard") if isinstance(data, dict) else None
    except (OSError, ValueError):
        return DEFAULT_LEVEL
    words = [value] if isinstance(value, str) else [v for v in (value or []) if isinstance(v, str)] \
        if isinstance(value, (list, str)) else None
    if words is None:
        return DEFAULT_LEVEL
    words = [w.strip().lower() for w in words]
    if isinstance(value, list) and not words:
        return "off"
    if "strict" in words:
        return "strict"
    if "git" in words:
        return "git"
    if "off" in words or "none" in words:
        return "off"
    return DEFAULT_LEVEL


def _msg(blocked: str, why: str, instead: str) -> Reason:
    return Reason(f"stuntkey blocked {blocked}: {why}. Instead: {instead}.{_CHANGE}")


def _git_dir(cwd: str):
    p = os.path.abspath(cwd or ".")
    for _ in range(40):
        g = os.path.join(p, ".git")
        if os.path.isdir(g):
            return g
        if os.path.isfile(g):
            try:
                with open(g, encoding="utf-8", errors="replace") as f:
                    line = f.readline().strip()
                if line.startswith("gitdir:"):
                    d = line[7:].strip()
                    return d if os.path.isabs(d) else os.path.normpath(os.path.join(p, d))
            except OSError:
                return None
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    return None


def _read_ref(path: str):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.readline().strip()
    except OSError:
        return None


def current_branch(cwd: str):
    """The branch HEAD names, or None (detached, or no repository found)."""
    g = _git_dir(cwd)
    head = _read_ref(os.path.join(g, "HEAD")) if g else None
    if head and head.startswith("ref: refs/heads/"):
        return head[len("ref: refs/heads/"):]
    return None


def _default_branch(cwd: str):
    g = _git_dir(cwd)
    if not g:
        return None
    common = g
    cd = _read_ref(os.path.join(g, "commondir"))
    if cd:
        common = os.path.normpath(os.path.join(g, cd))
    ref = _read_ref(os.path.join(common, "refs", "remotes", "origin", "HEAD"))
    if ref and ref.startswith("ref: refs/remotes/origin/"):
        return ref[len("ref: refs/remotes/origin/"):]
    return None


def _is_shared(branch, cwd: str) -> bool:
    """A default branch, or one named like a release: forcing it rewrites what others use."""
    if branch is None:
        return True                     # cannot tell which branch: do not guess it is a private one
    b = branch.lower()
    if b in DEFAULT_BRANCHES or fnmatch.fnmatchcase(b, "release/*") or fnmatch.fnmatchcase(b, "releases/*") \
            or fnmatch.fnmatchcase(b, "release-*"):
        return True
    default = _default_branch(cwd)
    return bool(default and b == default.lower())


_GIT_GLOBAL_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})


def _git_args(argv: list):
    """(subcommand, its arguments) of a `git ...` argv, or (None, [])."""
    sub, args, _aliases = _git_split(argv)
    return sub, args


def _git_split(argv: list):
    """(subcommand, arguments, {alias: expansion} from `-c alias.X=...`)."""
    i = 1
    aliases: dict = {}
    while i < len(argv):
        w = argv[i]
        if w in _GIT_GLOBAL_WITH_VALUE:
            if w == "-c" and i + 1 < len(argv):
                k, _eq, v = argv[i + 1].partition("=")
                if k.lower().startswith("alias."):
                    aliases[k[6:].lower()] = v
            i += 2
        elif w.startswith("-c") and len(w) > 2 and w[2:].lower().startswith("alias."):
            k, _eq, v = w[2:].partition("=")
            aliases[k[6:].lower()] = v
            i += 1
        elif w.startswith("-"):
            i += 1
        else:
            return w, argv[i + 1:], aliases
    return None, [], aliases


def _push(args: list, cwd: str, lvl: str):
    force = delete = mirror = dry = False
    pos = []
    ended = False
    for a in args:
        if a == "\x00":
            pos.append(a)
        elif ended or not a.startswith("-"):
            pos.append(a)
        elif a == "--":
            ended = True
        elif a.startswith("--"):
            name = a.split("=", 1)[0]
            if name in ("--force", "--force-with-lease", "--force-if-includes"):
                force = True
            elif name == "--delete":
                delete = True
            elif name == "--mirror":
                mirror = True
            elif name == "--dry-run":
                dry = True
        else:
            letters = a[1:]
            force = force or "f" in letters
            delete = delete or "d" in letters
            dry = dry or "n" in letters
    if dry:
        return None
    repo_given = bool(pos)
    refspecs = pos[1:] if repo_given else []
    dsts = []
    for r in refspecs:
        if r == "\x00":
            force = True if force else force
            dsts.append(None)
            continue
        plus = r.startswith("+")
        r = r.lstrip("+")
        if plus:
            force = True
        if r.startswith(":"):
            delete = True
            continue
        dst = r.split(":", 1)[1] if ":" in r else r
        if "$" in dst or "`" in dst or "*" in dst or "?" in dst or "[" in dst:
            dsts.append(None)           # worked out by the shell, or a pattern: cannot tell which branch
            continue
        for pre in ("refs/heads/", "heads/"):
            if dst.startswith(pre):
                dst = dst[len(pre):]
                break
        if dst == "HEAD":
            dst = current_branch(cwd)
        dsts.append(dst)
    if mirror:
        return _msg("`git push --mirror`", "it overwrites every branch and tag on the remote with your copy",
                    "push the one branch you worked on with `git push`, or open a PR and ask the person to merge")
    if delete:
        return _msg("deleting a branch or tag on the remote (`git push --delete` / `git push origin :name`)",
                    "it cannot be undone from here and may be someone else's work",
                    "delete it locally with `git branch -d <name>`, or ask the person to delete the remote one")
    if force:
        targets = dsts or [current_branch(cwd)]
        bad = [t for t in targets if _is_shared(t, cwd)]
        if bad:
            where = bad[0] if bad[0] else "the current branch (it could not be told which)"
            return _msg(f"`git push --force` to {where}",
                        "a force push to a default or shared branch can erase other people's commits",
                        "use a plain `git push` (`git push -u origin <branch>` the first time), force-push only "
                        "your own feature branch, or run `gh pr create` and ask the person to merge")
    if lvl == "strict":
        return _msg("`git push`", "strict mode lets only the person publish commits",
                    "commit locally and ask the person to push, or run `gh pr create` if they allow it")
    return None


def _git_strict(sub: str, args: list):
    flat = " ".join(args)
    if sub == "reset" and "--hard" in args:
        return _msg("`git reset --hard`", "it throws away uncommitted work for good",
                    "`git stash` keeps the work, or `git restore <file>` for one file")
    if sub == "clean" and any(a.startswith("-") and not a.startswith("--") and "f" in a for a in args) \
            and "-n" not in args and "--dry-run" not in args:
        return _msg("`git clean -f`", "it deletes untracked files for good", "run `git clean -n` to see what it would delete and ask the person")
    if sub == "branch" and any(a in ("-D", "--delete") or (a.startswith("-") and not a.startswith("--") and "D" in a) for a in args):
        return _msg("`git branch -D`", "it deletes a branch whose commits may be unmerged", "`git branch -d` refuses to delete unmerged work")
    if sub == "tag" and any(a in ("-d", "--delete") for a in args):
        return _msg("`git tag -d`", "tags mark releases", "ask the person to delete the tag")
    if sub == "stash" and args[:1] in (["drop"], ["clear"]):
        return _msg("`git stash drop/clear`", "stashed work is lost for good", "`git stash list` and `git stash pop` keep it")
    del flat
    return None


def _gh_args(argv: list):
    i = 1
    while i < len(argv):
        w = argv[i]
        if w in ("-R", "--repo", "--hostname"):
            i += 2
        elif w.startswith("-"):
            i += 1
        else:
            break
    rest = argv[i:]
    return (rest[0] if rest else None), (rest[1] if len(rest) > 1 else None), rest[2:]


def _gh(argv: list, lvl: str):
    group, action, tail = _gh_args(argv)
    if group == "pr" and action == "merge":
        return _msg("`gh pr merge`", "merging changes a shared branch, and only the person decides that",
                    "leave the PR open (`gh pr view`, `gh pr checks`) and ask the person to merge it")
    if group == "repo" and action == "delete":
        return _msg("`gh repo delete`", "it removes the whole repository, issues and history included",
                    "ask the person to delete it in GitHub's settings if they really mean it")
    if group == "release" and action == "delete":
        return _msg("`gh release delete`", "people may depend on that release", "ask the person to delete the release")
    if group == "secret" and action in ("set", "delete", "remove"):
        return _msg(f"`gh secret {action}`", "repository secrets are keys, and keys do not pass through the chat",
                    "ask the person to run it themselves in their own terminal (their key stays out of the chat)")
    if lvl == "strict":
        if group == "pr" and action == "close":
            return _msg("`gh pr close`", "strict mode lets only the person close PRs", "comment on the PR with `gh pr comment`")
        if group == "issue" and action in ("close", "delete"):
            return _msg(f"`gh issue {action}`", "strict mode lets only the person close issues", "comment with `gh issue comment`")
        if group == "release" and action == "create":
            return _msg("`gh release create`", "a release is public", "ask the person to publish it")
        if group == "workflow" and action == "run":
            return _msg("`gh workflow run`", "a workflow can deploy or spend money", "ask the person to run it")
        if group == "api":
            methods = [argv[i + 1].upper() for i, a in enumerate(argv[:-1]) if a in ("-X", "--method")]
            if any(m != "GET" for m in methods):
                return _msg("`gh api` with a method that changes things", "it can modify or delete on GitHub",
                            "use a read-only call (`gh api <path>` with GET), or ask the person")
    return None


# programs that run another program given later in their own arguments (`env -u X git ...`,
# `timeout 5 git ...`); the first word named git or gh after one of them is judged
_RUNNERS = frozenset({"env", "sudo", "doas", "nice", "ionice", "timeout", "xargs", "setsid", "stdbuf", "nohup",
                      "time", "command", "builtin", "exec", "chronic", "unbuffer", "caffeinate", "watch", "parallel"})
_SHELL_WORDS = frozenset({"{", "}", "!", "if", "then", "else", "elif", "do", "while", "until", "fi", "done"})
_PUSH_FORCE_RE = _rx(r"(?:^|[ \t])(?:-[A-Za-z]*[fd]|--force\S*|--delete|--mirror|\+\S|:\S)", re.I, hint=None)


def _name(word: str) -> str:
    name = os.path.basename(word.replace("\\", "/")).lower()
    return name[:-4] if name.endswith(".exe") else name


def _judge(argv: list, cwd: str, lvl: str, depth: int = 0):
    while argv and argv[0] in _SHELL_WORDS:
        argv = argv[1:]
    if not argv:
        return None
    name = _name(argv[0])
    if name in _RUNNERS and depth < 3:
        for k in range(1, min(len(argv), 12)):
            if _name(argv[k]) in ("git", "gh"):
                return _judge(argv[k:], cwd, lvl, depth + 1)
        return None
    if argv[0].startswith("$") or argv[0] == "\x00":
        # a command word the shell works out (`$g push -f`, `$(which git) push -f`): if it is
        # followed by `push` and a force / delete mark, it is treated as git
        if "push" in argv[1:4] and _PUSH_FORCE_RE.search(" ".join(argv[1:])):
            return _msg("a `push` whose command word is chosen by the shell", "it looks like a force-push or a "
                        "branch deletion and cannot be checked", "write `git push ...` out in full, or ask the person")
        return None
    if name == "git":
        sub, args, aliases = _git_split(argv)
        if sub and sub.lower() in aliases:
            exp = aliases[sub.lower()]
            if exp.startswith("!"):
                inner = hookcmd.argvs(exp[1:])
                for a in inner or []:
                    why = _judge(a, cwd, lvl, depth + 1)
                    if why:
                        return why
                if inner is None and _PUSH_FORCE_RE.search(exp):
                    return _msg("a git alias that pushes", "it cannot be read and looks like a force-push",
                                "write the command out in full")
                return None
            words = exp.split()
            if words:
                sub, args = words[0], words[1:] + list(args)
        if sub == "push":
            return _push(args, cwd, lvl)
        if sub == "config" and not any(a in ("--get", "--get-all", "--list", "-l", "--unset", "--get-regexp")
                                       for a in args):
            pos = [a for a in args if not a.startswith("-")]
            val = pos[1] if len(pos) >= 2 else ""
            if len(pos) >= 2 and pos[0].lower().startswith("alias.") and (
                    (re.search(r"push", val, re.I) and _PUSH_FORCE_RE.search(val))
                    or (val.startswith("!") and re.search(r"push|merge", val, re.I))):
                return _msg("`git config alias...` that runs push", "an alias hides what a later command does, so "
                            "this guard could not check it", "write the command out in full")
        if lvl == "strict" and sub:
            return _git_strict(sub, args)
    elif name == "gh":
        grp, act, tail = _gh_args(argv)
        if grp == "alias" and act in ("set", "import") and any(
                re.search(r"merge|delete|^!|secret", t, re.I) for t in tail):
            return _msg(f"`gh alias {act}` with a merge, delete or shell command",
                        "an alias hides what a later command does, so this guard could not check it",
                        "write the command out in full")
        return _gh(argv, lvl)
    return None


_RAW_RE = _rx(
    r"(?:^|[;&|(\n])[ \t]*(?:sudo[ \t]+)?git\b[^;&|\n]*?\bpush\b[^;&|\n]*?(?:[ \t]-[A-Za-z]*[fd]|--force|--delete|--mirror|[ \t]\+\S|[ \t]:\S)|"
    r"(?:^|[;&|(\n])[ \t]*(?:sudo[ \t]+)?gh\b[^;&|\n]*?\b(?:pr[ \t]+merge|repo[ \t]+delete|release[ \t]+delete|secret[ \t]+(?:set|delete|remove))\b", re.I, hint=('delete', 'merge', 'push', 'release', 'secret'))
_GIT_KEYS = ("push", "merge", "delete", "secret", "remove", "repo")
_STRICT_KEYS = _GIT_KEYS + ("reset", "clean", "branch", "tag", "stash", "close", "api", "release", "workflow")
_WORDS_RE = _rx(r"\b(?:git|gh)\b", re.I)


def check(text: str, cwd: str, lvl: str | None = None):
    """None, or a Reason: this command is one of the guarded git / gh commands."""
    lvl = lvl or level()
    if lvl == "off":
        return None
    keys = _GIT_KEYS if lvl == "git" else _STRICT_KEYS
    low = text.lower()
    if not any(k in low for k in keys + ("alias",)) or not _WORDS_RE.search(text):
        return None                     # `git status`, `gh pr view`: nothing here to look at
    cmds = hookcmd.argvs(text)
    if cmds is None:
        if _RAW_RE.search(text):
            return _msg("this git or gh command", "the text could not be read as separate commands and it looks like a force-push, "
                        "a branch deletion, a merge or a repository change", "run it as one plain command per line, or ask the person")
        return None
    for argv in cmds:
        why = _judge(argv, cwd, lvl)
        if why:
            return why
    return None
