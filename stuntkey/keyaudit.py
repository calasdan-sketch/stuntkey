"""`stuntkey audit-token <service>`: what could a stored key of this kind do?

STATIC and OFFLINE: the answers come from the tables below (written from each vendor's
public docs, which can change) and from the recipe's own `least_privilege` / `revoke`
fields. Nothing is sent anywhere. Every answer is labelled "from docs, verify": the real
permissions of YOUR key are shown only on the vendor's page for that key. When a key is
stored, only the first few characters decide which kind of key it is; they are never
printed.
"""
from __future__ import annotations

import sys

LABEL = "from docs, verify"
TABLE = {
    "github": [
        ("github_pat_", "fine-grained personal access token",
         "Limited to the repositories and permissions chosen when it was made, and it expires. "
         "Worst case = those permissions on those repositories (for example contents: write)."),
        ("ghp_", "classic personal access token",
         "Not limited to one repository: with the `repo` scope it reads and writes EVERY "
         "repository you can access, public and private; `workflow`, `admin:org`, `delete_repo` "
         "go further. It may never expire."),
        ("gho_", "OAuth app token", "Whatever scopes the person granted that app."),
        ("ghs_", "app installation token", "The app's permissions on the repositories it was installed on; expires in an hour."),
    ],
    "openai": [
        ("sk-admin-", "organization admin key",
         "Manages the whole organization: other keys, members, projects, usage and billing data."),
        ("sk-proj-", "project key",
         "Limited to one project, and to the permission set chosen for the key (All, Restricted "
         "or Read only). Under 'All' it can run any model on the project's budget."),
        ("sk-", "legacy or user key",
         "Everything the account's default project can do: spend money on any model, read "
         "files and fine-tunes uploaded to it."),
    ],
    "stripe": [
        ("sk_live_", "live secret key",
         "Full access to the live account: create charges and refunds, read every customer and "
         "payment, change settings, move money out where payouts are enabled."),
        ("rk_live_", "live restricted key", "Only the resources ticked when it was made (and read vs write for each)."),
        ("sk_test_", "test-mode secret key", "Full access to TEST data only; no real money moves."),
        ("rk_test_", "test-mode restricted key", "Only the ticked resources, in test mode."),
    ],
}


def classify(service: str, stored: str | None) -> tuple[str, str]:
    """(kind, what it can do) from the key's first characters, or the generic line."""
    rows = TABLE.get(service, [])
    if stored:
        for prefix, kind, can in rows:
            if stored.startswith(prefix):
                return kind, can
    return "", ""


def audit(service: str, catalog: dict, stored: str | None = None, out=None) -> int:
    out = out or sys.stdout
    recipe = catalog.get(service)
    if not recipe:
        out.write(f"No recipe for '{service}'.\n")
        return 1
    out.write(f"{recipe.get('display', service)} key ({LABEL}; offline, nothing was sent)\n")
    kind, can = classify(service, stored)
    if kind:
        out.write(f"  Your stored key looks like a: {kind}\n  What it can do: {can}\n")
    elif service in TABLE:
        out.write("  The kinds of key this service has:\n")
        for _p, k, c in TABLE[service]:
            out.write(f"    - {k}: {c}\n")
    else:
        out.write("  No built-in table for this service; the recipe's own advice follows.\n")
    lp = recipe.get("least_privilege") or {}
    if lp.get("summary"):
        out.write(f"  Smallest key to ask for: {lp['summary']}\n")
    rv = recipe.get("revoke") or {}
    if rv.get("page"):
        out.write(f"  Where to see its real permissions and revoke it: {rv['page']}\n")
    elif recipe.get("key_url"):
        out.write(f"  Where to see its real permissions: {recipe['key_url']}\n")
    return 0


def cmd(service: str, catalog: dict, out=None) -> int:
    stored = None
    try:
        from . import remote
        recipe = catalog.get(service)
        if recipe:
            vals = remote.collect_values(recipe, "")
            stored = next(iter(vals.values()), None)
    except Exception:
        stored = None
    return audit(service, catalog, stored, out)
