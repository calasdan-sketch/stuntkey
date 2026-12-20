# stuntkey documentation

| Page | Read it when |
|---|---|
| [../README.md](../README.md) | You want the short front page: what it is, how to start, what it does not do. |
| [guide.md](guide.md) | You want the full guide, starting with a path for people who do not write code. |
| [THREAT_MODEL.md](THREAT_MODEL.md) | You want to know what stuntkey protects, from whom, and where it stops, with links to the code. |
| [SECURITY_REVIEW_BRIEF.md](SECURITY_REVIEW_BRIEF.md) | You are an outside reviewer and want the scope. |
| [packaging.md](packaging.md) | You are building the `.pyz`, the stand-alone program, or the Homebrew, Scoop, winget or npx packages (none is published yet). Measured start-up times are here too. |
| [site/](site/index.html) | The static pages for the product website. They load nothing from other servers: fonts are the system's own (decided 2026-12-01; see the comment at the top of `site/styles.css`). |
| [../ROADMAP.md](../ROADMAP.md) | You want to know what is next, what is deliberately left out, and how to add a recipe, a detector or an adapter. |

Before a release, check that every link resolves (offline, no network):

```bash
python scripts/check_links.py --repo-url https://github.com/calasdan-sketch/stuntkey
```

`docs/_work/` and `docs/brand/` are build material for the banner and screenshots, not documentation.
