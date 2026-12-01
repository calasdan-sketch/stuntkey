## What changed

<!-- One or two plain sentences. -->

## Recipe changes (delete if none)

- [ ] I linked the vendor's own docs page that shows each step, URL and header I changed: <!-- paste link(s) -->
- [ ] I ran a smoke test with a FAKE key (see CONTRIBUTING.md) and the output was as expected
- [ ] Anything the docs do not confirm is listed under `"unverified"` in the recipe
- [ ] `accept` (copy-and-go gate) uses only a documented shape, loosely - or is left out
- [ ] `python -m unittest discover -s tests` passes

## Detector or adapter changes (delete if none)

- [ ] A detector row has a made-up matching key and a near-miss that must not match in `tests/test_scan.py`
- [ ] An adapter names the vendor page I read and the date, or is listed in `EXPERIMENTAL`
- [ ] The CHANGELOG has a line for anything a user can see

## Never in a pull request

No real keys, tokens or passwords - not even revoked ones.
