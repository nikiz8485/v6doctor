# Changelog

## v0.1.2 – 2026-12-16

- `broken-ipv6-slow` now says whether IPv6 fails by timeout (slow loading) or immediately (fast fallback to IPv4, IPv6 unusable). Found in real Docker scenarios.
- README example is now real output from the Docker scenario job instead of a fixture.

## v0.1.1 – 2026-12-16

- Fix: a link-local address that is still `tentative` right after link-up (duplicate address detection running) is no longer reported as an address problem. Found in real Docker scenarios.
- Fix: missing full stop in the `address-problems` detail.
- CI: new job runs v6doctor inside Docker containers with real IPv6 states (global prefix without uplink, ULA only, IPv6 disabled) and checks the finding ids.

## v0.1.0 – 2026-12-16

- First release: read-only IPv6 diagnosis with 14 finding ids, human and `--json` output, `--offline`, `--iface`.
