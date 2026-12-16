# v6doctor

A Linux command that explains why IPv6 does not work, or makes things slow, on the current machine, and gives a concrete fix hint for each finding. It is read-only, needs no root and changes nothing.

## Why

The classic failure: the machine has an IPv6 address and an AAAA-capable resolver, but IPv6 packets go nowhere. Clients try IPv6 first, wait for the timeout, then fall back to IPv4, so every site loads slowly. Existing material is either a guide (RIPE, OpenWrt) or a test page such as test-ipv6.com that only says "works" or "does not work". v6doctor looks at the local state (kernel, sysctl, network manager, addresses, routes, resolver) and, unless told not to, at actual connectivity, and reports the most likely cause.

## Install

    pipx install git+https://github.com/nikiz8485/v6doctor

From source (Python 3.10+, standard library only):

    git clone https://github.com/nikiz8485/v6doctor
    cd v6doctor
    PYTHONPATH=src python3 -m v6doctor

## Usage

    v6doctor                  # diagnose, with network probes
    v6doctor --offline        # state checks only, no network probes
    v6doctor --iface wlan0    # force the interface
    v6doctor --json           # machine-readable output
    v6doctor --version

Default interface: the one with the IPv6 default route, else the one with the IPv4 default route, else the first non-loopback interface that is up. Colours are used only on a TTY with NO_COLOR unset.

## Checks

When a root cause is found, its consequences are not reported separately (for example a disabled IPv6 stack does not also yield a "no global address" error).

| id | what it means |
| --- | --- |
| no-network | no IPv4 and no IPv6 default route; stops there |
| kernel-disabled | `ipv6.disable=1` on the kernel command line, or `disable_ipv6=1` on `all` or the uplink |
| nm-ipv6-disabled | NetworkManager connection has `ipv6.method=disabled` |
| nm-ipv6-ignore | NetworkManager connection has `ignore` or `link-local` and no global address exists |
| ra-ignored | `accept_ra=0`, or `forwarding=1` with `accept_ra<2`, and no address or route as a result |
| no-global-address | only link-local, or only ULA (router has IPv6 internally but no upstream prefix) |
| address-problems | dadfailed, tentative or deprecated addresses |
| no-default-route | global address but no IPv6 default route |
| broken-ipv6-slow | address, route and AAAA present, but IPv6 TCP fails while IPv4 works |
| ipv6-slower | both work, IPv6 connect more than 2x and 100 ms slower |
| pmtu-blackhole | IPv6 TCP connect works but the TLS download over IPv6 times out (in the handshake or later) while IPv4 works, or tracepath reports a path MTU below 1280 |
| dns-no-aaaa | IPv6 works but the resolver returns no AAAA records |
| privacy-extensions | `use_tempaddr=0` on the uplink (info only) |
| ok | everything passed; one summary line |

## Example

A real run, from the CI job that starts Docker containers with real IPv6 states (`tests/docker/scenarios.sh`). This container is on a Docker network with a global prefix and an IPv6 default route, but the host has no IPv6 uplink:

```
v6doctor 0.1.2
interface:     eth0
  global:      2001:db8:1::2/64
  ULA:         -
  link-local:  fe80::88e9:4aff:fe73:8174/64
default route: v6 via 2001:db8:1::1 dev eth0; v4 via 172.18.0.1 dev eth0
manager:       unknown

[ERR] IPv6 looks configured but does not work (broken-ipv6-slow)
      Global address and default route are present and DNS returns AAAA for 3/3 names, yet
      IPv6 TCP connects fail (2606:4700:4700::1111: OSError: [Errno 101] Network is
      unreachable; 2001:4860:4860::8888: OSError: [Errno 101] Network is unreachable)
      while IPv4 works. The failure is immediate, so clients fall back to IPv4 quickly,
      but IPv6 is unusable.
      fix: Fix the router/ISP IPv6 path (firewall, missing upstream route, broken prefix).
      Last resort: sudo sysctl -w net.ipv6.conf.eth0.disable_ipv6=1 (also hides the
      symptom, loses IPv6), or prefer IPv4 in /etc/gai.conf with 'precedence ::ffff:0:0/96
      100'.

[INFO] IPv6 privacy extensions are off (privacy-extensions)
      net.ipv6.conf.eth0.use_tempaddr=0: outgoing connections use the stable address
      derived from the interface, which can be tracked.
      fix: sudo sysctl -w net.ipv6.conf.eth0.use_tempaddr=2 (persist in /etc/sysctl.d/).
```

The same job also checks a ULA-only network (`no-global-address`), a container with IPv6 disabled by sysctl (`kernel-disabled`) and an `--offline` run (`ok`). The remaining cases (PMTU blackhole, NetworkManager settings, Router Advertisements ignored) are covered by fixture tests; `--replay tests/fixtures/<name>` renders them, e.g. `python3 -m v6doctor --replay tests/fixtures/pmtu-blackhole`.

## Limits

- Linux only. It calls `ip`, `nmcli`, `networkctl`, `rdisc6`, `tracepath` and reads `/proc`; missing tools are skipped.
- The probes are heuristics: a few TCP connects and one TLS download to public hosts (Cloudflare, Google). A blocked or filtered path to those hosts can look like broken IPv6.
- No root, so no raw packet capture. The Router Advertisement check runs only if `rdisc6` is installed and works unprivileged, and only when the host has no global address or default route.
- Router- and ISP-side causes can only be inferred from what the host sees.
- It does not change anything; fixes are hints you apply yourself.
- `--offline` skips all network probes, `rdisc6` and `tracepath`.

## Exit codes

- 0: no error findings (warnings and info are fine)
- 1: at least one error finding
- 2: usage or internal error

## Development

    python3 -m unittest discover -s tests -v

System access goes through a command runner and a file reader, network access through functions in `probes.py`; tests replace both with fixtures in `tests/fixtures/` (raw `ip -j` output and recorded probe results, documentation prefixes only).

## License

MIT
