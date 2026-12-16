#!/usr/bin/env bash
# Real-system scenarios in Docker (CI only): each container gets a real IPv6 state,
# v6doctor runs inside it and must report the expected finding id.
set -u
IMG=v6doctor-test
docker build -q -t "$IMG" -f tests/docker/Dockerfile . >/dev/null
docker network create --ipv6 --subnet 2001:db8:1::/64 v6gua >/dev/null
docker network create --ipv6 --subnet fd00:db8:1::/64 v6ula >/dev/null
fail=0
check() { # name expected-id extra-v6doctor-args docker-args...
  name=$1 want=$2 extra=$3; shift 3
  out=$(docker run --rm "$@" "$IMG" python -m v6doctor --json $extra)
  ids=$(printf '%s' "$out" | python3 -c 'import json,sys;print(" ".join(f["id"] for f in json.load(sys.stdin)["findings"]))')
  if [[ " $ids " == *" $want "* ]]; then echo "PASS $name: $ids"; else echo "FAIL $name: want $want, got: $ids"; fail=1; fi
  docker run --rm "$@" "$IMG" python -m v6doctor $extra | sed 's/^/    /'
}
check gua-no-uplink    broken-ipv6-slow  ""        --network v6gua
check ula-only         no-global-address ""        --network v6ula
check kernel-disabled  kernel-disabled   ""        --sysctl net.ipv6.conf.all.disable_ipv6=1
check offline-gua      ok                --offline --network v6gua
exit $fail
