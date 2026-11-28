#!/usr/bin/env bash
# Check that compose.yaml runs a public-certificate pen as intended: no step-ca,
# no privileged core-mesh or portal Caddy containers (I-15), registrar embeds
# tsnet + DNS + portal unprivileged/read-only/cap_drop ALL, and only registrar
# sees challenge-dns and home TLS.
set -euo pipefail
cd "$(dirname "$0")/.."
export ZONE=bobo.pens.hogman.network PUBLIC_HOST=bobo.gate.hogman.network NETWORK=bobo HOGMAN_UID=65532 HOGMAN_GID=65532
cfg="$(docker compose -p check -f compose.yaml config --format json)"
fail() { echo "FAIL: $*" >&2; exit 1; }
svcs="$(jq -r '.services | keys[]' <<<"$cfg")"
grep -qx step-ca <<<"$svcs" && fail "step-ca would start"
grep -qx core-mesh <<<"$svcs" && fail "core-mesh should be folded into registrar (I-15)"
grep -qx portal <<<"$svcs" && fail "portal Caddy should be folded into registrar (I-15)"
jq -e '.services.registrar.read_only == true' <<<"$cfg" >/dev/null || fail "registrar must be read_only"
jq -e '.services.registrar.cap_drop == ["ALL"] and ((.services.registrar.cap_add // []) | length) == 0' <<<"$cfg" >/dev/null || fail "registrar must drop ALL caps and add none"
jq -e '((.services.registrar.devices // []) | length) == 0' <<<"$cfg" >/dev/null || fail "registrar must not mount /dev/net/tun or any devices"
jq -e '.services.registrar.environment.TSNET_STATE_DIR == "/var/lib/registrar/tsnet"' <<<"$cfg" >/dev/null || fail "registrar missing TSNET_STATE_DIR"
jq -e '.services.registrar.environment.PORTAL_DIR == "/srv/portal"' <<<"$cfg" >/dev/null || fail "registrar missing PORTAL_DIR"
jq -e '.services.registrar.environment.CHALLENGE_DNS_URL == "unix:///run/hogman-acme/api.sock"' <<<"$cfg" >/dev/null || fail "registrar missing CHALLENGE_DNS_URL"
jq -e '.services.registrar.environment.HOME_TLS_DIR == "/home-tls"' <<<"$cfg" >/dev/null || fail "registrar missing HOME_TLS_DIR"
jq -e '.services.registrar.healthcheck.test | index("health")' <<<"$cfg" >/dev/null || fail "registrar has no health check"
mounts() { jq -r --arg s "$1" '.services[$s].volumes[]?.target' <<<"$cfg"; }
for s in $svcs; do
  for t in /run/hogman-acme /home-tls /run/caddy-admin /run/hogman-api; do
    if mounts "$s" | grep -qx "$t"; then
      case "$s:$t" in
        registrar:/run/hogman-acme|registrar:/home-tls) ;;
        *) fail "$s can see $t" ;;
      esac
    fi
  done
  mounts "$s" | grep -qx /pki && fail "$s still mounts /pki"
done
for s in $svcs; do
  jq -e --arg s "$s" '(.services[$s].cpus // 0) > 0 and .services[$s].cpu_shares == 256' <<<"$cfg" >/dev/null \
    || fail "$s must set cpus > 0 and cpu_shares: 256 (I-14)"
done
# Verify front-door overlay leaves only 2 active services (headscale + registrar).
front_cfg="$(docker compose -p check -f compose.yaml -f compose.front.yaml config --format json)"
front_svcs="$(jq -r '.services | keys | sort | join(",")' <<<"$front_cfg")"
[ "$front_svcs" = "headscale,registrar" ] || fail "front-door pen services = [$front_svcs], want [headscale,registrar]"
echo "public-certificate pen compose: ok"

# Verify every shipped Dockerfile FROM and Compose image is explicitly pinned
# by immutable @sha256 digest (no untagged or :latest images).
REPO="$(cd .. && pwd)"
shipped_from() {
  awk '
    FNR == 1 { split("", stages) }
    tolower($1) == "from" {
      i = 2
      while (i <= NF && substr($i, 1, 2) == "--") i++
      if (i > NF) next
      img = $i
      if (tolower(img) != "scratch" && !(tolower(img) in stages)) print img
      if ((i + 2) <= NF && tolower($(i + 1)) == "as") stages[tolower($(i + 2))] = 1
    }
  ' "$@"
}
expected_all="$(
  {
    jq -r '.services[].image // empty' <<<"$cfg" | grep -v '^hogman/'
    shipped_from \
      "$REPO/core/registrar/Dockerfile" \
      "$REPO/core/registrar/Dockerfile.prebuilt" \
      "$REPO/core/join/Dockerfile" \
      "$REPO/core/join/Dockerfile.sidecar" \
      "$REPO/core/join/Dockerfile.sidecar.prebuilt"
  } | sort -u
)"
[ -n "$expected_all" ] || fail "found no shipped container images"
while IFS= read -r img; do
  [[ "$img" =~ @sha256:[0-9a-f]{64}$ ]] || fail "shipped image is not pinned by immutable @sha256 digest: $img"
done <<< "$expected_all"
build_go_img="$(grep -m1 '^GO_IMAGE=' "$REPO/deploy/build-bins.sh" | cut -d'"' -f2)"
[[ "$build_go_img" =~ @sha256:[0-9a-f]{64}$ ]] || fail "deploy/build-bins.sh GO_IMAGE is not pinned by immutable @sha256 digest: $build_go_img"

echo "pinned shipped images:"
printf '  %s\n' $expected_all
echo "shipped container images check: ok"

# Verify non-root headscale/lib ownership migration in core/hogman uses an
# absolute host path mounted on /hslib (never /lib) and fails loudly on error.
tmp_mig="$(mktemp -d)"
trap 'rm -rf "$tmp_mig"' EXIT
mkdir -p "$tmp_mig/bin" "$tmp_mig/data/headscale/lib" "$tmp_mig/data/headscale/config" "$tmp_mig/data/join-dl"
cat > "$tmp_mig/bin/id" <<'SH'
#!/bin/sh
echo 1000
SH
cat > "$tmp_mig/bin/find" <<'SH'
#!/bin/sh
echo "$1/db.sqlite"
SH
cat > "$tmp_mig/bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "$@" > "$FAKE_DOCKER_LOG"
exit "${FAKE_DOCKER_RC:-0}"
SH
chmod +x "$tmp_mig/bin/id" "$tmp_mig/bin/find" "$tmp_mig/bin/docker"
mig_fn="$(awk '/^own_runtime_files\(\)/,/^}/' "$REPO/core/hogman")"
(
  cd "$REPO/core"
  export PATH="$tmp_mig/bin:$PATH"
  export DATA="$tmp_mig/data" HOGMAN_UID=1000 HOGMAN_GID=1000
  export FAKE_DOCKER_LOG="$tmp_mig/docker.args"
  die() { echo "hogman: $*" >&2; exit 1; }
  eval "$mig_fn"
  own_runtime_files
) || fail "non-root own_runtime_files migration failed unexpectedly"
grep -qx -- "$tmp_mig/data/headscale/lib:/hslib" "$tmp_mig/docker.args" \
  || fail "own_runtime_files did not mount $tmp_mig/data/headscale/lib:/hslib (got: $(tr '\n' ' ' < "$tmp_mig/docker.args"))"
grep -qx -- "/hslib" "$tmp_mig/docker.args" \
  || fail "own_runtime_files did not chown /hslib"
! grep -q -- ":/lib$" "$tmp_mig/docker.args" \
  || fail "own_runtime_files mounted onto /lib"
mig_err="$(
  cd "$REPO/core"
  export PATH="$tmp_mig/bin:$PATH"
  export DATA="$tmp_mig/data" HOGMAN_UID=1000 HOGMAN_GID=1000
  export FAKE_DOCKER_LOG="$tmp_mig/docker.args" FAKE_DOCKER_RC=1
  die() { echo "hogman: $*" >&2; exit 1; }
  eval "$mig_fn"
  own_runtime_files 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$mig_err" && fail "own_runtime_files swallowed docker chown failure"
grep -q "sudo chown -R 1000:1000 $tmp_mig/data/headscale/lib" <<<"$mig_err" \
  || fail "own_runtime_files failure missing manual chown hint: $mig_err"
echo "non-root headscale/lib migration check: ok"

# Verify shared-binary hosted mode (REGISTRAR_IMAGE + FRONT_DOOR=true):
# 1) compose.yaml resolves REGISTRAR_IMAGE when pinned to sha256:<64-hex>, and
#    falls back to hogman/registrar:dev when unset.
pinned_id="sha256:1111111111111111111111111111111111111111111111111111111111111111"
old_id="sha256:2222222222222222222222222222222222222222222222222222222222222222"
pinned_cfg="$(REGISTRAR_IMAGE="$pinned_id" docker compose -p check -f compose.yaml -f compose.front.yaml config --format json)"
[ "$(jq -r '.services.registrar.image' <<<"$pinned_cfg")" = "$pinned_id" ] \
  || fail "compose front config did not resolve pinned REGISTRAR_IMAGE"
[ "$(jq -r '.services.registrar.image' <<<"$cfg")" = "hogman/registrar:dev" ] \
  || fail "compose default registrar image changed unexpectedly"

# 2) core/hogman load_env + use_prebuilt_or_build behavior for hosted vs standalone.
tmp_shared="$(mktemp -d)"
trap 'rm -rf "$tmp_mig" "$tmp_shared"' EXIT
mkdir -p "$tmp_shared/bin" "$tmp_shared/pen/data" "$tmp_shared/pen/registrar"
cat > "$tmp_shared/pen/.env" <<'ENV'
NETWORK=bobo
ZONE=bobo.pens.hogman.network
PUBLIC_HOST=bobo.gate.hogman.network
FRONT_DOOR=true
ENV
printf 'REGISTRAR_IMAGE=%s\n' "$old_id" > "$tmp_shared/pen/data/state.env"
cat > "$tmp_shared/bin/docker" <<'SH'
#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  [ "$3" = "${FAKE_PRESENT_IMAGE:-}" ] && exit 0
  exit 1
fi
echo "unexpected docker call: $*" >&2
exit 99
SH
chmod +x "$tmp_shared/bin/docker"

hogman_fns="$(awk '
  /^valid_host\(\)/,/^}/ { print }
  /^valid_ipv4\(\)/,/^}/ { print }
  /^valid_image_id\(\)/,/^}/ { print }
  /^normalize_image_id\(\)/,/^}/ { print }
  /^valid_socket_path\(\)/,/^}/ { print }
  /^configure_runtime\(\)/,/^}/ { print }
  /^rt_build\(\)/,/^}/ { print }
  /^load_env\(\)/,/^}/ { print }
  /^use_prebuilt_or_build\(\)/,/^}/ { print }
' "$REPO/core/hogman")"

# Caller REGISTRAR_IMAGE overrides stale state.env, skips data/join-dl, and uses --no-build.
shared_out="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="$pinned_id" FAKE_PRESENT_IMAGE="$pinned_id"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build
  printf '%s|%s\n' "$REGISTRAR_IMAGE" "$REGISTRAR_BUILD_FLAG"
)" || fail "hosted shared-binary load_env/use_prebuilt_or_build failed"
[ "$shared_out" = "$pinned_id|--no-build" ] \
  || fail "hosted shared-binary got '$shared_out', want '$pinned_id|--no-build'"
[ ! -e "$tmp_shared/pen/data/join-dl" ] \
  || fail "hosted pen unexpectedly created data/join-dl"
[ ! -e "$tmp_shared/pen/registrar/registrar.bin" ] \
  || fail "hosted pen unexpectedly created registrar/registrar.bin"

# Floating tags are rejected fail-closed.
bad_tag_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="hogman/registrar:latest"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$bad_tag_err" && fail "load_env accepted floating tag in REGISTRAR_IMAGE"
grep -q "immutable sha256" <<<"$bad_tag_err" || fail "load_env error missing immutable sha256 message: $bad_tag_err"

# Missing local REGISTRAR_IMAGE fails closed.
missing_img_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="$pinned_id" FAKE_PRESENT_IMAGE="$old_id"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$missing_img_err" && fail "use_prebuilt_or_build accepted absent local REGISTRAR_IMAGE"
grep -q "not present locally" <<<"$missing_img_err" || fail "missing image error unclear: $missing_img_err"

# Hosted pen without REGISTRAR_IMAGE and without prebuilt/registrar fails fast instead of building from source.
rm -f "$tmp_shared/pen/data/state.env"
no_reg_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  unset REGISTRAR_IMAGE
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$no_reg_err" && fail "hosted pen without REGISTRAR_IMAGE or prebuilt did not fail fast"
grep -q "no REGISTRAR_IMAGE" <<<"$no_reg_err" || fail "missing REGISTRAR_IMAGE error unclear: $no_reg_err"

# Standalone pen (FRONT_DOOR=false) preserves existing copy + --build behavior.
mkdir -p "$tmp_shared/standalone/data" "$tmp_shared/standalone/prebuilt/join" "$tmp_shared/standalone/registrar"
cat > "$tmp_shared/standalone/.env" <<'ENV'
NETWORK=solo
ZONE=solo.pens.hogman.network
PUBLIC_HOST=solo.gate.hogman.network
FRONT_DOOR=false
ENV
printf 'abc  hogman-Linux-x86_64\n' > "$tmp_shared/standalone/prebuilt/join/SHA256SUMS"
printf 'bin\n' > "$tmp_shared/standalone/prebuilt/join/hogman-Linux-x86_64"
solo_out="$(
  cd "$tmp_shared/standalone"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/standalone/data" STATE="$tmp_shared/standalone/data/state.env"
  unset REGISTRAR_IMAGE
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build
  printf '%s|%s\n' "${REGISTRAR_IMAGE:-}" "$REGISTRAR_BUILD_FLAG"
)" || fail "standalone use_prebuilt_or_build failed"
[ "$solo_out" = "|--build" ] || fail "standalone got '$solo_out', want '|--build'"
[ -f "$tmp_shared/standalone/data/join-dl/SHA256SUMS" ] || fail "standalone did not copy prebuilt/join to data/join-dl"
echo "hosted shared-binary mode check: ok"

# ---------------------------------------------------------------------------
# E4: HOGMAN_RUNTIME=docker|podman selection and validation
# ---------------------------------------------------------------------------
runtime_fns="$hogman_fns"

cat > "$tmp_shared/bin/podman" <<'SH'
#!/usr/bin/env bash
if [ "$1" = "build" ]; then
  shift
  iid=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --iidfile) iid="$2"; shift 2 ;;
      -f) shift 2 ;;
      -q|--output) [ "$1" = "--output" ] && shift 2 || shift ;;
      *) shift ;;
    esac
  done
  # Return bare 64-hex (without sha256:) to verify normalize_image_id handles it.
  if [ -n "$iid" ]; then
    printf '%064x\n' 9 > "$iid"
  fi
  exit 0
fi
exit 0
SH
chmod +x "$tmp_shared/bin/podman"

# 1. HOGMAN_RUNTIME=podman sets DOCKER_HOST to unix:///run/podman/podman.sock by default.
podman_default="$(
  cd "$tmp_shared/pen"
  unset DOCKER_HOST PODMAN_SOCKET REGISTRAR_IMAGE
  export HOGMAN_RUNTIME=podman DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env
  printf '%s|%s\n' "$HOGMAN_RUNTIME" "$DOCKER_HOST"
)" || fail "HOGMAN_RUNTIME=podman default load_env failed"
[ "$podman_default" = "podman|unix:///run/podman/podman.sock" ] || fail "podman default got '$podman_default'"

# 2. Custom PODMAN_SOCKET is honored; stale caller DOCKER_HOST is overridden (prevents split-brain).
podman_custom="$(
  cd "$tmp_shared/pen"
  unset DOCKER_HOST REGISTRAR_IMAGE
  export HOGMAN_RUNTIME=podman PODMAN_SOCKET=/run/custom/podman.sock DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env
  printf '%s\n' "$DOCKER_HOST"
)" || fail "HOGMAN_RUNTIME=podman custom socket failed"
[ "$podman_custom" = "unix:///run/custom/podman.sock" ] || fail "podman custom socket got '$podman_custom'"

podman_override_stale="$(
  cd "$tmp_shared/pen"
  unset REGISTRAR_IMAGE
  export HOGMAN_RUNTIME=podman PODMAN_SOCKET=/run/podman/podman.sock DOCKER_HOST=unix:///var/run/docker.sock DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env
  printf '%s\n' "$DOCKER_HOST"
)" || fail "HOGMAN_RUNTIME=podman stale DOCKER_HOST override failed"
[ "$podman_override_stale" = "unix:///run/podman/podman.sock" ] || fail "stale DOCKER_HOST was not overridden: '$podman_override_stale'"

# 3. Invalid HOGMAN_RUNTIME and traversal PODMAN_SOCKET fail closed.
bad_rt="$(
  cd "$tmp_shared/pen"
  export HOGMAN_RUNTIME=rkt DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$bad_rt" && fail "invalid HOGMAN_RUNTIME accepted"

bad_sock="$(
  cd "$tmp_shared/pen"
  export HOGMAN_RUNTIME=podman PODMAN_SOCKET=/run/../tmp/bad.sock DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$bad_sock" && fail "traversal PODMAN_SOCKET accepted"

# 4. Standalone Podman without REGISTRAR_IMAGE builds via `podman build`, normalizes bare hex, and sets --no-build.
solo_podman="$(
  cd "$tmp_shared/standalone"
  unset DOCKER_HOST REGISTRAR_IMAGE
  export PATH="$tmp_shared/bin:$PATH" HOGMAN_RUNTIME=podman DATA="$tmp_shared/standalone/data" STATE="$tmp_shared/standalone/data/state.env"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$runtime_fns"
  load_env
  use_prebuilt_or_build
  printf '%s|%s\n' "${REGISTRAR_IMAGE:-}" "$REGISTRAR_BUILD_FLAG"
)" || fail "standalone podman use_prebuilt_or_build failed"
want_podman_id="$(printf 'sha256:%064x|--no-build' 9)"
[ "$solo_podman" = "$want_podman_id" ] || fail "standalone podman got '$solo_podman', want '$want_podman_id'"
echo "container runtime switch check: ok"
