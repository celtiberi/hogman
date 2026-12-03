#!/bin/sh
# Join a Hogman pen.
#
#   curl -fsS https://<your pen's address>/start | sh
#
# It's safe to read this first: it's short. It asks for your invite link, then
# downloads hogman for this computer from the address in that link,
# checks it against the SHA-256 published there, saves it as ~/hogman
# (keep it: it updates, shares things and leaves later), and runs it.
#
# Your invite link is only sent to the pen host it belongs to — never to any
# third party. Passing it on the command line (below) avoids a second prompt;
# treat the command like a password and don't share it.
#
# Usage: curl -fsS https://<address>/start | sh -s -- '<invite link or code>' [hogman options]
set -eu

# Pen gate host baked in by registrar at serve time (empty in static source).
HOGMAN_BAKED_HOST=""
if [ -n "$HOGMAN_BAKED_HOST" ]; then
  case "$HOGMAN_BAKED_HOST" in
    ""|*[!a-zA-Z0-9.:-]*) printf '\n✗ unexpected baked host: %s\n' "$HOGMAN_BAKED_HOST" >&2; exit 1 ;;
  esac
  if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
    _baked_lc="$(printf '%s' "$HOGMAN_BAKED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
    _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
    if [ "$_baked_lc" != "$_exp_lc" ]; then
      printf '\n✗ refusing: script is pinned to %s (expected %s)\n' "$HOGMAN_BAKED_HOST" "$HOGMAN_EXPECTED_HOST" >&2
      exit 1
    fi
  else
    HOGMAN_EXPECTED_HOST="$HOGMAN_BAKED_HOST"
  fi
fi

say() { printf '%s\n' "$*"; }
die() { printf '\n✗ %s\n' "$*" >&2; exit 1; }
# A terminal we can really open (/dev/tty exists even where opening it fails).
have_tty() { (exec </dev/tty) 2>/dev/null; }

# Validate and canonicalize a 12-char Crockford base32 pen code into xxxx-xxxx-xxxx.
# Sets _pen_code_fmt on success; returns 1 on invalid input.
canon_pen_code() {
  _raw="$1"
  _stripped="$(printf '%s' "$_raw" | tr -d '-')"
  case "$_stripped" in
    ""|*[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ]*) return 1 ;;
  esac
  _canon="$(printf '%s' "$_stripped" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' | tr 'oil' '011')"
  case "$_canon" in
    *[!0123456789abcdefghjkmnpqrstvwxyz]*) return 1 ;;
  esac
  case "$_canon" in
    ????????????) ;;
    *) return 1 ;;
  esac
  _p1="${_canon%????????}"
  _rest="${_canon#????}"
  _p2="${_rest%????}"
  _p3="${_canon#????????}"
  _pen_code_fmt="${_p1}-${_p2}-${_p3}"
  return 0
}

case "$(uname -s)" in
  Darwin) os="Darwin"; config_base="$HOME/Library/Application Support/hogman" ;;
  Linux)  os="Linux";  config_base="${XDG_CONFIG_HOME:-$HOME/.config}/hogman" ;;
  *) die "this computer isn't supported yet ($(uname -s)): use a Mac or Linux computer" ;;
esac
arch="$(uname -m)"
file="hogman-$os-$arch"

if command -v sha256sum >/dev/null 2>&1; then sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "no sha256sum or shasum on this computer to check the download with"; fi

_cleanup_dl() {
  [ -n "${_stage:-}" ] && rm -f "$_stage"
  [ -n "${_tmp:-}" ] && rm -rf "$_tmp"
  _stage=""
  _tmp=""
  trap - EXIT INT TERM
}

download_and_install() {
  _src_label="$1"
  _sums_url="$2"
  _bin_url="$3"
  _tmp=""
  _stage=""
  _tmp="$(mktemp -d "${TMPDIR:-/tmp}/hogman.XXXXXX")" || return 4
  trap '_cleanup_dl' EXIT
  trap 'trap - EXIT; _cleanup_dl; exit 130' INT
  trap 'trap - EXIT; _cleanup_dl; exit 143' TERM
  say ""
  say "• Downloading hogman for $os $arch from $_src_label"
  curl -fsSL --proto =https --proto-redir =https "$_sums_url" -o "$_tmp/SHA256SUMS" || {
    _cleanup_dl; return 1
  }
  _want="$(awk -v f="$file" '{ sub(/\r$/, "") } $2 == f || $2 == "*" f { print $1; exit }' "$_tmp/SHA256SUMS")"
  [ -n "$_want" ] || { _cleanup_dl; return 2; }
  if [ -t 2 ] && [ "${TERM:-}" != "dumb" ] && [ "${HOGMAN_NO_SPINNER:-}" != "1" ]; then
    curl -fL --progress-bar --proto =https --proto-redir =https "$_bin_url" -o "$_tmp/hogman" || {
      _cleanup_dl; return 3
    }
  else
    curl -fsSL --proto =https --proto-redir =https "$_bin_url" -o "$_tmp/hogman" || {
      _cleanup_dl; return 3
    }
  fi
  _got="$(sum "$_tmp/hogman")"
  if [ "$_got" != "$_want" ]; then
    _cleanup_dl
    die "the download doesn't match its published SHA-256 (want $_want, got $_got); not running it"
  fi
  say "  checked: SHA-256 matches"
  # Stage inside $HOME via mktemp (O_CREAT|O_EXCL) before rename so replacing a
  # running ~/hogman is an atomic same-filesystem rename (avoiding ETXTBSY across
  # tmpfs -> $HOME and avoiding predictable temp filenames).
  _stage="$(mktemp "$HOME/.hogman.tmp.XXXXXX")" || { _cleanup_dl; return 4; }
  if ! { cp "$_tmp/hogman" "$_stage" && chmod 0755 "$_stage" && mv -f "$_stage" "$HOME/hogman"; }; then
    _cleanup_dl
    return 4
  fi
  _stage=""
  say "  saved as $HOME/hogman (keep it: it updates, shares and leaves later)"
  _cleanup_dl
  return 0
}

# Check if this computer already belongs to any Hogman pens.
has_pens=0
host_in_pens=0
first_pen_host=""
for cfg in "$config_base"/*/config.json; do
  [ -f "$cfg" ] || continue
  has_pens=1
  ls_host="$(sed -n 's/.*"login_server"[[:space:]]*:[[:space:]]*"https:\/\/\([^/"[:space:]]*\)".*/\1/p' "$cfg" | head -n 1)"
  case "$ls_host" in
    ""|*[!a-zA-Z0-9.:-]*) ls_host="" ;;
  esac
  if [ -n "$ls_host" ]; then
    [ -z "$first_pen_host" ] && first_pen_host="$ls_host"
    if [ -n "${HOGMAN_EXPECTED_HOST:-}" ] && [ "$ls_host" = "$HOGMAN_EXPECTED_HOST" ]; then
      host_in_pens=1
    fi
  fi
done

link_stdin=0
if [ "${1:-}" = "--link-stdin" ]; then
  link_stdin=1
  shift
  link=""
else
  link="${1:-}"
  [ $# -gt 0 ] && shift   # anything after the link goes to hogman (e.g. --handle NAME)
fi

# If run with no link or arguments on a machine that already has pens (and not
# explicitly pinned to a brand-new pen host via HOGMAN_EXPECTED_HOST), install
# ~/hogman and run `hogman update` instead of asking for an invite link (I-9).
if [ "$link_stdin" != 1 ] && [ -z "$link" ] && [ $# -eq 0 ] && [ "$has_pens" = 1 ] && { [ -z "${HOGMAN_EXPECTED_HOST:-}" ] || [ "$host_in_pens" = 1 ]; }; then
  say "• Existing Hogman pen(s) found on this computer — installing ~/hogman and running update"
  installed=0
  if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
    case "$HOGMAN_EXPECTED_HOST" in
      ""|*[!a-zA-Z0-9.:-]*) die "unexpected host: $HOGMAN_EXPECTED_HOST" ;;
    esac
    download_and_install "$HOGMAN_EXPECTED_HOST" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/SHA256SUMS" \
      "https://$HOGMAN_EXPECTED_HOST/join/dl/$file" && installed=1 || true
  else
    if [ -n "$first_pen_host" ]; then
      download_and_install "$first_pen_host" \
        "https://$first_pen_host/join/dl/SHA256SUMS" \
        "https://$first_pen_host/join/dl/$file" && installed=1 || true
    fi
    if [ "$installed" != 1 ]; then
      gh_base="https://github.com/celtiberi/hogman/releases/latest/download"
      download_and_install "GitHub Releases" \
        "$gh_base/hogman-SHA256SUMS" \
        "$gh_base/$file" && installed=1 || true
    fi
  fi
  [ "$installed" = 1 ] || die "could not download $file; try: curl -fsSL --proto '=https' --proto-redir '=https' -o ~/hogman https://hogman.network/dl/$file && chmod +x ~/hogman && ~/hogman update"
  [ -e "$HOME/hogman-join" ] && say "  note: once updated, you can delete $HOME/hogman-join"
  say "  (to join another pen later, run: ~/hogman '<invite link>')"
  if have_tty; then
    exec "$HOME/hogman" update </dev/tty
  fi
  exec "$HOME/hogman" update
fi

if [ -z "$link" ]; then
  if [ "$link_stdin" = 1 ]; then
    have_tty || die "no terminal to ask for your setup link on; run ~/hogman share ... --link-stdin with the link on stdin"
    printf 'Paste your setup link (the full link, including everything after the #): ' >/dev/tty
  else
    have_tty || die "no terminal to ask for your invite link on; pass it: curl -fsSL <address>/start | sh -s -- '<link>'"
    printf 'Paste your invite link (the full link you were sent, including everything after the #): ' >/dev/tty
  fi
  IFS= read -r link </dev/tty || die "no link given"
fi
link="$(printf '%s' "$link" | tr -d ' \r\n\t')"

# Compact token form (t=<tok>, k=<key>, k=<key>&for=share, c=<code>, d=<code>,
# s=<code>, i=<code>) avoids repeating the gate hostname when the host is pinned
# via HOGMAN_BAKED_HOST or HOGMAN_EXPECTED_HOST.
# Short code form (<pen>/<code>) hard-pins to <pen>.gate.hogman.network;
# explicit <host>/<code> fails closed unless HOGMAN_EXPECTED_HOST matches <host>.
case "$link" in
  t=*|k=*)
    if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
      die "short token requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#... link instead"
    fi
    case "$HOGMAN_EXPECTED_HOST" in
      ""|*[!a-zA-Z0-9.:-]*) die "unexpected host: $HOGMAN_EXPECTED_HOST" ;;
    esac
    _frag="$link"
    case "$_frag" in
      t=*)
        _tok="${_frag#t=}"
        ;;
      k=*\&for=share)
        _tok="${_frag#k=}"
        _tok="${_tok%&for=share}"
        ;;
      k=*)
        _tok="${_frag#k=}"
        ;;
    esac
    case "$_tok" in
      ""|*[!a-zA-Z0-9._-]*) die "that doesn't look like a Hogman invite link (invalid token)" ;;
    esac
    link="https://$HOGMAN_EXPECTED_HOST/join#$_frag"
    ;;
  c=*|d=*|s=*|i=*)
    _prefix="${link%%=*}"
    _raw_code="${link#*=}"
    if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
      die "short code requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#${_prefix}=... link or <pen>/<code> instead"
    fi
    case "$HOGMAN_EXPECTED_HOST" in
      ""|*[!a-zA-Z0-9.:-]*) die "unexpected host: $HOGMAN_EXPECTED_HOST" ;;
    esac
    if ! canon_pen_code "$_raw_code"; then
      die "that doesn't look like a Hogman code (invalid code)"
    fi
    link="https://$HOGMAN_EXPECTED_HOST/join#${_prefix}=$_pen_code_fmt"
    ;;
  https://*|http://*)
    ;;
  */*)
    _left="${link%%/*}"
    _right="${link#*/}"
    case "$_right" in
      */*) ;;
      *)
        if canon_pen_code "$_right"; then
          case "$_left" in
            *.*|*:*)
              if [ -z "${HOGMAN_EXPECTED_HOST:-}" ]; then
                die "short pen code with an explicit host requires HOGMAN_EXPECTED_HOST; paste the full https://<host>/join#c=... link instead"
              fi
              case "$_left" in
                ""|*[!a-zA-Z0-9.:-]*) die "the link's address looks wrong: $_left" ;;
              esac
              _left_lc="$(printf '%s' "$_left" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              if [ "$_left_lc" != "$_exp_lc" ]; then
                die "refusing link for $_left (expected $HOGMAN_EXPECTED_HOST)"
              fi
              link="https://$HOGMAN_EXPECTED_HOST/join#c=$_pen_code_fmt"
              ;;
            *)
              _pen="$(printf '%s' "$_left" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
              case "$_pen" in
                ""|-*|*-|*[!0123456789abcdefghijklmnopqrstuvwxyz-]*)
                  die "that doesn't look like a Hogman pen code (invalid pen name)" ;;
              esac
              if [ "${#_pen}" -gt 63 ]; then
                die "that doesn't look like a Hogman pen code (pen name too long)"
              fi
              link="https://${_pen}.gate.hogman.network/join#c=$_pen_code_fmt"
              ;;
          esac
        fi
        ;;
    esac
    ;;
esac

# https://<host>/join#t=... (invite), #k=... (device link), or #c=... (pen code).
case "$link" in
  https://*) ;;
  *) die "that doesn't look like a Hogman invite link (it starts https:// and contains /join#)" ;;
esac
host="${link#https://}"
host="${host%%/*}"
case "$host" in
  ""|*[!a-zA-Z0-9.:-]*) die "the link's address looks wrong: $host" ;;
esac
# Anchor the path strictly to non-empty /join#[tkcdsi]=... on that exact host.
case "$link" in
  "https://$host/join#t=&"*|"https://$host/join#k=&"*)
    die "that doesn't look like a Hogman invite link (empty token)" ;;
  "https://$host/join#t="?*|"https://$host/join#k="?*) ;;
  "https://$host/join#c="?*|"https://$host/join#d="?*|"https://$host/join#s="?*|"https://$host/join#i="?*)
    _frag="${link#https://$host/join#}"
    _prefix="${_frag%%=*}"
    _rest="${_frag#*=}"
    _code_only="${_rest%%&*}"
    if [ "$_rest" != "$_code_only" ]; then
      case "${_rest#*&}" in
        fresh=1) ;;
        *) die "that doesn't look like a Hogman code link (unexpected fragment parameters)" ;;
      esac
    fi
    if ! canon_pen_code "$_code_only"; then
      die "that doesn't look like a Hogman code (invalid code)"
    fi
    link="https://$host/join#${_prefix}=$_pen_code_fmt"
    ;;
  *) die "that doesn't look like a Hogman invite link (expected https://<host>/join#d=..., #s=..., #i=..., #c=..., #t=..., or #k=...)" ;;
esac
if [ -n "${HOGMAN_EXPECTED_HOST:-}" ]; then
  _host_lc="$(printf '%s' "$host" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  _exp_lc="$(printf '%s' "$HOGMAN_EXPECTED_HOST" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
  if [ "$_host_lc" != "$_exp_lc" ]; then
    die "refusing link for $host (expected $HOGMAN_EXPECTED_HOST)"
  fi
fi

rc=0
download_and_install "$host" "https://$host/join/dl/SHA256SUMS" "https://$host/join/dl/$file" || rc=$?
case "$rc" in
  0) ;;
  1) die "couldn't reach https://$host" ;;
  2) die "there's no hogman for $os $arch yet" ;;
  4) die "could not write $HOME/hogman (check permissions on $HOME)" ;;
  *) die "the download failed; try again" ;;
esac

# When --link-stdin was requested, pass the link to hogman via stdin so it never
# appears in shell history or process argv.
if [ "$link_stdin" = 1 ]; then
  printf '%s\n' "$link" | "$HOME/hogman" "$@" --link-stdin
  exit $?
fi

# Give hogman the controlling terminal for interactive handle prompts (never asks for a password).
if have_tty; then
  exec "$HOME/hogman" "$@" "$link" </dev/tty
fi
exec "$HOME/hogman" "$@" "$link"
