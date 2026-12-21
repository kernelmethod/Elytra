#!/bin/sh
# elytra-install: adds packages from nixpkgs to this shell.
#
# Every command that the `shell` tool runs gets a socket to the daemon as
# descriptor 99, which closes when the call ends. A request is a line:
# `install` and the names. The answer is two lines: `ok` and the new
# environment's store path, or `error`, and then a message. Only one request is
# answered at a time, so concurrent runs take turns.

usage='usage: elytra-install PACKAGE...

Adds packages from nixpkgs to this shell, named by attribute, such as jq,
nodejs or python3Packages.requests. Their programs are on PATH once this
finishes, for every command. Downloading them may take a while.'

case $1 in
  -h | --help)
    printf '%s\n' "$usage"
    exit 0
    ;;
  '')
    printf '%s\n' "$usage" >&2
    exit 2
    ;;
esac
for name in "$@"; do
  case $name in
    *[!A-Za-z0-9._-]* | -*)
      printf 'elytra-install: %s is not a package name; use nixpkgs attribute names such as jq or python3Packages.requests\n' "'$name'" >&2
      exit 2
      ;;
  esac
done

if ! { : >&99; } 2> /dev/null; then
  echo "elytra-install: can't reach Elytra. Run elytra-install from a command of the shell tool, not from a background process or a program that closes inherited file descriptors" >&2
  exit 1
fi

lock=/run/elytra/install.lock.${ELYTRA_CALL:-call}
mkdir -p /run/elytra 2> /dev/null
until mkdir "$lock" 2> /dev/null; do
  if [ ! -d "$lock" ]; then
    echo "elytra-install: couldn't create $lock" >&2
    exit 1
  fi
  sleep 0.1
done
trap 'rmdir "$lock" 2> /dev/null' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

echo "elytra-install: preparing $*" >&2
# A closed channel should be an error, not a silent end.
trap '' PIPE
if ! printf 'install %s\n' "$*" >&99 2> /dev/null ||
  ! read -r status path <&99 || ! IFS= read -r message <&99; then
  echo "elytra-install: Elytra stopped answering; the call may have ended" >&2
  exit 1
fi
case $status in
  ok) ;;
  error)
    printf 'elytra-install: %s\n' "$message" >&2
    exit 1
    ;;
  *)
    echo "elytra-install: unexpected answer from Elytra" >&2
    exit 1
    ;;
esac

profile=/nix/var/nix/profiles/default
if ! mkdir -p "${profile%/*}" || ! ln -sfn "$path" "$profile.new" ||
  ! mv -fT "$profile.new" "$profile"; then
  echo "elytra-install: couldn't point $profile to $path" >&2
  exit 1
fi
printf 'elytra-install: %s\n' "$message"
