#!/bin/sh
# Stands in for systemd's systemd-creds in tests. A test calls it through a link in a
# folder of its own. The file `mode` in that folder chooses how it behaves, and it leaves
# its arguments, its environment and what it read there for the test to look at.
# "Encrypting" is only base64 here: the tests are about how the vault treats the program.
here=${0%/*}
mode=ok
[ -f "$here/mode" ] && read -r mode count < "$here/mode"
verb=$1
name=${3#--name=}
printf '%s\n' "$@" >> "$here/arguments"
env >> "$here/environment"
if [ -p /dev/fd/0 ] && [ -p /dev/fd/1 ] && [ -p /dev/fd/2 ]; then
  echo pipes >> "$here/streams"
else
  echo other >> "$here/streams"
fi
[ "$2 $4 $5" = "--user - -" ] || exit 64

open_credential() {
  base64 -d | {
    read -r sealed_for
    if [ "$1" = check ] && [ "$sealed_for" != "$name" ]; then
      echo "the credential is for another name" >&2
      exit 1
    fi
    cat
  }
}

case $mode in
  hang) exec sleep 1000 ;;
  ask)
    cat > /dev/null
    printf 'Password: ' >&2
    exec sleep 1000
    ;;
  older)
    echo "systemd-creds: unrecognized option '--user'" >&2
    exit 1
    ;;
  refuse)
    echo "no permission" >&2
    exit 1
    ;;
  tell)
    cat >&2
    exit 1
    ;;
  garbage)
    printf 'not a credential {}\n'
    exit 0
    ;;
  fill)
    head -c "$count" /dev/zero | tr '\0' A
    exit 0
    ;;
esac
if [ "$verb" = encrypt ]; then
  { printf '%s\n' "$name"; tee -a "$here/input"; } | base64
elif [ "$mode" = any-name ]; then
  open_credential ignore
elif [ "$mode" = other-key ]; then
  cat > /dev/null
  printf '%s\n%064d\n' "$name" 7
else
  open_credential check
fi
