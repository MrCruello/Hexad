#!/bin/bash
# Installs the built setup under Wine, exchanges messages with the Linux JAR, starts the window, uninstalls.
# Usage: xvfb-run -s "-screen 0 1400x1000x24" windows/test.sh [SCREENSHOT]
set -euo pipefail
# Some environment variables crash Wine 9 at startup, so run with only what is needed.
[ -n "${CLEAN:-}" ] || exec env -i ${TRACE:+TRACE=1} CLEAN=1 HOME="$HOME" PATH="$PATH" DISPLAY="$DISPLAY" XAUTHORITY="${XAUTHORITY:-}" LANG=C.UTF-8 "$0" "$@"
[ -z "${TRACE:-}" ] || set -x
cd "$(dirname "$0")/.."
T=$(mktemp -d); export WINEPREFIX=$T/wine WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml="
trap 'wineserver -k || true; rm -r "$T"' EXIT
wineboot -i >/dev/null 2>&1; wineserver -w
wine dist/Hexad-*-setup.exe /S; wineserver -w
APP=$(echo "$WINEPREFIX"/drive_c/users/*/AppData/Local/Programs/Hexad)
test -f "$APP/Hexad.exe" && echo "ok   installed"
cli() { wine "$APP/hexad-cli.exe" "$@"; }
jar() { java -jar dist/hexad.jar "$@" --home "$T/linux"; }
W="Z:${T//\//\\}"
printf 'correct horse' > "$T/pass"
A=$(cli generate mldsa87 "Alice <a@example.org>" --passphrase-file "$W\\pass" | tr -d '\r')
B=$(jar generate mldsa87 "Bob <b@example.org>" --passphrase-file "$T/pass")
cli export "$A" --out "$W\\a.asc"; jar export "$B" --out "$T/b.asc"
cli import "$W\\b.asc" >/dev/null; jar import "$T/a.asc" >/dev/null
head -c 3000000 /dev/urandom > "$T/Grüße 世界.bin"
cli encrypt "$W\\Grüße 世界.bin" --to "$B" --sign "$A" --passphrase-file "$W\\pass" --out "$W\\1.pgp"
jar decrypt "$T/1.pgp" --passphrase-file "$T/pass" --out "$T/1.out"; cmp "$T/1.out" "$T/Grüße 世界.bin"
echo "ok   Windows to Linux, with a file name outside every code page"
jar encrypt "$T/1.out" --to "$A" --sign "$B" --passphrase-file "$T/pass" --out "$T/2.pgp"
cli decrypt "$W\\2.pgp" --passphrase-file "$W\\pass" --out "$W\\2.out"; cmp "$T/2.out" "$T/1.out"
echo "ok   Linux to Windows"
printf 'no' > "$T/wrong"; code=0; cli decrypt "$W\\2.pgp" --passphrase-file "$W\\wrong" --out "$W\\3.out" 2>/dev/null || code=$?
test $code -ne 0 && test ! -e "$T/3.out" && echo "ok   wrong passphrase refused with exit code $code"
wine "$APP/Hexad.exe"
for i in $(seq 60); do sleep 0.5; xwininfo -root -tree 2>/dev/null | grep -q ' - Hexad"' && break; done
xwininfo -root -tree | grep -m1 ' - Hexad"' >/dev/null && echo "ok   window opened"
sleep 3; [ -z "${1:-}" ] || import -window root "$1"
wineserver -k; sleep 1
wine "$APP/Uninstall.exe" /S; for i in $(seq 40); do [ -e "$APP" ] || break; sleep 0.5; done
test ! -e "$APP" && ls "$WINEPREFIX"/drive_c/users/*/AppData/Roaming/Hexad >/dev/null && echo "ok   uninstalled, keys kept"
