#!/bin/sh
# Builds everything into dist/. See README.md for what has to be installed.
#   ./build.sh            all four versions
#   ./build.sh jar html   only these; the choices are jar, html, windows, android
set -eu
cd "$(dirname "$0")"
VERSION=1.0.0
mkdir -p dist
want() { case " $WHAT " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
WHAT=${*:-jar html windows android}

if want jar || want windows; then gradle -q :desktop:fatJar; fi
if want html; then web/build.sh; fi
if want windows; then windows/build.sh; fi
if want android; then
  (cd android && "${GRADLE9:-gradle}" -q :app:assembleRelease)
  OUT=android/app/build/outputs/apk/release
  if [ -f $OUT/app-release.apk ]; then cp $OUT/app-release.apk dist/Hexad-$VERSION.apk
  else cp $OUT/app-release-unsigned.apk dist/Hexad-$VERSION-unsigned.apk
    echo "HEXAD_SIGNING is not set, so the APK is unsigned and cannot be installed yet."; fi
fi
(cd dist && sha256sum hexad.jar hexad.html Hexad-* 2>/dev/null > SHA256SUMS || true)
ls -l dist
