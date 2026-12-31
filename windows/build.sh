#!/bin/sh
# Builds the Windows installer and the portable zip on Linux from dist/hexad.jar.
# Needs a Linux JDK 21, Go, makensis, zip and x86_64-w64-mingw32-windres.
set -eu
cd "$(dirname "$0")"
VERSION=1.1.1
JDK=21.0.13.1_2
SHA=bbebea1469996b276683c9299c227b294f85c847039c82633218186a4ad4fbf2
CACHE=${HEXAD_CACHE:-$HOME/.cache/hexad}
WORK=$(mktemp -d)
trap 'rm -r "$WORK"' EXIT
STAGE=$WORK/Hexad
mkdir -p "$CACHE" "$STAGE/app"

zip=$CACHE/jdk-windows-$JDK.zip
[ -f "$zip" ] || { curl -fsSL -o "$zip.part" "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_windows_hotspot_$JDK.zip"; mv "$zip.part" "$zip"; }
echo "$SHA  $zip" | sha256sum -c --quiet
unzip -q "$zip" 'jdk-*/jmods/*' -d "$WORK/jdk"

# java.desktop is the window; jdk.crypto.mscapi is the Windows random generator; jdk.accessibility lets Windows screen readers read it.
jlink --module-path "$(echo "$WORK"/jdk/jdk-*/jmods)" \
  --add-modules java.base,java.desktop,java.naming,java.prefs,java.sql,jdk.accessibility,jdk.crypto.mscapi \
  --strip-debug --no-header-files --no-man-pages --compress zip-6 --output "$STAGE/runtime"

cp ../dist/hexad.jar "$STAGE/app/"
sed 's/$/\r/' README.txt > "$STAGE/README.txt"
cp hexad.ico "$STAGE/"
cp launcher/* hexad.ico "$WORK/"
cd "$WORK"
x86_64-w64-mingw32-windres --preprocessor=cpp hexad.rc -O coff -o hexad_windows_amd64.syso
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
go build -trimpath -ldflags '-s -w -H windowsgui' -o "$STAGE/Hexad.exe" .
go build -trimpath -ldflags '-s -w -X main.console=yes' -o "$STAGE/hexad-cli.exe" .
cd - > /dev/null

makensis -V2 -DVERSION=$VERSION "-DSTAGE=$STAGE" "-DOUT=$WORK/hexad-install.exe" hexad.nsi &
nsis=$!
(cd "$WORK" && zip -q -r -X portable.zip Hexad)
wait $nsis
mv "$WORK/hexad-install.exe" ../dist/Hexad-$VERSION-setup.exe
mv "$WORK/portable.zip" ../dist/Hexad-$VERSION-portable.zip
