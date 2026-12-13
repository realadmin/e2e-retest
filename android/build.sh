#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BT="$SDK/build-tools/35.0.0"
AJ="$SDK/platforms/android-35/android.jar"
rm -rf build && mkdir -p build/classes build/gen
"$BT/aapt2" link -I "$AJ" --manifest AndroidManifest.xml -A assets \
  --java build/gen -o build/unsigned.apk
javac -encoding UTF-8 -source 17 -target 17 -cp "$AJ" -d build/classes \
  $(find src build/gen -name '*.java')
"$BT/d8" --lib "$AJ" --output build build/classes/org/e2eretest/app/*.class
cd build
zip -q unsigned.apk classes.dex
mkdir -p lib/arm64-v8a
cp ../lib/arm64-v8a/libmihomo.so lib/arm64-v8a/
zip -q -0 unsigned.apk lib/arm64-v8a/libmihomo.so
cd ..
"$BT/zipalign" -f 4 build/unsigned.apk build/aligned.apk
if [ ! -f debug.keystore ]; then
  keytool -genkeypair -keystore debug.keystore -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US"
fi
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out build/e2e-retest.apk build/aligned.apk
"$BT/apksigner" verify --verbose build/e2e-retest.apk
ls -lh build/e2e-retest.apk
