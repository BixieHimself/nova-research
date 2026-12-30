#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cat sample/目标.apk.1.ppt sample/目标.apk.2.ppt > build/目标.apk 2>/dev/null || { mkdir -p build; cat sample/目标.apk.1.ppt sample/目标.apk.2.ppt > build/目标.apk; }
sha256sum build/目标.apk
python3 - <<'PY'
import zipfile,hashlib
z=zipfile.ZipFile('build/目标.apk'); ns=z.namelist()
print('entries',len(ns))
for k in ['AndroidManifest.xml','classes.dex','assets/baselines/nova.bin','assets/baselines/danzai.bin','lib/arm64-v8a/libsecure.so','lib/arm64-v8a/libapp.so']:
    print(' ',k,'OK' if k in ns else 'MISSING')
PY
