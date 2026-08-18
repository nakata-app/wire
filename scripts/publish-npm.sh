#!/bin/bash
# Wire npm publish yardımcı script'i.
#
# Bu script platform binary'lerini derleyip npm'e publish etmek için
# CI'da (release.yml) çalışır. Lokalde sadece darwin-arm64 derlenebilir;
# linux/win32 cross-compile musl-gcc/msvc linker gerektirir, CI'da çözülür.
#
# Kullanım (CI dışında, tek platform):
#   NPM_TOKEN=... bash scripts/publish-npm.sh
set -euo pipefail

VERSION="${1:-$(git describe --tags --abbrev=0 2>/dev/null || echo 0.1.0)}"
VERSION="${VERSION#v}"

echo "wire npm publish hazırlığı, version=$VERSION"

# npm login kontrol
if ! npm whoami >/dev/null 2>&1; then
  echo "HATA: npm login yok. 'npm adduser' ile giriş yap veya NPM_TOKEN set et." >&2
  exit 1
fi

echo "npm kimliği: $(npm whoami)"

# Wrapper paketini publish et
echo "wrapper paketi publish ediliyor..."
(cd npm && npm publish --access public)

echo "tamamlandı. Platform paketleri CI (release.yml) tarafından publish edilir."
