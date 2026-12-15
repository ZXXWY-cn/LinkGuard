#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="$ROOT_DIR/extension"
OUT_DIR="$ROOT_DIR/safari-build"

if ! xcrun --find safari-web-extension-converter >/dev/null 2>&1; then
  echo "未检测到 Xcode 的 safari-web-extension-converter 工具。"
  echo ""
  echo "若想打包为原生 Safari Web Extension 应用："
  echo "  1. 请先从 Mac App Store 安装完整版 Xcode。"
  echo "  2. 安装完成后运行：sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"
  echo "  3. 再次执行：bash scripts/build_safari.sh"
  echo ""
  echo "免 Xcode 替代方案（推荐）："
  echo "  在 Mac App Store 安装免费开源的 Userscripts 扩展，并加载："
  echo "  $ROOT_DIR/userscript/linkguard.user.js"
  exit 1
fi

echo "正在将 LinkGuard 转换为 macOS Safari 原生扩展工程..."
xcrun safari-web-extension-converter "$EXT_DIR" \
  --project-location "$OUT_DIR" \
  --app-name "LinkGuard" \
  --bundle-identifier "cn.zxxwy.linkguard" \
  --macos-only \
  --force

echo ""
echo "转换完成！工程位于：$OUT_DIR"
echo "接下来可在 Xcode 中打开该工程并点击 Run (Cmd+R) 构建启用。"
