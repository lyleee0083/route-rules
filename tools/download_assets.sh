#!/usr/bin/env bash
# Source from the repository root in workflow steps with errexit enabled.
download() {
  curl --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 600 --max-filesize 536870912 \
    --retry 3 --retry-delay 2 --retry-connrefused \
    --fail --location --silent --show-error "$@"
}

download_sing_box() {
  local sing_box_version="$1" sing_box_asset="$2" sing_box_sha256="$3"
  download \
    "https://github.com/SagerNet/sing-box/releases/download/v$sing_box_version/$sing_box_asset" \
    --output work/sing_box.tar.gz
  go run ./tools/release_check -archive work/sing_box.tar.gz -sha256 "$sing_box_sha256" \
    -version "$sing_box_version" -output work/sing_box/sing_box
  work/sing_box/sing_box version
}

download_mihomo() {
  local mihomo_version="$1" mihomo_asset="$2" mihomo_sha256="$3"
  download \
    "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/$mihomo_asset" \
    --output work/mihomo.gz
  go run ./tools/release_check -archive work/mihomo.gz -sha256 "$mihomo_sha256" \
    -version "$mihomo_version" -output work/mihomo/mihomo
  work/mihomo/mihomo -v
}
