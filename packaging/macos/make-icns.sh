#!/usr/bin/env sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <input.svg> <output.icns>" >&2
  exit 1
fi

svg_path="$1"
out_icns="$2"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

mkdir -p "$(dirname "$out_icns")"

if [ -x /usr/bin/iconutil ]; then
  iconset="$tmp_dir/BitJanitor.iconset"
  mkdir -p "$iconset"
  rsvg-convert -w 16 -h 16 "$svg_path" -o "$iconset/icon_16x16.png"
  rsvg-convert -w 32 -h 32 "$svg_path" -o "$iconset/icon_16x16@2x.png"
  rsvg-convert -w 32 -h 32 "$svg_path" -o "$iconset/icon_32x32.png"
  rsvg-convert -w 64 -h 64 "$svg_path" -o "$iconset/icon_32x32@2x.png"
  rsvg-convert -w 128 -h 128 "$svg_path" -o "$iconset/icon_128x128.png"
  rsvg-convert -w 256 -h 256 "$svg_path" -o "$iconset/icon_128x128@2x.png"
  rsvg-convert -w 256 -h 256 "$svg_path" -o "$iconset/icon_256x256.png"
  rsvg-convert -w 512 -h 512 "$svg_path" -o "$iconset/icon_256x256@2x.png"
  rsvg-convert -w 512 -h 512 "$svg_path" -o "$iconset/icon_512x512.png"
  rsvg-convert -w 1024 -h 1024 "$svg_path" -o "$iconset/icon_512x512@2x.png"
  /usr/bin/iconutil -c icns "$iconset" -o "$out_icns"
else
  for size in 16 32 48 128 256 512; do
    rsvg-convert -w "$size" -h "$size" "$svg_path" -o "$tmp_dir/${size}.png"
  done
  png2icns "$out_icns" \
    "$tmp_dir/16.png" \
    "$tmp_dir/32.png" \
    "$tmp_dir/48.png" \
    "$tmp_dir/128.png" \
    "$tmp_dir/256.png" \
    "$tmp_dir/512.png"
fi
