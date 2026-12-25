#!/bin/sh
# Rebuilds zones.bin from the IANA time zone database, which is in the public
# domain (https://www.iana.org/time-zones). Needs zic and Python 3.
#   TZDATA=/path/to/tzdata2026f.tar.gz ./build.sh   (downloaded when unset)
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-2026f}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ -z "${TZDATA:-}" ]; then
  TZDATA="$work/tzdata.tar.gz"
  curl -sSf -o "$TZDATA" "https://data.iana.org/time-zones/releases/tzdata$VERSION.tar.gz"
fi
mkdir "$work/src" "$work/out"
tar xf "$TZDATA" -C "$work/src"
for f in africa antarctica asia australasia europe northamerica southamerica etcetera factory backward; do
  set -- "$@" "$work/src/$f"
done
zic -b slim -d "$work/out" "$@"
python3 - "$work/out" zones.bin <<'PY'
import pathlib, struct, sys

root = pathlib.Path(sys.argv[1])
zones = {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
at = 4 + sum(1 + len(name) + 8 for name in zones)
places, files = {}, b""
for data in zones.values():
    if data not in places:
        places[data] = at + len(files)
        files += data
index = b"".join(
    struct.pack(">B", len(name)) + name.encode() + struct.pack(">II", places[data], len(data))
    for name, data in zones.items()
)
pathlib.Path(sys.argv[2]).write_bytes(struct.pack(">I", len(zones)) + index + files)
print(len(zones), "zones,", len(places), "different,", 4 + len(index) + len(files), "bytes")
PY
