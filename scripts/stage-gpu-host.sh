#!/bin/sh
# Stage a reviewed inventory only. Refuse stale files and symlinks before
# writing so a reused build directory cannot add units to a new release.
set -eu
case "${1:-}" in amd64|arm64) ;; *) exit 2 ;; esac
build=".build/gpu/linux-$1"
host="$build/host"
units=etc/systemd/system
fail() { echo "Unexpected GPU overlay contents. Use a clean build directory." >&2; exit 1; }
[ ! -L "$host" ] || fail
if [ -e "$host" ]; then
    [ -d "$host" ] || fail
    extra=$(cd "$host" && find . ! \( -type d \( \
        -path . -o -path ./usr -o -path ./usr/libexec -o -path ./etc -o \
        -path ./etc/systemd -o -path ./$units -o -path ./$units/ecs.service.d \) \) ! \( -type f \( \
        -path ./usr/libexec/jaws-gpu-guard -o \
        -path ./$units/jaws-gpu-prepare.service -o \
        -path ./$units/jaws-gpu-guard.service -o \
        -path ./$units/jaws-gpu-guard.path -o \
        -path ./$units/ecs.service.d/10-jaws-gpu.conf \) \) -print)
    [ -z "$extra" ] || fail
fi
mkdir -p "$host/usr/libexec" "$host/$units/ecs.service.d"
install -m 0555 "$build/jaws-gpu-guard" "$host/usr/libexec/"
for item in jaws-gpu-prepare.service jaws-gpu-guard.service jaws-gpu-guard.path ecs.service.d/10-jaws-gpu.conf; do
    install -m 0444 "packaging/gpu/$item" "$host/$units/$item"
done
