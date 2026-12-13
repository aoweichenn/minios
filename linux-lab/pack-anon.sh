#!/usr/bin/env bash
# Usage: bash pack-anon.sh /path/to/linux-build /path/to/static-riscv64-busybox
set -euo pipefail
kernel=$(cd "$1" && pwd)
busybox=$(realpath "$2")
test -x "$kernel/usr/gen_init_cpio"
test -f "$busybox"
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p artifacts
riscv64-linux-gnu-gcc -g -O2 -static -o "$work/anon_fault" anon_fault.c
printf '#!/bin/sh\nexec /bin/sh -i\n' > "$work/init"
cat > "$work/list" <<EOF
dir /bin 0755 0 0
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
file /bin/busybox $busybox 0755 0 0
slink /bin/sh busybox 0777 0 0
file /init $work/init 0755 0 0
file /bin/anon_fault $work/anon_fault 0755 0 0
EOF
"$kernel/usr/gen_init_cpio" "$work/list" | gzip -c > "$work/initramfs.cpio.gz"
cp "$kernel/arch/riscv/boot/Image" "$kernel/vmlinux" "$work/initramfs.cpio.gz" artifacts/
