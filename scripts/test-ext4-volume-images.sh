#!/usr/bin/env bash
# Research only: makes filesystems in newly created regular files, never a disk
# device, loop device, mounted filesystem, or caller-supplied path.
set -euo pipefail
for command in mkfs.ext4 blkid truncate cp cmp mktemp rm; do
    command -v "$command" >/dev/null
done

fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
original="$fixture/original.img"
clone="$fixture/clone.img"
fresh="$fixture/fresh.img"
truncate -s 32M "$original" "$fresh"
test -f "$original" && test -f "$fresh"
mkfs.ext4 -q -F -U random "$original"
mkfs.ext4 -q -F -U random "$fresh"

uuid() {
    local value
    value="$(blkid -p -s UUID -o value -- "$1")" || return 1
    [[ "$value" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] || return 1
    [[ "$value" != "00000000-0000-0000-0000-000000000000" ]] || return 1
    printf '%s' "$value"
}

original_uuid="$(uuid "$original")"
fresh_uuid="$(uuid "$fresh")"
[[ "$original_uuid" != "$fresh_uuid" ]]
cp --sparse=always -- "$original" "$clone"
cmp -s -- "$original" "$clone"
[[ "$(uuid "$clone")" == "$original_uuid" ]]
echo "PASS: byte-for-byte clone duplicates original ext4 UUID"

test -f "$clone"
mkfs.ext4 -q -F -U random "$clone"
[[ "$(uuid "$clone")" != "$original_uuid" ]]
[[ "$(uuid "$original")" == "$original_uuid" ]]
echo "PASS: fresh reformat with random UUID differs from original"

# Deliberately reuse the original UUID during a second reformat. This is a
# counterexample to any historical identity claim based only on UUID equality.
mkfs.ext4 -q -F -U "$original_uuid" "$clone"
[[ "$(uuid "$clone")" == "$original_uuid" ]]
[[ "$(uuid "$original")" == "$original_uuid" ]]
echo "PASS: newly formatted image can intentionally reuse original UUID"
