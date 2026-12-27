#!/usr/bin/env bash
# Only for disposable, GitHub-hosted Linux VMs. Mounts use temporary
# regular-file images, never a caller-supplied path or a physical disk.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_OS:-}" != Linux ||
      "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$(id -u)" == 0 ]]; then
    echo "Refusing mounted experiment outside an unprivileged hosted Linux runner" >&2
    exit 1
fi
for command in mkfs.ext4 blkid truncate cp cmp mktemp mountpoint sudo cargo; do
    command -v "$command" >/dev/null
done

fixture="$(mktemp -d "${RUNNER_TEMP:?}/storirelay-mounted.XXXXXX")"
original="$fixture/original.img"
clone="$fixture/clone.img"
seed="$fixture/seed"
original_mount="$fixture/original"
clone_mount="$fixture/clone"
alias_mount="$fixture/alias"
subtree_mount="$fixture/subtree"
record="$fixture/remount-record"
cleanup() {
    local status=$?
    local failed=0
    trap - EXIT
    for target in "$subtree_mount" "$alias_mount" "$clone_mount" "$original_mount"; do
        if mountpoint -q -- "$target"; then
            sudo -n umount -- "$target" || failed=1
        fi
    done
    # Never recursively remove a mountpoint. If cleanup failed, leave all
    # fixtures for the disposable runner's teardown and fail the check.
    if (( failed != 0 )); then
        echo "Mount cleanup failed; leaving fixtures for runner teardown" >&2
        exit 1
    fi
    for target in "$subtree_mount" "$alias_mount" "$clone_mount" "$original_mount"; do
        if mountpoint -q -- "$target"; then
            echo "Fixture mount still active; refusing removal" >&2
            exit 1
        fi
    done
    rm -f -- "$original" "$clone" "$record" "$seed/probe" "$seed/subdir/probe" || status=1
    rmdir -- "$seed/subdir" "$seed" "$original_mount" "$clone_mount" "$alias_mount" "$subtree_mount" "$fixture" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p -- "$seed/subdir" "$original_mount" "$clone_mount" "$alias_mount" "$subtree_mount"
printf 'disposable probe\n' > "$seed/probe"
printf 'disposable subtree probe\n' > "$seed/subdir/probe"
truncate -s 32M "$original"
[[ -f "$original" && ! -L "$original" ]]
mkfs.ext4 -q -F -U random -d "$seed" "$original"
original_uuid="$(blkid -p -s UUID -o value -- "$original")"
[[ "$original_uuid" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]]
[[ "$original_uuid" != "00000000-0000-0000-0000-000000000000" ]]
cp --sparse=always -- "$original" "$clone"
cmp -s -- "$original" "$clone"

mount_image() {
    local image="$1" target="$2"
    [[ -f "$image" && ! -L "$image" ]]
    if mountpoint -q -- "$target"; then
        echo "Refusing to mount over an active mountpoint" >&2
        return 1
    fi
    sudo -n mount -t ext4 -o loop,ro,noload,nosuid,nodev,noexec -- "$image" "$target"
    mountpoint -q -- "$target"
}

probe() {
    local output
    if ! output="$(
        STORIRELAY_MOUNT_TEST_MODE="$1" \
        STORIRELAY_MOUNT_TEST_SOURCE="$2" \
        STORIRELAY_MOUNT_TEST_PEER="${3:-}" \
        STORIRELAY_MOUNT_TEST_RECORD="$record" \
        cargo +stable test -p storirelay-linux-fs --locked --lib \
            volume::tests::controlled_mounted_volume_experiment -- --ignored --exact --show-output 2>&1
    )"; then
        printf '%s\n' "$output"
        return 1
    fi
    printf '%s\n' "$output"
    # Cargo returns success for a filter matching zero tests, so require
    # that the exact ignored test actually ran and passed.
    [[ "$output" == *"test result: ok. 1 passed; 0 failed;"* ]]
}

mount_image "$original" "$original_mount"
mount_image "$clone" "$clone_mount"
probe byte-clone "$original_mount/probe" "$clone_mount/probe"
probe before-remount "$original_mount/probe"

sudo -n mount --bind -- "$original_mount" "$alias_mount"
probe alias "$original_mount/probe" "$alias_mount/probe"
sudo -n umount -- "$alias_mount"
sudo -n mount --bind -- "$original_mount/subdir" "$subtree_mount"
probe subtree-alias "$original_mount/subdir/probe" "$subtree_mount/probe"
sudo -n umount -- "$subtree_mount"

# All probes exit before any unmount. Reopen only the known fixture path,
# not a historical handle, and compare test-only observations.
sudo -n umount -- "$original_mount"
mount_image "$original" "$original_mount"
probe after-remount "$original_mount/probe"
probe byte-clone "$original_mount/probe" "$clone_mount/probe"

sudo -n umount -- "$clone_mount"
[[ -f "$clone" && ! -L "$clone" ]]
mkfs.ext4 -q -F -U "$original_uuid" -d "$seed" "$clone"
mount_image "$clone" "$clone_mount"
probe same-uuid-reformat "$original_mount/probe" "$clone_mount/probe"

sudo -n umount -- "$clone_mount"
mkfs.ext4 -q -F -U random -d "$seed" "$clone"
mount_image "$clone" "$clone_mount"
probe different-uuid "$original_mount/probe" "$clone_mount/probe"
echo "PASS: all controlled mounted-volume scenarios"
