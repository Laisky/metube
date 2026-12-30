#!/usr/bin/env bash
# Native test: dedicated disposable mounted file, not host/production storage.
set -euo pipefail
root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/metube-project-quota.XXXXXXXX")"
chmod 755 "$work"
mkdir "$work/mount" "$work/run"
sudo chown root:1000 "$work/run"
sudo chmod 0750 "$work/run"
cleanup() {
  # The hosted runner UID is deliberately not the worker UID/group.
  # Read root-created PID and readiness entries as operator, not as runner.
  if sudo test -f "$work/allocator.pid"; then
    sudo kill -TERM "$(sudo cat "$work/allocator.pid")" 2>/dev/null || true
  fi
  if [[ -n "${allocator_launcher:-}" ]]; then
    wait "$allocator_launcher" 2>/dev/null || true
  fi
  if mountpoint -q "$work/mount"; then
    sudo umount "$work/mount"
  fi
  # Only the one newly generated regular backing file is removed.
  if [[ -f "$work/pool.ext4" && ! -L "$work/pool.ext4" ]]; then
    rm -- "$work/pool.ext4"
  fi
}
trap cleanup EXIT
(set -o noclobber; : > "$work/pool.ext4")
fallocate -l 800M "$work/pool.ext4"
[[ -f "$work/pool.ext4" && ! -L "$work/pool.ext4" ]]
sudo mkfs.ext4 -q -F -m0 -O quota,project -E quotatype=prjquota,nodiscard "$work/pool.ext4"
sudo mount -o loop,prjquota,nodev,nosuid,noexec,nodiscard "$work/pool.ext4" "$work/mount"
sudo chmod 755 "$work/mount"
sudo sh -c 'umask 077; echo $$ > "$1"; exec python3 "$2" --root "$3" --socket "$4"' _ \
 "$work/allocator.pid" "$root/ops/quota_allocator.py" "$work/mount" "$work/run/allocator.sock" \
 > "$work/allocator.log" 2>&1 &
allocator_launcher=$!
for i in $(seq 1 40); do
  sudo test -S "$work/run/allocator.sock" && break
  sleep .2
done
if ! sudo test -S "$work/run/allocator.sock"; then
  cat "$work/allocator.log"
  exit 1
fi
if [[ "${1:-}" == "--host-python" ]]; then
  sudo -u '#1000' env PYTHONPATH="$root/app" "$2" "$root/app/tests/native_tenant_quota.py" "$work/mount" "$work/run/allocator.sock"
else
  docker run --rm --network none --pids-limit 64 --memory 768m --cpus 2 \
    --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$work/mount,target=/tenant" \
    --mount "type=bind,source=$work/run,target=/run/metube-quota,readonly" \
    -e PYTHONPATH=/app/app --entrypoint python3 "$1" \
    /app/app/tests/native_tenant_quota.py /tenant /run/metube-quota/allocator.sock
fi
