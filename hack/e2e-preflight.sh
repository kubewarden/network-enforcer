#!/usr/bin/env bash
# Sanity-checks the host before running the kind-based e2e tests.
# Aimed at distro differences (RHEL / Oracle Linux / SUSE vs Ubuntu).
# Errors abort; warnings only print hints. Set E2E_PREFLIGHT_SKIP=true to skip.
set -uo pipefail

[[ "${E2E_PREFLIGHT_SKIP:-}" == "true" ]] && exit 0

TOOL="${CONTAINER_TOOL:-docker}"
errors=0
err() { echo "❌ preflight: $*" >&2; errors=$((errors + 1)); }
warn() { echo "⚠️  preflight: $*" >&2; }

for bin in "$TOOL" kind kubectl helm go; do
  command -v "$bin" >/dev/null 2>&1 || err "'$bin' not found in PATH"
done

if command -v "$TOOL" >/dev/null 2>&1 && ! "$TOOL" info >/dev/null 2>&1; then
  err "'$TOOL info' failed: is the daemon/socket running and accessible by this user?"
fi

if [[ "$TOOL" == "podman" ]]; then
  # kind needs a rootful podman (or a properly delegated rootless setup).
  if [[ "$(id -u)" != "0" ]]; then
    warn "rootless podman: kind needs cgroup v2 controller delegation (see kind rootless docs)"
  fi
fi

# kind node images need cgroup v2 on current releases.
if [[ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" != "cgroup2fs" ]]; then
  err "cgroup v2 is not mounted at /sys/fs/cgroup (kind requires it)"
fi

# Multi-node kind clusters exhaust the inotify defaults found on some distros.
check_min() { # sysctl, min
  local v
  v=$(sysctl -n "$1" 2>/dev/null) || return 0
  if [[ "$v" -lt "$2" ]]; then
    warn "$1=$v, below the recommended $2. Fix: sudo sysctl -w $1=$2"
  fi
}
check_min fs.inotify.max_user_watches 524288
check_min fs.inotify.max_user_instances 512

# Cilium/Calico/Istio rely on these kernel facilities.
kver=$(uname -r | cut -d. -f1-2)
if [[ "$(printf '%s\n5.10\n' "$kver" | sort -V | head -1)" != "5.10" ]]; then
  warn "kernel $kver is older than 5.10; the Cilium provider may not work"
fi
if [[ -r /sys/fs/selinux/enforce ]] && [[ "$(cat /sys/fs/selinux/enforce)" == "1" ]]; then
  warn "SELinux is enforcing; if kind fails to start, check 'ausearch -m avc -ts recent'"
fi
if command -v modprobe >/dev/null 2>&1; then
  for m in ip_tables nf_conntrack br_netfilter; do
    lsmod 2>/dev/null | grep -q "^$m" || warn "kernel module '$m' is not loaded (try: sudo modprobe $m)"
  done
fi

if [[ $errors -gt 0 ]]; then
  echo "preflight failed with $errors error(s); set E2E_PREFLIGHT_SKIP=true to bypass" >&2
  exit 1
fi
echo "✅ e2e preflight OK (container tool: $TOOL)"
