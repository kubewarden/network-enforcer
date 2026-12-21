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

check_engine_cgroups() {
  local format info version rootless

  # The engine may run in a VM or on another host. Ask it, not /sys/fs/cgroup.
  case "$TOOL" in
    docker) format='{{.CgroupVersion}} {{range .SecurityOptions}}{{if eq . "name=rootless"}}true{{end}}{{end}}' ;;
    podman) format='{{.Host.CgroupsVersion}} {{.Host.Security.Rootless}}' ;;
    *) return 0 ;;
  esac

  if ! info=$("$TOOL" info --format "$format" 2>/dev/null); then
    warn "could not determine the cgroup version from '$TOOL info'; kind will check the engine"
    return 0
  fi

  read -r version rootless <<< "$info"
  case "$version" in
    2|v2) ;;
    1|v1)
      if [[ "$rootless" == "true" ]]; then
        err "rootless $TOOL requires cgroup v2 for kind; enable it on the engine host (https://kind.sigs.k8s.io/docs/user/rootless/)"
      else
        warn "$TOOL reports cgroup v1; check whether the selected kind node image supports it"
      fi
      ;;
    *) warn "'$TOOL info' did not report a recognized cgroup version; kind will check the engine" ;;
  esac
}

# kind node images need cgroup v2 on current releases.
if command -v "$TOOL" >/dev/null 2>&1; then
  if "$TOOL" info >/dev/null 2>&1; then
    check_engine_cgroups
  else
    err "'$TOOL info' failed: is the daemon/socket running and accessible by this user?"
  fi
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
