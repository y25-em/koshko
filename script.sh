#!/usr/bin/env bash
set -euo pipefail
umask 077

EXCLUDED_NAMESPACES=(
    default
    kube-node-lease
    kube-public
    kube-system
)

if (( $# < 1 || $# > 2 )); then
  echo "Usage: $0 KUBECONFIG [REPORT.csv]" >&2
  exit 2
fi

KUBECONFIG=$1
SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
REPORT_NAME=${2:-runtime-inventory.csv}
REPORT_NAME=${REPORT_NAME##*/}
[[ -r "$KUBECONFIG" ]] || { echo "Cannot read kubeconfig: $KUBECONFIG" >&2; exit 1; }
for command in kubectl ssh jq date trivy; do
  command -v "$command" >/dev/null || { echo "Missing command: $command" >&2; exit 1; }
done
SCAN_DIR="$SCRIPT_DIR/scan-$(date +%Y%m%d-%H%M%S)"
mkdir -m 700 -- "$SCAN_DIR" || { echo "Cannot create scan folder: $SCAN_DIR" >&2; exit 1; }
OUTPUT="$SCAN_DIR/$REPORT_NAME"

kube() { kubectl --kubeconfig "$KUBECONFIG" "$@"; }

scan_count=0
scan_image() {
  local ref=$1 i
  for ((i=0; i<scan_count; i++)); do
    if [[ ${refs[i]} == "$ref" ]]; then
      inventory=${scans[i]}
      return
    fi
  done
  inventory="$tmp/image-$scan_count"
  echo "Trivy: $ref" >&2
  # Scan OS packages only; do not scan for vulnerabilities or secrets.
  if ! trivy image --quiet --scanners '' --pkg-types os --format json -- "$ref" |
    jq -e '[.Results[]? | select(.Class == "os-pkgs") | .Packages[]? |
      [.Name, ((if .AnalyzedBy == "dpkg" and .Epoch then "\(.Epoch):" else "" end)
        + .Version + (if .Release then "-" + .Release else "" end))]] |
      select(length > 0)' >"$inventory"; then
    echo "Trivy inventory unavailable: $ref" >&2
    inventory=/dev/null
  fi
  refs[scan_count]=$ref
  scans[scan_count]=$inventory
  scan_count=$((scan_count + 1))
}

record() {
  jq -nrR --slurpfile baseline "$inventory" \
    --arg ns "$namespace" --arg pod "$pod" --arg c "$container" --arg node "$node" \
    --arg image "$image" --arg status "$1" --arg error "${2-}" '
    def rows($kind): .[] | select(.[0] == $kind);
    def versions($i): map(.[$i] // empty) | sort | join(", ");
    [inputs | split("|")] |
    [rows("PKG")[2:4]] as $runtime |
    (if $status == "error" then $error else [rows("INFO")[1]] | join("; ") end) as $details |
    (last(rows("PKG")[1]) // "") as $pm |
    (if ($runtime | length) == 0 then []
     elif $baseline[0] == null then $runtime[]
     else
       $runtime + ($baseline[0] | map([.[0], null, .[1]])) |
       group_by(.[0])[] | [.[0][0], versions(1), versions(2)]
     end) as $pkg |
    [$ns, $pod, $c, $node, $image, $status, $pm,
     ($pkg[0] // ""), ($pkg[1] // ""), $details, ($pkg[2] // "N/A")] |
    @csv + "\r"
  ' <<<"${3-}"
}

# On each node, sudo must work non-interactively (NOPASSWD or askpass).
collect() {
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$node" "sudo -A sh -s -- '$cid'" <<'REMOTE'
root_pid=
for file in /proc/[0-9]*/cgroup; do
  grep -Fq "$1" "$file" 2>/dev/null || continue
  dir=${file%/cgroup}
  [ -r "$dir/status" ] || continue
  pid=${dir##*/}
  root_pid=$pid
  break
done

if [ -z "$root_pid" ]; then
  printf 'INFO|No container processes visible in /proc\n'
  exit 0
fi

root="/proc/$root_pid/root"
dpkg=$root/var/lib/dpkg/status
apk=$root/lib/apk/db/installed
if [ -r "$dpkg" ]; then
  awk -F': ' '
    function emit() { if (p != "" && s == "install ok installed") print "PKG|dpkg|" p "|" v; p=v=s="" }
    /^Package: / { p=$2 } /^Version: / { v=$2 } /^Status: / { s=$2 }
    /^$/ { emit() } END { emit() }
  ' "$dpkg"
elif [ -r "$apk" ]; then
  awk '
    function emit() { if (p != "" && v != "") print "PKG|apk|" p "|" v; p=v="" }
    /^P:/ { p=substr($0,3) } /^V:/ { v=substr($0,3) }
    /^$/ { emit() } END { emit() }
  ' "$apk"
elif command -v rpm >/dev/null 2>&1 &&
     { [ -r "$root/usr/lib/sysimage/rpm/rpmdb.sqlite" ] || [ -r "$root/var/lib/rpm/rpmdb.sqlite" ]; }; then
  rpm_output=$(rpm --root "$root" -qa --qf 'PKG|rpm|%{NAME}|%{VERSION}-%{RELEASE}\n' 2>/dev/null || :)
  printf '%s\n' "${rpm_output:-INFO|RPM database inaccessible or requires additional privileges}"
else
  printf 'INFO|Unknown or inaccessible package database\n'
fi
REMOTE
}

running() {
  kube get pods -n "$1" -o json | jq -r '
    .items[] | select(.spec.nodeName) | . as $pod | .status |
    (.containerStatuses[]?, .initContainerStatuses[]?, .ephemeralContainerStatuses[]?) |
    select(.state.running and .containerID) |
    (.imageID // "" | sub("^.*://"; "")) as $id |
    [$pod.metadata.name, $pod.spec.nodeName, .name, .image, .containerID,
      (if $id | contains("@") then $id else .image end)] | @tsv'
}

total=0
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/image-*; rmdir "$tmp"' EXIT
namespaces=$(kube get namespaces -o json | jq -r '.items[].metadata.name')
printf '\357\273\277%s\r\n' '"namespace","pod","container","node","image","status","package_manager","package","version","details","image_version"' >"$OUTPUT"

while IFS= read -r namespace; do
  [[ -n "$namespace" && " ${EXCLUDED_NAMESPACES[*]} " != *" $namespace "* ]] || continue
  echo "Namespace: $namespace" >&2
  pod= container= node= image= cid= ref= inventory=/dev/null
  if ! pods=$(running "$namespace"); then
    record error "Failed to read pods"
    continue
  fi

  while IFS=$'\t' read -r pod node container image container_id ref; do
    [[ -n "$container_id" && -n "$node" ]] || continue
    cid=${container_id#*://}
    inventory=/dev/null
    total=$((total + 1))
    if [[ ! "$cid" =~ ^[[:xdigit:]]{12,64}$ ]]; then
      record error "Unexpected runtime ID"
    elif data=$(collect); then
      if [[ "$data" == *"PKG|"* ]]; then
        scan_image "$ref"
      fi
      record ok "" "$data"
    else
      record error "SSH, sudo, or remote collection failed"
    fi
  done <<<"$pods"
done <<<"$namespaces" >>"$OUTPUT"

echo "Report created: $OUTPUT ($total containers)"
echo "Scan folder: $SCAN_DIR"