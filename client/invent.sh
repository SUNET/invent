#!/bin/bash
set -euo pipefail
umask 077
export PATH="${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin"
source /etc/default/invent-client

datadir="${INVENT_DIR}/data"
fact_dir=/var/lib/puppet/facts.d
mkdir -p -- "$datadir" "$fact_dir"
# Serialize publication of facts, reports and first-use credentials.
exec 9<"$datadir"
flock 9
stage=$(mktemp -d "$fact_dir/.invent.XXXXXXXX")
report=$(mktemp "$datadir/.report.XXXXXXXX")
trap 'rm -rf -- "$stage"; rm -f -- "$report"' EXIT

# Preserve the existing array of package lists, including on an empty host.
package_list() {
  jq -Rn '{packages: [[inputs | split("\t") |
    if length == 2 and all(.[]; length > 0) then {name: .[0], version: .[1]}
    else error("expected a package name and version") end]]}'
}

case "${INVENT_HOST_OS,,}" in
  almalinux|centos|fedora|redhat|rocky)
    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n' |
      awk -F '\t' 'BEGIN {OFS="\t"} {print $1, ($2 == 0 ? "" : $2 ":") $3}' |
      package_list
    ;;
  debian|ubuntu)
    dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\n' |
      awk -F '\t' 'BEGIN {OFS="\t"} $1 == "installed" {print $2, $3}' |
      package_list
    ;;
  alpine)
    apk info -v | sed -E 's/^(.+)-([0-9][^-]*-r[0-9]+)$/\1\t\2/' | package_list
    ;;
  *) echo '{"packages":[{"unknown":"none"}]}' ;;
esac > "$stage/packages.json"

jq -n --arg release "$(uname -r)" --arg version "$(uname -v)" \
  --arg machine "$(uname -m)" --arg os "$(uname -o)" \
  '{"running-kernel":{"kernel-release":$release,"kernel-version":$version,machine:$machine,"operating-system":$os}}' > "$stage/kernel.json"

client_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
collect_store() {
  local engine=$1 owner=$2
  shift 2
  local previous="$fact_dir/${engine}_ps.json"
  if [[ ! -f $previous ]]; then previous=/dev/null; fi
  # Open both files before switching users. The checkout can be private.
  # Python reads its source on stdin and this store's cached digests on fd 3.
  jq -Rs --arg key "${engine}_ps" --arg owner "$owner" '
    try (fromjson | [.[$key][] | select((.Owner // "root") == $owner and .SyftManifestDigest)
      | {ImageId, ImageDigest, ImageConfigDigest, SyftManifestDigest}]) catch []
  ' "$previous" | "$@" python3 -I - "$engine" 3<&0 < "$client_dir/sbom_images.py" |
    jq -es --arg engine "$engine" --arg owner "$owner" '
      if length != 1 or (.[0] | type) != "array" then error("expected one container list")
      elif $engine == "podman" then .[0] | map(. + {Owner: $owner}) else .[0] end'
}

if command -v docker >/dev/null; then
  collect_store docker root 9<&- | jq '{docker_ps:.}' > "$stage/docker_ps.json"
fi

# Run each Podman command as the store's owner, from a directory that user can enter.
if command -v podman >/dev/null; then
  collect_store podman root 9<&- > "$stage/podman.rows"
  for account in "${INVENT_PODMAN_USERS[@]}"; do
    uid=$(id -u -- "$account")
    if [[ $uid == 0 ]]; then continue; fi
    home=$(getent passwd "$account" | cut -d: -f6)
    (cd / && collect_store podman "$account" runuser -u "$account" -- \
      env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$home" USER="$account" \
      LOGNAME="$account" XDG_RUNTIME_DIR="/run/user/$uid") 9<&- >> "$stage/podman.rows"
  done
  jq -s '{podman_ps:add}' "$stage/podman.rows" > "$stage/podman_ps.json"
fi

for fact in kernel packages docker_ps podman_ps; do
  if [[ -f $stage/$fact.json ]]; then
    mv -f -- "$stage/$fact.json" "$fact_dir/$fact.json"
  else
    rm -f -- "$fact_dir/$fact.json"
  fi
done

# OpenVox's bin directory is normally absent from root's cron PATH.
puppet=$(command -v puppet || echo /opt/puppetlabs/bin/puppet)
puppet_args=()
if [[ -f /etc/puppet/puppet.conf ]]; then puppet_args=(--confdir /etc/puppet); fi
"$puppet" facts "${puppet_args[@]}" --render-as json |
  jq -e '(.values // .) as $facts | select(
    ($facts.os | type) == "object" and ($facts.packages | type) == "array" and
    ($facts."running-kernel" | type) == "object")' > "$report"

filename="$datadir/data-$(date +%Y%m%dT%H%M%S%N).json"
mv -- "$report" "$filename"
ln -sfnT -- "$filename" "$datadir/latest.json"
find "$datadir" -maxdepth 1 -type f -name 'data-*.json' -mtime "+$INVENT_RETENTION_DAYS" -delete

if [[ ${#INVENT_EXPORT_ENDPOINT[@]} -eq 0 ]]; then exit 0; fi
username=$(hostname -f)
# Keep the existing identity when the report directory is customized.
pwfile=/opt/invent/passwd
if [[ ! -s $pwfile ]]; then
  mkdir -p -- /opt/invent
  od -An -N64 -tx1 /dev/urandom | tr -d ' \n' > "$pwfile"
fi
chmod 0600 "$pwfile"
password=$(<"$pwfile")
status=0
for endpoint in "${INVENT_EXPORT_ENDPOINT[@]}"; do
  if [[ -z $endpoint ]]; then continue; fi
  if ! curl --silent --show-error --fail --connect-timeout 10 --max-time 120 \
    --netrc-file <(printf 'default login %s password %s\n' "$username" "$password") \
    --form "file=@$filename;type=application/json" "${endpoint%/}/host/$username" |
    jq -e '.SUCCESS | strings' >/dev/null; then
    echo "Invent upload failed for $endpoint" >&2
    status=1
  fi
done
exit "$status"
