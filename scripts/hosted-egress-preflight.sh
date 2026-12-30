#!/usr/bin/env bash
# Preliminary network proof: no project checkout, credentials, hosted provider or user data.
# Run ONLY in an explicitly authorized ephemeral GitHub-hosted x64 Linux job.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux && $(uname -m) == x86_64 && ${RUNNER_TEMP:-} = /* ]] || { echo 'HOSTED_PREFLIGHT_REQUIRED'; exit 1; }
command -v sudo >/dev/null; command -v ip >/dev/null; command -v iptables >/dev/null; command -v ip6tables >/dev/null; command -v python3 >/dev/null; command -v curl >/dev/null; command -v docker >/dev/null
sudo -n true
# Do not inherit connection/proxy overrides or token/session variables in subprocesses.
for var in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NODE_OPTIONS NODE_DEBUG SSLKEYLOGFILE; do [[ -z ${!var:-} ]] || { echo 'UNEXPECTED_RUNTIME_OVERRIDE'; exit 1; }; done
root=$(realpath "$RUNNER_TEMP"); work=$(mktemp -d "$root/dwya-egress-proof.XXXXXXXX")
[[ $(dirname "$work") == "$root" && $(basename "$work") == dwya-egress-proof.* ]]
nonce=$(basename "$work"|cut -d. -f2|tr '[:upper:]' '[:lower:]'); [[ $nonce =~ ^[a-z0-9]{8}$ ]]
ns="dwya-proof-$nonce"; vh="dwh${nonce:0:6}"; vp="dwp${nonce:0:6}"; user="dwyap${nonce:0:6}"; chain="DWYAP_${nonce}"; network="dwya-proof-$nonce"; container="dwya-proof-pg-$nonce"
mkdir "$work/docker" "$work/empty"; chmod 700 "$work/docker"
docker_bin=$(command -v docker); [[ $docker_bin = /* ]]; docker_cmd=("$docker_bin" --config "$work/docker" --host unix:///var/run/docker.sock)
ns_created=0; veth_created=0; user_created=0; c4=0; c6=0; j4=0; j6=0; net_created=0; cont_created=0; loop_pid=0
cleanup(){
 set +e
 [[ $cont_created == 1 ]] && [[ $("${docker_cmd[@]}" inspect --format '{{index .Config.Labels "dwya.proof"}}' "$container" 2>/dev/null) == "$nonce" ]] && "${docker_cmd[@]}" rm -f "$container" >/dev/null 2>&1
 [[ $net_created == 1 ]] && [[ $("${docker_cmd[@]}" network inspect --format '{{index .Labels "dwya.proof"}}' "$network" 2>/dev/null) == "$nonce" ]] && "${docker_cmd[@]}" network rm "$network" >/dev/null 2>&1
 [[ $j4 == 1 ]] && sudo -n iptables -D OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1
 [[ $j6 == 1 ]] && sudo -n ip6tables -D OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1
 [[ $c4 == 1 ]] && sudo -n iptables -F "$chain" >/dev/null 2>&1 && sudo -n iptables -X "$chain" >/dev/null 2>&1
 [[ $c6 == 1 ]] && sudo -n ip6tables -F "$chain" >/dev/null 2>&1 && sudo -n ip6tables -X "$chain" >/dev/null 2>&1
 [[ $loop_pid != 0 ]] && kill "$loop_pid" 2>/dev/null
 if [[ $ns_created == 1 ]]; then for pid in $(sudo -n ip netns pids "$ns"); do sudo -n kill "$pid" 2>/dev/null; done; sudo -n ip netns del "$ns" >/dev/null 2>&1; fi
 [[ $veth_created == 1 ]] && sudo -n ip link del "$vh" >/dev/null 2>&1
 [[ $user_created == 1 ]] && sudo -n userdel "$user" >/dev/null 2>&1
 # Leave downloaded public pinned image cached on this ephemeral runner; never prune the daemon.
 : # Keep sterile Docker config until cleanup verification is complete.
}
on_exit(){
 local rc=$? clean=0
 trap - EXIT INT TERM
 cleanup
 set +e
 if [[ $cont_created == 1 || $net_created == 1 ]]; then "${docker_cmd[@]}" info --format '{{.OSType}}' >/dev/null 2>&1 || clean=1; fi
 if [[ $cont_created == 1 ]] && "${docker_cmd[@]}" inspect "$container" >/dev/null 2>&1; then clean=1; fi
 if [[ $net_created == 1 ]] && "${docker_cmd[@]}" network inspect "$network" >/dev/null 2>&1; then clean=1; fi
 if [[ $c4 == 1 ]] && sudo -n iptables -S "$chain" >/dev/null 2>&1; then clean=1; fi
 if [[ $c6 == 1 ]] && sudo -n ip6tables -S "$chain" >/dev/null 2>&1; then clean=1; fi
 if [[ $ns_created == 1 ]] && sudo -n ip netns list | grep -Fq "$ns"; then clean=1; fi
 if [[ $veth_created == 1 ]] && ip link show "$vh" >/dev/null 2>&1; then clean=1; fi
 if [[ $user_created == 1 ]] && getent passwd "$user" >/dev/null; then clean=1; fi
 if [[ $c4 == 1 ]]; then sudo -n iptables -S OUTPUT >/dev/null 2>&1 || clean=1; fi
 if [[ $c6 == 1 ]]; then sudo -n ip6tables -S OUTPUT >/dev/null 2>&1 || clean=1; fi
 [[ $(realpath "$work") == "$work" && $(dirname "$work") == "$root" && $(basename "$work") == dwya-egress-proof.* ]] && rm -rf -- "$work"
 if [[ -e $work ]]; then clean=1; fi
 if [[ $clean == 1 ]]; then echo 'PREFLIGHT_CLEANUP_FAILED'; exit 1; fi
 if [[ $rc == 0 ]]; then echo 'PASS owned preflight resources cleaned.'; fi
 exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM
# Fail before any setup if synthetic resources/ports already exist.
if getent passwd "$user" >/dev/null || sudo -n ip netns list | grep -Fq "$ns" || ip link show "$vh" >/dev/null 2>&1 || ip link show "$vp" >/dev/null 2>&1 || "${docker_cmd[@]}" inspect "$container" >/dev/null 2>&1 || "${docker_cmd[@]}" network inspect "$network" >/dev/null 2>&1 || ss -ltn | grep -Eq ':(55561|55562)\b'; then echo 'EXISTING_PREFLIGHT_RESOURCE'; exit 1; fi
[[ $(df -Pk "$root"|awk 'NR==2 {print $4}') -ge 8388608 ]]; [[ $("${docker_cmd[@]}" info --format '{{.OSType}}') == linux ]]
# Synthetic peer only (benchmark IPv4 and documentation IPv6 addresses). Do not contact external services for negative tests.
sudo -n ip netns add "$ns"; ns_created=1
sudo -n ip link add "$vh" type veth peer name "$vp"; veth_created=1
sudo -n ip link set "$vp" netns "$ns"; sudo -n ip addr add 198.18.0.1/30 dev "$vh"; sudo -n ip -6 addr add 2001:db8:ffff::1/64 dev "$vh" nodad; sudo -n ip link set "$vh" up
sudo -n ip netns exec "$ns" ip link set lo up; sudo -n ip netns exec "$ns" ip addr add 198.18.0.2/30 dev "$vp"; sudo -n ip netns exec "$ns" ip -6 addr add 2001:db8:ffff::2/64 dev "$vp" nodad; sudo -n ip netns exec "$ns" ip link set "$vp" up
printf 'synthetic-only\n' > "$work/empty/index.html"
sudo -n ip netns exec "$ns" python3 -m http.server 18080 --bind 198.18.0.2 --directory "$work/empty" > /dev/null 2>&1 &
sudo -n ip netns exec "$ns" python3 -m http.server 18081 --bind 2001:db8:ffff::2 --directory "$work/empty" > /dev/null 2>&1 &
python3 -m http.server 55561 --bind 127.0.0.1 --directory "$work/empty" > /dev/null 2>&1 & loop_pid=$!
curl_cmd=(curl --noproxy '*' --silent --fail --connect-timeout 2 --max-time 3)
ready=0; for _ in {1..20}; do if "${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null && "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null && "${curl_cmd[@]}" http://127.0.0.1:55561/ >/dev/null; then ready=1; break; fi; sleep 1; done; [[ $ready == 1 ]]
# Dedicated unprivileged test identity, IPv4/IPv6 OUTPUT chains. This identity receives neither Docker group nor sudo.
sudo -n useradd --system --no-create-home --shell /usr/sbin/nologin "$user"; user_created=1; uid=$(id -u "$user"); [[ $uid =~ ^[0-9]+$ && $uid != 0 ]]
sudo -n iptables -N "$chain"; c4=1; sudo -n iptables -A "$chain" -o lo -d 127.0.0.1/32 -p tcp -m multiport --dports 55561,55562,55564,55569 -j RETURN; sudo -n iptables -A "$chain" -j REJECT; sudo -n iptables -I OUTPUT 1 -m owner --uid-owner "$uid" -j "$chain"; j4=1
sudo -n ip6tables -N "$chain"; c6=1; sudo -n ip6tables -A "$chain" -j REJECT; sudo -n ip6tables -I OUTPUT 1 -m owner --uid-owner "$uid" -j "$chain"; j6=1
as_user=(sudo -n -u "$user" env -i PATH=/usr/bin:/bin HOME=/nonexistent)
"${as_user[@]}" "${curl_cmd[@]}" http://127.0.0.1:55561/ >/dev/null
if "${as_user[@]}" "${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null || "${as_user[@]}" "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null; then echo 'HOST_EGRESS_PROOF_FAILED'; exit 1; fi
"${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null; "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null
[[ -S /var/run/docker.sock ]]; "${docker_cmd[@]}" info --format '{{.OSType}}' >/dev/null
"${as_user[@]}" test -S /var/run/docker.sock
if "${as_user[@]}" test -r /var/run/docker.sock && "${as_user[@]}" test -w /var/run/docker.sock; then echo 'UNPRIVILEGED_UID_SOCKET_PERMISSIONS'; exit 1; fi
if "${as_user[@]}" "$docker_bin" --host unix:///var/run/docker.sock info >/dev/null 2>&1; then echo 'UNPRIVILEGED_UID_CAN_ACCESS_DOCKER'; exit 1; fi
echo 'PASS dedicated UID: IPv4/IPv6 non-loopback rejected; loopback allowed; positive control reachable; Docker socket forbidden.'
# Public pinned image only. No data or secrets. Verify exact config ID before use.
image='public.ecr.aws/supabase/postgres:17.12.0.012@sha256:407e2a430da86b95e9bd135dc2fab113265a6074d9c64b20e4f098829c98f626'; config='sha256:aedef931f4dd62d188b56947d39e015c3bea0bfe8448a733623d7a76278cc520'
"${docker_cmd[@]}" pull --platform linux/amd64 "$image" >/dev/null 2>&1
[[ $("${docker_cmd[@]}" image inspect --format '{{.Id}}' "$image") == "$config" ]]
net_created=1; "${docker_cmd[@]}" network create --internal --label "dwya.proof=$nonce" --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 "$network" >/dev/null
[[ $("${docker_cmd[@]}" network inspect --format '{{.Internal}}' "$network") == true ]]
# Init a tiny throwaway PostgreSQL cluster as the image's postgres UID with localhost-only published port.
cont_created=1; "${docker_cmd[@]}" run --detach --rm --name "$container" --label "dwya.proof=$nonce" --pull=never --network "$network" --publish 127.0.0.1:55562:5432 --user postgres --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,exec,mode=1777,size=256m --entrypoint /bin/bash "$image" -c 'set -e; initdb -D /tmp/pg -A trust --no-locale >/dev/null 2>&1; exec postgres -D /tmp/pg -h 0.0.0.0 -k /tmp -p 5432' >/dev/null
[[ $("${docker_cmd[@]}" inspect --format '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostIp}}:{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$container") == 127.0.0.1:55562 ]]
ready=0; for _ in {1..40}; do if "${docker_cmd[@]}" exec "$container" pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1 && "${as_user[@]}" timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/55562' >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done; [[ $ready == 1 ]]
proof=$("${docker_cmd[@]}" exec "$container" /bin/bash -c 'set -e; command -v timeout >/dev/null; if timeout 3 bash -c "exec 3<>/dev/tcp/198.18.0.2/18080" 2>/dev/null || timeout 3 bash -c "exec 3<>/dev/tcp/2001:db8:ffff::2/18081" 2>/dev/null; then exit 1; fi; echo CONTAINER_EGRESS_DENIED')
[[ $proof == CONTAINER_EGRESS_DENIED ]]
# Internal bridge identity and no usable default routes, independent of /dev/tcp IPv6 syntax.
"${docker_cmd[@]}" inspect --format '{{json .NetworkSettings.Networks}}' "$container" | python3 -c 'import json,sys; assert list(json.load(sys.stdin))==[sys.argv[1]]' "$network"
route_script=$(cat <<'ROUTES'
set -e
awk 'NR>1 && $2=="00000000" && $8=="00000000" {bad=1} END {exit bad?1:0}' /proc/net/route
if [[ -r /proc/net/ipv6_route ]]; then
 awk '$1=="00000000000000000000000000000000" && $2=="00" && $10!="lo" {bad=1} END {exit bad?1:0}' /proc/net/ipv6_route
 echo NO_DEFAULT_ROUTES
else
 echo NO_IPV4_DEFAULT_IPV6_DISABLED
fi
ROUTES
)
route=$("${docker_cmd[@]}" exec "$container" /bin/bash -c "$route_script")
[[ $route == NO_DEFAULT_ROUTES || $route == NO_IPV4_DEFAULT_IPV6_DISABLED ]]
echo 'PASS internal Docker bridge: external synthetic peer rejected, loopback published PostgreSQL reachable.'
echo 'Hosted network preliminary proof completed (no candidate, no production connection).'
