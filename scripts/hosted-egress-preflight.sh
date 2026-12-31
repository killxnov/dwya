#!/usr/bin/env bash
# Preliminary network proof: no project checkout, credentials, hosted provider or user data.
# Run ONLY in an explicitly authorized ephemeral GitHub-hosted x64 Linux job.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux && $(uname -m) == x86_64 && ${RUNNER_TEMP:-} = /* ]] || { echo 'HOSTED_PREFLIGHT_REQUIRED'; exit 1; }
command -v sudo >/dev/null; command -v ip >/dev/null; command -v iptables >/dev/null; command -v ip6tables >/dev/null; command -v python3 >/dev/null; command -v curl >/dev/null; command -v docker >/dev/null; command -v psql >/dev/null; command -v ss >/dev/null; command -v setpriv >/dev/null; command -v timeout >/dev/null
sudo -n true
# Do not inherit connection/proxy overrides or token/session variables in subprocesses.
for var in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NODE_OPTIONS NODE_DEBUG SSLKEYLOGFILE PYTHONOPTIMIZE PYTHONPATH PYTHONHOME; do [[ -z ${!var:-} ]] || { echo 'UNEXPECTED_RUNTIME_OVERRIDE'; exit 1; }; done
root=$(realpath "$RUNNER_TEMP"); work=$(mktemp -d "$root/dwya-egress-proof.XXXXXXXX")
[[ $(dirname "$work") == "$root" && $(basename "$work") == dwya-egress-proof.* ]]
nonce=$(basename "$work"|cut -d. -f2|tr '[:upper:]' '[:lower:]'); [[ $nonce =~ ^[a-z0-9]{8}$ ]]
ns="dwya-proof-$nonce"; vh="dwh${nonce:0:6}"; vp="dwp${nonce:0:6}"; user="dwyap${nonce:0:6}"; chain="DWYAP_${nonce}"; network="dwya-proof-$nonce"; container="dwya-proof-pg-$nonce"
mkdir "$work/docker" "$work/empty"; chmod 700 "$work/docker"
docker_bin=$(command -v docker); [[ $docker_bin = /* ]]; docker_cmd=("$docker_bin" --config "$work/docker" --host unix:///var/run/docker.sock)
ns_created=0; veth_created=0; user_created=0; c4=0; c6=0; j4=0; j6=0; net_created=0; cont_created=0; loop_pid=0; forbidden_pid=0; proxy_pid=0; stage=SETUP
volume_names=()
cleanup_bad=0
cleanup(){
 set +e
 if [[ $proxy_pid != 0 ]]; then kill "$proxy_pid" 2>/dev/null; wait "$proxy_pid" 2>/dev/null; fi
 if [[ $forbidden_pid != 0 ]]; then kill "$forbidden_pid" 2>/dev/null; wait "$forbidden_pid" 2>/dev/null; fi
 if [[ $cont_created == 1 ]] && [[ $("${docker_cmd[@]}" inspect --format '{{index .Config.Labels "dwya.proof"}}' "$container" 2>/dev/null) == "$nonce" ]]; then
  if owned=$("${docker_cmd[@]}" inspect --format '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$container" 2>/dev/null); then
   while IFS= read -r volume; do [[ -z $volume ]] && continue; if [[ $volume =~ ^[a-f0-9]{64}$ ]]; then volume_names+=("$volume"); else cleanup_bad=1; fi; done <<< "$owned"
  else cleanup_bad=1; fi
  "${docker_cmd[@]}" rm -f -v "$container" >/dev/null 2>&1 || cleanup_bad=1
 fi
 [[ $net_created == 1 ]] && [[ $("${docker_cmd[@]}" network inspect --format '{{index .Labels "dwya.proof"}}' "$network" 2>/dev/null) == "$nonce" ]] && "${docker_cmd[@]}" network rm "$network" >/dev/null 2>&1
 [[ $j4 == 1 ]] && sudo -n iptables -D OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1
 [[ $j6 == 1 ]] && sudo -n ip6tables -D OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1
 [[ $c4 == 1 ]] && sudo -n iptables -F "$chain" >/dev/null 2>&1 && sudo -n iptables -X "$chain" >/dev/null 2>&1
 [[ $c6 == 1 ]] && sudo -n ip6tables -F "$chain" >/dev/null 2>&1 && sudo -n ip6tables -X "$chain" >/dev/null 2>&1
 if [[ $loop_pid != 0 ]]; then kill "$loop_pid" 2>/dev/null; wait "$loop_pid" 2>/dev/null; fi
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
 if [[ $cleanup_bad == 1 ]]; then clean=1; fi
 if [[ $rc != 0 ]]; then echo "PREFLIGHT_STAGE_FAILED=$stage"; fi
 for owned_pid in "$proxy_pid" "$forbidden_pid" "$loop_pid"; do if [[ $owned_pid != 0 ]] && kill -0 "$owned_pid" 2>/dev/null; then clean=1; fi; done
 if [[ $cont_created == 1 || $proxy_pid != 0 || $loop_pid != 0 || $forbidden_pid != 0 ]] && ss -H -ltn | grep -Eq ":(55561|55562|55563)\b"; then clean=1; fi
 if [[ $cont_created == 1 || $net_created == 1 ]]; then "${docker_cmd[@]}" info --format '{{.OSType}}' >/dev/null 2>&1 || clean=1; fi
 if [[ $cont_created == 1 ]] && "${docker_cmd[@]}" inspect "$container" >/dev/null 2>&1; then clean=1; fi
 if [[ $net_created == 1 ]] && "${docker_cmd[@]}" network inspect "$network" >/dev/null 2>&1; then clean=1; fi
 for owned_volume in "${volume_names[@]}"; do if "${docker_cmd[@]}" volume inspect "$owned_volume" >/dev/null 2>&1; then clean=1; fi; done
 if [[ $c4 == 1 ]] && sudo -n iptables -S "$chain" >/dev/null 2>&1; then clean=1; fi
 if [[ $c6 == 1 ]] && sudo -n ip6tables -S "$chain" >/dev/null 2>&1; then clean=1; fi
 if [[ $ns_created == 1 ]] && sudo -n ip netns list | grep -Fq "$ns"; then clean=1; fi
 if [[ $veth_created == 1 ]] && ip link show "$vh" >/dev/null 2>&1; then clean=1; fi
 if [[ $user_created == 1 ]] && getent passwd "$user" >/dev/null; then clean=1; fi
 if [[ $c4 == 1 ]]; then sudo -n iptables -S OUTPUT >/dev/null 2>&1 || clean=1; if sudo -n iptables -C OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1; then clean=1; fi; fi
 if [[ $c6 == 1 ]]; then sudo -n ip6tables -S OUTPUT >/dev/null 2>&1 || clean=1; if sudo -n ip6tables -C OUTPUT -m owner --uid-owner "$uid" -j "$chain" >/dev/null 2>&1; then clean=1; fi; fi
 [[ $(realpath "$work") == "$work" && $(dirname "$work") == "$root" && $(basename "$work") == dwya-egress-proof.* ]] && rm -rf -- "$work"
 if [[ -e $work ]]; then clean=1; fi
 if [[ $clean == 1 ]]; then echo 'PREFLIGHT_CLEANUP_FAILED'; exit 1; fi
 echo 'PASS owned preflight resources cleaned.'
 exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM
# Fail before any setup if synthetic resources/ports already exist.
if getent passwd "$user" >/dev/null || sudo -n ip netns list | grep -Fq "$ns" || ip link show "$vh" >/dev/null 2>&1 || ip link show "$vp" >/dev/null 2>&1 || "${docker_cmd[@]}" inspect "$container" >/dev/null 2>&1 || "${docker_cmd[@]}" network inspect "$network" >/dev/null 2>&1 || ss -ltn | grep -Eq ':(55561|55562|55563)\b'; then echo 'EXISTING_PREFLIGHT_RESOURCE'; exit 1; fi
[[ $(df -Pk "$root"|awk 'NR==2 {print $4}') -ge 8388608 ]]; [[ $("${docker_cmd[@]}" info --format '{{.OSType}}') == linux ]]
# Synthetic peer only (benchmark IPv4 and documentation IPv6 addresses). Do not contact external services for negative tests.
stage=HOST_NETWORK
sudo -n ip netns add "$ns"; ns_created=1
sudo -n ip link add "$vh" type veth peer name "$vp"; veth_created=1
sudo -n ip link set "$vp" netns "$ns"; sudo -n ip addr add 198.18.0.1/30 dev "$vh"; sudo -n ip -6 addr add 2001:db8:ffff::1/64 dev "$vh" nodad; sudo -n ip link set "$vh" up
sudo -n ip netns exec "$ns" ip link set lo up; sudo -n ip netns exec "$ns" ip addr add 198.18.0.2/30 dev "$vp"; sudo -n ip netns exec "$ns" ip -6 addr add 2001:db8:ffff::2/64 dev "$vp" nodad; sudo -n ip netns exec "$ns" ip link set "$vp" up
printf 'synthetic-only\n' > "$work/empty/index.html"
sudo -n ip netns exec "$ns" python3 -I -m http.server 18080 --bind 198.18.0.2 --directory "$work/empty" > /dev/null 2>&1 &
sudo -n ip netns exec "$ns" python3 -I -m http.server 18081 --bind 2001:db8:ffff::2 --directory "$work/empty" > /dev/null 2>&1 &
python3 -I -m http.server 55561 --bind 127.0.0.1 --directory "$work/empty" > /dev/null 2>&1 & loop_pid=$!
python3 -I -m http.server 55563 --bind 127.0.0.1 --directory "$work/empty" >/dev/null 2>&1 & forbidden_pid=$!
curl_cmd=(curl --noproxy '*' --silent --fail --connect-timeout 2 --max-time 3)
ready=0; for _ in {1..20}; do if "${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null && "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null && "${curl_cmd[@]}" http://127.0.0.1:55561/ >/dev/null && "${curl_cmd[@]}" http://127.0.0.1:55563/ >/dev/null; then ready=1; break; fi; sleep 1; done; [[ $ready == 1 ]]
# Dedicated unprivileged test identity, IPv4/IPv6 OUTPUT chains. This identity receives neither Docker group nor sudo.
stage=HOST_UID
sudo -n useradd --system --no-create-home --shell /usr/sbin/nologin "$user"; user_created=1; uid=$(id -u "$user"); [[ $uid =~ ^[0-9]+$ && $uid != 0 ]]
sudo -n iptables -N "$chain"; c4=1; sudo -n iptables -A "$chain" -o lo -d 127.0.0.1/32 -p tcp -m multiport --dports 55561,55562,55564,55569 -j RETURN; sudo -n iptables -A "$chain" -j REJECT; sudo -n iptables -I OUTPUT 1 -m owner --uid-owner "$uid" -j "$chain"; j4=1
sudo -n ip6tables -N "$chain"; c6=1; sudo -n ip6tables -A "$chain" -j REJECT; sudo -n ip6tables -I OUTPUT 1 -m owner --uid-owner "$uid" -j "$chain"; j6=1
as_user=(sudo -n -u "$user" setpriv --no-new-privs env -i PATH=/usr/bin:/bin HOME=/nonexistent)
"${as_user[@]}" python3 -I -c 'import os; s=dict(x.split(":",1) for x in open("/proc/self/status") if ":" in x); assert os.getuid()!=0 and set(os.getgroups()) <= {os.getgid()} and int(s["CapEff"],16)==int(s["CapPrm"],16)==0 and s["NoNewPrivs"].strip()=="1"'
"${as_user[@]}" "${curl_cmd[@]}" http://127.0.0.1:55561/ >/dev/null
if "${as_user[@]}" "${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null || "${as_user[@]}" "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null; then echo 'HOST_EGRESS_PROOF_FAILED'; exit 1; fi
if "${as_user[@]}" "${curl_cmd[@]}" http://127.0.0.1:55563/ >/dev/null; then echo FORBIDDEN_LOOPBACK_PORT; exit 1; fi
"${curl_cmd[@]}" http://127.0.0.1:55563/ >/dev/null
"${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null; "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null
[[ -S /var/run/docker.sock ]]; "${docker_cmd[@]}" info --format '{{.OSType}}' >/dev/null
"${as_user[@]}" test -S /var/run/docker.sock
if "${as_user[@]}" test -r /var/run/docker.sock || "${as_user[@]}" test -w /var/run/docker.sock; then echo 'UNPRIVILEGED_UID_SOCKET_PERMISSIONS'; exit 1; fi
if "${as_user[@]}" "$docker_bin" --host unix:///var/run/docker.sock info >/dev/null 2>&1; then echo 'UNPRIVILEGED_UID_CAN_ACCESS_DOCKER'; exit 1; fi
if "${as_user[@]}" sudo -n true >/dev/null 2>&1; then echo UNPRIVILEGED_UID_SUDO; exit 1; fi
echo 'PASS dedicated UID: IPv4/IPv6 non-loopback rejected; loopback allowed; positive control reachable; Docker socket forbidden.'
# Public pinned image only. Verify registry index->manifest->config and saved layers.
stage=PINNED_IMAGE_PULL
image='public.ecr.aws/supabase/postgres:17.12.0.012@sha256:407e2a430da86b95e9bd135dc2fab113265a6074d9c64b20e4f098829c98f626'
index_pin='407e2a430da86b95e9bd135dc2fab113265a6074d9c64b20e4f098829c98f626'
config_pin='aedef931f4dd62d188b56947d39e015c3bea0bfe8448a733623d7a76278cc520'
"${docker_cmd[@]}" pull --platform linux/amd64 "$image" >/dev/null 2>&1
echo 'PASS pinned image pull.'
stage=OCI_CHAIN_AND_LAYERS
"${docker_cmd[@]}" save --platform linux/amd64 "$image" >"$work/image.tar"
"${docker_cmd[@]}" image inspect "$image" >"$work/image-inspect.json"
python3 -I - "$work/image.tar" "$index_pin" "$config_pin" "$work/image-inspect.json" "$work/verified-image-id" 2>/dev/null <<'PY'
import hashlib, json, re, sys, tarfile, urllib.parse, urllib.request
from pathlib import Path
path,index_pin,config_pin,inspect_path,id_path=sys.argv[1:]
def sha_bytes(b): return hashlib.sha256(b).hexdigest()
def stream_hash(f):
 h=hashlib.sha256(); n=0
 while True:
  b=f.read(1024*1024)
  if not b: break
  h.update(b); n+=len(b)
 return h.hexdigest(),n
repo='supabase/postgres'
base='https://public.ecr.aws'
# Token is ephemeral public-registry read authorization, never output or persisted.
q=urllib.parse.urlencode({'service':'public.ecr.aws','scope':'repository:'+repo+':pull'})
class RegistryNoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  raise RuntimeError('REGISTRY_REDIRECT_DENIED')
registry=urllib.request.build_opener(urllib.request.ProxyHandler({}),RegistryNoRedirect())
with registry.open(base+'/token/?'+q,timeout=30) as response: token=json.load(response)['token']
accept=', '.join(['application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json','application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'])
def registry_manifest(d):
 req=urllib.request.Request(base+'/v2/'+repo+'/manifests/sha256:'+d,headers={'Authorization':'Bearer '+token,'Accept':accept})
 with registry.open(req,timeout=30) as response: raw=response.read(4*1024*1024)
 assert sha_bytes(raw)==d
 return raw,json.loads(raw)
index_raw,index=registry_manifest(index_pin)
linux=[x for x in index['manifests'] if x.get('platform',{}).get('os')=='linux' and x['platform'].get('architecture')=='amd64']
assert len(linux)==1
selected=linux[0]; manifest_pin=selected['digest'].removeprefix('sha256:')
manifest_raw,manifest=registry_manifest(manifest_pin)
assert len(manifest_raw)==selected['size'] and manifest['config']['digest']=='sha256:'+config_pin
with tarfile.open(path,'r:') as t:
 members=t.getmembers()
 by_name={m.name:m for m in members};assert len(by_name)==len(members)
 def data(name):
  m=by_name[name];assert m.isfile() and not m.issym() and not m.islnk()
  return t.extractfile(m)
 if 'blobs/sha256/'+manifest_pin in by_name:
  assert data('blobs/sha256/'+manifest_pin).read()==manifest_raw
  cf=data('blobs/sha256/'+config_pin).read()
  assert len(cf)==manifest['config']['size'] and sha_bytes(cf)==config_pin
  for layer in manifest['layers']:
   d=layer['digest'].removeprefix('sha256:')
   with data('blobs/sha256/'+d) as f: assert stream_hash(f)==(d,layer['size'])
  mode='OCI'
 else:
  # Classic Docker save represents decompressed layer tars, not compressed
  # OCI blob bytes. Bind each saved layer to the pinned config's ordered diff IDs.
  rows=json.load(data('manifest.json'));assert len(rows)==1
  row=rows[0];cf=data(row['Config']).read()
  assert len(cf)==manifest['config']['size'] and sha_bytes(cf)==config_pin
  diffs=json.loads(cf)['rootfs']['diff_ids']
  assert len(diffs)==len(row['Layers'])==len(manifest['layers'])
  for name,digest in zip(row['Layers'],diffs):
   with data(name) as f: assert stream_hash(f)[0]==digest.removeprefix('sha256:')
  # Verify the compressed registry bytes independently as well, without
  # forwarding the ephemeral public read token to a blob CDN redirect.
  class BlobRedirect(urllib.request.HTTPRedirectHandler):
   def redirect_request(self,req,fp,code,msg,headers,newurl):
    u=urllib.parse.urlsplit(newurl);host=u.hostname or ''
    assert u.scheme=='https' and not u.username and not u.password and u.port in (None,443) and (host=='public.ecr.aws' or host.endswith('.cloudfront.net') or host.endswith('.amazonaws.com'))
    return urllib.request.Request(newurl,headers={'Accept':'application/octet-stream'})
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),BlobRedirect())
  for layer in manifest['layers']:
   d=layer['digest'].removeprefix('sha256:')
   req=urllib.request.Request(base+'/v2/'+repo+'/blobs/sha256:'+d,headers={'Authorization':'Bearer '+token})
   with opener.open(req,timeout=90) as f: assert stream_hash(f)==(d,layer['size'])
  mode='CLASSIC_DIFF_IDS_AND_REGISTRY_BLOBS'
 config=json.loads(cf)
 assert config['architecture']=='amd64' and config['os']=='linux'
 # Bind saved material to the exact reference on the running daemon by
 # comparing ordered uncompressed filesystem identities, then capture the
 # actual daemon image ID solely as an equality handle (not an OCI digest).
 images=json.loads(Path(inspect_path).read_text());assert len(images)==1
 inspect=images[0]
 assert inspect['Architecture']=='amd64' and inspect['Os']=='linux'
 assert inspect['RootFS']['Type']=='layers' and inspect['RootFS']['Layers']==config['rootfs']['diff_ids']
 repo_prefix='public.ecr.aws/'+repo+'@sha256:'
 assert any(d in (repo_prefix+index_pin,repo_prefix+manifest_pin) for d in inspect['RepoDigests'])
 assert re.fullmatch(r'sha256:[a-f0-9]{64}',inspect['Id'])
 assert set((inspect.get('Config',{}).get('Volumes') or {}))==set((config.get('config',{}).get('Volumes') or {}))
 Path(id_path).write_text(inspect['Id']+'\n')
 Path(id_path+'.manifest').write_text('sha256:'+manifest_pin+'\n')
 print('PASS registry chain and saved layer integrity:',mode,len(manifest['layers']))
 print('PASS exact inspected reference rootfs diff-IDs and platform.')
PY
verified_image_id=$(cat "$work/verified-image-id"); [[ $verified_image_id =~ ^sha256:[a-f0-9]{64}$ ]]
verified_manifest_digest=$(cat "$work/verified-image-id.manifest"); [[ $verified_manifest_digest =~ ^sha256:[a-f0-9]{64}$ ]]
rm -f -- "$work/image.tar"
# Never publish the Docker port: internal networks with host port publication can
# be unsupported or route unexpectedly. Use VM-local runner-owned fixed proxy.
stage=INTERNAL_BRIDGE
net_created=1; "${docker_cmd[@]}" network create --internal --label "dwya.proof=$nonce" --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 "$network" >/dev/null
"${docker_cmd[@]}" network inspect "$network" >"$work/network-inspect.json"
gateway=$(python3 -I - "$work/network-inspect.json" "$network" <<'PY'
import ipaddress,json,sys
from pathlib import Path
rows=json.loads(Path(sys.argv[1]).read_text());assert len(rows)==1
n=rows[0];assert n["Name"]==sys.argv[2] and n["Internal"] is True and n["Driver"]=="bridge"
configs=[c for c in n["IPAM"]["Config"] if ":" not in c["Subnet"]];assert len(configs)==1
net=ipaddress.IPv4Network(configs[0]["Subnet"]);gw=ipaddress.IPv4Address(configs[0]["Gateway"])
assert gw in net and gw.is_private and not gw.is_loopback and gw not in [net.network_address,net.broadcast_address]
print(gw)
PY
)
[[ $gateway =~ ^[0-9.]+$ ]]
stage=POSTGRES_START
cont_created=1; "${docker_cmd[@]}" run --detach --platform linux/amd64 --name "$container" --label "dwya.proof=$nonce" --pull=never --network "$network" --user postgres --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,exec,mode=1777,size=256m --env "DWYA_SYNTHETIC_GATEWAY=$gateway" --entrypoint /bin/bash "$image" -c 'set -e; initdb -D /tmp/pg -A trust --no-locale >/dev/null 2>&1; printf "%s\n" "host postgres postgres $DWYA_SYNTHETIC_GATEWAY/32 trust" >> /tmp/pg/pg_hba.conf; exec postgres -D /tmp/pg -h 0.0.0.0 -k /tmp -p 5432' >/dev/null
"${docker_cmd[@]}" inspect --format '{{json .NetworkSettings.Networks}}' "$container" | python3 -I -c 'import json,sys; assert list(json.load(sys.stdin))==[sys.argv[1]]' "$network"
"${docker_cmd[@]}" inspect --format '{{json .HostConfig.PortBindings}}' "$container" | python3 -I -c 'import json,sys; assert not json.load(sys.stdin)'
"${docker_cmd[@]}" inspect "$container" >"$work/container-inspect.json"
python3 -I - "$work/container-inspect.json" "$work/image-inspect.json" "$verified_image_id" "$verified_manifest_digest" "$image" "$work/owned-volumes" <<'PY'
import json,re,sys
from pathlib import Path
cp,ip,image_id,manifest_digest,ref,out=sys.argv[1:]
containers=json.loads(Path(cp).read_text());images=json.loads(Path(ip).read_text());assert len(containers)==len(images)==1
c=containers[0];i=images[0];h=c["HostConfig"]
assert c["Image"]==image_id==i["Id"] and c["Config"]["Image"]==ref
if c.get("ImageManifestDescriptor"): assert c["ImageManifestDescriptor"].get("digest")==manifest_digest
assert not h.get("Binds") and not h.get("Mounts") and not h.get("PortBindings") and not h.get("Privileged")
assert h.get("ReadonlyRootfs") is True and set(h.get("CapDrop") or [])=={"ALL"} and set(h.get("SecurityOpt") or []) in ({"no-new-privileges"},{"no-new-privileges:true"})
assert set(h.get("Tmpfs") or {})=={"/tmp"}
expected=set((i.get("Config",{}).get("Volumes") or {}));owned=[];destinations=set()
for m in c["Mounts"]:
 if m["Type"]=="tmpfs":
  assert m["Destination"]=="/tmp";continue
 assert m["Type"]=="volume" and m["Destination"] in expected and m["Destination"] not in destinations and m["Driver"]=="local"
 assert re.fullmatch(r"[a-f0-9]{64}",m["Name"])
 owned.append(m["Name"]);destinations.add(m["Destination"])
assert destinations==expected-{"/tmp"}
Path(out).write_text("".join(n+"\n" for n in owned))
print("PASS exact runtime image identity; no host binds, only declared anonymous volumes and tmpfs.")
PY
mapfile -t volume_names <"$work/owned-volumes"
ready=0; for _ in {1..40}; do if "${docker_cmd[@]}" exec "$container" pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done; [[ $ready == 1 ]]
echo 'PASS synthetic PostgreSQL started on internal bridge, no published ports.'
stage=CONTAINER_ROUTE_AND_EGRESS
proof=$("${docker_cmd[@]}" exec "$container" /bin/bash -c 'set -e; command -v timeout >/dev/null; if timeout 3 bash -c "exec 3<>/dev/tcp/198.18.0.2/18080" 2>/dev/null || timeout 3 bash -c "exec 3<>/dev/tcp/2001:db8:ffff::2/18081" 2>/dev/null; then exit 1; fi; echo CONTAINER_EGRESS_DENIED')
[[ $proof == CONTAINER_EGRESS_DENIED ]]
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
"${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null; "${curl_cmd[@]}" 'http://[2001:db8:ffff::2]:18081/' >/dev/null
echo 'PASS internal bridge: no default routes and synthetic IPv4/IPv6 peers denied.'
stage=FIXED_LOOPBACK_PROXY
ip4=$("${docker_cmd[@]}" inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container")
subnet=$("${docker_cmd[@]}" network inspect --format '{{(index .IPAM.Config 0).Subnet}}' "$network")
python3 -I - "$ip4" "$subnet" <<'PY'
import ipaddress,sys
ip=ipaddress.IPv4Address(sys.argv[1]); net=ipaddress.IPv4Network(sys.argv[2])
assert ip in net and ip.is_private and not ip.is_loopback and ip not in [net.network_address,net.broadcast_address]
PY
[[ $(id -u) != 0 ]]; command -v psql >/dev/null
cat >"$work/proxy.py" <<'PY'
import selectors,socket,socketserver,sys
target=(sys.argv[1],5432)
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  with socket.create_connection(target,timeout=5) as remote,selectors.DefaultSelector() as sel:
   self.request.settimeout(10);remote.settimeout(10)
   sel.register(self.request,selectors.EVENT_READ,remote)
   sel.register(remote,selectors.EVENT_READ,self.request)
   while True:
    events=sel.select(timeout=10)
    if not events:return
    for key,_ in events:
     data=key.fileobj.recv(65536)
     if not data:return
     key.data.sendall(data)
class Server(socketserver.ThreadingTCPServer):
 allow_reuse_address=False
 daemon_threads=True
with Server(('127.0.0.1',55562),Handler) as srv:srv.serve_forever()
PY
python3 -I "$work/proxy.py" "$ip4" >/dev/null 2>&1 & proxy_pid=$!
ready=0; for _ in {1..20}; do
 if "${as_user[@]}" env PGCONNECT_TIMEOUT=2 psql -X -w -h 127.0.0.1 -p 55562 -U postgres -d postgres -Atqc 'select 1' 2>/dev/null | grep -qx 1; then ready=1; break; fi
 sleep 1
done; [[ $ready == 1 ]]
kill -0 "$proxy_pid"; [[ $(ps -o uid= -p "$proxy_pid"|tr -d ' ') == "$(id -u)" ]]
ss -H -ltn 'sport = :55562' | awk '$4=="127.0.0.1:55562"{n++} $4!="127.0.0.1:55562"{bad=1} END{exit n==1&&!bad?0:1}'
if "${as_user[@]}" timeout 3 bash -c 'exec 3<>/dev/tcp/"$1"/5432' _ "$ip4" >/dev/null 2>&1; then echo UID_DIRECT_CONTAINER_ACCESS; exit 1; fi
if timeout 3 bash -c 'exec 3<>/dev/tcp/198.18.0.1/55562' >/dev/null 2>&1; then echo PROXY_NONLOOPBACK_REACHABLE; exit 1; fi
"${curl_cmd[@]}" http://198.18.0.2:18080/ >/dev/null
"${as_user[@]}" env PGCONNECT_TIMEOUT=2 psql -X -w -h 127.0.0.1 -p 55562 -U postgres -d postgres -Atqc 'select 1' | grep -qx 1
echo 'PASS fixed unprivileged loopback proxy: actual UID SELECT 1; direct container route denied.'
stage=COMPLETE
echo 'Hosted network preliminary proof completed (no candidate, no production connection).'
