#!/usr/bin/env bash
# Boot a clean cloud image in a virtual machine and put the node through what a
# host goes through: install, upgrade, reboot, uninstall.
#
#   node_vm.sh IMAGE_URL [PREVIOUS_TAG]
#
# With PREVIOUS_TAG, that release is installed first and then upgraded to HEAD.
# With OFFLINE=yes in the environment, a language model is added, and from the
# reboot on the machine has no network. Alerts have to be explained there, and
# no container may have tried to reach anything.
# With BACKUP=yes, everything is saved, removed, installed anew and restored.
# Needs KVM, qemu-system-x86, qemu-utils and cloud-image-utils.
set -euo pipefail

image_url=$1
previous=${2:-}
had_block=
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/node-vm.XXXXXX")
key="$work/key"
ssh_options=(-i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=15)

step() { printf '\n=== %s\n' "$*"; }
guest() { ssh "${ssh_options[@]}" -p 2222 tester@127.0.0.1 "$@"; }
wait_for() { # seconds, command...
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || return 1
    sleep 3
  done
}

boot_machine() {
  curl -fsSL --retry 5 -o "$work/disk.img" "$image_url"
  qemu-img resize -q "$work/disk.img" 40G
  ssh-keygen -q -t ed25519 -N '' -f "$key"
  cat >"$work/user-data" <<YAML
#cloud-config
users:
  - name: tester
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$key.pub")"]
YAML
  printf 'instance-id: node\nlocal-hostname: node-under-test\n' >"$work/meta-data"
  cloud-localds "$work/seed.img" "$work/user-data" "$work/meta-data"
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 8G \
    -drive "file=$work/disk.img,if=virtio,cache=unsafe" \
    -drive "file=$work/seed.img,if=virtio,format=raw" \
    -nic user,model=virtio,hostfwd=tcp:127.0.0.1:2222-:22 \
    -display none -serial "file:$work/console.log" &
  machine=$!
  wait_for 300 guest true || { tail -50 "$work/console.log"; return 1; }
  guest 'cloud-init status --wait >/dev/null || true; . /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"'
}

copy_source() { # git revision, directory in the guest
  git archive "$1" sentinel-core version.txt | guest "mkdir -p $2 && tar -C $2 -xf -"
}

# What the guest runs. Everything it needs to remember is in ~/before.
guest_tool() {
  cat <<'TOOL'
set -euo pipefail
compose() { sudo docker compose --project-directory /opt/sentinel "$@"; }
query() { compose exec -T postgres psql -U sentinel -d sentinel_db -tAc "$1"; }
# Not every host has nft itself. The responder shares the host's network.
table() { compose exec -T node-responder nft list table inet sentinel; }
blocked() { table | grep -F 203.0.113.77 >/dev/null; }
patiently() { for _ in $(seq "$1"); do "${@:2}" && return 0; sleep 2; done; return 1; }

# Setuid on our own empty file raises an alert and does nothing else.
alert() {
  file=$(mktemp)
  chmod u+s "$file"
  noticed() { [[ $(query "select count(*) from node_alerts where detail::text like '%$file%'") -ge 1 ]]; }
  patiently 45 noticed || { echo "no alert was raised for $file"; return 1; }
  echo "alert raised"
}

as_admin() { # a Python program, in which call() asks the API as the admin
  { cat <<'PY'; cat; } | sudo python3 -
import runpy
check = runpy.run_path("/opt/sentinel/deploy/node/containment_check.py")
call, setting = check["call"], check["setting"]
status, body = call("POST", "/api/v1/auth/login", {
    "username": setting("ADMIN_USERNAME"), "password": setting("ADMIN_PASSWORD")})
assert status == 200, body
check["session"]["Authorization"] = f"Bearer {body['access_token']}"
PY
}

# Nothing is sent to it: it only wants what is critical.
add_integration() {
  as_admin <<'PY'
status, body = call("POST", "/api/v1/integrations", {
    "type": "webhook", "name": "kept", "url": "https://192.0.2.7/hook",
    "secret": "for the test", "min_severity": "critical"})
assert status == 201, body
PY
  echo "integration added"
}
integration_kept() {
  as_admin <<'PY'
status, body = call("GET", "/api/v1/integrations")
assert (status, body["unreadable"]) == (200, 0), body
assert [i["name"] for i in body["integrations"]] == ["kept"], body
PY
  echo "integration still there, and it can be decrypted"
}

# On x86, a 32-bit program starts others by call numbers of its own.
alert_from_32_bit() {
  file=$(mktemp)
  python3 ~/elf32.py ~/start32 "$(command -v chmod)" u+s "$file"
  ~/start32
  [[ -u "$file" ]] || { echo "this kernel runs no 32-bit programs"; return 0; }
  noticed32() { [[ $(query "select count(*) from node_alerts where summary like '%setuid%' and detail::text like '%$file%'") -ge 1 ]]; }
  patiently 45 noticed32 || { echo "what a 32-bit program started went unseen"; return 1; }
  echo "seen, although a 32-bit program started it"
}

block() {
  as_admin <<'PY'
status, body = call("POST", "/api/v1/containment/address", {
    "address": "203.0.113.77", "reason": "must survive a reboot", "ttl_seconds": 7200})
assert status == 201, body
PY
  blocked || { echo "the firewall does not hold the block"; table; return 1; }
  echo "address blocked"
}

remember() {
  query 'select count(*) from node_alerts' >~/alerts
  query 'select count(*) from audit_log' >~/audit
  sudo grep -E '^(JWT_SECRET_KEY|POSTGRES_PASSWORD|ADMIN_PASSWORD)=' /opt/sentinel/.env | sha256sum >~/secrets
}

nothing_lost() {
  echo "alerts $(cat ~/alerts) -> $(query 'select count(*) from node_alerts')"
  echo "audit entries $(cat ~/audit) -> $(query 'select count(*) from audit_log')"
  [[ $(query 'select count(*) from node_alerts') -ge $(cat ~/alerts) ]]
  [[ $(query 'select count(*) from audit_log') -ge $(cat ~/audit) ]]
  sudo grep -E '^(JWT_SECRET_KEY|POSTGRES_PASSWORD|ADMIN_PASSWORD)=' /opt/sentinel/.env |
    sha256sum | diff - ~/secrets
}

# After a restore the passwords of the new installation stay.
nothing_kept_but_data() {
  [[ $(query 'select count(*) from node_alerts') -ge $(cat ~/alerts) ]]
  [[ $(query 'select count(*) from audit_log') -ge $(cat ~/audit) ]]
  echo "alerts and audit entries are back"
}

# The reaper looks every 30 seconds.
still_blocked() { patiently 60 blocked || { echo "the block was not put back"; return 1; }; echo "address still blocked"; }

gone() {
  test -z "$(sudo docker ps -aq --filter name=sentinel-)"
  test ! -e /etc/systemd/system/sentinel.service
  if command -v nft >/dev/null; then ! sudo nft list table inet sentinel 2>/dev/null; fi
}
TOOL
}
tool() { guest "$(guest_tool); $*"; }

# Drops and counts whatever would leave the machine, except our own ssh. The
# counters tell apart Sentinel's containers and the names Docker looks up for
# them, as root, from what Ubuntu itself wants, such as the time.
unplug_at_boot() {
  guest 'sudo bash -s' <<'UNPLUG'
set -euo pipefail
card=$(ip -o route get 1.1.1.1 | sed 's/.* dev \([^ ]*\).*/\1/')
cat >/etc/unplugged.nft <<NFT
table inet unplugged {
  counter containers { }
  counter others { }
  chain forward {
    type filter hook forward priority -300;
    oifname "$card" counter name containers log prefix "container: " drop
  }
  chain output {
    type filter hook output priority -300;
    oifname "$card" ip daddr 10.0.2.2 tcp sport 22 accept
    oifname "$card" meta skuid 0 udp dport 53 counter name containers log prefix "container: " drop
    oifname "$card" counter name others drop
  }
}
NFT
cat >/etc/systemd/system/unplugged.service <<'UNIT'
[Unit]
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target docker.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/unplugged.nft
[Install]
WantedBy=multi-user.target
UNIT
nft -c -f /etc/unplugged.nft
systemctl enable unplugged
UNPLUG
}
unplugged() {
  guest '! timeout 5 bash -c "</dev/tcp/1.1.1.1/443" 2>/dev/null'
  echo "the machine has no network"
}
sent_by_containers() {
  guest "sudo nft list counter inet unplugged containers | sed -n 's/.*packets \([0-9]*\).*/\1/p'"
}
nothing_sent() {
  local packets
  packets=$(sent_by_containers)
  echo "packets that containers tried to send: $packets"
  [[ "$packets" == 0 ]] || { guest 'sudo journalctl -k --no-pager | grep "container: " | tail -20'; return 1; }
  # And had one tried, it would have been counted.
  guest 'sudo docker exec sentinel-api-gateway timeout 3 python -c "
import socket; socket.create_connection((\"192.0.2.1\", 443), 2)" 2>/dev/null' || true
  [[ $(sent_by_containers) -gt 0 ]] || { echo "the counter does not count"; return 1; }
}

show_logs() {
  guest 'sudo docker compose --project-directory /opt/sentinel ps -a
         sudo docker compose --project-directory /opt/sentinel logs --tail 40
         sudo docker logs --tail 60 sentinel-triage-worker
         sudo docker logs --tail 60 sentinel-local-llm
         sudo journalctl -u sentinel -u docker -u auditd --no-pager -n 60' || true
}
finish() {
  local status=$?
  if ((status)); then show_logs; fi
  kill "${machine:-}" 2>/dev/null || true
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

step "Boot a clean machine"
boot_machine

if [[ -n "$previous" ]]; then
  step "Install $previous"
  copy_source "$previous" previous
  guest 'sudo previous/sentinel-core/deploy/node/sentinel-node install'
  tool alert
  # Releases before 2.1 cannot block an address by hand.
  if git grep -q containment/address "$previous" -- sentinel-core/backend/api-gateway; then
    tool block
    had_block=yes
  fi
  tool remember
fi

step "Install this version"
copy_source HEAD current
guest 'sudo current/sentinel-core/deploy/node/sentinel-node install'
[[ "$(guest '/usr/local/sbin/sentinel-node version')" == "$(cat version.txt)" ]]
if [[ -n "$previous" ]]; then tool nothing_lost; fi
if [[ "$had_block" ]]; then tool still_blocked; else tool block; fi
guest 'sudo python3 /opt/sentinel/deploy/node/containment_check.py'
guest 'cat > elf32.py' <.github/scripts/elf32.py
tool 'alert; alert_from_32_bit; remember'

if [[ "${OFFLINE:-}" == yes ]]; then
  step "Add a language model and take the network away"
  guest 'sudo sentinel-node add-model' 2>&1 | grep -v 'Downloading\|Extracting'
  unplug_at_boot
fi

step "Reboot"
before=$(guest cat /proc/sys/kernel/random/boot_id)
guest 'sudo systemctl reboot' || true
rebooted() { local now; now=$(guest cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [[ "$now" != "$before" ]]; }
wait_for 300 rebooted
# Nothing is started here: doctor only looks.
guest 'sudo sentinel-node doctor'
tool 'nothing_lost; still_blocked; alert'
guest 'sudo python3 /opt/sentinel/deploy/node/containment_check.py'

if [[ "${OFFLINE:-}" == yes ]]; then
  step "Explain and act on an alert without a network"
  unplugged
  guest 'sudo python3 -' <.github/scripts/offline_check.py
  nothing_sent
fi

if [[ "${BACKUP:-}" == yes ]]; then
  step "Save everything, start over with nothing, and restore"
  tool 'add_integration; remember'
  guest 'sudo sentinel-node backup saved.tar'
  guest 'test "$(sudo stat -c "%U %a" saved.tar)" = "root 600"'
  # Half a backup must cost nothing.
  guest 'mkdir half && sudo tar -C half -xf saved.tar && sudo truncate -s $(($(sudo stat -c %s half/database.dump) * 6 / 10)) half/database.dump && sudo tar -C half -cf half.tar .'
  if guest 'sudo sentinel-node restore half.tar'; then echo "a damaged backup was accepted"; exit 1; fi
  guest 'sudo sentinel-node doctor'
  tool 'nothing_lost; integration_kept'
  guest 'sudo sentinel-node uninstall --purge && sudo rm -r /opt/sentinel'
  guest 'sudo current/sentinel-core/deploy/node/sentinel-node install'
  guest 'sudo sentinel-node restore saved.tar'
  tool 'nothing_kept_but_data; integration_kept; alert'
  guest 'sudo python3 /opt/sentinel/deploy/node/containment_check.py'
fi

step "Uninstall"
guest 'sudo sentinel-node uninstall --purge'
tool gone
echo "gone"
