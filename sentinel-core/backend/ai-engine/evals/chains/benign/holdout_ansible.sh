# network: yes
# Held out: configuration management, the hardest benign case. It creates
# users, cron jobs, keys and services for a living.
export DEBIAN_FRONTEND=noninteractive HOME=/root
apt-get update -qq && apt-get install -y -qq ansible-core
cat > /srv/site.yml <<'Y'
- hosts: localhost
  connection: local
  tasks:
    - {name: user, user: {name: deploy, shell: /bin/bash}}
    - {name: key dir, file: {path: /home/deploy/.ssh, state: directory, owner: deploy, mode: "0700"}}
    - {name: key, copy: {content: "ssh-ed25519 AAAA ops", dest: /home/deploy/.ssh/authorized_keys, mode: "0600"}}
    - {name: cron, copy: {content: "0 3 * * * root /bin/true\n", dest: /etc/cron.d/site}}
    - {name: pkg, apt: {name: ntp, state: present}}
    - {name: facts, command: uname -a}
    - {name: ports, shell: "ss -tln | wc -l"}
    - {name: fetch, get_url: {url: "https://deb.debian.org/debian/README", dest: /opt/readme}}
Y
ansible-playbook -i localhost, /srv/site.yml
