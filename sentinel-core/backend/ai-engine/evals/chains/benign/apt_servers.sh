# network: yes
# Third-party behaviour we did not write: Debian maintainer scripts creating
# service accounts, writing units and cron files, and enabling daemons.
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx-light openssh-server postgresql unattended-upgrades fail2ban
apt-get purge -y -qq fail2ban && apt-get autoremove -y -qq
