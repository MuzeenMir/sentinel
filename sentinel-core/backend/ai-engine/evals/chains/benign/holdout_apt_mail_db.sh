# network: yes
# Held out: recorded after the rules were fixed, never used to adjust them.
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq mariadb-server postfix bind9 samba redis-server
apt-get purge -y -qq samba && apt-get autoremove -y -qq
