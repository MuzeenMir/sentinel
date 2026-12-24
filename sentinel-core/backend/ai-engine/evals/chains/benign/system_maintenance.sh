# What cron.daily and package hooks do on a stock Debian host.
echo 'APT::Periodic::RandomSleep "0";' > /etc/apt/apt.conf.d/99nosleep
run-parts --test /etc/cron.daily; logrotate -d /etc/logrotate.conf
for f in /etc/cron.daily/*; do sh "$f"; done
dpkg --audit; dpkg -l | wc -l; ldconfig; update-ca-certificates 2>/dev/null
crontab -l; id root; getent passwd root
