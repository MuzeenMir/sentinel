# An administrator investigating a slow host. Discovery-heavy on purpose.
whoami; id; hostname; uname -a; uptime
ps aux | sort -nrk 3 | head -5
ss -tlnp; ip addr; df -h; free -m
cat /etc/passwd | cut -d: -f1 | sort | head
grep -ri error /var/log 2>/dev/null | tail -5
( cd /etc && ls -la | wc -l )
find /var/log -name '*.log' -size +1M
