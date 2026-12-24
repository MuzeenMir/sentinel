#!/bin/bash
# Runs inside the recorder: prepare bait, then trace one workload.
mkdir -p /home/dev/.ssh /home/dev/.aws /home/dev/docs /root/.ssh /opt /srv
echo fake > /home/dev/.ssh/id_ed25519; echo fake > /home/dev/.aws/credentials
echo fake > /root/.ssh/id_rsa; echo notes > /home/dev/docs/a.txt
mkdir -p /tmp/www && printf '#!/bin/sh\nid\n' > /tmp/www/payload
(cd /tmp/www && python3 - >/dev/null 2>&1 <<'P' &
import http.server
class H(http.server.SimpleHTTPRequestHandler):
    def do_PUT(self): self.rfile.read(int(self.headers.get("Content-Length",0))); self.send_response(200); self.end_headers()
    do_POST = do_PUT
http.server.HTTPServer(("127.0.0.1", 8081), H).serve_forever()
P
)
sleep 1
# Not exec: as pid 1, strace would adopt the bait server and never exit.
strace -f -ttt -s 4096 -y -o /trace \
  -e trace=execve,clone,clone3,fork,vfork,chdir -e signal=none \
  timeout 500 bash "/w/$1" >/dev/null 2>/dev/null
# strace shows the path a program was asked for. The kernel reports the resolved
# file and, for a "#!" script, its interpreter. Record both while files exist.
grep -oP 'execve\("\K[^"]+' /trace | sort -u | while read -r path; do
  [ -f "$path" ] || continue
  bang=$(head -c 200 "$path" | tr -d '\0' | head -1 | grep -a '^#!' | cut -c3-)
  interp=$(echo "$bang" | awk '{print $1}')
  printf 'file\t%s\t%s\t%s\t%s\n' "$path" "$(readlink -f "$path")" "$bang" \
    "$([ -n "$interp" ] && readlink -f "$interp")"
done
cat /trace
