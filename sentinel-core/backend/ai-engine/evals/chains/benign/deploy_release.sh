# Fetch a release over HTTP, verify, install, and restart: a legitimate
# download-then-run, using /tmp the way real deploy scripts do.
mkdir -p /srv/www && cd /srv/www && printf '#!/bin/sh\necho v2\n' > app && tar czf app.tgz app && sha256sum app.tgz > app.sha
python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 & SRV=$!
sleep 1
WORK=$(mktemp -d) && cd $WORK
curl -fsS -o app.tgz http://127.0.0.1:8099/app.tgz && curl -fsS -o app.sha http://127.0.0.1:8099/app.sha
sha256sum -c app.sha && tar xzf app.tgz
install -m 0755 app /usr/local/bin/app && /usr/local/bin/app
systemctl restart app 2>/dev/null; curl -fsS http://127.0.0.1:8099/ >/dev/null
rm -rf $WORK; kill $SRV
