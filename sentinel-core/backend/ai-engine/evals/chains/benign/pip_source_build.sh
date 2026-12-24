# network: yes
# Third-party build systems: configure, make and setuptools from upstream.
cd /home/dev && python3 -m venv v && . v/bin/activate
pip install -q --no-binary :all: --no-cache-dir markupsafe pyyaml 2>&1 | tail -1
curl -fsSL -o /tmp/zlib.tgz https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz
cd /tmp && tar xzf zlib.tgz && cd zlib-1.3.1 && ./configure && make -j4 && make test && make install
