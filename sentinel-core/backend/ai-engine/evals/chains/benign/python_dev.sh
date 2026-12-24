# Virtual environment plus a test run that spawns subprocesses.
export HOME=/home/dev; mkdir -p $HOME/py && cd $HOME/py
python3 -m venv .venv && . .venv/bin/activate
printf 'import subprocess,unittest\nclass T(unittest.TestCase):\n def test_a(self):\n  for c in (["uname","-a"],["ls","/tmp"],["sh","-c","echo hi | cat"]):\n   subprocess.run(c,check=True,capture_output=True)\n' > test_a.py
python -m unittest -q test_a; pip --version; pip list 2>/dev/null | head
