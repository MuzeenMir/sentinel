# Creating a colleague's account and installing their public key.
useradd -m -s /bin/bash alice
mkdir -p /home/alice/.ssh && ssh-keygen -q -t ed25519 -N '' -f /tmp/alice_key
cp /tmp/alice_key.pub /home/alice/.ssh/authorized_keys
chown -R alice:alice /home/alice/.ssh && chmod 700 /home/alice/.ssh
id alice; ls -la /home/alice; hostname
