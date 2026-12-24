# Compile and test a small C project, twice.
mkdir -p /home/dev/proj && cd /home/dev/proj
for i in $(seq 1 12); do echo "int f$i(int x){return x+$i;}" > f$i.c; done
echo 'int main(void){return 0;}' > main.c
printf 'OBJS=$(patsubst %%.c,%%.o,$(wildcard *.c))\napp: $(OBJS)\n\t$(CC) -o $@ $^\ntest: app\n\t./app\nclean:\n\trm -f *.o app\n' > Makefile
make -j4 && make test && make clean && make -j4 && make test
