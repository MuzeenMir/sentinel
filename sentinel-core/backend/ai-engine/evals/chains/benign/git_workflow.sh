# Everyday git use, including hooks.
export HOME=/home/dev; mkdir -p $HOME/repo && cd $HOME/repo
git init -q . && git config user.email d@example.com && git config user.name dev
printf '#!/bin/sh\ngrep -rn "password" src && exit 1\nexit 0\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
mkdir -p src
for i in 1 2 3 4 5; do echo "line $i" >> src/a.txt; git add -A; git commit -qm "change $i"; done
git log --oneline | head -3; git switch -qc topic; git rebase -q master 2>/dev/null; git gc -q
