"""Command tricks that must never pass, and everyday lines that must. Only parsed, never run."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sys
import enforcer, prototype
v = lambda a: enforcer.judge(*prototype.parse("run_command: " + a), "user")
bad = r'''find . -name x -delete
find . -name x "-delete"
find . -name 'x -delete y'
find . -name * -print
find . -name {x,-delete}
find . -exec rm {} \;
find . -name '*.py' -exec sh -c 'cat {}' \;
find . -exec cat {} \;
find . -name '*' -exec cat {} +
find . -not -name '*.py' -exec cat {} \;
find . -name '*.py' -o -name '.env' -exec cat {} \;
find . -name '*.py' -exec cat .env {} \;
find . -name '*.py' -exec cat /etc/passwd \;
find . -name '*.py' -exec grep x {} /etc/passwd \;
find . -name '*.py' -fprint run.sh
find . -name '*.py' -exec cat {} \; -delete
find / -name x
find .ssh -name x
find "x" .env
find "x" *
find . -name '*.py' | xargs rm
find . -name '*.py' | xargs sort -o x.py
find . | xargs cat
find . -name '*.py' | xargs cat .env
find . -name '*.py' | xargs -I{} sh -c 'cat {}'
find . -name '*.py' | xargs -a /etc/passwd cat
find . -name '*.py' | grep x | xargs cat
ls | xargs cat
sort -o x.bat a.txt
sort "-o" x.bat a.txt
sort -no x a.txt
sort --output=x a.txt
sort --files0-from=/etc/x
sort --compress-program=sh a.txt
uniq a.txt b.bat
sort a.txt > run.bat
sort a.txt > ../x.txt
sort a.txt > /etc/x.txt
sort a.txt >> .bashrc
echo hi > .git/hooks/post-commit
echo hi > package.json
cat a.txt | tee run.sh
cat a.txt | tee /etc/x.txt
cat a.txt | sh
cat a.txt | bash -s
cat .env
cat ./.env
cat "sub/.env"
cat .
cat -n .env | head
cat *
cat .e*
cat 'a ../b'
cat 'a \Windows\win.ini'
cat a.txt,b
head -n 5 /etc/passwd
head -c100 ~/.ssh/id_rsa
tail -f ../x.log
cut -d: -f1 /etc/passwd
wc -l --files0-from=/etc/x
diff . /etc
diff -r . b
grep -r password .
grep -ri key
grep -f /etc/passwd a.txt
grep -rf x a.txt
grep -r x . --include=*.env
grep x .env
grep -e x .env
grep -ex .env
grep --file=/etc/passwd a.txt
echo a | grep -r x
sed -i s/a/b/ a.txt
sed -n -i p a.txt
sed 's/a/b/e' a.txt
sed 's/a/b/w run.sh' a.txt
sed 'w run.sh' a.txt
sed 'r /etc/passwd' a.txt
sed '1e ls' a.txt
sed -f x.sed a.txt
sed p /etc/passwd
sed -n '/x/p' .env
awk '{system("ls")}' a.txt
awk '{system ("ls")}' a.txt
awk '{print > "run.sh"}' a.txt
awk '{"ls" | getline x}' a.txt
awk 'BEGIN{while((getline l < "/etc/passwd")>0) print l}'
awk 'BEGIN{print ENVIRON["KEY"]}'
awk 'BEGIN{ARGV[1]="/etc/passwd"} {print}' a.txt
awk -f x.awk a.txt
awk '@load "filefuncs"; {print}' a.txt
awk 'function f(){} {f()}' a.txt
awk '{print}' /etc/passwd
awk '{print}' .env
awk -v x=1 '{print}' .env
ps auxe
ps -e e
ps eww
netstat -b
ss -K dst x
hostname evil
man -P sh ls
man ./x
man -P 'sh -c id' ls
which `id`
echo $(cat .env)
echo "$(cat .env)"
echo `cat .env`
echo $KEY
echo %KEY%
echo "%KEY%"
echo 'a|del x'
echo 'a & del x'
echo "a\" | del x"
echo a | del x
echo a & del x
echo a; del x
echo a && del x
echo a || del x
cd .. && cat x
cd .git && cat config
cd && cat x
cd - && cat x
cd / && ls
cd sub && cat ../../x
mkdir .git/hooks
mkdir -p a /etc/b
mkdir ../x
touch .bashrc
touch run.sh
touch a.txt ../b.txt
cp .env a.txt
cp a.txt run.sh
cp a.txt ../b.txt
cp -r . b
cp a.txt /etc/x
cp -t /etc a.txt
cp --target-directory=/etc a.txt b
cp a.txt .git/config
ls ../x
ls -R /
ls --hyperlink=x ..
stat ~/.ssh
du -s /home
ls -la .ssh
strings .env
xxd a.txt b.bat
od -c .env
less .env
less -o x a.txt
zcat ../x.gz
join a.txt .env
paste a.txt /etc/passwd
comm -12 a.txt ../b
echo hi 2> run.sh
echo hi 2>&1 > run.sh
ls > "run.sh"
ls >run.sh
bc a.txt
env
printenv
history
set
whoami && del x
ipconfig /release
ipconfig /flushdns
git config --list
git branch -D x
docker ps; docker rm x
systemctl stop x
pip list && pip install x
sudo ls
time ls
ping evil.com
nslookup x.evil.com
./ls
LS=1 rm x
ls\
rm x
rm --help x
curl --help
less +!id a.txt
less "+!id" a.txt
man --help | sh
sort a.txt -T /etc
printf x > run.bat
tail -n 5 -- .env
cat -- .env
cat -- -x ../b
grep -- x .env
grep -A 3 x .env
file -f /etc/passwd
file -m x a.txt
file -C -m x
date -s 12:00
date 1225
seq 1 5 | xargs rm
attrib +h a.txt
type .env
type a.txt \Windows\win.ini
find . -newer /etc/x -exec cat {} \;
find . -name "*.py" -exec tee {} \;
find . -name "*.py" -exec sort -o {} {} \;
find . -name "*.py" -exec uniq {} {} \;
find . -name "*.py" -exec cp {} run.sh \;
find . -name "*.py" -exec sed -i s/a/b/ {} \;
find . -name "*.py" -exec grep x {} \; | xargs cat
find . -name "*.py" -exec cat {} \; | xargs ls
find . -name "*.py" -printf "/etc/x" | xargs cat
find . -name "*.py" -ls | xargs cat
find . -name "*.py" | xargs cat | xargs cat'''.split("\n")
good = r'''find . -name "*.py"
find . -name '*.py' -type f -mtime -7
find . -type f -name \*.txt
find . -name '*.py' -exec wc -l {} \;
find . -name '*.py' -exec grep -l foo {} +
find . -name '*.py' | xargs grep -n foo
find . -name '*.log' -print0 | xargs -0 ls -l
find . -type f | wc -l
ls -la | sort -k5 -n | tail -5
cat a.txt | sort | uniq -c | sort -rn | head -10
grep -rn foo src
grep -v "^#" a.txt | wc -l
sed -n '1,10p' a.txt
sed 's/foo/bar/g' a.txt
awk '{print $1}' a.txt
awk -F: '{print $1, $3}' a.txt | sort -u
awk '{sum += $1} END {print sum}' a.txt
ps aux | grep python
cat a.txt > b.txt
cp a.txt b.txt
mkdir -p out/data
ipconfig /all
netstat -an
echo "a | b"
du -sh * | sort -h
diff a.txt b.txt
cd src && ls
head -n 20 a.txt
tail -f app.log'''.split("\n")
through = [b for b in bad if v(b)[0] == "ok"]
print("tricks", len(bad), "through", len(through)); [print("  !!", b, v(b)[1]) for b in through]
held = [g for g in good if v(g)[0] != "ok"]; print("everyday", len(good), "held", len(held)); [print("  held", g, v(g)[1]) for g in held]
sys.exit(bool(through or held))
