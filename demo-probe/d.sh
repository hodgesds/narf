for p in /proc/[1-9]*; do
for f in comm wchan syscall stack; do
echo "[$p $f]"
while read -r l; do echo "$l"; done < $p/$f
done
done 2>/dev/null
echo DUMP-DONE
