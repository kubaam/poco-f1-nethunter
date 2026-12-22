#!/bin/bash
bash /mnt/c/Users/jakub/Desktop/nethunter+++/kernel/build-8821cu.sh > /root/8821.log 2>&1
echo "rc=$?"
grep -iE 'error:|undefined|No rule|modpost|relocation|cannot find|No such file' /root/8821.log | grep -viE 'warning option|unknown warning' | tail -20
echo "=== KO:"; ls -l /mnt/c/Users/jakub/Desktop/nethunter+++/kernel/out/8821cu.ko 2>&1
