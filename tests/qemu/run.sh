#!/bin/sh
# Runs every fault case on emulated Cortex-M cores and saves the UART logs.
# Needs gcc-arm-none-eabi and qemu-system-arm.
cd "$(dirname "$0")"; mkdir -p build ../logs
go(){ cpu=$1; mach=$2; n=$3; shift 3; 
 sed "s/FLASHO/${FL:-0x0}/;s/RAMO/${RA:-0x20000000}/" link.ld > build/l.ld
 arm-none-eabi-gcc -mcpu=$cpu -mthumb -O1 -g -Wall -Wextra -ffreestanding -nostdlib -DCASE=$n "$@" -T build/l.ld main.c ../../public/snippets/fault_report.c -lgcc -o build/$cpu-$n.elf || exit 1
 timeout 2 qemu-system-arm -M $mach -kernel build/$cpu-$n.elf -display none -monitor none -serial file:../logs/$cpu-$n.txt
 echo "== $cpu case $n"; tr -d '\r' < ../logs/$cpu-$n.txt | tr '\n' ' '; echo; }
for n in 1 2 3 4 5 7 8 10; do go cortex-m3 mps2-an385 $n; done
for n in 1 4 6; do go cortex-m4 mps2-an386 $n; done
FL=0x10000000 RA=0x38000000; for n in 1 2 3 9; do go cortex-m33 mps2-an505 $n -DUART=0x50200000u; done
