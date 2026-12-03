
zig cc -target aarch64-linux-musl -O2 -Wall -Wextra \
  -ffreestanding -fno-stack-protector -fno-builtin \
  -fPIE -pie -nostdlib -Wl,-e,_start,--no-dynamic-linker \
  -o agy agy_loader.c "$@"

