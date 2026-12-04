
CC=${CC:-clang}
fl=-O2
case "$CC" in
*clang*) fl="$fl -fuse-ld=lld"
esac

$CC -target aarch64-linux-musl $fl -Wall -Wextra \
  -ffreestanding -fno-stack-protector -fno-builtin \
  -fPIE -pie -nostdlib -Wl,-e,_start,--no-dynamic-linker \
  -o agy agy_loader.c

