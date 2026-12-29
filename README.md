# hmos-agy

鸿蒙系统运行 antigravity cli

- uname 返回 Linux 6.6
- 关闭 exebox
- 关闭自动更新偷偷下载
- 不释放 ripgrep 二进制
- 支持 ET_DYN/PIE + glibc 动态版（上游 1.6.2 起不再发布 musl 静态资产）
- 终端子进程不再被 seccomp 拦截误杀（mmap 拦截限定在 ld.so 指令区间）

原版 musl 静态布局仍然兼容：loader 会优先找同目录的 `antigravity.real`，找不到再找 `antigravity`。

code is entirely done by Gemini 4 Neon so wtfpl

## 目录布局

```
agy                      # loader（build.sh 编出来的静态 PIE，入口）
antigravity.real         # CLI 本体（glibc 动态版，需自签名；旧的 antigravity 名字也认）
ld-linux-aarch64.so.1    # 同目录的 glibc 动态链接器（需自签名）
glibc/                   # glibc 运行时库（需自签名）
update.sh                # 下载 / 自签 / 预检 / 安装脚本
backup/                  # 版本与运行时备份
```

## 为什么需要这些文件

上游从 1.6.2 起 Linux arm64 只发布 glibc 动态版
（`agy_cli_linux_arm64.tar.gz`，带 `PT_INTERP=/lib/ld-linux-aarch64.so.1`），不再提供
`agy_cli_linux_arm64_musl.tar.gz`。

1. **自签名 `.codesign`**：HarmonyOS 要求 ELF 带 `.codesign` 才允许 exec 和 file-backed
   `mmap(PROT_EXEC)`。官方包和 Debian 的 glibc 库下载后都要用 OHOS SDK 的
   `binary-sign-tool` 自签：

   ```sh
   binary-sign-tool sign -selfSign 1 -inFile IN -outFile OUT -signAlg SHA256withECDSA
   ```

   给 `antigravity`、`ld-linux-aarch64.so.1`、`glibc/*.so*` 都要签。不要对已签名 ELF 用
   OHOS 的 `llvm-objcopy`（哪怕 `--dump-section` 也会重写输入文件导致签名失效）。

2. **glibc 运行时放 `/tmp`**：hmdfs 上带 `security.isolate=3` 的文件对
   `mprotect(PROT_EXEC)` 有额外审批，自签名库无法逐个 exec 审批，所以把已签名 glibc 运行时
   放在 `/tmp/agy-runtime/glibc`（tmp_file 无 isolate），并让 `~/agy/glibc` 软链指向它，
   loader 会自动注入 `LD_LIBRARY_PATH=<dir>/glibc`。`~/.local/bin/agy` wrapper 和
   `update.sh` 都会在 `/tmp` 被清后从 `backup/glibc-runtime.tar.gz` 自动恢复。

3. **loader 关键点**：
   - 支持 ET_DYN/PIE：内核选 load bias；有 `PT_INTERP` 时加载同目录
     `ld-linux-aarch64.so.1`，设 `AT_BASE` 并跳解释器入口。
   - Go `.go.module` 指针在 PIE 文件里是 0，从 `.rela.dyn` 的 `R_AARCH64_RELATIVE`
     addend 读出 `gopclntab`/`textStart`，再 patch 两个 Go 函数（exebox / updater）。
   - seccomp 的 `uname` 只 trap 落在 8MB pivot 栈精确区间内的调用，返回 Linux 6.6.0。
   - HarmonyOS 拒绝超出 ELF 可执行 PT_LOAD 的 file-backed `mmap(PROT_EXEC)`；loader 的
     SIGSYS 处理器先不带 `PROT_EXEC` 映射，再只对可执行 PT_LOAD 区间 `mprotect` 回去。
   - **关键**：seccomp 过滤器会被子进程经 `execve` 继承但 SIGSYS 处理器不会，所以 BPF
     额外检查 `seccomp_data.instruction_pointer`，仅当 IP 在父进程已加载的 ld.so 代码
     区间内时才 trap；子进程（`sh`/`rg` 等）的 syscall 直接放行，终端命令正常执行。
   - 不认识的 trap 返回 `-ENOSYS`（兼容外层沙箱自带的 seccomp filter，如 `rseq`）。

   已知限制：IP 限定只覆盖父进程的 ld.so；如果 agy 自己再 exec 一个 **glibc 动态**程序，
   其 ld.so 地址不同不会被拦截（系统 musl 终端命令不受影响）。

4. **pivot 栈**：由内核分配地址，不再写死 `0x7fff800000`（原版约 1% 概率撞随机布局报
   `mmap pivot stack failed`）。

5. **本体改名 `antigravity.real`**：`agy update` 只会往 `~/agy/antigravity` 写，避免覆盖
   正在使用的本体；不想要的话保留原 `antigravity` 名字也能被 loader 识别。

## 安装 / 更新

```sh
# 编译 loader（本机 clang + lld）
CC=clang ./build.sh

# 下载官方最新版、自签名、准备 glibc 运行时、预检后安装
./update.sh

# 指定版本
./update.sh 1.6.4

# 回退到 backup/ 里的 musl 静态备份（老版本）
./update.sh --musl
./update.sh --musl 1.6.1
```

`update.sh` 默认从官方 manifest（install.sh 同款）取最新版：
`https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_arm64.json`
（`version` / `url` / `sha512`），下载后校验 sha512、自签名、临时目录预检 `--version`，
通过才替换本体，失败自动回滚；并会创建 `~/.local/bin/agy` wrapper 自动恢复 `/tmp` 运行时。
缺少 `glibc-runtime.tar.gz` 时会自动从 Debian libc6 arm64 包解出这 6 个库并签名。

需要 `binary-sign-tool`（OHOS SDK）和 `ar`。`glibc` 运行时用 Debian 2.36
（`libc6_2.36-9+deb12u14_arm64.deb`），可用 `GLIBC_DEB_URL` 覆盖。

手动更新（不跑脚本）：下载 `agy_cli_linux_arm64.tar.gz` → 解出 `antigravity` → 自签名 →
替换 `antigravity.real`。

## 使用 Web UI

```sh
ln -s $HOME/.gemini/antigravity-cli/antigravity-oauth-token $HOME/jetski-standalone-oauth-token
AGY_ENABLE_HUB=1 agy --hub
```

`AGY_ENABLE_HUB=1` 可写进 `~/.zshrc` / `~/.bashrc` / `~/.profile`；`agy --hub` 是纯服务端模式，
不需要 TTY，打印 `http://localhost:4400/#t=<csrf>`，`--hub-port <port>` 可改端口。

## 常用命令

```sh
agy --version
agy models
agy usage
agy --print "hi"
agy --hub
```

## 故障排查

- `error while loading shared libraries: libc.so.6`：`/tmp/agy-runtime` 丢失或 `glibc` 软链坏了，
  重跑 `./update.sh` 或用 wrapper 自动恢复。
- `version 'GLIBC_2.xx' not found`：用 `GLIBC_DEB_URL` 指定更新的 Debian libc6 重新生成运行时。
- `Operation not permitted`（exec 时）：ELF 缺 `.codesign` 或签名失效；重新自签名/更新。
- `agy_loader: openat antigravity failed`：同目录没有 `antigravity.real` 或 `antigravity`。
