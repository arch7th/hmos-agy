/*
 * agy_loader.c - no_std static-PIE AArch64 ELF loader for Antigravity on HarmonyOS
 *
 * Overview:
 *   1. Locates the sibling `antigravity` binary relative to this executable.
 *   2. Maps all PT_LOAD segments anonymously as RW- and populates them via pread64.
 *   3. Parses Go's `.go.module` and `gopclntab` in memory to patch out:
 *        - google3/devtools/ai/sandbox/exebox.Availability            -> (false, "")
 *        - google3/third_party/jetski/cli/updater/updater.triggerUpdateShared -> (1, nil)
 *   4. Applies final segment permissions (mprotect R-X for executable segments).
 *   5. Updates auxv (AT_PHDR/AT_PHENT/AT_PHNUM/AT_ENTRY/AT_BASE) and injects
 *      ANTIGRAVITY_DISABLE_EMBEDDED_RIPGREP=1 into envp while preserving 16-byte stack alignment.
 *   6. Installs a seccomp-BPF filter trapping uname(2) via SIGSYS (returning Linux 6.6.0)
 *      only when the utsname buffer lies inside the pivoted main stack, and allowing
 *      everything else. Go runtime.initsig does replace the SIGSYS handler afterwards;
 *      scoping the trap to that stack range is what keeps Go's own uname calls native.
 *   7. Transfers control to the loaded binary's entry point.
 *
 * Build:
 *   zig cc -target aarch64-linux-musl -O2 -Wall -Wextra \
 *     -ffreestanding -fno-stack-protector -fno-builtin \
 *     -fPIE -pie -nostdlib -Wl,-e,_start,--no-dynamic-linker \
 *     -o agy agy_loader.c
 */

#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * AArch64 Linux / HarmonyOS ABI constants
 * ========================================================================= */

enum {
    SYS_openat       = 56,
    SYS_close        = 57,
    SYS_write        = 64,
    SYS_pread64      = 67,
    SYS_readlinkat   = 78,
    SYS_exit_group   = 94,
    SYS_rt_sigaction = 134,
    SYS_rt_sigreturn = 139,
    SYS_uname        = 160,
    SYS_prctl        = 167,
    SYS_mmap         = 222,
    SYS_mprotect     = 226,
};

#define AT_FDCWD            (-100)
#define O_RDONLY            0
#define EINTR               4

#define PROT_NONE           0x0
#define PROT_READ           0x1
#define PROT_WRITE          0x2
#define PROT_EXEC           0x4

#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_FIXED_NOREPLACE 0x100000

#define PAGE_SIZE           4096ULL
#define PAGE_MASK           (~(PAGE_SIZE - 1ULL))

#define PIVOT_STACK_SIZE    (8ULL * 1024ULL * 1024ULL)
#define PIVOT_STACK_TOP     0x8000000000ULL
#define PIVOT_STACK_BASE    (PIVOT_STACK_TOP - PIVOT_STACK_SIZE) /* 0x7fff800000 */

#define MAX_PHDRS           32
#define PATH_BUF_SIZE       4096
#define SHSTRTAB_BUF_SIZE   4096

/* =========================================================================
 * ELF64 structures & constants
 * ========================================================================= */

#define EI_NIDENT           16
#define EM_AARCH64          183

#define PT_LOAD             1
#define PF_X                1
#define PF_W                2
#define PF_R                4

enum {
    AT_NULL   = 0,
    AT_PHDR   = 3,
    AT_PHENT  = 4,
    AT_PHNUM  = 5,
    AT_BASE   = 7,
    AT_ENTRY  = 9,
    AT_EXECFN = 31,
};

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t      e_type;
    uint16_t      e_machine;
    uint32_t      e_version;
    uint64_t      e_entry;
    uint64_t      e_phoff;
    uint64_t      e_shoff;
    uint32_t      e_flags;
    uint16_t      e_ehsize;
    uint16_t      e_phentsize;
    uint16_t      e_phnum;
    uint16_t      e_shentsize;
    uint16_t      e_shnum;
    uint16_t      e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64_Shdr;

typedef struct {
    uint64_t a_type;
    uint64_t a_val;
} Elf64_auxv_t;

/* =========================================================================
 * Signal & Seccomp-BPF structures
 * ========================================================================= */

#define SIGSYS                  31
#define SA_SIGINFO              0x00000004UL
#define SA_RESTORER             0x04000000UL
#define SA_ONSTACK              0x08000000UL

#define PR_SET_SECCOMP          22
#define PR_SET_NO_NEW_PRIVS     38
#define SECCOMP_MODE_FILTER     2

#define AUDIT_ARCH_AARCH64      0xC00000B7U
#define SECCOMP_RET_TRAP        0x00030000U
#define SECCOMP_RET_ERRNO       0x00050000U
#define SECCOMP_RET_ALLOW       0x7FFF0000U

/* Offsets within struct seccomp_data (little-endian 64-bit) */
#define SECCOMP_DATA_NR         0
#define SECCOMP_DATA_ARCH       4
#define SECCOMP_DATA_ARG0_LO    16
#define SECCOMP_DATA_ARG0_HI    20

#define BPF_LD                  0x00
#define BPF_W                   0x00
#define BPF_ABS                 0x20
#define BPF_JMP                 0x05
#define BPF_JEQ                 0x10
#define BPF_JGE                 0x30
#define BPF_K                   0x00
#define BPF_RET                 0x06

#define BPF_STMT(code, k)          { (uint16_t)(code), 0, 0, (uint32_t)(k) }
#define BPF_JUMP(code, k, jt, jf)  { (uint16_t)(code), (uint8_t)(jt), (uint8_t)(jf), (uint32_t)(k) }

struct sock_filter {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct sock_fprog {
    uint16_t            len;
    struct sock_filter *filter;
};

struct k_sigaction {
    void         (*sa_sigaction)(int, void *, void *);
    unsigned long  sa_flags;
    void         (*sa_restorer)(void);
    uint64_t       sa_mask;
};

struct aarch64_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct aarch64_ucontext {
    unsigned long            uc_flags;
    struct aarch64_ucontext *uc_link;
    struct {
        void  *ss_sp;
        int    ss_flags;
        int    _pad;
        size_t ss_size;
    } uc_stack;
    uint8_t                   uc_sigmask[128];
    uint8_t                   _pad_align[8]; /* aligns uc_mcontext to offset 0xb0 */
    struct aarch64_sigcontext uc_mcontext;
};

struct new_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

/* =========================================================================
 * Go runtime metadata & AArch64 patch instruction encodings
 * ========================================================================= */

#define GOPCLNTAB_MAGIC_118     0xFFFFFFF1U
#define GOPCLNTAB_MAGIC_120     0xFFFFFFF0U
#define GO_MODULEDATA_MINPC_IDX 20 /* offset 0xa0 */
#define GO_MODULEDATA_TEXT_IDX  22 /* offset 0xb0 */

#define INSN_MOV_X0_XZR         0xAA1F03E0U /* mov x0, xzr */
#define INSN_MOV_X0_1           0xD2800020U /* mov x0, #1  */
#define INSN_MOV_X1_XZR         0xAA1F03E1U /* mov x1, xzr */
#define INSN_MOV_X2_XZR         0xAA1F03E2U /* mov x2, xzr */
#define INSN_RET                0xD65F03C0U /* ret         */

struct go_pcheader {
    uint32_t magic;
    uint8_t  pad1;
    uint8_t  pad2;
    uint8_t  minLC;
    uint8_t  ptrSize;
    uint64_t nfunc;
    uint64_t nfiles;
    uint64_t textStart;
    uint64_t funcnameOffset;
    uint64_t cuOffset;
    uint64_t filetabOffset;
    uint64_t pctabOffset;
    uint64_t pclnOffset;
};

/* =========================================================================
 * Raw AArch64 syscall wrappers
 * ========================================================================= */

static inline long sys1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline long sys3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static inline long sys4(long nr, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static inline long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return x0;
}

static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
    return x0;
}

/* =========================================================================
 * Freestanding utility helpers
 * ========================================================================= */

static size_t str_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int str_eq(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return *a == *b;
}

static int str_starts_with(const char *s, const char *prefix, size_t prefix_len) {
    for (size_t i = 0; i < prefix_len; i++) {
        if (s[i] != prefix[i] || s[i] == '\0') return 0;
    }
    return 1;
}

static void str_copy_zero_padded(char *dst, size_t dst_sz, const char *src) {
    size_t i = 0;
    while (i + 1 < dst_sz && src[i]) {
        dst[i] = src[i];
        i++;
    }
    while (i < dst_sz) {
        dst[i++] = '\0';
    }
}

static void log_err(const char *msg) {
    sys3(SYS_write, 2, (long)msg, (long)str_len(msg));
}

__attribute__((noreturn))
static void die(const char *msg) {
    log_err(msg);
    sys1(SYS_exit_group, 1);
    __builtin_unreachable();
}

static void pread_exact(int fd, void *buf, size_t count, uint64_t offset) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < count) {
        long r = sys4(SYS_pread64, fd, (long)(dst + done), (long)(count - done), (long)(offset + done));
        if (r == -EINTR) continue;
        if (r <= 0) die("agy_loader: pread64 failed\n");
        done += (size_t)r;
    }
}

static void flush_icache(void *start, size_t len) {
    uintptr_t begin = (uintptr_t)start & ~63ULL;
    uintptr_t end   = (uintptr_t)start + len;
    for (uintptr_t addr = begin; addr < end; addr += 64) {
        __asm__ volatile("dc cvau, %0" : : "r"(addr) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t addr = begin; addr < end; addr += 64) {
        __asm__ volatile("ic ivau, %0" : : "r"(addr) : "memory");
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

/* =========================================================================
 * Seccomp uname(2) interception via SIGSYS
 * ========================================================================= */

__attribute__((naked))
static void sigreturn_trampoline(void) {
    __asm__ volatile(
        "mov x8, #139\n" /* SYS_rt_sigreturn */
        "svc #0\n"
    );
}

static void sigsys_handler(int sig, void *info, void *uctx_raw) {
    (void)sig;
    (void)info;

    struct aarch64_ucontext *uc = (struct aarch64_ucontext *)uctx_raw;
    struct new_utsname *uts = (struct new_utsname *)(uintptr_t)uc->uc_mcontext.regs[0];
    if (uts) {
        str_copy_zero_padded(uts->sysname,    sizeof(uts->sysname),    "Linux");
        str_copy_zero_padded(uts->nodename,   sizeof(uts->nodename),   "localhost");
        str_copy_zero_padded(uts->release,    sizeof(uts->release),    "6.6.0");
        str_copy_zero_padded(uts->version,    sizeof(uts->version),    "#1 SMP PREEMPT");
        str_copy_zero_padded(uts->machine,    sizeof(uts->machine),    "aarch64");
        str_copy_zero_padded(uts->domainname, sizeof(uts->domainname), "(none)");
    }
    uc->uc_mcontext.regs[0] = 0; /* return 0 (success) */
}

static void install_uname_seccomp(void) {
    /* Assign fields individually so clang emits PC-relative adrp+add instead of
     * a .data.rel.ro template with R_AARCH64_RELATIVE relocations. */
    struct k_sigaction sa;
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags     = SA_SIGINFO | SA_RESTORER | SA_ONSTACK;
    sa.sa_restorer  = sigreturn_trampoline;
    sa.sa_mask      = ~0ULL;

    if (sys4(SYS_rt_sigaction, SIGSYS, (long)&sa, 0, 8) < 0) {
        die("agy_loader: rt_sigaction(SIGSYS) failed\n");
    }
    if (sys5(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        die("agy_loader: prctl(PR_SET_NO_NEW_PRIVS) failed\n");
    }

    /*
     * BPF policy:
     *   Only trap uname(2) when arg0 (struct utsname *buf) lies inside our
     *   pivoted 8MB main stack [PIVOT_STACK_BASE, PIVOT_STACK_TOP).
     *   - glibc _dl_discover_osversion() allocates utsname on the main stack -> trapped -> Linux 6.6.0
     *   - Go runtime os.Hostname() allocates utsname on the Go heap -> allowed (native HarmonyOS uname)
     *   - execve() child processes have randomized stacks below 0x7fff800000 -> allowed
     */
    struct sock_filter filter[] = {
        /* 0 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH),
        /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 7),
        /* 2 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_NR),
        /* 3 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_uname, 0, 5),
        /* 4 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_HI),
        /* 5 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(PIVOT_STACK_BASE >> 32), 0, 3),
        /* 6 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_LO),
        /* 7 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)PIVOT_STACK_BASE, 0, 1),
        /* 8 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 9 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len    = (uint16_t)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (sys5(SYS_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (long)&prog, 0, 0) < 0) {
        die("agy_loader: prctl(PR_SET_SECCOMP) failed\n");
    }
}

/* =========================================================================
 * Go pclntab symbol resolution & in-memory patching
 * ========================================================================= */

static uint64_t find_section_vaddr(int fd, const Elf64_Ehdr *ehdr, const char *section_name) {
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0 || ehdr->e_shstrndx >= ehdr->e_shnum) {
        return 0;
    }

    Elf64_Shdr shstr;
    pread_exact(fd, &shstr, sizeof(shstr), ehdr->e_shoff + (uint64_t)ehdr->e_shstrndx * ehdr->e_shentsize);
    if (shstr.sh_size == 0 || shstr.sh_size > 65536) return 0;

    char strtab[SHSTRTAB_BUF_SIZE];
    size_t read_len = shstr.sh_size < sizeof(strtab) ? (size_t)shstr.sh_size : sizeof(strtab) - 1;
    pread_exact(fd, strtab, read_len, shstr.sh_offset);
    strtab[read_len] = '\0';

    for (uint16_t i = 0; i < ehdr->e_shnum; i++) {
        Elf64_Shdr sh;
        pread_exact(fd, &sh, sizeof(sh), ehdr->e_shoff + (uint64_t)i * ehdr->e_shentsize);
        if (sh.sh_name < read_len && str_eq(strtab + sh.sh_name, section_name)) {
            return sh.sh_addr;
        }
    }
    return 0;
}

static void patch_4_insns(uint64_t vaddr, uint32_t i0, uint32_t i1, uint32_t i2, uint32_t i3) {
    uint32_t *code = (uint32_t *)(uintptr_t)vaddr;
    code[0] = i0;
    code[1] = i1;
    code[2] = i2;
    code[3] = i3;
    flush_icache(code, 4 * sizeof(uint32_t));
}

static void patch_go_functions(int fd, const Elf64_Ehdr *ehdr) {
    uint64_t go_mod_va = find_section_vaddr(fd, ehdr, ".go.module");
    if (go_mod_va == 0) {
        die("agy_loader: .go.module section not found\n");
    }

    const uint64_t *mod = (const uint64_t *)(uintptr_t)go_mod_va;
    const struct go_pcheader *hdr = (const struct go_pcheader *)(uintptr_t)mod[0];
    if (!hdr ||
        (hdr->magic != GOPCLNTAB_MAGIC_118 && hdr->magic != GOPCLNTAB_MAGIC_120) ||
        hdr->pad1 != 0 || hdr->pad2 != 0 || hdr->minLC != 4 || hdr->ptrSize != 8) {
        die("agy_loader: invalid gopclntab header\n");
    }

    uint64_t text_start = hdr->textStart;
    if (text_start == 0) {
        text_start = mod[GO_MODULEDATA_TEXT_IDX];
        if (text_start == 0) text_start = mod[GO_MODULEDATA_MINPC_IDX];
    }
    if (text_start == 0) {
        die("agy_loader: failed to resolve Go textStart\n");
    }

    const uint8_t  *pcln_base = (const uint8_t *)hdr;
    const uint32_t *functab   = (const uint32_t *)(pcln_base + hdr->pclnOffset);
    const char     *funcnames = (const char *)(pcln_base + hdr->funcnameOffset);

    int patched_exebox  = 0;
    int patched_updater = 0;

    for (uint64_t k = 0; k < hdr->nfunc; k++) {
        uint32_t entryoff = functab[k * 2];
        uint32_t funcoff  = functab[k * 2 + 1];
        /* _func begins with: uint32 entryoff; int32 nameoff; */
        int32_t nameoff = *(const int32_t *)(pcln_base + hdr->pclnOffset + funcoff + 4);
        if (nameoff < 0) continue;

        const char *fname = funcnames + nameoff;
        if (!patched_exebox &&
            str_eq(fname, "google3/devtools/ai/sandbox/exebox.Availability")) {
            /* Return (false, "") in Go ARM64 register ABI: x0=0, x1=0, x2=0 */
            patch_4_insns(text_start + entryoff,
                          INSN_MOV_X0_XZR, INSN_MOV_X1_XZR, INSN_MOV_X2_XZR, INSN_RET);
            patched_exebox = 1;
        } else if (!patched_updater &&
            str_eq(fname, "google3/third_party/jetski/cli/updater/updater.triggerUpdateShared")) {
            /* Return (status=1, err=nil) in Go ARM64 register ABI: x0=1, x1=0, x2=0 */
            patch_4_insns(text_start + entryoff,
                          INSN_MOV_X0_1, INSN_MOV_X1_XZR, INSN_MOV_X2_XZR, INSN_RET);
            patched_updater = 1;
        }

        if (patched_exebox && patched_updater) break;
    }

    if (!patched_exebox) {
        log_err("agy_loader: warning: exebox.Availability not found\n");
    }
    if (!patched_updater) {
        log_err("agy_loader: warning: updater.triggerUpdateShared not found\n");
    }
}

/* =========================================================================
 * ELF loading, path resolution & stack / auxv / envp preparation
 * ========================================================================= */

struct loaded_seg {
    uint64_t start;
    uint64_t size;
    uint32_t flags;
};

struct start_info {
    uint64_t sp;
    uint64_t entry;
};

static void resolve_sibling_antigravity(char *out, size_t out_sz, const char *execfn) {
    const char *sibling = "antigravity";
    const size_t sibling_len = 11;
    const size_t max_prefix = out_sz - sibling_len - 2;

    long len = sys4(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe", (long)out, (long)max_prefix);
    if (len <= 0) {
        len = 0;
        if (execfn) {
            while (execfn[len] && (size_t)len < max_prefix) {
                out[len] = execfn[len];
                len++;
            }
        }
    }
    out[len] = '\0';

    long last_slash = -1;
    for (long i = len - 1; i >= 0; i--) {
        if (out[i] == '/') {
            last_slash = i;
            break;
        }
    }

    size_t pos = 0;
    if (last_slash >= 0) {
        pos = (size_t)(last_slash + 1);
    } else {
        out[0] = '.';
        out[1] = '/';
        pos = 2;
    }

    for (size_t i = 0; i <= sibling_len; i++) {
        out[pos + i] = sibling[i];
    }
}

static int load_elf_segments(int fd, const Elf64_Ehdr *ehdr,
                             struct loaded_seg *segs, uint64_t *out_phdr_vaddr) {
    if (ehdr->e_phnum > MAX_PHDRS) {
        die("agy_loader: too many program headers\n");
    }

    Elf64_Phdr phdrs[MAX_PHDRS];
    pread_exact(fd, phdrs, (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr), ehdr->e_phoff);

    int nsegs = 0;
    *out_phdr_vaddr = 0;

    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD) continue;

        uint64_t seg_start = ph->p_vaddr & PAGE_MASK;
        uint64_t seg_end   = (ph->p_vaddr + ph->p_memsz + PAGE_SIZE - 1ULL) & PAGE_MASK;
        uint64_t seg_size  = seg_end - seg_start;

        /* Map anonymously as RW- first so we can pread and patch before mprotect R-X. */
        long mapped = sys6(SYS_mmap, (long)seg_start, (long)seg_size,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if ((uint64_t)mapped != seg_start) {
            die("agy_loader: mmap PT_LOAD failed\n");
        }

        if (ph->p_filesz > 0) {
            pread_exact(fd, (void *)(uintptr_t)ph->p_vaddr, (size_t)ph->p_filesz, ph->p_offset);
        }

        if (ph->p_offset <= ehdr->e_phoff && ehdr->e_phoff < ph->p_offset + ph->p_filesz) {
            *out_phdr_vaddr = ph->p_vaddr + (ehdr->e_phoff - ph->p_offset);
        }

        segs[nsegs].start = seg_start;
        segs[nsegs].size  = seg_size;
        segs[nsegs].flags = ph->p_flags;
        nsegs++;
    }

    return nsegs;
}

static void apply_segment_protections(const struct loaded_seg *segs, int nsegs) {
    for (int i = 0; i < nsegs; i++) {
        int prot = PROT_NONE;
        if (segs[i].flags & PF_R) prot |= PROT_READ;
        if (segs[i].flags & PF_W) prot |= PROT_WRITE;
        if (segs[i].flags & PF_X) prot |= PROT_EXEC;

        if (prot != (PROT_READ | PROT_WRITE)) {
            if (sys3(SYS_mprotect, (long)segs[i].start, (long)segs[i].size, prot) < 0) {
                die("agy_loader: mprotect failed\n");
            }
        }
    }
}

static uint64_t *build_pivoted_stack(uint64_t *orig_sp, uint64_t env_start, uint64_t env_end,
                                     uint64_t aux_start, const Elf64_Ehdr *ehdr,
                                     uint64_t phdr_vaddr, const char *extra_env, size_t key_eq_len) {
    long mapped = sys6(SYS_mmap, (long)PIVOT_STACK_BASE, (long)PIVOT_STACK_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if ((uint64_t)mapped != PIVOT_STACK_BASE) {
        die("agy_loader: mmap pivot stack failed\n");
    }

    int has_extra = 0;
    for (uint64_t i = env_start; i < env_end; i++) {
        const char *existing = (const char *)(uintptr_t)orig_sp[i];
        if (existing && str_starts_with(existing, extra_env, key_eq_len)) {
            has_extra = 1;
            break;
        }
    }

    uint64_t aux_words = 0;
    while (orig_sp[aux_start + aux_words] != AT_NULL) {
        aux_words += 2;
    }
    aux_words += 2; /* AT_NULL pair */

    /* [argc, argv..., NULL, envp..., (optional extra_env), NULL, auxv...] */
    uint64_t total_words = env_end + (has_extra ? 0 : 1) + 1 + aux_words;
    uint64_t frame_bytes = ((total_words * sizeof(uint64_t)) + 64ULL + 15ULL) & ~15ULL;
    uint64_t *new_sp = (uint64_t *)(uintptr_t)(PIVOT_STACK_TOP - frame_bytes);

    uint64_t dst = 0;
    for (uint64_t i = 0; i < env_start; i++) {
        new_sp[dst++] = orig_sp[i];
    }

    int replaced = 0;
    for (uint64_t i = env_start; i < env_end; i++) {
        const char *existing = (const char *)(uintptr_t)orig_sp[i];
        if (!replaced && existing && str_starts_with(existing, extra_env, key_eq_len)) {
            new_sp[dst++] = (uint64_t)(uintptr_t)extra_env;
            replaced = 1;
        } else {
            new_sp[dst++] = orig_sp[i];
        }
    }
    if (!replaced) {
        new_sp[dst++] = (uint64_t)(uintptr_t)extra_env;
    }
    new_sp[dst++] = 0; /* envp NULL terminator */

    uint64_t src = aux_start;
    for (;;) {
        uint64_t a_type = orig_sp[src++];
        uint64_t a_val  = orig_sp[src++];
        switch (a_type) {
            case AT_PHDR:  if (phdr_vaddr) a_val = phdr_vaddr; break;
            case AT_PHENT: a_val = ehdr->e_phentsize; break;
            case AT_PHNUM: a_val = ehdr->e_phnum;     break;
            case AT_ENTRY: a_val = ehdr->e_entry;     break;
            case AT_BASE:  a_val = 0;                 break;
            default:       break;
        }
        new_sp[dst++] = a_type;
        new_sp[dst++] = a_val;
        if (a_type == AT_NULL) break;
    }

    return new_sp;
}

/* =========================================================================
 * Main loader entry
 * ========================================================================= */

__attribute__((used, noinline))
static struct start_info loader_main(uint64_t *orig_sp) {
    uint64_t argc      = orig_sp[0];
    uint64_t env_start = 1 + argc + 1; /* skip argc, argv[0..argc-1], NULL */
    uint64_t env_end   = env_start;
    while (orig_sp[env_end] != 0) env_end++;
    uint64_t aux_start = env_end + 1;
    Elf64_auxv_t *auxv = (Elf64_auxv_t *)&orig_sp[aux_start];

    const char *execfn = NULL;
    for (Elf64_auxv_t *a = auxv; a->a_type != AT_NULL; a++) {
        if (a->a_type == AT_EXECFN) {
            execfn = (const char *)(uintptr_t)a->a_val;
            break;
        }
    }

    char target_path[PATH_BUF_SIZE];
    resolve_sibling_antigravity(target_path, sizeof(target_path), execfn);

    int fd = (int)sys4(SYS_openat, AT_FDCWD, (long)target_path, O_RDONLY, 0);
    if (fd < 0) die("agy_loader: openat antigravity failed\n");

    Elf64_Ehdr ehdr;
    pread_exact(fd, &ehdr, sizeof(ehdr), 0);
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F' ||
        ehdr.e_machine != EM_AARCH64) {
        die("agy_loader: invalid AArch64 ELF\n");
    }

    struct loaded_seg segs[MAX_PHDRS];
    uint64_t phdr_vaddr = 0;
    int nsegs = load_elf_segments(fd, &ehdr, segs, &phdr_vaddr);

    patch_go_functions(fd, &ehdr);
    sys1(SYS_close, fd);

    apply_segment_protections(segs, nsegs);

    uint64_t *new_sp = build_pivoted_stack(
        orig_sp, env_start, env_end, aux_start, &ehdr, phdr_vaddr,
        "ANTIGRAVITY_DISABLE_EMBEDDED_RIPGREP=1", 37
    );

    install_uname_seccomp();

    struct start_info result = {
        .sp    = (uint64_t)(uintptr_t)new_sp,
        .entry = ehdr.e_entry,
    };
    return result;
}

__attribute__((naked, noreturn))
void _start(void) {
    __asm__ volatile(
        "mov x0, sp\n"           /* arg0 = orig_sp */
        "bl loader_main\n"       /* returns x0 = pivoted new_sp, x1 = e_entry */
        "mov sp, x0\n"           /* pivot to 0x7fff800000..0x8000000000 stack */
        "mov x16, x1\n"          /* save e_entry */
        "mov x0, xzr\n"          /* rtld_fini = NULL */
        "br x16\n"               /* jump to target entry point */
    );
}
