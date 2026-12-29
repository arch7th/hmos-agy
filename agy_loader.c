/*
 * agy_loader.c - no_std static-PIE AArch64 ELF loader for Antigravity on HarmonyOS
 *
 * Overview:
 *   1. Locates the sibling binary relative to this executable: prefers
 *      `antigravity.real`, falling back to `antigravity` (the original name).
 *      The `.real` name keeps Antigravity's own `agy update` (which extracts a
 *      stock unsigned/glibc `antigravity` into this directory) from clobbering
 *      the installed runtime.
 *   2. Maps all PT_LOAD segments anonymously as RW- and populates them via pread64.
 *      ET_DYN images (PIE / dynamic executables) get a kernel-chosen load bias.
 *      If the main binary has PT_INTERP, also loads the sibling signed glibc
 *      interpreter `ld-linux-aarch64.so.1` and emits auxv for it (AT_BASE).
 *   3. Parses Go's `.go.module` / `gopclntab` in memory to patch out:
 *        - google3/devtools/ai/sandbox/exebox.Availability            -> (false, "")
 *        - google3/third_party/jetski/cli/updater/updater.triggerUpdateShared -> (1, nil)
 *      For PIE Go binaries the moduledata pointers live in R_AARCH64_RELATIVE
 *      relocations, so the addends are read from `.rela.dyn` before ld.so runs.
 *   4. Applies final segment permissions (mprotect R-X for executable segments).
 *   5. Updates auxv (AT_PHDR/AT_PHENT/AT_PHNUM/AT_ENTRY/AT_BASE) and injects
 *      ANTIGRAVITY_DISABLE_EMBEDDED_RIPGREP=1 (plus LD_LIBRARY_PATH=<dir>/glibc
 *      for the dynamic case) into envp while preserving 16-byte stack alignment.
 *   6. Installs a seccomp-BPF filter that traps only:
 *        - uname(2) when the utsname buffer lies inside the 8MB pivoted main
 *          stack -> SIGSYS handler fills Linux 6.6.0 (glibc's kernel check);
 *          Go's heap-allocated uname calls stay native.
 *        - file-backed mmap(2) with PROT_EXEC -> HarmonyOS denies mappings
 *          that extend past the ELF's executable PT_LOAD (glibc maps ET_DYN
 *          objects whole-span), so the handler maps without PROT_EXEC and
 *          restores it via mprotect only on the executable PT_LOAD ranges.
 *      HarmonyOS requires ad-hoc code signing (`.codesign`) for libs mapped
 *      PROT_EXEC; see README for the `binary-sign-tool -selfSign` step.
 *      Unexpected traps (e.g. an outer sandbox's seccomp filter) return ENOSYS.
 *   7. Transfers control to the loaded binary's entry point (for dynamic main:
 *      the interpreter's entry, with AT_ENTRY pointing at main's entry).
 *
 * Build:
 *   clang -target aarch64-linux-musl -O2 -fuse-ld=lld -Wall -Wextra \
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
    SYS_munmap       = 215,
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
/* NOTE: the pivot stack address is chosen by the kernel at runtime (see
 * map_pivot_stack) because a hard-coded 0x7fff800000 collided with the
 * randomized stack/mmap layout on ~1% of runs and aborted the loader. */

#define MAX_PHDRS           32
#define PATH_BUF_SIZE       4096
#define SHSTRTAB_BUF_SIZE   4096

/* =========================================================================
 * ELF64 structures & constants
 * ========================================================================= */

#define EI_NIDENT           16
#define EM_AARCH64          183
#define ET_EXEC             2
#define ET_DYN              3
#define PT_INTERP           3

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
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} Elf64_Rela;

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
#define SECCOMP_DATA_IP_LO      8
#define SECCOMP_DATA_IP_HI      12
#define SECCOMP_DATA_ARCH       4
#define SECCOMP_DATA_ARG0_LO    16
#define SECCOMP_DATA_ARG0_HI    20
#define SECCOMP_DATA_ARG2_LO    32
#define SECCOMP_DATA_ARG3_LO    40
#define SECCOMP_DATA_ARG4_HI    52

#define BPF_LD                  0x00
#define BPF_W                   0x00
#define BPF_ABS                 0x20
#define BPF_JMP                 0x05
#define BPF_JEQ                 0x10
#define BPF_JGE                 0x30
#define BPF_JSET                0x40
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

static int pread_full_quiet(int fd, void *buf, size_t count, uint64_t offset) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < count) {
        long r = sys4(SYS_pread64, fd, (long)(dst + done), (long)(count - done), (long)(offset + done));
        if (r == -EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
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

static uint64_t g_pivot_base;

static void sigsys_handler(int sig, void *info, void *uctx_raw) {
    (void)sig;
    (void)info;

    struct aarch64_ucontext *uc = (struct aarch64_ucontext *)uctx_raw;
    uint64_t *r = uc->uc_mcontext.regs;

    if (r[8] == SYS_mmap &&
        (r[2] & PROT_EXEC) && !(r[3] & MAP_ANONYMOUS) &&
        (r[4] >> 32) == 0) {
        uint64_t addr = r[0], len = r[1], prot = r[2], flags = r[3];
        long fd = (long)r[4];
        long off = (long)r[5];

        /* HarmonyOS refuses a file-backed PROT_EXEC mapping that extends
         * past the ELF's executable PT_LOAD, which breaks glibc's usual
         * "map the whole span with the first segment's prot" strategy.
         * Map without PROT_EXEC first, then restore it only for the file
         * ranges covered by executable PT_LOAD segments. */
        long m = sys6(SYS_mmap, (long)addr, (long)len,
                      (long)(prot & ~(uint64_t)PROT_EXEC),
                      (long)flags, fd, off);
        if (m < 0) {
            r[0] = (uint64_t)m;
            return;
        }

        if (fd >= 0 && (prot & PROT_EXEC) && len >= sizeof(Elf64_Ehdr)) {
            Elf64_Ehdr eh;
            if (pread_full_quiet((int)fd, &eh, sizeof(eh), 0) == 0 &&
                eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
                eh.e_ident[2] == 'L'  && eh.e_ident[3] == 'F' &&
                eh.e_machine == EM_AARCH64 &&
                eh.e_phentsize == sizeof(Elf64_Phdr) &&
                eh.e_phnum > 0 && eh.e_phnum <= MAX_PHDRS) {
                for (uint16_t i = 0; i < eh.e_phnum; i++) {
                    Elf64_Phdr ph;
                    if (pread_full_quiet((int)fd, &ph, sizeof(ph),
                                         eh.e_phoff + (uint64_t)i * eh.e_phentsize) != 0)
                        break;
                    if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || ph.p_filesz == 0)
                        continue;
                    uint64_t fstart = ph.p_offset & PAGE_MASK;
                    uint64_t fend = (ph.p_offset + ph.p_filesz + PAGE_SIZE - 1ULL) & PAGE_MASK;
                    uint64_t mstart = fstart > (uint64_t)off ? fstart : (uint64_t)off;
                    uint64_t mend = fend < (uint64_t)off + len ? fend : (uint64_t)off + len;
                    if (mend > mstart) {
                        long pr = sys3(SYS_mprotect,
                                       (long)((uint64_t)m + (mstart - (uint64_t)off)),
                                       (long)(mend - mstart),
                                       (long)prot);
                        if (pr < 0) {
                            sys3(SYS_munmap, m, (long)len, 0);
                            r[0] = (uint64_t)pr;
                            return;
                        }
                    }
                }
            }
        }
        r[0] = (uint64_t)m;
        return;
    }

    if (r[8] == SYS_uname && r[0] >= g_pivot_base &&
        r[0] < g_pivot_base + PIVOT_STACK_SIZE) {
        struct new_utsname *uts = (struct new_utsname *)(uintptr_t)r[0];
        str_copy_zero_padded(uts->sysname,    sizeof(uts->sysname),    "Linux");
        str_copy_zero_padded(uts->nodename,   sizeof(uts->nodename),   "localhost");
        str_copy_zero_padded(uts->release,    sizeof(uts->release),    "6.6.0");
        str_copy_zero_padded(uts->version,    sizeof(uts->version),    "#1 SMP PREEMPT");
        str_copy_zero_padded(uts->machine,    sizeof(uts->machine),    "aarch64");
        str_copy_zero_padded(uts->domainname, sizeof(uts->domainname), "(none)");
        r[0] = 0;
        return;
    }

    /* Some hosts already have a seccomp filter stacked in front of ours
     * (e.g. sandboxed shells).  Report ENOSYS for anything we do not emulate
     * so callers like glibc's rseq probe degrade gracefully instead of
     * being killed or mis-handled. */
    r[0] = (uint64_t)-38; /* -ENOSYS */
}

static void install_seccomp(uint64_t pivot_base, int trap_mmap, uint64_t interp_lo, uint64_t interp_hi) {
    g_pivot_base = pivot_base;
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
     *   Only trap uname(2) when arg0 (struct utsname *buf) lies inside the exact
     *   8MB window [pivot_base, pivot_base + PIVOT_STACK_SIZE).
     *   - glibc _dl_discover_osversion() allocates utsname on the main stack -> trapped -> Linux 6.6.0
     *   - Go runtime os.Hostname() allocates utsname on the Go heap -> allowed (native HarmonyOS uname)
     *   - execve() child processes get their own randomized stacks -> allowed
     *   The upper bound matters: the kernel now picks the pivot address, which
     *   can sit in the same 4GB block as the Go heap, so a one-sided check
     *   would trap legitimate heap-allocated uname buffers (SIGSYS crash).
     */
    const uint32_t base_lo  = (uint32_t)pivot_base;
    const uint32_t upper_lo = (uint32_t)(pivot_base + PIVOT_STACK_SIZE);
    /* Installed for the process and all its children across execve:
     * signal handlers do NOT survive execve.  So the mmap(PROT_EXEC)
     * emulation trap must only be armed when the main binary is a dynamic
     * glibc executable; a static-musl main (the normal setup) only needs
     * the uname range trap, which can never fire in a child (their stacks
     * are randomized outside the pivot range).  Keeping the mmap trap on
     * a static main killed child processes from its tools/shell. */
    /* NOTE(experiment): the mmap trap is scoped to the instruction pointer
     * range of the loaded ld.so.  The seccomp filter is inherited by child
     * processes across execve (signal handlers are not), so a trap for any
     * mmap(PROT_EXEC) in a child would kill it with SIGSYS.  ld.so's own
     * mapping code lives in [interp_lo, interp_hi); children run other
     * executables/loaders and their syscall IPs are outside that range. */
    const uint32_t interp_lo_lo = (uint32_t)interp_lo;
    const uint32_t interp_lo_hi = (uint32_t)(interp_lo >> 32);
    const uint32_t interp_hi_lo = (uint32_t)interp_hi;
    struct sock_filter filter_mmap[] = {
        /*  0 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH),
        /*  1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 21),
        /*  2 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_NR),
        /*  3 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_uname, 0, 6),
        /*  4 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_HI),
        /*  5 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(pivot_base >> 32), 0, 17),
        /*  6 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_LO),
        /*  7 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, base_lo, 0, 15),
        /*  8 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, upper_lo, 14, 0),
        /*  9 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 0, 12),
        /* 11 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_IP_HI),
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, interp_lo_hi, 0, 10),
        /* 13 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_IP_LO),
        /* 14 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, interp_lo_lo, 0, 8),
        /* 15 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, interp_hi_lo, 7, 0),
        /* 16 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG2_LO),
        /* 17 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 5),
        /* 18 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG3_LO),
        /* 19 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_ANONYMOUS, 3, 0),
        /* 20 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG4_HI),
        /* 21 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        /* 22 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 23 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_filter filter_uname[] = {
        /*  0 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH),
        /*  1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 8),
        /*  2 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_NR),
        /*  3 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_uname, 0, 6),
        /*  4 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_HI),
        /*  5 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(pivot_base >> 32), 0, 4),
        /*  6 */ BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, SECCOMP_DATA_ARG0_LO),
        /*  7 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, base_lo, 0, 2),
        /*  8 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, upper_lo, 1, 0),
        /*  9 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 10 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len    = (uint16_t)(trap_mmap ? sizeof(filter_mmap) / sizeof(filter_mmap[0])
                                       : sizeof(filter_uname) / sizeof(filter_uname[0])),
        .filter = trap_mmap ? filter_mmap : filter_uname,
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

/* Look up the R_AARCH64_RELATIVE addend for a link-time virtual address.
 * PIE / dynamically-linked binaries store pointers in .go.module as 0 in the
 * file and rely on the dynamic linker to apply the relocation; the loader
 * patches the Go functions before ld.so runs, so read the addend ourselves. */
static uint64_t find_rela_addend(int fd, const Elf64_Ehdr *ehdr, uint64_t target_vaddr) {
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
        if (sh.sh_type != 4 /* SHT_RELA */ || sh.sh_size == 0 || sh.sh_entsize != sizeof(Elf64_Rela)) {
            continue;
        }
        /* Only .rela.dyn matters here (skip .rela.plt). */
        if (sh.sh_name >= read_len || !str_eq(strtab + sh.sh_name, ".rela.dyn")) {
            continue;
        }
        uint64_t nent = sh.sh_size / sizeof(Elf64_Rela);
        Elf64_Rela buf[128];
        uint64_t idx = 0;
        while (idx < nent) {
            uint64_t batch = nent - idx;
            if (batch > 128) batch = 128;
            pread_exact(fd, buf, (size_t)batch * sizeof(Elf64_Rela), sh.sh_offset + idx * sizeof(Elf64_Rela));
            for (uint64_t k = 0; k < batch; k++) {
                if (buf[k].r_offset == target_vaddr) {
                    return (uint64_t)buf[k].r_addend;
                }
            }
            idx += batch;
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

static void patch_go_functions(int fd, const Elf64_Ehdr *ehdr, uint64_t bias) {
    uint64_t go_mod_va = find_section_vaddr(fd, ehdr, ".go.module");
    if (go_mod_va == 0) {
        log_err("agy_loader: warning: .go.module section not found\n");
        return;
    }
    const uint64_t go_mod_link = go_mod_va;
    const uint64_t *mod = (const uint64_t *)(uintptr_t)(go_mod_link + bias);
    uint64_t pcheader_link = mod[0];
    if (pcheader_link == 0) {
        pcheader_link = find_rela_addend(fd, ehdr, go_mod_link);
    }
    const struct go_pcheader *hdr = (const struct go_pcheader *)(uintptr_t)(pcheader_link + bias);
    if (!hdr ||
        (hdr->magic != GOPCLNTAB_MAGIC_118 && hdr->magic != GOPCLNTAB_MAGIC_120) ||
        hdr->pad1 != 0 || hdr->pad2 != 0 || hdr->minLC != 4 || hdr->ptrSize != 8) {
        log_err("agy_loader: warning: invalid gopclntab header\n");
        return;
    }

    uint64_t text_link = hdr->textStart;
    if (text_link == 0) {
        text_link = mod[GO_MODULEDATA_TEXT_IDX];
        if (text_link == 0) text_link = mod[GO_MODULEDATA_MINPC_IDX];
    }
    if (text_link == 0) {
        text_link = find_rela_addend(fd, ehdr, go_mod_link + GO_MODULEDATA_TEXT_IDX * 8);
        if (text_link == 0) {
            text_link = find_rela_addend(fd, ehdr, go_mod_link + GO_MODULEDATA_MINPC_IDX * 8);
        }
    }
    if (text_link == 0) {
        log_err("agy_loader: warning: failed to resolve Go textStart\n");
        return;
    }
    uint64_t text_start = text_link + bias;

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

static void resolve_sibling(const char *sibling, char *out, size_t out_sz, const char *execfn) {
    const size_t sibling_len = str_len(sibling);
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

struct loaded_image {
    uint64_t bias;
    uint64_t phdr_addr;
    uint64_t entry;
    int has_interp;
    struct loaded_seg segs[MAX_PHDRS];
    int nsegs;
};

static void load_image(int fd, const Elf64_Ehdr *ehdr, struct loaded_image *img) {
    if (ehdr->e_phnum > MAX_PHDRS) {
        die("agy_loader: too many program headers\n");
    }

    Elf64_Phdr phdrs[MAX_PHDRS];
    pread_exact(fd, phdrs, (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr), ehdr->e_phoff);

    uint64_t min_va = ~0ULL;
    uint64_t max_va = 0;
    int has_interp = 0;
    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type == PT_INTERP) has_interp = 1;
        if (ph->p_type != PT_LOAD) continue;
        uint64_t seg_start = ph->p_vaddr & PAGE_MASK;
        uint64_t seg_end   = (ph->p_vaddr + ph->p_memsz + PAGE_SIZE - 1ULL) & PAGE_MASK;
        if (seg_start < min_va) min_va = seg_start;
        if (seg_end > max_va) max_va = seg_end;
    }
    if (max_va == 0) die("agy_loader: no PT_LOAD segments\n");

    uint64_t bias = 0;
    if (ehdr->e_type == ET_DYN) {
        /* PIE / shared object: reserve a window and let the kernel choose its base. */
        long res = sys6(SYS_mmap, 0, (long)(max_va - min_va), PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (res <= 0) die("agy_loader: reserve image window failed\n");
        bias = (uint64_t)res - min_va;
    }

    int nsegs = 0;
    uint64_t phdr_addr = 0;
    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD) continue;

        uint64_t seg_start = ph->p_vaddr & PAGE_MASK;
        uint64_t seg_end   = (ph->p_vaddr + ph->p_memsz + PAGE_SIZE - 1ULL) & PAGE_MASK;
        uint64_t seg_size  = seg_end - seg_start;
        uint64_t map_at    = bias + seg_start;

        /* Map anonymously as RW- first so we can pread and patch before mprotect R-X. */
        long mapped = sys6(SYS_mmap, (long)map_at, (long)seg_size,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if ((uint64_t)mapped != map_at) {
            die("agy_loader: mmap PT_LOAD failed\n");
        }

        if (ph->p_filesz > 0) {
            pread_exact(fd, (void *)(uintptr_t)(bias + ph->p_vaddr), (size_t)ph->p_filesz, ph->p_offset);
        }

        if (ph->p_offset <= ehdr->e_phoff && ehdr->e_phoff < ph->p_offset + ph->p_filesz) {
            phdr_addr = bias + ph->p_vaddr + (ehdr->e_phoff - ph->p_offset);
        }

        img->segs[nsegs].start = map_at;
        img->segs[nsegs].size  = seg_size;
        img->segs[nsegs].flags = ph->p_flags;
        nsegs++;
    }

    img->bias       = bias;
    img->phdr_addr  = phdr_addr;
    img->entry      = bias + ehdr->e_entry;
    img->has_interp = has_interp;
    img->nsegs      = nsegs;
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

#define MAX_EXTRAS 4

static uint64_t *build_pivoted_stack(uint64_t *orig_sp, uint64_t env_start, uint64_t env_end,
                                     uint64_t aux_start, const Elf64_Ehdr *ehdr,
                                     uint64_t phdr_addr, uint64_t entry_addr, uint64_t interp_base,
                                     const char *const *extras, int nextras,
                                     uint64_t *out_pivot_base) {
    long mapped = sys6(SYS_mmap, 0, (long)PIVOT_STACK_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped <= 0) {
        die("agy_loader: mmap pivot stack failed\n");
    }
    const uint64_t pivot_base = (uint64_t)mapped;
    *out_pivot_base = pivot_base;

    size_t keylen[MAX_EXTRAS];
    for (int k = 0; k < nextras; k++) {
        size_t n = 0;
        while (extras[k][n] && extras[k][n] != '=') n++;
        if (extras[k][n] == '=') n++;
        keylen[k] = n;
    }

    uint64_t kept_env = 0;
    for (uint64_t i = env_start; i < env_end; i++) {
        const char *existing = (const char *)(uintptr_t)orig_sp[i];
        int drop = 0;
        for (int k = 0; k < nextras; k++) {
            if (existing && str_starts_with(existing, extras[k], keylen[k])) {
                drop = 1;
                break;
            }
        }
        if (!drop) kept_env++;
    }

    uint64_t aux_words = 0;
    while (orig_sp[aux_start + aux_words] != AT_NULL) {
        aux_words += 2;
    }
    aux_words += 2; /* AT_NULL pair */

    /* [argc, argv..., NULL, envp..., extras..., NULL, auxv...] */
    uint64_t total_words = env_start + kept_env + (uint64_t)nextras + 1 + aux_words;
    uint64_t frame_bytes = ((total_words * sizeof(uint64_t)) + 64ULL + 15ULL) & ~15ULL;
    uint64_t *new_sp = (uint64_t *)(uintptr_t)(pivot_base + PIVOT_STACK_SIZE - frame_bytes);

    uint64_t dst = 0;
    for (uint64_t i = 0; i < env_start; i++) {
        new_sp[dst++] = orig_sp[i];
    }

    for (uint64_t i = env_start; i < env_end; i++) {
        const char *existing = (const char *)(uintptr_t)orig_sp[i];
        int drop = 0;
        for (int k = 0; k < nextras; k++) {
            if (existing && str_starts_with(existing, extras[k], keylen[k])) {
                drop = 1;
                break;
            }
        }
        if (!drop) new_sp[dst++] = orig_sp[i];
    }
    for (int k = 0; k < nextras; k++) {
        new_sp[dst++] = (uint64_t)(uintptr_t)extras[k];
    }
    new_sp[dst++] = 0; /* envp NULL terminator */

    uint64_t src = aux_start;
    for (;;) {
        uint64_t a_type = orig_sp[src++];
        uint64_t a_val  = orig_sp[src++];
        switch (a_type) {
            case AT_PHDR:  if (phdr_addr) a_val = phdr_addr; break;
            case AT_PHENT: a_val = ehdr->e_phentsize; break;
            case AT_PHNUM: a_val = ehdr->e_phnum;     break;
            case AT_ENTRY: a_val = entry_addr;        break;
            case AT_BASE:  a_val = interp_base;       break;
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

static int valid_aarch64_ehdr(const Elf64_Ehdr *ehdr) {
    return ehdr->e_ident[0] == 0x7f && ehdr->e_ident[1] == 'E' &&
           ehdr->e_ident[2] == 'L'  && ehdr->e_ident[3] == 'F' &&
           ehdr->e_machine == EM_AARCH64;
}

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
    resolve_sibling("antigravity.real", target_path, sizeof(target_path), execfn);

    int fd = (int)sys4(SYS_openat, AT_FDCWD, (long)target_path, O_RDONLY, 0);
    if (fd < 0) {
        /* Backwards compatibility with the original layout. */
        resolve_sibling("antigravity", target_path, sizeof(target_path), execfn);
        fd = (int)sys4(SYS_openat, AT_FDCWD, (long)target_path, O_RDONLY, 0);
    }
    if (fd < 0) die("agy_loader: openat antigravity failed\n");

    Elf64_Ehdr ehdr;
    pread_exact(fd, &ehdr, sizeof(ehdr), 0);
    if (!valid_aarch64_ehdr(&ehdr)) die("agy_loader: invalid AArch64 ELF\n");

    struct loaded_image main_img;
    load_image(fd, &ehdr, &main_img);
    patch_go_functions(fd, &ehdr, main_img.bias);
    sys1(SYS_close, fd);

    struct loaded_image interp_img;
    interp_img.entry = 0;
    interp_img.bias  = 0;
    const char *extras[MAX_EXTRAS];
    int nextras = 0;
    extras[nextras++] = "ANTIGRAVITY_DISABLE_EMBEDDED_RIPGREP=1";

    char ld_library_path[PATH_BUF_SIZE + 32];
    if (main_img.has_interp) {
        char ld_path[PATH_BUF_SIZE];
        resolve_sibling("ld-linux-aarch64.so.1", ld_path, sizeof(ld_path), execfn);
        int lfd = (int)sys4(SYS_openat, AT_FDCWD, (long)ld_path, O_RDONLY, 0);
        if (lfd < 0) die("agy_loader: openat ld-linux-aarch64.so.1 failed\n");
        Elf64_Ehdr lehdr;
        pread_exact(lfd, &lehdr, sizeof(lehdr), 0);
        if (!valid_aarch64_ehdr(&lehdr)) die("agy_loader: invalid ld-linux ELF\n");
        load_image(lfd, &lehdr, &interp_img);
        sys1(SYS_close, lfd);

        /* glibc lives next to the loader, in <dir>/glibc */
        char glibc_dir[PATH_BUF_SIZE];
        size_t n = 0;
        while (target_path[n] && n + 1 < sizeof(glibc_dir)) {
            glibc_dir[n] = target_path[n];
            n++;
        }
        long slash = -1;
        for (long i = (long)n - 1; i >= 0; i--) {
            if (glibc_dir[i] == '/') { slash = i; break; }
        }
        size_t pos = 0;
        if (slash >= 0) {
            pos = (size_t)slash + 1;
        } else {
            glibc_dir[0] = '.';
            glibc_dir[1] = '/';
            pos = 2;
        }
        const char *g = "glibc";
        for (size_t i = 0; i <= 5; i++) glibc_dir[pos + i] = g[i];

        const char *pfx = "LD_LIBRARY_PATH=";
        size_t p = 0;
        while (pfx[p]) { ld_library_path[p] = pfx[p]; p++; }
        size_t q = 0;
        while (glibc_dir[q] && p + q + 1 < sizeof(ld_library_path)) {
            ld_library_path[p + q] = glibc_dir[q];
            q++;
        }
        ld_library_path[p + q] = '\0';
        extras[nextras++] = ld_library_path;
    }

    apply_segment_protections(main_img.segs, main_img.nsegs);
    if (main_img.has_interp) {
        apply_segment_protections(interp_img.segs, interp_img.nsegs);
    }

    uint64_t pivot_base = 0;
    uint64_t *new_sp = build_pivoted_stack(
        orig_sp, env_start, env_end, aux_start, &ehdr,
        main_img.phdr_addr, main_img.entry,
        main_img.has_interp ? interp_img.bias : 0,
        extras, nextras, &pivot_base
    );

    uint64_t interp_lo = ~0ULL, interp_hi = 0;
    if (main_img.has_interp) {
        for (int i = 0; i < interp_img.nsegs; i++) {
            uint64_t s0 = interp_img.segs[i].start;
            uint64_t s1 = s0 + interp_img.segs[i].size;
            if (s0 < interp_lo) interp_lo = s0;
            if (s1 > interp_hi) interp_hi = s1;
        }
    }
    install_seccomp(pivot_base, main_img.has_interp, interp_lo, interp_hi);

    struct start_info result = {
        .sp    = (uint64_t)(uintptr_t)new_sp,
        .entry = main_img.has_interp ? interp_img.entry : main_img.entry,
    };
    return result;
}

__attribute__((naked, noreturn))
void _start(void) {
    __asm__ volatile(
        "mov x0, sp\n"           /* arg0 = orig_sp */
        "bl loader_main\n"       /* returns x0 = pivoted new_sp, x1 = e_entry */
        "mov sp, x0\n"           /* pivot to the kernel-chosen 8MB stack */
        "mov x16, x1\n"          /* save e_entry */
        "mov x0, xzr\n"          /* rtld_fini = NULL */
        "br x16\n"               /* jump to target entry point */
    );
}
