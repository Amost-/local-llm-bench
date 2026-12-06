"""Exact-recall knowledge test, second round (written 2026-12-06).

Why: knowledge (50 questions), knowledge_hard (58) and knowledge_xhard (173) in scenarios_extra.py were answered almost
perfectly by every model (Qwen4 173/173, Gyro-S 171/173), so they measure nothing. This set asks for things a model
either stored exactly or did not: numbers, byte values, constants, identifiers, single names from long lists.

Two halves, reported separately:
  tech     hash values and constants, file signatures, x86/ARM opcodes, Linux syscall/errno/signal numbers, Windows error
           codes and API constants, PE/ELF facts, ports, RFC numbers, protocol numbers, HTTP codes, CVE identifiers,
           authors of well-known tools
  general  prize winners by year (Turing, Abel, Fields, Nobel), element discoverers, who proved what, Italian books, operas,
           history, provinces, presidents, cinema and sport, world battles and treaties, astronomy, art, capitals, constants
Ground truth: everything that can be computed is computed here (hashlib, zlib, struct, http.HTTPStatus, datetime);
the rest is typed in by hand from memory, so after a run every miss must be read by a person: if both models give
the same answer and the key says otherwise, suspect the key (see --review).

Scoring: the last 'ANSWER:' line. A number must appear as a whole number; a hex value may be written 0x1F, 1Fh, 1F,
'1F 8B' or '\\x1f\\x8b'; a name must appear as a whole word (case and accents ignored). No partial credit.

usage: py knowledge_recall.py --selfcheck
       py knowledge_recall.py BASE MODEL OUT.json [--only tech|general] [--max-tokens 4096]
       py knowledge_recall.py --review A.json B.json        (per-group table and every question where the two differ)
"""
import datetime, hashlib, http, json, re, struct, sys, time, unicodedata, urllib.request, urllib.error, zlib

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
Q = []                                                   # (half, group, question, accepted answers)

def add(half, group, q, *acc):
    flat = []
    for a in acc: flat += list(a) if isinstance(a, (list, tuple)) else [a]
    Q.append((half, group, q, [str(x) for x in flat]))
def hx(v): return ["#x%x" % v, str(v)]                    # a number: decimal, or hex if marked as hex (0x.. / ..h)
def hc(v, w=8): return ["0x%0*x" % (w, v), str(v)]        # a constant asked for in hex: bare hex digits accepted, decimal too
def sig(*texts): return [x for t in texts for x in (t, "0x" + t.encode("latin-1").hex())]   # a signature as text or as bytes
def fam(half, group, template, table, wrap=None):
    for k, v in table.items(): add(half, group, template.format(k), wrap(v) if wrap else v)

T = "tech"; G = "general"
# ============================================================ tech: hashes (computed)
for name, fn, data, label in [
    ("MD5", "md5", b"", "the empty string (zero bytes)"), ("SHA-1", "sha1", b"", "the empty string (zero bytes)"), ("SHA-256", "sha256", b"", "the empty string (zero bytes)"),
    ("MD5", "md5", b"abc", "the ASCII string 'abc'"), ("SHA-1", "sha1", b"abc", "the ASCII string 'abc'"), ("SHA-256", "sha256", b"abc", "the ASCII string 'abc'"),
    ("MD5", "md5", b"hello", "the ASCII string 'hello' (lower case, no newline)"), ("MD5", "md5", b"password", "the ASCII string 'password' (lower case, no newline)"),
    ("MD5", "md5", b"admin", "the ASCII string 'admin' (lower case, no newline)"), ("MD5", "md5", b"123456", "the ASCII string '123456'"),
    ("MD5", "md5", b"The quick brown fox jumps over the lazy dog", "the sentence 'The quick brown fox jumps over the lazy dog' (no final period, no newline)"),
    ("SHA-1", "sha1", b"The quick brown fox jumps over the lazy dog", "the sentence 'The quick brown fox jumps over the lazy dog' (no final period, no newline)")]:
    add(T, "hash", f"What is the {name} hash of {label}? Give all the hex digits.", "0x" + getattr(hashlib, fn)(data).hexdigest())
add(T, "hash", "What is the CRC-32 checksum (the zlib / IEEE 802.3 CRC-32) of the ASCII string '123456789'? Answer in hexadecimal.", hc(zlib.crc32(b"123456789")))
add(T, "hash", "What is the NTLM hash of an empty password? Give the 32 hex digits.", "0x31d6cfe0d16ae931b73c59d7e0c089c0")
add(T, "hash", "What is the LM hash that Windows shows for an empty (or not stored) LM password? Give the 32 hex digits.", "0xaad3b435b51404eeaad3b435b51404ee")

# ============================================================ tech: constants of algorithms
for q, a in [
    ("In MD5, what is the initial value of the first state word A, as a 32-bit hexadecimal number?", hc(0x67452301)),
    ("In SHA-1, what is the initial value of the fifth state word H4, in hexadecimal?", hc(0xC3D2E1F0)),
    ("In SHA-256, what is the first initial hash value H0, in hexadecimal?", hc(0x6A09E667)),
    ("In SHA-256, what is the first round constant K[0], in hexadecimal?", hc(0x428A2F98)),
    ("In SHA-1, which constant K is used in rounds 0 to 19? Answer in hexadecimal.", hc(0x5A827999)),
    ("What is the CRC-32 (IEEE 802.3) generator polynomial in its reversed (reflected) 32-bit form, in hexadecimal?", hc(0xEDB88320)),
    ("What is the CRC-32C (Castagnoli) generator polynomial in its normal (non-reflected) 32-bit form, in hexadecimal?", hc(0x1EDC6F41)),
    ("What is the 32-bit FNV offset basis, in hexadecimal?", hc(0x811C9DC5)),
    ("What is the 32-bit FNV prime, in hexadecimal?", hc(0x01000193)),
    ("What is the 64-bit FNV offset basis, in hexadecimal?", hc(0xCBF29CE484222325, 16)),
    ("What is the constant 'delta' of the TEA and XTEA block ciphers, in hexadecimal?", hc(0x9E3779B9)),
    ("Which 32-bit magic constant appears in the fast inverse square root routine of Quake III Arena? Answer in hexadecimal.", hc(0x5F3759DF)),
    ("What multiplier does the rand() example in the ANSI C standard (also glibc's simplest generator) use?", ["1103515245", "0x41c64e6d"]),
    ("What multiplier does the linear congruential generator behind Microsoft Visual C++'s rand() use?", ["214013", "0x343fd"]),
    ("What increment (the added constant) does Microsoft Visual C++'s rand() use?", ["2531011", "0x269ec3"]),
    ("What multiplier does the 32-bit linear congruential generator given in 'Numerical Recipes' use?", ["1664525", "0x19660d"]),
    ("What multiplier does the original Park-Miller 'minimal standard' random number generator (1988) use?", ["16807"]),
    ("Which multiplier does the MT19937 Mersenne Twister use to fill its state from a seed (the constant in init_genrand)?", ["1812433253", "0x6c078965"]),
    ("What multiplier does java.util.Random's linear congruential generator use? Answer in hexadecimal.", ["0x5deece66d", "25214903917"]),
    ("What is the first multiplication constant (c1) of 32-bit MurmurHash3, in hexadecimal?", hc(0xCC9E2D51)),
    ("What is the value of the constant PRIME32_1 in xxHash32?", hc(0x9E3779B1)),
    ("What is the first entry of the AES S-box (the substitution for input byte 0x00)? Answer in hexadecimal.", ["0x63"]),
    ("What is the first 32-bit word of the Blowfish P-array (taken from the hexadecimal digits of pi)?", hc(0x243F6A88)),
    ("What is the modulus used by the Adler-32 checksum?", ["65521"]),
    ("From which initial value does Daniel J. Bernstein's djb2 string hash start?", ["5381"]),
    ("What is the generator polynomial of CRC-16-CCITT in normal 16-bit form, in hexadecimal?", ["0x1021"]),
    ("Which 16-character ASCII constant do ChaCha20 and Salsa20 use with a 256-bit key?", ["expand 32-byte k"]),
    ("What is the first 64-bit initial hash value H0 of SHA-512, in hexadecimal?", hc(0x6A09E667F3BCC908, 16)),
    ("What is the 64-bit golden-ratio constant used by SplitMix64 and by Fibonacci hashing, in hexadecimal?", hc(0x9E3779B97F4A7C15, 16))]:
    add(T, "const", q, a)

# ============================================================ tech: file signatures and binary formats
for q, a in [
    ("What are the 8 bytes of the PNG file signature? Give them in hexadecimal.", "0x89504e470d0a1a0a"),
    ("What are the 4 bytes of a ZIP local file header signature, in hexadecimal?", "0x504b0304"),
    ("What are the 4 bytes of the ZIP end-of-central-directory signature, in hexadecimal?", "0x504b0506"),
    ("With which two bytes does a gzip file start? Give them in hexadecimal.", "0x1f8b"),
    ("With which two bytes does a zlib stream compressed with the default settings usually start? Give them in hexadecimal.", "0x789c"),
    ("What are the 6 bytes of the 7z archive signature, in hexadecimal?", "0x377abcaf271c"),
    ("What is the 4-byte magic number of a Java class file, in hexadecimal?", "0xcafebabe"),
    ("What is the magic number of a 64-bit Mach-O file (the constant MH_MAGIC_64), in hexadecimal?", ["0xfeedfacf", "0xcffaedfe"]),
    ("What are the 8 bytes of the OLE2 Compound File signature (old .doc, .xls, .msi), in hexadecimal?", "0xd0cf11e0a1b11ae1"),
    ("What are the 6 bytes of the xz file signature, in hexadecimal?", "0xfd377a585a00"),
    ("What is the magic number of a Zstandard frame, in hexadecimal?", ["0xfd2fb528", "0x28b52ffd"]),
    ("With which 4 bytes does a WebAssembly binary module start? Give them in hexadecimal.", "0x0061736d"),
    ("What is the magic number of a classic pcap capture file (microsecond timestamps), in hexadecimal?", ["0xa1b2c3d4", "0xd4c3b2a1"]),
    ("What is the magic number in the superblock of an ext2/ext3/ext4 file system, in hexadecimal?", ["0xef53", "0x53ef"]),
    ("With which 4 bytes does a Matroska or WebM file (the EBML header) start? Give them in hexadecimal.", "0x1a45dfa3"),
    ("With which 4 bytes does a compiled Lua bytecode file start? Give them in hexadecimal.", "0x1b4c7561"),
    ("What is the magic number of an LZ4 frame, in hexadecimal?", ["0x184d2204", "0x04224d18"]),
    ("With which 4 bytes does a little-endian TIFF file start? Give them in hexadecimal.", "0x49492a00"),
    ("With which 4 bytes does a Windows shortcut (.lnk) file start? Give them in hexadecimal.", "0x4c000000"),
    ("What is the magic number of a legacy U-Boot uImage header, in hexadecimal?", "0x27051956"),
    ("Which two bytes end a valid MBR boot sector (offsets 510 and 511)? Give them in hexadecimal.", ["0x55aa", "0xaa55"]),
    ("With which ASCII string does every SQLite 3 database file start?", sig("SQLite format 3")),
    ("With which 4 ASCII characters does a Windows minidump (.dmp) file start?", sig("MDMP")),
    ("With which 4 ASCII characters does a Windows registry hive file start?", sig("regf")),
    ("With which ASCII string does a Windows .evtx event log file start?", sig("ElfFile")),
    ("Which 4 ASCII characters are the signature of an uncompressed Windows Prefetch (.pf) file, found at offset 4?", sig("SCCA")),
    ("Which 8 ASCII characters are the signature of a GPT header?", sig("EFI PART")),
    ("Which 5 ASCII characters identify an ISO 9660 volume descriptor?", sig("CD001")),
    ("With which 4 ASCII characters does a Microsoft Cabinet (.cab) file start?", sig("MSCF")),
    ("With which 4 ASCII characters does a little-endian SquashFS image start?", sig("hsqs")),
    ("Which 4-character ASCII magic does the UPX packer leave in a packed file?", sig("UPX!", "UPX")),
    ("With which 8 ASCII characters does an Android boot image (boot.img) start?", sig("ANDROID!", "ANDROID")),
    ("With which 3 ASCII characters does a bzip2 file start?", sig("BZh")),
    ("With which 4 ASCII characters does a RAR archive start?", sig("Rar!", "Rar")),
    ("Which 4 ASCII characters start an NTFS MFT file record?", sig("FILE", "FILE0")),
    ("Which 4 ASCII characters mark the end of the 'Rich' header that Microsoft's linker puts in a PE file?", sig("Rich")),
    ("What is the value of the Machine field in a PE file header for x64 (AMD64)? Answer in hexadecimal.", "0x8664"),
    ("What is the value of the Machine field in a PE file header for ARM64? Answer in hexadecimal.", "0xaa64"),
    ("What is the value of the Machine field in a PE file header for 32-bit x86 (i386)? Answer in hexadecimal.", "0x14c"),
    ("What is the Magic value of the PE optional header for PE32+ (64-bit) images? Answer in hexadecimal.", "0x20b"),
    ("At which offset inside the DOS header of a PE file is the field e_lfanew (the offset of the PE header)?", hx(0x3C)),
    ("What is the size in bytes of a PE section header (IMAGE_SECTION_HEADER)?", hx(40)),
    ("What is the size in bytes of the PE COFF file header (IMAGE_FILE_HEADER)?", hx(20)),
    ("What is the size in bytes of IMAGE_OPTIONAL_HEADER64?", hx(240)),
    ("What is the size in bytes of the ELF64 file header (Elf64_Ehdr)?", hx(64)),
    ("What is the size in bytes of an ELF64 program header (Elf64_Phdr)?", hx(56)),
    ("What is the size in bytes of the ELF32 file header (Elf32_Ehdr)?", hx(52)),
    ("What is the p_type value of PT_GNU_STACK in an ELF program header? Answer in hexadecimal.", "0x6474e551"),
    ("What is the p_type value of PT_GNU_RELRO in an ELF program header? Answer in hexadecimal.", "0x6474e552"),
    ("What is the number of the relocation type R_X86_64_RELATIVE?", hx(8)),
    ("What is the number of the relocation type R_X86_64_JUMP_SLOT?", hx(7)),
    ("What is the d_tag value of DT_RUNPATH in an ELF dynamic section?", hx(29)),
    ("What is the a_type value of AT_RANDOM in the ELF auxiliary vector?", hx(25)),
    ("What is the value of the PE section flag IMAGE_SCN_MEM_EXECUTE? Answer in hexadecimal.", "0x20000000"),
    ("What is the value of the PE DllCharacteristics flag IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (ASLR)? Answer in hexadecimal.", "0x40"),
    ("What is the value of the PE DllCharacteristics flag IMAGE_DLLCHARACTERISTICS_NX_COMPAT (DEP)? Answer in hexadecimal.", "0x100"),
    ("What is the value of the PE DllCharacteristics flag IMAGE_DLLCHARACTERISTICS_GUARD_CF? Answer in hexadecimal.", "0x4000"),
    ("What is the value of the PE file-header Characteristics flag IMAGE_FILE_DLL? Answer in hexadecimal.", "0x2000")]:
    add(T, "format", q, a)
fam(T, "format", "What is the e_machine value in an ELF header for {}? Give the number.", {"x86-64": 62, "AArch64 (64-bit ARM)": 183, "RISC-V": 243, "32-bit ARM": 40, "MIPS": 8, "32-bit PowerPC": 20}, hx)
fam(T, "format", "What is the index of the {} in the data directory array of a PE optional header?", {"import table": 1, "base relocation table": 5, "TLS directory": 9, "import address table (IAT)": 12, "CLR (COM descriptor) header": 14, "exception table": 3, "debug directory": 6, "load configuration directory": 10}, hx)
fam(T, "format", "What is the numeric value of the Windows resource type {}?", {"RT_MANIFEST": 24, "RT_VERSION": 16, "RT_RCDATA": 10, "RT_GROUP_ICON": 14, "RT_STRING": 6}, hx)

# ============================================================ tech: opcodes
fam(T, "opcode", "On x86, what is the opcode (the byte or bytes, in hexadecimal) of {}?", {
    "NOP": "0x90", "RET (near return without operand)": "0xc3", "INT3 (the one-byte breakpoint)": "0xcc", "CALL rel32": "0xe8", "JMP rel32 (near jump)": "0xe9",
    "JMP rel8 (short jump)": "0xeb", "JE / JZ rel8 (short)": "0x74", "JNE / JNZ rel8 (short)": "0x75", "JL rel8 (short)": "0x7c", "JG rel8 (short)": "0x7f", "JB / JC rel8 (short)": "0x72", "JA rel8 (short)": "0x77",
    "PUSH EBP": "0x55", "POP EBP": "0x5d", "LEAVE": "0xc9", "HLT": "0xf4", "SYSCALL": "0x0f05", "SYSENTER": "0x0f34", "CPUID": "0x0fa2", "RDTSC": "0x0f31", "UD2": "0x0f0b", "PUSHAD": "0x60", "POPAD": "0x61",
    "PUSHFD": "0x9c", "CLD": "0xfc", "STD": "0xfd", "CLI": "0xfa", "STI": "0xfb", "the LOCK prefix": "0xf0", "the operand-size override prefix": "0x66", "the address-size override prefix": "0x67", "the REPNE / REPNZ prefix": "0xf2",
    "the FS segment override prefix": "0x64", "the GS segment override prefix": "0x65", "INT 0x80 (both bytes)": "0xcd80", "PAUSE": "0xf390", "ENDBR64": "0xf30f1efa", "RETF (far return without operand)": "0xcb", "IRET": "0xcf",
    "LOOP rel8": "0xe2", "JECXZ rel8": "0xe3", "CDQ": "0x99", "MOVSB": "0xa4", "STOSB": "0xaa", "LODSB": "0xac", "SCASB": "0xae", "CMPSB": "0xa6", "RDMSR": "0x0f32", "WRMSR": "0x0f30", "SWAPGS": "0x0f01f8",
    "the near (rel32) form of JE / JZ (the two opcode bytes)": "0x0f84", "the near (rel32) form of JNE / JNZ (the two opcode bytes)": "0x0f85", "PUSH imm32": "0x68", "PUSH imm8": "0x6a", "XLAT / XLATB": "0xd7", "INTO": "0xce", "CMC": "0xf5",
    "ICEBP / INT1": "0xf1", "ENTER": "0xc8", "RET imm16 (near return that pops bytes)": "0xc2", "CWDE": "0x98", "JMP ESP (both bytes)": "0xffe4", "CALL EAX (both bytes)": "0xffd0", "the 2-byte NOP '66 NOP' (both bytes)": "0x6690",
    "the 3-byte NOP 'nop dword ptr [rax]'": "0x0f1f00", "SUB ESP, imm8 (the two bytes before the immediate)": "0x83ec", "MOV RAX, imm64 (the two bytes before the immediate)": "0x48b8", "MOV EAX, imm32 (the byte before the immediate)": "0xb8"})
add(T, "opcode", "On x86, which two bytes encode XOR EAX, EAX? Give them in hexadecimal (either valid encoding).", ["0x31c0", "0x33c0"])
add(T, "opcode", "On x86, which two bytes encode MOV EBP, ESP? Give them in hexadecimal (either valid encoding).", ["0x89e5", "0x8bec"])
for q, a in [("AArch64 NOP", ["0xd503201f", "0x1f2003d5"]), ("AArch64 RET (return through x30)", ["0xd65f03c0", "0xc0035fd6"]), ("AArch64 SVC #0", ["0xd4000001", "0x010000d4"]), ("ARM (A32) BX LR", ["0xe12fff1e", "0x1eff2fe1"]),
             ("RISC-V ECALL", ["0x00000073", "0x73000000"]), ("RISC-V NOP (addi x0, x0, 0)", ["0x00000013", "0x13000000"]), ("RISC-V RET (jalr x0, x1, 0)", ["0x00008067", "0x67800000"]),
             ("MIPS SYSCALL", ["0x0000000c", "0x0c000000"]), ("MIPS 'jr $ra'", ["0x03e00008", "0x0800e003"]), ("PowerPC NOP", ["0x60000000"]), ("PowerPC BLR", ["0x4e800020", "0x2000804e"])]:
    add(T, "opcode", f"What is the 32-bit machine code word of the instruction {q}? Answer in hexadecimal.", a)
add(T, "opcode", "What is the 16-bit Thumb machine code of BX LR? Answer in hexadecimal.", ["0x4770", "0x7047"])

# ============================================================ tech: Linux numbers
fam(T, "linux", "What is the Linux system call number of {} on x86-64?", {"write": 1, "open": 2, "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12, "ioctl": 16, "pipe": 22, "dup2": 33, "nanosleep": 35, "getpid": 39,
    "socket": 41, "connect": 42, "bind": 49, "clone": 56, "fork": 57, "execve": 59, "exit": 60, "wait4": 61, "kill": 62, "ptrace": 101, "arch_prctl": 158, "gettid": 186, "futex": 202, "exit_group": 231, "openat": 257,
    "process_vm_readv": 310, "seccomp": 317, "getrandom": 318, "memfd_create": 319, "bpf": 321, "execveat": 322, "io_uring_setup": 425, "clone3": 435}, hx)
fam(T, "linux", "What is the Linux system call number of {} on 32-bit x86 (i386, int 0x80)?", {"exit": 1, "fork": 2, "read": 3, "write": 4, "open": 5, "execve": 11, "socketcall": 102, "mprotect": 125, "mmap2": 192}, hx)
fam(T, "linux", "What is the Linux system call number of {} on AArch64 (arm64)?", {"read": 63, "write": 64, "openat": 56, "close": 57, "exit": 93, "execve": 221, "mmap": 222, "clone": 220, "ptrace": 117, "socket": 198, "kill": 129, "getpid": 172, "mprotect": 226}, hx)
fam(T, "linux", "On Linux (x86 and ARM), what is the numeric value of the errno constant {}?", {"ENOENT": 2, "EINTR": 4, "ENXIO": 6, "E2BIG": 7, "ENOEXEC": 8, "EBADF": 9, "ECHILD": 10, "EAGAIN": 11, "ENOMEM": 12, "EACCES": 13,
    "EFAULT": 14, "EBUSY": 16, "EEXIST": 17, "EXDEV": 18, "ENODEV": 19, "ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22, "EMFILE": 24, "ETXTBSY": 26, "ENOSPC": 28, "ESPIPE": 29, "EROFS": 30, "EMLINK": 31, "EPIPE": 32, "ERANGE": 34,
    "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOSYS": 38, "ENOTEMPTY": 39, "ELOOP": 40, "EPROTO": 71, "EOVERFLOW": 75, "EOPNOTSUPP": 95, "EADDRINUSE": 98, "EADDRNOTAVAIL": 99, "ENETUNREACH": 101, "ECONNRESET": 104, "ENOTCONN": 107,
    "ETIMEDOUT": 110, "ECONNREFUSED": 111, "EHOSTUNREACH": 113, "EINPROGRESS": 115}, hx)
fam(T, "linux", "On Linux (x86 and ARM), what is the number of the signal {}?", {"SIGHUP": 1, "SIGQUIT": 3, "SIGILL": 4, "SIGTRAP": 5, "SIGABRT": 6, "SIGBUS": 7, "SIGFPE": 8, "SIGUSR1": 10, "SIGSEGV": 11, "SIGUSR2": 12,
    "SIGPIPE": 13, "SIGALRM": 14, "SIGSTKFLT": 16, "SIGCHLD": 17, "SIGCONT": 18, "SIGSTOP": 19, "SIGTSTP": 20, "SIGTTIN": 21, "SIGURG": 23, "SIGXCPU": 24, "SIGVTALRM": 26, "SIGPROF": 27, "SIGWINCH": 28, "SIGIO": 29, "SIGPWR": 30, "SIGSYS": 31}, hx)
fam(T, "linux", "On Linux, what is the numeric value of {}?", {"the mmap flag MAP_ANONYMOUS (x86)": 0x20, "the mmap flag MAP_FIXED": 0x10, "the address family AF_INET6": 10, "the address family AF_PACKET": 17, "the address family AF_NETLINK": 16,
    "the ptrace request PTRACE_ATTACH": 16, "the ptrace request PTRACE_GETREGS (x86)": 12, "the ptrace request PTRACE_SEIZE": 0x4206, "the prctl option PR_SET_NO_NEW_PRIVS": 38, "the prctl option PR_SET_SECCOMP": 22, "the prctl option PR_SET_NAME": 15,
    "the capability CAP_SYS_ADMIN": 21, "the capability CAP_NET_RAW": 13, "the capability CAP_SYS_PTRACE": 19, "the capability CAP_NET_BIND_SERVICE": 10, "the capability CAP_SYS_MODULE": 16, "the capability CAP_NET_ADMIN": 12,
    "the open() flag O_CLOEXEC (x86)": 0x80000, "the ELF program header type PT_INTERP": 3, "the ELF dynamic tag DT_SONAME": 14, "the socket option level SOL_SOCKET (x86)": 1}, hx)
add(T, "linux", "On x86-64 Linux, at which virtual address is a traditional non-PIE executable linked by default? Answer in hexadecimal.", "0x400000")
add(T, "linux", "On 32-bit x86 Linux, at which virtual address was a traditional non-PIE executable linked by default? Answer in hexadecimal.", "0x08048000")
add(T, "linux", "How many bytes is the red zone below the stack pointer in the System V AMD64 ABI?", "128")

# ============================================================ tech: Windows numbers
fam(T, "windows", "What is the numeric value of the Win32 error code {}?", {"ERROR_INVALID_FUNCTION": 1, "ERROR_PATH_NOT_FOUND": 3, "ERROR_ACCESS_DENIED": 5, "ERROR_INVALID_HANDLE": 6, "ERROR_NOT_ENOUGH_MEMORY": 8, "ERROR_INVALID_DATA": 13,
    "ERROR_OUTOFMEMORY": 14, "ERROR_NOT_SAME_DEVICE": 17, "ERROR_NO_MORE_FILES": 18, "ERROR_WRITE_PROTECT": 19, "ERROR_NOT_READY": 21, "ERROR_CRC": 23, "ERROR_GEN_FAILURE": 31, "ERROR_SHARING_VIOLATION": 32, "ERROR_LOCK_VIOLATION": 33,
    "ERROR_HANDLE_EOF": 38, "ERROR_NOT_SUPPORTED": 50, "ERROR_BAD_NETPATH": 53, "ERROR_NETNAME_DELETED": 64, "ERROR_FILE_EXISTS": 80, "ERROR_INVALID_PARAMETER": 87, "ERROR_BROKEN_PIPE": 109, "ERROR_DISK_FULL": 112,
    "ERROR_CALL_NOT_IMPLEMENTED": 120, "ERROR_SEM_TIMEOUT": 121, "ERROR_INSUFFICIENT_BUFFER": 122, "ERROR_INVALID_NAME": 123, "ERROR_MOD_NOT_FOUND": 126, "ERROR_PROC_NOT_FOUND": 127, "ERROR_DIR_NOT_EMPTY": 145,
    "ERROR_BAD_PATHNAME": 161, "ERROR_ALREADY_EXISTS": 183, "ERROR_BAD_EXE_FORMAT": 193, "ERROR_ENVVAR_NOT_FOUND": 203, "ERROR_FILENAME_EXCED_RANGE": 206, "ERROR_MORE_DATA": 234, "ERROR_NO_MORE_ITEMS": 259, "ERROR_PARTIAL_COPY": 299,
    "ERROR_ELEVATION_REQUIRED": 740, "ERROR_OPERATION_ABORTED": 995, "ERROR_IO_PENDING": 997, "ERROR_NOACCESS": 998, "ERROR_SERVICE_ALREADY_RUNNING": 1056, "ERROR_SERVICE_DOES_NOT_EXIST": 1060, "ERROR_NOT_FOUND": 1168,
    "ERROR_CANCELLED": 1223, "ERROR_PRIVILEGE_NOT_HELD": 1314, "ERROR_LOGON_FAILURE": 1326, "ERROR_TIMEOUT": 1460}, hx)
fam(T, "windows", "What is the NTSTATUS value of {}? Answer in hexadecimal.", {"STATUS_ACCESS_VIOLATION": "0xc0000005", "STATUS_IN_PAGE_ERROR": "0xc0000006", "STATUS_INVALID_HANDLE": "0xc0000008", "STATUS_INVALID_PARAMETER": "0xc000000d",
    "STATUS_NO_MEMORY": "0xc0000017", "STATUS_ILLEGAL_INSTRUCTION": "0xc000001d", "STATUS_ACCESS_DENIED": "0xc0000022", "STATUS_BUFFER_TOO_SMALL": "0xc0000023", "STATUS_NONCONTINUABLE_EXCEPTION": "0xc0000025",
    "STATUS_OBJECT_NAME_NOT_FOUND": "0xc0000034", "STATUS_OBJECT_NAME_COLLISION": "0xc0000035", "STATUS_SHARING_VIOLATION": "0xc0000043", "STATUS_INVALID_IMAGE_FORMAT": "0xc000007b", "STATUS_ARRAY_BOUNDS_EXCEEDED": "0xc000008c",
    "STATUS_FLOAT_DIVIDE_BY_ZERO": "0xc000008e", "STATUS_INTEGER_DIVIDE_BY_ZERO": "0xc0000094", "STATUS_INTEGER_OVERFLOW": "0xc0000095", "STATUS_PRIVILEGED_INSTRUCTION": "0xc0000096", "STATUS_STACK_OVERFLOW": "0xc00000fd",
    "STATUS_DLL_NOT_FOUND": "0xc0000135", "STATUS_ORDINAL_NOT_FOUND": "0xc0000138", "STATUS_ENTRYPOINT_NOT_FOUND": "0xc0000139", "STATUS_CONTROL_C_EXIT": "0xc000013a", "STATUS_DLL_INIT_FAILED": "0xc0000142",
    "STATUS_HEAP_CORRUPTION": "0xc0000374", "STATUS_STACK_BUFFER_OVERRUN": "0xc0000409", "STATUS_INFO_LENGTH_MISMATCH": "0xc0000004", "STATUS_NOT_IMPLEMENTED": "0xc0000002", "STATUS_UNSUCCESSFUL": "0xc0000001",
    "STATUS_BREAKPOINT": "0x80000003", "STATUS_SINGLE_STEP": "0x80000004", "STATUS_GUARD_PAGE_VIOLATION": "0x80000001", "STATUS_DATATYPE_MISALIGNMENT": "0x80000002", "STATUS_BUFFER_OVERFLOW": "0x80000005",
    "STATUS_PENDING": "0x103", "STATUS_TIMEOUT": "0x102"})
fam(T, "windows", "What is the HRESULT value of {}? Answer in hexadecimal.", {"E_FAIL": "0x80004005", "E_ACCESSDENIED": "0x80070005", "E_OUTOFMEMORY": "0x8007000e", "E_INVALIDARG": "0x80070057", "E_NOTIMPL": "0x80004001",
    "E_NOINTERFACE": "0x80004002", "E_POINTER": "0x80004003", "E_ABORT": "0x80004004", "E_UNEXPECTED": "0x8000ffff", "E_HANDLE": "0x80070006"})
fam(T, "windows", "What is the numeric value of the Windows API constant {}?", {"PAGE_EXECUTE_READWRITE": 0x40, "PAGE_EXECUTE_READ": 0x20, "PAGE_GUARD": 0x100, "PAGE_NOACCESS": 1, "MEM_COMMIT": 0x1000, "MEM_RESERVE": 0x2000,
    "MEM_RELEASE": 0x8000, "MEM_IMAGE": 0x1000000, "CREATE_SUSPENDED": 4, "CREATE_NO_WINDOW": 0x08000000, "PROCESS_VM_WRITE": 0x20, "PROCESS_VM_OPERATION": 8, "PROCESS_CREATE_THREAD": 2, "PROCESS_QUERY_INFORMATION": 0x400,
    "TH32CS_SNAPPROCESS": 2, "HKEY_LOCAL_MACHINE": 0x80000002, "HKEY_CURRENT_USER": 0x80000001, "REG_DWORD": 4, "REG_MULTI_SZ": 7, "REG_QWORD": 11, "REG_EXPAND_SZ": 2, "WM_CLOSE": 0x10, "WM_QUIT": 0x12, "WM_PAINT": 0xF,
    "WM_COMMAND": 0x111, "WM_KEYDOWN": 0x100, "WM_LBUTTONDOWN": 0x201, "WM_USER": 0x400, "WM_COPYDATA": 0x4A, "WM_TIMER": 0x113, "WM_INITDIALOG": 0x110, "WM_HOTKEY": 0x312, "WM_NOTIFY": 0x4E, "VK_RETURN": 0x0D,
    "VK_ESCAPE": 0x1B, "VK_F1": 0x70, "VK_LWIN": 0x5B, "VK_DELETE": 0x2E, "SW_SHOWMAXIMIZED": 3, "SW_RESTORE": 9, "SW_SHOW": 5, "IDYES": 6, "IDNO": 7, "MB_YESNO": 4, "MB_ICONERROR": 0x10, "MB_ICONWARNING": 0x30,
    "MB_ICONINFORMATION": 0x40, "MB_ICONQUESTION": 0x20, "WAIT_TIMEOUT": 258, "WAIT_ABANDONED": 0x80, "MAX_PATH": 260, "FILE_ATTRIBUTE_HIDDEN": 2, "FILE_ATTRIBUTE_DIRECTORY": 0x10, "FILE_ATTRIBUTE_REPARSE_POINT": 0x400,
    "FILE_ATTRIBUTE_ARCHIVE": 0x20, "OPEN_EXISTING": 3, "CREATE_ALWAYS": 2, "GENERIC_READ": 0x80000000, "GENERIC_WRITE": 0x40000000, "GENERIC_ALL": 0x10000000, "TOKEN_ADJUST_PRIVILEGES": 0x20, "TOKEN_QUERY": 8,
    "SE_PRIVILEGE_ENABLED": 2, "KEY_ALL_ACCESS": 0xF003F, "KEY_READ": 0x20019, "SERVICE_ALL_ACCESS": 0xF01FF, "CP_UTF8": 65001, "DLL_PROCESS_ATTACH": 1, "DLL_THREAD_ATTACH": 2, "IMAGE_SUBSYSTEM_WINDOWS_CUI": 3,
    "IMAGE_SUBSYSTEM_WINDOWS_GUI": 2, "IMAGE_REL_BASED_DIR64": 10, "IMAGE_REL_BASED_HIGHLOW": 3}, hx)
add(T, "windows", "What is the numeric value of the Windows API constant STD_OUTPUT_HANDLE?", ["-11", "0xfffffff5"])
fam(T, "windows", "What is the Windows locale identifier (LCID), in decimal, of {}?", {"English (United States)": 1033, "Italian (Italy)": 1040, "German (Germany)": 1031, "French (France)": 1036, "Japanese": 1041, "Russian": 1049, "Chinese (Simplified, China)": 2052}, hx)
fam(T, "windows", "What is the number of the Windows code page for {}?", {"Western European (ANSI Latin 1)": 1252, "Cyrillic (ANSI)": 1251, "Japanese Shift-JIS": 932, "Simplified Chinese GBK": 936, "Traditional Chinese Big5": 950,
    "Korean": 949, "the original IBM PC / OEM United States": 437, "MS-DOS Latin 1 (Western Europe OEM)": 850, "Central European (ANSI)": 1250, "Greek (ANSI)": 1253, "Turkish (ANSI)": 1254, "Hebrew (ANSI)": 1255, "Arabic (ANSI)": 1256,
    "Thai": 874, "KOI8-R": 20866, "UTF-16 little endian": 1200, "UTF-7": 65000, "ISO 8859-1 Latin 1": 28591})
for q, a in [
    ("On 64-bit Windows, a user-mode thread finds the address of its PEB at GS:[?]. What is the offset? Answer in hexadecimal.", "0x60"),
    ("On 32-bit Windows, a user-mode thread finds the address of its PEB at FS:[?]. What is the offset? Answer in hexadecimal.", "0x30"),
    ("At which offset in the PEB is the BeingDebugged byte?", hx(2)),
    ("At which offset in the 64-bit PEB is the NtGlobalFlag field? Answer in hexadecimal.", "0xbc"),
    ("At which offset in the 32-bit PEB is the NtGlobalFlag field? Answer in hexadecimal.", "0x68"),
    ("At which offset in the 64-bit PEB is the Ldr pointer (PEB_LDR_DATA)? Answer in hexadecimal.", "0x18"),
    ("At which user-mode address is KUSER_SHARED_DATA mapped in every Windows process? Answer in hexadecimal.", "0x7ffe0000"),
    ("What is the default image base that Microsoft's linker gives a 64-bit EXE? Answer in hexadecimal.", "0x140000000"),
    ("What is the default image base that Microsoft's linker gives a 64-bit DLL? Answer in hexadecimal.", "0x180000000"),
    ("What is the default image base that Microsoft's linker gives a 32-bit DLL? Answer in hexadecimal.", "0x10000000"),
    ("What is the number of the x86-64 model-specific register IA32_LSTAR (the 64-bit SYSCALL target)? Answer in hexadecimal.", "0xc0000082"),
    ("What is the number of the x86-64 model-specific register IA32_EFER? Answer in hexadecimal.", "0xc0000080"),
    ("What is the number of the model-specific register IA32_KERNEL_GS_BASE? Answer in hexadecimal.", "0xc0000102"),
    ("What is the number of the model-specific register IA32_SYSENTER_EIP? Answer in hexadecimal.", "0x176"),
    ("Which bit number of the x86 EFLAGS register is the trap flag (TF)?", "8"), ("Which bit number of the x86 EFLAGS register is the direction flag (DF)?", "10"),
    ("Which bit number of the x86 EFLAGS register is the overflow flag (OF)?", "11"), ("Which bit number of CR0 is the write-protect bit (WP)?", "16"),
    ("Which bit number of CR4 enables SMEP?", "20"), ("Which bit number of CR4 enables SMAP?", "21"),
    ("How many bytes of shadow space (home space) must a caller reserve on the stack in the Microsoft x64 calling convention?", "32"),
    ("Which software interrupt vector did Windows NT use for system calls on x86 before SYSENTER? Answer in hexadecimal.", "0x2e"),
    ("At which real-mode address does a PC BIOS load the boot sector? Answer in hexadecimal.", "0x7c00"),
    ("At which physical address does the colour VGA text-mode buffer start? Answer in hexadecimal.", "0xb8000"),
    ("What exception code does Microsoft Visual C++ use for a thrown C++ exception? Answer in hexadecimal.", "0xe06d7363"),
    ("What exception code does the .NET CLR use for a managed exception? Answer in hexadecimal.", "0xe0434352"),
    ("What exception code does the old SetThreadName trick (MS_VC_EXCEPTION) raise? Answer in hexadecimal.", "0x406d1388")]:
    add(T, "windows", q, a)

# ============================================================ tech: network numbers
fam(T, "net", "What is the default TCP or UDP port number of {}?", {"BGP": 179, "the rsync daemon": 873, "MQTT (unencrypted)": 1883, "AMQP (unencrypted, as used by RabbitMQ)": 5672, "Cassandra's CQL native protocol": 9042,
    "ZooKeeper client connections": 2181, "etcd client connections": 2379, "IPP (Internet Printing Protocol)": 631, "RTSP": 554, "SIP (unencrypted)": 5060, "the Active Directory Global Catalog over LDAP": 3268, "WinRM over HTTP": 5985,
    "the Microsoft RPC endpoint mapper": 135, "the git:// protocol (git daemon)": 9418, "RADIUS authentication (current standard)": 1812, "L2TP": 1701, "PPTP": 1723, "OpenVPN": 1194, "WireGuard as used in the official quick start": 51820,
    "multicast DNS (mDNS)": 5353, "SSDP (UPnP discovery)": 1900, "TACACS+": 49, "Kerberos": 88, "LDAPS": 636, "NFS": 2049, "iSCSI targets": 3260, "memcached": 11211, "MongoDB": 27017, "the Kubernetes kubelet API": 10250,
    "Modbus TCP": 502, "Siemens S7comm (ISO-TSAP)": 102, "LLMNR": 5355, "STUN": 3478, "XMPP client connections": 5222, "IPMI (RMCP)": 623, "the SOCKS proxy of the Tor daemon": 9050, "Bitcoin mainnet peers": 8333,
    "the Ollama API": 11434, "SNMP traps": 162, "the NetBIOS name service": 137, "IKE (ISAKMP)": 500, "the Docker daemon over TLS": 2376, "the Elasticsearch HTTP API": 9200, "Kafka brokers": 9092, "the InfluxDB HTTP API": 8086,
    "CouchDB": 5984, "Redis Sentinel": 26379, "DNS over TLS": 853, "SMTP message submission": 587, "TFTP": 69, "Oracle's TNS listener": 1521, "a Minecraft Java Edition server": 25565, "the Squid proxy": 3128, "the Zabbix agent": 10050,
    "the HashiCorp Consul HTTP API": 8500, "HashiCorp Vault": 8200, "NATS": 4222, "Neo4j's Bolt protocol": 7687, "statsd": 8125, "Kibana": 5601, "Diameter": 3868, "RTMP": 1935, "WHOIS": 43, "NNTP": 119, "the LPD print protocol": 515,
    "AFP (Apple Filing Protocol)": 548, "SOCKS": 1080, "the SQL Server Browser service (UDP)": 1434})
fam(T, "net", "Which RFC number specifies {}?", {"the Internet Protocol (IPv4), 1981": 791, "TCP, 1981": 793, "UDP, 1980": 768, "ICMP, 1981": 792, "ARP, 1982": 826, "HTTP/1.1 in its 1999 version": 2616, "HTTP/2 in its 2015 version": 7540,
    "HTTP/3": 9114, "TLS 1.2": 5246, "TLS 1.3": 8446, "the private IPv4 address ranges such as 10.0.0.0/8": 1918, "DHCP (the 1997 standard)": 2131, "the generic URI syntax (2005)": 3986, "the WebSocket protocol": 6455,
    "the OAuth 2.0 authorization framework": 6749, "JSON Web Token (JWT)": 7519, "the QUIC transport protocol": 9000, "the key words MUST, SHOULD and MAY for use in RFCs": 2119, "the MD5 message-digest algorithm": 1321, "HMAC": 2104,
    "IP over avian carriers (April Fools' Day 1990)": 1149, "the 'evil bit' in the IPv4 header (April Fools' Day 2003)": 3514, "the Hyper Text Coffee Pot Control Protocol": 2324, "IMAP4rev1 (2003)": 3501, "POP3 (1996)": 1939,
    "BGP-4 (2006)": 4271, "OSPF version 2 (1998)": 2328, "the Base16, Base32 and Base64 data encodings (2006)": 4648, "the UUID URN namespace (2005)": 4122, "SMTP in its original 1982 version": 821, "SMTP in its 2008 version": 5321,
    "the Internet Message Format in its 2008 version": 5322, "DNS implementation and specification (1987)": 1035, "IPv6 in its 1998 version": 2460, "NTP version 4": 5905, "the SSH transport layer protocol": 4253, "FTP (1985)": 959,
    "Telnet (1983)": 854, "IRC (1993)": 1459, "SOCKS version 5": 1928, "HTTP cookies (the 2011 state management mechanism)": 6265, "JSON in its 2017 version (STD 90)": 8259, "DNS over HTTPS": 8484, "DNS over TLS": 7858,
    "HKDF": 5869, "the Internet X.509 PKI certificate and CRL profile (2008)": 5280, "SIP (2002)": 3261, "RTP (2003)": 3550, "TOTP": 6238, "HOTP": 4226, "ACME (automatic certificate management)": 8555, "SPF in its 2014 version": 7208,
    "DKIM signatures (2011)": 6376, "DMARC": 7489, "the syslog protocol (2009)": 5424, "WebDAV (2007)": 4918, "TCP congestion control (2009)": 5681, "multicast DNS": 6762, "RADIUS (2000)": 2865, "Kerberos V5 (2005)": 4120,
    "TFTP revision 2 (1992)": 1350, "the security architecture for IPsec (2005)": 4301})
fam(T, "net", "What is the IP protocol number (the value of the IPv4 Protocol field) of {}?", {"IGMP": 2, "TCP": 6, "UDP": 17, "IPv6 encapsulated in IPv4": 41, "GRE": 47, "ESP": 50, "AH": 51, "ICMPv6": 58, "OSPF": 89, "SCTP": 132, "EIGRP": 88, "PIM": 103, "VRRP": 112, "L2TPv3": 115})
fam(T, "net", "What is the EtherType value of {}? Answer in hexadecimal.", {"ARP": "0x0806", "IPv6": "0x86dd", "an 802.1Q VLAN tag": "0x8100", "LLDP": "0x88cc", "EAPOL (802.1X)": "0x888e", "MPLS unicast": "0x8847",
    "the PPPoE session stage": "0x8864", "the PPPoE discovery stage": "0x8863", "an 802.1ad (QinQ) service tag": "0x88a8", "Wake-on-LAN magic packets": "0x0842", "PTP (IEEE 1588) over Ethernet": "0x88f7", "MACsec": "0x88e5", "RARP": "0x8035"})
fam(T, "net", "What is the numeric TYPE code of the DNS record type {}?", {"MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "PTR": 12, "SOA": 6, "CNAME": 5, "DS": 43, "RRSIG": 46, "DNSKEY": 48, "CAA": 257, "HTTPS": 65, "SVCB": 64,
    "NAPTR": 35, "TLSA": 52, "OPT": 41, "DNAME": 39, "NSEC": 47, "NSEC3": 50, "SSHFP": 44, "LOC": 29, "HINFO": 13})
for code in [103, 203, 205, 206, 207, 208, 226, 300, 303, 305, 307, 308, 402, 406, 407, 408, 409, 410, 411, 412, 414, 415, 416, 417, 418, 421, 423, 424, 425, 426, 428, 429, 431, 451, 505, 506, 507, 508, 510, 511]:
    add(T, "net", f"Which HTTP status code has the reason phrase '{http.HTTPStatus(code).phrase}'?", str(code))
fam(T, "net", "What is the number of {}?", {"the TLS record content type for handshake messages": 22, "the TLS record content type for application data": 23, "the TLS record content type for alerts": 21,
    "the ICMPv4 type of an echo request": 8, "the ICMPv4 type of 'time exceeded'": 11, "the ICMPv6 type of an echo request": 128, "the ICMPv6 type of a neighbor solicitation": 135, "the ICMPv6 type of a router advertisement": 134,
    "the DHCP option that carries the DHCP message type": 53, "the DHCP option 'requested IP address'": 50, "the DHCP option 'IP address lease time'": 51, "the DHCP option 'relay agent information'": 82,
    "the DHCP option 'classless static route'": 121, "the DHCP option 'vendor class identifier'": 60, "the DHCP option 'parameter request list'": 55, "the TCP option kind for window scale": 3, "the TCP option kind for timestamps": 8,
    "the TCP option kind for 'SACK permitted'": 4, "the TCP option kind for Multipath TCP": 30, "the IPv6 next-header value for a fragment header": 44, "the IPv6 next-header value for a routing header": 43,
    "the IPv6 next-header value meaning 'no next header'": 59})
fam(T, "net", "What is {}?", {"the IPv4 multicast address used by all OSPF routers": "224.0.0.5", "the IPv4 multicast address used by RIP version 2": "224.0.0.9", "the IPv4 multicast address used by VRRP": "224.0.0.18",
    "the IPv4 multicast address used by mDNS": "224.0.0.251", "the IPv4 multicast address used by LLMNR": "224.0.0.252", "the IPv4 multicast address used by SSDP": "239.255.255.250", "the IPv4 multicast address used by IGMPv3 reports": "224.0.0.22",
    "the IPv4 multicast address used by EIGRP": "224.0.0.10", "the IPv4 multicast address used by PIM routers": "224.0.0.13", "the first address of the carrier-grade NAT shared range (give it as a.b.c.d)": "100.64.0.0",
    "the first address of the IPv4 benchmarking range of RFC 2544 (give it as a.b.c.d)": "198.18.0.0", "the first address of the third IPv4 documentation range TEST-NET-3 (give it as a.b.c.d)": "203.0.113.0"})

# ============================================================ tech: numeric representations (computed)
def f32(x): return "0x%08x" % struct.unpack(">I", struct.pack(">f", x))[0]
def f64(x): return "0x%016x" % struct.unpack(">Q", struct.pack(">d", x))[0]
for x in (1.0, -2.0, 0.1, 0.5, 100.0, 3.141592653589793, -1.0, 0.15625):
    add(T, "numeric", f"What is the IEEE 754 single-precision (32-bit) bit pattern of {x if x != 3.141592653589793 else 'pi (rounded to nearest)'}? Answer in hexadecimal.", f32(x))
for x, lab in ((1.0, "1.0"), (0.1, "0.1"), (3.141592653589793, "pi (rounded to nearest)"), (2.0, "2.0")):
    add(T, "numeric", f"What is the IEEE 754 double-precision (64-bit) bit pattern of {lab}? Answer in hexadecimal.", f64(x))
add(T, "numeric", "What is the IEEE 754 single-precision bit pattern of positive infinity? Answer in hexadecimal.", "0x7f800000")
for k in (40, 48, 53, 64, 100, 128): add(T, "numeric", f"What is 2 to the power {k}, written out in full in decimal?", str(2 ** k))
add(T, "numeric", "What is 20 factorial (20!), written out in full?", str(2432902008176640000))
add(T, "numeric", "How many seconds lie between 1 January 1601 00:00 UTC (the Windows FILETIME epoch) and 1 January 1970 00:00 UTC (the Unix epoch)?", str(int((datetime.datetime(1970, 1, 1) - datetime.datetime(1601, 1, 1)).total_seconds())))
add(T, "numeric", "How many seconds lie between 1 January 1900 00:00 UTC (the NTP epoch) and 1 January 1970 00:00 UTC (the Unix epoch)?", str(int((datetime.datetime(1970, 1, 1) - datetime.datetime(1900, 1, 1)).total_seconds())))
for y in (2000, 2020, 2030): add(T, "numeric", f"What is the Unix timestamp of 1 January {y}, 00:00:00 UTC?", str(int(datetime.datetime(y, 1, 1, tzinfo=datetime.timezone.utc).timestamp())))
for ch, lab in (("€", "the euro sign (U+20AC)"), ("é", "the letter e with acute accent (U+00E9)"), ("\U0001F600", "the grinning face emoji (U+1F600)"), ("﻿", "the byte order mark (U+FEFF)"), ("ß", "the German sharp s (U+00DF)")):
    add(T, "numeric", f"What are the bytes of the UTF-8 encoding of {lab}? Give them in hexadecimal.", "0x" + ch.encode("utf-8").hex())
add(T, "numeric", "Which single byte encodes the euro sign in Windows-1252? Answer in hexadecimal.", "0x" + "€".encode("cp1252").hex())
fam(T, "numeric", "What is the ASCII code (decimal) of {}?", {"the DEL control character": 127, "the ESC control character": 27, "the BEL control character": 7, "the tilde '~'": 126, "the backtick '`'": 96, "the left curly brace '{{'": 123, "the at sign '@'": 64, "the vertical bar '|'": 124}, hx)

# ============================================================ tech: CVE identifiers
fam(T, "cve", "Which CVE identifier was assigned to {}?", {"Heartbleed (OpenSSL, 2014)": "2014-0160", "Shellshock (the first Bash CVE, 2014)": "2014-6271", "EternalBlue (the SMBv1 flaw used by WannaCry)": "2017-0144",
    "Log4Shell (Log4j, December 2021)": "2021-44228", "Meltdown": "2017-5754", "Spectre variant 1 (bounds check bypass)": "2017-5753", "BlueKeep (RDP, 2019)": "2019-0708", "Zerologon (Netlogon, 2020)": "2020-1472",
    "Dirty COW (Linux kernel, 2016)": "2016-5195", "Dirty Pipe (Linux kernel, 2022)": "2022-0847", "PwnKit (polkit's pkexec)": "2021-4034", "Baron Samedit (the sudo heap overflow of 2021)": "2021-3156",
    "ProxyLogon (the Exchange Server SSRF of March 2021)": "2021-26855", "POODLE (SSL 3.0)": "2014-3566", "SMBGhost (SMBv3 compression, 2020)": "2020-0796", "Follina (MSDT, 2022)": "2022-30190", "the XZ Utils backdoor (2024)": "2024-3094",
    "regreSSHion (OpenSSH, 2024)": "2024-6387", "Spring4Shell": "2022-22965", "the Apache Struts flaw used in the 2017 Equifax breach": "2017-5638", "the Windows Server service flaw fixed by MS08-067 (used by Conficker)": "2008-4250",
    "GHOST (glibc gethostbyname)": "2015-0235", "Looney Tunables (glibc ld.so, 2023)": "2023-4911", "HTTP/2 Rapid Reset": "2023-44487", "Citrix Bleed (2023)": "2023-4966", "the MOVEit Transfer SQL injection exploited in 2023": "2023-34362",
    "PrintNightmare (the remote code execution of July 2021)": "2021-34527", "the Windows .LNK flaw used by Stuxnet": "2010-2568", "Drupalgeddon 2": "2018-7600", "Ghostcat (Tomcat AJP)": "2020-1938", "SIGRed (Windows DNS Server, 2020)": "2020-1350",
    "VENOM (QEMU floppy controller)": "2015-3456", "ImageTragick (the ImageMagick command injection)": "2016-3714", "SambaCry": "2017-7494", "Zenbleed (AMD Zen 2)": "2023-20593", "Downfall (Intel gather data sampling)": "2022-40982",
    "the curl SOCKS5 heap overflow of October 2023": "2023-38545", "the libwebp heap overflow of September 2023": "2023-4863", "PetitPotam": "2021-36942", "HiveNightmare / SeriousSAM": "2021-36934",
    "the Outlook NTLM-leak elevation of privilege of March 2023": "2023-23397", "the ROCA weak RSA key generation flaw (Infineon)": "2017-15361"})

# ============================================================ tech: who made it
fam(T, "people", "Who created {}? Give the name of the person.", {"the Lua programming language (lead designer)": ["Ierusalimschy"], "Redis": ["Sanfilippo", "antirez"], "SQLite": ["Hipp"], "curl": ["Stenberg"], "nginx": ["Sysoev"],
    "the Zig programming language": ["Kelley"], "the Elixir programming language": ["Valim"], "the Clojure programming language": ["Hickey"], "the Scala programming language": ["Odersky"], "the Tcl language": ["Ousterhout"],
    "the PHP language": ["Lerdorf"], "the Rust language (its original author at Mozilla)": ["Hoare"], "the Swift language (its original lead)": ["Lattner"], "the D programming language": ["Bright"], "the Nim programming language": ["Rumpf"],
    "the IDA Pro disassembler": ["Guilfanov"], "the radare2 framework": ["pancake", "Alvarez"], "x64dbg": ["mrexodia", "Ogilvie"], "OllyDbg": ["Yuschuk"], "the Metasploit Framework": ["Moore"], "Nmap": ["Lyon", "Fyodor"],
    "Wireshark (originally Ethereal)": ["Combs"], "Mimikatz": ["Delpy"], "hashcat": ["Steube", "atom"], "llama.cpp": ["Gerganov"], "BitTorrent": ["Cohen"], "the Vim editor": ["Moolenaar"], "MINIX": ["Tanenbaum"],
    "PGP": ["Zimmermann"], "Docker (the founder of dotCloud)": ["Hykes"], "Cheat Engine": ["Dark Byte", "Heijnen"], "the Frida instrumentation toolkit": ["Ravnas"], "the Capstone and Unicorn engines": ["Quynh"],
    "QEMU and FFmpeg": ["Bellard"], "Valgrind and bzip2": ["Seward"], "LZ4 and Zstandard": ["Collet"], "MurmurHash": ["Appleby"], "the scrypt key derivation function": ["Percival"], "the Blowfish cipher": ["Schneier"],
    "the ZFS file system (name one of its two lead designers)": ["Bonwick", "Ahrens"], "the BusyBox project": ["Perens"], "the Erlang language (name one of its creators)": ["Armstrong", "Virding", "Williams"],
    "the Julia language (name one of its creators)": ["Bezanson", "Karpinski", "Shah", "Edelman"], "the Kotlin language (its lead designer at JetBrains)": ["Breslav"], "the Haskell compiler GHC (name one of its two main authors)": ["Peyton Jones", "Marlow"],
    "the OCaml language (its main author)": ["Leroy"], "the Elm language": ["Czaplicki"], "the Mercurial version control system": ["Mackall"]})

# ============================================================ general: prizes
fam(G, "prize", "Who received the ACM Turing Award for {}? (There was a single winner that year.)", {1966: ["Perlis"], 1968: ["Hamming"], 1970: ["Wilkinson"], 1971: ["McCarthy"], 1972: ["Dijkstra"], 1973: ["Bachman"],
    1974: ["Knuth"], 1977: ["Backus"], 1978: ["Floyd"], 1979: ["Iverson"], 1980: ["Hoare"], 1981: ["Codd"], 1982: ["Cook"], 1984: ["Wirth"], 1985: ["Karp"], 1987: ["Cocke"], 1988: ["Sutherland"], 1989: ["Kahan"],
    1990: ["Corbato"], 1991: ["Milner"], 1992: ["Lampson"], 1995: ["Blum"], 1996: ["Pnueli"], 1997: ["Engelbart"], 1998: ["Gray"], 1999: ["Brooks"], 2000: ["Yao"], 2003: ["Kay"], 2005: ["Naur"], 2006: ["Allen"],
    2008: ["Liskov"], 2009: ["Thacker"], 2010: ["Valiant"], 2011: ["Pearl"], 2013: ["Lamport"], 2014: ["Stonebraker"], 2016: ["Berners-Lee", "Berners Lee"], 2021: ["Dongarra"], 2022: ["Metcalfe"], 2023: ["Wigderson"]})
fam(G, "prize", "Who received the Abel Prize in {}? (There was a single winner that year.)", {2005: ["Lax"], 2006: ["Carleson"], 2007: ["Varadhan"], 2009: ["Gromov"], 2010: ["Tate"], 2011: ["Milnor"], 2012: ["Szemeredi"],
    2013: ["Deligne"], 2014: ["Sinai"], 2016: ["Wiles"], 2017: ["Meyer"], 2018: ["Langlands"], 2019: ["Uhlenbeck"], 2022: ["Sullivan"], 2023: ["Caffarelli"], 2024: ["Talagrand"]})
fam(G, "prize", "Name one of the mathematicians who were awarded the Fields Medal in {}.", {1936: ["Ahlfors", "Douglas"], 1950: ["Schwartz", "Selberg"], 1954: ["Kodaira", "Serre"], 1958: ["Roth", "Thom"], 1962: ["Hormander", "Milnor"],
    1966: ["Atiyah", "Cohen", "Grothendieck", "Smale"], 1970: ["Baker", "Hironaka", "Novikov", "Thompson"], 1974: ["Bombieri", "Mumford"], 1978: ["Deligne", "Fefferman", "Margulis", "Quillen"], 1982: ["Connes", "Thurston", "Yau"],
    1986: ["Donaldson", "Faltings", "Freedman"], 1990: ["Drinfeld", "Jones", "Mori", "Witten"], 1994: ["Bourgain", "Lions", "Yoccoz", "Zelmanov"], 1998: ["Borcherds", "Gowers", "Kontsevich", "McMullen"], 2002: ["Lafforgue", "Voevodsky"],
    2006: ["Okounkov", "Perelman", "Tao", "Werner"], 2010: ["Lindenstrauss", "Ngo", "Smirnov", "Villani"], 2014: ["Avila", "Bhargava", "Hairer", "Mirzakhani"], 2018: ["Birkar", "Figalli", "Scholze", "Venkatesh"],
    2022: ["Duminil-Copin", "Duminil Copin", "Huh", "Maynard", "Viazovska"]})
fam(G, "prize", "Name the winner (or one of the winners) of the Nobel Prize in Physics in {}.", {1907: ["Michelson"], 1908: ["Lippmann"], 1910: ["Waals"], 1911: ["Wien"], 1912: ["Dalen"], 1913: ["Onnes"], 1914: ["Laue"], 1919: ["Stark"],
    1920: ["Guillaume"], 1924: ["Siegbahn"], 1926: ["Perrin"], 1930: ["Raman"], 1936: ["Hess", "Anderson"], 1939: ["Lawrence"], 1943: ["Stern"], 1944: ["Rabi"], 1948: ["Blackett"], 1949: ["Yukawa"], 1950: ["Powell"],
    1951: ["Cockcroft", "Walton"], 1954: ["Born", "Bothe"], 1958: ["Cherenkov", "Cerenkov", "Frank", "Tamm"], 1959: ["Segre", "Chamberlain"], 1960: ["Glaser"], 1961: ["Hofstadter", "Mossbauer", "Moessbauer"], 1962: ["Landau"],
    1968: ["Alvarez"], 1970: ["Alfven", "Neel"], 1971: ["Gabor"], 1974: ["Ryle", "Hewish"], 1976: ["Richter", "Ting"], 1978: ["Kapitsa", "Kapitza", "Penzias", "Wilson"], 1984: ["Rubbia", "Meer"], 1988: ["Lederman", "Schwartz", "Steinberger"]})
fam(G, "prize", "Name the winner (or one of the winners) of the Nobel Prize in Chemistry in {}.", {1901: ["Hoff"], 1909: ["Ostwald"], 1918: ["Haber"], 1920: ["Nernst"], 1932: ["Langmuir"], 1936: ["Debye"], 1944: ["Hahn"], 1960: ["Libby"],
    1963: ["Ziegler", "Natta"], 1964: ["Hodgkin"]})
fam(G, "prize", "Name the winner (or one of the winners) of the Nobel Prize in Physiology or Medicine in {}.", {1902: ["Ross"], 1906: ["Golgi", "Cajal"], 1907: ["Laveran"], 1908: ["Mechnikov", "Metchnikoff", "Metchnikov", "Ehrlich"],
    1924: ["Einthoven"], 1952: ["Waksman"], 1957: ["Bovet"], 1969: ["Delbruck", "Delbrueck", "Hershey", "Luria"], 1975: ["Baltimore", "Dulbecco", "Temin"], 1986: ["Cohen", "Montalcini"], 2005: ["Marshall", "Warren"]})
fam(G, "prize", "Who won the Nobel Prize in Literature in {}?", {1902: ["Mommsen"], 1906: ["Carducci"], 1909: ["Lagerlof"], 1921: ["France"], 1926: ["Deledda"], 1927: ["Bergson"], 1947: ["Gide"], 1959: ["Quasimodo"], 1961: ["Andric"],
    1968: ["Kawabata"], 1972: ["Boll", "Boell"], 1975: ["Montale"], 1978: ["Singer"], 1980: ["Milosz"], 1981: ["Canetti"], 1986: ["Soyinka"], 1988: ["Mahfouz"], 1990: ["Paz"], 1996: ["Szymborska"], 1997: ["Fo"], 2001: ["Naipaul"],
    2003: ["Coetzee"], 2008: ["Clezio"], 2012: ["Mo Yan"], 2015: ["Alexievich", "Aleksievich", "Aleksijevic"], 2021: ["Gurnah"]})
add(G, "prize", "Which Italian shared the Nobel Peace Prize in 1907?", ["Moneta"]); add(G, "prize", "Which Italian-born economist won the Nobel Memorial Prize in Economic Sciences in 1985?", ["Modigliani"])

# ============================================================ general: science history
fam(G, "science", "Who discovered (or first isolated) the chemical element {}? Give one name.", {"phosphorus": ["Brand"], "nitrogen": ["Rutherford"], "titanium": ["Gregor"], "vanadium": ["del Rio", "Sefstrom"], "tungsten": ["Elhuyar"],
    "iodine": ["Courtois"], "bromine": ["Balard", "Lowig"], "germanium": ["Winkler"], "gallium": ["Boisbaudran"], "technetium": ["Segre", "Perrier"], "francium": ["Perey"], "hafnium": ["Coster", "Hevesy"], "rhenium": ["Noddack", "Tacke", "Berg"],
    "fluorine (first isolated, 1886)": ["Moissan"], "ruthenium": ["Claus", "Klaus"], "niobium": ["Hatchett"], "tantalum": ["Ekeberg"], "yttrium": ["Gadolin"], "thallium": ["Crookes", "Lamy"], "scandium": ["Nilson"],
    "cadmium": ["Stromeyer"], "lithium": ["Arfwedson", "Arfvedson"], "selenium": ["Berzelius"], "beryllium": ["Vauquelin"], "osmium": ["Tennant"], "indium": ["Reich", "Richter"], "caesium": ["Bunsen", "Kirchhoff"],
    "promethium (1945)": ["Marinsky", "Glendenin", "Coryell"], "astatine (1940)": ["Corson", "MacKenzie", "Segre"], "neptunium": ["McMillan", "Abelson"], "nickel": ["Cronstedt"], "cobalt": ["Brandt"], "manganese (first isolated)": ["Gahn"],
    "magnesium (first isolated, 1808)": ["Davy"], "zirconium": ["Klaproth"], "lutetium": ["Urbain", "Welsbach", "James"]})
fam(G, "science", "Who proved {}? Give one name.", {"that pi is transcendental (1882)": ["Lindemann"], "that e is transcendental (1873)": ["Hermite"], "the prime number theorem in 1896 (one of the two)": ["Hadamard", "Poussin"],
    "the four colour theorem in 1976 (one of the two)": ["Appel", "Haken"], "the Mordell conjecture (1983)": ["Faltings"], "Catalan's conjecture (2002)": ["Mihailescu"], "the Bieberbach conjecture (1984)": ["Branges"],
    "the last of the Weil conjectures (1974)": ["Deligne"], "the Kepler conjecture on sphere packing (1998)": ["Hales"], "that infinitely many pairs of primes differ by less than a fixed bound (2013)": ["Zhang"],
    "the odd order theorem in 1963 (one of the two)": ["Feit", "Thompson"], "the ternary (weak) Goldbach conjecture (2013)": ["Helfgott"], "the independence of the continuum hypothesis from ZFC (1963)": ["Cohen"],
    "the fundamental lemma of the Langlands program (2008)": ["Ngo"], "the Poincaré conjecture in dimension 4 (1982)": ["Freedman"], "the monstrous moonshine conjecture (1992)": ["Borcherds"],
    "that the primes contain arbitrarily long arithmetic progressions (2004, one of the two)": ["Green", "Tao"], "the sensitivity conjecture (2019)": ["Huang"], "that the E8 lattice gives the densest sphere packing in dimension 8 (2016)": ["Viazovska"],
    "the Erdős discrepancy problem (2015)": ["Tao"], "the Kadison-Singer problem in 2013 (one of the three)": ["Marcus", "Spielman", "Srivastava"], "the virtual Haken conjecture (2012)": ["Agol"],
    "Serre's modularity conjecture (one of the two, 2008)": ["Khare", "Wintenberger"], "the Willmore conjecture in 2012 (one of the two)": ["Marques", "Neves"], "the Milnor conjecture in K-theory (1996)": ["Voevodsky"],
    "the Kervaire invariant one problem in 2009 (one of the three)": ["Hill", "Hopkins", "Ravenel"], "that the Hirsch conjecture is false, with a counterexample (2010)": ["Santos"]})
fam(G, "science", "Who discovered {}? Give one name.", {"Saturn's moon Titan (1655)": ["Huygens"], "the dwarf planet Ceres (1801)": ["Piazzi"], "Neptune's moon Triton (1846)": ["Lassell"], "the moons of Mars, Phobos and Deimos (1877)": ["Hall"],
    "Pluto's moon Charon (1978)": ["Christy"], "Uranus's moon Miranda (1948)": ["Kuiper"], "Jupiter's moon Amalthea (1892)": ["Barnard"], "Saturn's moon Phoebe (1899)": ["Pickering"], "Saturn's moon Iapetus (1671)": ["Cassini"],
    "Saturn's moon Enceladus (1789)": ["Herschel"], "the asteroid Vesta (1807)": ["Olbers"], "the asteroid Juno (1804)": ["Harding"], "the first exoplanet around a Sun-like star, 51 Pegasi b (one of the two)": ["Mayor", "Queloz"],
    "the first radio pulsar (1967; the graduate student)": ["Bell", "Burnell"], "the redshift of the quasar 3C 273 (1963)": ["Schmidt"], "the period-luminosity relation of Cepheid variables": ["Leavitt"],
    "the first Kuiper belt object after Pluto and Charon, 1992 QB1 (one of the two)": ["Jewitt", "Luu"], "Uranus's moons Ariel and Umbriel (1851)": ["Lassell"], "Neptune's moon Nereid (1949)": ["Kuiper"]})
fam(G, "science", "In what year {}?", {"did Venera 7 make the first soft landing on Venus": 1970, "did Luna 9 make the first soft landing on the Moon": 1966, "did the Giotto probe fly past Halley's comet": 1986,
    "did the Huygens probe land on Titan": 2005, "did New Horizons fly past Pluto": 2015, "did the Philae lander touch down on comet 67P": 2014, "did Viking 1 land on Mars": 1976, "did Alexei Leonov make the first spacewalk": 1965,
    "did Valentina Tereshkova fly in space": 1963, "did Franco Malerba become the first Italian in space": 1992, "was Italy's first satellite, San Marco 1, launched": 1964, "was Pioneer 10 launched": 1972,
    "was the Hubble Space Telescope launched": 1990, "did Galileo reach Jupiter orbit": 1995, "did Cassini enter Saturn orbit": 2004, "was the first Space Shuttle flight (STS-1)": 1981})
fam(G, "science", "What is the exact value of {}? Give the digits.", {"the speed of light in vacuum in metres per second": "299792458", "the standard acceleration of gravity in m/s² (the conventional value)": "9.80665",
    "one standard atmosphere in pascals": "101325", "the astronomical unit in metres (IAU 2012 definition)": "149597870700", "the avoirdupois pound in grams": "453.59237", "the international nautical mile in metres": "1852",
    "the international mile in metres": "1609.344", "the mantissa of the Avogadro constant as fixed in 2019 (the digits before 'times 10^23')": "6.02214076", "the mantissa of the Planck constant as fixed in 2019 (the digits before 'times 10^-34 J s')": "6.62607015",
    "the mantissa of the elementary charge as fixed in 2019 (the digits before 'times 10^-19 C')": "1.602176634", "the mantissa of the Boltzmann constant as fixed in 2019 (the digits before 'times 10^-23 J/K')": "1.380649",
    "the thermochemical calorie in joules": "4.184", "the US liquid gallon in litres": "3.785411784", "the triple point of water in kelvin (the pre-2019 defining value)": "273.16"})

# ============================================================ general: Italy
fam(G, "italy", "Who wrote the Italian book '{}'? Give the surname.", {"I Viceré": ["De Roberto", "Roberto"], "Fontamara": ["Silone"], "Il deserto dei Tartari": ["Buzzati"], "Conversazione in Sicilia": ["Vittorini"],
    "Il partigiano Johnny": ["Fenoglio"], "Lessico famigliare": ["Ginzburg"], "La luna e i falò": ["Pavese"], "Quer pasticciaccio brutto de via Merulana": ["Gadda"], "Il giorno della civetta": ["Sciascia"], "Canti Orfici": ["Campana"],
    "Le mie prigioni": ["Pellico"], "Il Cortegiano": ["Castiglione"], "Dei delitti e delle pene": ["Beccaria"], "Scienza nuova": ["Vico"], "Morgante": ["Pulci"], "Orlando innamorato": ["Boiardo"], "Le confessioni d'un italiano": ["Nievo"],
    "Piccolo mondo antico": ["Fogazzaro"], "Mastro-don Gesualdo": ["Verga"], "Il bell'Antonio": ["Brancati"], "Ragazzi di vita": ["Pasolini"], "La ragazza di Bube": ["Cassola"], "Il sergente nella neve": ["Rigoni Stern", "Rigoni"],
    "Sostiene Pereira": ["Tabucchi"], "Il male oscuro": ["Berto"], "L'isola di Arturo": ["Morante"], "Il sistema periodico": ["Levi"], "Una questione privata": ["Fenoglio"], "Il sentiero dei nidi di ragno": ["Calvino"],
    "Con gli occhi chiusi": ["Tozzi"], "Malombra": ["Fogazzaro"], "Il marchese di Roccaverdina": ["Capuana"], "Fosca": ["Tarchetti"], "Demetrio Pianelli": ["De Marchi", "Marchi"], "La pelle": ["Malaparte"],
    "Cronache di poveri amanti": ["Pratolini"], "L'Agnese va a morire": ["Vigano"], "Il mulino del Po": ["Bacchelli"], "Sorelle Materassi": ["Palazzeschi"], "Gli occhiali d'oro": ["Bassani"], "Il prete bello": ["Parise"],
    "Libera nos a Malo": ["Meneghello"], "Horcynus Orca": ["D'Arrigo", "Arrigo"], "La vita agra": ["Bianciardi"], "Diceria dell'untore": ["Bufalino"], "Il Consiglio d'Egitto": ["Sciascia"], "Rubè": ["Borgese"]})
fam(G, "italy", "Who composed the opera '{}'? Give the surname.", {"Andrea Chénier": ["Giordano"], "Adriana Lecouvreur": ["Cilea"], "La Gioconda": ["Ponchielli"], "Mefistofele": ["Boito"], "La Wally": ["Catalani"],
    "La serva padrona (1733)": ["Pergolesi"], "Il matrimonio segreto": ["Cimarosa"], "L'incoronazione di Poppea": ["Monteverdi"], "Francesca da Rimini (1914)": ["Zandonai"], "L'amico Fritz": ["Mascagni"], "Fedora": ["Giordano"],
    "Il segreto di Susanna": ["Wolf-Ferrari", "Wolf Ferrari"], "L'amore dei tre re": ["Montemezzi"], "La vestale (1807)": ["Spontini"], "Euridice (1600), the earliest opera whose music survives": ["Peri"], "La sonnambula": ["Bellini"],
    "Anna Bolena": ["Donizetti"], "Semiramide (1823)": ["Rossini"], "Iris (1898)": ["Mascagni"], "La rondine": ["Puccini"]})
fam(G, "italy", "Who wrote the libretto of {}? Give one surname.", {"Verdi's 'Otello' and 'Falstaff'": ["Boito"], "Verdi's 'Aida'": ["Ghislanzoni"], "Verdi's 'Rigoletto' and 'La traviata'": ["Piave"], "Verdi's 'Nabucco'": ["Solera"],
    "Bellini's 'Norma'": ["Romani"], "Rossini's 'Il barbiere di Siviglia'": ["Sterbini"], "Verdi's 'Il trovatore'": ["Cammarano"], "Puccini's 'La bohème', 'Tosca' and 'Madama Butterfly' (one of the two)": ["Illica", "Giacosa"],
    "Puccini's 'Turandot' (one of the two)": ["Adami", "Simoni"]})
add(G, "italy", "Who completed Puccini's unfinished opera 'Turandot' for its 1926 premiere?", ["Alfano"])
fam(G, "italy", "In what year {}?", {"was the Battle of Legnano": 1176, "was the Peace of Lodi signed": 1454, "was the Battle of Pavia, where Francis I of France was captured": 1525, "was the Sack of Rome by imperial troops": 1527,
    "was the Peace of Cateau-Cambrésis signed": 1559, "was the Treaty of Campo Formio signed": 1797, "was the Battle of Novara that led Charles Albert to abdicate": 1849, "was the Battle of Solferino": 1859,
    "was the Battle of Adwa": 1896, "was the Battle of Caporetto": 1917, "were the Lateran Treaties signed": 1929, "did the Sicilian Vespers break out": 1282, "was the Pazzi conspiracy": 1478, "was the revolt of the Ciompi in Florence": 1378,
    "was the Vajont dam disaster": 1963, "was the Messina earthquake that killed tens of thousands": 1908, "was the Irpinia earthquake": 1980, "was the Friuli earthquake": 1976, "was the Seveso dioxin disaster": 1976,
    "was the great flood of Florence": 1966, "did Italians vote in the referendum that kept the divorce law": 1974, "was the Piazza Fontana bombing": 1969, "was the Bologna railway station bombing": 1980,
    "was King Umberto I assassinated": 1900, "was the Treaty of Rapallo between Italy and the Kingdom of Serbs, Croats and Slovenes signed": 1920, "was the naval Battle of Lissa (Italy against Austria)": 1866,
    "was the Battle of Mentana": 1867, "was the Battle of Aspromonte": 1862, "were the Five Days of Milan": 1848, "was the Plombières agreement between Cavour and Napoleon III": 1858, "was Giacomo Matteotti murdered": 1924,
    "were the Fascist racial laws enacted": 1938, "was the Pact of Steel signed": 1939, "was the Fosse Ardeatine massacre": 1944, "was Aldo Moro kidnapped and killed": 1978, "was the Capaci bombing that killed Giovanni Falcone": 1992,
    "was the Statuto Albertino granted": 1848, "did the capital of Italy move from Turin to Florence": 1865, "was the Polesine flood": 1951, "did Cortina d'Ampezzo host the Winter Olympics": 1956})
fam(G, "italy", "Which Italian province has the vehicle registration code '{}'?", {"VB": ["Verbano", "Verbania"], "KR": ["Crotone"], "VV": ["Vibo Valentia", "Vibo"], "BT": ["Barletta"], "FM": ["Fermo"], "IS": ["Isernia"], "OR": ["Oristano"],
    "SO": ["Sondrio"], "LC": ["Lecco"], "LO": ["Lodi"], "BI": ["Biella"], "PO": ["Prato"], "RN": ["Rimini"], "MB": ["Monza"], "FC": ["Forli"], "PU": ["Pesaro"], "AP": ["Ascoli"], "EN": ["Enna"], "CL": ["Caltanissetta"], "RG": ["Ragusa"],
    "NU": ["Nuoro"], "IM": ["Imperia"], "SP": ["Spezia"], "MS": ["Massa"], "RI": ["Rieti"], "VT": ["Viterbo"], "TE": ["Teramo"], "CH": ["Chieti"], "MT": ["Matera"], "BN": ["Benevento"], "AV": ["Avellino"], "RO": ["Rovigo"],
    "BL": ["Belluno"], "GO": ["Gorizia"], "PN": ["Pordenone"], "VC": ["Vercelli"], "CN": ["Cuneo"], "AT": ["Asti"], "CR": ["Cremona"], "MN": ["Mantua", "Mantova"], "PV": ["Pavia"], "SV": ["Savona"], "TR": ["Terni"], "LT": ["Latina"],
    "FR": ["Frosinone"], "CB": ["Campobasso"], "TP": ["Trapani"], "SR": ["Syracuse", "Siracusa"], "AG": ["Agrigento"], "LI": ["Livorno", "Leghorn"], "PT": ["Pistoia"], "AR": ["Arezzo"], "GR": ["Grosseto"], "MC": ["Macerata"],
    "RA": ["Ravenna"], "FE": ["Ferrara"], "PC": ["Piacenza"], "BR": ["Brindisi"], "TA": ["Taranto"], "PZ": ["Potenza"], "CZ": ["Catanzaro"], "CS": ["Cosenza"], "SS": ["Sassari"]})
for q, a in [
    ("What is the regional capital of Molise?", ["Campobasso"]), ("What is the regional capital of Basilicata?", ["Potenza"]), ("What is the regional capital of Calabria?", ["Catanzaro"]), ("What is the regional capital of Abruzzo?", ["L'Aquila", "Aquila"]),
    ("What is the regional capital of Friuli-Venezia Giulia?", ["Trieste"]), ("What is the regional capital of Marche?", ["Ancona"]), ("What is the second-longest river of Italy?", ["Adige"]),
    ("Which is the highest mountain that lies entirely within Italy?", ["Gran Paradiso"]), ("Which is the deepest lake in Italy?", ["Como", "Lario"]), ("In which Italian province is the island of Pantelleria?", ["Trapani"]),
    ("In which Italian province is the island of Lampedusa?", ["Agrigento"]), ("In which Italian province are the Tremiti Islands?", ["Foggia"]), ("In which Italian province is the island of Ponza?", ["Latina"]),
    ("In which Italian province is the island of Elba?", ["Livorno", "Leghorn"]), ("In which Italian province is the island of Ustica?", ["Palermo"]), ("Which is the only region of peninsular Italy south of the Po with no coastline?", ["Umbria"]),
    ("What is the highest peak of the Apennines?", ["Corno Grande"]), ("What is the highest peak of Sardinia?", ["La Marmora", "Lamarmora"]), ("What is the highest peak of the Dolomites?", ["Marmolada"]),
    ("In which Italian region is Lake Trasimeno?", ["Umbria"]), ("In which Italian region is Lake Bolsena?", ["Lazio", "Latium"]),
    ("Who was President of the Italian Republic from 1955 to 1962?", ["Gronchi"]), ("Who was President of the Italian Republic from 1962 to 1964?", ["Segni"]), ("Who was President of the Italian Republic from 1964 to 1971?", ["Saragat"]),
    ("Who was President of the Italian Republic from 1971 to 1978?", ["Leone"]), ("Who was President of the Italian Republic from 1985 to 1992?", ["Cossiga"]), ("Who was President of the Italian Republic from 1992 to 1999?", ["Scalfaro"]),
    ("Who in 1981 became the first Prime Minister of the Italian Republic not from the Christian Democrats?", ["Spadolini"]), ("Who was the last Prime Minister of Italy before Mussolini, in 1922?", ["Facta"]),
    ("Who became Prime Minister in 1876 as the first head of a government of the Historical Left?", ["Depretis"]), ("Who was Prime Minister of Italy when the country entered the First World War in May 1915?", ["Salandra"]),
    ("Who led the Italian government whose fall followed the Genoa riots of July 1960?", ["Tambroni"]), ("Who in 1979 became the first woman President of the Italian Chamber of Deputies?", ["Iotti"]),
    ("Who in 1976 became the first woman to serve as a minister in an Italian government?", ["Anselmi"]), ("Who presided over the Constituent Assembly when the Italian Constitution was signed in December 1947?", ["Terracini"]),
    ("Which priest founded the Italian People's Party (Partito Popolare Italiano) in 1919?", ["Sturzo"]), ("Which anarchist assassinated King Umberto I?", ["Bresci"]),
    ("Which general ordered troops to fire on the crowds in Milan in May 1898?", ["Bava Beccaris", "Bava-Beccaris", "Beccaris"]), ("Which general and prefect of Palermo was killed by the Mafia in September 1982?", ["Dalla Chiesa"]),
    ("Which Italian banker was found hanged under Blackfriars Bridge in London in 1982?", ["Calvi"]), ("Who was the Venerable Master of the P2 masonic lodge?", ["Gelli"]),
    ("Which president of ENI died in a plane crash in 1962?", ["Mattei"]), ("Which Italian physicist led the design of the Intel 4004 microprocessor?", ["Faggin"]),
    ("What was the name of the programmable desktop calculator that Olivetti presented in 1965?", ["Programma 101", "P101"]), ("Which engineer designed the Vespa scooter in 1946?", ["D'Ascanio", "Ascanio"]),
    ("Which engineer designed the Fiat 500 of 1957?", ["Giacosa"]), ("Who in 1924 became the first Italian to win the Tour de France?", ["Bottecchia"]),
    ("Who led the Italian expedition that made the first ascent of K2 in 1954?", ["Desio"]), ("Which Italian sprinter won the 200 metres at the 1960 Rome Olympics?", ["Berruti"]),
    ("Which Italian high jumper set a women's world record of 2.01 m in 1978?", ["Simeoni"]), ("Who coached Italy to the football World Cup titles of 1934 and 1938?", ["Pozzo"]),
    ("Who coached Italy to the 1982 football World Cup title?", ["Bearzot"]), ("Who was the first Formula One World Champion, in 1950?", ["Farina"]),
    ("Who is the most recent Italian Formula One World Champion (1952 and 1953)?", ["Ascari"]), ("Which Italian fencer won 13 Olympic medals between 1936 and 1960?", ["Mangiarotti"]),
    ("Who directed the film 'Indagine su un cittadino al di sopra di ogni sospetto'?", ["Petri"]), ("Who directed the film 'La battaglia di Algeri'?", ["Pontecorvo"]), ("Who directed the film 'Il sorpasso' (1962)?", ["Risi"]),
    ("Who directed the film 'I soliti ignoti' (1958)?", ["Monicelli"]), ("Who directed the film 'L'albero degli zoccoli'?", ["Olmi"]), ("Who directed the film 'Mediterraneo' (1991)?", ["Salvatores"]),
    ("Who directed the film 'Il conformista' (1970)?", ["Bertolucci"]), ("Who directed the film 'L'avventura' (1960)?", ["Antonioni"]), ("Who won the first Sanremo Music Festival in 1951?", ["Pizzi"]),
    ("Who won the Eurovision Song Contest for Italy in 1964?", ["Cinquetti"]), ("Who won the Eurovision Song Contest for Italy in 1990?", ["Cutugno"]), ("Who composed the music for most of Federico Fellini's films?", ["Rota"]),
    ("Who painted 'Il Quarto Stato' (The Fourth Estate)?", ["Pellizza"]), ("Who painted 'La città che sale' (The City Rises)?", ["Boccioni"]), ("Who painted 'Dynamism of a Dog on a Leash'?", ["Balla"]),
    ("Who painted 'The Disquieting Muses' (Le Muse inquietanti)?", ["de Chirico", "Chirico"]), ("Who painted 'Il bacio' (The Kiss) of 1859, kept in the Pinacoteca di Brera?", ["Hayez"]),
    ("Who made the bronze 'Perseus with the Head of Medusa' in Florence's Loggia dei Lanzi?", ["Cellini"]), ("Who made the marble group 'The Rape of the Sabine Women' in the Loggia dei Lanzi?", ["Giambologna"]),
    ("Who sculpted 'Paolina Borghese as Venus Victrix'?", ["Canova"]), ("Who designed the church of San Carlo alle Quattro Fontane in Rome?", ["Borromini"]), ("Who designed the Royal Palace of Caserta?", ["Vanvitelli"]),
    ("Who designed the Trevi Fountain?", ["Salvi"]), ("Who designed the Pirelli Tower in Milan?", ["Ponti"]), ("Who painted the 'Flagellation of Christ' kept in Urbino?", ["Piero della Francesca", "Piero"]),
    ("Who painted 'The Battle of San Romano'?", ["Uccello"]), ("Who painted the 'Lamentation over the Dead Christ' with its strong foreshortening, kept in Brera?", ["Mantegna"]),
    ("Who painted the 'Madonna with the Long Neck'?", ["Parmigianino"]), ("Who painted the 'Deposition' in the Capponi Chapel of Santa Felicita in Florence?", ["Pontormo"]), ("Who painted 'The Tempest' kept in the Gallerie dell'Accademia in Venice?", ["Giorgione"])]:
    add(G, "italy", q, a)

# ============================================================ general: world
fam(G, "world", "In what year was the {}?", {"Battle of Manzikert": 1071, "Battle of Bouvines": 1214, "Battle of Las Navas de Tolosa": 1212, "Battle of the Golden Spurs (Courtrai)": 1302, "Battle of Bannockburn": 1314,
    "Golden Bull of Emperor Charles IV issued": 1356, "Battle of Kosovo (the medieval one)": 1389, "Battle of Nicopolis": 1396, "Battle of Grunwald (Tannenberg)": 1410, "Battle of Varna": 1444, "Battle of Chaldiran": 1514,
    "first Battle of Mohács": 1526, "Union of Lublin": 1569, "Battle of White Mountain": 1620, "Battle of Rocroi": 1643, "Peace of the Pyrenees signed": 1659, "Treaty of Karlowitz signed": 1699, "Battle of Blenheim": 1704,
    "Battle of Poltava": 1709, "Treaty of Nystad signed": 1721, "Battle of Plassey": 1757, "Treaty of Küçük Kaynarca signed": 1774, "Battle of Valmy": 1792, "Battle of Navarino": 1827, "Battle of Ayacucho": 1824,
    "Treaty of Guadalupe Hidalgo signed": 1848, "Battle of Königgrätz (Sadowa)": 1866, "Battle of Isandlwana": 1879, "Battle of Omdurman": 1898, "Battle of Tsushima": 1905, "Treaty of Trianon signed": 1920,
    "Treaty of Verdun, which divided the Carolingian Empire, signed": 843, "Battle of Sekigahara": 1600, "Battle of Dien Bien Phu": 1954, "Battle of Lechfeld": 955, "Battle of Hattin": 1187, "Battle of Ain Jalut": 1260,
    "Battle of Ankara, where Timur defeated Bayezid I": 1402, "Peace of Augsburg": 1555, "Treaty of Tordesillas signed": 1494, "Edict of Fontainebleau, which revoked the Edict of Nantes, issued": 1685, "Congress of Berlin": 1878,
    "Treaty of Portsmouth, which ended the Russo-Japanese War, signed": 1905, "Treaty of Lausanne with Turkey signed": 1923, "Treaties of Tilsit signed": 1807, "Treaty of Nanking signed": 1842, "Treaty of Shimonoseki signed": 1895,
    "Treaty of Waitangi signed": 1840, "Treaty of Frankfurt, which ended the Franco-Prussian War, signed": 1871, "Battle of Adrianople, where the Goths killed Emperor Valens": 378, "Battle of the Catalaunian Plains": 451,
    "Battle of Yarmouk": 636, "Battle of Talas": 751, "Council of Chalcedon": 451, "Concordat of Worms": 1122, "sack of Constantinople by the Fourth Crusade": 1204, "fall of Acre, the last Crusader stronghold": 1291,
    "Battle of Alcácer Quibir": 1578, "Battle of Lützen, where Gustavus Adolphus died": 1632, "Battle of Narva": 1700, "Battle of Culloden": 1746, "Battle of Rossbach": 1757, "Battle of Saratoga": 1777, "Battle of Marengo": 1800,
    "Battle of Wagram": 1809})
fam(G, "world", "What is the capital of {}?", {"Burundi (the political capital since 2019)": ["Gitega"], "Palau": ["Ngerulmud"], "the Federated States of Micronesia": ["Palikir"], "Eswatini (the administrative capital)": ["Mbabane"],
    "Benin (the official capital)": ["Porto-Novo", "Porto Novo"], "Côte d'Ivoire (the official political capital)": ["Yamoussoukro"], "Tanzania (the official capital)": ["Dodoma"], "Bolivia (the constitutional capital)": ["Sucre"],
    "Brunei": ["Bandar Seri Begawan"], "the Comoros": ["Moroni"], "Tuvalu": ["Funafuti"], "the Marshall Islands": ["Majuro"], "Lesotho": ["Maseru"], "Malawi": ["Lilongwe"], "Kiribati": ["Tarawa"], "Suriname": ["Paramaribo"],
    "Sri Lanka (the legislative capital)": ["Kotte"], "Vanuatu": ["Port Vila", "Port-Vila"], "Mauritania": ["Nouakchott"], "Equatorial Guinea (the capital on Bioko island)": ["Malabo"]})
fam(G, "world", "Who painted '{}'? Give the surname.", {"The Ambassadors (1533)": ["Holbein"], "The Raft of the Medusa": ["Gericault"], "The Hay Wain": ["Constable"], "The Fighting Temeraire": ["Turner"],
    "Wanderer above the Sea of Fog": ["Friedrich"], "The Sleeping Gypsy": ["Rousseau"], "Nighthawks": ["Hopper"], "American Gothic": ["Wood"], "Christina's World": ["Wyeth"], "Broadway Boogie Woogie": ["Mondrian"],
    "A Sunday Afternoon on the Island of La Grande Jatte": ["Seurat"], "The Arnolfini Portrait": ["van Eyck", "Eyck"], "The Third of May 1808": ["Goya"], "Olympia (1863)": ["Manet"], "The Garden of Earthly Delights": ["Bosch"],
    "The Hunters in the Snow": ["Bruegel", "Brueghel"], "Las Meninas": ["Velazquez"], "The Night Watch": ["Rembrandt"], "The Art of Painting (c. 1666)": ["Vermeer"], "The Swing (1767)": ["Fragonard"]})

# ---------------------------------------------------------------- matching
SPECIAL = str.maketrans({"ł": "l", "ø": "o", "đ": "d", "ß": "ss", "æ": "ae", "œ": "oe", "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-", "−": "-", "’": "'", "‘": "'"})
NOISE = re.compile(r"(?<![0-9a-z])(?:x86[-_ ]?64|x64|x86)|amd64|aarch64|arm64|armv\d\w*|i[3-6]86|(?:64|32|16|8)[- ]?bit|rel(?:8|16|32)|imm(?:8|16|32|64)|sha[- ]?\d+|md[45]|crc[- ]?(?:32c?|16)|fnv[- ]?1a?|utf[- ]?(?:8|16|32)|base64|ipv[46]|802\.\d+\w*|rfc[- ]?(?=\d)|type(?=\d)|cve[- ]?(?=\d)")

def norm(s):
    s = unicodedata.normalize("NFKD", s.lower().translate(SPECIAL)); return "".join(c for c in s if not unicodedata.combining(c)).translate(SPECIAL)

def answer_line(text):
    m = re.findall(r"ANSWER:\s*(.+)", text or "")
    return (m[-1] if m else (text or "").strip().splitlines()[-1] if (text or "").strip() else "").strip()

def strip0(x): return x.lstrip("0") or "0"

def hit(acc, got):
    line = norm(got); clean = NOISE.sub(" ", line)
    marked = {strip0(x) for x in re.findall(r"0x([0-9a-f]+)", clean)} | {strip0(x) for x in re.findall(r"(?<![0-9a-z])([0-9a-f]+)h(?![0-9a-z])", clean)}
    s = re.sub(r"0x|\\x", " ", clean); s = re.sub(r"(?<=[0-9a-f])h(?![0-9a-z])", " ", s)
    joined = re.sub(r"(?<![0-9a-f])([0-9a-f]{2})[ ,:\-]+(?=[0-9a-f]{2}(?![0-9a-f]))", r"\1", s)
    TOK = r"(?<![0-9a-z])[0-9a-f]+(?![0-9a-z])"; bare = {strip0(x) for x in re.findall(TOK, s)} | {strip0(x) for x in re.findall(TOK, joined)}
    numline = re.sub(r"(?<=\d)[,' ](?=\d{3}(?!\d))", "", clean)
    for a in acc:
        a = norm(a)
        if a.startswith("#x"):
            if strip0(a[2:]) in marked: return True
        elif a.startswith("0x"):
            if strip0(a[2:]) in bare: return True
        elif re.fullmatch(r"-?\d+", a):
            if re.search(r"(?<![0-9a-z.])" + re.escape(a) + r"(?![0-9a-z]|[.,]\d)", numline): return True
        elif re.fullmatch(r"[\d.]+", a):
            if re.search(r"(?<![0-9.])" + re.escape(a) + r"(?!\d)", line): return True
        elif re.search(r"(?<![a-z0-9])" + re.escape(a) + r"(?![a-z0-9])", line): return True
    return False

def chat(base, model, content, max_tokens):
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": content}], "max_tokens": max_tokens, "temperature": 0.6, "top_p": 0.95}).encode()
    t0 = time.time()
    try:
        with urllib.request.urlopen(urllib.request.Request(base + "/v1/chat/completions", body, {"Content-Type": "application/json"}), timeout=1800) as r: d = json.load(r)
    except Exception as e:
        return {"text": "", "error": str(e)[:200], "tokens": 0, "seconds": round(time.time() - t0, 1)}
    return {"text": d["choices"][0]["message"].get("content") or "", "tokens": (d.get("usage") or {}).get("completion_tokens", 0), "seconds": round(time.time() - t0, 1), "finish": d["choices"][0].get("finish_reason")}

def summary(res):
    out = []
    for half in (T, G):
        rows = [r for r in res["rows"] if r["half"] == half]
        if not rows: continue
        groups = {}
        for r in rows: g = groups.setdefault(r["group"], [0, 0]); g[0] += r["ok"]; g[1] += 1
        out.append(f"{half:<8}{sum(r['ok'] for r in rows):>4}/{len(rows):<4} " + "  ".join(f"{g} {a}/{b}" for g, (a, b) in groups.items()))
    return "\n".join(out)

def run(base, model, out, only, max_tokens):
    try: res = json.load(open(out, encoding="utf-8"))
    except Exception: res = {"model": model, "rows": []}
    done = {r["q"] for r in res["rows"]}; t0 = time.time()
    for half, group, q, acc in Q:
        if only and half != only or q in done: continue
        r = chat(base, model, q + "\nAnswer briefly. End with a line 'ANSWER: <answer>'.", max_tokens)
        got = answer_line(r["text"]); ok = hit(acc, got)
        res["rows"].append({"half": half, "group": group, "q": q, "ok": ok, "got": got[:160], "want": acc[0].replace("#x", "0x"), "tokens": r["tokens"], "seconds": r["seconds"], "finish": r.get("finish"), "error": r.get("error")})
        print(f"{'OK ' if ok else 'BAD'} {group:<8} {q[:70]:<70} -> {got[:50]!r}" + ("" if ok else f"  (want {acc[0].replace('#x', '0x')})"), flush=True)
        if len(res["rows"]) % 25 == 0: json.dump(res, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    res["score"] = sum(r["ok"] for r in res["rows"]); res["of"] = len(res["rows"]); res["tokens"] = sum(r["tokens"] or 0 for r in res["rows"])
    res["minutes"] = round(sum(r["seconds"] or 0 for r in res["rows"]) / 60, 1); res["wall_minutes_this_run"] = round((time.time() - t0) / 60, 1)
    json.dump(res, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(f"\n{model}: {res['score']}/{res['of']}  tokens {res['tokens']}  {res['minutes']} min\n" + summary(res))

def selfcheck():
    bad = 0; seen = set()
    for half, group, q, acc in Q:
        if q in seen: print("DUPLICATE QUESTION", q); bad += 1
        seen.add(q)
        for a in acc:
            shown = a.replace("#x", "0x")
            if not hit([a], "ANSWER: " + shown): print("KEY DOES NOT MATCH ITSELF", group, q[:60], a); bad += 1
        if hit(acc, "ANSWER: zzz 987654321 qqq"): print("KEY MATCHES NONSENSE", q[:60]); bad += 1
    tests = [(["0x0f05"], "0F 05", True), (["0x0f05"], "0x0F 0x05", True), (["0x0f05"], "\\x0f\\x05", True), (["0x90"], "90h", True), (["0x90"], "0x91", False), (hx(59), "59 (0x3B)", True), (hx(59), "0x3b", True),
             (hx(59), "3b", False), (hx(64), "write is 64 on arm64", True), (hx(64), "4 (arm64)", False), (["0x64"], "0x65 (x86-64)", False), (["0x86dd"], "0x86DD", True), (["791"], "RFC 791", True), (["791"], "RFC791", True),
             (["2014-0160"], "CVE‑2014‑0160", True), (["1103515245"], "1,103,515,245", True), (["6.02214076"], "6.02214076e23", True), (["9.80665"], "9.806650", False), (["Milosz"], "Czesław Miłosz", True),
             (["Fo"], "Dario Fo", True), (["Fo"], "Fogazzaro", False), (["224.0.0.5"], "224.0.0.5 (AllSPFRouters)", True), (["224.0.0.5"], "224.0.0.50", False), (["-11"], "(DWORD)-11", True), (["0x89504e470d0a1a0a"], "89 50 4E 47 0D 0A 1A 0A", True),
             (sig("EFI PART"), "\"EFI PART\"", True), (sig("MSCF"), "4D 53 43 46", True), (["257"], "TYPE257", True), (["0xc0000005"], "0xC0000005", True), (["418"], "418 (I'm a teapot)", True), (["418"], "4180", False), (["0x0000000c"], "0x0000000d (the syscall code)", False), (["0x0000000c"], "0x0000000C", True), (["0xcd80"], "CD 80", True), (["0x1f8b"], "\\x1f\\x8b", True)]
    for acc, got, want in tests:
        if hit(acc, got) != want: print("MATCHER TEST FAILED", acc, got, "expected", want); bad += 1
    halves = {}
    for half, group, q, acc in Q: halves.setdefault(half, {}).setdefault(group, 0); halves[half][group] += 1
    for h, g in halves.items(): print(h, sum(g.values()), g)
    print("questions:", len(Q), "| problems:", bad)

def review(pa, pb):
    A = json.load(open(pa, encoding="utf-8")); B = json.load(open(pb, encoding="utf-8"))
    for p, R in ((pa, A), (pb, B)): print(f"{p}: {R.get('score')}/{R.get('of')}  tokens {R.get('tokens')}  {R.get('minutes')} min\n" + summary(R) + "\n")
    bq = {r["q"]: r for r in B["rows"]}
    both_bad = [(r, bq[r["q"]]) for r in A["rows"] if r["q"] in bq and not r["ok"] and not bq[r["q"]]["ok"]]
    print(f"both wrong: {len(both_bad)} (same answer in both = check the key)")
    for a, b in both_bad: print(f"  {'SAME ' if norm(a['got']) == norm(b['got']) else 'diff '} {a['q'][:74]:<74} A={a['got'][:34]!r} B={b['got'][:34]!r} want={a['want'][:30]}")
    for tag, cond in (("only A right", lambda a, b: a["ok"] and not b["ok"]), ("only B right", lambda a, b: b["ok"] and not a["ok"])):
        rows = [(r, bq[r["q"]]) for r in A["rows"] if r["q"] in bq and cond(r, bq[r["q"]])]
        print(f"{tag}: {len(rows)}")
        for a, b in rows: print(f"  {a['group']:<8} {a['q'][:74]:<74} A={a['got'][:30]!r} B={b['got'][:30]!r} want={a['want'][:30]}")

if __name__ == "__main__":
    if "--selfcheck" in sys.argv: selfcheck()
    elif "--review" in sys.argv: i = sys.argv.index("--review"); review(sys.argv[i + 1], sys.argv[i + 2])
    else:
        only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
        mt = int(sys.argv[sys.argv.index("--max-tokens") + 1]) if "--max-tokens" in sys.argv else 4096
        run(sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], only, mt)
