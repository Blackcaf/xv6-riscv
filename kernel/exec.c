#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "defs.h"
#include "elf.h"

static int loadseg(pde_t *, uint64, struct inode *, uint, uint);

#define SHEBANG_MAXLINE  MAXPATH
#define ASLR_LOAD_SLOTS  1024 // image slots; slot 0 is skipped
#define ASLR_STACK_SLOTS 256  // extra page gap below the stack guard

// Mix the timer, the pid, and an atomic per-exec counter. The counter makes
// every exec produce a new layout even when it happens in the same process
// during the same timer tick; splitmix64 spreads the entropy over all bits.
static uint64
aslr_random(uint pid)
{
  static uint64 counter;
  uint64 x;

  x = r_time() ^ ((uint64)pid << 32);
  x ^= __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

// One page stores two alternating argv arrays and all strings created while
// resolving a chain of script interpreters.
struct shebang_buf {
  char *argv[2][MAXARG];
  char strings[PGSIZE - 2 * MAXARG * sizeof(char *)];
};

static char *
shebang_copy(struct shebang_buf *sb, int *used, char *src, int len)
{
  if (*used + len + 1 > sizeof(sb->strings))
    return 0;
  char *dst = sb->strings + *used;
  memmove(dst, src, len);
  dst[len] = '\0';
  *used += len + 1;
  return dst;
}

// Parse an already-read shebang line. The optional argument is kept as one
// string, including any internal spaces.
static int
shebang_parse(char *line, int n, char *interp, char *arg)
{
  int i = 2, j;

  while (i < n && (line[i] == ' ' || line[i] == '\t'))
    i++;
  for (j = 0; i < n && line[i] != ' ' && line[i] != '\t' && line[i] != '\n' &&
              line[i] != '\r';
       i++, j++)
    interp[j] = line[i];
  interp[j] = '\0';
  if (j == 0)
    return -1;

  while (i < n && (line[i] == ' ' || line[i] == '\t'))
    i++;
  for (j = 0; i < n && line[i] != '\n' && line[i] != '\r'; i++, j++)
    arg[j] = line[i];
  while (j > 0 && (arg[j - 1] == ' ' || arg[j - 1] == '\t'))
    j--;
  arg[j] = '\0';

  // A full buffer without a line ending may be a truncated interpreter line.
  if (i == n && n == SHEBANG_MAXLINE)
    return -1;
  return 0;
}

// map ELF permissions to PTE permission bits.
int
flags2perm(int flags)
{
  int perm = 0;
  if (flags & 0x1)
    perm = PTE_X;
  if (flags & 0x2)
    perm |= PTE_W;
  return perm;
}

static int
readsect(struct inode *ip, struct elfhdr *elf, uint index, struct secthdr *sh)
{
  uint64 off = elf->shoff + (uint64)index * sizeof(*sh);

  if (elf->shentsize != sizeof(*sh) || index >= elf->shnum ||
      off < elf->shoff || off + sizeof(*sh) < off ||
      off + sizeof(*sh) > ip->size)
    return -1;
  return readi(ip, 0, (uint64)sh, off, sizeof(*sh)) == sizeof(*sh) ? 0 : -1;
}

// Rebasing is only possible when the ELF has a usable section table.
// Otherwise fall back to the linked address (the stack can still move).
static int
elf_can_rebase(struct inode *ip, struct elfhdr *elf)
{
  return elf->shnum != 0 && elf->shentsize == sizeof(struct secthdr) &&
         elf->shoff <= ip->size &&
         (uint64)elf->shnum <= (ip->size - elf->shoff) / sizeof(struct secthdr);
}

// Apply address-sized absolute relocations retained by --emit-relocs.
// PC-relative code relocations need no fixup because the whole image moves
// by one bias. Only relocations into allocated sections are considered.
static int
relocate(pagetable_t pagetable, uint64 sz, struct inode *ip, struct elfhdr *elf,
         uint64 bias)
{
  struct secthdr rela_sh, target_sh, symtab_sh;
  struct rela rela;
  struct elf_sym sym;
  uint i, j;

  if (bias == 0)
    return 0;
  if (elf->shnum == 0 || elf->shentsize != sizeof(struct secthdr) ||
      elf->shoff + (uint64)elf->shnum * sizeof(struct secthdr) < elf->shoff ||
      elf->shoff + (uint64)elf->shnum * sizeof(struct secthdr) > ip->size)
    return -1;

  for (i = 0; i < elf->shnum; i++) {
    if (readsect(ip, elf, i, &rela_sh) < 0)
      return -1;
    if (rela_sh.type != ELF_SHT_RELA)
      continue;
    if (rela_sh.info >= elf->shnum || rela_sh.link >= elf->shnum ||
        rela_sh.entsize != sizeof(struct rela) ||
        rela_sh.size % sizeof(struct rela) != 0 ||
        rela_sh.off + rela_sh.size < rela_sh.off ||
        rela_sh.off + rela_sh.size > ip->size)
      return -1;
    if (readsect(ip, elf, rela_sh.info, &target_sh) < 0 ||
        readsect(ip, elf, rela_sh.link, &symtab_sh) < 0)
      return -1;
    if ((target_sh.flags & ELF_SHF_ALLOC) == 0)
      continue;
    if (symtab_sh.type != ELF_SHT_SYMTAB ||
        symtab_sh.entsize != sizeof(struct elf_sym) ||
        symtab_sh.size % sizeof(struct elf_sym) != 0 ||
        symtab_sh.off + symtab_sh.size < symtab_sh.off ||
        symtab_sh.off + symtab_sh.size > ip->size)
      return -1;

    for (j = 0; j < rela_sh.size / sizeof(struct rela); j++) {
      uint64 rela_off = rela_sh.off + (uint64)j * sizeof(struct rela);
      uint symidx, rtype;
      uint64 symoff, where, pa, value;
      uint32 value32;
      int width;

      if (readi(ip, 0, (uint64)&rela, rela_off, sizeof(rela)) != sizeof(rela))
        return -1;
      symidx = rela.info >> 32;
      rtype = (uint32)rela.info;
      if (rtype != ELF_RISCV_32 && rtype != ELF_RISCV_64)
        continue;
      width = rtype == ELF_RISCV_64 ? sizeof(uint64) : sizeof(uint32);
      if (symidx >= symtab_sh.size / sizeof(struct elf_sym))
        return -1;
      symoff = symtab_sh.off + (uint64)symidx * sizeof(struct elf_sym);
      if (readi(ip, 0, (uint64)&sym, symoff, sizeof(sym)) != sizeof(sym))
        return -1;
      if (sym.shndx == ELF_SHN_UNDEF || sym.shndx == ELF_SHN_ABS)
        continue;
      if (sym.shndx >= elf->shnum || rela.offset < target_sh.addr ||
          rela.offset + width < rela.offset ||
          target_sh.addr + target_sh.size < target_sh.addr ||
          rela.offset + width > target_sh.addr + target_sh.size)
        return -1;
      where = rela.offset + bias;
      if (where < rela.offset || where + width < where || where + width > sz ||
          where % PGSIZE + width > PGSIZE)
        return -1;
      pa = walkaddr(pagetable, PGROUNDDOWN(where));
      if (pa == 0)
        return -1;
      pa += where % PGSIZE;
      if (width == sizeof(uint64)) {
        memmove(&value, (void *)pa, sizeof(value));
        value += bias;
        memmove((void *)pa, &value, sizeof(value));
      } else {
        memmove(&value32, (void *)pa, sizeof(value32));
        value32 += bias;
        memmove((void *)pa, &value32, sizeof(value32));
      }
    }
  }
  return 0;
}

//
// the implementation of the exec() system call
//
int
kexec(char *path, char **argv)
{
  char *s, *last;
  int i, off;
  uint64 argc, sz = 0, sp, ustack[MAXARG], stackbase;
  struct elfhdr elf;
  struct inode *ip;
  struct proghdr ph;
  pagetable_t pagetable = 0, oldpagetable;
  struct proc *p = myproc();
  struct shebang_buf *sb = 0;
  char line[SHEBANG_MAXLINE];
  int depth = 0, sbused = 0;
  int n;
  uint64 load_bias = 0;

again:
  begin_op();

  // Open the executable file.
  if ((ip = namei(path)) == 0) {
    end_op();
    if (sb)
      kfree(sb);
    return -1;
  }
  ilock(ip);

  // Check whether the file is a script with a shebang.
  n = readi(ip, 0, (uint64)line, 0, sizeof(line));
  if (n < 0)
    goto bad;

  if (n >= 2 && line[0] == '#' && line[1] == '!') {
    char interp[SHEBANG_MAXLINE], arg[SHEBANG_MAXLINE];
    char **newargv;
    char *script_path, *interp_path, *interp_arg = 0;
    int argc = 0, k;

    if (depth >= p->shebang_depth || shebang_parse(line, n, interp, arg) < 0)
      goto bad;
    if (sb == 0 && (sb = kalloc()) == 0)
      goto bad;

    newargv = sb->argv[depth % 2];
    script_path = shebang_copy(sb, &sbused, path, strlen(path));
    interp_path = shebang_copy(sb, &sbused, interp, strlen(interp));
    if (arg[0])
      interp_arg = shebang_copy(sb, &sbused, arg, strlen(arg));
    if (script_path == 0 || interp_path == 0 || (arg[0] && interp_arg == 0))
      goto bad;

    newargv[argc++] = interp_path;
    if (interp_arg)
      newargv[argc++] = interp_arg;
    newargv[argc++] = script_path;
    for (k = 1; argv[0] && argv[k]; k++) {
      if (argc >= MAXARG - 1)
        goto bad;
      newargv[argc++] = argv[k];
    }
    newargv[argc] = 0;

    // Release this script before opening its interpreter.
    iunlockput(ip);
    end_op();
    ip = 0;

    path = interp_path;
    argv = newargv;
    depth++;
    goto again;
  }

  // Read and validate the ELF header.
  if (readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf))
    goto bad;

  if (elf.magic != ELF_MAGIC)
    goto bad;

  // The ELF files are linked as fixed-address executables, but the build
  // retains static relocations so defined absolute pointers can be rebased.
  // Rebased images start at page one so address zero is never mapped, and
  // the bias stays page-aligned. ELFs without a usable section table cannot
  // be rebased safely, so they keep their linked address.
  uint64 seed = aslr_random(p->pid);
  if (elf_can_rebase(ip, &elf))
    load_bias = (1 + seed % (ASLR_LOAD_SLOTS - 1)) * PGSIZE;
  if (elf.entry + load_bias < elf.entry || elf.entry + load_bias >= TRAPFRAME)
    goto bad;

  if ((pagetable = proc_pagetable(p)) == 0)
    goto bad;

  // Load program into memory.
  for (i = 0, off = elf.phoff; i < elf.phnum; i++, off += sizeof(ph)) {
    if (readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph))
      goto bad;
    if (ph.type != ELF_PROG_LOAD)
      continue;
    if (ph.memsz < ph.filesz)
      goto bad;
    if (ph.vaddr + ph.memsz < ph.vaddr || ph.vaddr + load_bias < ph.vaddr ||
        ph.vaddr + load_bias + ph.memsz < ph.vaddr + load_bias ||
        ph.vaddr + load_bias + ph.memsz >= TRAPFRAME ||
        ph.vaddr + load_bias < sz)
      goto bad;
    if (ph.vaddr % PGSIZE != 0)
      goto bad;
    uint64 sz1;
    if ((sz1 = uvmalloc(pagetable, ph.vaddr + load_bias,
                        ph.vaddr + load_bias + ph.memsz,
                        flags2perm(ph.flags))) == 0)
      goto bad;
    sz = sz1;
    if (loadseg(pagetable, ph.vaddr + load_bias, ip, ph.off, ph.filesz) < 0)
      goto bad;
  }
  if (relocate(pagetable, sz, ip, &elf, load_bias) < 0)
    goto bad;
  iunlockput(ip);
  end_op();
  ip = 0;

  p = myproc();
  uint64 oldsz = p->sz;

  // Randomize the stack independently of the image. The page below the
  // stack is an inaccessible guard page, and the larger gap between the
  // image and the guard page stays unmapped.
  sz = PGROUNDUP(sz);
  uint64 stackgap = ((seed >> 32) % ASLR_STACK_SLOTS) * PGSIZE;
  stackbase = sz + stackgap + PGSIZE;
  uint64 guard = stackbase - PGSIZE;
  if (stackbase + USERSTACK * PGSIZE >= TRAPFRAME)
    goto bad;
  uint64 sz1;
  if ((sz1 = uvmalloc(pagetable, guard, stackbase + USERSTACK * PGSIZE,
                      PTE_W)) == 0)
    goto bad;
  sz = sz1;
  uvmclear(pagetable, guard);
  sp = sz;

  // Copy argument strings into new stack, remember their
  // addresses in ustack[].
  for (argc = 0; argv[argc]; argc++) {
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16; // riscv sp must be 16-byte aligned
    if (sp < stackbase)
      goto bad;
    if (copyout(pagetable, sz, 0, sp, argv[argc], strlen(argv[argc]) + 1) < 0)
      goto bad;
    ustack[argc] = sp;
  }
  ustack[argc] = 0;

  // push a copy of ustack[], the array of argv[] pointers.
  sp -= (argc + 1) * sizeof(uint64);
  sp -= sp % 16;
  if (sp < stackbase)
    goto bad;
  if (copyout(pagetable, sz, 0, sp, (char *)ustack,
              (argc + 1) * sizeof(uint64)) < 0)
    goto bad;

  // a0 and a1 contain arguments to user main(argc, argv)
  // argc is returned via the system call return
  // value, which goes in a0.
  p->trapframe->a1 = sp;

  // Save program name for debugging.
  for (last = s = path; *s; s++)
    if (*s == '/')
      last = s + 1;
  safestrcpy(p->name, last, sizeof(p->name));

  // Commit to the user image.
  oldpagetable = p->pagetable;
  p->pagetable = pagetable;
  p->sz = sz;
  p->heap_base = sz;
  p->trapframe->epc =
    elf.entry + load_bias; // initial program counter = ulib.c:start()
  p->trapframe->sp = sp;   // initial stack pointer
  proc_freepagetable(oldpagetable, oldsz);

  if (sb)
    kfree(sb);

  return argc; // this ends up in a0, the first argument to main(argc, argv)

bad:
  if (pagetable)
    proc_freepagetable(pagetable, sz);
  if (ip) {
    iunlockput(ip);
    end_op();
  }
  if (sb)
    kfree(sb);
  return -1;
}

// Load an ELF program segment into pagetable at virtual address va.
// va must be page-aligned
// and the pages from va to va+sz must already be mapped.
// Returns 0 on success, -1 on failure.
static int
loadseg(pagetable_t pagetable, uint64 va, struct inode *ip, uint offset,
        uint sz)
{
  uint i, n;
  uint64 pa;

  for (i = 0; i < sz; i += PGSIZE) {
    pa = walkaddr(pagetable, va + i);
    if (pa == 0)
      panic("loadseg: address should exist");
    if (sz - i < PGSIZE)
      n = sz - i;
    else
      n = PGSIZE;
    if (readi(ip, 0, (uint64)pa, offset + i, n) != n)
      return -1;
  }

  return 0;
}
