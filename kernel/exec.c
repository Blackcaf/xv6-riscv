#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "elf.h"

static int loadseg(pde_t *, uint64, struct inode *, uint, uint);

#define SHEBANG_MAXLINE  MAXPATH
#define SHEBANG_MAXDEPTH 4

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

    if (depth >= SHEBANG_MAXDEPTH || shebang_parse(line, n, interp, arg) < 0)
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
    if (ph.vaddr + ph.memsz < ph.vaddr)
      goto bad;
    if (ph.vaddr % PGSIZE != 0)
      goto bad;
    uint64 sz1;
    if ((sz1 = uvmalloc(pagetable, sz, ph.vaddr + ph.memsz,
                        flags2perm(ph.flags))) == 0)
      goto bad;
    sz = sz1;
    if (loadseg(pagetable, ph.vaddr, ip, ph.off, ph.filesz) < 0)
      goto bad;
  }
  iunlockput(ip);
  end_op();
  ip = 0;

  p = myproc();
  uint64 oldsz = p->sz;

  // Allocate some pages at the next page boundary.
  // Make the first inaccessible as a stack guard.
  // Use the rest as the user stack.
  sz = PGROUNDUP(sz);
  uint64 sz1;
  if ((sz1 = uvmalloc(pagetable, sz, sz + (USERSTACK + 1) * PGSIZE, PTE_W)) ==
      0)
    goto bad;
  sz = sz1;
  uvmclear(pagetable, sz - (USERSTACK + 1) * PGSIZE);
  sp = sz;
  stackbase = sp - USERSTACK * PGSIZE;

  // Copy argument strings into new stack, remember their
  // addresses in ustack[].
  for (argc = 0; argv[argc]; argc++) {
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16; // riscv sp must be 16-byte aligned
    if (sp < stackbase)
      goto bad;
    if (copyout(pagetable, sz, sp, argv[argc], strlen(argv[argc]) + 1) < 0)
      goto bad;
    ustack[argc] = sp;
  }
  ustack[argc] = 0;

  // push a copy of ustack[], the array of argv[] pointers.
  sp -= (argc + 1) * sizeof(uint64);
  sp -= sp % 16;
  if (sp < stackbase)
    goto bad;
  if (copyout(pagetable, sz, sp, (char *)ustack, (argc + 1) * sizeof(uint64)) <
      0)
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
  p->trapframe->epc = elf.entry; // initial program counter = ulib.c:start()
  p->trapframe->sp = sp;         // initial stack pointer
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
