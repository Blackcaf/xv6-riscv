#include "kernel/types.h"
#include "kernel/riscv.h"
#include "user/user.h"

static void
fail(char *message)
{
  fprintf(2, "hugepages: %s\n", message);
  exit(1);
}

static void
show(char *label, char *va, int expected)
{
  int size = pgsize(va);
  printf("%s: %d KiB\n", label, size / 1024);
  if (size != expected)
    fail("wrong page size");
}

int
main(void)
{
  char *base = sbrk(0);
  uint64 aligned = ((uint64)base + SUPERPGSIZE - 1) & ~(SUPERPGSIZE - 1);
  char *page = (char *)aligned;
  int growth = aligned - (uint64)base + SUPERPGSIZE + PGSIZE;

  // Растим кучу до выровненного диапазона 2 МиБ.
  if (sbrk(growth) == SBRK_ERROR)
    fail("sbrk failed");
  show("start", page, SUPERPGSIZE);
  show("end", page + SUPERPGSIZE - 1, SUPERPGSIZE);
  show("next", page + SUPERPGSIZE, PGSIZE);

  *page = 'A';
  int pid = fork();
  if (pid < 0)
    fail("fork failed");
  if (pid == 0) {
    show("child", page, SUPERPGSIZE);
    if (*page != 'A')
      fail("child has wrong value");
    *page = 'B';
    exit(0);
  }

  int status;
  if (wait(&status) != pid || status != 0)
    fail("child failed");
  if (*page != 'A')
    fail("child changed parent memory");

  // Уменьшаем кучу, оставляя только первые 4 КиБ.
  if (sbrk(-SUPERPGSIZE) == SBRK_ERROR)
    fail("sbrk failed");
  show("first", page, PGSIZE);
  show("second", page + PGSIZE, 0);
  if (*page != 'A')
    fail("shrink changed the value");
  printf("ok\n");
  exit(0);
}
