// Format of an ELF executable file

#define ELF_MAGIC 0x464C457FU // "\x7FELF" in little endian

// File header
struct elfhdr {
  uint magic; // must equal ELF_MAGIC
  uchar elf[12];
  ushort type;
  ushort machine;
  uint version;
  uint64 entry;
  uint64 phoff;
  uint64 shoff;
  uint flags;
  ushort ehsize;
  ushort phentsize;
  ushort phnum;
  ushort shentsize;
  ushort shnum;
  ushort shstrndx;
};

// Program section header
struct proghdr {
  uint32 type;
  uint32 flags;
  uint64 off;
  uint64 vaddr;
  uint64 paddr;
  uint64 filesz;
  uint64 memsz;
  uint64 align;
};

// ELF64 section header, relocation, and symbol records used by the loader
// when applying the static relocation records emitted by the linker.
struct secthdr {
  uint32 name;
  uint32 type;
  uint64 flags;
  uint64 addr;
  uint64 off;
  uint64 size;
  uint32 link;
  uint32 info;
  uint64 addralign;
  uint64 entsize;
};

struct rela {
  uint64 offset;
  uint64 info;
  uint64 addend;
};

struct elf_sym {
  uint32 name;
  uchar info;
  uchar other;
  ushort shndx;
  uint64 value;
  uint64 size;
};

// Values for Proghdr type
#define ELF_PROG_LOAD 1

// Flag bits for Proghdr flags
#define ELF_PROG_FLAG_EXEC  1
#define ELF_PROG_FLAG_WRITE 2
#define ELF_PROG_FLAG_READ  4

#define ELF_SHT_SYMTAB 2
#define ELF_SHT_RELA   4
#define ELF_SHF_ALLOC  2
#define ELF_SHN_UNDEF  0
#define ELF_SHN_ABS    0xfff1

#define ELF_RISCV_32 1
#define ELF_RISCV_64 2
