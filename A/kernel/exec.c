#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "proc.h"
#include "defs.h"
#include "elf.h"
#include "fs.h"
#include "fcntl.h"
#include "file.h"
#include "stat.h"

// map ELF permissions to PTE permission bits.
int flags2perm(int flags)
{
    int perm = 0;
    if(flags & 0x1)
      perm = PTE_X;
    if(flags & 0x2)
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
  uint64 text_start = 0, text_end = 0, data_start = 0, data_end = 0;
  uint64 text_offset = 0, text_filesz = 0, data_offset = 0, data_filesz = 0;
  int found_text = 0, found_data = 0;
  
  // Save old segment information NOW (before any goto bad)
  struct inode *old_exec_inode = p->exec_inode;
  // struct file *old_swap_file = p->swap_file;  // TODO: Need to handle this properly
  uint64 old_text_start = p->text_start;
  uint64 old_text_end = p->text_end;
  uint64 old_data_start = p->data_start;
  uint64 old_data_end = p->data_end;
  uint64 old_heap_start = p->heap_start;
  uint64 old_stack_top = p->stack_top;

  begin_op();
  
  // Delete old swap file if any (within the transaction)
  // We mark it for deletion by setting nlink=0, and the inode will be freed
  // when we close the file later or when the last reference is dropped
  if(p->swap_file) {
    struct inode *old_swap_ip = p->swap_file->ip;
    ilock(old_swap_ip);
    old_swap_ip->nlink = 0;
    iupdate(old_swap_ip);
    iunlock(old_swap_ip);
    // Note: We don't call fileclose here because it has its own begin_op/end_op
    // The file will be implicitly closed when we set p->swap_file to the new file
    // and the inode will be freed via iput when the ref count drops to 0
  }

  // Open the executable file.
  if((ip = namei(path)) == 0){
    end_op();
    return -1;
  }
  ilock(ip);

  // Read the ELF header.
  if(readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf))
    goto bad;

  // Is this really an ELF file?
  if(elf.magic != ELF_MAGIC)
    goto bad;

  if((pagetable = proc_pagetable(p)) == 0)
    goto bad;
  
  // Parse program headers but DON'T load pages yet (lazy loading)
  for(i=0, off=elf.phoff; i<elf.phnum; i++, off+=sizeof(ph)){
    if(readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph))
      goto bad;
    if(ph.type != ELF_PROG_LOAD)
      continue;
    if(ph.memsz < ph.filesz)
      goto bad;
    if(ph.vaddr + ph.memsz < ph.vaddr)
      goto bad;
    if(ph.vaddr % PGSIZE != 0)
      goto bad;
    
    // Determine if this is text or data segment
    int perm = flags2perm(ph.flags);
    if((perm & PTE_X) && !found_text) {
      // Text segment (executable)
      text_start = ph.vaddr;
      text_end = ph.vaddr + ph.memsz;
      text_offset = ph.off;
      text_filesz = ph.filesz;
      found_text = 1;
    } else if(!found_data) {
      // Data segment (writable, non-executable)
      data_start = ph.vaddr;
      data_end = ph.vaddr + ph.memsz;
      data_offset = ph.off;
      data_filesz = ph.filesz;
      found_data = 1;
    }
    
    // Update sz to largest address
    if(ph.vaddr + ph.memsz > sz)
      sz = ph.vaddr + ph.memsz;
  }
  
  // Keep inode reference for on-demand loading
  // Don't unlock yet - we'll store it in proc
  iunlock(ip);
  // NOTE: Don't end_op() here - we still need to create the swap file

  p = myproc();
  uint64 oldsz = p->sz;
  
  // Allocate stack guard page and stack (lazy - just reserve the address space)
  sz = PGROUNDUP(sz);
  
  // Set up segment information NOW so that page fault handler can work
  // during argv setup. We'll restore old values if exec fails.
  
  p->exec_inode = idup(ip);  // Keep reference now for page fault handler
  p->text_start = text_start;
  p->text_end = text_end;
  p->data_start = data_start;
  p->data_end = data_end;
  p->heap_start = PGROUNDUP(data_end > text_end ? data_end : text_end);
  p->text_offset = text_offset;
  p->text_filesz = text_filesz;
  p->data_offset = data_offset;
  p->data_filesz = data_filesz;
  
  // Reserve space for guard page + user stack
  sp = sz + (USERSTACK+1)*PGSIZE;
  stackbase = sp - USERSTACK*PGSIZE;
  p->stack_top = sp;  // Set stack_top for page fault handler

  // Allocate and map the initial stack pages for argv
  // We need to actually allocate these pages since we're writing to them immediately
  char *stack_mem = kalloc();
  if(stack_mem == 0) {
    // Memory full - try to evict pages from old process to make room
    // We still have the old pagetable, so eviction will work on old pages
    // Try evicting multiple pages to ensure we have enough free memory
    for(int i = 0; i < 3 && stack_mem == 0; i++) {
      if(evict_page(p) == 0) {
        stack_mem = kalloc();
      } else {
        break; // Can't evict any more pages
      }
    }
    if(stack_mem == 0)
      goto bad;
  }
  memset(stack_mem, 0, PGSIZE);
  
  // Map the top stack page (where we'll put argv) - initially read-only for dirty tracking
  uint64 stack_page = PGROUNDDOWN(sp - PGSIZE);
  if(mappages(pagetable, stack_page, PGSIZE, (uint64)stack_mem, PTE_R|PTE_U) != 0){
    kfree(stack_mem);
    goto bad;
  }
  
  // Temporarily switch to new pagetable so page fault handler can access it
  oldpagetable = p->pagetable;
  p->pagetable = pagetable;
  
  // Track this page in resident_pages for dirty tracking
  // This is the only page we allocate during exec; all others are lazy
  if(add_resident_page(p, stack_page, 0) != 0) {
    p->pagetable = oldpagetable;
    goto bad;
  }

  // Copy argument strings into new stack, remember their
  // addresses in ustack[].
  for(argc = 0; argv[argc]; argc++) {
    if(argc >= MAXARG)
      goto bad;
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16; // riscv sp must be 16-byte aligned
    if(sp < stackbase) {
      p->pagetable = oldpagetable;  // Restore old pagetable before goto bad
      goto bad;
    }
    if(copyout(pagetable, sp, argv[argc], strlen(argv[argc]) + 1) < 0) {
      p->pagetable = oldpagetable;  // Restore old pagetable before goto bad
      goto bad;
    }
    ustack[argc] = sp;
  }
  ustack[argc] = 0;

  // push a copy of ustack[], the array of argv[] pointers.
  sp -= (argc+1) * sizeof(uint64);
  sp -= sp % 16;
  if(sp < stackbase) {
    p->pagetable = oldpagetable;  // Restore old pagetable before goto bad
    goto bad;
  }
  if(copyout(pagetable, sp, (char *)ustack, (argc+1)*sizeof(uint64)) < 0) {
    p->pagetable = oldpagetable;  // Restore old pagetable before goto bad
    goto bad;
  }

  // a0 and a1 contain arguments to user main(argc, argv)
  // argc is returned via the system call return
  // value, which goes in a0.
  p->trapframe->a1 = sp;

  // Save program name for debugging.
  for(last=s=path; *s; s++)
    if(*s == '/')
      last = s+1;
  safestrcpy(p->name, last, sizeof(p->name));
    
  // Commit to the user image (pagetable already switched above)
  // oldpagetable already holds the old pagetable from above
  p->sz = sp; // sz is now top of stack
  p->trapframe->epc = elf.entry;  // initial program counter = main
  p->trapframe->sp = sp; // initial stack pointer
  
  // Update stack_top to final value (segment info already set above)
  p->stack_top = sp;
  
  // Release old exec inode if any
  if(old_exec_inode) {
    iput(old_exec_inode);
  }
  
  // Initialize FIFO sequence counter for new exec
  // Note: The stack page was already added to resident_pages by add_resident_page()
  // earlier in this function. We just need to reset next_seq since we're starting
  // fresh with this executable.
  p->next_seq = 1;  // Already used 0 for the stack page
  // num_resident is already 1 from the add_resident_page call
  p->num_swapped = 0;
  
  // Clear swap bitmap
  memset(p->swap_bitmap, 0, sizeof(p->swap_bitmap));
  
  // Create swap file for this process: /pgswpXXXXX (PID zero-padded)
  char swap_path[16];
  swap_path[0] = '/';
  swap_path[1] = 'p';
  swap_path[2] = 'g';
  swap_path[3] = 's';
  swap_path[4] = 'w';
  swap_path[5] = 'p';
  // Format PID as 5-digit zero-padded number
  int pid_digits = p->pid;
  for(int i = 10; i >= 6; i--) {
    swap_path[i] = '0' + (pid_digits % 10);
    pid_digits /= 10;
  }
  swap_path[11] = '\0';
  
  // Create swap file within the transaction
  struct inode *swap_ip = create(swap_path, T_FILE, 0, 0);
  
  if(swap_ip == 0) {
    goto bad;
  }
  
  struct file *swap_f = filealloc();
  if(swap_f == 0) {
    iunlockput(swap_ip);
    goto bad;
  }
  
  swap_f->type = FD_INODE;
  swap_f->off = 0;
  swap_f->ip = swap_ip;
  swap_f->readable = 1;
  swap_f->writable = 1;
  iunlock(swap_ip);
  
  p->swap_file = swap_f;
  
  // End the file system transaction after creating swap file
  end_op();
  
  // Log initialization
  printf("[pid %d] INIT-LAZYMAP text=[0x%lx,0x%lx) data=[0x%lx,0x%lx) heap_start=0x%lx stack_top=0x%lx\n",
         p->pid, text_start, text_end, data_start, data_end, p->heap_start, p->stack_top);
  
  proc_freepagetable(oldpagetable, oldsz);

  return argc; // this ends up in a0, the first argument to main(argc, argv)

 bad:
  // Restore old segment information if we changed them
  if(p->exec_inode != old_exec_inode) {
    // We changed exec_inode, need to restore
    struct inode *new_inode = p->exec_inode;
    p->exec_inode = old_exec_inode;
    p->text_start = old_text_start;
    p->text_end = old_text_end;
    p->data_start = old_data_start;
    p->data_end = old_data_end;
    p->heap_start = old_heap_start;
    p->stack_top = old_stack_top;
    // Release the inode we just acquired
    if(new_inode)
      iput(new_inode);
  }
  
  if(pagetable) {
    // Free any pages we may have allocated
    uint64 free_sz = 0;
    if(sz > 0) {
      // Include stack pages if we got that far
      free_sz = sz + (USERSTACK+2)*PGSIZE;
    }
    proc_freepagetable(pagetable, free_sz);
  }
  if(ip){
    iput(ip);
  }
  return -1;
}

// Helper function to determine segment permissions from ELF flags
// This is used during page fault handling to set correct PTE permissions
int 
get_segment_perms(struct proc *p, uint64 va)
{
  int perms = PTE_U;  // User accessible
  
  if(va >= p->text_start && va < p->text_end) {
    // Text segment: read + execute
    perms |= PTE_R | PTE_X;
  } else if(va >= p->data_start && va < p->data_end) {
    // Data segment: read + write (initially read-only for dirty tracking)
    perms |= PTE_R;
  } else if(va >= p->heap_start && va < p->sz) {
    // Heap: read + write (initially read-only for dirty tracking)
    perms |= PTE_R;
  } else if(va >= p->stack_top - USERSTACK*PGSIZE && va < p->stack_top) {
    // Stack: read + write (initially read-only for dirty tracking)
    perms |= PTE_R;
  }
  
  return perms;
}
