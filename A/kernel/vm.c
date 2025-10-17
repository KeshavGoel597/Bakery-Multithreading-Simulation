#include "param.h"
#include "types.h"
#include "memlayout.h"
#include "elf.h"
#include "riscv.h"
#include "defs.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "proc.h"
#include "fs.h"
#include "file.h"

/*
 * the kernel's page table.
 */
pagetable_t kernel_pagetable;

extern char etext[];  // kernel.ld sets this to end of kernel code.

extern char trampoline[]; // trampoline.S

// Make a direct-map page table for the kernel.
pagetable_t
kvmmake(void)
{
  pagetable_t kpgtbl;

  kpgtbl = (pagetable_t) kalloc();
  memset(kpgtbl, 0, PGSIZE);

  // uart registers
  kvmmap(kpgtbl, UART0, UART0, PGSIZE, PTE_R | PTE_W);

  // virtio mmio disk interface
  kvmmap(kpgtbl, VIRTIO0, VIRTIO0, PGSIZE, PTE_R | PTE_W);

  // PLIC
  kvmmap(kpgtbl, PLIC, PLIC, 0x4000000, PTE_R | PTE_W);

  // map kernel text executable and read-only.
  kvmmap(kpgtbl, KERNBASE, KERNBASE, (uint64)etext-KERNBASE, PTE_R | PTE_X);

  // map kernel data and the physical RAM we'll make use of.
  kvmmap(kpgtbl, (uint64)etext, (uint64)etext, PHYSTOP-(uint64)etext, PTE_R | PTE_W);

  // map the trampoline for trap entry/exit to
  // the highest virtual address in the kernel.
  kvmmap(kpgtbl, TRAMPOLINE, (uint64)trampoline, PGSIZE, PTE_R | PTE_X);

  // allocate and map a kernel stack for each process.
  proc_mapstacks(kpgtbl);
  
  return kpgtbl;
}

// add a mapping to the kernel page table.
// only used when booting.
// does not flush TLB or enable paging.
void
kvmmap(pagetable_t kpgtbl, uint64 va, uint64 pa, uint64 sz, int perm)
{
  if(mappages(kpgtbl, va, sz, pa, perm) != 0)
    panic("kvmmap");
}

// Initialize the kernel_pagetable, shared by all CPUs.
void
kvminit(void)
{
  kernel_pagetable = kvmmake();
}

// Switch the current CPU's h/w page table register to
// the kernel's page table, and enable paging.
void
kvminithart()
{
  // wait for any previous writes to the page table memory to finish.
  sfence_vma();

  w_satp(MAKE_SATP(kernel_pagetable));

  // flush stale entries from the TLB.
  sfence_vma();
}

// Return the address of the PTE in page table pagetable
// that corresponds to virtual address va.  If alloc!=0,
// create any required page-table pages.
//
// The risc-v Sv39 scheme has three levels of page-table
// pages. A page-table page contains 512 64-bit PTEs.
// A 64-bit virtual address is split into five fields:
//   39..63 -- must be zero.
//   30..38 -- 9 bits of level-2 index.
//   21..29 -- 9 bits of level-1 index.
//   12..20 -- 9 bits of level-0 index.
//    0..11 -- 12 bits of byte offset within the page.
pte_t *
walk(pagetable_t pagetable, uint64 va, int alloc)
{
  if(va >= MAXVA)
    panic("walk");

  for(int level = 2; level > 0; level--) {
    pte_t *pte = &pagetable[PX(level, va)];
    if(*pte & PTE_V) {
      pagetable = (pagetable_t)PTE2PA(*pte);
    } else {
      if(!alloc || (pagetable = (pde_t*)kalloc()) == 0)
        return 0;
      memset(pagetable, 0, PGSIZE);
      *pte = PA2PTE(pagetable) | PTE_V;
    }
  }
  return &pagetable[PX(0, va)];
}

// Look up a virtual address, return the physical address,
// or 0 if not mapped.
// Can only be used to look up user pages.
uint64
walkaddr(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  uint64 pa;

  if(va >= MAXVA)
    return 0;

  pte = walk(pagetable, va, 0);
  if(pte == 0)
    return 0;
  if((*pte & PTE_V) == 0)
    return 0;
  if((*pte & PTE_U) == 0)
    return 0;
  pa = PTE2PA(*pte);
  return pa;
}

// Create PTEs for virtual addresses starting at va that refer to
// physical addresses starting at pa.
// va and size MUST be page-aligned.
// Returns 0 on success, -1 if walk() couldn't
// allocate a needed page-table page.
int
mappages(pagetable_t pagetable, uint64 va, uint64 size, uint64 pa, int perm)
{
  uint64 a, last;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("mappages: va not aligned");

  if((size % PGSIZE) != 0)
    panic("mappages: size not aligned");

  if(size == 0)
    panic("mappages: size");
  
  a = va;
  last = va + size - PGSIZE;
  for(;;){
    if((pte = walk(pagetable, a, 1)) == 0)
      return -1;
    if(*pte & PTE_V)
      panic("mappages: remap");
    *pte = PA2PTE(pa) | perm | PTE_V;
    if(a == last)
      break;
    a += PGSIZE;
    pa += PGSIZE;
  }
  return 0;
}

// create an empty user page table.
// returns 0 if out of memory.
pagetable_t
uvmcreate()
{
  pagetable_t pagetable;
  pagetable = (pagetable_t) kalloc();
  if(pagetable == 0)
    return 0;
  memset(pagetable, 0, PGSIZE);
  return pagetable;
}

// Remove npages of mappings starting from va. va must be
// page-aligned. It's OK if the mappings don't exist.
// Optionally free the physical memory.
void
uvmunmap(pagetable_t pagetable, uint64 va, uint64 npages, int do_free)
{
  uint64 a;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("uvmunmap: not aligned");

  for(a = va; a < va + npages*PGSIZE; a += PGSIZE){
    if((pte = walk(pagetable, a, 0)) == 0) // leaf page table entry allocated?
      continue;   
    if((*pte & PTE_V) == 0)  // has physical page been allocated?
      continue;
    if(do_free){
      uint64 pa = PTE2PA(*pte);
      kfree((void*)pa);
    }
    *pte = 0;
  }
}

// Allocate PTEs and physical memory to grow a process from oldsz to
// newsz, which need not be page aligned.  Returns new size or 0 on error.
uint64
uvmalloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz, int xperm)
{
  char *mem;
  uint64 a;

  if(newsz < oldsz)
    return oldsz;

  oldsz = PGROUNDUP(oldsz);
  for(a = oldsz; a < newsz; a += PGSIZE){
    mem = kalloc();
    if(mem == 0){
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
    memset(mem, 0, PGSIZE);
    if(mappages(pagetable, a, PGSIZE, (uint64)mem, PTE_R|PTE_U|xperm) != 0){
      kfree(mem);
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
  }
  return newsz;
}

// Deallocate user pages to bring the process size from oldsz to
// newsz.  oldsz and newsz need not be page-aligned, nor does newsz
// need to be less than oldsz.  oldsz can be larger than the actual
// process size.  Returns the new process size.
uint64
uvmdealloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz)
{
  if(newsz >= oldsz)
    return oldsz;

  if(PGROUNDUP(newsz) < PGROUNDUP(oldsz)){
    int npages = (PGROUNDUP(oldsz) - PGROUNDUP(newsz)) / PGSIZE;
    uvmunmap(pagetable, PGROUNDUP(newsz), npages, 1);
  }

  return newsz;
}

// Recursively free page-table pages.
// All leaf mappings must already have been removed.
void
freewalk(pagetable_t pagetable)
{
  // there are 2^9 = 512 PTEs in a page table.
  for(int i = 0; i < 512; i++){
    pte_t pte = pagetable[i];
    if((pte & PTE_V) && (pte & (PTE_R|PTE_W|PTE_X)) == 0){
      // this PTE points to a lower-level page table.
      uint64 child = PTE2PA(pte);
      freewalk((pagetable_t)child);
      pagetable[i] = 0;
    } else if(pte & PTE_V){
      panic("freewalk: leaf");
    }
  }
  kfree((void*)pagetable);
}

// Free user memory pages,
// then free page-table pages.
void
uvmfree(pagetable_t pagetable, uint64 sz)
{
  if(sz > 0)
    uvmunmap(pagetable, 0, PGROUNDUP(sz)/PGSIZE, 1);
  freewalk(pagetable);
}

// Given a parent process's page table, copy
// its memory into a child's page table.
// Copies both the page table and the
// physical memory.
// returns 0 on success, -1 on failure.
// frees any allocated pages on failure.
int
uvmcopy(pagetable_t old, pagetable_t new, uint64 sz)
{
  pte_t *pte;
  uint64 pa, i;
  uint flags;
  char *mem;

  for(i = 0; i < sz; i += PGSIZE){
    if((pte = walk(old, i, 0)) == 0)
      continue;   // page table entry hasn't been allocated
    if((*pte & PTE_V) == 0)
      continue;   // physical page hasn't been allocated
    pa = PTE2PA(*pte);
    flags = PTE_FLAGS(*pte);
    if((mem = kalloc()) == 0)
      goto err;
    memmove(mem, (char*)pa, PGSIZE);
    if(mappages(new, i, PGSIZE, (uint64)mem, flags) != 0){
      kfree(mem);
      goto err;
    }
  }
  return 0;

 err:
  uvmunmap(new, 0, i / PGSIZE, 1);
  return -1;
}

// mark a PTE invalid for user access.
// used by exec for the user stack guard page.
void
uvmclear(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  
  pte = walk(pagetable, va, 0);
  if(pte == 0)
    panic("uvmclear");
  *pte &= ~PTE_U;
}

// Copy from kernel to user.
// Copy len bytes from src to virtual address dstva in a given page table.
// Return 0 on success, -1 on error.
int
copyout(pagetable_t pagetable, uint64 dstva, char *src, uint64 len)
{
  uint64 n, va0, pa0;
  pte_t *pte;

  while(len > 0){
    va0 = PGROUNDDOWN(dstva);
    if(va0 >= MAXVA)
      return -1;
  
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      // Check if this is a valid address before faulting
      struct proc *p = myproc();
      if(!is_valid_access(p, va0)) {
        // Invalid address - return error
        return -1;
      }
      // Valid address, page not yet loaded - trigger page fault handler
      if(handle_page_fault(va0, 1) != 0)
        return -1;
      pa0 = walkaddr(pagetable, va0);
      if(pa0 == 0)
        return -1;
    }

    pte = walk(pagetable, va0, 0);
    if(pte == 0)
      return -1;
    
    // Check if page is read-only (dirty tracking)
    if((*pte & PTE_W) == 0) {
      // Try to mark as dirty (this will add write permission)
      struct proc *p = myproc();
      mark_page_dirty(p, va0);
      
      // Re-check write permission
      pte = walk(pagetable, va0, 0);
      if(pte == 0 || (*pte & PTE_W) == 0)
        return -1;
    }
      
    n = PGSIZE - (dstva - va0);
    if(n > len)
      n = len;
    
    // Re-get physical address after potential fault handling
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0)
      return -1;
    
    memmove((void *)(pa0 + (dstva - va0)), src, n);

    len -= n;
    src += n;
    dstva = va0 + PGSIZE;
  }
  return 0;
}

// Copy from user to kernel.
// Copy len bytes to dst from virtual address srcva in a given page table.
// Return 0 on success, -1 on error.
int
copyin(pagetable_t pagetable, char *dst, uint64 srcva, uint64 len)
{
  uint64 n, va0, pa0;

  while(len > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      // Check if this is a valid address before faulting
      struct proc *p = myproc();
      if(!is_valid_access(p, va0)) {
        // Invalid address - return error
        return -1;
      }
      // Valid address, page not yet loaded - trigger page fault handler
      if(handle_page_fault(va0, 0) != 0)
        return -1;
      pa0 = walkaddr(pagetable, va0);
      if(pa0 == 0)
        return -1;
    }
    n = PGSIZE - (srcva - va0);
    if(n > len)
      n = len;
    memmove(dst, (void *)(pa0 + (srcva - va0)), n);

    len -= n;
    dst += n;
    srcva = va0 + PGSIZE;
  }
  return 0;
}

// Copy a null-terminated string from user to kernel.
// Copy bytes to dst from virtual address srcva in a given page table,
// until a '\0', or max.
// Return 0 on success, -1 on error.
int
copyinstr(pagetable_t pagetable, char *dst, uint64 srcva, uint64 max)
{
  uint64 n, va0, pa0;
  int got_null = 0;

  while(got_null == 0 && max > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      // Check if this is a valid address before faulting
      struct proc *p = myproc();
      if(!is_valid_access(p, va0)) {
        // Invalid address - return error
        return -1;
      }
      // Valid address, page not yet loaded - trigger page fault handler
      if(handle_page_fault(va0, 0) != 0)
        return -1;
      pa0 = walkaddr(pagetable, va0);
      if(pa0 == 0)
        return -1;
    }
    n = PGSIZE - (srcva - va0);
    if(n > max)
      n = max;

    char *p = (char *) (pa0 + (srcva - va0));
    while(n > 0){
      if(*p == '\0'){
        *dst = '\0';
        got_null = 1;
        break;
      } else {
        *dst = *p;
      }
      --n;
      --max;
      p++;
      dst++;
    }

    srcva = va0 + PGSIZE;
  }
  if(got_null){
    return 0;
  } else {
    return -1;
  }
}

// Add a page to the resident set with FIFO sequence number
int
add_resident_page(struct proc *p, uint64 va, int is_dirty)
{
  if(p->num_resident >= MAX_RESIDENT_PAGES) {
    return -1;
  }
  
  va = PGROUNDDOWN(va);
  
  // Check if already exists (could be resident or swapped)
  for(int i = 0; i < MAX_RESIDENT_PAGES; i++) {
    if(p->resident_pages[i].va == va) {
      if(!p->resident_pages[i].in_swap) {
        return 0; // Already resident
      } else {
        // This shouldn't happen - swapped page being accessed should go through SWAPIN path
        return -1;
      }
    }
  }
  
  // Find a free slot (va == -1 means empty OR in_swap means not resident) to add new resident page
  int free_idx = -1;
  for(int i = 0; i < MAX_RESIDENT_PAGES; i++) {
    if(p->resident_pages[i].va == (uint64)-1 || p->resident_pages[i].in_swap) {
      free_idx = i;
      break;
    }
  }
  
  if(free_idx < 0)
    return -1; // No free slot (shouldn't happen if num_resident < MAX)
  
  // Add new resident page
  p->resident_pages[free_idx].va = va;
  p->resident_pages[free_idx].seq = p->next_seq;
  p->resident_pages[free_idx].is_dirty = is_dirty;
  p->resident_pages[free_idx].swap_slot = -1;
  p->resident_pages[free_idx].in_swap = 0;
  
  int seq = p->next_seq;
  p->next_seq++;
  p->num_resident++;
  
  // Log RESIDENT
  printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, va, seq);
  
  return 0;
}

// Check if a virtual address is valid for access
int
is_valid_access(struct proc *p, uint64 va)
{
  va = PGROUNDDOWN(va);
  
  // Check text segment
  if(va >= p->text_start && va < p->text_end)
    return 1;
  
  // Check data segment
  if(va >= p->data_start && va < p->data_end)
    return 1;
  
  // Check stack (only the initially allocated stack page - no automatic growth)
  uint64 stack_page = PGROUNDDOWN(p->stack_top - 1);  // The page containing stack_top
  if(va == stack_page)
    return 1;
  
  // Check heap - from heap_start up to sz (with guard page restriction)
  // sz can grow beyond stack due to lazy allocation, but actual stack page is protected
  if(va >= p->heap_start && va < p->sz) {
    // Guard page check: one page below current SP should NOT be valid
    if(va == PGROUNDDOWN(p->trapframe->sp - PGSIZE)) {
      return 0;
    }
    // Also ensure we don't overlap with the actual stack page
    if(va == stack_page) {
      return 0;  // This is the stack page, not heap
    }
    return 1;
  }
  
  // Check if page was swapped out
  for(int i = 0; i < p->num_resident; i++) {
    if(p->resident_pages[i].va == va && p->resident_pages[i].in_swap)
      return 1;
  }
  
  return 0;
}

// Load a page from the executable file
int
load_page_from_exec(struct proc *p, uint64 va)
{
  va = PGROUNDDOWN(va);
  
  if(!p->exec_inode)
    return -1;
  
  // Allocate physical page - evict if necessary
  char *mem = kalloc();
  if(mem == 0) {
    // Memory full - evict a page
    if(evict_page(p) != 0)
      return -1;
    mem = kalloc();
    if(mem == 0)
      return -1; // Still no memory
  }
  
  memset(mem, 0, PGSIZE);
  
  // Determine which segment this page belongs to
  uint64 offset = 0;
  uint64 filesz = 0;
  uint64 seg_start = 0;
  int perms = PTE_U | PTE_R;
  
  if(va >= p->text_start && va < p->text_end) {
    // Text segment
    seg_start = p->text_start;
    offset = p->text_offset + (va - p->text_start);
    filesz = p->text_filesz;
    perms = PTE_U | PTE_R | PTE_X;
  } else if(va >= p->data_start && va < p->data_end) {
    // Data segment
    seg_start = p->data_start;
    offset = p->data_offset + (va - p->data_start);
    filesz = p->data_filesz;
    perms = PTE_U | PTE_R; // Initially read-only for dirty tracking
  } else {
    kfree(mem);
    return -1;
  }
  
  // Read from executable file
  ilock(p->exec_inode);
  uint64 page_offset_in_seg = va - seg_start;
  if(page_offset_in_seg < filesz) {
    uint64 read_size = PGSIZE;
    if(page_offset_in_seg + PGSIZE > filesz)
      read_size = filesz - page_offset_in_seg;
    
    if(readi(p->exec_inode, 0, (uint64)mem, offset, read_size) != read_size) {
      iunlock(p->exec_inode);
      kfree(mem);
      return -1;
    }
  }
  iunlock(p->exec_inode);
  
  // Map the page
  if(mappages(p->pagetable, va, PGSIZE, (uint64)mem, perms) != 0) {
    kfree(mem);
    return -1;
  }
  
  return 0;
}

// Allocate a swap slot (returns slot number or -1 if full)
int
alloc_swap_slot(struct proc *p)
{
  // Find first free bit in bitmap
  for(int byte = 0; byte < MAX_SWAP_SLOTS / 8; byte++) {
    if(p->swap_bitmap[byte] != 0xFF) { // Not all bits used
      for(int bit = 0; bit < 8; bit++) {
        if(!(p->swap_bitmap[byte] & (1 << bit))) {
          // Found free slot
          p->swap_bitmap[byte] |= (1 << bit);
          return byte * 8 + bit;
        }
      }
    }
  }
  return -1; // No free slots
}

// Free a swap slot
void
free_swap_slot(struct proc *p, int slot)
{
  if(slot < 0 || slot >= MAX_SWAP_SLOTS)
    return;
  int byte = slot / 8;
  int bit = slot % 8;
  p->swap_bitmap[byte] &= ~(1 << bit);
}

// Write page to swap file
int
write_to_swap(struct proc *p, uint64 va, int slot)
{
  if(!p->swap_file || slot < 0 || slot >= MAX_SWAP_SLOTS)
    return -1;
  
  uint64 pa = walkaddr(p->pagetable, va);
  if(pa == 0)
    return -1;
  
  // Write page to swap file at offset slot * PGSIZE
  begin_op();
  ilock(p->swap_file->ip);
  int n = writei(p->swap_file->ip, 0, pa, slot * PGSIZE, PGSIZE);
  iunlock(p->swap_file->ip);
  end_op();
  
  return (n == PGSIZE) ? 0 : -1;
}

// Read page from swap file
int
read_from_swap(struct proc *p, uint64 va, int slot)
{
  if(!p->swap_file || slot < 0 || slot >= MAX_SWAP_SLOTS)
    return -1;
  
  uint64 pa = walkaddr(p->pagetable, va);
  if(pa == 0)
    return -1;
  
  // Read page from swap file at offset slot * PGSIZE
  begin_op();
  ilock(p->swap_file->ip);
  int n = readi(p->swap_file->ip, 0, pa, slot * PGSIZE, PGSIZE);
  iunlock(p->swap_file->ip);
  end_op();
  
  return (n == PGSIZE) ? 0 : -1;
}

// Mark a page as dirty
void
mark_page_dirty(struct proc *p, uint64 va)
{
  va = PGROUNDDOWN(va);
  
  // Don't mark text segment pages as dirty - they should remain read-only
  if(va >= p->text_start && va < p->text_end) {
    return;
  }
  
  for(int i = 0; i < p->num_resident; i++) {
    if(p->resident_pages[i].va == va) {
      p->resident_pages[i].is_dirty = 1;
      
      // Add write permission to PTE
      pte_t *pte = walk(p->pagetable, va, 0);
      if(pte && (*pte & PTE_V)) {
        *pte |= PTE_W;
      }
      return;
    }
  }
}

// Evict a page using FIFO replacement
// Returns 0 on success, -1 on failure
int
evict_page(struct proc *p)
{
  if(p->num_resident == 0)
    return -1;
  
  int victim_idx = -1;
  int victim_seq = 0;
  const char *algo_name;
  
#if REPLACEMENT_ALGO == 0
  // FIFO: Select page with smallest sequence number (oldest allocation)
  // Only consider pages that are actually resident (in_swap=0)
  algo_name = "FIFO";
  int min_seq = __INT_MAX__;
  
  for(int i = 0; i < MAX_RESIDENT_PAGES; i++) {
    if(p->resident_pages[i].va != (uint64)-1 && !p->resident_pages[i].in_swap) {
      if(p->resident_pages[i].seq < min_seq) {
        min_seq = p->resident_pages[i].seq;
        victim_idx = i;
      }
    }
  }
  victim_seq = min_seq;
  
#elif REPLACEMENT_ALGO == 1
  // LRA (Least Recently Allocated): Select page with smallest sequence number
  // among currently resident pages. This differs from FIFO by only considering
  // pages that are currently in memory (not swapped), making it more adaptive
  // to working set changes.
  algo_name = "LRA";
  int min_seq = __INT_MAX__;
  
  for(int i = 0; i < MAX_RESIDENT_PAGES; i++) {
    if(p->resident_pages[i].va != (uint64)-1 && !p->resident_pages[i].in_swap) {
      if(p->resident_pages[i].seq < min_seq) {
        min_seq = p->resident_pages[i].seq;
        victim_idx = i;
      }
    }
  }
  victim_seq = min_seq;
  
#else
  #error "Unknown REPLACEMENT_ALGO value"
#endif
  
  if(victim_idx < 0)
    return -1; // No resident pages to evict
  
  uint64 victim_va = p->resident_pages[victim_idx].va;
  int is_dirty = p->resident_pages[victim_idx].is_dirty;
  
  printf("[pid %d] MEMFULL\n", p->pid);
  printf("[pid %d] VICTIM va=0x%lx seq=%d algo=%s\n", p->pid, victim_va, victim_seq, algo_name);
  
  // Get physical address before unmapping
  uint64 pa = walkaddr(p->pagetable, victim_va);
  if(pa == 0)
    return -1;
  
  // Determine if this is a text segment page (always clean, can reload)
  int is_text = (victim_va >= p->text_start && victim_va < p->text_end);
  
  if(is_dirty && !is_text) {
    // Dirty data/heap/stack page - must swap out
    printf("[pid %d] EVICT va=0x%lx state=dirty\n", p->pid, victim_va);
    
    int slot = alloc_swap_slot(p);
    if(slot < 0) {
      printf("[pid %d] SWAPFULL\n", p->pid);
      printf("[pid %d] KILL swap-exhausted\n", p->pid);
      return -1; // Swap space full
    }
    
    if(write_to_swap(p, victim_va, slot) != 0) {
      free_swap_slot(p, slot);
      return -1;
    }
    
    printf("[pid %d] SWAPOUT va=0x%lx slot=%d\n", p->pid, victim_va, slot);
    
    // Mark page as swapped (keep in array for later SWAPIN)
    p->resident_pages[victim_idx].swap_slot = slot;
    p->resident_pages[victim_idx].in_swap = 1;
    p->num_swapped++;
  } else {
    // Clean page (text) or clean data page - just free
    printf("[pid %d] EVICT va=0x%lx state=clean\n", p->pid, victim_va);
    printf("[pid %d] DISCARD va=0x%lx\n", p->pid, victim_va);
    
    // Clear the entry (clean pages can be reloaded from exec)
    p->resident_pages[victim_idx].va = (uint64)-1;
    p->resident_pages[victim_idx].seq = 0;
    p->resident_pages[victim_idx].is_dirty = 0;
    p->resident_pages[victim_idx].swap_slot = -1;
    p->resident_pages[victim_idx].in_swap = 0;
  }
  
  // Unmap the page
  uvmunmap(p->pagetable, victim_va, 1, 1);
  
  // Decrement resident count
  p->num_resident--;
  
  return 0;
}

// Main page fault handler
// Returns 0 on success, -1 on failure
int
handle_page_fault(uint64 va, int is_write)
{
  struct proc *p = myproc();
  va = PGROUNDDOWN(va);
  
  // Check if address is beyond MAXVA
  if(va >= MAXVA) {
    char *access_type = is_write ? "write" : "read";
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n", p->pid, va, access_type);
    printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access_type);
    return -1;
  }
  
  // IMPORTANT: Check if access is valid BEFORE calling walk()
  // walk() can be expensive or fail on invalid addresses
  char *access_type = is_write ? "write" : "read";
  if(!is_valid_access(p, va)) {
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n", p->pid, va, access_type);
    printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access_type);
    return -1;
  }
  
  // Now safe to call walk() since address is valid
  pte_t *pte = walk(p->pagetable, va, 0);
  if(pte && (*pte & PTE_V) && (*pte & PTE_X))
    access_type = "exec";
  
  // Check if this is a write to a read-only page (dirty bit tracking)
  if(pte && (*pte & PTE_V) && is_write && !(*pte & PTE_W)) {
    // Page is resident but read-only - mark as dirty
    mark_page_dirty(p, va);
    return 0;
  }
  
  // Check if page is already mapped
  if(pte && (*pte & PTE_V))
    return 0;
  
  // Check if page is swapped out
  int swap_idx = -1;
  for(int i = 0; i < MAX_RESIDENT_PAGES; i++) {
    if(p->resident_pages[i].va == va && p->resident_pages[i].in_swap) {
      swap_idx = i;
      break;
    }
  }
  
  if(swap_idx >= 0) {
    // Page is in swap - bring it back
    int slot = p->resident_pages[swap_idx].swap_slot;
    int was_dirty = p->resident_pages[swap_idx].is_dirty;
    
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=swap\n", p->pid, va, access_type);
    
    // Allocate physical frame (may trigger eviction)
    char *mem = kalloc();
    if(mem == 0) {
      // Memory full - evict a page
      if(evict_page(p) != 0)
        return -1;
      mem = kalloc();
      if(mem == 0)
        return -1; // Still no memory
    }
    
    // Read page from swap
    if(mappages(p->pagetable, va, PGSIZE, (uint64)mem, PTE_U | PTE_R) != 0) {
      kfree(mem);
      return -1;
    }
    
    if(read_from_swap(p, va, slot) != 0) {
      uvmunmap(p->pagetable, va, 1, 1);
      return -1;
    }
    
    printf("[pid %d] SWAPIN va=0x%lx slot=%d\n", p->pid, va, slot);
    
    // Free the swap slot
    free_swap_slot(p, slot);
    p->num_swapped--;
    
    // Update page info: back to resident
    p->resident_pages[swap_idx].in_swap = 0;
    p->resident_pages[swap_idx].swap_slot = -1;
    p->resident_pages[swap_idx].is_dirty = was_dirty;
    p->resident_pages[swap_idx].seq = p->next_seq++;
    p->num_resident++;
    
    // Log resident status
    printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, va, p->resident_pages[swap_idx].seq);
    
    // If page was dirty, set write permission
    if(was_dirty) {
      pte = walk(p->pagetable, va, 0);
      if(pte && (*pte & PTE_V)) {
        *pte |= PTE_W;
      }
    }
    
    return 0;
  }
  
  // Determine the cause of the page fault
  char *cause = "heap";
  if(va >= p->text_start && va < p->text_end)
    cause = "exec";
  else if(va >= p->data_start && va < p->data_end)
    cause = "exec";
  else if(va >= PGROUNDDOWN(p->trapframe->sp - PGSIZE) && va < p->stack_top)
    cause = "stack";
  else if(va >= p->heap_start && va < p->sz)
    cause = "heap";
  
  // Log page fault
  printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access_type, cause);
  
  // Handle based on cause
  if(va >= p->text_start && va < p->text_end) {
    // Text segment - read-only, should never be written to
    if(is_write) {
      return -1;
    }
    
    // Check if we need to evict due to resident page limit
    if(p->num_resident >= MAX_RESIDENT_PAGES) {
      if(evict_page(p) != 0) {
        return -1;
      }
    }
    
    // Text segment - load from executable
    printf("[pid %d] LOADEXEC va=0x%lx\n", p->pid, va);
    if(load_page_from_exec(p, va) < 0)
      return -1;
    if(add_resident_page(p, va, 0) < 0) {
      return -1;
    }
  } else if(va >= p->data_start && va < p->data_end) {
    // Check if we need to evict due to resident page limit
    if(p->num_resident >= MAX_RESIDENT_PAGES) {
      if(evict_page(p) != 0) {
        return -1;
      }
    }
    
    // Data segment - load from executable
    printf("[pid %d] LOADEXEC va=0x%lx\n", p->pid, va);
    if(load_page_from_exec(p, va) < 0)
      return -1;
    if(add_resident_page(p, va, 0) < 0) {
      return -1;
    }
  } else {
    // Heap or stack - allocate zero-filled page
    printf("[pid %d] ALLOC va=0x%lx\n", p->pid, va);
    
    // Check if we need to evict due to resident page limit
    if(p->num_resident >= MAX_RESIDENT_PAGES) {
      if(evict_page(p) != 0) {
        return -1;
      }
    }
    
    char *mem = kalloc();
    if(mem == 0) {
      // Memory full - evict a page
      if(evict_page(p) != 0)
        return -1;
      mem = kalloc();
      if(mem == 0)
        return -1; // Still no memory
    }
    
    memset(mem, 0, PGSIZE);
    
    // Initially map as read-only for dirty tracking
    int perms = PTE_U | PTE_R;
    if(mappages(p->pagetable, va, PGSIZE, (uint64)mem, perms) != 0) {
      kfree(mem);
      return -1;
    }
    
    add_resident_page(p, va, 0);
  }
  
  return 0;
}

int
ismapped(pagetable_t pagetable, uint64 va)
{
  pte_t *pte = walk(pagetable, va, 0);
  if (pte == 0) {
    return 0;
  }
  if (*pte & PTE_V){
    return 1;
  }
  return 0;
}
