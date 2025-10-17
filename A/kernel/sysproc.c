#include "types.h"
#include "riscv.h"
#include "defs.h"
#include "param.h"
#include "memlayout.h"
#include "spinlock.h"
#include "proc.h"
#include "vm.h"
#include "memstat.h"

uint64
sys_exit(void)
{
  int n;
  argint(0, &n);
  kexit(n);
  return 0;  // not reached
}

uint64
sys_getpid(void)
{
  return myproc()->pid;
}

uint64
sys_fork(void)
{
  return kfork();
}

uint64
sys_wait(void)
{
  uint64 p;
  argaddr(0, &p);
  return kwait(p);
}

uint64
sys_sbrk(void)
{
  uint64 addr;
  int t;
  int n;

  argint(0, &n);
  argint(1, &t);
  addr = myproc()->sz;

  // ALWAYS use lazy allocation for growing heap (n > 0)
  // Only use eager allocation for shrinking (n < 0)
  if(n < 0) {
    // Shrinking: use growproc to deallocate
    if(growproc(n) < 0) {
      return -1;
    }
  } else if(n > 0) {
    // Growing: LAZY allocation - just increase sz, don't allocate pages
    // Pages will be allocated on-demand via page fault handler
    if(addr + n < addr)
      return -1;
    myproc()->sz += n;
  }
  // If n == 0, just return current addr (no change)
  return addr;
}

uint64
sys_pause(void)
{
  int n;
  uint ticks0;

  argint(0, &n);
  if(n < 0)
    n = 0;
  acquire(&tickslock);
  ticks0 = ticks;
  while(ticks - ticks0 < n){
    if(killed(myproc())){
      release(&tickslock);
      return -1;
    }
    sleep(&ticks, &tickslock);
  }
  release(&tickslock);
  return 0;
}

uint64
sys_kill(void)
{
  int pid;

  argint(0, &pid);
  return kkill(pid);
}

// return how many clock tick interrupts have occurred
// since start.
uint64
sys_uptime(void)
{
  uint xticks;

  acquire(&tickslock);
  xticks = ticks;
  release(&tickslock);
  return xticks;
}

// Get memory statistics for the current process
uint64
sys_memstat(void)
{
  uint64 info_addr;
  struct proc_mem_stat kinfo;
  struct proc *p = myproc();
  
  // Get user-space pointer
  argaddr(0, &info_addr);
  
  // Fill in basic info
  kinfo.pid = p->pid;
  kinfo.num_resident_pages = p->num_resident;
  kinfo.num_swapped_pages = p->num_swapped;
  kinfo.next_fifo_seq = p->next_seq;
  
  // Calculate total virtual pages (from 0 to sz)
  kinfo.num_pages_total = p->sz / PGSIZE;
  if(p->sz % PGSIZE != 0)
    kinfo.num_pages_total++;
  
  // Initialize all pages as invalid
  for(int i = 0; i < MAX_PAGES_INFO; i++) {
    kinfo.pages[i].va = (unsigned long)-1;
    kinfo.pages[i].state = UNMAPPED;
    kinfo.pages[i].is_dirty = 0;
    kinfo.pages[i].seq = 0;
    kinfo.pages[i].swap_slot = -1;
  }
  
  // Collect page information (up to MAX_PAGES_INFO pages, lowest addresses first)
  int page_count = 0;
  
  // We'll scan all possible pages from 0 to sz and collect info about tracked pages
  for(uint64 va = 0; va < p->sz && page_count < MAX_PAGES_INFO; va += PGSIZE) {
    va = PGROUNDDOWN(va);
    
    // Check if this page is in resident_pages array
    for(int i = 0; i < MAX_RESIDENT_PAGES && page_count < MAX_PAGES_INFO; i++) {
      if(p->resident_pages[i].va == va) {
        // Found this page
        kinfo.pages[page_count].va = va;
        kinfo.pages[page_count].state = p->resident_pages[i].in_swap ? SWAPPED : RESIDENT;
        kinfo.pages[page_count].is_dirty = p->resident_pages[i].is_dirty;
        kinfo.pages[page_count].seq = p->resident_pages[i].seq;
        kinfo.pages[page_count].swap_slot = p->resident_pages[i].swap_slot;
        page_count++;
        break;
      }
    }
    
    // If page not tracked, it means it's not yet allocated (lazy allocation)
    // We don't report unallocated pages in the pages[] array
  }
  
  // Copy to user space
  if(copyout(p->pagetable, info_addr, (char *)&kinfo, sizeof(kinfo)) < 0)
    return -1;
  
  return 0;
}
