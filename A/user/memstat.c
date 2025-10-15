// memstat.c - test program for memstat system call
#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"
#include "user/memstat.h"

int
main(int argc, char *argv[])
{
  struct proc_mem_stat info;
  
  // Call memstat
  if(memstat(&info) < 0) {
    printf("memstat: system call failed\n");
    exit(1);
  }
  
  // Print basic statistics
  printf("Process Memory Statistics:\n");
  printf("  PID: %d\n", info.pid);
  printf("  Total virtual pages: %d\n", info.num_pages_total);
  printf("  Resident pages: %d\n", info.num_resident_pages);
  printf("  Swapped pages: %d\n", info.num_swapped_pages);
  printf("  Next FIFO seq: %d\n", info.next_fifo_seq);
  printf("\n");
  
  // Count how many pages were reported
  int reported = 0;
  for(int i = 0; i < MAX_PAGES_INFO; i++) {
    if(info.pages[i].va != (unsigned long)-1 && 
       (info.pages[i].state == RESIDENT || info.pages[i].state == SWAPPED)) {
      reported++;
    }
  }
  
  printf("Page details (first %d pages):\n", reported);
  printf("  VA         State      Dirty  Seq  Swap\n");
  printf("  ---------- ---------- ------ ---- -----\n");
  
  for(int i = 0; i < MAX_PAGES_INFO; i++) {
    if(info.pages[i].va != (unsigned long)-1 && 
       (info.pages[i].state == RESIDENT || info.pages[i].state == SWAPPED)) {
      const char *state_str = "UNMAPPED";
      if(info.pages[i].state == RESIDENT) state_str = "RESIDENT";
      else if(info.pages[i].state == SWAPPED) state_str = "SWAPPED";
      
      printf("  0x%lx %s %s %d %d\n",
             info.pages[i].va,
             state_str,
             info.pages[i].is_dirty ? "YES" : "NO",
             info.pages[i].seq,
             info.pages[i].swap_slot);
    }
  }
  
  exit(0);
}
