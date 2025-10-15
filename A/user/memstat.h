// Memory statistics structures for user programs
// Must match kernel/memstat.h

#define MAX_PAGES_INFO 128

// Page state constants (per spec)
#define UNMAPPED 0
#define RESIDENT 1
#define SWAPPED  2

// Information about a single page
struct page_stat {
  unsigned long va;          // Virtual address
  int state;                 // UNMAPPED=0, RESIDENT=1, or SWAPPED=2
  int is_dirty;              // 1 if dirty, 0 if clean
  int seq;                   // FIFO sequence number
  int swap_slot;             // Swap slot number (-1 if not swapped)
};

// Process memory statistics
struct proc_mem_stat {
  int pid;                              // Process ID
  int num_pages_total;                  // Total virtual pages (program start to sz)
  int num_resident_pages;               // Number of resident pages
  int num_swapped_pages;                // Number of swapped pages
  int next_fifo_seq;                    // Next FIFO sequence number
  struct page_stat pages[MAX_PAGES_INFO]; // First MAX_PAGES_INFO pages
};
