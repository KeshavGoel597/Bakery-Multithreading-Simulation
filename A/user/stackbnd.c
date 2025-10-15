// Test stack boundary - access below stack should kill process
#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"

int
main(int argc, char *argv[])
{
  printf("stacktest: testing stack boundary\n");
  
  // Get a pointer to stack
  int stack_var = 42;
  uint64 sp = (uint64)&stack_var;
  
  printf("stacktest: sp=0x%lx\n", sp);
  
  // Try to access one page below stack
  // This should kill the process
  uint64 bad_addr = sp - 4096;
  printf("stacktest: attempting to read 0x%lx (one page below stack)\n", bad_addr);
  
  // This should cause a page fault and kill us
  int *ptr = (int*)bad_addr;
  int val = *ptr;  // Should never reach here
  
  printf("stacktest: ERROR - read succeeded with value %d\n", val);
  printf("stacktest: FAIL - should have been killed\n");
  exit(1);
}
