# Bakery Multithreading Simulation

## Overview
The **Bakery Simulation** project offers a rigorous demonstration of classic operating system concurrency mechanisms and multi-processing synchronization techniques. Written in C11 natively utilizing `pthreads`, the application simulates a synchronous bakery setup balancing asynchronous customer requests via distinct threading primitives.

## Entities Monitored
- **Customers**: Independent threads navigating through states (Entering, Sitting, Ordering, Paying, Leaving).
- **Chefs / Ovens**: Resource limits controlling the baking throughput securely.
- **Cash Register**: A mutual exclusion zone allowing single-point-in-time transactions.

## Concurrency Primitives
The synchronization ensures absolute lock-safety and prevents race conditions through:
- **Mutexes**: `pthread_mutex_t` guarantees serialized access to the ovens, payment, event logger, and time updates.
- **Semaphores**: `sem_t` effectively models capacity constraints:
  - Bakery capacity (Max 25)
  - Sofa seats (Max 4)
  - Ovens available (Max 4)
  - Cash Register availability (Max 1)
- **Condition Variables**: Synchronous global time progression mapped to deterministic simulated ticks for reproducible event logging.

## Build and Run Instructions

### Prerequisites
- GCC compiler
- POSIX-compliant operating system (Linux/macOS)

### Compilation
Build the executable leveraging the provided `Makefile`:
```bash
make
```

### Execution
Run the compiled simulation:
```bash
./bakery
```

To clean intermediate and executable files:
```bash
make clean
```