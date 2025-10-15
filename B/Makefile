# Makefile for compiling and running cshark

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -O2
LIBS = -lpcap

# Target executable
TARGET = cshark

# Source file
SRC = cshark.c

# Default target: build and run
all: $(TARGET) run

# Compile step
$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LIBS)

# Run step (requires sudo)
run: $(TARGET)
	@echo "Running $(TARGET) with sudo..."
	sudo ./$(TARGET)

# Clean up compiled files
clean:
	rm -f $(TARGET)
