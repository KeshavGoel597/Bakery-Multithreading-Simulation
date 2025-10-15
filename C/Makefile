CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c11 -pthread

all: bakery

bakery: bakery.c
	$(CC) $(CFLAGS) -o bakery bakery.c

clean:
	rm -f bakery
