# Guests for memory: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/memory
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/mincore: LIBS = -lsqlite3
