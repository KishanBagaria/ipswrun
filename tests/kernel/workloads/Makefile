# Guests for whole programs at work: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/workloads
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/sqlitewal: LIBS = -lsqlite3
$(BIN)/accelerate: LIBS = -framework Accelerate -Wno-deprecated-declarations
