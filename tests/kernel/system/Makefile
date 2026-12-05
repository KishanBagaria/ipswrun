# Guests for the machine and its daemons: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/system
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/bastion $(BIN)/nobastion: LIBS = -lsandbox
