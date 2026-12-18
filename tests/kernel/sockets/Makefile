# Guests for sockets: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/sockets
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/cardnet: LIBS = -framework SystemConfiguration -framework CoreFoundation -lresolv -Wno-deprecated-declarations
$(BIN)/cardnames: LIBS = -lresolv
