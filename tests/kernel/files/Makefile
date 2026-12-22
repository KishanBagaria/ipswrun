# Guests for files and directories: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/files
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/nfsstatsroot: nfsstats.c
$(BIN)/volattrs: LIBS = -framework CoreFoundation
