# Guests for Mach: ports, tasks, threads and the I/O Registry: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/mach
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/ipc: LIBS = -framework CoreFoundation
$(BIN)/interest $(BIN)/matchnotify $(BIN)/matchinitial $(BIN)/matchdriver $(BIN)/matchall: LIBS = -framework CoreFoundation -framework IOKit
$(BIN)/networkstack $(BIN)/bootpolicy $(BIN)/registry $(BIN)/regroot: LIBS = -framework CoreFoundation -framework IOKit
$(BIN)/power $(BIN)/powerset $(BIN)/displaypower $(BIN)/idlesleeprevert: LIBS = -framework CoreFoundation -framework IOKit
$(BIN)/driverlookup $(BIN)/resources $(BIN)/resourcesroot $(BIN)/resourcematch: LIBS = -framework CoreFoundation -framework IOKit
$(BIN)/resourcesroot: resources.c
$(BIN)/iosurface $(BIN)/surfaceowner: LIBS = -framework CoreFoundation -framework IOSurface
$(BIN)/ipc: $(ROOT)/examples/xpc_request.h
$(BIN)/ipc $(BIN)/machports: $(ROOT)/examples/darwin.h

$(BIN)/hostportsroot: hostports.c
