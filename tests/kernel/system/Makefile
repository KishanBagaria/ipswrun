# Guests for the machine and its daemons: make, or make PLATFORM=ios. See ../../guests.mk for how they are
# built and ../../guests.txt for the list.
WHERE = tests/kernel/system
ROOT = ../../..
include $(ROOT)/tests/guests.mk

$(BIN)/appservice $(BIN)/appdefault: appservice.h

$(BIN)/fontdiscovery: LIBS = -framework CoreText
$(BIN)/imagesource: LIBS = -framework ImageIO -framework CoreGraphics -framework CoreFoundation
$(BIN)/dasession: LIBS = -framework DiskArbitration -framework CoreFoundation
$(BIN)/dynamicstore: LIBS = -framework SystemConfiguration -framework CoreFoundation
$(BIN)/reuseshared: LIBS = -framework IOSurface -framework CoreFoundation

$(BIN)/bastion $(BIN)/nobastion: LIBS = -lsandbox

# XNU supplies executable_boothash only with a code directory.
$(BIN)/bootentropy: LIBS = -Wl,-adhoc_codesign
