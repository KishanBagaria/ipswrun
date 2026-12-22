# The programs that show what ipswrun runs: make, or make PLATFORM=ios. See ../tests/guests.mk
# for how they are built and ../tests/guests.txt for the list.
WHERE = examples
ROOT = ..
include ../tests/guests.mk

$(BIN)/guest: LIBS = -lsqlite3
$(BIN)/crypto: LIBS = -framework Security
$(BIN)/prefs: LIBS = -framework CoreFoundation
$(BIN)/client $(BIN)/service $(BIN)/adi: xpc_request.h
$(BIN)/client $(BIN)/service $(BIN)/adi $(BIN)/server: darwin.h
$(BIN)/server $(BIN)/client: service.h
$(BIN)/client: | $(BIN)/server

# adid serves a client that is signed as entitled to it. The signature is ad hoc: nothing here
# checks one, and a Mac will not let this run as the client it claims to be.
$(BIN)/adi: adi.entitlements

# anisette asks AuthKit/akd/adid/FairPlayIOKit/fairplayd to provision with Apple's GSA servers; findmy
# signs in to an Apple ID through AuthKit/akd and lists the account's Find My devices and people, entitled
# with what AuthKit asks of its clients.
$(BIN)/anisette $(BIN)/findmy: authkit.h private.h authkit.entitlements
$(BIN)/anisette $(BIN)/findmy: ENTITLEMENTS = authkit.entitlements
$(BIN)/findmy: appleid.h
# imessage also registers with identityservicesd and sends through it, as Messages is entitled to.
$(BIN)/imessage: authkit.h private.h appleid.h gzip.h imessage.entitlements
$(BIN)/imessage: ENTITLEMENTS = imessage.entitlements
$(BIN)/imessage: LIBS = -lz
# icloudmessages reads Messages in iCloud from CloudKit, entitled to its container and its keys' service as
# Messages' daemon is, and to sign in to iCloud as System Settings is.
$(BIN)/icloudmessages: authkit.h private.h appleid.h icloud.h gzip.h icloudmessages.entitlements
$(BIN)/icloudmessages: ENTITLEMENTS = icloudmessages.entitlements
$(BIN)/icloudmessages: LIBS = -framework CloudKit -lz
# These read other apps' containers, which CloudKit lets them ask for by the app's name.
ICLOUDAPPS = $(addprefix $(BIN)/,icloudnotes icloudreminders icloudphotos iclouddrive icloudtabs)
$(ICLOUDAPPS): authkit.h private.h appleid.h icloud.h icloudapps.entitlements
$(ICLOUDAPPS): ENTITLEMENTS = icloudapps.entitlements
$(ICLOUDAPPS): LIBS = -framework CloudKit
# icloudpasswords asks the keychain, entitled to the access groups Passwords keeps its items in.
$(BIN)/icloudpasswords: authkit.h private.h appleid.h icloud.h icloudpasswords.entitlements
$(BIN)/icloudpasswords: ENTITLEMENTS = icloudpasswords.entitlements
$(BIN)/icloudpasswords: LIBS = -framework CloudKit -framework Security
# icloudcontacts and icloudcalendar ask the account's own servers.
$(BIN)/icloudcontacts $(BIN)/icloudcalendar: authkit.h private.h appleid.h icloud.h dav.h icloudapps.entitlements
$(BIN)/icloudcontacts $(BIN)/icloudcalendar: ENTITLEMENTS = icloudapps.entitlements
$(BIN)/icloudcontacts: LIBS = -framework CloudKit -framework Contacts
$(BIN)/icloudcalendar: LIBS = -framework CloudKit

# idslookup asks identityservicesd whether handles are registered with IDS, entitled as Messages is to.
$(BIN)/idslookup: private.h idslookup.entitlements
comma = ,
# What the IDS and iCloud examples ask a run to load into Apple's daemons (--hook), as the system's
# programs are: arm64e, which is what a Mac runs them as.
$(BIN)/ids-hooks.dylib $(BIN)/cdp-hooks.dylib: $(BIN)/%.dylib: %.m | $(BIN)
	$(XCRUN) clang $(filter-out -Wl$(comma)-no_fixup_chains,$(subst -arch arm64,-arch arm64e,$(TARGET))) -dynamiclib -fobjc-arc -framework Foundation -framework CoreGraphics -o $@ $<
	codesign -s - -f $@

# Swift concurrency is part of the system from macOS 12 and iOS 15.
$(BIN)/swiftasync: swiftasync.swift | $(BIN)
	$(XCRUN) swiftc -target $(ASYNC_TARGET) -O -parse-as-library -Xlinker -no_fixup_chains -o $@ $<
