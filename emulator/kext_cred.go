package emulator

import "slices"

// Credentials (kauth_cred_t) as kexts see them: a credential is what a process acts as when it
// is taken, and does not change after; a kext holds it by reference and reads its ids only
// through the kernel's functions. The host's are tokens, as its procs are, each with the ids it
// was made with, and with a MAC label where AMFI reads one (cr_label, read in its own code): the
// label's slots are the host's (mac_label_get, mac_label_set), and AMFI's holds the
// entitlements AMFI makes of the process's signature (OSEntitlements::withEntitlements of its
// DER entitlements, put in the slot amfi_cslot_set would), as AMFI's exec hook does.

type kextCred struct {
	uid, gid     uint32 // effective
	ids          otherIDs
	refs         int
	label        uint64
	entitlements uint64 // the OSEntitlements AMFI made for the label (its dictionary on macOS 11), if any
	der          uint64 // the DER the entitlements were made of, which they read in place, as long as they are
	audit        uint64 // the audit session it points to (cr_audit.as_aia_p)
	auditSession uint32
	auditMasks   [2]uint32
}

const amfiBundle = "com.apple.driver.AppleMobileFileIntegrity"

// amfiWithEntitlements is how AMFI makes its class of entitlements, which macOS 11's has not.
const amfiWithEntitlements = "__ZN14OSEntitlements16withEntitlementsEPKhm"

func (k *kextHost) newCred(p *Process) uint64 {
	off, labeled := k.credLabelOffset()
	c := k.mallocZero(max(0x100, off+24)) // to the end of cr_audit
	// kauth_cred_init uses a zeroed set of IDs for vfs_context0.
	// bsd_init gives that credential to kernproc.
	cred := &kextCred{refs: 1}
	if p != nil {
		cred.uid, cred.gid, cred.ids = p.uid, p.gid, p.ids()
		cred.auditSession, cred.auditMasks = p.auditSessionOf(), p.auditMasks
	}
	k.creds[c] = cred
	if labeled {
		cred.label = k.mallocZero(0x40)
		k.labels[cred.label] = map[uint32]uint64{}
		k.write(c+off, le64(cred.label))
		if p != nil {
			cred.entitlements, cred.der = k.labelEntitlements(p, cred.label)
		}
		cred.audit = k.credAudit(p, c+off+8)
	}
	return c
}

// credAudit puts in a credential its audit data (cr_audit), which the kernel's struct ucred has
// right after the label and kexts read in their own code (AppleKeyStore's session user): the
// session the process is in (as_aia_p, an auditinfo_addr, as getaudit_addr copies it out: its
// user, terminal, number and flags) and the process's own masks (as_mask). The session's own
// masks, which nothing reads back, are left as none.
func (k *kextHost) credAudit(p *Process, at uint64) uint64 {
	// limit(unmeasured): kernproc uses audit_default_se from audit_session.c. Native auditon(A_GETPINFO_ADDR) for PID 0 requires privilege.
	var session uint32
	var masks [2]uint32
	info := &auditInfo{auid: ^uint32(0), kind: 4}
	if p != nil {
		session, masks = p.auditSessionOf(), p.auditMasks
		info = p.m.auditInfoOf(session)
		if info == nil {
			stopKind(StopUnimplemented, "kext host: a credential of %s, whose audit session %d the host does not know", p.name, session)
		}
	}
	aia := k.mallocZero(48)
	k.write(aia, append(le32(info.auid, 0, 0, info.port, info.kind, info.addr[0], info.addr[1], info.addr[2], info.addr[3], session), le64(info.flags)...))
	k.write(at, le64(aia))
	k.write(at+8, le32(masks[0], masks[1]))
	return aia
}

// credLabelOffset is where in a credential AMFI reads its label: the first load from the
// credential in getOSEntitlements(ucred), getEntitlements(ucred) before it.
func (k *kextHost) credLabelOffset() (uint64, bool) {
	if k.credLabelRead {
		return k.credLabelAt, k.credLabelAt != 0
	}
	k.credLabelRead = true
	fn := k.symByName["__Z17getOSEntitlementsP5ucred"]
	if fn == 0 {
		fn = k.symByName["__Z15getEntitlementsP5ucred"] // macOS before 15.6
	}
	for i := 0; fn != 0 && i < 16 && k.credLabelAt == 0; i++ {
		switch w := k.u32(fn + uint64(i*4)); {
		case w&0xFFC003E0 == 0xF9400000: // ldr xt, [x0, #imm]
			k.credLabelAt = uint64(w>>10&0xFFF) * 8
		case w&0xFFE00FE0 == 0xF8400C00: // ldr xt, [x0, #simm]!
			k.credLabelAt = uint64(int64(int32(w<<11) >> 23))
		}
	}
	return k.credLabelAt, k.credLabelAt != 0
}

// startAMFI starts AMFI's driver, which has started before any process runs (it waits only for
// IOBSD); its start makes the zone of the entitlements it keeps.
func (k *kextHost) startAMFI(p *Process) {
	if k.m == nil {
		return
	}
	if info := k.m.bundleInfo(); info != nil {
		for _, pers := range info.personalities {
			if pers.bundle == amfiBundle && k.drivers[pers.class] == 0 {
				k.m.startDriverOf(p, pers.class)
			}
		}
	}
}

// amfiFor has AMFI loaded and started before the kernel's own code is given a process to ask
// of, where IOKit is brought up as the kernel does (bootsIOKit): what the kernel asks of a
// process's entitlements there it asks through the table AMFI hands it when it loads
// (amfi_interface_register), which it does not look for being there, AMFI being in every
// kernel before the first process. Elsewhere AMFI is loaded when a kext that needs it is.
func (k *kextHost) amfiFor(p *Process) {
	if p == nil || k.amfiAsked || !k.bootsIOKit() {
		return
	}
	k.amfiAsked = true
	if info := k.m.bundleInfo(); info == nil || !slices.ContainsFunc(info.personalities, func(pers kextPersonality) bool { return pers.bundle == amfiBundle }) {
		return // a kernelcache without it
	}
	saved := k.saveRegs()
	defer k.restoreRegs(saved)
	if err := k.loadBundle(amfiBundle, 0); err != nil {
		stopKind(StopUnimplemented, "kext host: loading AMFI, which the kernel asks of %s's entitlements: %v", p.name, err)
	}
	k.startAMFI(p)
}

// labelEntitlements puts in AMFI's slot of the label the entitlements AMFI makes of the
// process's signature, when AMFI is loaded, and says too where the DER they were made of is:
// AMFI's entitlements read it where it is (CoreEntitlements' query context is of the bytes it
// was given), as a Mac's read the code signature's blob, which is let go only after them.
// Scribbled over after the entitlements were made, a process's entitlements are not found
// (dscl's authentication through opendirectoryd fails, eDSAuthMethodNotSupported); let go at
// once, the memory is the next allocation's by the time AMFI reads them.
func (k *kextHost) labelEntitlements(p *Process, label uint64) (entitlements, der uint64) {
	with, slot := k.symByName[amfiWithEntitlements], k.symByName["_amfi_mac_slot"]
	if !k.inited[amfiBundle] {
		return 0, 0
	}
	// An AMFI with a class of entitlements and no withEntitlements (macOS 15.0's) makes them
	// only of a signature it has validated (OSEntitlements::withValidationResult), and reads
	// the slot as that class: a dictionary there is not what it reads.
	if xml := k.symByName["__Z16OSUnserializeXMLPKcmPP8OSString"]; with == 0 && k.symByName["__ZTV14OSEntitlements"] == 0 && slot != 0 && xml != 0 {
		return k.labelEntitlementsList(p, label, xml, k.u32(slot)), 0
	}
	if with == 0 || slot == 0 {
		if k.isIOS || p.entitlements != "" || len(p.entitlementsDER) != 0 {
			stopKind(StopUnimplemented, "kext host: how AMFI makes entitlements of DER (OSEntitlements::withEntitlements) was not found, and %s's are asked for", p.name)
		}
		return 0, 0
	}
	k.startAMFI(p)
	if len(p.entitlementsDER) == 0 {
		if p.entitlements != "" {
			stopKind(StopUnimplemented, "kext host: AMFI is to have the entitlements of %s, whose signature has them only as a property list (AMFI's transmutation)", p.name)
		}
		return 0, 0
	}
	der = k.malloc(uint64(len(p.entitlementsDER)))
	k.write(der, p.entitlementsDER)
	obj := k.call(with, der, uint64(len(p.entitlementsDER)))
	if obj == 0 {
		k.free(der)
		stopKind(StopUnimplemented, "kext host: AMFI made no entitlements of %s's signature", p.name)
	}
	k.labels[label][k.u32(slot)] = obj // amfi_cslot_set
	return obj, der
}

// labelEntitlementsList is labelEntitlements where AMFI has no class of its own for entitlements
// (macOS 11): the slot then holds the dictionary that the kernel's OSUnserializeXML makes of the
// signature's property list, and AMFI reads it in the label itself (getEntitlements(ucred): the
// slots are after the label's flags).
func (k *kextHost) labelEntitlementsList(p *Process, label, unserialize uint64, slot uint32) uint64 {
	k.startAMFI(p)
	if p.entitlements == "" {
		if len(p.entitlementsDER) != 0 {
			stopKind(StopUnimplemented, "kext host: AMFI is to have the entitlements of %s, whose signature has them only as DER", p.name)
		}
		return 0
	}
	text := append([]byte(p.entitlements), 0)
	at := k.malloc(uint64(len(text)))
	k.write(at, text)
	obj := k.call(unserialize, at, uint64(len(text)), 0)
	k.free(at)
	if obj == 0 {
		stopKind(StopUnimplemented, "kext host: the kernel made no dictionary of the entitlements of %s's signature", p.name)
	}
	k.labels[label][slot] = obj
	k.write(label+8+8*uint64(slot), le64(obj))
	return obj
}

func (k *kextHost) cred(at uint64, what string) *kextCred {
	c := k.creds[at]
	if c == nil {
		stopKind(StopUnimplemented, "kext %s of a credential the host did not make (%#x)\n%s", what, at, k.backtrace())
	}
	return c
}

func (k *kextHost) installCredKPIs() {
	if k.creds == nil { // not again as another bundle's names are installed
		k.creds, k.procCred, k.labels = map[uint64]*kextCred{}, map[*Process]uint64{}, map[uint64]map[uint32]uint64{}
	}
	k.patchSymbol("_mac_label_get", kpiMacLabelGet)
	k.patchSymbol("_mac_label_set", kpiMacLabelSet)
	k.patchSymbol("_kauth_cred_proc_ref", kpiKauthCredProcRef)
	k.patchSymbol("_kauth_cred_get_with_ref", kpiKauthCredGetWithRef)
	k.patchSymbol("_kauth_cred_ref", kpiKauthCredRef)
	k.patchSymbol("_kauth_cred_unref", kpiKauthCredUnref)
	k.patchSymbol("_kauth_cred_getuid", kpiKauthCredGetUID)
	k.patchSymbol("_kauth_cred_getruid", kpiKauthCredGetRUID)
	k.patchSymbol("_kauth_cred_getsvuid", kpiKauthCredGetSVUID)
	k.patchSymbol("_kauth_cred_getgid", kpiKauthCredGetGID)
	k.patchSymbol("_kauth_cred_getrgid", kpiKauthCredGetRGID)
	k.patchSymbol("_kauth_cred_getsvgid", kpiKauthCredGetSVGID)
	k.patchSymbol("_kauth_cred_issuser", kpiKauthCredIsSuser)
}

func (k *kextHost) labelFor(name string) map[uint32]uint64 {
	l := k.labels[k.x(0)]
	if l == nil {
		stopKind(StopUnimplemented, "kext %s of a label the host did not make (%#x)\n%s", name, k.x(0), k.backtrace())
	}
	return l
}

// mac_label_get(label, slot) of the host's labels.
func kpiMacLabelGet(k *kextHost) {
	k.setX(0, k.labelFor("mac_label_get")[uint32(k.x(1))])
}

// mac_label_set(label, slot, value) of the host's labels.
func kpiMacLabelSet(k *kextHost) {
	k.labelFor("mac_label_set")[uint32(k.x(1))] = k.x(2)
	k.setX(0, 0)
}

// credFor returns a retained reference to p's current credential (proc->p_ucred), keeping one
// reference on the process itself so callers that borrow from cr_label after unref (as AMFI's
// getOSEntitlements(proc) does) still see a live object while p runs.
func (k *kextHost) credFor(p *Process) uint64 {
	if p == nil {
		if k.kernelCred == 0 {
			k.kernelCred = k.newCred(nil)
		}
		k.creds[k.kernelCred].refs++
		return k.kernelCred
	}
	ids := p.ids()
	session := p.auditSessionOf()
	if at := k.procCred[p]; at != 0 {
		if c := k.creds[at]; c != nil && c.uid == p.uid && c.gid == p.gid && c.ids == ids &&
			c.auditSession == session && c.auditMasks == p.auditMasks &&
			!(c.entitlements == 0 && k.inited[amfiBundle] && (len(p.entitlementsDER) > 0 || p.entitlements != "")) {
			c.refs++
			return at
		}
		delete(k.procCred, p)
		k.unrefCred(at)
	}
	at := k.newCred(p)
	if at == 0 {
		return 0
	}
	if k.procCred == nil {
		k.procCred = map[*Process]uint64{}
	}
	k.procCred[p] = at
	k.creds[at].refs++
	return at
}

// kauth_cred_proc_ref(proc): the process's credential, with a reference.
func kpiKauthCredProcRef(k *kextHost) {
	k.setX(0, k.credFor(k.processArg("kauth_cred_proc_ref")))
}

// kauth_cred_get_with_ref(): the calling thread's, with a reference.
func kpiKauthCredGetWithRef(k *kextHost) {
	k.setX(0, k.credFor(k.currentProcess()))
}

func kpiKauthCredRef(k *kextHost) {
	k.cred(k.x(0), "kauth_cred_ref").refs++
	k.setX(0, 0)
}

func (k *kextHost) unrefCred(at uint64) {
	c := k.cred(at, "kauth_cred_unref")
	if c.refs--; c.refs == 0 {
		if c.label != 0 {
			// The entitlements are made invalid before they are let go, as the kernel has
			// AMFI do when the signature they were made of goes (OSEntitlementsBridge_invalidateEntitlements).
			// The dictionary of an AMFI with no class for them (labelEntitlementsList) is only let go.
			if c.entitlements != 0 && k.symByName[amfiWithEntitlements] != 0 {
				invalidate := k.symByName["__ZN14OSEntitlements22invalidateEntitlementsEv"]
				if invalidate == 0 {
					stopKind(StopUnimplemented, "kext host: AMFI's entitlements are to be let go, and OSEntitlements::invalidateEntitlements is not found")
				}
				k.call(invalidate, c.entitlements)
			}
			for _, v := range k.labels[c.label] {
				k.releaseOSObject(v)
			}
			delete(k.labels, c.label)
			k.free(c.label)
		}
		if c.der != 0 {
			k.free(c.der)
		}
		if c.audit != 0 {
			k.free(c.audit)
		}
		delete(k.creds, at)
		k.free(at)
	}
}

// kauth_cred_unref(kauth_cred_t *credp): the reference is let go and *credp made NOCRED.
func kpiKauthCredUnref(k *kextHost) {
	k.unrefCred(k.u64(k.x(0)))
	k.write(k.x(0), le64(0))
	k.setX(0, 0)
}

func kpiKauthCredGetUID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getuid").uid))
}
func kpiKauthCredGetRUID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getruid").ids.ruid))
}
func kpiKauthCredGetSVUID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getsvuid").ids.svuid))
}
func kpiKauthCredGetGID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getgid").gid))
}
func kpiKauthCredGetRGID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getrgid").ids.rgid))
}
func kpiKauthCredGetSVGID(k *kextHost) {
	k.setX(0, uint64(k.cred(k.x(0), "kauth_cred_getsvgid").ids.svgid))
}

// kauth_cred_issuser: whether it acts as root.
func kpiKauthCredIsSuser(k *kextHost) {
	k.setX(0, uint64(truth(k.cred(k.x(0), "kauth_cred_issuser").uid == 0)))
}
