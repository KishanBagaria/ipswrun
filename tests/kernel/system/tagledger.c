// Follow a named memory object while it has a map, an entry port, or
// both. All ownership calls use the current task or leave it unchanged.
#include <mach/mach.h>
#include <mach/memory_entry.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct entry_v2 {
	struct entry base;
	int64_t peak, reserved[4];
};
struct sample {
	int64_t internal, alternate, credit, debit, tagged, excluded, media, graphics, neural;
};

static int sample(struct sample *s) {
	struct entry v1[46];
	struct entry_v2 v2[46];
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 1;
	int n = 46;
	if (syscall(373, 1, getpid(), v1, &n) || n != 46) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != 46) return 1;
	for (int i = 24; i < n; i++) {
		struct entry a = v1[i], b = v2[i].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit || a.limit != INT64_MAX || b.limit != INT64_MAX ||
		    a.period || b.period || (i != 44 && (a.debit || v2[i].peak != -1))) return 1;
	}
	// TASK_VM_INFO has dedicated fields for the specialist tags, but
	// the default tag is only visible in the ledger.
	if (vm.phys_footprint != v2[13].base.balance ||
	    vm.ledger_tag_network_nonvolatile != v1[29].balance ||
	    vm.ledger_tag_media_footprint != v1[33].balance ||
	    vm.ledger_tag_graphics_footprint != v1[37].balance ||
	    vm.ledger_tag_neural_footprint != v1[41].balance ||
	    vm.ledger_tag_neural_nofootprint_total != v1[44].balance ||
	    vm.ledger_tag_neural_nofootprint_peak != v2[44].peak ||
	    vm.ledger_swapins != v1[45].balance) return 1;
	*s = (struct sample){v1[5].balance, v1[10].balance, v1[13].credit, v1[13].debit,
	    v1[25].balance, v1[24].balance, v1[33].balance, v1[37].balance, v1[41].balance};
	return 0;
}

static const struct {
	const char *name;
	int self, tag, flags;
} changes[] = {
	{"default", 1, 1, 0}, {"media", 1, 3, 0}, {"graphics", 0, 4, 0}, {"neural", 1, 5, 0},
	{"unchanged", 0, -1, 0}, {"network", 1, 2, 0}, {"zero", 1, 0, 0}, {"invalid", 0, 6, 0},
	{"excluded", 1, 1, 1}, {"debug", 1, 1, 2}, {"invalid flag", 1, 1, 4}, {"restore", 0, 1, 0},
};
enum {changes_count = sizeof changes / sizeof changes[0]};
struct result {
	struct sample life[6], tag[changes_count];
	int before, status[changes_count];
};

static int trial(mach_vm_address_t addr, size_t len, int tagged, int port_first, struct result *out) {
	mach_port_t me = mach_task_self(), entry;
	memory_object_size_t size = len;
	vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
	int flags = MAP_MEM_NAMED_CREATE | (tagged ? MAP_MEM_LEDGER_TAGGED : 0);
	if (sample(&out->life[0])) return 1;
	if (mach_make_memory_entry_64(me, &size, 0, rw | flags, &entry, MACH_PORT_NULL)) return 2;
	out->before = mach_memory_entry_ownership(entry, me, VM_LEDGER_TAG_DEFAULT, 0);
	if (sample(&out->life[1])) return 3;
	if (mach_vm_map(me, &addr, len, 0, VM_FLAGS_FIXED, entry, 0, FALSE, rw, rw, VM_INHERIT_NONE)) return 4;
	if (sample(&out->life[2])) return 5;
	for (size_t i = 0; i < len; i += getpagesize()) *(volatile char *)(addr + i) = 1;
	if (sample(&out->life[3])) return 6;
	if (tagged && !port_first) {
		for (int i = 0; i < changes_count; i++) {
			out->status[i] = mach_memory_entry_ownership(entry, changes[i].self ? me : MACH_PORT_NULL,
			    changes[i].tag, changes[i].flags);
			if (sample(&out->tag[i])) return 7;
		}
	}
	for (int i = 0; i < 2; i++) {
		int kr = port_first != i ? mach_port_deallocate(me, entry) : mach_vm_deallocate(me, addr, len);
		if (kr || sample(&out->life[4 + i])) return 8;
	}
	return 0;
}

static void delta(struct sample a, struct sample b) {
	printf(" internal %lld alt %lld footprint +%lld -%lld tagged %lld excluded %lld media %lld graphics %lld neural %lld\n",
	    b.internal - a.internal, b.alternate - a.alternate, b.credit - a.credit, b.debit - a.debit,
	    b.tagged - a.tagged, b.excluded - a.excluded, b.media - a.media, b.graphics - a.graphics, b.neural - a.neural);
}

int main(void) {
	size_t pg = getpagesize(), len = 4 * pg;
	mach_port_t me = mach_task_self();
	// Keep the translation tables resident across mapping changes.
	mach_vm_address_t base = 0;
	if (mach_vm_allocate(me, &base, len + 2 * pg, VM_FLAGS_ANYWHERE)) return 10;
	if (mach_vm_deallocate(me, base + pg, len)) return 11;
	*(volatile char *)base = 1;
	*(volatile char *)(base + pg + len) = 1;
	struct result r[3] = {0};
	for (int pass = 0; pass < 2; pass++) {
		for (int i = 0; i < 3; i++) {
			int error = trial(base + pg, len, i != 0, i == 2, &r[i]);
			if (error) return error;
		}
	}
	if (mach_vm_deallocate(me, base, pg) || mach_vm_deallocate(me, base + pg + len, pg)) return 12;
	for (int i = 0; i < 3; i++) {
		printf("%s before map %d\n", i ? "tagged" : "plain", r[i].before);
		struct sample *s = r[i].life;
		printf("create"); delta(s[0], s[1]);
		printf("map"); delta(s[1], s[2]);
		printf("write"); delta(s[2], s[3]);
		struct sample prev = s[3];
		if (i == 1) {
			for (int j = 0; j < changes_count; j++) {
				printf("%s %d", changes[j].name, r[i].status[j]);
				delta(prev, r[i].tag[j]);
				prev = r[i].tag[j];
			}
		}
		printf("%s", i == 2 ? "drop" : "unmap"); delta(prev, s[4]);
		printf("%s", i == 2 ? "unmap" : "drop"); delta(s[4], s[5]);
	}
	return 0;
}
