extern int mach_eventlink_create(mach_port_t, unsigned, mach_port_t *);
extern int mach_eventlink_destroy(mach_port_t);
extern int mach_eventlink_associate(mach_port_t, mach_port_t, uint64_t, uint64_t, uint64_t, uint64_t, unsigned);
extern int mach_eventlink_disassociate(mach_port_t, unsigned);
extern int mach_eventlink_signal(mach_port_t, uint64_t);
extern int mach_eventlink_wait_until(mach_port_t, uint64_t *, unsigned, unsigned, uint64_t);
extern int mach_eventlink_signal_wait_until(mach_port_t, uint64_t *, uint64_t, unsigned, unsigned, uint64_t);
