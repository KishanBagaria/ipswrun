#!/usr/bin/perl
# native.pl <list> <timeout> <jobs>: runs each path in <list> (the binaries.tsv of a
# `run.sh binaries` survey; first tab field) with no arguments, stdin from /dev/null and output
# discarded, and prints "path\tending" where ending is exit N, signal N or timeout. Run it in a
# macOS virtual machine, never on the measuring Mac: it starts every daemon in /usr/libexec.
# With SIP on, AMFI kills a program its launch constraints forbid this parent from starting;
# list those for score.py from the machine's log afterwards:
#   sudo log show --last 4h --predicate 'eventMessage CONTAINS "Launch Constraint Violation"' |
#     grep -oE 'launching proc\[[^]]*\]: [^,]+' | sed -E 's/.*\]: //' | sort -u
use strict; use warnings;
my ($list, $limit, $jobs) = @ARGV;
open my $fh, '<', $list or die "$list: $!";
my @paths = map { chomp; (split /\t/)[0] } <$fh>;
$| = 1;
my $running = 0;
for my $p (@paths) {
	while ($running >= $jobs) { wait; $running-- }
	my $pid = fork // die;
	if (!$pid) {
		setpgrp(0, 0);
		my $c = fork // die;
		if (!$c) {
			open STDIN, '<', '/dev/null';
			open STDOUT, '>', '/dev/null';
			open STDERR, '>&', \*STDOUT;
			exec $p; exit 127;
		}
		my $end;
		eval {
			local $SIG{ALRM} = sub { die "timeout\n" };
			alarm $limit;
			waitpid($c, 0);
			alarm 0;
			my $st = $?;
			$end = ($st & 127) ? 'signal ' . ($st & 127) : 'exit ' . ($st >> 8);
		};
		$end //= 'timeout';
		print "$p\t$end\n";
		kill 'KILL', -$$ if $end eq 'timeout';
		exit 0;
	}
	$running++;
}
1 while wait > 0;
