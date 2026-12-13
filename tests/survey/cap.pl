# Keep the beginning and the final diagnostics of a binary survey run.
# Drain even a single endless line (codecctl), so the runner sees no SIGPIPE.
use strict;
use warnings;

# Leave room for the omission marker and survey-exit line.
my $half = 999_960;
my $head = '';
my $tail = '';
my $dropped = 0;
while (1) {
	my $n = sysread STDIN, my $buf, 65536;
	die "read survey output: $!" unless defined $n;
	last unless $n;
	if (length($head) < $half) {
		$head .= substr($buf, 0, $half - length($head), '');
	}
	$tail .= $buf;
	if (length($tail) > $half) {
		$dropped += length($tail) - $half;
		substr($tail, 0, length($tail) - $half, '');
	}
}
$head .= "\n[$dropped bytes omitted]\n" if $dropped;
$head .= $tail;
# A prompt without a newline can hide the first diagnostic from awk.
$head =~ s/(?<=[^\n])ipswrun: /\nipswrun: /;
print $head or die "write survey output: $!";
close STDOUT or die "write survey output: $!";
