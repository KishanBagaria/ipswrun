#!/usr/bin/env python3
"""score.py <results dir> [native.tsv [constraints.txt]]: classifies how each run of a
`run.sh binaries` survey ended and, given native.pl's endings on a real Mac, compares the two.

Endings: wait (timed out, or every thread waiting: the same ending as a native timeout),
exit N (a signal N as 128+N, as a shell reports it), trap (a kext fault or panic, or a trap in
the guest), abort (abort_with_payload). A run that asked for a call the emulator does not
implement is counted as missing. Traps and aborts are also counted by cause: the diagnostic
without its addresses and, for a kext fault, where in the kernelcache it was and the first kernel
function with a name it was reached from; for a trap, what the program said as it ended itself.
constraints.txt lists the paths AMFI's launch constraints killed natively (see native.pl).
Programs set aside on 2026-12-06 are not compared. Writes scored.tsv (path, ending, native
ending, verdict, diagnostic) into the results directory."""
import collections, os, re, sys

results = sys.argv[1]
native = {}
if len(sys.argv) > 2:
    for line in open(sys.argv[2]):
        path, _, end = line.rstrip('\n').partition('\t')
        native[path] = end.replace('timeout', 'wait')
constrained = set(open(sys.argv[3]).read().split()) if len(sys.argv) > 3 else set()

# No arm64 slice, or a baseline that differs only because of the measuring machine: it is a VM, its
# volume already had mobileactivationd's folders, and it gave vim a file for its errors, where a
# Mac's vim waits too with the pipe run.sh gives it.
aside = {'displaypolicyd', 'generativelearningd', 'smcupdater', 'AppleQEMUGuestAgent', 'lightsoutmanagementd',
         'mobileactivationd', 'vim'}


def ending(text):
    lines = [l for l in text.splitlines() if l.startswith('ipswrun: ')]
    last = (lines or [''])[-1]
    missing = any(': not implemented' in l for l in lines)
    for l in lines:
        if 'abort_with_payload' in l:
            return 'abort', l, missing
    for l in lines:
        if re.search(r'timed out|nothing left to run', l):
            return 'wait', l, missing
    for l in lines:
        if re.search(r'kext |panic|unmapped|a trap at', l):
            return 'trap', l, missing
    return status(text), last, missing


def cause(text, why):
    """What a trap or abort ended in, the same for every run that ended in it."""
    # Addresses go, but for a kext's where in the kernelcache it was, unslid.
    key = re.sub(r'\+0x[0-9a-f]+|\(pid \d+\)', '', why)
    key = re.sub(r'0x[0-9a-f]+(?: \(orig (0x[0-9a-f]+)\))?', lambda m: m.group(1) or 'X', key)
    if why.startswith('ipswrun: kext '):
        # The first kernel function with a name it was called from.
        frame = FRAME.search(text, text.find(why))
        if frame:
            key += f', called from {frame.group(1)}'
    elif why.startswith('ipswrun: a trap at'):
        # The last thing the program said as it ended itself, if it said anything: a message to a
        # line under the image that left it, its further lines indented more.
        said = re.search(r'ended by signal \d+\n((?:  .*\n)+)', text)
        lines = [l.split(': ', 1)[1] for l in said.group(1).splitlines() if not l.startswith('    ')] if said else []
        lines = [l for l in lines if not l.startswith('Abort Cause ')]
        if lines: # without the folder it was built in
            key += ': ' + re.sub(r'0x[0-9a-f]+', 'X', re.sub(r'^/\S*/Sources/', '', lines[-1]))[:100]
    return key


FRAME = re.compile(r'^    #\d+: 0x[0-9a-f]+ \((?!orig )([^+)]+)', re.M)


def same(guest, real):
    if guest == real:
        return True
    return real.startswith('signal ') and guest == f'exit {128 + int(real.split()[1])}'


def status(text):
    """The run's exit status. Guest output need not end in a newline, so it can follow it on the same line."""
    m = re.search(r'survey-exit: (\d+)\n?\Z', text)
    return f'exit {m.group(1)}' if m else 'unknown'


endings, diffs, causes, rows = collections.Counter(), collections.Counter(), collections.Counter(), []
for i, line in enumerate(open(os.path.join(results, 'binaries.tsv')), 1):
    path = line.split('\t')[0].strip()
    name = os.path.basename(path)
    try:
        text = open(os.path.join(results, 'logs', f'{i}_{name}.log'), errors='replace').read()
    except FileNotFoundError:
        text = ''
    end, why, missing = ending(text)
    endings['missing' if missing and end.startswith('exit') else end.split()[0]] += 1
    if end in ('trap', 'abort'):
        causes[cause(text, why)] += 1
    real = native.get(path)
    if name in aside:
        verdict = 'aside'
    elif real is None:
        verdict = 'no native run'
    elif same(end, real) or end == 'trap' and real == 'signal 5' and status(text) == 'exit 133': # a trap of the guest's own
        verdict = 'same'
    elif path in constrained:
        verdict = 'launch constraint'
    elif missing:
        verdict = 'missing call'
    elif end.split()[0] != real.split()[0]:
        verdict = f'{end.split()[0]} vs {real.split()[0]}'
    else:
        verdict = 'different status'
    if verdict not in ('aside', 'no native run', 'same'):
        diffs[verdict] += 1
    rows.append((path, end, real or '-', verdict, why[:200]))

with open(os.path.join(results, 'scored.tsv'), 'w') as out:
    out.writelines('\t'.join(r) + '\n' for r in rows)
print('endings:', ', '.join(f'{n} {k}' for k, n in endings.most_common()))
print('traps and aborts by cause:')
for k, n in causes.most_common():
    print(f'{n:5d}  {k[:200]}')
if native:
    compared = sum(1 for r in rows if r[3] not in ('aside', 'no native run'))
    print(f'{sum(diffs.values())} of {compared} end differently:',
          ', '.join(f'{n} {k}' for k, n in diffs.most_common()))
