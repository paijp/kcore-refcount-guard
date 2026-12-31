# kcore-refcount-guard

**Status: experimental, no long-term use yet.** Tried on 2026-12-31 on Rocky
Linux 10.3 (6.12.0-264.29.1.el10_3, x86_64). No exploit has been run against it.

Reads the reference count of every page of memory once a second and tries to reboot
the machine before one overflows. By default it only reports (`MODE=watch`).

## Changes

- **v0.2.0** (2026-12-31)
  - `LIMIT` is 100 million by default, was 1000 million. **After an update set it
    yourself**: `make set LIMIT=100000000`. The settings are kept as they are.
  - Scans 20 times as often once a count passes a tenth of `WARN`.
  - Goes on watching while it saves to disk, and reboots at once if the count is
    still rising fast.
  - A part that cannot be read, or nothing but zeros, is an error now, not a 0.
  - Impossible settings are refused. Each kind of alert is mailed at most hourly.
- **v0.1.0** (2026-12-30): first release.

## Why

The kernel counts how many users a page of memory has. If a bug lets someone
raise the count beyond 2147483647, it wraps around. In the end the kernel can
free memory that is still in use, which may crash the machine or give an attacker
more rights. CVE-2026-161618 (`net: skbuff: limit folio refcount when rearranging
skb frags`) is such a bug: places in the network code raised the count
without checking the limit. CVE-2026-143558 and CVE-2026-143559 are of the same kind. Rocky Linux 10 had no fix for it on 2026-12-30, and no
workaround is given.

The increments are inlined, so there is nothing to hook. But the counts can be
read from outside, and an attack has to pass through values that never occur
normally: on our machines the largest count was between 30 and 3000.

This is **not a fix**. Update the kernel when your distribution has one.

## What it does

| Largest or smallest count | `MODE=watch` | `MODE=reboot` |
|---|---|---|
| 10 million or more (`WARN`) | log and mail | log and mail |
| 100 million or more (`LIMIT`) | log and mail | save to disk for at most 3 seconds, or less if the count is still rising fast, then reboot |
| negative (it has overflowed) | log and mail | reboot at once, without saving: memory may be corrupt |

- It acts only if a second scan right after the first one says the same.
- The reboot is immediate (`sysrq`): services are not stopped, and data that is not
  on the disk yet is lost. After it, the log and a mail say why, except for a
  negative count, where only "went down without a normal shutdown" is known.
- If the values look wrong already when it starts, it does not reboot but stops
  watching and says so (`NOT WATCHING`). Otherwise a kernel that it misreads
  could cause endless reboots.

## Cost

One scan took about 5 ms on a machine with 2 GB of memory and 2 ms with 512 MB. Once
a second this was about 0.2 % of one CPU (512 MB machine) and 7 MB of memory. The
time grows with the memory of the machine.

## Use (as root on the host)

```
make test
make check                # one scan: can this kernel be watched?
make install              # build and start, only reporting
make log
make set MAILTO=you@example.com     # needs /usr/sbin/sendmail
make set MODE=reboot      # after some days of watching
make uninstall
```

Building needs Go, and takes long on a small machine. The binary has no
dependencies: build it elsewhere, copy the whole directory, and `make install`
uses the binary as long as it is newer than the source.

To try it, set `WARN=2500 LIMIT=5000` and map one page of a file 20000 times in one process.
**With `MODE=reboot` this reboots the machine.** Set both back afterwards.

## Limits

- **Someone with an account on the machine may be able to cause a reboot on
  purpose**, by raising a count to `LIMIT` without any bug. That is the price for not
  letting it overflow.
- **It may be too late.** Between two scans it is blind. An ordinary reference needs at
  least 8 bytes somewhere, so 2 billion of them need 16 GB. But pinning a page for
  direct I/O adds 1024 at once and needs far less memory; how fast that can go was
  not measured.
- A negative count can also come from another bug that lowers a count too often.
  With `MODE=reboot` that reboots too.
- If a count is over `LIMIT` already when it starts, it does not watch at all.
- Whoever can cause a reboot can do it again after the reboot.
- Memory added while it runs is not watched.
- Mail was tried with postfix only. The service may write to postfix's queue and to
  nothing else, so other mail programs probably fail.
- Only the counts of memory pages are watched. Other counters in the kernel are not.
- A negative count was tested only in the unit tests, not on a real machine.
- x86_64 only. Needs `/proc/kcore`, `/sys/kernel/btf/vmlinux`, and no kernel lockdown
  in confidentiality mode.
- `/proc/kcore` gives access to all of the kernel's memory. Only root on the host can
  read it, so this runs as root, with three capabilities. It takes no input
  but its configuration, and never prints addresses or contents of memory.

Developed with the help of an AI assistant (Claude). Use it at your own risk.

## License

GPL-2.0
