//go:build linux && amd64

// kcore-refcount-guard watches the reference count of every page of memory
// through /proc/kcore and reboots before (or right after) one overflows.
// Standard library only. It takes no input from outside.
package main

import (
	"bufio"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	chunk       = 256 * 1024
	unsupported = 78 // exit status: do not restart, this kernel cannot be watched
)

type action int

const (
	nothing action = iota
	warn
	reboot    // over the limit, nothing is broken yet
	rebootNow // negative: it has overflowed, memory may be corrupt already
)

// decide judges the largest and the smallest reference count of a scan.
func decide(max, min int32, warnAt, limit int64) action {
	switch {
	case min < 0:
		return rebootNow
	case int64(max) >= limit:
		return reboot
	case int64(max) >= warnAt:
		return warn
	}
	return nothing
}

// limits checks the two thresholds: a limit that can never be reached would be a silent blind spot.
func limits(warnAt, limit int64) error {
	if warnAt < 10 || warnAt >= limit || limit > math.MaxInt32 {
		return fmt.Errorf("need 10 <= WARN < LIMIT <= %d, not %d and %d", math.MaxInt32, warnAt, limit)
	}
	return nil
}

// pace says how long to wait for the next scan: 20 times shorter once a count is far from normal.
func pace(max int32, warnAt int64, every time.Duration) time.Duration {
	if int64(max) >= warnAt/10 {
		return every / 20
	}
	return every
}

// reports lets each kind of alert through once an hour, however often the count crosses a line.
type reports [rebootNow + 1]time.Time

func (r *reports) due(a action, now time.Time) bool {
	if a == nothing || !r[a].IsZero() && now.Sub(r[a]) < time.Hour {
		return false
	}
	r[a] = now
	return true
}

// readFull fills b or fails: what was not read must not be judged.
func readFull(f io.ReaderAt, b []byte, off int64) error {
	if n, err := f.ReadAt(b, off); n != len(b) {
		return fmt.Errorf("read %d of %d bytes: %v", n, len(b), err)
	}
	return nil
}

// structPage returns the size of struct page and the offset of _refcount from the kernel's BTF.
func structPage(b []byte) (size, off uint32, err error) {
	defer func() { // cut short or not BTF at all
		if recover() != nil {
			err = errors.New("cannot parse the BTF of the kernel")
		}
	}()
	u := binary.LittleEndian.Uint32
	if binary.LittleEndian.Uint16(b) != 0xeb9f {
		return 0, 0, errors.New("no BTF")
	}
	h := u(b[4:])
	types, strs := b[h+u(b[8:]):][:u(b[12:])], b[h+u(b[16:]):][:u(b[20:])]
	name := func(o uint32) string {
		s, _, _ := strings.Cut(string(strs[o:min(int(o)+64, len(strs))]), "\x00")
		return s
	}
	for len(types) > 0 {
		n, info, sz := u(types), u(types[4:]), u(types[8:])
		types = types[12:]
		vlen, kind := info&0xffff, info>>24&0x1f
		if kind == 4 && name(n) == "page" {
			for i := uint32(0); i < vlen; i++ {
				m := types[i*12:]
				o := u(m[8:])
				if info>>31 != 0 {
					o &= 0xffffff
				}
				if name(u(m)) == "_refcount" {
					return sz, o / 8, nil
				}
			}
			return 0, 0, errors.New("struct page has no _refcount")
		}
		types = types[map[uint32]uint32{1: 4, 3: 12, 4: vlen * 12, 5: vlen * 12, 6: vlen * 8, 13: vlen * 8, 14: 4, 15: vlen * 12, 17: 4, 19: vlen * 12}[kind]:]
	}
	return 0, 0, errors.New("no struct page")
}

// scanBuf returns the largest and the smallest count in an array of struct page.
func scanBuf(b []int32, size, off uint32) (max, min int32) {
	for i := int(off / 4); i < len(b); i += int(size / 4) {
		if v := b[i]; v > max {
			max = v
		} else if v < min {
			min = v
		}
	}
	return
}

type scanner struct {
	f         *os.File
	base      uint64
	size, off uint32
	ram       [][2]uint64
	buf       []int32
	bytes     []byte
	x         *elf.File
}

func (s *scanner) offset(a, n uint64) (int64, error) {
	for _, p := range s.x.Progs {
		if p.Type == elf.PT_LOAD && a >= p.Vaddr && a+n <= p.Vaddr+p.Memsz {
			return int64(p.Off + a - p.Vaddr), nil
		}
	}
	return 0, errors.New("address is not in /proc/kcore")
}

func eachLine(path string, f func(string)) error {
	h, err := os.Open(path)
	if err != nil {
		return err
	}
	defer h.Close()
	s := bufio.NewScanner(h)
	for s.Scan() {
		f(s.Text())
	}
	return s.Err()
}

func newScanner() (*scanner, error) {
	b, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		return nil, err
	}
	s := &scanner{}
	if s.size, s.off, err = structPage(b); err != nil {
		return nil, err
	}
	if s.size%4 != 0 || s.off%4 != 0 || s.size < 32 || s.size > 256 || s.off+4 > s.size {
		return nil, fmt.Errorf("unexpected struct page: size %d, _refcount at %d", s.size, s.off)
	}
	if s.f, err = os.Open("/proc/kcore"); err != nil {
		return nil, err
	}
	if s.x, err = elf.NewFile(s.f); err != nil {
		return nil, err
	}
	var sym uint64
	if err = eachLine("/proc/kallsyms", func(l string) {
		if strings.HasSuffix(l, " vmemmap_base") {
			sym, _ = strconv.ParseUint(l[:16], 16, 64)
		}
	}); err != nil || sym == 0 {
		return nil, errors.New("cannot find vmemmap_base")
	}
	o, err := s.offset(sym, 8)
	if err != nil {
		return nil, err
	}
	var q [8]byte
	if err = readFull(s.f, q[:], o); err != nil {
		return nil, err
	}
	s.base = binary.LittleEndian.Uint64(q[:])
	pg := uint64(os.Getpagesize())
	if err = eachLine("/proc/iomem", func(l string) {
		var a, e uint64
		if n, _ := fmt.Sscanf(l, "%x-%x : System RAM", &a, &e); n == 2 && l[0] != ' ' && strings.HasSuffix(l, " : System RAM") && e > a {
			s.ram = append(s.ram, [2]uint64{(a + pg - 1) / pg, (e + 1) / pg})
		}
	}); err != nil || len(s.ram) == 0 {
		return nil, errors.New("cannot read the memory map")
	}
	s.buf = make([]int32, chunk/int(s.size)*int(s.size)/4)
	s.bytes = unsafe.Slice((*byte)(unsafe.Pointer(&s.buf[0])), len(s.buf)*4)
	return s, nil
}

// scan reads every struct page. A part that cannot be read is an error: it would be a blind spot.
// The kernel gives zeros instead of an error for memory that it cannot read, and in a running
// system some pages are always in use, so nothing but zeros is an error too.
func (s *scanner) scan() (max, min int32, pages uint64, err error) {
	per := uint64(len(s.bytes)) / uint64(s.size)
	for _, r := range s.ram {
		for p := r[0]; p < r[1]; {
			m := r[1] - p
			if m > per {
				m = per
			}
			n := m * uint64(s.size)
			o, e := s.offset(s.base+p*uint64(s.size), n)
			if e != nil {
				return 0, 0, 0, e
			}
			if e = readFull(s.f, s.bytes[:n], o); e != nil {
				return 0, 0, 0, e
			}
			a, b := scanBuf(s.buf[:n/4], s.size, s.off)
			if a > max {
				max = a
			}
			if b < min {
				min = b
			}
			pages += m
			p += m
		}
	}
	if max == 0 && min == 0 {
		err = errors.New("every count reads as 0")
	}
	return
}

func num(name string, def int64) int64 {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		fmt.Printf("bad %s, using %d\n", name, def)
		return def
	}
	return n
}

func mail(text string) {
	to := os.Getenv("MAILTO")
	if to == "" {
		return
	}
	host, _ := os.Hostname()
	c := exec.Command("/usr/sbin/sendmail", "-t", "-oi")
	c.Stdin = strings.NewReader(fmt.Sprintf("To: %s\nSubject: [kcore-refcount-guard] %s\n\n%s\n", to, host, text))
	if err := c.Start(); err != nil {
		fmt.Println("mail failed:", err)
		return
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			fmt.Println("mail failed:", err)
		}
	case <-time.After(10 * time.Second):
		c.Process.Kill()
		fmt.Println("mail failed: timeout")
	}
}

// saving waits until done, but not longer than most, and not while the count goes on rising.
func saving(done <-chan struct{}, most time.Duration, safe func() bool) {
	end := time.Now().Add(most)
	for time.Now().Before(end) && safe() {
		select {
		case <-done:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func kmsg(text string) {
	if f, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0); err == nil {
		fmt.Fprintf(f, "<0>kcore-refcount-guard: %s\n", text)
		f.Close()
	}
}

func main() {
	block := os.Getenv("MODE") == "reboot"
	warnAt, limit := num("WARN", 10_000_000), num("LIMIT", 100_000_000)
	every := time.Duration(num("INTERVAL_MS", 1000)) * time.Millisecond
	state := os.Getenv("STATE_DIRECTORY")
	if state == "" {
		state = "/var/lib/kcore-refcount-guard"
	}
	marker := state + "/running" // left behind if the machine went down without a normal shutdown
	stop := func(status int, text string) {
		fmt.Println(text)
		mail(text)
		os.Remove(marker)
		os.Exit(status)
	}
	if err := limits(warnAt, limit); err != nil {
		stop(unsupported, "NOT WATCHING: "+err.Error())
	}
	s, err := newScanner()
	if err != nil {
		stop(unsupported, "NOT WATCHING: "+err.Error())
	}
	max, min, pages, err := s.scan()
	if err != nil {
		stop(unsupported, "NOT WATCHING: "+err.Error())
	}
	// A bad value at the start means that the layout is misread, or a limit that is too low.
	// Never reboot for it: that could go on for ever.
	if decide(max, min, warnAt, limit) >= reboot {
		stop(unsupported, fmt.Sprintf("NOT WATCHING: implausible counts at the start (max %d, min %d)", max, min))
	}
	if len(os.Args) > 1 && os.Args[1] == "-check" {
		fmt.Printf("ok: %d pages, largest count %d\n", pages, max)
		return
	}
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if old, err := os.ReadFile(marker); err == nil {
		id, note, _ := strings.Cut(string(old), "\n")
		if id != strings.TrimSpace(string(boot)) {
			t := "the machine went down without a normal shutdown (this guard, a crash or a power cut)"
			if note != "" {
				t = "this guard rebooted the machine: " + note
			}
			fmt.Println(t)
			mail(t)
		}
	}
	mark := func(note string) {
		if f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600); err == nil {
			fmt.Fprintf(f, "%s\n%s", strings.TrimSpace(string(boot)), note)
			f.Sync()
			f.Close()
		} else {
			fmt.Println("cannot write the marker:", err)
		}
	}
	mark("")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	fmt.Printf("watching %d pages every %v, largest count %d, warn at %d, limit %d, reboot=%v\n", pages, every, max, warnAt, limit, block)

	var told reports
	fails := 0
	for {
		select {
		case <-sig:
			os.Remove(marker)
			return
		case <-time.After(pace(max, warnAt, every)):
		}
		max, min, _, err = s.scan()
		if err != nil {
			if fails++; fails >= 10 {
				stop(1, "NOT WATCHING: "+err.Error()) // systemd starts it again
			}
			continue
		}
		fails = 0
		a := decide(max, min, warnAt, limit)
		if a >= reboot { // must be seen twice
			m2, n2, _, err := s.scan()
			if err != nil {
				continue
			}
			if b := decide(m2, n2, warnAt, limit); b < a {
				a = b
			}
			max, min = m2, n2
		}
		text := fmt.Sprintf("a page has the reference count %d (smallest %d)", max, min)
		if a >= reboot && block {
			kmsg(text + ", rebooting")
			if a == reboot { // nothing is broken yet, so leave a note and save what is in memory
				done := make(chan struct{})
				go func() { mark(text); syscall.Sync(); close(done) }()
				saving(done, 3*time.Second, func() bool { // still far from the overflow?
					m, n, _, err := s.scan()
					return err == nil && n >= 0 && int64(m) < limit+(math.MaxInt32-limit)/4
				})
			}
			for { // at once, without writing what is in memory to the disk
				os.WriteFile("/proc/sysrq-trigger", []byte("b"), 0)
				kmsg("cannot reboot")
				time.Sleep(time.Second)
			}
		}
		if told.due(a, time.Now()) {
			if a >= reboot {
				text += "; would reboot if MODE=reboot"
			}
			fmt.Println("ALERT", text)
			go mail(text)
		}
	}
}
