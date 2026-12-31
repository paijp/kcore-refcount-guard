//go:build linux && amd64

package main

import (
	"bytes"
	"math"
	"os"
	"testing"
	"time"
)

func TestLimits(t *testing.T) {
	for _, c := range []struct {
		warn, limit int64
		ok          bool
	}{{10_000_000, 100_000_000, true}, {2500, 5000, true}, {10, math.MaxInt32, true}, {5, 5000, false},
		{5000, 5000, false}, {10_000_000, 5000, false}, {10_000_000, math.MaxInt32 + 1, false}} {
		if err := limits(c.warn, c.limit); (err == nil) != c.ok {
			t.Error(c, err)
		}
	}
}

func TestPace(t *testing.T) {
	if d := pace(3000, 10_000_000, time.Second); d != time.Second {
		t.Error(d)
	}
	if d := pace(1_000_000, 10_000_000, time.Second); d != 50*time.Millisecond {
		t.Error(d)
	}
}

func TestReports(t *testing.T) {
	var r reports
	now, n := time.Now(), 0
	for i := 0; i < 3000; i++ { // a count that swings around a line for 50 minutes
		if r.due(action(i%2), now.Add(time.Duration(i)*time.Second)) {
			n++
		}
	}
	if n != 1 || !r.due(reboot, now) || !r.due(warn, now.Add(2*time.Hour)) || r.due(nothing, now) {
		t.Error("alerts are not limited per kind and hour:", n)
	}
}

func TestReadFull(t *testing.T) {
	f := bytes.NewReader(make([]byte, 100))
	if err := readFull(f, make([]byte, 100), 0); err != nil {
		t.Error(err)
	}
	for _, off := range []int64{1, 99, 100, 500} {
		if readFull(f, make([]byte, 100), off) == nil {
			t.Error("accepted a short read at", off)
		}
	}
}

func TestSaving(t *testing.T) {
	never, done := make(chan struct{}), make(chan struct{})
	close(done)
	took := func(c chan struct{}, safe func() bool) time.Duration {
		s := time.Now()
		saving(c, 300*time.Millisecond, safe)
		return time.Since(s)
	}
	if d := took(done, func() bool { return true }); d > 100*time.Millisecond {
		t.Error("did not stop when saved:", d)
	}
	if d := took(never, func() bool { return true }); d < 250*time.Millisecond || d > time.Second {
		t.Error("wrong time limit:", d)
	}
	n := 0
	if d := took(never, func() bool { n++; return n < 4 }); d > 200*time.Millisecond || n != 4 {
		t.Error("went on although the count was rising:", d, n)
	}
}

func TestDecide(t *testing.T) {
	for _, c := range []struct {
		max, min int32
		want     action
	}{{3000, 0, nothing}, {9_999_999, 0, nothing}, {10_000_000, 0, warn}, {999_999_999, 0, warn}, {1_000_000_000, 0, reboot},
		{math.MaxInt32, 0, reboot}, {5, -1, rebootNow}, {math.MaxInt32, math.MinInt32, rebootNow}} {
		if got := decide(c.max, c.min, 10_000_000, 1_000_000_000); got != c.want {
			t.Errorf("%d %d: %d, want %d", c.max, c.min, got, c.want)
		}
	}
}

func TestScanBuf(t *testing.T) {
	b := make([]int32, 16*5)
	for i := range b {
		b[i] = -7 // everything that is not the count must be ignored
	}
	for i, v := range []int32{1, 0, 2965, 3, 9} {
		b[i*16+13] = v
	}
	if a, m := scanBuf(b, 64, 52); a != 2965 || m != 0 {
		t.Error(a, m)
	}
	b[4*16+13] = math.MinInt32
	if a, m := scanBuf(b, 64, 52); a != 2965 || m != math.MinInt32 {
		t.Error(a, m)
	}
}

func TestStructPage(t *testing.T) {
	b, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		t.Skip(err)
	}
	if size, off, err := structPage(b); err != nil || size != 64 || off != 52 {
		t.Error(size, off, err)
	}
	for _, bad := range [][]byte{nil, {1}, b[:20], b[:1000], append([]byte{0}, b[:5000]...)} {
		if _, _, err := structPage(bad); err == nil {
			t.Error("accepted bad BTF of length", len(bad))
		}
	}
}
