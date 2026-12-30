//go:build linux && amd64

package main

import (
	"math"
	"os"
	"testing"
)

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
