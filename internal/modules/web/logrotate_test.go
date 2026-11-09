package web

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/grioghar/flowsight/internal/core"
)

func TestLogNeedsRotation(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int64) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(filepath.Join(dir, name), size); err != nil {
			t.Fatal(err)
		}
	}
	if logNeedsRotation(dir, 1) {
		t.Fatal("missing logs must not need rotation")
	}
	write("access.log", 1<<20-1)
	write("cache.log", 10)
	if logNeedsRotation(dir, 1) {
		t.Fatal("below the limit")
	}
	write("cache.log", 1<<20)
	if !logNeedsRotation(dir, 1) {
		t.Fatal("cache.log at the limit should rotate")
	}
	if logNeedsRotation(dir, 0) {
		t.Fatal("zero disables rotation")
	}
}

// The reader must keep its place across squid renaming access.log away and
// opening a fresh one: nothing lost, nothing read twice.
func TestTailerSurvivesRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	tl := core.NewTailer(p)
	tl.StartAtEnd = false
	var got []string
	read := func() {
		if _, err := tl.Lines(func(l []byte) { got = append(got, string(l)) }); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(p, []byte("a\nb\n"), 0o644)
	read()
	os.Rename(p, p+".0")
	os.WriteFile(p, []byte("c\n"), 0o644)
	read()
	os.WriteFile(p, []byte("c\nd\n"), 0o644)
	read()
	want := []string{"a", "b", "c", "d"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}
