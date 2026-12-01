package web

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// Each rotation moves every copy up exactly once and keeps logKeep of them,
// however many squid processes there are.
func TestRotateFilesKeepsHistory(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	reopens := 0
	for _, gen := range []string{"1", "2", "3", "4"} {
		if err := os.WriteFile(p, []byte(gen), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := rotateFiles(dir, func() error { reopens++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"access.log.0": "4", "access.log.1": "3", "access.log.2": "2"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); string(b) != want {
			t.Fatalf("%s = %q, want %q", name, b, want)
		}
	}
	for _, name := range []string{"access.log", "access.log.3", "cache.log.0"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s should not exist", name)
		}
	}
	if reopens != 4 {
		t.Fatalf("reopen called %d times", reopens)
	}
	// An empty log must not push history out.
	os.WriteFile(p, nil, 0o644)
	if err := rotateFiles(dir, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p + ".0"); string(b) != "4" {
		t.Fatalf("empty log rotated: .0 = %q", b)
	}
}

func TestRotateFilesRestoresOnFailedReopen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	os.WriteFile(p, []byte("live"), 0o644)
	os.WriteFile(p+".0", []byte("old"), 0o644)
	if err := rotateFiles(dir, func() error { return errors.New("no signal") }); err == nil {
		t.Fatal("expected the reopen error")
	}
	if b, _ := os.ReadFile(p); string(b) != "live" {
		t.Fatalf("live log = %q", b)
	}
	if b, _ := os.ReadFile(p + ".1"); string(b) != "old" {
		t.Fatalf("older copy = %q", b)
	}
}

// squid must rename neither log: access.log follows logfile_rotate, cache.log
// follows debug_options.
func TestConfigLeavesRenamingToUs(t *testing.T) {
	conf, _ := squidParams{Dir: "/d", Workers: 3}.render()
	for _, line := range []string{"logfile_rotate 0", "debug_options ALL,1 rotate=0"} {
		if !strings.Contains(conf, "\n"+line+"\n") {
			t.Fatalf("missing %q", line)
		}
	}
	if !reopenOnlyRe.MatchString(conf) {
		t.Fatal("the generated configuration is not recognised as safe to rotate")
	}
}

// Renaming is only safe once squid has been told not to rename as well.
func TestReopenOnlyConfig(t *testing.T) {
	for conf, want := range map[string]bool{
		"a\nlogfile_rotate 0\nb\n": true,
		"a\nlogfile_rotate 3\nb\n": false,
		"# logfile_rotate 0\n":     false,
		"":                         false,
	} {
		if got := reopenOnlyRe.MatchString(conf); got != want {
			t.Fatalf("%q: got %v", conf, got)
		}
	}
}
