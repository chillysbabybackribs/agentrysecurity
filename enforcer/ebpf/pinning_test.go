package ebpf

import (
	"path/filepath"
	"testing"
)

func TestResolvePinnedMapPaths_Defaults(t *testing.T) {
	paths := ResolvePinnedMapPaths("", "")
	if paths.Ring != filepath.Join(DefaultPinRootDir, DefaultRingMap) {
		t.Fatalf("unexpected default ring path: %s", paths.Ring)
	}
	if paths.Perf != filepath.Join(DefaultPinRootDir, DefaultPerfMap) {
		t.Fatalf("unexpected default perf path: %s", paths.Perf)
	}
}

func TestResolvePinnedMapPaths_Overrides(t *testing.T) {
	paths := ResolvePinnedMapPaths("/tmp/ring", "/tmp/perf")
	if paths.Ring != "/tmp/ring" || paths.Perf != "/tmp/perf" {
		t.Fatalf("unexpected override paths: %+v", paths)
	}
}
