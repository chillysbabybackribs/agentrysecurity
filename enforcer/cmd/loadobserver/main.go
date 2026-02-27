package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	var (
		objPath = flag.String("obj", "./ebpf/programs/observer.bpf.o", "path to compiled eBPF object")
		pinRoot = flag.String("pin-root", "/sys/fs/bpf/agentedr", "bpffs pin root")
	)
	flag.Parse()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock limit: %v", err)
	}
	if err := os.MkdirAll(*pinRoot, 0755); err != nil {
		log.Fatalf("mkdir pin root: %v", err)
	}

	spec, err := ciliumebpf.LoadCollectionSpec(*objPath)
	if err != nil {
		log.Fatalf("load collection spec: %v", err)
	}
	coll, err := ciliumebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("new collection: %v", err)
	}
	defer coll.Close()

	mapsToPin := map[string]string{
		"events_ringbuf": filepath.Join(*pinRoot, "events_ringbuf"),
	}
	for name, pinPath := range mapsToPin {
		m, ok := coll.Maps[name]
		if !ok {
			log.Fatalf("map %s not found in object", name)
		}
		_ = os.Remove(pinPath)
		if err := m.Pin(pinPath); err != nil {
			log.Fatalf("pin map %s -> %s: %v", name, pinPath, err)
		}
		fmt.Printf("pinned map: %s\n", pinPath)
	}

	linksDir := filepath.Join(*pinRoot, "links")
	if err := os.MkdirAll(linksDir, 0755); err != nil {
		log.Fatalf("mkdir links dir: %v", err)
	}

	attach := []struct {
		progName string
		tpName   string
		linkName string
	}{
		{"on_execve", "sys_enter_execve", "on_execve"},
		{"on_openat", "sys_enter_openat", "on_openat"},
		{"on_connect", "sys_enter_connect", "on_connect"},
	}
	var attached []link.Link
	for _, a := range attach {
		p, ok := coll.Programs[a.progName]
		if !ok {
			log.Fatalf("program %s not found in object", a.progName)
		}
		lnk, err := link.Tracepoint("syscalls", a.tpName, p, nil)
		if err != nil {
			log.Fatalf("attach tracepoint %s: %v", a.tpName, err)
		}
		pinPath := filepath.Join(linksDir, a.linkName)
		_ = os.Remove(pinPath)
		if err := lnk.Pin(pinPath); err != nil {
			_ = lnk.Close()
			log.Fatalf("pin link %s: %v", pinPath, err)
		}
		fmt.Printf("attached link: %s\n", pinPath)
		attached = append(attached, lnk)
	}
	defer func() {
		for _, l := range attached {
			_ = l.Close()
		}
	}()

	fmt.Println("observer programs attached; press Ctrl+C to detach")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
}
