package slowdns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
)

type instanceEntry struct {
	listenAddr string
	cancel     context.CancelFunc
	ln         net.Listener
	ready      atomic.Bool
}

var (
	instMu    sync.Mutex
	instances = make(map[string]*instanceEntry)
)

func registerInstance(listenAddr string, cancel context.CancelFunc) *instanceEntry {
	instMu.Lock()
	defer instMu.Unlock()
	if old, ok := instances[listenAddr]; ok {
		old.cancel()
		if old.ln != nil {
			_ = old.ln.Close()
		}
	}
	e := &instanceEntry{listenAddr: listenAddr, cancel: cancel}
	instances[listenAddr] = e
	return e
}

func unregisterInstance(listenAddr string, e *instanceEntry) {
	instMu.Lock()
	defer instMu.Unlock()
	if cur, ok := instances[listenAddr]; ok && cur == e {
		delete(instances, listenAddr)
	}
}

func IsReady() bool {
	instMu.Lock()
	defer instMu.Unlock()
	if len(instances) == 0 {
		return false
	}
	for _, e := range instances {
		if !e.ready.Load() {
			return false
		}
	}
	return true
}

func Stop() error {
	return StopListeners()
}

func StopByListen(listenAddr string) error {
	instMu.Lock()
	e, ok := instances[listenAddr]
	if ok {
		delete(instances, listenAddr)
	}
	instMu.Unlock()
	if ok {
		e.cancel()
		if e.ln != nil {
			_ = e.ln.Close()
		}
	}
	return nil
}

func StopListeners() error {
	instMu.Lock()
	list := make([]*instanceEntry, 0, len(instances))
	for k, e := range instances {
		list = append(list, e)
		delete(instances, k)
	}
	instMu.Unlock()
	for _, e := range list {
		e.cancel()
		if e.ln != nil {
			_ = e.ln.Close()
		}
	}
	return nil
}
