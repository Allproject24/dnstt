package turbotunnel

import (
	"container/heap"
	"net"
	"sync"
	"time"
)

type remoteRecord struct {
	key      string
	addr     net.Addr
	queue    chan []byte
	lastSeen time.Time
	index    int
}

type recordHeap []*remoteRecord

func (h recordHeap) Len() int           { return len(h) }
func (h recordHeap) Less(i, j int) bool { return h[i].lastSeen.Before(h[j].lastSeen) }
func (h recordHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *recordHeap) Push(x any) {
	r := x.(*remoteRecord)
	r.index = len(*h)
	*h = append(*h, r)
}
func (h *recordHeap) Pop() any {
	old := *h
	n := len(old)
	r := old[n-1]
	r.index = -1
	*h = old[:n-1]
	return r
}

type RemoteMap struct {
	mu      sync.Mutex
	byKey   map[string]*remoteRecord
	heap    recordHeap
	timeout time.Duration
}

func NewRemoteMap(timeout time.Duration) *RemoteMap {
	rm := &RemoteMap{
		byKey:   make(map[string]*remoteRecord),
		timeout: timeout,
	}
	go rm.gcLoop()
	return rm
}

func (rm *RemoteMap) gcLoop() {
	ticker := time.NewTicker(rm.timeout / 2)
	defer ticker.Stop()
	for range ticker.C {
		rm.mu.Lock()
		now := time.Now()
		for len(rm.heap) > 0 && now.Sub(rm.heap[0].lastSeen) > rm.timeout {
			r := heap.Pop(&rm.heap).(*remoteRecord)
			delete(rm.byKey, r.key)
			close(r.queue)
		}
		rm.mu.Unlock()
	}
}

func (rm *RemoteMap) SendQueue(addr net.Addr) chan []byte {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	key := addr.Network() + ":" + addr.String()
	if r, ok := rm.byKey[key]; ok {
		r.lastSeen = time.Now()
		heap.Fix(&rm.heap, r.index)
		return r.queue
	}
	r := &remoteRecord{
		key:      key,
		addr:     addr,
		queue:    make(chan []byte, 64),
		lastSeen: time.Now(),
	}
	rm.byKey[key] = r
	heap.Push(&rm.heap, r)
	return r.queue
}
