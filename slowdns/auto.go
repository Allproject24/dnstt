package slowdns

import (
	"strings"
	"sync"
	"time"
)

type recordSelectionCache struct {
	mu    sync.Mutex
	items map[string]string
}

func newRecordSelectionCache() *recordSelectionCache {
	return &recordSelectionCache{items: make(map[string]string)}
}

func (c *recordSelectionCache) preferred(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.items[key]
	return v, ok
}

func (c *recordSelectionCache) remember(key, rt string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = rt
}

func (c *recordSelectionCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, key)
}

type calibrationEntry struct {
	largestReply int
	updatedAt    time.Time
}

type calibrationCache struct {
	mu    sync.Mutex
	items map[string]calibrationEntry
}

func newCalibrationCache() *calibrationCache {
	return &calibrationCache{items: make(map[string]calibrationEntry)}
}

func (c *calibrationCache) get(key string) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || time.Since(e.updatedAt) > 10*time.Minute {
		return 0, false
	}
	return e.largestReply, true
}

func (c *calibrationCache) putFor(key string, largest int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = calibrationEntry{largestReply: largest, updatedAt: time.Now()}
}

func (c *calibrationCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, key)
}

var (
	globalRecordCache      = newRecordSelectionCache()
	globalCalibrationCache = newCalibrationCache()
)

func recordOrder(nsDomain, dnsAddr, recordType string) []string {
	rt := strings.ToLower(strings.TrimSpace(recordType))
	if rt != "" && rt != "auto" && rt != "otomatis" {
		return []string{recordType}
	}
	base := []string{"short", "txt", "cname", "https", "svcb", "mx", "ns", "srv", "null"}
	key := nsDomain + "|" + dnsAddr
	if pref, ok := globalRecordCache.preferred(key); ok {
		ordered := make([]string, 0, len(base)+1)
		ordered = append(ordered, pref)
		for _, b := range base {
			if b != pref {
				ordered = append(ordered, b)
			}
		}
		return ordered
	}
	return base
}
