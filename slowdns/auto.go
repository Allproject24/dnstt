package slowdns

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

const (
	automaticProbeBudget      = 3 * time.Second
	automaticHandshakeTimeout = 8 * time.Second
	automaticBatchSize        = 3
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

func isAutoRecordType(recordType string) bool {
	rt := strings.ToLower(strings.TrimSpace(recordType))
	return rt == "" || rt == "auto" || rt == "otomatis"
}

func automaticStartingChoices(nsDomain, dnsAddr string) []string {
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

func automaticRetryChoices(nsDomain, dnsAddr string) []string {
	choices := []string{"short", "txt"}
	key := nsDomain + "|" + dnsAddr
	if pref, ok := globalRecordCache.preferred(key); ok && pref != "short" && pref != "txt" {
		return []string{pref, "short", "txt"}
	}
	return choices
}

func recordOrder(nsDomain, dnsAddr, recordType string) []string {
	if !isAutoRecordType(recordType) {
		return []string{recordType}
	}
	return automaticStartingChoices(nsDomain, dnsAddr)
}

type probeAttemptResult struct {
	candidate string
	sessions  []*smux.Session
	closers   []io.Closer
	err       error
}

func probeAutomaticBatch(
	ctx context.Context,
	batch []string,
	budget time.Duration,
	probeFn func(context.Context, string) ([]*smux.Session, []io.Closer, error),
) (string, []*smux.Session, []io.Closer, error) {
	batchCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	ch := make(chan probeAttemptResult, len(batch))
	for _, cand := range batch {
		c := cand
		go func() {
			s, cl, err := probeFn(batchCtx, c)
			ch <- probeAttemptResult{candidate: c, sessions: s, closers: cl, err: err}
		}()
	}

	var lastErr error
	var winner *probeAttemptResult
	for i := 0; i < len(batch); i++ {
		res := <-ch
		if res.err == nil && len(res.sessions) > 0 {
			if winner == nil {
				r := res
				winner = &r
				cancel()
			} else {
				for _, cl := range res.closers {
					_ = cl.Close()
				}
			}
		} else if res.err != nil {
			lastErr = res.err
		}
	}
	if winner != nil {
		return winner.candidate, winner.sessions, winner.closers, nil
	}
	if lastErr == nil {
		lastErr = errors.New("automatic probe batch failed")
	}
	return "", nil, nil, lastErr
}

func probeAutomaticChoices(
	ctx context.Context,
	candidates []string,
	probeFn func(context.Context, string) ([]*smux.Session, []io.Closer, error),
) (string, []*smux.Session, []io.Closer, error) {
	var lastErr error
	for i := 0; i < len(candidates); i += automaticBatchSize {
		if ctx.Err() != nil {
			return "", nil, nil, ctx.Err()
		}
		end := i + automaticBatchSize
		if end > len(candidates) {
			end = len(candidates)
		}
		cand, sess, closers, err := probeAutomaticBatch(ctx, candidates[i:end], automaticProbeBudget, probeFn)
		if err == nil {
			return cand, sess, closers, nil
		}
		lastErr = err
	}
	return "", nil, nil, lastErr
}
