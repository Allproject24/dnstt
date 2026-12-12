package slowdns

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

type weightedItem struct {
	weight uint64
	value  string
}

func parseWeightedList(spec string) ([]weightedItem, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	items := make([]weightedItem, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		weight := uint64(1)
		val := part
		if idx := strings.IndexByte(part, '*'); idx != -1 {
			w, err := strconv.ParseUint(strings.TrimSpace(part[:idx]), 10, 64)
			if err != nil || w == 0 {
				return nil, fmt.Errorf("invalid weight in %q", part)
			}
			weight = w
			val = strings.TrimSpace(part[idx+1:])
		}
		items = append(items, weightedItem{weight: weight, value: val})
	}
	return items, nil
}

func sampleWeighted(items []weightedItem) string {
	if len(items) == 0 {
		return "Chrome_120"
	}
	var total uint64
	for _, it := range items {
		total += it.weight
	}
	if total == 0 {
		return items[0].value
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	pick := binary.BigEndian.Uint64(rnd[:]) % total
	for _, it := range items {
		if pick < it.weight {
			return it.value
		}
		pick -= it.weight
	}
	return items[0].value
}
