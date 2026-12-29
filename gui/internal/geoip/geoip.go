// Package geoip provides an embedded, offline country-level IP geolocation database.
// Data is derived from Loyalsoldier/geoip (CC-BY-SA-4.0), converted into a compact
// sorted range table with the most specific CIDR winning on overlaps.
package geoip

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
)

//go:embed data/geoip.bin
var compressed []byte

type range4 struct {
	start, end uint32
	code       uint16
}

type range6 struct {
	start, end [16]byte
	code       uint16
}

type Country struct {
	Code string `json:"code"`
	Name string `json:"name"`
	En   string `json:"en"`
}

var (
	codes  []string
	r4     []range4
	r6     []range6
	nameOf = map[string]string{}
	enOf   = map[string]string{}

	cacheMu     sync.RWMutex
	cache       = map[netip.Addr]string{}
	cacheHits   atomic.Uint64
	cacheMisses atomic.Uint64
)

func init() {
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		panic(fmt.Errorf("geoip: open database: %w", err))
	}
	defer zr.Close()
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(zr); err != nil {
		panic(fmt.Errorf("geoip: decompress database: %w", err))
	}
	b := raw.Bytes()
	if len(b) < 8 || string(b[:5]) != "AWGIP" || b[5] != 1 {
		panic("geoip: invalid database header")
	}
	off := 7
	nCodes := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	codes = make([]string, nCodes)
	for i := 0; i < nCodes; i++ {
		codes[i] = string(b[off : off+2])
		off += 2
	}
	n4 := int(binary.LittleEndian.Uint32(b[off : off+4]))
	off += 4
	r4 = make([]range4, n4)
	for i := 0; i < n4; i++ {
		r4[i] = range4{
			start: binary.LittleEndian.Uint32(b[off : off+4]),
			end:   binary.LittleEndian.Uint32(b[off+4 : off+8]),
			code:  binary.LittleEndian.Uint16(b[off+8 : off+10]),
		}
		off += 10
	}
	n6 := int(binary.LittleEndian.Uint32(b[off : off+4]))
	off += 4
	r6 = make([]range6, n6)
	for i := 0; i < n6; i++ {
		copy(r6[i].start[:], b[off:off+16])
		copy(r6[i].end[:], b[off+16:off+32])
		r6[i].code = binary.LittleEndian.Uint16(b[off+32 : off+34])
		off += 34
	}
	for code, zh := range countryNames {
		nameOf[code] = zh
	}
	for code, en := range englishNames {
		enOf[code] = en
	}
}

// Lookup returns the ISO 3166-1 alpha-2 country code for ip, or "ZZ" when unknown.
func Lookup(ip netip.Addr) string {
	if !ip.IsValid() {
		return "ZZ"
	}
	ip = ip.Unmap()
	cacheMu.RLock()
	c, ok := cache[ip]
	cacheMu.RUnlock()
	if ok {
		cacheHits.Add(1)
		return c
	}
	cacheMisses.Add(1)
	if ip.Is4() {
		v := binary.BigEndian.Uint32(ip.AsSlice())
		i := sort.Search(len(r4), func(i int) bool { return r4[i].end >= v })
		if i < len(r4) && r4[i].start <= v {
			c = codes[r4[i].code]
		} else {
			c = "ZZ"
		}
	} else {
		v := ip.As16()
		i := sort.Search(len(r6), func(i int) bool { return bytes.Compare(r6[i].end[:], v[:]) >= 0 })
		if i < len(r6) && bytes.Compare(r6[i].start[:], v[:]) <= 0 {
			c = codes[r6[i].code]
		} else {
			c = "ZZ"
		}
	}
	cacheMu.Lock()
	if len(cache) > 16384 {
		cache = map[netip.Addr]string{}
	}
	cache[ip] = c
	cacheMu.Unlock()
	return c
}

// Countries returns the full list of known country/region codes with display names.
func Countries() []Country {
	out := make([]Country, 0, len(codes))
	for _, c := range codes {
		zh := nameOf[c]
		if zh == "" {
			zh = c
		}
		out = append(out, Country{Code: c, Name: zh, En: enOf[c]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Code < out[j].Code
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Stats returns cache hit/miss counters for diagnostics.
func Stats() (hits, misses uint64) {
	return cacheHits.Load(), cacheMisses.Load()
}
