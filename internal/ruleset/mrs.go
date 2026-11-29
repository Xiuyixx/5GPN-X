// MRS (Mihomo Rule Set) binary format, as produced by
// `mihomo convert-ruleset` and distributed by MetaCubeX meta-rules-dat.
//
// Layout (rules/provider/mrs_reader.go, mrs_converter.go in mihomo):
// the whole file is one zstd frame; the decompressed payload is
//
//	magic "MRS\x01" (4 bytes)
//	behavior (1 byte: 0 = domain, 1 = ipcidr, 2 = classical)
//	count (int64, big-endian)
//	extra length (int64, big-endian) + extra bytes (reserved, usually 0)
//	strategy payload: a DomainSet binary trie (component/trie) for
//	domain behaviour, or an IPCidrSet range list (component/cidr)
//	for ipcidr behaviour. Classical behaviour has no MRS support in
//	mihomo (only domain/ipcidr); a classical .mrs is rejected here.
//
// The DomainSet binary format (component/trie/domain_set_bin.go):
//
//	version (1 byte, must be 1)
//	leaves: int64 count + that many uint64, big-endian
//	labelBitmap: int64 count + that many uint64, big-endian
//	labels: int64 count + that many bytes
//
// Matching is the succinct-trie walk of DomainSet.Has
// (component/trie/domain_set.go), ported below with a block-indexed
// rank/select instead of the openacid/low bitmap helpers.
package ruleset

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

// Behavior is the rule-set behaviour byte in an .mrs header.
type Behavior byte

const (
	BehaviorDomain    Behavior = 0
	BehaviorIPCIDR    Behavior = 1
	BehaviorClassical Behavior = 2
)

func (b Behavior) String() string {
	switch b {
	case BehaviorDomain:
		return "domain"
	case BehaviorIPCIDR:
		return "ipcidr"
	case BehaviorClassical:
		return "classical"
	}
	return fmt.Sprintf("unknown(%d)", byte(b))
}

// ParseBehavior parses a behaviour name ("domain", "ipcidr",
// "classical", case-insensitive, "" = domain).
func ParseBehavior(s string) (Behavior, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "domain":
		return BehaviorDomain, nil
	case "ipcidr", "ip-cidr":
		return BehaviorIPCIDR, nil
	case "classical":
		return BehaviorClassical, nil
	}
	return 0, fmt.Errorf("unknown rule-set behavior %q", s)
}

// MRS is a parsed .mrs file: the behaviour, the rule count from the
// header, and the decoded set.
type MRS struct {
	Behavior Behavior
	Count    int64
	Set      *Set
}

// ParseMRS decompresses and parses .mrs bytes.
func ParseMRS(data []byte) (*MRS, error) {
	raw, err := DecodeZstd(data)
	if err != nil {
		return nil, fmt.Errorf("mrs: zstd decode: %w", err)
	}
	r := bytes.NewReader(raw)
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("mrs: truncated header: %w", err)
	}
	if magic != [4]byte{'M', 'R', 'S', 1} {
		return nil, fmt.Errorf("mrs: bad magic %q", magic)
	}
	behavior, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("mrs: truncated behavior: %w", err)
	}
	var count, extraLen int64
	if err := binary.Read(r, binary.BigEndian, &count); err != nil {
		return nil, fmt.Errorf("mrs: truncated count: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &extraLen); err != nil {
		return nil, fmt.Errorf("mrs: truncated extra length: %w", err)
	}
	if extraLen < 0 {
		return nil, fmt.Errorf("mrs: negative extra length %d", extraLen)
	}
	if extraLen > 0 {
		if _, err := r.Seek(extraLen, io.SeekCurrent); err != nil {
			return nil, fmt.Errorf("mrs: truncated extra: %w", err)
		}
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("mrs: read payload: %w", err)
	}
	m := &MRS{Behavior: Behavior(behavior), Count: count}
	switch Behavior(behavior) {
	case BehaviorDomain:
		ds, err := readDomainSetBin(bytes.NewReader(rest))
		if err != nil {
			return nil, fmt.Errorf("mrs: domain set: %w", err)
		}
		m.Set = &Set{Behavior: BehaviorDomain, domains: ds}
	case BehaviorIPCIDR:
		ranges, err := readIPCIDRSetBin(bytes.NewReader(rest))
		if err != nil {
			return nil, fmt.Errorf("mrs: ipcidr set: %w", err)
		}
		m.Set = &Set{Behavior: BehaviorIPCIDR, prefixes: ipRangesToPrefixes(ranges)}
	default:
		return nil, fmt.Errorf("mrs: unsupported behavior %d", behavior)
	}
	return m, nil
}

// ipRangesToPrefixes converts inclusive [from,to] address ranges to
// the minimal covering prefix list.
func ipRangesToPrefixes(ranges [][2]netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, rg := range ranges {
		out = append(out, rangeToPrefixes(rg[0], rg[1])...)
	}
	return out
}

func rangeToPrefixes(from, to netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for from.IsValid() && !from.Is4In6() {
		// Largest prefix starting at from that stays within to.
		bitsLen := from.BitLen()
		// Alignment limit: trailing zero bits of from.
		var maxBits int
		if from.Is4() {
			a := from.As4()
			v := binary.BigEndian.Uint32(a[:])
			maxBits = bits.TrailingZeros32(v)
		} else {
			a := from.As16()
			hi := binary.BigEndian.Uint64(a[:8])
			lo := binary.BigEndian.Uint64(a[8:])
			if lo != 0 {
				maxBits = bits.TrailingZeros64(lo)
			} else {
				maxBits = 64 + bits.TrailingZeros64(hi)
			}
		}
		// Range limit: floor(log2(to-from+1)); spanBits handles
		// 128-bit IPv6 spans that do not fit in a uint64.
		rangeBits := spanBits(from, to, bitsLen)
		hostBits := maxBits
		if rangeBits < hostBits {
			hostBits = rangeBits
		}
		prefixLen := bitsLen - hostBits
		out = append(out, netip.PrefixFrom(from, prefixLen).Masked())
		next, ok := nextAddr(from, hostBits, bitsLen)
		if !ok {
			break
		}
		from = next
		if from.Compare(to) > 0 {
			break
		}
	}
	return out
}

// spanBits returns floor(log2(to-from+1)) for from <= to. The span
// of an IPv6 range can exceed 2^64, so it is computed as a 128-bit
// difference rather than a uint64 count: saturating at 2^64-1 capped
// rangeBits at 63, so ranges spanning the high 64 bits could only
// emit prefixes of /65 or longer and never terminated.
func spanBits(from, to netip.Addr, bitsLen int) int {
	if from.Is4() {
		fa := from.As4()
		ta := to.As4()
		a := binary.BigEndian.Uint32(fa[:])
		b := binary.BigEndian.Uint32(ta[:])
		span := uint64(b-a) + 1
		if span == 0 { // full 2^32 range
			return 32
		}
		return bits.Len64(span) - 1
	}
	af := from.As16()
	at := to.As16()
	fhi := binary.BigEndian.Uint64(af[:8])
	flo := binary.BigEndian.Uint64(af[8:])
	thi := binary.BigEndian.Uint64(at[:8])
	tlo := binary.BigEndian.Uint64(at[8:])
	// d = to - from as a 128-bit (hi, lo) pair; span = d + 1.
	loDiff := tlo - flo
	borrow := uint64(0)
	if tlo < flo {
		borrow = 1
	}
	hiDiff := thi - fhi - borrow
	if hiDiff == ^uint64(0) && loDiff == ^uint64(0) {
		// d is maximal: span is exactly 2^128.
		return 128
	}
	loSpan := loDiff + 1
	hiSpan := hiDiff
	if loSpan == 0 { // carry into the high half
		hiSpan++
	}
	if hiSpan > 0 {
		return 64 + bits.Len64(hiSpan) - 1
	}
	if loSpan == 0 {
		return 0
	}
	return bits.Len64(loSpan) - 1
}

// nextAddr returns from + 2^hostBits, or false on overflow.
func nextAddr(from netip.Addr, hostBits, bitsLen int) (netip.Addr, bool) {
	if from.Is4() {
		fa := from.As4()
		v := binary.BigEndian.Uint32(fa[:])
		step := uint32(1) << uint(hostBits)
		if hostBits >= 32 {
			return netip.Addr{}, false
		}
		nv := v + step
		if nv < v {
			return netip.Addr{}, false
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], nv)
		return netip.AddrFrom4(b), true
	}
	if hostBits >= bitsLen {
		return netip.Addr{}, false
	}
	a := from.As16()
	hi := binary.BigEndian.Uint64(a[:8])
	lo := binary.BigEndian.Uint64(a[8:])
	if hostBits < 64 {
		nlo := lo + (uint64(1) << uint(hostBits))
		if nlo < lo {
			hi++
			if hi == 0 {
				return netip.Addr{}, false
			}
		}
		lo = nlo
	} else {
		nhi := hi + (uint64(1) << uint(hostBits-64))
		if nhi < hi {
			return netip.Addr{}, false
		}
		hi = nhi
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[:8], hi)
	binary.BigEndian.PutUint64(out[8:], lo)
	return netip.AddrFrom16(out), true
}

// readIPCIDRSetBin reads the ipcidr strategy payload
// (component/cidr/ipcidr_set_bin.go): version byte 1, then an int64
// count of [from16, to16] address ranges.
func readIPCIDRSetBin(r io.Reader) ([][2]netip.Addr, error) {
	var version [1]byte
	if _, err := io.ReadFull(r, version[:]); err != nil {
		return nil, err
	}
	if version[0] != 1 {
		return nil, fmt.Errorf("ipcidr set version %d, want 1", version[0])
	}
	var length int64
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length < 1 {
		return nil, fmt.Errorf("ipcidr set length %d, want >= 1", length)
	}
	out := make([][2]netip.Addr, 0, length)
	for i := int64(0); i < length; i++ {
		var a16, b16 [16]byte
		if err := binary.Read(r, binary.BigEndian, &a16); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &b16); err != nil {
			return nil, err
		}
		out = append(out, [2]netip.Addr{
			netip.AddrFrom16(a16).Unmap(),
			netip.AddrFrom16(b16).Unmap(),
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// DomainSet succinct trie (component/trie/domain_set.go)
// ---------------------------------------------------------------------------

// domainTrie is the on-disk DomainSet: leaves/labelBitmap bitsets and
// the label bytes, plus a block index for rank/select.
type domainTrie struct {
	leaves      []uint64
	labelBitmap []uint64
	labels      []byte
	rankIdx     []int32 // ones before each 1024-bit block of labelBitmap
}

func readDomainSetBin(r io.Reader) (*domainTrie, error) {
	var version [1]byte
	if _, err := io.ReadFull(r, version[:]); err != nil {
		return nil, err
	}
	if version[0] != 1 {
		return nil, fmt.Errorf("domain set version %d, want 1", version[0])
	}
	readU64s := func() ([]uint64, error) {
		var length int64
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}
		if length < 1 {
			return nil, fmt.Errorf("domain set length %d, want >= 1", length)
		}
		out := make([]uint64, length)
		for i := range out {
			if err := binary.Read(r, binary.BigEndian, &out[i]); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	leaves, err := readU64s()
	if err != nil {
		return nil, err
	}
	bitmap, err := readU64s()
	if err != nil {
		return nil, err
	}
	var length int64
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length < 1 {
		return nil, fmt.Errorf("domain set labels length %d, want >= 1", length)
	}
	labels := make([]byte, length)
	if _, err := io.ReadFull(r, labels); err != nil {
		return nil, err
	}
	ds := &domainTrie{leaves: leaves, labelBitmap: bitmap, labels: labels}
	ds.init()
	return ds, nil
}

// init builds the rank index: rankIdx[i] is the number of 1 bits in
// labelBitmap before bit i*1024.
func (ss *domainTrie) init() {
	nblocks := (len(ss.labelBitmap)*64 + 1023) / 1024
	ss.rankIdx = make([]int32, nblocks+1)
	total := int32(0)
	for b := 0; b < nblocks; b++ {
		ss.rankIdx[b] = total
		for w := b * 16; w < (b+1)*16 && w < len(ss.labelBitmap); w++ {
			total += int32(bits.OnesCount64(ss.labelBitmap[w]))
		}
	}
	ss.rankIdx[nblocks] = total
}

func getBit(bm []uint64, i int) uint64 {
	if i < 0 || i>>6 >= len(bm) {
		return 0
	}
	return bm[i>>6] & (1 << uint(i&63))
}

// rank returns the number of 1 bits in bm before bit i (exclusive).
func (ss *domainTrie) rank(i int) int {
	if i <= 0 {
		return 0
	}
	block := i >> 10
	base := int(ss.rankIdx[block])
	for w := block * 16; w < i>>6; w++ {
		base += bits.OnesCount64(ss.labelBitmap[w])
	}
	if rem := i & 63; rem != 0 && i>>6 < len(ss.labelBitmap) {
		base += bits.OnesCount64(ss.labelBitmap[i>>6] & ((uint64(1) << uint(rem)) - 1))
	}
	return base
}

// countZeros counts the 0 bits before bit i (exclusive).
func (ss *domainTrie) countZeros(i int) int { return i - ss.rank(i) }

// selectOne returns the index of the i-th 1 bit (0-based).
func (ss *domainTrie) selectOne(i int) int {
	// Binary search the block index.
	lo, hi := 0, len(ss.rankIdx)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if int(ss.rankIdx[mid]) <= i {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	rem := i - int(ss.rankIdx[lo])
	for w := lo * 16; w < len(ss.labelBitmap); w++ {
		c := bits.OnesCount64(ss.labelBitmap[w])
		if rem < c {
			word := ss.labelBitmap[w]
			for {
				b := bits.TrailingZeros64(word)
				if rem == 0 {
					return w*64 + b
				}
				rem--
				word &= word - 1
			}
		}
		rem -= c
	}
	return len(ss.labelBitmap) * 64
}

const (
	complexWildcardByte = byte('+')
	wildcardByte        = byte('*')
	domainStepByte      = byte('.')
)

// Has reports whether key is in the set (DomainSet.Has port). Keys
// are matched reversed, case-insensitively; '+' edges match any
// suffix and '*' edges match a single label.
func (ss *domainTrie) Has(key string) bool {
	if ss == nil {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] >= 0x80 {
			// Non-ASCII: the set is built with rune-wise reversal;
			// normalise the same way (see domain_set.go).
			key = byteReverse(strings.ToLower(reverseRunes(key)))
			break
		}
	}
	nodeID, bmIdx := 0, 0
	type wildcardCursor struct{ bmIdx, index int }
	stack := make([]wildcardCursor, 0)
	for i := 0; i < len(key); i++ {
	RESTART:
		c := revLowerAt(key, i)
		for {
			if getBit(ss.labelBitmap, bmIdx) != 0 {
				for len(stack) > 0 {
					cursor := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					nextNodeID := ss.countZeros(cursor.bmIdx + 1)
					j := cursor.index
					for ; j < len(key) && revLowerAt(key, j) != domainStepByte; j++ {
					}
					if j == len(key) {
						if getBit(ss.leaves, nextNodeID) != 0 {
							return true
						}
						continue
					}
					nextBmIdx := ss.selectOne(nextNodeID-1) + 1
					for ; getBit(ss.labelBitmap, nextBmIdx) == 0; nextBmIdx++ {
						if ss.labels[nextBmIdx-nextNodeID] == domainStepByte {
							bmIdx = nextBmIdx
							nodeID = nextNodeID
							i = j
							goto RESTART
						}
					}
				}
				return false
			}
			if ss.labels[bmIdx-nodeID] == complexWildcardByte {
				return true
			} else if ss.labels[bmIdx-nodeID] == wildcardByte {
				stack = append(stack, wildcardCursor{bmIdx: bmIdx, index: i})
			} else if ss.labels[bmIdx-nodeID] == c {
				break
			}
			bmIdx++
		}
		nodeID = bmIdx - nodeID + 1
		if i == len(key)-1 {
			if getBit(ss.leaves, nodeID) != 0 {
				return true
			}
			if len(stack) == 0 {
				return false
			}
			bmIdx = ss.selectOne(nodeID)
			goto RESTART
		}
		bmIdx = ss.selectOne(nodeID-1) + 1
	}
	return getBit(ss.leaves, nodeID) != 0
}

// keys enumerates the stored (reversed) keys via depth-first walk.
func (ss *domainTrie) keys(f func(key string) bool) {
	var current []byte
	var traverse func(nodeID, bmIdx int) bool
	traverse = func(nodeID, bmIdx int) bool {
		if getBit(ss.leaves, nodeID) != 0 {
			if !f(string(current)) {
				return false
			}
		}
		for {
			if getBit(ss.labelBitmap, bmIdx) != 0 {
				return true
			}
			nextLabel := ss.labels[bmIdx-nodeID]
			current = append(current, nextLabel)
			nextNodeID := bmIdx - nodeID + 1
			nextBmIdx := ss.selectOne(nextNodeID-1) + 1
			if !traverse(nextNodeID, nextBmIdx) {
				return false
			}
			current = current[:len(current)-1]
			bmIdx++
		}
	}
	traverse(0, 0)
}

// Keys returns the stored domain patterns: exact domains and
// suffix-only patterns (leading ".", i.e. "+." shorthand removed).
// Patterns use lowercase labels and "*" for single-label wildcards.
func (ss *domainTrie) Keys() []string {
	var out []string
	if ss == nil {
		return out
	}
	ss.keys(func(key string) bool {
		key = strings.TrimSuffix(key, "+")
		out = append(out, reverseRunes(key))
		return true
	})
	sort.Strings(out)
	return out
}

func revLowerAt(key string, i int) byte {
	c := key[len(key)-1-i]
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

func byteReverse(s string) string {
	buf := []byte(s)
	for i, j := 0, len(buf)-1; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}

func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
