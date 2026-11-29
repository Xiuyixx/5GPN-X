// Package ruleset: zstd frame decoder (RFC 8878).
//
// A minimal, standard-library-only Zstandard decompressor. It exists
// because mihomo .mrs rule sets are zstd-compressed (klauspost/compress
// encoder, default options) and this module may not add dependencies
// (see REWRITE_PLAN §9: management code uses stdlib + the existing
// miekg/dns and uuid modules only). Only decompression is implemented;
// dictionaries are rejected (mihomo never ships them in .mrs files).
package ruleset

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

const (
	zstdMagic       uint32 = 0xFD2FB528
	zstdSkippableLo uint32 = 0x184D2A50
	zstdSkippableHi uint32 = 0x184D2A5F
	// maxZstdOutput caps decompressed output to bound zip-bomb style
	// inputs; the largest meta-rules-dat .mrs is a few MB.
	maxZstdOutput = 64 << 20
	maxBlockSize  = 128 << 10
)

// DecodeZstd decompresses one or more concatenated zstd frames.
func DecodeZstd(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, errors.New("zstd: empty input")
	}
	d := &zstdDecoder{src: src}
	for d.pos < len(src) {
		if err := d.decodeFrame(); err != nil {
			return nil, err
		}
	}
	if len(d.out) > maxZstdOutput {
		return nil, fmt.Errorf("zstd: output exceeds %d bytes", maxZstdOutput)
	}
	return d.out, nil
}

type zstdDecoder struct {
	src []byte
	pos int
	out []byte

	windowSize int64
	huff       *huffTable // literals Huffman table from previous block, if any
	llTable    *fseTable
	ofTable    *fseTable
	mlTable    *fseTable
	rep        [3]uint64 // repeat offsets, initialised per frame to 1,4,8
}

func (d *zstdDecoder) decodeFrame() error {
	if len(d.src)-d.pos < 4 {
		return errors.New("zstd: truncated magic")
	}
	magic := binary.LittleEndian.Uint32(d.src[d.pos:])
	if magic >= zstdSkippableLo && magic <= zstdSkippableHi {
		if len(d.src)-d.pos < 8 {
			return errors.New("zstd: truncated skippable frame")
		}
		size := binary.LittleEndian.Uint32(d.src[d.pos+4:])
		d.pos += 8
		if uint64(len(d.src)-d.pos) < uint64(size) {
			return errors.New("zstd: truncated skippable frame data")
		}
		d.pos += int(size)
		return nil
	}
	if magic != zstdMagic {
		return fmt.Errorf("zstd: bad magic 0x%08x", magic)
	}
	d.pos += 4

	// Frame header (RFC 8878 §3.1.1.1).
	if d.pos >= len(d.src) {
		return errors.New("zstd: truncated frame header")
	}
	desc := d.src[d.pos]
	d.pos++
	fcsFlag := desc >> 6
	singleSegment := desc&(1<<5) != 0
	checksum := desc&(1<<2) != 0
	dictFlag := desc & 0x3

	d.huff = nil
	d.llTable, d.ofTable, d.mlTable = nil, nil, nil
	d.rep = [3]uint64{1, 4, 8}

	var windowSize int64
	if singleSegment {
		// Window size is the frame content size, read below.
		windowSize = -1
	} else {
		if d.pos >= len(d.src) {
			return errors.New("zstd: truncated window descriptor")
		}
		wd := d.src[d.pos]
		d.pos++
		exp := int(wd >> 3)
		mant := int64(wd & 0x7)
		base := int64(1) << (10 + exp)
		windowSize = base + (base>>3)*mant
	}
	switch dictFlag {
	case 0:
	case 1:
		if d.pos >= len(d.src) {
			return errors.New("zstd: truncated dictionary id")
		}
		d.pos++
		return errors.New("zstd: dictionaries are not supported")
	case 2:
		d.pos += 2
		return errors.New("zstd: dictionaries are not supported")
	case 3:
		d.pos += 4
		return errors.New("zstd: dictionaries are not supported")
	}
	var frameContentSize int64 = -1
	switch fcsFlag {
	case 0:
		if singleSegment {
			if d.pos >= len(d.src) {
				return errors.New("zstd: truncated frame content size")
			}
			frameContentSize = int64(d.src[d.pos])
			d.pos++
		}
	case 1:
		if len(d.src)-d.pos < 2 {
			return errors.New("zstd: truncated frame content size")
		}
		frameContentSize = int64(binary.LittleEndian.Uint16(d.src[d.pos:])) + 256
		d.pos += 2
	case 2:
		if len(d.src)-d.pos < 4 {
			return errors.New("zstd: truncated frame content size")
		}
		frameContentSize = int64(binary.LittleEndian.Uint32(d.src[d.pos:]))
		d.pos += 4
	case 3:
		if len(d.src)-d.pos < 8 {
			return errors.New("zstd: truncated frame content size")
		}
		frameContentSize = int64(binary.LittleEndian.Uint64(d.src[d.pos:]))
		d.pos += 8
	}
	if windowSize < 0 {
		windowSize = frameContentSize
	}
	d.windowSize = windowSize
	frameStart := len(d.out)

	for {
		if len(d.src)-d.pos < 3 {
			return errors.New("zstd: truncated block header")
		}
		hdr := uint32(d.src[d.pos]) | uint32(d.src[d.pos+1])<<8 | uint32(d.src[d.pos+2])<<16
		d.pos += 3
		last := hdr&1 != 0
		blockType := (hdr >> 1) & 0x3
		blockSize := int(hdr >> 3)
		if blockSize > maxBlockSize {
			return fmt.Errorf("zstd: block size %d exceeds maximum", blockSize)
		}
		switch blockType {
		case 0: // raw: content is blockSize bytes
			if len(d.src)-d.pos < blockSize {
				return errors.New("zstd: truncated block")
			}
			d.out = append(d.out, d.src[d.pos:d.pos+blockSize]...)
			d.pos += blockSize
		case 1: // RLE: content is 1 byte, blockSize is the repeat count
			if len(d.src)-d.pos < 1 {
				return errors.New("zstd: truncated block")
			}
			b := d.src[d.pos]
			d.pos++
			for i := 0; i < blockSize; i++ {
				d.out = append(d.out, b)
			}
		case 2: // compressed
			if len(d.src)-d.pos < blockSize {
				return errors.New("zstd: truncated block")
			}
			if err := d.decodeCompressedBlock(d.src[d.pos : d.pos+blockSize]); err != nil {
				return err
			}
			d.pos += blockSize
		default:
			return errors.New("zstd: reserved block type")
		}
		if len(d.out) > maxZstdOutput {
			return fmt.Errorf("zstd: output exceeds %d bytes", maxZstdOutput)
		}
		if last {
			break
		}
	}
	if checksum {
		if len(d.src)-d.pos < 4 {
			return errors.New("zstd: truncated content checksum")
		}
		want := binary.LittleEndian.Uint32(d.src[d.pos:])
		d.pos += 4
		if got := uint32(xxhash64(d.out[frameStart:])); got != want {
			return fmt.Errorf("zstd: content checksum mismatch (got %08x, want %08x)", got, want)
		}
	}
	if frameContentSize >= 0 && int64(len(d.out)-frameStart) != frameContentSize {
		return fmt.Errorf("zstd: frame content size mismatch (got %d, want %d)",
			len(d.out)-frameStart, frameContentSize)
	}
	return nil
}

// decodeCompressedBlock decodes one compressed block (§3.1.1.3).
func (d *zstdDecoder) decodeCompressedBlock(block []byte) error {
	literals, rest, err := d.decodeLiterals(block)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		// No sequences section: block is literals only.
		d.out = append(d.out, literals...)
		return nil
	}
	return d.decodeSequences(rest, literals)
}

// decodeLiterals decodes the literals section, returning the literals
// and the remaining bytes (the sequences section).
func (d *zstdDecoder) decodeLiterals(block []byte) ([]byte, []byte, error) {
	if len(block) == 0 {
		return nil, nil, errors.New("zstd: empty compressed block")
	}
	typ := block[0] & 0x3
	switch typ {
	case 0, 1: // raw / RLE
		sizeFormat := (block[0] >> 2) & 0x3
		var regen int
		var hdrLen int
		switch sizeFormat {
		case 0, 2:
			regen = int(block[0] >> 3)
			hdrLen = 1
		case 1:
			if len(block) < 2 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			regen = int(block[0]>>4) | int(block[1])<<4
			hdrLen = 2
		case 3:
			if len(block) < 3 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			regen = int(block[0]>>4) | int(block[1])<<4 | int(block[2])<<12
			hdrLen = 3
		}
		if typ == 0 {
			if len(block)-hdrLen < regen {
				return nil, nil, errors.New("zstd: truncated raw literals")
			}
			return block[hdrLen : hdrLen+regen], block[hdrLen+regen:], nil
		}
		if len(block)-hdrLen < 1 {
			return nil, nil, errors.New("zstd: truncated RLE literals")
		}
		out := make([]byte, regen)
		for i := range out {
			out[i] = block[hdrLen]
		}
		return out, block[hdrLen+1:], nil
	case 2, 3: // compressed / treeless
		sizeFormat := (block[0] >> 2) & 0x3
		var regen, comp int
		var hdrLen int
		var streams int
		switch sizeFormat {
		case 0:
			if len(block) < 3 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			v := uint32(block[0]) | uint32(block[1])<<8 | uint32(block[2])<<16
			regen = int((v >> 4) & 0x3FF)
			comp = int((v >> 14) & 0x3FF)
			hdrLen, streams = 3, 1
		case 1:
			if len(block) < 3 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			v := uint32(block[0]) | uint32(block[1])<<8 | uint32(block[2])<<16
			regen = int((v >> 4) & 0x3FF)
			comp = int((v >> 14) & 0x3FF)
			hdrLen, streams = 3, 4
		case 2:
			if len(block) < 4 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			v := uint32(block[0]) | uint32(block[1])<<8 | uint32(block[2])<<16 | uint32(block[3])<<24
			regen = int((v >> 4) & 0x3FFF)
			comp = int((v >> 18) & 0x3FFF)
			hdrLen, streams = 4, 4
		case 3:
			if len(block) < 5 {
				return nil, nil, errors.New("zstd: truncated literals header")
			}
			v := uint64(block[0]) | uint64(block[1])<<8 | uint64(block[2])<<16 | uint64(block[3])<<24 | uint64(block[4])<<32
			regen = int((v >> 4) & 0x3FFFF)
			comp = int((v >> 22) & 0x3FFFF)
			hdrLen, streams = 5, 4
		}
		if comp < 0 || len(block)-hdrLen < comp {
			return nil, nil, errors.New("zstd: truncated compressed literals")
		}
		content := block[hdrLen : hdrLen+comp]
		rest := block[hdrLen+comp:]
		var table *huffTable
		if typ == 2 {
			t, used, err := decodeHuffmanTable(content)
			if err != nil {
				return nil, nil, err
			}
			table = t
			d.huff = t
			content = content[used:]
		} else {
			if d.huff == nil {
				return nil, nil, errors.New("zstd: treeless literals without a previous Huffman table")
			}
			table = d.huff
		}
		literals, err := table.decode(content, regen, streams)
		if err != nil {
			return nil, nil, err
		}
		return literals, rest, nil
	}
	return nil, nil, fmt.Errorf("zstd: invalid literals block type %d", typ)
}

// decodeSequences decodes the sequences section and executes it
// against literals (§3.1.1.3.2, §3.1.1.4).
func (d *zstdDecoder) decodeSequences(section, literals []byte) error {
	if len(section) == 0 {
		return errors.New("zstd: empty sequences section")
	}
	pos := 0
	var numSeq int
	switch b0 := section[0]; {
	case b0 == 0:
		d.out = append(d.out, literals...)
		return nil
	case b0 < 128:
		numSeq = int(b0)
		pos = 1
	case b0 < 255:
		if len(section) < 2 {
			return errors.New("zstd: truncated sequences header")
		}
		numSeq = (int(b0)-128)<<8 | int(section[1])
		pos = 2
	default:
		if len(section) < 3 {
			return errors.New("zstd: truncated sequences header")
		}
		numSeq = int(section[1]) | int(section[2])<<8 | 0x7F00
		pos = 3
	}
	if pos >= len(section) {
		return errors.New("zstd: truncated sequences header")
	}
	modes := section[pos]
	pos++
	llMode := uint((modes >> 6) & 0x3)
	ofMode := uint((modes >> 4) & 0x3)
	mlMode := uint((modes >> 2) & 0x3)
	if modes&0x3 != 0 {
		return errors.New("zstd: reserved bits set in sequences header")
	}

	// FSE table descriptions are read forward from here.
	fbr := &fwdBitReader{data: section[pos:]}
	readTable := func(mode uint, maxSymbol int, maxLog uint, prev *fseTable) (*fseTable, error) {
		switch mode {
		case 0:
			return predefinedFSE(maxSymbol), nil
		case 1:
			if fbr.pos >= len(fbr.data) {
				return nil, errors.New("zstd: truncated RLE sequence table")
			}
			sym := int(fbr.data[fbr.pos])
			fbr.pos++
			fbr.bitPos = 0
			return singleSymbolFSE(sym), nil
		case 2:
			t, used, err := parseFSETable(fbr, maxSymbol, maxLog)
			if err != nil {
				return nil, err
			}
			_ = used
			// The next table description (if any) starts on a byte
			// boundary; see alignByte.
			fbr.alignByte()
			return t, nil
		case 3:
			if prev == nil {
				return nil, errors.New("zstd: repeat sequence table without a previous table")
			}
			return prev, nil
		}
		return nil, fmt.Errorf("zstd: invalid sequence mode %d", mode)
	}
	llTable, err := readTable(llMode, 35, 9, d.llTable)
	if err != nil {
		return fmt.Errorf("zstd: literals-length table: %w", err)
	}
	ofTable, err := readTable(ofMode, 28, 8, d.ofTable)
	if err != nil {
		return fmt.Errorf("zstd: offset table: %w", err)
	}
	mlTable, err := readTable(mlMode, 52, 9, d.mlTable)
	if err != nil {
		return fmt.Errorf("zstd: match-length table: %w", err)
	}
	d.llTable, d.ofTable, d.mlTable = llTable, ofTable, mlTable

	// The bitstream is the rest of the section, read backwards.
	bitStart := pos + fbr.bytesUsed()
	if bitStart > len(section) {
		return errors.New("zstd: sequences section overrun")
	}
	br, err := newBackwardBitReader(section[bitStart:])
	if err != nil {
		return err
	}
	llState := br.read(int(llTable.accLog))
	ofState := br.read(int(ofTable.accLog))
	mlState := br.read(int(mlTable.accLog))

	litPos := 0
	rep := d.rep
	for i := 0; i < numSeq; i++ {
		// Per sequence (ZSTD_decodeSequence): peek the three codes,
		// read extra bits in offset, match-length, literal-length
		// order, then update the FSE states (LL, ML, OF) — the
		// updates are skipped for the last sequence.
		llCode := llTable.peekSymbol(llState)
		ofCode := ofTable.peekSymbol(ofState)
		mlCode := mlTable.peekSymbol(mlState)
		ofVal := (1 << uint(ofCode)) + br.read(ofCode)
		mlLen := int(mlLenBase[mlCode]) + br.read(mlLenBits[mlCode])
		llLen := int(llLenBase[llCode]) + br.read(llLenBits[llCode])
		if i != numSeq-1 {
			llTable.update(&llState, br)
			mlTable.update(&mlState, br)
			ofTable.update(&ofState, br)
		}

		if litPos+llLen > len(literals) {
			return errors.New("zstd: sequence literals overrun")
		}
		d.out = append(d.out, literals[litPos:litPos+llLen]...)
		litPos += llLen

		offset, newRep := resolveOffset(ofVal, llLen, rep)
		rep = newRep
		if offset <= 0 || uint64(offset) > uint64(len(d.out)) {
			return fmt.Errorf("zstd: invalid match offset %d at output %d", offset, len(d.out))
		}
		if mlLen < 0 {
			return errors.New("zstd: negative match length")
		}
		for j := 0; j < mlLen; j++ {
			d.out = append(d.out, d.out[len(d.out)-offset])
		}
	}
	d.rep = rep
	// Any literals left over go at the end of the block.
	d.out = append(d.out, literals[litPos:]...)
	return nil
}

// resolveOffset applies §3.1.1.5 (repeat offsets) and returns the real
// offset plus the updated repeat history.
func resolveOffset(ofVal, litLen int, rep [3]uint64) (int, [3]uint64) {
	if ofVal > 3 {
		offset := ofVal - 3
		return offset, [3]uint64{uint64(offset), rep[0], rep[1]}
	}
	if litLen == 0 {
		switch ofVal {
		case 1:
			offset := int(rep[1])
			return offset, [3]uint64{uint64(offset), rep[0], rep[2]}
		case 2:
			offset := int(rep[2])
			return offset, [3]uint64{uint64(offset), rep[0], rep[1]}
		default: // 3: rep1 - 1, and it becomes the new rep1
			offset := int(rep[0]) - 1
			return offset, [3]uint64{uint64(offset), rep[0], rep[1]}
		}
	}
	switch ofVal {
	case 1:
		return int(rep[0]), rep
	case 2:
		offset := int(rep[1])
		return offset, [3]uint64{uint64(offset), rep[0], rep[2]}
	default: // 3
		offset := int(rep[2])
		return offset, [3]uint64{uint64(offset), rep[0], rep[1]}
	}
}

// ---------------------------------------------------------------------------
// Bit readers
// ---------------------------------------------------------------------------

// fwdBitReader reads bits forward, little-endian: bit 0 of a byte is
// consumed first. Used for FSE table descriptions.
type fwdBitReader struct {
	data   []byte
	pos    int  // next byte index
	bitPos uint // next bit within data[pos] (0..7)
}

func (r *fwdBitReader) read(n int) int {
	v := 0
	for i := 0; i < n; i++ {
		if r.pos >= len(r.data) {
			return v // overrun reads as zero (caller validates counts)
		}
		bit := (r.data[r.pos] >> r.bitPos) & 1
		v |= int(bit) << uint(i)
		r.bitPos++
		if r.bitPos == 8 {
			r.bitPos = 0
			r.pos++
		}
	}
	return v
}

// bytesUsed reports how many whole bytes the reader consumed.
// alignByte advances the reader to the next byte boundary. FSE table
// descriptions in a sequences section each start on a byte boundary:
// the reference reads each description with FSE_readNCount (which
// returns a whole byte count) and advances its input pointer by whole
// bytes, so a description never continues mid-byte from the previous
// one. Without this, a second FSE table in the same section is parsed
// from the wrong bit position.
func (r *fwdBitReader) alignByte() {
	if r.bitPos != 0 {
		r.bitPos = 0
		r.pos++
	}
}

func (r *fwdBitReader) bytesUsed() int {
	if r.bitPos == 0 {
		return r.pos
	}
	return r.pos + 1
}

// backwardBitReader reads bits from the end of data backwards: bytes in
// reverse order, bits within a byte from the most significant down.
// Multi-bit values assemble MSB-first: the first bit read is the most
// significant bit of the value (RFC 8878 §4.1; this is how the
// reference BIT_readBits returns values). Overrun reads return zero bits.
type backwardBitReader struct {
	data     []byte
	pos      int // index of the byte being read
	bitPos   int // next bit within data[pos], 7..0
	consumed int // bits read (may exceed the useful bits: over-reads yield 0)
}

// newBackwardBitReader creates a backward reader over data. The
// stream was closed with BIT_closeCStream, which appends a 1 bit
// (endMark) and zero-pads to the byte boundary: the last byte
// cannot be zero, its highest set bit is the endMark, and reading
// starts just below it (§4.1; same convention as the Huffman
// final-bit flag in §4.2).
func newBackwardBitReader(data []byte) (*backwardBitReader, error) {
	if len(data) == 0 {
		return nil, errors.New("zstd: empty bitstream")
	}
	last := data[len(data)-1]
	if last == 0 {
		return nil, errors.New("zstd: bitstream ends in a zero byte (missing endMark)")
	}
	bitPos := bits.Len8(last) - 2
	pos := len(data) - 1
	if bitPos < 0 {
		// The last byte is 0x01: its only set bit is the endMark, so it
		// contributes no useful bits. Start at the previous byte instead
		// of reading a phantom zero bit from the endMark position.
		pos--
		if pos < 0 {
			return nil, errors.New("zstd: bitstream has no useful bits")
		}
		bitPos = 7
	}
	return &backwardBitReader{data: data, pos: pos, bitPos: bitPos}, nil
}

// newHuffmanBitReader is newBackwardBitReader for Huffman-coded
// streams (§4.2.2).
func newHuffmanBitReader(data []byte) (*backwardBitReader, error) {
	return newBackwardBitReader(data)
}

func (r *backwardBitReader) read(n int) int {
	v := 0
	for i := 0; i < n; i++ {
		r.consumed++
		bit := 0
		if r.pos >= 0 {
			bit = int((r.data[r.pos] >> uint(r.bitPos)) & 1)
			r.bitPos--
			if r.bitPos < 0 {
				r.bitPos = 7
				r.pos--
			}
		}
		// Over-reads shift in zero bits, matching the reference
		// BIT_readBits zero-fill past the end of the stream.
		v = (v << 1) | bit
	}
	return v
}

// usefulBits is the number of bits below the endMark (§4.1).
func (r *backwardBitReader) usefulBits() int {
	if len(r.data) == 0 {
		return 0
	}
	return (len(r.data)-1)*8 + bits.Len8(r.data[len(r.data)-1]) - 1
}

// overflowed reports whether more bits have been read than the
// stream contains. This is the byte-reader equivalent of the
// reference BIT_reloadDStream overflow: the stream is exhausted and
// further reads return zero bits.
func (r *backwardBitReader) overflowed() bool {
	return r.consumed > r.usefulBits()
}

// remaining reports how many bits are left unread.
func (r *backwardBitReader) remaining() int {
	if r.pos < 0 {
		return 0
	}
	return r.pos*8 + r.bitPos + 1
}

// peek reads n bits without consuming them.
func (r *backwardBitReader) peek(n int) int {
	pos, bitPos, consumed := r.pos, r.bitPos, r.consumed
	v := r.read(n)
	r.pos, r.bitPos, r.consumed = pos, bitPos, consumed
	return v
}

// ---------------------------------------------------------------------------
// FSE
// ---------------------------------------------------------------------------

type fseEntry struct {
	symbol   uint16
	nbBits   uint8
	baseline int32
}

type fseTable struct {
	entries []fseEntry
	accLog  uint8
}

// decode returns the symbol for the current state and advances the
// state by consuming nbBits from br.
func (t *fseTable) decode(state *int, br *backwardBitReader) int {
	e := t.entries[*state]
	*state = int(e.baseline) + br.read(int(e.nbBits))
	return int(e.symbol)
}

// peekSymbol returns the symbol for the current state without
// consuming any bits.
func (t *fseTable) peekSymbol(state int) int {
	return int(t.entries[state].symbol)
}

// update advances the state by consuming nbBits from br.
func (t *fseTable) update(state *int, br *backwardBitReader) {
	e := t.entries[*state]
	*state = int(e.baseline) + br.read(int(e.nbBits))
}

func singleSymbolFSE(sym int) *fseTable {
	return &fseTable{entries: []fseEntry{{symbol: uint16(sym)}}, accLog: 0}
}

// buildFSETable builds a decoding table from normalised counts
// (§4.1.1). counts[i] is the probability of symbol i; -1 means
// "less than 1". The counts must sum to 1<<accLog (with -1 counting
// as 1).
func buildFSETable(counts []int, accLog int) (*fseTable, error) {
	tableSize := 1 << uint(accLog)
	table := make([]fseEntry, tableSize)
	// "Less than 1" symbols get one cell each from the end, retreating.
	highThreshold := tableSize - 1
	symbolNext := make([]int, len(counts))
	for s, c := range counts {
		if c == -1 {
			table[highThreshold].symbol = uint16(s)
			highThreshold--
			symbolNext[s] = 1
		} else {
			symbolNext[s] = c
		}
	}
	// Spread the remaining cells.
	step := (tableSize >> 1) + (tableSize >> 3) + 3
	mask := tableSize - 1
	position := 0
	for s, c := range counts {
		for i := 0; i < c; i++ {
			table[position].symbol = uint16(s)
			position = (position + step) & mask
			for position > highThreshold {
				position = (position + step) & mask
			}
		}
	}
	// Number of bits and baseline per cell, in table order.
	// symbolNext[s] starts at the symbol's probability, so the first
	// state seen for a symbol has nextState == probability; nbBits is
	// tableLog - floor(log2(nextState)) (RFC 8878 §4.1.1, Table 21).
	for u := 0; u < tableSize; u++ {
		s := int(table[u].symbol)
		nextState := symbolNext[s]
		symbolNext[s]++
		nbBits := accLog - (bits.Len32(uint32(nextState)) - 1)
		table[u].nbBits = uint8(nbBits)
		table[u].baseline = int32((nextState << uint(nbBits)) - tableSize)
	}
	return &fseTable{entries: table, accLog: uint8(accLog)}, nil
}

// parseFSETable reads an FSE table description (§4.1.1) from br.
// maxSymbol is the highest symbol index allowed, maxLog the highest
// accuracy log allowed. It returns the table and the number of bytes
// the description consumed.
func parseFSETable(br *fwdBitReader, maxSymbol int, maxLog uint) (*fseTable, int, error) {
	start := br.pos
	tableLog := br.read(4) + 5
	if tableLog > int(maxLog) {
		return nil, 0, fmt.Errorf("zstd: FSE accuracy log %d exceeds %d", tableLog, maxLog)
	}
	// Port of FSE_readNCount_body (lib/common/entropy_common.c). The
	// variable-length count encoding keeps a sticky threshold/nbBits
	// pair, updated only when remaining drops below threshold; the
	// count is read as (nbBits-1) low bits, extended by one more bit
	// unless the low part is already below max = 2*threshold-1-remaining.
	remaining := (1 << uint(tableLog)) + 1
	threshold := 1 << uint(tableLog)
	nbBits := tableLog + 1
	var counts []int
	previous0 := false
	for {
		if previous0 {
			// Repeat flag: 2-bit groups; 3 chains to another group.
			for {
				if len(counts) > maxSymbol {
					return nil, 0, errors.New("zstd: FSE table has too many symbols")
				}
				repeat := br.read(2)
				for i := 0; i < repeat; i++ {
					counts = append(counts, 0)
				}
				if repeat < 3 {
					break
				}
			}
			previous0 = false
			if len(counts) > maxSymbol {
				return nil, 0, errors.New("zstd: FSE table has too many symbols")
			}
		}
		if len(counts) > maxSymbol {
			return nil, 0, errors.New("zstd: FSE table has too many symbols")
		}
		max := (2*threshold - 1) - remaining
		low := br.read(nbBits - 1)
		var count int
		if low < max {
			count = low
		} else {
			bit := br.read(1)
			count = low | (bit << uint(nbBits-1))
			if count >= threshold {
				count -= max
			}
		}
		prob := count - 1 // -1 means "less than 1"
		counts = append(counts, prob)
		if prob >= 0 {
			remaining -= prob
		} else {
			remaining--
		}
		if remaining < 0 {
			return nil, 0, errors.New("zstd: FSE table over-allocates probability")
		}
		previous0 = prob == 0
		if remaining < threshold {
			if remaining <= 1 {
				break
			}
			nbBits = bits.Len32(uint32(remaining))
			threshold = 1 << uint(nbBits-1)
		}
		if len(counts) >= maxSymbol+1 {
			break
		}
	}
	if remaining != 1 {
		return nil, 0, errors.New("zstd: FSE table does not sum to table size")
	}
	t, err := buildFSETable(counts, tableLog)
	if err != nil {
		return nil, 0, err
	}
	used := br.bytesUsed() - start
	return t, used, nil
}

// predefinedFSE returns the default distribution tables of
// Appendix A, built from the reference normalised counts.
func predefinedFSE(maxSymbol int) *fseTable {
	var counts []int
	var accLog int
	switch maxSymbol {
	case 35: // literals length, accuracy log 6
		accLog = 6
		counts = []int{4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
			2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1}
	case 52: // match length, accuracy log 6
		accLog = 6
		counts = []int{1, 4, 3, 2, 2, 2, 2, 2, 2,
			1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
			1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1,
			-1, -1, -1, -1}
	case 28: // offset, accuracy log 5
		accLog = 5
		counts = []int{1, 1, 1, 1, 1, 1, 2, 2, 2,
			1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
			-1, -1, -1, -1, -1}
	}
	t, err := buildFSETable(counts, accLog)
	if err != nil {
		panic(err) // counts are compile-time constants; must be valid
	}
	return t
}

// Sequence code tables: baseline and extra bits per code
// (RFC 8878 §3.1.1.3.2.1.1).
var llLenBase = [36]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
var llLenBits = [36]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

var mlLenBase = [53]int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
	35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539}
var mlLenBits = [53]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// ---------------------------------------------------------------------------
// Huffman coding (§4.2)
// ---------------------------------------------------------------------------

type huffEntry struct {
	symbol uint8
	nbBits uint8
}

type huffTable struct {
	maxBits uint8
	table   []huffEntry // size 1<<maxBits, indexed by peeked bits
}

// decodeHuffmanTable parses a Huffman tree description (§4.2.1) from
// content. It returns the table and the number of bytes consumed.
func decodeHuffmanTable(content []byte) (*huffTable, int, error) {
	if len(content) == 0 {
		return nil, 0, errors.New("zstd: empty Huffman tree description")
	}
	header := content[0]
	var weights []int
	used := 1
	if header >= 128 {
		// Direct representation: 4 bits per weight, two per byte.
		numSymbols := int(header) - 127
		need := (numSymbols + 1) / 2
		if len(content)-1 < need {
			return nil, 0, errors.New("zstd: truncated direct Huffman weights")
		}
		for i := 0; i < numSymbols; i++ {
			b := content[1+i/2]
			if i%2 == 0 {
				weights = append(weights, int(b>>4))
			} else {
				weights = append(weights, int(b&0xF))
			}
		}
		used = 1 + need
	} else {
		// FSE-compressed weights.
		compLen := int(header)
		if len(content)-1 < compLen {
			return nil, 0, errors.New("zstd: truncated FSE Huffman weights")
		}
		w, err := decodeHuffmanWeightsFSE(content[1 : 1+compLen])
		if err != nil {
			return nil, 0, err
		}
		weights = w
		used = 1 + compLen
	}
	table, err := buildHuffmanTable(weights)
	if err != nil {
		return nil, 0, err
	}
	return table, used, nil
}

// decodeHuffmanWeightsFSE decodes FSE-compressed Huffman weights
// (§4.2.1.2): a single bitstream with two interleaved states sharing
// one distribution table (accuracy log at most 6). It mirrors the
// reference FSE_decompress_usingDTable_generic (main loop decodes 4
// symbols per reload check; tail loop decodes one at a time) driven by
// a 64-bit-container BIT_DStream, because the overflow timing — which
// decides how many weights are produced — depends on the container
// refill granularity, not on a plain useful-bits count.
func decodeHuffmanWeightsFSE(data []byte) ([]int, error) {
	if len(data) == 0 {
		return nil, errors.New("zstd: empty FSE Huffman weights")
	}
	fbr := &fwdBitReader{data: data}
	table, _, err := parseFSETable(fbr, 255, 6)
	if err != nil {
		return nil, err
	}
	// The weights bitstream is the rest of the data, read backwards.
	rest := data[fbr.bytesUsed():]
	weights, err := fseDecompress(table, rest, 255)
	if err != nil {
		return nil, err
	}
	if len(weights) == 0 {
		return nil, errors.New("zstd: no Huffman weights decoded")
	}
	return weights, nil
}

// bitDStream is the reference BIT_DStream_t: a 64-bit container loaded
// little-endian from the bitstream, read from the top down, refilled
// from the input as bits are consumed (lib/common/bitstream.h).
type bitDStream struct {
	src       []byte
	ptr       int // byte index the container was loaded from
	container uint64
	consumed  int // bits consumed from the container
}

const (
	dsUnfinished  = 0
	dsEndOfBuffer = 1
	dsCompleted   = 2
	dsOverflow    = 3
)

func newBitDStream(src []byte) (*bitDStream, error) {
	if len(src) < 1 {
		return nil, errors.New("zstd: empty bitstream")
	}
	last := src[len(src)-1]
	if last == 0 {
		return nil, errors.New("zstd: bitstream ends in a zero byte (missing endMark)")
	}
	b := &bitDStream{src: src}
	highbit := bits.Len8(last) - 1 // position of the endMark
	if len(src) >= 8 {
		b.ptr = len(src) - 8
		b.container = binary.LittleEndian.Uint64(src[b.ptr:])
		b.consumed = 8 - highbit
	} else {
		b.ptr = 0
		for i := 0; i < len(src); i++ {
			b.container |= uint64(src[i]) << uint(8*i)
		}
		b.consumed = 8 - highbit + (8-len(src))*8
	}
	return b, nil
}

// loadContainer reads 8 bytes at ptr (zero-padded past the end).
func (b *bitDStream) loadContainer() uint64 {
	var buf [8]byte
	n := copy(buf[:], b.src[b.ptr:])
	_ = n
	return binary.LittleEndian.Uint64(buf[:])
}

func (b *bitDStream) look(nb int) int {
	if nb <= 0 {
		return 0
	}
	avail := 64 - b.consumed
	if avail <= 0 {
		return 0
	}
	if nb <= avail {
		shift := 64 - b.consumed - nb
		return int((b.container >> uint(shift)) & ((uint64(1) << uint(nb)) - 1))
	}
	// Over-read: the available top bits, low bits zero.
	return int((b.container >> uint(b.consumed)) << uint(nb-avail))
}

func (b *bitDStream) read(nb int) int {
	v := b.look(nb)
	b.consumed += nb
	return v
}

// reload refills the container (lib/common/bitstream.h
// BIT_reloadDStream).
func (b *bitDStream) reload() int {
	if b.consumed > 64 {
		return dsOverflow
	}
	if b.ptr >= 8 {
		b.ptr -= b.consumed >> 3
		b.consumed &= 7
		b.container = b.loadContainer()
		return dsUnfinished
	}
	if b.ptr == 0 {
		if b.consumed < 64 {
			return dsEndOfBuffer
		}
		return dsCompleted
	}
	nbBytes := b.consumed >> 3
	result := dsUnfinished
	if nbBytes > b.ptr {
		nbBytes = b.ptr
		result = dsEndOfBuffer
	}
	b.ptr -= nbBytes
	b.consumed -= nbBytes * 8
	b.container = b.loadContainer()
	return result
}

// fseDecompress decodes maxOut symbols with two interleaved states
// sharing table, mirroring FSE_decompress_usingDTable_generic
// (lib/common/fse_decompress.c).
func fseDecompress(table *fseTable, bs []byte, maxOut int) ([]int, error) {
	bitD, err := newBitDStream(bs)
	if err != nil {
		return nil, err
	}
	state1 := bitD.read(int(table.accLog))
	state2 := bitD.read(int(table.accLog))
	if bitD.reload() == dsOverflow {
		return nil, errors.New("zstd: FSE bitstream overflow")
	}
	getSym := func(state *int) int {
		e := table.entries[*state]
		sym := int(e.symbol)
		*state = int(e.baseline) + bitD.read(int(e.nbBits))
		return sym
	}
	var out []int
	olimit := maxOut - 3
	for bitD.reload() == dsUnfinished && len(out) < olimit {
		out = append(out, getSym(&state1))
		out = append(out, getSym(&state2))
		out = append(out, getSym(&state1))
		out = append(out, getSym(&state2))
	}
	for {
		if len(out) > maxOut-2 {
			return nil, errors.New("zstd: FSE output exceeds capacity")
		}
		out = append(out, getSym(&state1))
		if bitD.reload() == dsOverflow {
			out = append(out, int(table.entries[state2].symbol))
			break
		}
		if len(out) > maxOut-2 {
			return nil, errors.New("zstd: FSE output exceeds capacity")
		}
		out = append(out, getSym(&state2))
		if bitD.reload() == dsOverflow {
			out = append(out, int(table.entries[state1].symbol))
			break
		}
	}
	return out, nil
}

// buildHuffmanTable converts weights to a decoding table (§4.2.1.3).
func buildHuffmanTable(weights []int) (*huffTable, error) {
	// Deduce the last symbol's weight by completing to a power of two:
	// sum + 2^(weight-1) must be a power of two, so the missing part
	// (total - sum) must itself be a power of two (§4.2.1).
	sum := 0
	for _, w := range weights {
		if w > 0 {
			sum += 1 << uint(w-1)
		}
	}
	if sum == 0 {
		return nil, errors.New("zstd: Huffman weights are all zero")
	}
	total := 1
	for total < sum {
		total <<= 1
	}
	if total != sum {
		missing := total - sum
		if missing&(missing-1) != 0 {
			return nil, fmt.Errorf("zstd: Huffman weights cannot be completed to a power of two (%d)", sum)
		}
		weights = append(append([]int(nil), weights...), bits.Len32(uint32(missing-1))+1)
	}
	maxBits := bits.Len32(uint32(total)) - 1
	if maxBits > 11 {
		return nil, fmt.Errorf("zstd: Huffman tree depth %d exceeds 11", maxBits)
	}
	if maxBits == 0 {
		return nil, errors.New("zstd: Huffman tree has a single symbol")
	}
	// Number of bits per symbol.
	nbBits := make([]int, len(weights))
	for i, w := range weights {
		if w > 0 {
			nbBits[i] = maxBits + 1 - w
		}
	}
	// Sort by weight ascending (longest code first), symbol ascending.
	type sym struct {
		symbol int
		bits   int
	}
	var syms []sym
	for i, b := range nbBits {
		if b > 0 {
			syms = append(syms, sym{i, b})
		}
	}
	for i := 0; i < len(syms); i++ {
		for j := i + 1; j < len(syms); j++ {
			if syms[j].bits > syms[i].bits ||
				(syms[j].bits == syms[i].bits && syms[j].symbol < syms[i].symbol) {
				syms[i], syms[j] = syms[j], syms[i]
			}
		}
	}
	// Assign prefix codes sequentially, longest first.
	table := make([]huffEntry, 1<<uint(maxBits))
	code := 0
	prevBits := syms[0].bits
	for i, s := range syms {
		if i > 0 {
			code++
			if s.bits < prevBits {
				code >>= uint(prevBits - s.bits)
			}
		}
		// Index the table by the code in the high bits: decodeStream
		// peeks maxBits bits MSB-first, so the code occupies the top
		// s.bits bits and the remaining low bits are a don't-care
		// suffix (RFC 8878 §4.2.2; the reference HUF DTable is filled
		// the same way). Codes are NOT bit-reversed in the stream:
		// the first bit read is the first code bit.
		for suffix := 0; suffix < (1 << uint(maxBits-s.bits)); suffix++ {
			idx := (code << uint(maxBits-s.bits)) | suffix
			table[idx] = huffEntry{symbol: uint8(s.symbol), nbBits: uint8(s.bits)}
		}
		prevBits = s.bits
	}
	return &huffTable{maxBits: uint8(maxBits), table: table}, nil
}

// decode decodes streams Huffman-coded streams (1 or 4) totalling
// regen bytes. With 4 streams, the first three regenerate (regen+3)/4
// bytes each and the last the remainder; a 6-byte jump table precedes
// them (§3.1.1.3.1.6).
func (t *huffTable) decode(content []byte, regen, streams int) ([]byte, error) {
	if regen == 0 {
		return []byte{}, nil
	}
	if streams == 1 {
		return t.decodeStream(content, regen)
	}
	if len(content) < 6 {
		return nil, errors.New("zstd: truncated Huffman jump table")
	}
	sizes := []int{
		int(binary.LittleEndian.Uint16(content[0:])),
		int(binary.LittleEndian.Uint16(content[2:])),
		int(binary.LittleEndian.Uint16(content[4:])),
	}
	total := len(content) - 6
	sizes = append(sizes, total-sizes[0]-sizes[1]-sizes[2])
	if sizes[3] < 0 {
		return nil, errors.New("zstd: Huffman jump table overruns stream")
	}
	out := make([]byte, 0, regen)
	off := 6
	perStream := (regen + 3) / 4
	for i, size := range sizes {
		want := perStream
		if i == 3 {
			want = regen - 3*perStream
		}
		if want < 0 {
			return nil, errors.New("zstd: bad Huffman stream split")
		}
		part, err := t.decodeStream(content[off:off+size], want)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
		off += size
	}
	return out, nil
}

func (t *huffTable) decodeStream(content []byte, regen int) ([]byte, error) {
	if regen == 0 {
		return []byte{}, nil
	}
	br, err := newHuffmanBitReader(content)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, regen)
	for len(out) < regen {
		peeked := br.peek(int(t.maxBits))
		e := t.table[peeked]
		if e.nbBits == 0 {
			return nil, errors.New("zstd: invalid Huffman code")
		}
		br.read(int(e.nbBits))
		out = append(out, e.symbol)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// xxHash-64 (RFC 8878 §3.1.1 content checksum)
// ---------------------------------------------------------------------------

const (
	xxP1 uint64 = 11400714785074694791
	xxP2 uint64 = 14029467366897019727
	xxP3 uint64 = 1609587929392839161
	xxP4 uint64 = 9650029242287828579
	xxP5 uint64 = 2870177450012600261
)

func xxround(acc, input uint64) uint64 {
	acc += input * xxP2
	acc = bits.RotateLeft64(acc, 31)
	return acc * xxP1
}

func xxhash64(data []byte) uint64 {
	var h uint64
	n := len(data)
	i := 0
	if n >= 32 {
		v1 := xxP1
		v1 += xxP2 // wraps mod 2^64, as in the reference
		v2 := xxP2
		v3 := uint64(0)
		var v4 uint64
		v4 -= xxP1 // seed - P1 (seed is 0 here); variable arithmetic wraps
		for ; i+32 <= n; i += 32 {
			v1 = xxround(v1, binary.LittleEndian.Uint64(data[i:]))
			v2 = xxround(v2, binary.LittleEndian.Uint64(data[i+8:]))
			v3 = xxround(v3, binary.LittleEndian.Uint64(data[i+16:]))
			v4 = xxround(v4, binary.LittleEndian.Uint64(data[i+24:]))
		}
		h = bits.RotateLeft64(v1, 1) + bits.RotateLeft64(v2, 7) +
			bits.RotateLeft64(v3, 12) + bits.RotateLeft64(v4, 18)
		for _, v := range []uint64{v1, v2, v3, v4} {
			v = xxround(0, v)
			h ^= v
			h = h*xxP1 + xxP4
		}
	} else {
		h = xxP5
	}
	h += uint64(n)
	for ; i+8 <= n; i += 8 {
		k := xxround(0, binary.LittleEndian.Uint64(data[i:]))
		h ^= k
		h = bits.RotateLeft64(h, 27)*xxP1 + xxP4
	}
	if i+4 <= n {
		h ^= uint64(binary.LittleEndian.Uint32(data[i:])) * xxP1
		h = bits.RotateLeft64(h, 23)*xxP2 + xxP3
		i += 4
	}
	for ; i < n; i++ {
		h ^= uint64(data[i]) * xxP5
		h = bits.RotateLeft64(h, 11) * xxP1
	}
	h ^= h >> 33
	h *= xxP2
	h ^= h >> 29
	h *= xxP3
	h ^= h >> 32
	return h
}
