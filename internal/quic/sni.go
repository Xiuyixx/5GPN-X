// Package quic implements the QUIC takeover ingress (route (ii)):
// Go listens on UDP :443, extracts SNI from QUIC Initial packets,
// and relays the session through the policy-selected UDP egress
// (Direct or a SOCKS5 bridge). No TUN, no sniff rules; the DNS
// synthetic gateway IP is unchanged.
//
// This file holds the wire format: QUIC v1 / v2 / draft-29..32
// Initial decryption (AES-GCM with the version salts), CRYPTO frame
// reassembly, ClientHello SNI parsing, packet classification, and
// Version Negotiation replies.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

// ErrNoSNI reports that the ClientHello is complete but carries no
// SNI extension (5gpn-next quicsni.ErrNoSNI): the caller can fall
// back to the hint table at once instead of waiting for more
// Initial packets. It is distinct from "incomplete" (nil error,
// ok=false), where more packets may still complete the hello.
var ErrNoSNI = errors.New("ClientHello has no SNI")

// minInitialDatagram is the minimum first-Initial datagram length
// (RFC 9000 §14.1): a Version Negotiation reply to anything
// shorter would let a short packet amplify a reply.
const minInitialDatagram = 1200

const (
	quicVersion1       = 0x00000001
	quicVersion2       = 0x6b3343cf
	quicVersionDraft29 = 0xff00001d
	quicVersionDraft30 = 0xff00001e
	quicVersionDraft31 = 0xff00001f
	quicVersionDraft32 = 0xff000020
	longHeaderForm     = 0x80
	initialSaltV1      = "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a"
	initialSaltV2      = "\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9"
	initialSaltDraft29 = "\xaf\xbf\xec\x28\x99\x93\xd2\x4c\x9e\x97\x86\xf1\x9c\x61\x11\xe0\x43\x90\xa8\x99"
	tagSize            = 16
)

// SupportedVersions lists the QUIC versions we can decrypt, in
// preference order. A client offering anything else gets a Version
// Negotiation reply naming these.
var SupportedVersions = []uint32{quicVersion1, quicVersion2, quicVersionDraft29}

// versionParams holds the per-version Initial key schedule (RFC
// 9001 §5.2 for v1, RFC 9369 §3.3.1/§5.8 for v2, draft-29 §5.2
// for the drafts). Draft-29 through draft-32 share one salt and
// the v1 labels; v2 has its own salt, its own "quicv2" labels, and
// a different Initial packet type (0x01 vs 0x00).
type versionParams struct {
	salt        []byte
	keyLabel    string
	ivLabel     string
	hpLabel     string
	initialType byte // long-header Type field value for Initial
}

func paramsForVersion(version uint32) (versionParams, bool) {
	switch version {
	case quicVersion1:
		return versionParams{
			salt:     []byte(initialSaltV1),
			keyLabel: "quic key", ivLabel: "quic iv", hpLabel: "quic hp",
			initialType: 0x00,
		}, true
	case quicVersion2:
		return versionParams{
			salt:     []byte(initialSaltV2),
			keyLabel: "quicv2 key", ivLabel: "quicv2 iv", hpLabel: "quicv2 hp",
			initialType: 0x01,
		}, true
	case quicVersionDraft29, quicVersionDraft30, quicVersionDraft31, quicVersionDraft32:
		return versionParams{
			salt:     []byte(initialSaltDraft29),
			keyLabel: "quic key", ivLabel: "quic iv", hpLabel: "quic hp",
			initialType: 0x00,
		}, true
	default:
		return versionParams{}, false
	}
}

func initialSaltForVersion(version uint32) ([]byte, bool) {
	p, ok := paramsForVersion(version)
	if !ok {
		return nil, false
	}
	return p.salt, true
}

// PacketKind classifies one UDP datagram seen on the takeover port.
type PacketKind int

const (
	// KindOther is anything that is not a QUIC long-header packet we
	// act on (short-header packets, non-Initial long headers, junk).
	KindOther PacketKind = iota
	// KindInitial is a supported-version QUIC Initial packet.
	KindInitial
	// KindVersionNegotiation is a Version Negotiation packet
	// (long header, version 0), normally server-to-client; it is
	// never SNI-parsed.
	KindVersionNegotiation
	// KindUnsupportedVersion is a long-header packet whose version
	// we cannot decrypt; the server answers it with a Version
	// Negotiation packet.
	KindUnsupportedVersion
)

// ClassifyPacket identifies a datagram without decrypting it.
func ClassifyPacket(data []byte) PacketKind {
	if len(data) < 5 {
		return KindOther
	}
	if data[0]&0x80 == 0 {
		return KindOther // short header
	}
	version := binary.BigEndian.Uint32(data[1:5])
	if version == 0 {
		return KindVersionNegotiation
	}
	params, ok := paramsForVersion(version)
	if !ok {
		return KindUnsupportedVersion
	}
	pktType := (data[0] & 0x30) >> 4
	if pktType != params.initialType {
		return KindOther
	}
	return KindInitial
}

// ParseLongHeader splits a long-header packet into version, DCID and
// SCID. It reports false on truncation.
func ParseLongHeader(data []byte) (version uint32, dcid, scid []byte, ok bool) {
	if len(data) < 6 || data[0]&0x80 == 0 {
		return 0, nil, nil, false
	}
	version = binary.BigEndian.Uint32(data[1:5])
	off := 5
	dcidLen := int(data[off])
	off++
	if len(data) < off+dcidLen {
		return 0, nil, nil, false
	}
	dcid = data[off : off+dcidLen]
	off += dcidLen
	if len(data) < off+1 {
		return 0, nil, nil, false
	}
	scidLen := int(data[off])
	off++
	if len(data) < off+scidLen {
		return 0, nil, nil, false
	}
	scid = data[off : off+scidLen]
	return version, dcid, scid, true
}

// BuildVersionNegotiation builds a Version Negotiation packet (RFC
// 9000 §6.1, 5gpn-next quicsni.VersionNegotiation): the Fixed Bit
// is set, and the connection IDs are swapped — the reply's DCID is
// the client's SCID and its SCID is the client's DCID, so the
// client can match the reply to its connection.
func BuildVersionNegotiation(dcid, scid []byte, versions []uint32) []byte {
	if len(dcid) > 255 {
		dcid = dcid[:255]
	}
	if len(scid) > 255 {
		scid = scid[:255]
	}
	// 0x80 long-header form | 0x40 Fixed Bit | low 6 bits are the
	// packet-type bits of the triggering datagram (0 for VN).
	out := []byte{0x80 | 0x40, 0, 0, 0, 0, byte(len(dcid))}
	out = append(out, dcid...)
	out = append(out, byte(len(scid)))
	out = append(out, scid...)
	var buf [4]byte
	for _, v := range versions {
		binary.BigEndian.PutUint32(buf[:], v)
		out = append(out, buf[:]...)
	}
	return out
}

// ExtractSNI decrypts a supported QUIC Initial packet and returns the
// SNI hostname from its (possibly fragmented, single-packet)
// ClientHello. It does not mutate the packet.
func ExtractSNI(data []byte) (string, bool) {
	plaintext, ok := DecryptInitial(data)
	if !ok {
		return "", false
	}
	return SNIfromCryptoFrames(plaintext)
}

// DecryptInitial decrypts one supported QUIC Initial packet and
// returns its plaintext frame stream (CRYPTO/ACK/PING frames). The
// stream is what the server accumulates across fragmented
// ClientHellos; it reports false for anything that is not a
// decryptable Initial packet.
func DecryptInitial(data []byte) ([]byte, bool) {
	if len(data) < 5 {
		return nil, false
	}
	if data[0]&0x80 == 0 {
		return nil, false // short header
	}
	version := binary.BigEndian.Uint32(data[1:5])
	params, ok := paramsForVersion(version)
	if !ok {
		return nil, false
	}
	initialSalt := params.salt
	pktType := (data[0] & 0x30) >> 4
	if pktType != params.initialType {
		return nil, false
	}

	off := 5
	if len(data) < off+1 {
		return nil, false
	}
	dcidLen := int(data[off])
	off++
	if len(data) < off+dcidLen {
		return nil, false
	}
	dcid := data[off : off+dcidLen]
	off += dcidLen

	if len(data) < off+1 {
		return nil, false
	}
	scidLen := int(data[off])
	off++
	if len(data) < off+scidLen {
		return nil, false
	}
	off += scidLen

	tokenLen, n := readVarint(data[off:])
	if n == 0 || len(data) < off+n+int(tokenLen) {
		return nil, false
	}
	off += n + int(tokenLen)

	length, n := readVarint(data[off:])
	if n == 0 || uint64(len(data)-off) < length {
		return nil, false
	}
	off += n
	if off+int(length) > len(data) {
		return nil, false
	}
	protected := data[off : off+int(length)]

	// Derive keys
	initialSecret := hkdfExtract(initialSalt, dcid)
	clientInitialSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	key := hkdfExpandLabel(clientInitialSecret, params.keyLabel, nil, 16)
	iv := hkdfExpandLabel(clientInitialSecret, params.ivLabel, nil, 12)
	hp := hkdfExpandLabel(clientInitialSecret, params.hpLabel, nil, 16)

	// Header protection (AES-128-ECB)
	hpCipher, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	if len(protected) < 5 {
		return nil, false
	}
	sampleOffset := 4
	if len(protected) < sampleOffset+16 {
		sampleOffset = 0
	}
	if sampleOffset+16 > len(protected) {
		return nil, false
	}
	sample := protected[sampleOffset : sampleOffset+16]
	mask := make([]byte, 16)
	hpCipher.Encrypt(mask, sample)

	// Long-header protection masks only the low four bits; bit 4-5 are the
	// packet type and remain visible for Initial packet classification.
	firstByte := data[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	if len(protected) < pnLen {
		return nil, false
	}
	packetNumber := make([]byte, pnLen)
	for i := 0; i < pnLen; i++ {
		packetNumber[i] = protected[i] ^ mask[1+i]
	}
	pn := 0
	for i := 0; i < pnLen; i++ {
		pn = (pn << 8) | int(packetNumber[i])
	}

	// Nonce = iv XOR packet_number (left-padded)
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[11-i] ^= packetNumber[pnLen-1-i]
	}

	// AEAD decrypt
	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, false
	}

	aad := make([]byte, off+pnLen)
	copy(aad, data[:off+pnLen])
	aad[0] = firstByte
	copy(aad[off:], packetNumber)

	ciphertext := protected[pnLen:]
	if len(ciphertext) < tagSize {
		return nil, false
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, false
	}
	return plaintext, true
}

// SNIfromCryptoFrames reassembles a (possibly multi-packet) CRYPTO
// frame stream and extracts the ClientHello SNI. It reports false
// while the ClientHello is still incomplete, so the caller keeps
// buffering Initial packets.
func SNIfromCryptoFrames(frames []byte) (string, bool) {
	host, ok, _ := parseCryptoFrames(frames)
	return host, ok
}

// SNIfromCryptoFramesErr is SNIfromCryptoFrames with the
// complete-but-no-SNI case distinguished (F7-14): err is ErrNoSNI
// when the ClientHello is fully reassembled yet carries no SNI
// extension, nil when it is simply incomplete.
func SNIfromCryptoFramesErr(frames []byte) (string, bool, error) {
	return parseCryptoFrames(frames)
}

func readVarint(buf []byte) (uint64, int) {
	if len(buf) == 0 {
		return 0, 0
	}
	first := buf[0]
	prefix := first >> 6
	length := 1 << prefix
	if len(buf) < length {
		return 0, 0
	}
	var val uint64
	switch length {
	case 1:
		val = uint64(first & 0x3f)
	case 2:
		val = uint64(first&0x3f)<<8 | uint64(buf[1])
	case 4:
		val = uint64(first&0x3f)<<24 | uint64(buf[1])<<16 | uint64(buf[2])<<8 | uint64(buf[3])
	case 8:
		val = binary.BigEndian.Uint64(buf)
		val &= 0x3fffffffffffffff
	}
	return val, length
}

// HKDF-Extract with SHA-256 (RFC 5869)
func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// HKDF-Expand (RFC 5869)
func hkdfExpand(prk []byte, info []byte, length int) []byte {
	var okm []byte
	var prev []byte
	n := (length + sha256.Size - 1) / sha256.Size
	for i := 1; i <= n; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		prev = mac.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

// HKDF-Expand-Label (RFC 8446)
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	qlabel := "tls13 " + label
	lbl := make([]byte, 0, 2+1+len(qlabel)+1+len(context))
	lbl = append(lbl, byte(length>>8), byte(length))
	lbl = append(lbl, byte(len(qlabel)))
	lbl = append(lbl, qlabel...)
	lbl = append(lbl, byte(len(context)))
	lbl = append(lbl, context...)
	return hkdfExpand(secret, lbl, length)
}

// parseCryptoFrames reassembles bounded, possibly out-of-order CRYPTO frames
// within an Initial packet. PING is payload-free, unlike ACK.
func parseCryptoFrames(plaintext []byte) (string, bool, error) {
	const maxHello = 65536
	data := make([]byte, maxHello)
	present := make([]bool, maxHello)
	end := 0
	read := func() (uint64, bool) {
		v, n := readVarint(plaintext)
		if n == 0 {
			return 0, false
		}
		plaintext = plaintext[n:]
		return v, true
	}
parseLoop:
	for len(plaintext) > 0 {
		kind, ok := read()
		if !ok {
			return "", false, nil
		}
		switch kind {
		case 0, 1: // PADDING, PING
		case 6: // CRYPTO
			offset, ok := read()
			if !ok {
				return "", false, nil
			}
			length, ok := read()
			if !ok || length > uint64(len(plaintext)) || offset > maxHello || length > maxHello-offset {
				return "", false, nil
			}
			for i, value := range plaintext[:int(length)] {
				pos := int(offset) + i
				if present[pos] && data[pos] != value {
					return "", false, nil
				}
				data[pos], present[pos] = value, true
			}
			if last := int(offset + length); last > end {
				end = last
			}
			plaintext = plaintext[int(length):]
		case 2, 3: // ACK, ACK_ECN
			if _, ok := read(); !ok {
				return "", false, nil
			}
			if _, ok := read(); !ok {
				return "", false, nil
			}
			ranges, ok := read()
			if !ok {
				return "", false, nil
			}
			if _, ok := read(); !ok {
				return "", false, nil
			}
			if ranges > uint64(len(plaintext)/2) {
				return "", false, nil
			}
			for i := uint64(0); i < ranges; i++ {
				if _, ok := read(); !ok {
					return "", false, nil
				}
				if _, ok := read(); !ok {
					return "", false, nil
				}
			}
			if kind == 3 {
				for i := 0; i < 3; i++ {
					if _, ok := read(); !ok {
						return "", false, nil
					}
				}
			}
		case 0x1c, 0x1d: // CONNECTION_CLOSE: no more valid data
			// in this packet — stop parsing it, but keep the
			// CRYPTO data already collected (F7-15, upstream
			// collectCrypto returns nil here).
			break parseLoop
		default:
			// F7-15: an unknown frame type stops parsing this
			// packet, it does not poison the whole accumulated
			// stream — the CRYPTO data collected so far stays
			// valid (upstream collectCrypto returns nil here).
			break parseLoop
		}
	}
	if end < 4 || data[0] != 1 {
		return "", false, nil
	}
	size := 4 + (int(data[1]) << 16) + (int(data[2]) << 8) + int(data[3])
	if size > end || size > maxHello {
		return "", false, nil
	}
	for _, exists := range present[:size] {
		if !exists {
			return "", false, nil
		}
	}
	// The ClientHello is fully reassembled here: a missing SNI is
	// a definite answer (ErrNoSNI), not "wait for more packets".
	host, ok := extractSNIFromClientHello(data[:size])
	if !ok {
		return "", false, ErrNoSNI
	}
	return host, true, nil
}

// validHost only accepts characters legal in a hostname.
func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

// extractSNIFromClientHello parses a TLS ClientHello from either a TLS record
// or QUIC CRYPTO frame handshake bytes.
func extractSNIFromClientHello(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	var hs []byte
	if data[0] == 0x16 {
		recordLen := binary.BigEndian.Uint16(data[3:5])
		if len(data) < 5+int(recordLen) {
			return "", false
		}
		hs = data[5 : 5+int(recordLen)]
	} else if data[0] == 0x01 {
		hs = data
	} else {
		return "", false
	}
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", false
	}
	hello := hs[4:]
	if len(hello) < 34 {
		return "", false
	}
	off := 34
	if len(hello) < off+1 {
		return "", false
	}
	sessionIDLen := int(hello[off])
	off++
	if len(hello) < off+sessionIDLen+2 {
		return "", false
	}
	off += sessionIDLen
	csLen := binary.BigEndian.Uint16(hello[off : off+2])
	off += 2
	if len(hello) < off+int(csLen)+1 {
		return "", false
	}
	off += int(csLen)
	cmLen := int(hello[off])
	off++
	if len(hello) < off+cmLen+2 {
		return "", false
	}
	off += cmLen
	extLen := binary.BigEndian.Uint16(hello[off : off+2])
	off += 2
	if len(hello) < off+int(extLen) {
		return "", false
	}
	extensions := hello[off : off+int(extLen)]
	eo := 0
	for eo+4 <= len(extensions) {
		extType := binary.BigEndian.Uint16(extensions[eo : eo+2])
		extDataLen := binary.BigEndian.Uint16(extensions[eo+2 : eo+4])
		if eo+4+int(extDataLen) > len(extensions) {
			return "", false
		}
		extData := extensions[eo+4 : eo+4+int(extDataLen)]
		if extType == 0x0000 {
			if len(extData) < 2 {
				return "", false
			}
			sniListLen := binary.BigEndian.Uint16(extData[0:2])
			if int(sniListLen) > len(extData)-2 {
				return "", false
			}
			sniData := extData[2 : 2+sniListLen]
			if len(sniData) < 3 {
				return "", false
			}
			if sniData[0] != 0x00 {
				return "", false
			}
			sniLen := binary.BigEndian.Uint16(sniData[1:3])
			if int(sniLen) > len(sniData)-3 {
				return "", false
			}
			// F7-20 (upstream parseServerNameExt): lower-case
			// the SNI and reject hostnames with illegal
			// characters, so control characters never reach
			// policy matching or the logs.
			name := strings.ToLower(string(sniData[3 : 3+sniLen]))
			if !validHost(name) {
				return "", false
			}
			return name, true
		}
		eo += 4 + int(extDataLen)
	}
	return "", false
}
