package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// v1Salt returns the QUIC v1 Initial salt as raw bytes.
func v1Salt() []byte {
	b, err := hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	if err != nil {
		panic(err)
	}
	return b
}

func TestExtractSNIDoesNotMutateInitialPacket(t *testing.T) {
	packetHex := strings.Join([]string{
		"cf00000001080917f0960e7069db082640383fefc89e550041f1f3ee73e46d4b9708ecf630c4e0829991b650053db2713fce0ddae02cdf6ffe8a19a9b150bd70b63218aa13acb656c815276a16ae84b68f7ecdde2eed55e3ba0587edaba42f58e5661603b625ca1caec6d1b637e70cc6958f775bb41ffc4026c4f260a867e0c104fea23ed0fb4d3eb575cd41786a38d60f193d4dbdf7deb402bd1ea338e9f989ece0b1200ae500a5b3e13742cff7d362859fee0d6d7636649f97cec2bda186a4794d1f191cb47e0c9d11d8e6fbd6bfef611dcaff93afeb0c88a7782ee5f7550dc1c7f285033b95d1c36e794f56f9028a691a2994e5d8d27c9972bb41dfea7a8c32300603ef0d5a6e5fa8746d4f8fa1678596b3046c444cb5dc06617065f4298a4e12a4fa7a27dde2209ea6c91e991a9d8bcb350786c04ddb3549b27fe0cefdf2e1eb468144c37bb443a8b26d2024cccedf65c2ec73e1124ed91e9bb8cb3a35b2964b90547886597619b5b8bec4b6d567f1742298fd8542e9e6c0fdb769f5fe9d5284442c8b22a80e182e44f65d6b96e34744bccd1cb538960ee3afaffb2b8cb9205131dd62ff7dccbd1a547baa7ace2a07305cd3be2118fe26a1a889e2a606f27f5ec171488974c0befd79997adfdec0388928834c5011418370ac1e027bd3ecda56c4b00ebb676ca450b8fdf41136e70df75bc84484e9210484ce81390d1f2feb2ed3be5d54127b8bf309",
		"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}, "")
	packet, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatalf("decode packet: %v", err)
	}
	original := append([]byte(nil), packet...)

	sni, ok := ExtractSNI(packet)
	if !ok {
		t.Fatalf("ExtractSNI returned ok=false")
	}
	if sni != "www.google.com" {
		t.Fatalf("ExtractSNI returned %q, want %q", sni, "www.google.com")
	}
	if !bytes.Equal(packet, original) {
		t.Fatalf("ExtractSNI mutated the packet")
	}
	if got := ClassifyPacket(packet); got != KindInitial {
		t.Fatalf("ClassifyPacket = %v, want KindInitial", got)
	}
}

// Synthetic ClientHello: no device identifiers, tickets or captured user traffic.
func testHello() []byte {
	host := []byte("api.example.test")
	sni := []byte{0, byte(len(host) + 3), 0, 0, byte(len(host))}
	sni = append(sni, host...)
	ext := []byte{0, 0, 0, byte(len(sni))}
	ext = append(ext, sni...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	return append([]byte{1, 0, 0, byte(len(body))}, body...)
}

func cryptoFrame(offset byte, data []byte) []byte {
	frame := []byte{6, offset, 0x40 | byte(len(data)>>8), byte(len(data))}
	return append(frame, data...)
}

func testInitial(t *testing.T, version uint32, salt string, plaintext []byte) []byte {
	t.Helper()
	return testInitialLabeled(t, version, salt, "quic key", "quic iv", "quic hp", 0xc0, plaintext)
}

// testInitialV2 builds a QUIC v2 Initial (packet type 0x01,
// "quicv2" HKDF labels, v2 salt): the wire format a current
// client sends, which the v1-only decoder used to reject.
func testInitialV2(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	salt, _ := hex.DecodeString("0dede3def700a6db819381be6e269dcbf9bd2ed9")
	return testInitialLabeled(t, quicVersion2, string(salt), "quicv2 key", "quicv2 iv", "quicv2 hp", 0xd0, plaintext)
}

func testInitialLabeled(t *testing.T, version uint32, salt, keyLabel, ivLabel, hpLabel string, firstByte byte, plaintext []byte) []byte {
	t.Helper()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	secret := hkdfExpandLabel(hkdfExtract([]byte(salt), dcid), "client in", nil, 32)
	key := hkdfExpandLabel(secret, keyLabel, nil, 16)
	iv := hkdfExpandLabel(secret, ivLabel, nil, 12)
	hp := hkdfExpandLabel(secret, hpLabel, nil, 16)
	// Pad to a 1200-byte client Initial datagram. One-byte packet number.
	const headerLen = 19
	plain := append([]byte(nil), plaintext...)
	plain = append(plain, make([]byte, 1200-headerLen-16-len(plain))...)
	header := []byte{firstByte, 0, 0, 0, 0, 8}
	binary.BigEndian.PutUint32(header[1:], version)
	header = append(header, dcid...)
	header = append(header, 0, 0) // empty SCID and token
	length := 1 + len(plain) + 16
	header = append(header, 0x40|byte(length>>8), byte(length), 1)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv[11] ^= 1
	packet := gcm.Seal(append([]byte(nil), header...), iv, plain, header)
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, packet[22:38]) // pn_offset + 4
	packet[0] ^= mask[0] & 0x0f
	packet[18] ^= mask[1]
	return packet
}

func TestInitialVersionsAndCryptoReassembly(t *testing.T) {
	hello := testHello()
	// Like the observed client: shuffled CRYPTO offsets interspersed with PING.
	frames := []byte{1, 0}
	frames = append(frames, cryptoFrame(30, hello[30:])...)
	frames = append(frames, 1)
	frames = append(frames, cryptoFrame(0, hello[:12])...)
	frames = append(frames, cryptoFrame(12, hello[12:30])...)
	for _, tc := range []struct {
		version uint32
		salt    string
	}{
		{0x00000001, "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"},
		{0xff00001d, "afbfec289993d24c9e9786f19c6111e04390a899"},
		// draft-32 shares the draft-29 salt and labels.
		{0xff000020, "afbfec289993d24c9e9786f19c6111e04390a899"},
	} {
		salt, _ := hex.DecodeString(tc.salt)
		packet := testInitial(t, tc.version, string(salt), frames)
		before := append([]byte(nil), packet...)
		if host, ok := ExtractSNI(packet); !ok || host != "api.example.test" {
			t.Fatalf("version %x: %q %v", tc.version, host, ok)
		}
		if !bytes.Equal(packet, before) {
			t.Fatal("packet mutated")
		}
		for n := 0; n < len(packet); n++ {
			if _, ok := ExtractSNI(packet[:n]); ok {
				t.Fatalf("accepted truncated packet %d", n)
			}
		}
		packet[len(packet)-1] ^= 1
		if _, ok := ExtractSNI(packet); ok {
			t.Fatal("accepted corrupted authentication tag")
		}
		binary.BigEndian.PutUint32(packet[1:5], 0x12345678)
		if _, ok := ExtractSNI(packet); ok {
			t.Fatal("accepted unknown version")
		}
		if got := ClassifyPacket(packet); got != KindUnsupportedVersion {
			t.Fatalf("ClassifyPacket(unknown version) = %v, want KindUnsupportedVersion", got)
		}
	}
}

func TestExtractSNIVersion2(t *testing.T) {
	hello := testHello()
	frames := append(cryptoFrame(0, hello), 1)
	packet := testInitialV2(t, frames)
	if got := ClassifyPacket(packet); got != KindInitial {
		t.Fatalf("ClassifyPacket(v2 Initial) = %v, want KindInitial", got)
	}
	host, ok := ExtractSNI(packet)
	if !ok || host != "api.example.test" {
		t.Fatalf("ExtractSNI(v2) = %q %v, want api.example.test true", host, ok)
	}
	if _, ok := SupportedVersionsMap()[quicVersion2]; !ok {
		t.Fatal("SupportedVersions does not list v2")
	}
	// A v2 version with v1 packet-type bits (0x00) is not an
	// Initial: the type field is part of the version's wire
	// format, not a free choice.
	bad := testInitial(t, quicVersion2, string(v1Salt()), frames)
	if got := ClassifyPacket(bad); got != KindOther {
		t.Fatalf("ClassifyPacket(v2 version, v1 type bits) = %v, want KindOther", got)
	}
	if _, ok := ExtractSNI(bad); ok {
		t.Fatal("ExtractSNI accepted a v2 packet with v1 type bits")
	}
}

// SupportedVersionsMap is a test helper over SupportedVersions.
func SupportedVersionsMap() map[uint32]bool {
	m := map[uint32]bool{}
	for _, v := range SupportedVersions {
		m[v] = true
	}
	return m
}

func TestCryptoFrameValidation(t *testing.T) {
	hello := testHello()
	good := cryptoFrame(0, hello)
	cases := map[string][]byte{
		"gap":           cryptoFrame(1, hello[1:]),
		"truncated":     good[:len(good)-1],
		"overflow":      {6, 0x80, 0x01, 0, 0, 1, 0},
		"ack truncated": {2, 0},
		"unknown":       {0x1f},
	}
	conflict := append([]byte(nil), good...)
	conflict = append(conflict, cryptoFrame(0, []byte{2})...)
	cases["overlap conflict"] = conflict
	for name, data := range cases {
		if _, ok, _ := parseCryptoFrames(data); ok {
			t.Errorf("accepted %s", name)
		}
	}
	duplicate := append(append([]byte(nil), good...), good...)
	if _, ok, _ := parseCryptoFrames(duplicate); !ok {
		t.Error("rejected matching retransmission")
	}
	for _, ack := range [][]byte{{2, 0, 0, 0, 0}, {3, 0, 0, 0, 0, 0, 0, 0}} {
		if _, ok, _ := parseCryptoFrames(append(ack, good...)); !ok {
			t.Error("rejected ACK before CRYPTO")
		}
	}
	// A stream with only the first part of the hello is incomplete,
	// not invalid: the server must keep buffering, not fail.
	if _, ok := SNIfromCryptoFrames(cryptoFrame(0, hello[:12])); ok {
		t.Error("partial CRYPTO stream reported SNI")
	}
}

func TestClassifyPacket(t *testing.T) {
	if got := ClassifyPacket(nil); got != KindOther {
		t.Errorf("nil: %v", got)
	}
	if got := ClassifyPacket([]byte{0x40, 0, 0, 0, 1}); got != KindOther {
		t.Errorf("short header: %v", got)
	}
	// Version Negotiation: long header, version 0.
	vn := BuildVersionNegotiation([]byte{9, 9, 9}, nil, []uint32{quicVersion1})
	if got := ClassifyPacket(vn); got != KindVersionNegotiation {
		t.Fatalf("VN packet classified %v", got)
	}
	// Non-Initial long header (Handshake, type bits 10).
	hs := []byte{0xe0, 0, 0, 0, 1, 0}
	if got := ClassifyPacket(hs); got != KindOther {
		t.Errorf("handshake packet: %v", got)
	}
}

func TestVersionNegotiationRoundTrip(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 9, 9}
	// F7-16: BuildVersionNegotiation(dcid, scid) swaps the IDs —
	// the reply DCID is the client's SCID, its SCID the client's
	// DCID — and sets the Fixed Bit.
	pkt := BuildVersionNegotiation(scid, dcid, SupportedVersions)
	if len(pkt) < 12 {
		t.Fatalf("VN packet too short: %d", len(pkt))
	}
	if pkt[0]&0x80 == 0 || pkt[0]&0x40 == 0 {
		t.Fatalf("VN packet first byte = %02x, want long-header form with Fixed Bit set", pkt[0])
	}
	version, gotDCID, gotSCID, ok := ParseLongHeader(pkt)
	if !ok || version != 0 {
		t.Fatalf("ParseLongHeader(VN): version=%x ok=%v", version, ok)
	}
	if !bytes.Equal(gotDCID, scid) {
		t.Fatalf("VN DCID = %x, want client SCID %x", gotDCID, scid)
	}
	if !bytes.Equal(gotSCID, dcid) {
		t.Fatalf("VN SCID = %x, want client DCID %x", gotSCID, dcid)
	}
	// Supported versions follow the SCID.
	off := 1 + 4 + 1 + len(scid) + 1 + len(dcid)
	if off+8 > len(pkt) {
		t.Fatalf("VN packet truncated at versions")
	}
	for i, want := range SupportedVersions {
		if got := binary.BigEndian.Uint32(pkt[off+i*4:]); got != want {
			t.Fatalf("version %d = %x, want %x", i, got, want)
		}
	}
	if _, _, _, ok := ParseLongHeader(pkt[:6]); ok {
		t.Fatal("ParseLongHeader accepted truncated packet")
	}
}

func TestDecryptInitialYieldsFrameStream(t *testing.T) {
	hello := testHello()
	frames := append(cryptoFrame(0, hello), 1)
	packet := testInitial(t, quicVersion1, string(v1Salt()), frames)
	stream, ok := DecryptInitial(packet)
	if !ok {
		t.Fatal("DecryptInitial failed")
	}
	if host, ok := SNIfromCryptoFrames(stream); !ok || host != "api.example.test" {
		t.Fatalf("SNIfromCryptoFrames = %q %v", host, ok)
	}
	// A PING-only Initial decrypts fine but carries no SNI.
	ping := testInitial(t, quicVersion1, string(v1Salt()), []byte{1, 1, 1})
	stream, ok = DecryptInitial(ping)
	if !ok {
		t.Fatal("DecryptInitial(PING) failed")
	}
	if _, ok := SNIfromCryptoFrames(stream); ok {
		t.Fatal("PING-only stream reported SNI")
	}
}

// noSNIHello builds a complete ClientHello with no SNI extension
// (empty extension block): the F7-14 "complete but no SNI" case.
func noSNIHello() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0, 0, 0)
	return append([]byte{1, 0, 0, byte(len(body))}, body...)
}

func TestSNIfromCryptoFramesErrNoSNI(t *testing.T) {
	// A complete ClientHello without SNI is ErrNoSNI, not
	// "incomplete": the server consults the hint table at once.
	_, ok, err := SNIfromCryptoFramesErr(cryptoFrame(0, noSNIHello()))
	if ok {
		t.Fatal("no-SNI hello reported SNI")
	}
	if !errors.Is(err, ErrNoSNI) {
		t.Fatalf("no-SNI hello error = %v, want ErrNoSNI", err)
	}
	// A partial hello (first bytes only) is neither: still
	// waiting for more packets.
	hello := testHello()
	_, ok, err = SNIfromCryptoFramesErr(cryptoFrame(0, hello[:12]))
	if ok || err != nil {
		t.Fatalf("partial hello: ok=%v err=%v, want ok=false err=nil", ok, err)
	}
}

func TestParseCryptoFramesKeepsDataAfterUnknownFrame(t *testing.T) {
	hello := testHello()
	// F7-15: an unknown frame (or CONNECTION_CLOSE) after a
	// complete CRYPTO frame truncates this packet's parse but
	// keeps the already-collected stream — the SNI is still
	// extracted instead of the whole hello being poisoned.
	for name, tail := range map[string][]byte{
		"unknown frame":      {0x1f},
		"connection close":   {0x1c, 0, 0, 0},
		"app close":          {0x1d, 0, 0, 0},
		"unknown + trailing": {0x1f, 6, 0, 0x40, 1, 'x'},
	} {
		frames := append(cryptoFrame(0, hello), tail...)
		sni, ok, err := SNIfromCryptoFramesErr(frames)
		if !ok || err != nil || sni != "api.example.test" {
			t.Errorf("%s: sni=%q ok=%v err=%v, want api.example.test", name, sni, ok, err)
		}
	}
	// The same unknown frame BEFORE any CRYPTO data still yields
	// no SNI (nothing collected yet) but no error either.
	if _, ok, err := SNIfromCryptoFramesErr([]byte{0x1f, 6, 0, 0x40, 1, 'x'}); ok || err != nil {
		t.Errorf("unknown-first: ok=%v err=%v, want ok=false err=nil", ok, err)
	}
}
