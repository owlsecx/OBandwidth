package main

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"net"
	"strings"
)

// ============================================================================
// OWL EXTRA CORE — reusable packet/PCAP parsers, IPv6/CIDR math, encodings,
// histograms and text helpers shared by OWL v2 network/forensic tools.
// ============================================================================

// --- Encodings --------------------------------------------------------------

func b64Encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func b64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}
func b32Encode(b []byte) string { return base32.StdEncoding.EncodeToString(b) }
func b32Decode(s string) ([]byte, error) {
	return base32.StdEncoding.DecodeString(strings.ToUpper(strings.TrimSpace(s)))
}
func crc32Hex(b []byte) string {
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE(b))
}

// hexToBytes parses loose hex (spaces, colons, 0x, newlines) into bytes.
func hexToBytes(s string) ([]byte, error) {
	var clean strings.Builder
	s = strings.ToLower(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '0' && i+1 < len(s) && s[i+1] == 'x' {
			i++
			continue
		}
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			clean.WriteByte(c)
		}
	}
	cs := clean.String()
	if len(cs)%2 == 1 {
		return nil, errors.New("odd hex length")
	}
	return hex.DecodeString(cs)
}

func bytesToHexSpaced(b []byte) string {
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String()
}

// --- IPv6 / CIDR math -------------------------------------------------------

func expandIPv6(ip net.IP) string {
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return ip.String()
	}
	var groups []string
	for i := 0; i < 16; i += 2 {
		groups = append(groups, fmt.Sprintf("%02x%02x", v6[i], v6[i+1]))
	}
	return strings.Join(groups, ":")
}

func ipv6Type(ip net.IP) string {
	if ip.To4() != nil {
		return "ipv4-mapped"
	}
	switch {
	case ip.IsLoopback():
		return "loopback (::1)"
	case ip.IsLinkLocalUnicast():
		return "link-local (fe80::/10)"
	case ip.IsLinkLocalMulticast():
		return "link-local-multicast"
	case ip.IsMulticast():
		return "multicast (ff00::/8)"
	case ip.IsGlobalUnicast():
		if len(ip) == 16 && ip[0]&0xfe == 0xfc {
			return "unique-local (fc00::/7)"
		}
		return "global-unicast"
	case ip.IsUnspecified():
		return "unspecified (::)"
	}
	return "unknown"
}

func eui64FromMAC(mac net.HardwareAddr) string {
	if len(mac) != 6 {
		return ""
	}
	b := []byte{mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]}
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
}

func cidrContains(cidr string, ip string) (bool, error) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false, err
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false, errors.New("bad ip")
	}
	return n.Contains(p), nil
}

func cidrOverlap(a, b string) (bool, error) {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false, err
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false, err
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP), nil
}

// rangeToCIDRs converts an inclusive IPv4 range to a minimal CIDR set.
func rangeToCIDRs(start, end uint32) []string {
	var out []string
	for start <= end {
		maxSize := 32
		for maxSize > 0 {
			mask := uint32(0xFFFFFFFF) << uint(32-(maxSize-1))
			if start&mask != start {
				break
			}
			maxSize--
		}
		x := 32 - int(math.Floor(math.Log2(float64(end-start+1))))
		if maxSize < x {
			maxSize = x
		}
		out = append(out, fmt.Sprintf("%s/%d", u32ToDotted(start), maxSize))
		add := uint32(1) << uint(32-maxSize)
		if start+add-1 < start {
			break
		}
		start += add
	}
	return out
}

// --- Ethernet / IP / TCP / UDP / ICMP header parsers ------------------------

type EthHeader struct {
	Dst       net.HardwareAddr
	Src       net.HardwareAddr
	EtherType uint16
	Payload   []byte
}

func parseEthernet(b []byte) (*EthHeader, error) {
	if len(b) < 14 {
		return nil, errors.New("short ethernet frame")
	}
	h := &EthHeader{
		Dst:       net.HardwareAddr(append([]byte(nil), b[0:6]...)),
		Src:       net.HardwareAddr(append([]byte(nil), b[6:12]...)),
		EtherType: binary.BigEndian.Uint16(b[12:14]),
	}
	off := 14
	// VLAN 802.1Q
	if h.EtherType == 0x8100 && len(b) >= 18 {
		h.EtherType = binary.BigEndian.Uint16(b[16:18])
		off = 18
	}
	h.Payload = b[off:]
	return h, nil
}

type IPv4Header struct {
	Version  int
	IHL      int
	TOS      int
	Length   int
	ID       int
	Flags    int
	FragOff  int
	TTL      int
	Protocol int
	Checksum int
	Src      net.IP
	Dst      net.IP
	Payload  []byte
}

func parseIPv4(b []byte) (*IPv4Header, error) {
	if len(b) < 20 {
		return nil, errors.New("short IPv4 header")
	}
	ver := int(b[0] >> 4)
	if ver != 4 {
		return nil, fmt.Errorf("not IPv4 (version=%d)", ver)
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return nil, errors.New("bad IHL")
	}
	h := &IPv4Header{
		Version:  ver,
		IHL:      ihl,
		TOS:      int(b[1]),
		Length:   int(binary.BigEndian.Uint16(b[2:4])),
		ID:       int(binary.BigEndian.Uint16(b[4:6])),
		Flags:    int(b[6] >> 5),
		FragOff:  int(binary.BigEndian.Uint16(b[6:8]) & 0x1fff),
		TTL:      int(b[8]),
		Protocol: int(b[9]),
		Checksum: int(binary.BigEndian.Uint16(b[10:12])),
		Src:      net.IP(append([]byte(nil), b[12:16]...)),
		Dst:      net.IP(append([]byte(nil), b[16:20]...)),
	}
	if len(b) > ihl {
		h.Payload = b[ihl:]
	}
	return h, nil
}

type TCPHeader struct {
	SrcPort int
	DstPort int
	Seq     uint32
	Ack     uint32
	Offset  int
	Flags   int
	Window  int
	Payload []byte
}

func parseTCP(b []byte) (*TCPHeader, error) {
	if len(b) < 20 {
		return nil, errors.New("short TCP header")
	}
	off := int(b[12]>>4) * 4
	if off < 20 {
		off = 20
	}
	h := &TCPHeader{
		SrcPort: int(binary.BigEndian.Uint16(b[0:2])),
		DstPort: int(binary.BigEndian.Uint16(b[2:4])),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		Ack:     binary.BigEndian.Uint32(b[8:12]),
		Offset:  off,
		Flags:   int(b[13]),
		Window:  int(binary.BigEndian.Uint16(b[14:16])),
	}
	if len(b) > off {
		h.Payload = b[off:]
	}
	return h, nil
}

type UDPHeader struct {
	SrcPort  int
	DstPort  int
	Length   int
	Checksum int
	Payload  []byte
}

func parseUDP(b []byte) (*UDPHeader, error) {
	if len(b) < 8 {
		return nil, errors.New("short UDP header")
	}
	h := &UDPHeader{
		SrcPort:  int(binary.BigEndian.Uint16(b[0:2])),
		DstPort:  int(binary.BigEndian.Uint16(b[2:4])),
		Length:   int(binary.BigEndian.Uint16(b[4:6])),
		Checksum: int(binary.BigEndian.Uint16(b[6:8])),
	}
	if len(b) > 8 {
		h.Payload = b[8:]
	}
	return h, nil
}

type ICMPHeader struct {
	Type     int
	Code     int
	Checksum int
	ID       int
	Seq      int
	Payload  []byte
}

func parseICMP(b []byte) (*ICMPHeader, error) {
	if len(b) < 8 {
		return nil, errors.New("short ICMP header")
	}
	h := &ICMPHeader{
		Type:     int(b[0]),
		Code:     int(b[1]),
		Checksum: int(binary.BigEndian.Uint16(b[2:4])),
		ID:       int(binary.BigEndian.Uint16(b[4:6])),
		Seq:      int(binary.BigEndian.Uint16(b[6:8])),
	}
	if len(b) > 8 {
		h.Payload = b[8:]
	}
	return h, nil
}

// --- Minimal PCAP reader (classic libpcap format) ---------------------------

type PcapPacket struct {
	TsSec  uint32
	TsUsec uint32
	Data   []byte
}

type PcapFile struct {
	LinkType uint32
	Swapped  bool
	Packets  []PcapPacket
}

func parsePcap(data []byte) (*PcapFile, error) {
	if len(data) < 24 {
		return nil, errors.New("file too small for pcap header")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	var bo binary.ByteOrder
	swapped := false
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
		swapped = true
	default:
		return nil, fmt.Errorf("not a pcap file (magic=%08x)", magic)
	}
	pf := &PcapFile{LinkType: bo.Uint32(data[20:24]), Swapped: swapped}
	off := 24
	for off+16 <= len(data) {
		tsSec := bo.Uint32(data[off : off+4])
		tsUsec := bo.Uint32(data[off+4 : off+8])
		inclLen := bo.Uint32(data[off+8 : off+12])
		off += 16
		if off+int(inclLen) > len(data) {
			break
		}
		pkt := PcapPacket{TsSec: tsSec, TsUsec: tsUsec, Data: data[off : off+int(inclLen)]}
		pf.Packets = append(pf.Packets, pkt)
		off += int(inclLen)
	}
	return pf, nil
}

func linkTypeName(lt uint32) string {
	switch lt {
	case 0:
		return "NULL"
	case 1:
		return "ETHERNET"
	case 101:
		return "RAW"
	case 113:
		return "LINUX_SLL"
	case 127:
		return "IEEE802_11_RADIOTAP"
	case 228:
		return "IPV4"
	case 229:
		return "IPV6"
	}
	return fmt.Sprintf("LINKTYPE_%d", lt)
}

// --- Histograms & rolling stats ---------------------------------------------

type Histogram struct {
	Bins   []int
	Min    float64
	Max    float64
	Width  float64
	Counts []int
	Total  int
}

func newHistogram(values []float64, bins int) Histogram {
	h := Histogram{Counts: make([]int, bins)}
	if len(values) == 0 || bins <= 0 {
		return h
	}
	h.Min = minF(values)
	h.Max = maxF(values)
	h.Width = (h.Max - h.Min) / float64(bins)
	if h.Width == 0 {
		h.Width = 1
	}
	for _, v := range values {
		idx := int((v - h.Min) / h.Width)
		if idx < 0 {
			idx = 0
		}
		if idx >= bins {
			idx = bins - 1
		}
		h.Counts[idx]++
		h.Total++
	}
	return h
}

func (h Histogram) render(width int) string {
	var b strings.Builder
	maxc := 0
	for _, c := range h.Counts {
		if c > maxc {
			maxc = c
		}
	}
	for i, c := range h.Counts {
		lo := h.Min + float64(i)*h.Width
		frac := 0.0
		if maxc > 0 {
			frac = float64(c) / float64(maxc)
		}
		fmt.Fprintf(&b, "  %10.2f │ %s %d\n", lo, asciiBar(frac, width), c)
	}
	return b.String()
}

// chiSquareUniform tests how far a byte distribution is from uniform.
func chiSquareUniform(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	expected := float64(len(data)) / 256.0
	var chi float64
	for _, c := range counts {
		d := float64(c) - expected
		chi += d * d / expected
	}
	return chi
}

// indexOfCoincidence measures repetition in a byte stream (crypto heuristic).
func indexOfCoincidence(data []byte) float64 {
	if len(data) < 2 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var sum float64
	for _, c := range counts {
		sum += float64(c) * float64(c-1)
	}
	return sum / (n * (n - 1))
}

// --- Text helpers -----------------------------------------------------------

func wrapText(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := words[0]
		for _, w := range words[1:] {
			if len(cur)+1+len(w) > width {
				out = append(out, cur)
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func kv(k, v string) {
	fmt.Printf("  %s %s\n", col(pad(k+":", 16), DIM), col(v, W))
}

func centre(s string, width int) string {
	if len(s) >= width {
		return s
	}
	pad := (width - len(s)) / 2
	return strings.Repeat(" ", pad) + s
}

func boolStr(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func plural(n int, s string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, s)
	}
	return fmt.Sprintf("%d %ss", n, s)
}

// extraUseAll references optional symbols so imports stay satisfied.
func extraUseAll() {
	_ = base64.RawStdEncoding
	_ = base32.HexEncoding
	_ = crc32.IEEE
}
