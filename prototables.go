package main

import (
	"fmt"
)

// ============================================================================
// OWL PROTO TABLES — DNSSEC / IKE / NTP / TLS-JA3 / CAN Bus constants and
// helpers shared by ODNSSEC, OIKEScan, ONTPScan, OJA3, OCANBus and related tools.
// ============================================================================

// --- DNSSEC -----------------------------------------------------------------

var dnssecAlgs = map[int]string{
	1: "RSAMD5(deprecated)", 3: "DSA/SHA1(deprecated)", 5: "RSASHA1",
	6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
	10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
	15: "ED25519", 16: "ED448", 253: "PRIVATEDNS", 254: "PRIVATEOID",
}

var dnssecDigestAlgs = map[int]string{
	1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384",
}

func dnssecAlgName(n int) string {
	if s, ok := dnssecAlgs[n]; ok {
		return s
	}
	return fmt.Sprintf("ALG%d", n)
}

func dnssecAlgSecure(n int) bool {
	switch n {
	case 8, 10, 13, 14, 15, 16:
		return true
	}
	return false
}

func dnssecAlgDeprecated(n int) bool {
	switch n {
	case 1, 3, 5, 6, 7:
		return true
	}
	return false
}

// --- IKE / IPsec ------------------------------------------------------------

var ikeExchangeTypes = map[int]string{
	1: "Base", 2: "Identity Protection (Main Mode)", 3: "Authentication Only",
	4: "Aggressive", 5: "Informational", 32: "IKE_SA_INIT", 33: "IKE_AUTH",
	34: "CREATE_CHILD_SA", 35: "INFORMATIONAL(v2)",
}

var ikeTransformTypes = map[int]string{
	1: "Encryption", 2: "PRFfunc", 3: "Integrity", 4: "DH Group", 5: "Extended Sequence Numbers",
}

var ikeEncryptionAlgs = map[int]string{
	1: "DES-CBC", 2: "IDEA-CBC", 3: "Blowfish-CBC", 4: "RC5-R16-B64-CBC",
	5: "3DES-CBC", 6: "CAST-CBC", 7: "AES-CBC", 8: "CAMELLIA-CBC",
	12: "AES-CTR", 13: "AES-CCM-8", 14: "AES-CCM-12", 15: "AES-CCM-16",
	18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16", 23: "ChaCha20-Poly1305",
}

var ikeHashAlgs = map[int]string{
	1: "MD5", 2: "SHA1", 3: "Tiger", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512",
}

var ikeDHGroups = map[int]string{
	1: "MODP-768(weak)", 2: "MODP-1024(weak)", 5: "MODP-1536(weak)",
	14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
	19: "ECP-256", 20: "ECP-384", 21: "ECP-521",
	31: "Curve25519", 32: "Curve448",
}

var ikeAuthMethods = map[int]string{
	1: "PSK", 2: "DSS-Sig", 3: "RSA-Sig", 4: "RSA-Enc", 5: "RSA-Enc-Revised",
	9: "ECDSA-SHA256", 10: "ECDSA-SHA384", 11: "ECDSA-SHA512",
}

func ikeEncWeak(id int) bool {
	return id == 1 || id == 5 || id <= 4
}
func ikeDHWeak(id int) bool {
	return id == 1 || id == 2 || id == 5
}
func ikeHashWeak(id int) bool {
	return id == 1 || id == 2
}

// --- NTP --------------------------------------------------------------------

var ntpModes = map[int]string{
	0: "reserved", 1: "symmetric-active", 2: "symmetric-passive",
	3: "client", 4: "server", 5: "broadcast", 6: "control(mode6)", 7: "private(mode7)",
}

var ntpStratumDesc = map[int]string{
	0: "unspecified/invalid", 1: "primary reference (atomic/GPS)",
	16: "unsynchronised",
}

func ntpModeName(m int) string {
	if s, ok := ntpModes[m]; ok {
		return s
	}
	return fmt.Sprintf("mode-%d", m)
}

func ntpIsAmplifiable(m int) bool {
	return m == 6 || m == 7 // mode 6 control / mode 7 monlist
}

// --- TLS / JA3 --------------------------------------------------------------

var tlsVersions = map[uint16]string{
	0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
	0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}

var tlsContentTypes = map[byte]string{
	20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data",
}

var tlsHandshakeTypes = map[byte]string{
	0: "hello_request", 1: "client_hello", 2: "server_hello",
	11: "certificate", 12: "server_key_exchange", 13: "certificate_request",
	14: "server_hello_done", 15: "certificate_verify", 16: "client_key_exchange",
	20: "finished",
}

// Common GREASE values (RFC 8701) that must be filtered from JA3.
var greaseValues = map[uint16]bool{
	0x0a0a: true, 0x1a1a: true, 0x2a2a: true, 0x3a3a: true, 0x4a4a: true,
	0x5a5a: true, 0x6a6a: true, 0x7a7a: true, 0x8a8a: true, 0x9a9a: true,
	0xaaaa: true, 0xbaba: true, 0xcaca: true, 0xdada: true, 0xeaea: true, 0xfafa: true,
}

func isGREASE(v uint16) bool { return greaseValues[v] }

func tlsVersionName(v uint16) string {
	if s, ok := tlsVersions[v]; ok {
		return s
	}
	return fmt.Sprintf("0x%04x", v)
}

// --- CAN Bus ----------------------------------------------------------------

var canStandardIDs = map[uint32]string{
	0x000: "NMT", 0x080: "SYNC", 0x100: "TIME",
	0x180: "TPDO1", 0x200: "RPDO1", 0x280: "TPDO2", 0x300: "RPDO2",
	0x380: "TPDO3", 0x400: "RPDO3", 0x480: "TPDO4", 0x500: "RPDO4",
	0x580: "TSDO", 0x600: "RSDO", 0x700: "Heartbeat/NMT-Error",
}

func canIDName(id uint32) string {
	base := id & 0x780
	if s, ok := canStandardIDs[base]; ok {
		node := id & 0x7F
		if node > 0 {
			return fmt.Sprintf("%s(node=%d)", s, node)
		}
		return s
	}
	return fmt.Sprintf("ID-0x%03X", id)
}

func canIsExtended(id uint32) bool { return id > 0x7FF }

// protoUseAll keeps references live for the compiler.
func protoUseAll() {
	_ = dnssecAlgName(8)
	_ = ikeEncWeak(1)
	_ = ntpModeName(3)
	_ = isGREASE(0x0a0a)
	_ = canIDName(0x180)
	_ = tlsVersionName(0x0303)
}
