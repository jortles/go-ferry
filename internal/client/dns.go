// DNS tunneling transport.
//
// Wire format: the agent sends DNS TXT queries directly to the server's IP on
// UDP port 5353 (bypasses system resolver). Data is hex-encoded and split into
// 63-char labels (DNS label max).
//
// Query name: <hex_part0>.<hex_part1>.<op>.<session>.ferry
//   op: pu (put-request), pd (put-data), pe (put-end),
//       gr (get-request), gn (get-next), lr (list-req)
//
// Reply: DNS TXT record with hex-encoded payload, or "OK"/"ERR:<msg>".
//
// Each round-trip carries up to 3×63/2 = 94 raw bytes of user data.
// Larger transfers iterate until done.
package client

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	dnsMaxLabel    = 63    // chars per label
	dnsPayloadCols = 3     // labels used for payload
	dnsMaxPayload  = dnsMaxLabel * dnsPayloadCols / 2 // raw bytes per query
	dnsTimeout     = 5 * time.Second
)

// DNSClient tunnels data via DNS TXT queries to the ferry server.
type DNSClient struct {
	serverIP string
	port     int
	session  string
}

func NewDNSClient(serverIP string, port int) *DNSClient {
	return &DNSClient{
		serverIP: serverIP,
		port:     port,
		session:  fmt.Sprintf("%08x", rand.Uint32()),
	}
}

// query sends a DNS TXT query encoding payload under op and returns the server's TXT response.
func (c *DNSClient) query(op string, payload []byte) ([]byte, error) {
	// Encode payload as hex, split into 63-char labels
	h := hex.EncodeToString(payload)
	if h == "" {
		h = "00"
	}
	var labels []string
	for len(h) > 0 {
		end := dnsMaxLabel
		if end > len(h) {
			end = len(h)
		}
		labels = append(labels, h[:end])
		h = h[end:]
	}
	// Build FQDN: <labels...>.<op>.<session>.ferry
	parts := append(labels, op, c.session, "ferry")
	qname := strings.Join(parts, ".")

	pkt := buildDNSQuery(qname)

	conn, err := net.DialTimeout("udp", fmt.Sprintf("%s:%d", c.serverIP, c.port), dnsTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(dnsTimeout))

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return parseDNSTXTReply(resp[:n])
}

func (c *DNSClient) Put(localPath, remoteName string) error {
	if remoteName == "" {
		remoteName = filepath.Base(localPath)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	// Initiate: send filename
	resp, err := c.query("pu", []byte(remoteName))
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(resp), "OK") {
		return fmt.Errorf("server: %s", resp)
	}

	// Stream data
	buf := make([]byte, dnsMaxPayload)
	seqBuf := make([]byte, 4)
	for seq := uint32(0); ; seq++ {
		n, readErr := f.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(seqBuf, seq)
			chunk := append(seqBuf, buf[:n]...)
			resp, err := c.query("pd", chunk)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(string(resp), "OK") {
				return fmt.Errorf("server: %s", resp)
			}
		}
		if readErr != nil {
			break
		}
	}
	// End
	resp, err = c.query("pe", []byte(remoteName))
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(resp), "OK") {
		return fmt.Errorf("server: %s", resp)
	}
	return nil
}

func (c *DNSClient) Get(remoteName, localDest string) error {
	if localDest == "" {
		localDest = remoteName
	}
	f, err := os.Create(localDest)
	if err != nil {
		return err
	}
	defer f.Close()

	// Request file
	resp, err := c.query("gr", []byte(remoteName))
	if err != nil {
		return err
	}
	// resp = [4-byte total_chunks][first chunk data]
	if len(resp) < 4 {
		return fmt.Errorf("bad get response")
	}
	totalChunks := int(binary.BigEndian.Uint32(resp[:4]))
	if _, err := f.Write(resp[4:]); err != nil {
		return err
	}

	seqBuf := make([]byte, 4)
	for i := 1; i < totalChunks; i++ {
		binary.BigEndian.PutUint32(seqBuf, uint32(i))
		resp, err = c.query("gn", seqBuf)
		if err != nil {
			return err
		}
		if _, err := f.Write(resp); err != nil {
			return err
		}
	}
	return nil
}

func (c *DNSClient) List() ([]string, error) {
	resp, err := c.query("lr", nil)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, nil
	}
	return strings.Split(string(resp), "\n"), nil
}

func (c *DNSClient) Close() error { return nil }

// ─── Minimal DNS packet encoder/decoder ──────────────────────────────────────

func buildDNSQuery(qname string) []byte {
	id := uint16(rand.Uint32())
	pkt := make([]byte, 0, 64)
	// Header
	pkt = append(pkt, byte(id>>8), byte(id))       // ID
	pkt = append(pkt, 0x01, 0x00)                   // Flags: RD set
	pkt = append(pkt, 0x00, 0x01)                   // QDCount = 1
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00) // AN/NS/AR = 0
	// Question
	for _, label := range strings.Split(qname, ".") {
		if label == "" {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0x00)       // root
	pkt = append(pkt, 0x00, 0x10) // Type TXT
	pkt = append(pkt, 0x00, 0x01) // Class IN
	return pkt
}

// parseDNSTXTReply extracts the TXT record RDATA string from a DNS reply.
func parseDNSTXTReply(pkt []byte) ([]byte, error) {
	if len(pkt) < 12 {
		return nil, fmt.Errorf("dns reply too short")
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:]))
	if anCount == 0 {
		return nil, fmt.Errorf("no answers in dns reply")
	}
	// Skip header (12) and question section
	off := 12
	for i := 0; i < qdCount && off < len(pkt); i++ {
		off = skipDNSName(pkt, off)
		off += 4 // Type + Class
	}
	// Parse first answer
	off = skipDNSName(pkt, off)
	if off+10 > len(pkt) {
		return nil, fmt.Errorf("truncated dns answer")
	}
	rtype := binary.BigEndian.Uint16(pkt[off:])
	off += 8 // type(2) + class(2) + ttl(4)
	rdlen := int(binary.BigEndian.Uint16(pkt[off:]))
	off += 2
	if off+rdlen > len(pkt) {
		return nil, fmt.Errorf("truncated rdata")
	}
	if rtype != 16 { // Not TXT
		return nil, fmt.Errorf("expected TXT record, got type %d", rtype)
	}
	// TXT RDATA: [1-byte len][string]...
	rdata := pkt[off : off+rdlen]
	var txt []byte
	for pos := 0; pos < len(rdata); {
		slen := int(rdata[pos])
		pos++
		if pos+slen > len(rdata) {
			break
		}
		txt = append(txt, rdata[pos:pos+slen]...)
		pos += slen
	}
	// Decode hex
	if isHex(string(txt)) {
		decoded, err := hex.DecodeString(string(txt))
		if err == nil {
			return decoded, nil
		}
	}
	return txt, nil
}

func skipDNSName(pkt []byte, off int) int {
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			return off + 1
		}
		if l&0xC0 == 0xC0 { // pointer
			return off + 2
		}
		off += 1 + l
	}
	return off
}

func isHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

