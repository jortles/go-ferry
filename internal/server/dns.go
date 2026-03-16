package server

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
)

// DNSServer listens on UDP and tunnels ferry commands over DNS TXT queries.
// The agent sends TXT queries directly to this server's IP (no delegation needed).
// Query format: <hex_payload>.<op>.<session>.ferry
// Reply: DNS response with TXT record containing hex-encoded reply payload.
type DNSServer struct {
	Addr  string
	stage *Stage
	// Per-session upload state
	mu       sync.Mutex
	sessions map[string]*uploadSession
	getCache map[string][]byte
}

type uploadSession struct {
	name   string
	f      *os.File
	expect uint32
}

func NewDNSServer(addr string, stage *Stage) *DNSServer {
	return &DNSServer{
		Addr:     addr,
		stage:    stage,
		sessions: make(map[string]*uploadSession),
		getCache: make(map[string][]byte),
	}
}

func (s *DNSServer) ListenAndServe() error {
	conn, err := net.ListenPacket("udp", s.Addr)
	if err != nil {
		return err
	}
	fmt.Printf("  [DNS] listening on %s\n", s.Addr)
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handleQuery(conn, addr, pkt)
	}
}

func (s *DNSServer) handleQuery(conn net.PacketConn, addr net.Addr, pkt []byte) {
	if len(pkt) < 12 {
		return
	}
	id := binary.BigEndian.Uint16(pkt[:2])
	qdCount := int(binary.BigEndian.Uint16(pkt[4:]))
	if qdCount == 0 {
		return
	}

	// Extract query name
	off := 12
	qname := extractDNSName(pkt, off)
	// Advance past qname, type, class
	for off < len(pkt) && pkt[off] != 0 {
		if pkt[off]&0xC0 == 0xC0 {
			off += 2
			break
		}
		off += 1 + int(pkt[off])
	}

	// Parse: labels[0..n-4]=hex_data, labels[n-3]=op, labels[n-2]=session, labels[n-1]="ferry"
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(qname), "."), ".")
	if len(labels) < 4 || labels[len(labels)-1] != "ferry" {
		return
	}
	op := labels[len(labels)-3]
	session := labels[len(labels)-2]
	hexParts := labels[:len(labels)-3]
	rawHex := strings.Join(hexParts, "")
	payload, _ := hex.DecodeString(rawHex)

	replyPayload := s.dispatch(op, session, payload)

	reply := buildDNSTXTReply(id, qname, hex.EncodeToString(replyPayload))
	conn.WriteTo(reply, addr)
}

func (s *DNSServer) dispatch(op, session string, payload []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch op {
	case "pu": // put-init: payload = filename
		name := string(payload)
		if prev, ok := s.sessions[session]; ok {
			prev.f.Close()
		}
		f, err := s.stage.StoreDirect(name)
		if err != nil {
			return []byte("ERR:" + err.Error())
		}
		s.sessions[session] = &uploadSession{name: name, f: f, expect: 0}
		return []byte("OK")

	case "pd": // put-data: payload = [4-byte seq][data]
		sess, ok := s.sessions[session]
		if !ok {
			return []byte("ERR:no session")
		}
		if len(payload) < 4 {
			return []byte("ERR:short payload")
		}
		seq := binary.BigEndian.Uint32(payload[:4])
		data := payload[4:]
		if seq != sess.expect {
			return []byte(fmt.Sprintf("ERR:seq mismatch want %d got %d", sess.expect, seq))
		}
		sess.f.Write(data)
		sess.expect++
		return []byte("OK")

	case "pe": // put-end
		sess, ok := s.sessions[session]
		if !ok {
			return []byte("ERR:no session")
		}
		sess.f.Close()
		fmt.Printf("  [DNS] stored %s\n", sess.name)
		delete(s.sessions, session)
		return []byte("OK")

	case "gr": // get-request: payload = filename
		name := string(payload)
		data, err := s.stage.ReadAll(name)
		if err != nil {
			return []byte("ERR:" + err.Error())
		}
		const chunkSize = 90 // bytes per DNS response (hex encoded = 180 chars, fits in TXT)
		// Store chunks in getCache keyed by session+name
		s.getCache[session+":"+name] = data
		total := (len(data) + chunkSize - 1) / chunkSize
		// Return: [4-byte total_chunks][first chunk]
		first := data
		if len(first) > chunkSize {
			first = data[:chunkSize]
		}
		resp := make([]byte, 4+len(first))
		binary.BigEndian.PutUint32(resp[:4], uint32(total))
		copy(resp[4:], first)
		return resp

	case "gn": // get-next: payload = [4-byte chunk_index]
		if len(payload) < 4 {
			return []byte("ERR:short")
		}
		idx := int(binary.BigEndian.Uint32(payload[:4]))
		// Find any cached data for this session (scan by prefix)
		var data []byte
		for k, v := range s.getCache {
			if strings.HasPrefix(k, session+":") {
				data = v
				break
			}
		}
		if data == nil {
			return []byte("ERR:no cache")
		}
		const chunkSize = 90
		start := idx * chunkSize
		if start >= len(data) {
			return []byte{}
		}
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		return data[start:end]

	case "lr": // list-request
		names, err := s.stage.List()
		if err != nil {
			return []byte("ERR:" + err.Error())
		}
		return []byte(strings.Join(names, "\n"))

	default:
		return []byte("ERR:unknown op " + op)
	}
}

// ─── Minimal DNS packet helpers ───────────────────────────────────────────────

func extractDNSName(pkt []byte, off int) string {
	var parts []string
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 {
			break
		}
		off++
		if off+l > len(pkt) {
			break
		}
		parts = append(parts, string(pkt[off:off+l]))
		off += l
	}
	return strings.Join(parts, ".") + "."
}

func buildDNSTXTReply(id uint16, qname, txtData string) []byte {
	var pkt []byte
	// Header
	pkt = append(pkt, byte(id>>8), byte(id))
	pkt = append(pkt, 0x81, 0x80) // QR=1, RA=1
	pkt = append(pkt, 0x00, 0x01) // QDCount=1
	pkt = append(pkt, 0x00, 0x01) // ANCount=1
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00)
	// Question
	qnameBytes := encodeDNSName(qname)
	pkt = append(pkt, qnameBytes...)
	pkt = append(pkt, 0x00, 0x10) // Type TXT
	pkt = append(pkt, 0x00, 0x01) // Class IN
	// Answer
	pkt = append(pkt, 0xC0, 0x0C) // pointer to question qname
	pkt = append(pkt, 0x00, 0x10) // Type TXT
	pkt = append(pkt, 0x00, 0x01) // Class IN
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x3C) // TTL = 60
	// RDATA: [2-byte rdlength][1-byte strlen][string]
	if len(txtData) > 255 {
		txtData = txtData[:255]
	}
	rdlen := uint16(1 + len(txtData))
	pkt = append(pkt, byte(rdlen>>8), byte(rdlen))
	pkt = append(pkt, byte(len(txtData)))
	pkt = append(pkt, []byte(txtData)...)
	return pkt
}

func encodeDNSName(name string) []byte {
	var out []byte
	name = strings.TrimSuffix(name, ".")
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0x00)
	return out
}
