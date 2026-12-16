package connectors

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
)

// testPDU returns a PDU with the correct command_length.
func testPDU(cmd, status, seq uint32, body []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(smppHeader+len(body)))
	b = binary.BigEndian.AppendUint32(b, cmd)
	b = binary.BigEndian.AppendUint32(b, status)
	b = binary.BigEndian.AppendUint32(b, seq)
	return append(b, body...)
}

// testHeader returns a header with the command_length n and no body.
func testHeader(n uint32) []byte {
	b := testPDU(cmdSubmitSMResp, 0, 1, nil)
	binary.BigEndian.PutUint32(b, n)
	return b
}

// testConn is a connection to an SMSC for the tests. Read reads the octets of r.
// Write keeps the PDUs that the session sends in w. The session uses no other
// method.
type testConn struct {
	net.Conn
	r io.Reader
	w bytes.Buffer
}

func (c *testConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *testConn) Write(b []byte) (int, error) { return c.w.Write(b) }

// read refuses a command_length of less than 16 or more than maxPDU before it reads
// the body. It does not allocate memory for the body.
func TestSMPPReadLimitsTheLength(t *testing.T) {
	for _, n := range []uint32{0, smppHeader - 1, maxPDU + 1, 16 << 20, 0xFFFFFFFF} {
		// The stream has only the header. If read reads the body, it gets io.EOF.
		s := &smppSession{r: bufio.NewReader(bytes.NewReader(testHeader(n)))}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _, _, err := s.read()
		runtime.ReadMemStats(&after)
		if !errors.Is(err, errSMPPProtocol) {
			t.Errorf("command_length %d: the error is %v, not errSMPPProtocol", n, err)
		}
		// 8 KiB is less than the body of a PDU of maxPDU+1 octets.
		if d := after.TotalAlloc - before.TotalAlloc; d > 8<<10 {
			t.Errorf("command_length %d: read allocated %d octets", n, d)
		}
	}

	// A PDU of maxPDU octets is permitted. read discards its body.
	big := testPDU(cmdSubmitSMResp, 0, 1, make([]byte, maxPDU-smppHeader))
	s := &smppSession{r: bufio.NewReader(bytes.NewReader(append(big, testPDU(cmdEnquireLink, 0, 2, nil)...)))}
	if cmd, _, seq, err := s.read(); err != nil || cmd != cmdSubmitSMResp || seq != 1 {
		t.Fatalf("PDU of maxPDU octets: 0x%08X %d %v", cmd, seq, err)
	}
	if cmd, _, seq, err := s.read(); err != nil || cmd != cmdEnquireLink || seq != 2 {
		t.Fatalf("PDU after the PDU of maxPDU octets: 0x%08X %d %v", cmd, seq, err)
	}
}

// FuzzSMPPRead gives random octets from the SMSC to the session. The session must
// not panic. Each PDU that read returns must agree with its command_length. The
// function call must stop at the first PDU that ends the request, or at the end
// of the octets. Before that PDU, call must send the correct response to each
// request of the SMSC.
func FuzzSMPPRead(f *testing.F) {
	// The seed corpus has each PDU that the session reads from an SMSC. The
	// session sends bind_transmitter with the sequence number 1, submit_sm with 2
	// and unbind with 3.
	bindResp := testPDU(cmdBindTransmitterResp, 0, 1, []byte("SMSC\x00"))
	// bind_transmitter_resp with the TLV sc_interface_version.
	bindRespTLV := testPDU(cmdBindTransmitterResp, 0, 1, []byte("SMSC\x00\x02\x10\x00\x01\x34"))
	submitResp := testPDU(cmdSubmitSMResp, 0, 2, []byte("msg-1\x00"))
	unbindResp := testPDU(cmdUnbindResp, 0, 3, nil)
	enquire := testPDU(cmdEnquireLink, 0, 7, nil)
	cat := func(pdus ...[]byte) []byte { return bytes.Join(pdus, nil) }
	for _, seed := range [][]byte{
		bindResp,
		bindRespTLV,
		testPDU(cmdBindTransmitterResp, 0x0E, 1, nil),
		cat(bindResp, submitResp, unbindResp),
		cat(enquire, bindRespTLV, enquire, submitResp, enquire, unbindResp),
		cat(bindResp, testPDU(cmdSubmitSMResp, 0x58, 2, []byte{0}), unbindResp),
		// A PDU after the PDU that ends the request must not change the result.
		cat(testPDU(cmdGenericNack, 0x03, 1, nil), bindResp),
		cat(bindResp, testPDU(cmdGenericNack, 0x02, 0, nil), submitResp),
		cat(bindResp, testPDU(cmdUnbind, 0, 9, nil), submitResp),
		// Responses to different requests, then the response.
		cat(bindResp, bindResp, testPDU(cmdSubmitSMResp, 0, 5, []byte("old\x00")), submitResp),
		// deliver_sm: a request that a transmitter does not accept.
		cat(bindResp, testPDU(0x00000005, 0, 4, []byte("\x00\x01\x01\x00")), submitResp),
		testHeader(smppHeader - 1),
		testHeader(maxPDU + 1),
		testHeader(0xFFFFFFFF),
		cat(bindResp, testHeader(0)),
		bindResp[:10],
		cat(bindResp, submitResp[:len(submitResp)-1]),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Read each PDU until the first error. The slice pdus has each PDU. The slice
		// ends has the offset of the end of each PDU in data.
		br := bytes.NewReader(data)
		s := &smppSession{r: bufio.NewReader(br)}
		var pdus [][]byte
		var ends []int
		start := 0
		for {
			cmd, status, seq, err := s.read()
			end := len(data) - br.Len() - s.r.Buffered()
			if err != nil {
				checkReadError(t, data[start:], err)
				break
			}
			p := data[start:end]
			if len(p) < smppHeader {
				t.Fatalf("read returned a PDU of %d octets", len(p))
			}
			if n := binary.BigEndian.Uint32(p); n < smppHeader || n > maxPDU || int(n) != len(p) {
				t.Fatalf("read used %d octets for a command_length of %d", len(p), n)
			}
			if cmd != binary.BigEndian.Uint32(p[4:]) || status != binary.BigEndian.Uint32(p[8:]) || seq != binary.BigEndian.Uint32(p[12:]) {
				t.Fatalf("read returned 0x%08X 0x%08X %d for the header %x", cmd, status, seq, p[:smppHeader])
			}
			pdus = append(pdus, p)
			ends = append(ends, end)
			start = end
		}

		// Give the same octets to one session. It sends the requests of Send, until
		// the first error.
		br = bytes.NewReader(data)
		c := &testConn{r: br}
		s = &smppSession{conn: c, r: bufio.NewReader(c)}
		from := 0
		for i, req := range []uint32{cmdBindTransmitter, cmdSubmitSM, cmdUnbind} {
			seq := uint32(i + 1)
			c.w.Reset()
			status, err := s.call(req, nil)
			end := len(data) - br.Len() - s.r.Buffered()

			// Find the first PDU that ends the request. These PDUs end the request:
			//   - The response with the same sequence number.
			//   - generic_nack with the sequence number 0 or the same sequence number.
			//   - unbind.
			// Before that PDU, the session sends enquire_link_resp for each
			// enquire_link. It sends generic_nack for each different request.
			stop := -1
			want := testPDU(req, 0, seq, nil)
			for j := from; j < len(pdus) && stop < 0; j++ {
				id, rseq := binary.BigEndian.Uint32(pdus[j][4:]), binary.BigEndian.Uint32(pdus[j][12:])
				switch {
				case id == cmdEnquireLink:
					want = append(want, testPDU(cmdEnquireLinkResp, 0, rseq, nil)...)
				case id == cmdUnbind:
					want = append(want, testPDU(cmdUnbindResp, 0, rseq, nil)...)
					stop = j
				case id == cmdGenericNack && (rseq == 0 || rseq == seq), id == req|0x80000000 && rseq == seq:
					stop = j
				case id&0x80000000 == 0:
					want = append(want, testPDU(cmdGenericNack, 0x00000003, rseq, nil)...)
				}
			}
			if !bytes.Equal(c.w.Bytes(), want) {
				t.Fatalf("call(0x%08X) sent %x, not %x", req, c.w.Bytes(), want)
			}
			if stop < 0 {
				if err == nil {
					t.Fatalf("call(0x%08X) returned the status 0x%08X without a response", req, status)
				}
				return
			}
			if end != ends[stop] {
				t.Fatalf("call(0x%08X) stopped at the offset %d, not at the end %d of PDU %d", req, end, ends[stop], stop)
			}
			p := pdus[stop]
			resp := binary.BigEndian.Uint32(p[4:]) == req|0x80000000
			if resp != (err == nil) {
				t.Fatalf("call(0x%08X) returned the error %v for the PDU %x", req, err, p[:smppHeader])
			}
			if !resp {
				return
			}
			if status != binary.BigEndian.Uint32(p[8:]) {
				t.Fatalf("call(0x%08X) returned the status 0x%08X for the PDU %x", req, status, p[:smppHeader])
			}
			from = stop + 1
		}
	})
}

// checkReadError makes sure that read returned the correct error for the octets
// rest. rest has the octets after the last PDU that read returned.
func checkReadError(t *testing.T, rest []byte, err error) {
	t.Helper()
	ok := false
	switch {
	case len(rest) == 0:
		ok = errors.Is(err, io.EOF)
	case len(rest) < smppHeader:
		ok = errors.Is(err, io.ErrUnexpectedEOF)
	default:
		n := binary.BigEndian.Uint32(rest)
		switch {
		case n < smppHeader || n > maxPDU:
			ok = errors.Is(err, errSMPPProtocol)
		case int(n) > len(rest):
			// The body is not complete.
			ok = errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		}
	}
	if !ok {
		t.Fatalf("read returned the error %v for the octets %x", err, rest[:min(len(rest), smppHeader)])
	}
}
