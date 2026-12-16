package connectors

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/module"
)

// SMSSMPP sends each SMS to the SMS center (SMSC) of a network operator with SMPP
// 3.4. It operates in an air gap.
const SMSSMPP = "sms.smpp"

// smsSMPPSchema is the configuration schema of sms.smpp. The member host gives the
// host of the SMSC (x-oathid-host). The member password names the tenant secret
// with the password of the bind.
const smsSMPPSchema = `{
	"type": "object",
	"properties": {
		"host": {"type": "string", "minLength": 1, "maxLength": 255, "x-oathid-host": true,
			"pattern": "^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\\.?|[0-9A-Fa-f.]*:[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*)$",
			"description": "The DNS name or the IP address of the SMSC, without a port."},
		"port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 2775},
		"tls": {"type": "boolean", "default": true,
			"description": "true (the default): the connection uses TLS. false: the connection has no TLS, and only an SMSC at a private, loopback, link-local or unique local address gets it."},
		"ca_pem": {"type": "string", "maxLength": 65536,
			"description": "The PEM certificates of the certificate authorities for the TLS connection. Without a value, the connector uses the certificates of the system."},
		"system_id": {"type": "string", "minLength": 1, "maxLength": 15, "pattern": "^[\\x20-\\x7E]*$"},
		"password": {"type": "string", "x-oathid-secret": true,
			"description": "The name of the tenant secret with the password of the bind."},
		"system_type": {"type": "string", "maxLength": 12, "pattern": "^[\\x20-\\x7E]*$"},
		"source_addr": {"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[\\x20-\\x7E]*$",
			"description": "The sender: a phone number in the E.164 format, a short code or an alphanumeric sender ID."},
		"source_addr_ton": {"type": "integer", "minimum": 0, "maximum": 6},
		"source_addr_npi": {"type": "integer", "minimum": 0, "maximum": 18},
		"encoding": {"enum": ["gsm7", "latin1", "ucs2"], "default": "gsm7",
			"description": "The encoding of the text: gsm7 (data_coding 0), latin1 (data_coding 3) or ucs2 (data_coding 8). With gsm7 or latin1, a text with a character outside the alphabet uses UCS-2."}
	},
	"required": ["host", "system_id", "password", "source_addr"],
	"if": {"properties": {"tls": {"const": false}}, "required": ["tls"]},
	"then": {"not": {"required": ["ca_pem"]}},
	"additionalProperties": false
}`

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:           SMSSMPP,
		CoreAPI:      module.CoreAPIv1_3,
		Name:         "SMPP 3.4",
		ConfigSchema: json.RawMessage(smsSMPPSchema),
		New:          func(c module.Context) (sms.Sender, error) { return &smsSMPP{c: c}, nil },
	})
}

// smsSMPP is the module sms.smpp. For each message, it connects to the SMSC, binds
// as a transmitter, sends submit_sm, reads the response and unbinds.
type smsSMPP struct {
	c module.Context
}

// smppConfig is the configuration of sms.smpp for a tenant.
type smppConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	TLS           *bool  `json:"tls"`
	CAPEM         string `json:"ca_pem"`
	SystemID      string `json:"system_id"`
	Password      string `json:"password"`
	SystemType    string `json:"system_type"`
	SourceAddr    string `json:"source_addr"`
	SourceAddrTON *int   `json:"source_addr_ton"`
	SourceAddrNPI *int   `json:"source_addr_npi"`
	Encoding      string `json:"encoding"`
}

// The SMPP 3.4 command IDs that sms.smpp uses.
const (
	cmdGenericNack         uint32 = 0x80000000
	cmdBindTransmitter     uint32 = 0x00000002
	cmdBindTransmitterResp uint32 = 0x80000002
	cmdSubmitSM            uint32 = 0x00000004
	cmdSubmitSMResp        uint32 = 0x80000004
	cmdUnbind              uint32 = 0x00000006
	cmdUnbindResp          uint32 = 0x80000006
	cmdEnquireLink         uint32 = 0x00000015
	cmdEnquireLinkResp     uint32 = 0x80000015
)

// The values of the PDUs of sms.smpp.
const (
	smppVersion       = 0x34 // interface_version: SMPP 3.4
	tonUnknown        = 0x00
	tonInternational  = 0x01
	tonAlphanumeric   = 0x05
	npiUnknown        = 0x00
	npiISDN           = 0x01
	tagMessagePayload = 0x0424
	// maxPDU is the maximum length of a PDU from the SMSC. A longer PDU stops the
	// session: the module does not keep a large PDU in memory.
	maxPDU = 64 << 10
	// smppHeader is the length of the header of a PDU.
	smppHeader = 16
	// maxPasswordOctets is the maximum length of the password. SMPP 3.4 permits 8
	// octets, but some SMSCs accept a longer password: the SMSC does the check.
	maxPasswordOctets = 64
	// smppTimeout is the maximum time of one message: the connection, the bind, the
	// submit and the unbind.
	smppTimeout = 10 * time.Second
	// unbindWait is the maximum time of the unbind after the submit.
	unbindWait = time.Second
)

// smppStatus are the names of frequent command_status values of SMPP 3.4.
var smppStatus = map[uint32]string{
	0x00000001: "ESME_RINVMSGLEN",
	0x00000003: "ESME_RINVCMDID",
	0x00000005: "ESME_RALYBND",
	0x00000008: "ESME_RSYSERR",
	0x0000000A: "ESME_RINVSRCADR",
	0x0000000B: "ESME_RINVDSTADR",
	0x0000000D: "ESME_RBINDFAIL",
	0x0000000E: "ESME_RINVPASWD",
	0x0000000F: "ESME_RINVSYSID",
	0x00000014: "ESME_RMSGQFUL",
	0x00000045: "ESME_RSUBMITFAIL",
	0x00000058: "ESME_RTHROTTLED",
}

func statusText(s uint32) string {
	if n, ok := smppStatus[s]; ok {
		return fmt.Sprintf("0x%08X (%s)", s, n)
	}
	return fmt.Sprintf("0x%08X", s)
}

// e164Re is a phone number in the E.164 format.
var e164Re = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// digitsRe is a sender address of digits only, with an optional "+".
var digitsRe = regexp.MustCompile(`^\+?[0-9]+$`)

func (s *smsSMPP) Send(ctx context.Context, m sms.Message) error {
	var cfg smppConfig
	if len(m.Config) > 0 {
		if err := json.Unmarshal(m.Config, &cfg); err != nil {
			return errors.New("sms.smpp: the module configuration is not valid")
		}
	}
	if cfg.Host == "" || cfg.SystemID == "" || cfg.Password == "" || cfg.SourceAddr == "" {
		return errors.New("sms.smpp: the module configuration must have host, system_id, password and source_addr")
	}
	if !e164Re.MatchString(m.To) {
		return errors.New("sms.smpp: the phone number of the message is not in the E.164 format")
	}
	host := cfg.Host
	if _, _, err := net.SplitHostPort(host); err == nil || strings.ContainsAny(host, "/[]") {
		return errors.New("sms.smpp: the host of the module configuration is not a DNS name or an IP address: give the port in the member port")
	}
	if strings.ContainsRune(cfg.SystemID, 0) || strings.ContainsRune(cfg.SystemType, 0) {
		return errors.New("sms.smpp: system_id and system_type of the module configuration must not contain a NUL character")
	}
	port := cfg.Port
	if port == 0 {
		port = 2775
	}
	password, err := s.c.Secret(ctx, m.TenantID, cfg.Password)
	if err != nil {
		return fmt.Errorf("sms.smpp: read the password: %w", err)
	}
	if len(password) > maxPasswordOctets || strings.ContainsRune(password, 0) {
		return fmt.Errorf("sms.smpp: the password must have a maximum of %d octets and no NUL character", maxPasswordOctets)
	}
	submit, err := submitBody(cfg, m.To, m.Text)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, smppTimeout)
	defer cancel()
	conn, err := s.c.Dial(ctx, m.TenantID, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("sms.smpp: connect to %s: %w", host, err)
	}
	defer conn.Close()
	// The end of the context stops each read and write of the session.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	useTLS := cfg.TLS == nil || *cfg.TLS
	if !useTLS && !notPublic(conn.RemoteAddr()) {
		// The password and the codes must not go through a public network as clear
		// text (record 0032, item 82). The module sends no PDU.
		return fmt.Errorf("sms.smpp: the SMSC %s has a public address: a connection without TLS is permitted only to a private, loopback, link-local or unique local address", host)
	}
	if useTLS {
		tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
		if cfg.CAPEM != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
				return errors.New("sms.smpp: ca_pem of the module configuration has no valid certificate")
			}
			tc.RootCAs = pool
		}
		t := tls.Client(conn, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("sms.smpp: the TLS handshake with %s failed: %w", host, err)
		}
		conn = t
	}
	sess := &smppSession{conn: conn, r: bufio.NewReader(conn)}

	var bind []byte
	bind = cString(bind, cfg.SystemID)
	bind = cString(bind, password)
	bind = cString(bind, cfg.SystemType)
	bind = append(bind, smppVersion, tonUnknown, npiUnknown)
	bind = cString(bind, "") // address_range
	if st, err := sess.call(cmdBindTransmitter, bind); err != nil {
		return fmt.Errorf("sms.smpp: bind_transmitter: %w", err)
	} else if st != 0 {
		return fmt.Errorf("sms.smpp: the SMSC refused the bind with the status %s", statusText(st))
	}
	st, err := sess.call(cmdSubmitSM, submit)
	if err != nil {
		return fmt.Errorf("sms.smpp: submit_sm: %w", err)
	}
	// The unbind is a courtesy to the SMSC: its result does not change the result of
	// the submit. Thus it waits only a short time for the response.
	if dl := time.Now().Add(unbindWait); dl.Before(deadline(ctx)) {
		_ = conn.SetDeadline(dl)
	}
	_, _ = sess.call(cmdUnbind, nil)
	if st != 0 {
		return fmt.Errorf("sms.smpp: the SMSC refused the message with the status %s", statusText(st))
	}
	return nil
}

// SMPPPlaintext tells if the members modules and module_config of the settings of a
// tenant select sms.smpp with "tls": false (record 0032, item 82). Then the system
// ID and the password of the bind go over the link without encryption.
func SMPPPlaintext(modules map[string]string, configs map[string]json.RawMessage) bool {
	if module.Selected(modules, module.SlotSMSProvider) != SMSSMPP {
		return false
	}
	var cfg struct {
		TLS *bool `json:"tls"`
	}
	if json.Unmarshal(configs[module.SlotSMSProvider], &cfg) != nil {
		return false
	}
	return cfg.TLS != nil && !*cfg.TLS
}

// notPublic tells if the address of a connection is a private (also unique local),
// loopback or link-local address. The dialer of the core connects to such an
// address only in a network of OATHID_OUTBOUND_ALLOWED_NETWORKS (package outbound).
// This rule is the TLS rule of the module, not a second outbound rule.
func notPublic(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// submitBody returns the body of the submit_sm PDU. A text of more than one SMS
// goes into the TLV message_payload: the SMSC divides it.
func submitBody(cfg smppConfig, to, text string) ([]byte, error) {
	src := cfg.SourceAddr
	ton, npi := tonAlphanumeric, npiUnknown
	if digitsRe.MatchString(src) {
		ton, npi = tonUnknown, npiISDN
		if strings.HasPrefix(src, "+") {
			ton, src = tonInternational, src[1:]
		}
	}
	if cfg.SourceAddrTON != nil {
		ton = *cfg.SourceAddrTON
	}
	if cfg.SourceAddrNPI != nil {
		npi = *cfg.SourceAddrNPI
	}
	if len(src) > 20 || strings.ContainsRune(src, 0) {
		return nil, errors.New("sms.smpp: source_addr of the module configuration is not valid")
	}
	data, coding := encodeText(text, cfg.Encoding)
	// One SMS has 160 septets or 140 octets.
	limit := 140
	if coding == codingDefault {
		limit = 160
	}
	var b []byte
	b = cString(b, "") // service_type: the default of the SMSC
	b = append(b, byte(ton), byte(npi))
	b = cString(b, src)
	b = append(b, tonInternational, npiISDN)
	b = cString(b, to[1:]) // destination_addr without the "+"
	b = append(b,
		0x00, // esm_class: the default mode
		0x00, // protocol_id
		0x00, // priority_flag
	)
	b = cString(b, "") // schedule_delivery_time: immediate
	b = cString(b, "") // validity_period: the default of the SMSC
	b = append(b,
		0x00, // registered_delivery: no delivery receipt
		0x00, // replace_if_present_flag
		coding,
		0x00, // sm_default_msg_id
	)
	if len(data) <= limit {
		b = append(b, byte(len(data)))
		return append(b, data...), nil
	}
	if len(data) > 0xFFFF {
		return nil, errors.New("sms.smpp: the text of the message is too long")
	}
	b = append(b, 0x00) // sm_length: the text is in message_payload
	b = binary.BigEndian.AppendUint16(b, tagMessagePayload)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...), nil
}

// deadline returns the deadline of the context, or a time far in the future.
func deadline(ctx context.Context) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(time.Hour)
}

// cString appends a C-Octet String: the octets of s and a NUL octet.
func cString(b []byte, s string) []byte { return append(append(b, s...), 0) }

// smppSession is one SMPP session of an ESME as a transmitter.
type smppSession struct {
	conn net.Conn
	r    *bufio.Reader
	seq  uint32
}

// errSMPPProtocol tells that the SMSC sent a PDU that the session cannot use.
var errSMPPProtocol = errors.New("the SMSC sent a PDU that is not valid")

// call sends a request PDU and returns the command_status of its response. While
// it waits, it sends the response to each enquire_link.
func (s *smppSession) call(cmd uint32, body []byte) (uint32, error) {
	s.seq++
	seq := s.seq
	if err := s.write(cmd, 0, seq, body); err != nil {
		return 0, err
	}
	for {
		id, status, rseq, err := s.read()
		if err != nil {
			return 0, err
		}
		switch {
		case id == cmdEnquireLink:
			if err := s.write(cmdEnquireLinkResp, 0, rseq, nil); err != nil {
				return 0, err
			}
		case id == cmdUnbind:
			_ = s.write(cmdUnbindResp, 0, rseq, nil)
			return 0, errors.New("the SMSC closed the session")
		case id == cmdGenericNack && (rseq == seq || rseq == 0):
			// An SMSC that cannot read the header of a PDU sends generic_nack with
			// the sequence number 0.
			return 0, fmt.Errorf("the SMSC sent generic_nack with the status %s", statusText(status))
		case id == cmd|0x80000000 && rseq == seq:
			return status, nil
		case id&0x80000000 == 0:
			// A different request: the session of a transmitter does not accept it.
			if err := s.write(cmdGenericNack, 0x00000003, rseq, nil); err != nil {
				return 0, err
			}
		default:
			// A response to a different request: ignore it.
		}
	}
}

// write sends one PDU.
func (s *smppSession) write(cmd, status, seq uint32, body []byte) error {
	b := make([]byte, 0, smppHeader+len(body))
	b = binary.BigEndian.AppendUint32(b, uint32(smppHeader+len(body)))
	b = binary.BigEndian.AppendUint32(b, cmd)
	b = binary.BigEndian.AppendUint32(b, status)
	b = binary.BigEndian.AppendUint32(b, seq)
	b = append(b, body...)
	_, err := s.conn.Write(b)
	return err
}

// read reads one PDU and returns its header. The session uses no body of a
// response: read discards the body.
func (s *smppSession) read() (cmd, status, seq uint32, err error) {
	var h [smppHeader]byte
	if _, err = io.ReadFull(s.r, h[:]); err != nil {
		return 0, 0, 0, err
	}
	n := binary.BigEndian.Uint32(h[0:4])
	if n < smppHeader || n > maxPDU {
		return 0, 0, 0, errSMPPProtocol
	}
	if _, err = io.CopyN(io.Discard, s.r, int64(n-smppHeader)); err != nil {
		return 0, 0, 0, err
	}
	return binary.BigEndian.Uint32(h[4:8]), binary.BigEndian.Uint32(h[8:12]), binary.BigEndian.Uint32(h[12:16]), nil
}
