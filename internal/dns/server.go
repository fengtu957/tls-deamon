package dnsserver

import (
	"fmt"
	"net"
	"strings"
	"sync"

	mdns "github.com/miekg/dns"
)

type RecordStore struct {
	mu  sync.RWMutex
	txt map[string]string
}

func NewRecordStore() *RecordStore {
	return &RecordStore{
		txt: make(map[string]string),
	}
}

func (s *RecordStore) SetTXT(name, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt[normalizeName(name)] = value
}

func (s *RecordStore) DeleteTXT(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.txt, normalizeName(name))
}

func (s *RecordStore) LookupTXT(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value, ok := s.txt[normalizeName(name)]
	return value, ok
}

type Server struct {
	listenAddr  string
	zone        string
	nameservers []string
	store       *RecordStore
	handler     mdns.Handler
	udpServer   *mdns.Server
	tcpServer   *mdns.Server
}

func NewServer(listenAddr, zone string, nameservers []string, store *RecordStore) *Server {
	zone = normalizeName(zone)
	if len(nameservers) == 0 {
		nameservers = []string{zone}
	}
	normalizedNS := make([]string, 0, len(nameservers))
	for _, ns := range nameservers {
		normalizedNS = append(normalizedNS, normalizeName(ns))
	}

	server := &Server{
		listenAddr:  listenAddr,
		zone:        zone,
		nameservers: normalizedNS,
		store:       store,
	}
	server.handler = mdns.HandlerFunc(server.serveDNS)
	return server
}

func (s *Server) Start() error {
	packetConn, err := net.ListenPacket("udp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("listen udp %q: %w", s.listenAddr, err)
	}

	listener, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		packetConn.Close()
		return fmt.Errorf("listen tcp %q: %w", s.listenAddr, err)
	}

	s.udpServer = &mdns.Server{PacketConn: packetConn, Handler: s.handler}
	s.tcpServer = &mdns.Server{Listener: listener, Handler: s.handler}

	go func() { _ = s.udpServer.ActivateAndServe() }()
	go func() { _ = s.tcpServer.ActivateAndServe() }()

	return nil
}

func (s *Server) Shutdown() error {
	var errs []error
	if s.udpServer != nil {
		if err := s.udpServer.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.tcpServer != nil {
		if err := s.tcpServer.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("shutdown dns server: %v", errs)
}

func (s *Server) serveDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	msg := new(mdns.Msg)
	msg.SetReply(req)
	msg.Authoritative = true

	for _, question := range req.Question {
		name := normalizeName(question.Name)
		if !mdns.IsSubDomain(s.zone, name) {
			msg.Rcode = mdns.RcodeRefused
			continue
		}

		switch question.Qtype {
		case mdns.TypeTXT:
			if value, ok := s.store.LookupTXT(name); ok {
				msg.Answer = append(msg.Answer, &mdns.TXT{
					Hdr: mdns.RR_Header{
						Name:   name,
						Rrtype: mdns.TypeTXT,
						Class:  mdns.ClassINET,
						Ttl:    30,
					},
					Txt: []string{value},
				})
				continue
			}
			msg.Ns = append(msg.Ns, s.soa())
		case mdns.TypeNS:
			if name == s.zone {
				msg.Answer = append(msg.Answer, s.nsRecords()...)
				continue
			}
			msg.Ns = append(msg.Ns, s.soa())
		case mdns.TypeSOA:
			if name == s.zone {
				msg.Answer = append(msg.Answer, s.soa())
				continue
			}
			msg.Ns = append(msg.Ns, s.soa())
		default:
			msg.Ns = append(msg.Ns, s.soa())
		}
	}

	_ = w.WriteMsg(msg)
}

func (s *Server) nsRecords() []mdns.RR {
	records := make([]mdns.RR, 0, len(s.nameservers))
	for _, ns := range s.nameservers {
		records = append(records, &mdns.NS{
			Hdr: mdns.RR_Header{
				Name:   s.zone,
				Rrtype: mdns.TypeNS,
				Class:  mdns.ClassINET,
				Ttl:    300,
			},
			Ns: ns,
		})
	}
	return records
}

func (s *Server) soa() mdns.RR {
	ns := s.nameservers[0]
	mailbox := "hostmaster." + strings.TrimPrefix(s.zone, "_")
	return &mdns.SOA{
		Hdr: mdns.RR_Header{
			Name:   s.zone,
			Rrtype: mdns.TypeSOA,
			Class:  mdns.ClassINET,
			Ttl:    300,
		},
		Ns:      ns,
		Mbox:    normalizeName(mailbox),
		Serial:  1,
		Refresh: 60,
		Retry:   30,
		Expire:  300,
		Minttl:  30,
	}
}

func normalizeName(name string) string {
	return mdns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
}
