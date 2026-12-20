package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSyslogFrames(t *testing.T) {
	for _, msg := range []string{"<13>hello", "<14>中文\n正文", strings.Repeat("a", maxSyslog)} {
		r := bufio.NewReaderSize(strings.NewReader(fmt.Sprintf("%d %s<13>next\r\n", len(msg), msg)), maxSyslog+2)
		for _, want := range []string{msg, "<13>next"} {
			b, e := readFrame(r)
			if e != nil || string(b) != want {
				t.Fatal(e, len(b))
			}
		}
		if _, err := readFrame(r); err != io.EOF {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"123", "100 abc", "65508 x", "3x foo", "<13>unfinished", strings.Repeat("b", maxSyslog+1) + "\n"} {
		if _, err := readFrame(bufio.NewReaderSize(strings.NewReader(bad), maxSyslog+2)); err == nil {
			t.Fatal("bad frame accepted")
		}
	}
}
func TestSyslogBoth(t *testing.T) {
	c, err := parseConfig([]byte(`{"udp_ip":"127.0.0.1","udp_port":1514}`))
	if err != nil || c.TCPEnabled || c.UDPPort != 1514 {
		t.Fatal(err)
	}
	c.TCPEnabled = true
	c.TCPPort = 8080
	if c.validate() == nil {
		t.Fatal("web conflict")
	}
	c.TCPPort = 1514
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr, _ := net.ResolveUDPAddr("udp4", ln.Addr().String())
	u, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	s := newService(c, t.TempDir())
	defer s.cancel()
	stop := s.startInputs(u, ln, make(chan error, 3))
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.Write([]byte("5 he"))
	client.Write([]byte("llo<13>line\n"))
	u.WriteToUDP([]byte("udp"), addr)
	want := map[string]bool{"hello": true, "<13>line": true, "udp": true}
	for range 3 {
		select {
		case p := <-s.jobs:
			delete(want, p.text)
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
	}
	stop()
	if _, ok := <-s.jobs; ok || len(want) != 0 || s.st.Received.Load() != 1 || s.st.TCPReceived.Load() != 2 {
		t.Fatal(want, s.stats())
	}
}
