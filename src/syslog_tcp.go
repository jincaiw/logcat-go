package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const maxSyslog = 65507

func (c Config) tcpAddress() string {
	if !c.TCPEnabled {
		return "未启用"
	}
	return net.JoinHostPort(c.UDPIP, strconv.Itoa(c.TCPPort))
}

// RFC 6587 octet counting or LF/CRLF framing. Reject invalid lengths
// before allocating and never submit a truncated stream frame.
func readFrame(r *bufio.Reader) ([]byte, error) {
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] >= '1' && first[0] <= '9' {
		n := 0
		for i := 0; ; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, io.ErrUnexpectedEOF
			}
			if b == ' ' {
				break
			}
			if i >= 5 || b < '0' || b > '9' {
				return nil, fmt.Errorf("invalid frame length")
			}
			n = n*10 + int(b-'0')
		}
		if n > maxSyslog {
			return nil, fmt.Errorf("frame too large")
		}
		frame := make([]byte, n)
		_, err = io.ReadFull(r, frame)
		if err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		return frame, nil
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		if len(line) > 0 && err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	line = bytes.TrimSuffix(line[:len(line)-1], []byte{'\r'})
	if len(line) > maxSyslog {
		return nil, fmt.Errorf("frame too large")
	}
	return line, nil
}

func (s *Service) receiveTCP(ln net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	slots := make(chan struct{}, 256)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			s.st.TCPRejected.Add(1)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-slots }()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			r := bufio.NewReaderSize(c, maxSyslog+2)
			for {
				if ctx.Err() != nil {
					return
				}
				if c.SetReadDeadline(time.Now().Add(5*time.Minute)) != nil {
					return
				}
				frame, err := readFrame(r)
				if err != nil {
					if ctx.Err() == nil && err != io.EOF {
						if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
							s.st.TCPInvalid.Add(1)
						}
					}
					return
				}
				if len(frame) == 0 {
					continue
				}
				s.st.TCPReceived.Add(1)
				select {
				case s.jobs <- incoming{Packet: Packet{string(frame), c.RemoteAddr().String(), time.Now()}, tcp: true}:
				case <-ctx.Done():
					s.st.ShutdownDropped.Add(1)
					return
				}
			}
		}(conn)
	}
}

// Only the listener coordinator closes the shared queue.
func (s *Service) startInputs(udp *net.UDPConn, tcp net.Listener, errs chan<- error) func() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); errs <- s.receiveUDP(udp) }()
	if tcp != nil {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- s.receiveTCP(tcp) }()
	}
	return func() {
		udp.Close()
		if tcp != nil {
			tcp.Close()
		}
		wg.Wait()
		close(s.jobs)
	}
}
