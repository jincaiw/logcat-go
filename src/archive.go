package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type incoming struct {
	Packet
	tcp bool
}
type recordedPacket struct {
	Packet
	ref *rawRef
}

const (
	indexWidth       = 96
	batchLimit       = 512 << 10
	maxPending       = 64 << 20
	hasOriginal byte = 1
	hasReceived byte = 2
	isTCP       byte = 4
)

type archiveState struct {
	file                                                                                                               string
	original, received, rows                                                                                           int64
	written, rawWritten, originalFailed, receivedFailed, indexFailed, repaired, pending, compressed, maintenanceFailed atomic.Uint64
	free, level                                                                                                        atomic.Int64
	lastError                                                                                                          time.Time
}

type archiveEntry struct {
	at        time.Time
	addr      string
	flags     byte
	orig, raw int64
	size      int
	digest    [32]byte
}

func (e archiveEntry) prefix() string {
	return "[" + e.at.Format(time.RFC3339Nano) + "] " + e.addr + " "
}
func (e archiveEntry) protocol() string {
	if e.flags&isTCP != 0 {
		return "TCP"
	}
	return "UDP"
}

// Position (segment, row) is the ID. Offsets refer to uncompressed bytes.
// The extra LF in each data file is framing and is excluded from size.
func (e archiveEntry) encode() []byte {
	b := make([]byte, indexWidth)
	copy(b, "LC1")
	b[3] = e.flags
	binary.LittleEndian.PutUint64(b[4:], uint64(e.at.UnixNano()))
	_, zone := e.at.Zone()
	binary.LittleEndian.PutUint32(b[12:], uint32(zone))
	binary.LittleEndian.PutUint64(b[16:], uint64(e.orig))
	binary.LittleEndian.PutUint64(b[24:], uint64(e.raw))
	binary.LittleEndian.PutUint32(b[32:], uint32(e.size))
	copy(b[36:60], e.addr)
	copy(b[60:92], e.digest[:])
	binary.LittleEndian.PutUint32(b[92:], crc32.ChecksumIEEE(b[:92]))
	return b
}

var errCorrupt = errors.New("归档校验失败，已停止读取异常记录")

func decodeEntry(b []byte) (archiveEntry, error) {
	var e archiveEntry
	if len(b) != indexWidth || string(b[:3]) != "LC1" || binary.LittleEndian.Uint32(b[92:]) != crc32.ChecksumIEEE(b[:92]) {
		return e, errCorrupt
	}
	e.flags = b[3]
	zone := int(int32(binary.LittleEndian.Uint32(b[12:])))
	e.at = time.Unix(0, int64(binary.LittleEndian.Uint64(b[4:]))).In(time.FixedZone("", zone))
	e.orig = int64(binary.LittleEndian.Uint64(b[16:]))
	e.raw = int64(binary.LittleEndian.Uint64(b[24:]))
	e.size = int(binary.LittleEndian.Uint32(b[32:]))
	e.addr = strings.TrimRight(string(b[36:60]), "\x00")
	copy(e.digest[:], b[60:92])
	if e.size > 65535 || e.orig < 0 || e.raw < 0 || e.orig > 1<<30 || e.raw > 1<<30 || e.flags&3 == 0 || net.ParseIP(sourceIP(e.addr)) == nil {
		return e, errCorrupt
	}
	return e, nil
}
func indexName(file string) string { return strings.Replace(file, ".log", ".idx", 1) }
func segmentName(file string) bool {
	if len(file) < 14 {
		return false
	}
	_, err := time.Parse(time.DateOnly, file[:10])
	_, ok := logSegment(file, file[:10]+".log")
	return err == nil && ok
}
func (s *Service) beginSegment(day string) error {
	a := &s.archive
	// Never rename older files: references survive rotation and process restarts.
	base := day + ".log"
	n := -1
	for _, kind := range []string{"raw", "original", "index", "journal"} {
		files, err := os.ReadDir(filepath.Join(s.dir, kind))
		if err != nil {
			return err
		}
		for _, f := range files {
			name := strings.TrimSuffix(strings.TrimSuffix(f.Name(), ".gz"), ".wal")
			if kind == "index" {
				name = strings.Replace(name, ".idx", ".log", 1)
			}
			if i, ok := logSegment(name, base); ok && i > n {
				n = i
			}
		}
	}
	a.file = base
	if n >= 0 {
		a.file += "." + strconv.Itoa(n+1)
	}
	a.original, a.received, a.rows = 0, 0, 0
	return nil
}
func (s *Service) raw(p Packet) *rawRef { return s.archivePackets([]incoming{{Packet: p}})[0].ref }

func (s *Service) recordBatches(out chan<- recordedPacket) {
	defer close(out)
	for first := range s.jobs {
		batch := []incoming{first}
		size := len(first.text)
		timer := time.NewTimer(3 * time.Millisecond)
	collect:
		for len(batch) < 256 && size < batchLimit {
			select {
			case p, ok := <-s.jobs:
				if !ok {
					break collect
				}
				batch = append(batch, p)
				size += len(p.text)
			case <-timer.C:
				break collect
			case <-s.ctx.Done():
				break collect
			}
		}
		timer.Stop()
		if s.ctx.Err() != nil {
			s.st.ShutdownDropped.Add(uint64(len(batch)))
			continue
		}
		for _, item := range s.archivePackets(batch) {
			out <- item
		}
	}
}

type archiveBatch struct {
	file           string
	first          int64
	data, raw, idx []byte
}

func (s *Service) archivePackets(batch []incoming) []recordedPacket {
	s.rawMu.Lock()
	defer s.rawMu.Unlock()
	a := &s.archive
	out := make([]recordedPacket, len(batch))
	for i, p := range batch {
		out[i].Packet = p.Packet
	}
	for i := 0; i < len(batch); {
		day := batch[i].at.Format(time.DateOnly)
		if !strings.HasPrefix(a.file, day) {
			if err := s.beginSegment(day); err != nil {
				s.archiveError(err, len(batch)-i)
				break
			}
		}
		tx := archiveBatch{file: a.file, first: a.rows}
		start := i
		for ; i < len(batch) && i-start < 256 && len(tx.data) < batchLimit; i++ {
			p := batch[i]
			if p.at.Format(time.DateOnly) != day {
				break
			}
			e := archiveEntry{at: p.at, addr: p.addr, orig: a.original + int64(len(tx.data)), raw: a.received + int64(len(tx.raw)), size: len(p.text), digest: sha256.Sum256([]byte(p.text))}
			if s.c.StoreOriginal {
				e.flags |= hasOriginal
			}
			if s.c.StoreReceived {
				e.flags |= hasReceived
			}
			if p.tcp {
				e.flags |= isTCP
			}
			line := e.prefix() + p.text + "\n"
			if a.rows+int64(i-start) > 0 && ((s.c.StoreReceived && e.raw+int64(len(line)) > s.c.ErrorBytes) || (s.c.StoreOriginal && e.orig+int64(e.size+1) > s.c.ErrorBytes) || (a.rows+int64(i-start+1))*indexWidth > s.c.ErrorBytes) {
				a.file = ""
				break
			}
			tx.idx = append(tx.idx, e.encode()...)
			tx.data = append(append(tx.data, p.text...), '\n')
			if s.c.StoreReceived {
				tx.raw = append(tx.raw, line...)
			}
			out[i].ref = &rawRef{Offset: e.raw, Size: len(line), Hash: rawHash(line), Segment: tx.file, Row: tx.first + int64(i-start)}
		}
		if i == start {
			continue
		}
		if err := s.commitBatch(&tx); err != nil {
			s.archiveError(err, i-start)
			for j := start; j < i; j++ {
				out[j].ref = nil
			}
			a.file = ""
			continue
		}
		a.rows += int64(i - start)
		a.original += int64(len(tx.data))
		a.received += int64(len(tx.raw))
	}
	return out
}
func (s *Service) archiveError(err error, count int) {
	s.st.RawErrors.Add(uint64(count))
	if time.Since(s.archive.lastError) > 5*time.Second && s.logger != nil {
		s.archive.lastError = time.Now()
		s.logger.write("ERROR", "原始日志写入失败: %v", err)
	}
}
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func regularFile(path string, flags int) (*os.File, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !parent.IsDir() {
		return nil, fmt.Errorf("无效归档目录")
	}
	st, err := os.Lstat(path)
	if err == nil && !st.Mode().IsRegular() {
		return nil, fmt.Errorf("归档目标不是普通文件")
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return os.OpenFile(path, flags, 0600)
}

// Publish only complete, synced temporary files.
func publishFile(path string, write func(*os.File) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".archive-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// A redo record contains the indexed metadata and a single copy of the payload.
// Replaying it never calls the parser, statistics or notification pipeline.
func (tx *archiveBatch) journal() []byte {
	b := binary.LittleEndian.AppendUint64(nil, uint64(tx.first))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(tx.idx)))
	b = append(b, tx.idx...)
	b = append(b, tx.data...)
	h := sha256.Sum256(b)
	return append(b, h[:]...)
}
func readBatch(file string, b []byte) (*archiveBatch, error) {
	if !segmentName(file) || len(b) < 44 {
		return nil, errCorrupt
	}
	end := len(b) - 32
	hash := sha256.Sum256(b[:end])
	n := int(binary.LittleEndian.Uint32(b[8:]))
	if !bytes.Equal(hash[:], b[end:]) || n <= 0 || n > 256*indexWidth || n%indexWidth != 0 || 12+n > end {
		return nil, errCorrupt
	}
	tx := &archiveBatch{file: file, first: int64(binary.LittleEndian.Uint64(b)), idx: b[12 : 12+n], data: b[12+n : end]}
	if tx.first < 0 || tx.first > 1<<30/indexWidth {
		return nil, errCorrupt
	}
	data := tx.data
	for i := 0; i < n; i += indexWidth {
		e, err := decodeEntry(tx.idx[i : i+indexWidth])
		if err != nil || len(data) <= e.size || data[e.size] != '\n' || sha256.Sum256(data[:e.size]) != e.digest {
			return nil, errCorrupt
		}
		if e.flags&hasReceived != 0 {
			tx.raw = append(tx.raw, e.prefix()...)
			tx.raw = append(tx.raw, data[:e.size+1]...)
		}
		data = data[e.size+1:]
	}
	if len(data) != 0 {
		return nil, errCorrupt
	}
	return tx, nil
}
func writeRange(path string, at int64, data []byte) error {
	f, err := regularFile(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < at {
		return errCorrupt
	}
	if st.Size() > at {
		n := min(int64(len(data)), st.Size()-at)
		existing := make([]byte, n)
		if _, err = f.ReadAt(existing, at); err != nil || !bytes.Equal(existing, data[:n]) {
			return errCorrupt
		}
		data = data[n:]
		at += n
	}
	if len(data) > 0 {
		if _, err = f.WriteAt(data, at); err != nil {
			return err
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if st.Size() == 0 {
		return syncDir(filepath.Dir(path))
	}
	return nil
}
func (s *Service) commitBatch(tx *archiveBatch) error {
	a := &s.archive
	path := filepath.Join(s.dir, "journal", tx.file+".wal")
	b := tx.journal()
	if a.pending.Load()+uint64(len(b)) > maxPending {
		return errors.New("待恢复记录达到 64 MiB 上限")
	}
	if err := publishFile(path, func(f *os.File) error { _, e := f.Write(b); return e }); err != nil {
		return err
	}
	a.pending.Add(uint64(len(b)))
	return s.applyBatch(tx, path, len(b))
}
func (s *Service) applyBatch(tx *archiveBatch, path string, length int) error {
	a := &s.archive
	first, err := decodeEntry(tx.idx[:indexWidth])
	if err != nil {
		return err
	}
	n := uint64(len(tx.idx) / indexWidth)
	var failures []error
	if first.flags&hasOriginal != 0 {
		if err = writeRange(filepath.Join(s.dir, "original", tx.file), first.orig, tx.data); err != nil {
			a.originalFailed.Add(n)
			failures = append(failures, err)
		}
	}
	if first.flags&hasReceived != 0 {
		if err = writeRange(filepath.Join(s.dir, "raw", tx.file), first.raw, tx.raw); err != nil {
			a.receivedFailed.Add(n)
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	if err = writeRange(filepath.Join(s.dir, "index", indexName(tx.file)), tx.first*indexWidth, tx.idx); err != nil {
		a.indexFailed.Add(n)
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	a.pending.Add(^(uint64(length) - 1))
	if first.flags&hasOriginal != 0 {
		a.written.Add(n)
	}
	if first.flags&hasReceived != 0 {
		a.rawWritten.Add(n)
	}
	return nil
}
func (s *Service) recoverArchive() {
	dir := filepath.Join(s.dir, "journal")
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.archiveError(err, 0)
		return
	}
	var pending uint64
	for _, f := range entries {
		if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".wal") {
			continue
		}
		if st, e := f.Info(); e == nil {
			pending += uint64(st.Size())
		}
	}
	s.archive.pending.Store(pending)
	for _, f := range entries {
		if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".wal") {
			continue
		}
		p := filepath.Join(dir, f.Name())
		file, err := regularFile(p, os.O_RDONLY)
		if err != nil {
			s.archiveError(err, 0)
			continue
		}
		b, err := io.ReadAll(io.LimitReader(file, 1<<20))
		file.Close()
		if err == nil {
			var tx *archiveBatch
			tx, err = readBatch(strings.TrimSuffix(f.Name(), ".wal"), b)
			if err == nil {
				err = s.applyBatch(tx, p, len(b))
				if err == nil {
					s.archive.repaired.Add(uint64(len(tx.idx) / indexWidth))
				}
			}
		}
		if err != nil {
			s.archiveError(err, 0)
		}
	}
}
