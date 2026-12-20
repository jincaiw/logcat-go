package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// A standard concatenated gzip stream. The sidecar stores compressed block
// boundaries; index offsets never change and reads only inflate touched blocks.
const blockSize = 256 << 10

type archiveReader struct {
	f       *os.File
	offsets []int64
	block   int
	buf     []byte
}

func openArchive(p string) (*archiveReader, error) {
	f, err := regularFile(p, os.O_RDONLY)
	if err == nil {
		return &archiveReader{f: f}, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	f, err = regularFile(p+".gz", os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	idx, err := regularFile(p+".gzi", os.O_RDONLY)
	if err != nil {
		f.Close()
		return nil, errCorrupt
	}
	defer idx.Close()
	data, err := io.ReadAll(io.LimitReader(idx, 65536))
	if err != nil || len(data) < 16 || len(data)%8 != 0 || len(data) >= 65536 {
		f.Close()
		return nil, errCorrupt
	}
	r := &archiveReader{f: f, block: -1}
	for len(data) > 0 {
		r.offsets = append(r.offsets, int64(binary.LittleEndian.Uint64(data)))
		data = data[8:]
	}
	return r, nil
}
func (r *archiveReader) readAt(dst []byte, off int64) error {
	if r.offsets == nil {
		_, err := r.f.ReadAt(dst, off)
		return err
	}
	for len(dst) > 0 {
		i := int(off / blockSize)
		if i < 0 || i+1 >= len(r.offsets) {
			return errCorrupt
		}
		if r.block != i {
			start, length := r.offsets[i], r.offsets[i+1]-r.offsets[i]
			if start < 0 || length <= 0 || length > blockSize*2 {
				return errCorrupt
			}
			z, err := gzip.NewReader(io.NewSectionReader(r.f, start, length))
			if err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(z, blockSize+1))
			z.Close()
			if err != nil || len(data) > blockSize {
				return errCorrupt
			}
			r.buf, r.block = data, i
		}
		pos := off % blockSize
		if pos >= int64(len(r.buf)) {
			return errCorrupt
		}
		n := copy(dst, r.buf[pos:])
		dst = dst[n:]
		off += int64(n)
	}
	return nil
}

func (s *Service) compressFile(p string) error {
	src, err := regularFile(p, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer src.Close()
	var offsets []byte
	err = publishFile(p+".gz", func(out *os.File) error {
		buf := make([]byte, blockSize)
		z, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
		if err != nil {
			return err
		}
		for {
			if s.ctx != nil && s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			at, err := out.Seek(0, io.SeekCurrent)
			if err != nil {
				return err
			}
			offsets = binary.LittleEndian.AppendUint64(offsets, uint64(at))
			n, err := io.ReadFull(src, buf)
			if err == io.EOF {
				return nil
			}
			if err != nil && err != io.ErrUnexpectedEOF {
				return err
			}
			z.Reset(out)
			if _, err = z.Write(buf[:n]); err != nil {
				return err
			}
			if err = z.Close(); err != nil {
				return err
			}
		}
	})
	if err != nil {
		return err
	}
	if err = publishFile(p+".gzi", func(out *os.File) error { _, err := out.Write(offsets); return err }); err != nil {
		return err
	}
	// Verify every block before removing either plain copy.
	f, err := regularFile(p+".gz", os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	r := archiveReader{f: f, block: -1}
	for len(offsets) > 0 {
		r.offsets = append(r.offsets, int64(binary.LittleEndian.Uint64(offsets)))
		offsets = offsets[8:]
	}
	a, b := make([]byte, blockSize), make([]byte, blockSize)
	for i := 0; i+1 < len(r.offsets); i++ {
		pos := int64(i * blockSize)
		n, e := src.ReadAt(a, pos)
		if e != nil && e != io.EOF {
			return e
		}
		if n == 0 || r.readAt(b[:n], pos) != nil || !bytes.Equal(a[:n], b[:n]) {
			return errCorrupt
		}
	}
	if err = os.Remove(p); err == nil {
		s.archive.compressed.Add(1)
	}
	return err
}

func (s *Service) checkDisk() {
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.dir, &st); err != nil || st.Blocks == 0 {
		s.archive.free.Store(-1)
		return
	}
	percent := int64(100 * float64(st.Bavail) / float64(st.Blocks))
	s.archive.free.Store(percent)
	level := int64(0)
	if percent <= int64(s.c.WarnFree) {
		level = 1
	}
	if percent <= int64(s.c.CriticalFree) {
		level = 2
	}
	if old := s.archive.level.Swap(level); old != level && s.logger != nil {
		s.logger.write([]string{"INFO", "WARNING", "ERROR"}[level], "日志磁盘空间%s，剩余 %d%%", []string{"恢复", "预警", "严重不足"}[level], percent)
	}
}
func (s *Service) maintenanceFailure(err error) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return
	}
	s.archive.maintenanceFailed.Add(1)
	if s.logger != nil {
		s.logger.write("ERROR", "归档维护失败: %v", err)
	}
}
func (s *Service) pruneArchive() {
	s.checkDisk()
	today := time.Now().Format(time.DateOnly)
	expired := func(day string, days int) bool {
		return days > 0 && day < time.Now().AddDate(0, 0, 1-days).Format(time.DateOnly)
	}
	// Never compress the active segment or an uncommitted transaction.
	files := map[string]bool{}
	for _, kind := range []string{"index", "raw", "original"} {
		dir := filepath.Join(s.dir, kind)
		entries, err := os.ReadDir(dir)
		if err != nil {
			s.maintenanceFailure(err)
			return
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			file := entry.Name()
			if kind == "index" {
				if !strings.Contains(file, ".idx") {
					continue
				}
				file = strings.Replace(file, ".idx", ".log", 1)
			} else {
				file = strings.TrimSuffix(file, ".gz")
			}
			if segmentName(file) {
				files[file] = true
			}
		}
	}
	for file := range files {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		s.rawMu.Lock()
		active := file == s.archive.file && strings.HasPrefix(file, today)
		if !active && file == s.archive.file {
			s.archive.file = ""
		}
		s.rawMu.Unlock()
		if active {
			continue
		}
		if _, err := os.Lstat(filepath.Join(s.dir, "journal", file+".wal")); !os.IsNotExist(err) {
			continue
		}
		index := filepath.Join(s.dir, "index", indexName(file))
		st, err := os.Lstat(index)
		indexed := err == nil && st.Mode().IsRegular() && st.Size() > 0 && st.Size()%indexWidth == 0
		present := false
		for _, kind := range []string{"original", "raw"} {
			days := s.c.RawDays
			if kind == "original" {
				days = s.c.OriginalDays
			}
			p := filepath.Join(s.dir, kind, file)
			if expired(file[:10], days) {
				for _, suffix := range []string{"", ".gz", ".gzi"} {
					if err = os.Remove(p + suffix); err != nil && !os.IsNotExist(err) {
						s.maintenanceFailure(err)
						present = true
					}
				}
				continue
			}
			info, e := os.Lstat(p)
			if e == nil {
				present = true
				if indexed && s.c.CompressLogs && info.Mode().IsRegular() && info.Size() > 0 {
					if err = s.compressFile(p); err != nil {
						s.maintenanceFailure(err)
					}
				}
			} else if !os.IsNotExist(e) {
				present = true
			} else if _, err = os.Lstat(p + ".gz"); !os.IsNotExist(err) {
				present = true
			}
		}
		if indexed && !present {
			if err = os.Remove(index); err != nil {
				s.maintenanceFailure(err)
			}
		}
	}
}

type segmentReader struct {
	root, file         string
	idx                *os.File
	count              int64
	original, received *archiveReader
}

func openSegment(root, file string) (*segmentReader, error) {
	if !segmentName(file) {
		return nil, errCorrupt
	}
	f, err := regularFile(filepath.Join(root, "index", indexName(file)), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || st.Size()%indexWidth != 0 || st.Size() == 0 {
		f.Close()
		return nil, errCorrupt
	}
	return &segmentReader{root: root, file: file, idx: f, count: st.Size() / indexWidth}, nil
}
func (r *segmentReader) close() {
	r.idx.Close()
	if r.original != nil {
		r.original.f.Close()
	}
	if r.received != nil {
		r.received.f.Close()
	}
}
func (r *segmentReader) entry(i int64) (archiveEntry, error) {
	if i < 0 || i >= r.count {
		return archiveEntry{}, errCorrupt
	}
	var b [indexWidth]byte
	if _, e := r.idx.ReadAt(b[:], i*indexWidth); e != nil {
		return archiveEntry{}, e
	}
	return decodeEntry(b[:])
}
func (r *segmentReader) read(e archiveEntry, kind string) ([]byte, error) {
	file := &r.original
	off := e.orig
	prefix := ""
	if kind == "raw" {
		file = &r.received
		off = e.raw
		prefix = e.prefix()
	}
	if *file == nil {
		f, err := openArchive(filepath.Join(r.root, kind, r.file))
		if err != nil {
			return nil, err
		}
		*file = f
	}
	data := make([]byte, len(prefix)+e.size+1)
	if err := (*file).readAt(data, off); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte(prefix)) || data[len(data)-1] != '\n' {
		return nil, errCorrupt
	}
	body := data[len(prefix) : len(data)-1]
	if sha256.Sum256(body) != e.digest {
		return nil, errCorrupt
	}
	return body, nil
}
func (r *segmentReader) body(e archiveEntry) ([]byte, error) {
	var err error
	if e.flags&hasOriginal != 0 {
		var b []byte
		b, err = r.read(e, "original")
		if err == nil {
			return b, nil
		}
	}
	if e.flags&hasReceived != 0 {
		return r.read(e, "raw")
	}
	return nil, errors.Join(err, fmt.Errorf("报文不可用"))
}
