package main

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func archiveService(t *testing.T, c Config, dir string) *Service {
	t.Helper()
	c.PushEnabled = false
	c.SendURL = "http://127.0.0.1:1/disabled"
	s := newService(c, dir)
	t.Cleanup(s.cancel)
	if s.storageErr != nil {
		t.Fatal(s.storageErr)
	}
	return s
}

func TestArchiveAllReal(t *testing.T) {
	for _, source := range realSources {
		t.Run(source.Name, func(t *testing.T) {
			c := defaults()
			c.ErrorBytes = 1 << 20
			s := archiveService(t, c, t.TempDir())
			now := time.Now()
			var input []incoming
			eachReal(t, source.Name, func(line string) {
				input = append(input, incoming{Packet: Packet{line, realIP + ":50123", now}, tcp: len(input)%2 == 1})
			})
			refs := s.archivePackets(input)
			if len(refs) != source.Count || s.archive.written.Load() != uint64(source.Count) || s.archive.rawWritten.Load() != uint64(source.Count) || s.st.RawErrors.Load() != 0 {
				t.Fatal("counts", s.stats())
			}
			check := func() {
				var reader *segmentReader
				for i, item := range refs {
					ref := item.ref
					if ref == nil {
						t.Fatalf("missing %d", i)
					}
					if reader == nil || ref.Segment != reader.file {
						if reader != nil {
							reader.close()
						}
						var err error
						reader, err = openSegment(s.dir, ref.Segment)
						if err != nil {
							t.Fatal(err)
						}
					}
					e, err := reader.entry(ref.Row)
					if err != nil || e.at.UnixNano() != now.UnixNano() || e.addr != input[i].addr || (e.flags&isTCP != 0) != input[i].tcp {
						t.Fatal("index", i, err)
					}
					for _, kind := range []string{"original", "raw"} {
						b, err := reader.read(e, kind)
						if err != nil || string(b) != input[i].text || rawHash(e.prefix()+string(b)+"\n") != ref.Hash {
							t.Fatal(kind, i, err)
						}
					}
				}
				reader.close()
			}
			check()
			s = archiveService(t, c, s.dir)
			s.prune()
			if s.archive.compressed.Load() < 2 || s.archive.maintenanceFailed.Load() != 0 {
				t.Fatal("compression")
			}
			check()
			t.Logf("%d original + received verified before and after restart, %d compressed files", len(input), s.archive.compressed.Load())
		})
	}
}

func TestArchiveRepair(t *testing.T) {
	for _, bad := range []string{"raw", "original", "index"} {
		t.Run(bad, func(t *testing.T) {
			c := defaults()
			root := t.TempDir()
			s := archiveService(t, c, root)
			now := time.Now()
			name := now.Format(time.DateOnly) + ".log"
			p := Packet{"  <13>测试\r\n[2026-12-01]  \x00\xff\n", "192.0.2.3:5521", now}
			path := filepath.Join(root, bad, name)
			if bad == "index" {
				path = filepath.Join(root, bad, indexName(name))
			}
			if err := s.beginSegment(now.Format(time.DateOnly)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if s.raw(p) != nil || s.archive.pending.Load() == 0 || s.st.RawErrors.Load() != 1 {
				t.Fatal("not queued")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if bad == "original" {
				if err := os.WriteFile(path, []byte(p.text[:5]), 0600); err != nil {
					t.Fatal(err)
				}
			}
			wal := filepath.Join(root, "journal", name+".wal")
			saved, err := os.ReadFile(wal)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if i == 1 {
					if err := os.WriteFile(wal, saved, 0600); err != nil {
						t.Fatal(err)
					}
				}
				next := archiveService(t, c, root)
				if next.archive.pending.Load() != 0 || next.archive.repaired.Load() != 1 || next.st.Parsed.Load() != 0 || next.st.AlertMatched.Load() != 0 || len(next.notify) > 0 {
					t.Fatal("recovery counters")
				}
				b, err := os.ReadFile(filepath.Join(root, "original", name))
				if err != nil || !bytes.Equal(b, []byte(p.text+"\n")) {
					t.Fatal("framing or duplicate")
				}
				r, err := openSegment(root, name)
				if err != nil {
					t.Fatal(err)
				}
				e, err := r.entry(0)
				if err != nil || r.count != 1 {
					t.Fatal(err)
				}
				for _, kind := range []string{"original", "raw"} {
					b, err := r.read(e, kind)
					if err != nil || string(b) != p.text {
						t.Fatal(kind, err)
					}
				}
				r.close()
			}
		})
	}
}

func TestArchivePagingAndRetention(t *testing.T) {
	for _, mode := range []int{1, 2, 3} {
		c := defaults()
		c.StoreOriginal = mode&1 != 0
		c.StoreReceived = mode&2 != 0
		c.RawDays = 0
		c.OriginalDays = 0
		now := time.Now().AddDate(0, 0, -3)
		root := t.TempDir()
		s := archiveService(t, c, root)
		day := now.Format(time.DateOnly)
		old := filepath.Join(root, "raw", day+".log")
		if err := os.WriteFile(old, []byte("old\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var batch []incoming
		for i := 0; i < 123; i++ {
			batch = append(batch, incoming{Packet: Packet{fmt.Sprintf("%d %s", i, strings.Repeat("x", 5000)), fmt.Sprintf("192.0.2.%d:15", 1+i%2), now}})
		}
		wrote := s.archivePackets(batch)
		file := day + ".log.1"
		if wrote[0].ref == nil || wrote[0].ref.Segment != file {
			t.Fatal("legacy conflict")
		}
		s.prune()
		page := func(at int64, forward bool, ip string) View {
			v := View{LogFile: file, LogPageSize: 50}
			v.RawMode = "list"
			v.RawSource = ip
			if err := v.archivePage(root, s.engine.Load(), url.Values{}, at, forward); err != nil {
				t.Fatal(err)
			}
			return v
		}
		v := page(-1, false, "")
		if len(v.RawRows) != 50 || v.RawRows[0].Number != 73 || v.OlderURL == "" || v.NewerURL != "" {
			t.Fatal("latest")
		}
		v = page(73, false, "")
		if v.RawRows[0].Number != 23 || page(73, true, "").RawRows[0].Number != 73 {
			t.Fatal("cursor")
		}
		v = page(-1, false, "192.0.2.1")
		if len(v.RawRows) != 50 || v.RawRows[0].Number != 24 {
			t.Fatal("filter")
		}
		if _, _, err := s.selectedRecord(url.Values{"segment": {"../raw/" + file}, "key": {v.RawRows[0].Key}, "row": {"24"}}); err == nil {
			t.Fatal("path traversal")
		}
		s.c.OriginalDays = 1
		s.prune()
		if mode&2 != 0 {
			page(-1, false, "")
		}
		if b, _ := os.ReadFile(old); string(b) != "old\n" {
			t.Fatal("old file changed")
		}
		s.c.RawDays = 1
		s.prune()
		if len(indexedSegments(root, day+".log")) != 0 {
			t.Fatal("orphan index")
		}
	}
}
