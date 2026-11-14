// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Ledger is the durable state of R-DNSN-1: a JSON-lines file, one operation per line, replayed on open. A put replaces the record of its address, a
// del removes it. An append is written at once and fsynced by Sync, which the engine calls when it builds the table (once per debounce window) and at shutdown
// (Q-DNS-6: low disk I/O; the ledger is a cache of Kea, so a crash loses at most the events of the last window and the start-up reconcile repairs them). A torn last
// line or a garbage line is skipped on open (counted in Recovered) and the file is rewritten from the replayed state. The file is compacted when it holds many more
// lines than records.
type Ledger struct {
	path      string
	recs      map[string]Record              // by address
	bind      map[string]map[string]struct{} // addresses by name and MAC (lower case): the index sinceOf reads, so an event costs O(1), not a scan of the ledger (R-DNSN-4)
	lines     int
	Recovered int // lines skipped on the last open

	f     *os.File // the file, open for appending; nil until the first append and after a compaction
	dirty bool     // appended since the last fsync
	syncs int      // fsyncs made (the tests count them)
}

// Sync makes the appended lines durable: one fsync, and none when nothing was appended since the last one.
func (l *Ledger) Sync() error {
	if !l.dirty || l.f == nil {
		return nil
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.dirty = false
	l.syncs++
	return nil
}

// Close syncs and closes the file.
func (l *Ledger) Close() error {
	err := l.Sync()
	if l.f != nil {
		if cerr := l.f.Close(); err == nil {
			err = cerr
		}
		l.f = nil
	}
	return err
}

type ledgerLine struct {
	Op      string  `json:"op"` // put | del
	Rec     *Record `json:"rec,omitempty"`
	Address string  `json:"address,omitempty"`
}

// OpenLedger opens (creating) and replays the ledger at path; path "" is an in-memory ledger.
func OpenLedger(path string) (*Ledger, error) {
	l := &Ledger{path: path, recs: map[string]Record{}, bind: map[string]map[string]struct{}{}}
	if path == "" {
		return l, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	clean := len(data) == 0 || data[len(data)-1] == '\n'
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var ln ledgerLine
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		if json.Unmarshal(sc.Bytes(), &ln) != nil || !l.apply(ln) {
			l.Recovered++
			continue
		}
		l.lines++
	}
	if l.Recovered > 0 || !clean || l.lines > 2*len(l.recs)+256 {
		if err := l.compact(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *Ledger) apply(ln ledgerLine) bool {
	switch {
	case ln.Op == "put" && ln.Rec != nil && ln.Rec.Address != "":
		l.store(*ln.Rec)
	case ln.Op == "del" && ln.Address != "":
		l.remove(ln.Address)
	default:
		return false
	}
	return true
}

// Records is every record, sorted by address.
func (l *Ledger) Records() []Record {
	out := make([]Record, 0, len(l.recs))
	for _, r := range l.recs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func bindKey(name, mac string) string { return name + "\x00" + strings.ToLower(mac) }

// store puts a record and keeps the name-and-MAC index in step.
func (l *Ledger) store(r Record) {
	l.remove(r.Address)
	l.recs[r.Address] = r
	if r.Name != "" && r.MAC != "" {
		k := bindKey(r.Name, r.MAC)
		if l.bind[k] == nil {
			l.bind[k] = map[string]struct{}{}
		}
		l.bind[k][r.Address] = struct{}{}
	}
}

// remove deletes the record of an address and its index entry.
func (l *Ledger) remove(addr string) {
	old, ok := l.recs[addr]
	if !ok {
		return
	}
	delete(l.recs, addr)
	if old.Name != "" && old.MAC != "" {
		k := bindKey(old.Name, old.MAC)
		delete(l.bind[k], addr)
		if len(l.bind[k]) == 0 {
			delete(l.bind, k)
		}
	}
}

// Bound are the records that hold this name for this MAC (any order).
func (l *Ledger) Bound(name, mac string) []Record {
	var out []Record
	for a := range l.bind[bindKey(name, mac)] {
		out = append(out, l.recs[a])
	}
	return out
}

// Get is the record of an address.
func (l *Ledger) Get(addr string) (Record, bool) { r, ok := l.recs[addr]; return r, ok }

// Len is the number of records.
func (l *Ledger) Len() int { return len(l.recs) }

// Put stores the record (durably) and says whether it changed anything.
func (l *Ledger) Put(r Record) (bool, error) {
	if old, ok := l.recs[r.Address]; ok && old == r {
		return false, nil
	}
	l.store(r)
	return true, l.append(ledgerLine{Op: "put", Rec: &r})
}

// Del removes the record of an address (durably) and says whether there was one.
func (l *Ledger) Del(addr string) (bool, error) {
	if _, ok := l.recs[addr]; !ok {
		return false, nil
	}
	l.remove(addr)
	return true, l.append(ledgerLine{Op: "del", Address: addr})
}

func (l *Ledger) append(ln ledgerLine) error {
	l.lines++
	if l.path == "" {
		return nil
	}
	b, _ := json.Marshal(ln)
	if l.f == nil {
		f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		l.f = f
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	l.dirty = true
	if l.lines > 2*len(l.recs)+256 {
		return l.compact()
	}
	return nil
}

// compact rewrites the file as one put per record: a temporary file, fsync, rename (so a crash leaves the old or the new file, never half).
func (l *Ledger) compact() error {
	if l.path == "" {
		return nil
	}
	var buf bytes.Buffer
	recs := l.Records()
	for i := range recs {
		b, _ := json.Marshal(ledgerLine{Op: "put", Rec: &recs[i]})
		buf.Write(append(b, '\n'))
	}
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil || cerr != nil {
		os.Remove(tmp)
		if err == nil {
			err = cerr
		}
		return err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		os.Remove(tmp)
		return err
	}
	if l.f != nil { // it points at the replaced file; the next append opens the new one
		l.f.Close()
		l.f = nil
	}
	l.dirty = false // the new file was fsynced before the rename
	l.lines = len(recs)
	return nil
}
