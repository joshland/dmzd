// SPDX-License-Identifier: GPL-2.0-only

package dnsnames

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// Ledger is the durable state of R-DNSN-1: a JSON-lines file, one operation per line, replayed on open. A put replaces the record of its address, a
// del removes it. Every append is fsynced before it returns, so a committed event survives a crash; a torn last line or a garbage line is skipped on
// open (counted in Recovered) and the file is rewritten from the replayed state. The file is compacted when it holds many more lines than records.
type Ledger struct {
	path      string
	recs      map[string]Record // by address
	lines     int
	Recovered int // lines skipped on the last open
}

type ledgerLine struct {
	Op      string  `json:"op"` // put | del
	Rec     *Record `json:"rec,omitempty"`
	Address string  `json:"address,omitempty"`
}

// OpenLedger opens (creating) and replays the ledger at path; path "" is an in-memory ledger.
func OpenLedger(path string) (*Ledger, error) {
	l := &Ledger{path: path, recs: map[string]Record{}}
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
		l.recs[ln.Rec.Address] = *ln.Rec
	case ln.Op == "del" && ln.Address != "":
		delete(l.recs, ln.Address)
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

// Get is the record of an address.
func (l *Ledger) Get(addr string) (Record, bool) { r, ok := l.recs[addr]; return r, ok }

// Len is the number of records.
func (l *Ledger) Len() int { return len(l.recs) }

// Put stores the record (durably) and says whether it changed anything.
func (l *Ledger) Put(r Record) (bool, error) {
	if old, ok := l.recs[r.Address]; ok && old == r {
		return false, nil
	}
	l.recs[r.Address] = r
	return true, l.append(ledgerLine{Op: "put", Rec: &r})
}

// Del removes the record of an address (durably) and says whether there was one.
func (l *Ledger) Del(addr string) (bool, error) {
	if _, ok := l.recs[addr]; !ok {
		return false, nil
	}
	delete(l.recs, addr)
	return true, l.append(ledgerLine{Op: "del", Address: addr})
}

func (l *Ledger) append(ln ledgerLine) error {
	l.lines++
	if l.path == "" {
		return nil
	}
	b, _ := json.Marshal(ln)
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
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
	l.lines = len(recs)
	return nil
}
