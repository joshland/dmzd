// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The Advanced tab's files (R-API-34, Q-WEB-18): the page edits dmzd.yml as the file is, shows node.yml beside it, and has the box join the two into the
// document that validate, plan and apply take. On a box with one file the page edits that file, and joining is the text itself.
const (
	ConfigFilesPath = "/v1/config/files"
	ConfigJoinPath  = "/v1/config/join"
)

// ConfigFilesView is the answer of GET /v1/config/files.
type ConfigFilesView struct {
	Split      bool   `json:"split"`       // node.yml and dmzd.yml (R-CFG-58); false: one file
	Shared     string `json:"shared"`      // dmzd.yml, or the one file
	SharedPath string `json:"shared_path"` // its path on the box
	Node       string `json:"node,omitempty"`
	NodePath   string `json:"node_path,omitempty"`
}

// ConfigFiles reads the configuration's files as they are on disk.
func (s *Service) ConfigFiles() (*ConfigFilesView, error) {
	p := s.configPath()
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	v := &ConfigFilesView{Shared: string(b), SharedPath: p}
	if config.SplitLayout(p) {
		np := filepath.Join(filepath.Dir(p), config.NodeFile)
		nb, err := os.ReadFile(np)
		if err != nil {
			return nil, err
		}
		v.Split, v.Node, v.NodePath = true, string(nb), np
	}
	return v, nil
}

// JoinShared is the document of a dmzd.yml text and this node's node.yml on disk (R-CFG-59); on a box with one file it is the text. A key the text may not
// hold (a node key) or a bad text is an InvalidError.
func (s *Service) JoinShared(shared []byte) ([]byte, error) {
	p := s.configPath()
	if !config.SplitLayout(p) {
		return shared, nil
	}
	nb, err := os.ReadFile(filepath.Join(filepath.Dir(p), config.NodeFile))
	if err != nil {
		return nil, err
	}
	doc, err := config.Merge(nb, shared)
	if err != nil {
		return nil, &InvalidError{[]string{err.Error()}}
	}
	return doc, nil
}

func configFileRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte, fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("GET "+ConfigFilesPath, func(w http.ResponseWriter, r *http.Request) { // R-API-34: scope read, as GET /v1/config
		v, err := s.ConfigFiles()
		switch {
		case errors.Is(err, fs.ErrNotExist):
			reply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			reply(w, 200, v)
		}
	})
	mux.HandleFunc("POST "+ConfigJoinPath, func(w http.ResponseWriter, r *http.Request) { // R-API-34: scope read: it changes nothing
		doc, err := s.JoinShared(body(r))
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"document": string(doc)})
	})
}
