// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/seal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Token replication between the HA nodes (R-API-23, Q-HA-38; owner, 2026-11-30: "API tokens, Prom tokens, MCP tokens should all be held in common for the
// stack ... The per-node identity items ... should be unique"). The primary serves its tokens of the common scopes (their hashes and names, never a secret:
// only the hash is stored), sealed to the paired backup exactly as the tunnel keys are; the backup pulls them with the keys and makes its replicated tokens
// the same set. A token revoked on the primary is gone on the backup at the next pull.

// TokensAnswer is the answer of GET /v1/keys/tokens: sealed between paired nodes (the blob holds sealedTokens), plain inside the pinned TLS channel otherwise.
type TokensAnswer struct {
	Tokens []Token `json:"tokens"`
	Sealed string  `json:"sealed,omitempty"`
}

type sealedTokens struct {
	Issued int64   `json:"issued"`
	Tokens []Token `json:"tokens"`
}

// tokenSealContext is the context both ends give to the seal; a blob of the tunnel keys does not open as tokens.
const tokenSealContext = "dmzd/keys/tokens/v1"

func (s *Service) tokens() *Tokens {
	p := s.TokensPath
	if p == "" {
		p = paths.RP(s.Root, "/etc/dmz/api-tokens.json")
	}
	return &Tokens{Path: p}
}

// TokensOut is what this node serves to its peer: its common-scope tokens. Only an HA node serves them.
func (s *Service) TokensOut() (*TokensAnswer, error) {
	m, err := loadModel(s.configPath())
	if err != nil {
		return nil, err
	}
	if m.Ha == nil {
		return nil, errors.New("this node is not an HA node: it serves no tokens")
	}
	list, err := s.tokens().Common()
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Replicated = false // the receiver marks what it took; the flag is never the sender's to set
	}
	if list == nil {
		list = []Token{}
	}
	if myPriv, pinned, paired := pairIdentity(s.Root, m); paired {
		plain, _ := json.Marshal(sealedTokens{Issued: time.Now().Unix(), Tokens: list})
		blob, err := seal.Seal(myPriv, pinned, plain, []byte(tokenSealContext))
		if err != nil {
			return nil, fmt.Errorf("sealing the tokens to the paired node: %w", err)
		}
		return &TokensAnswer{Tokens: []Token{}, Sealed: base64.StdEncoding.EncodeToString(blob)}, nil
	}
	return &TokensAnswer{Tokens: list}, nil
}

// openTokens is openKeys for the tokens: a paired node takes only a blob sealed by its pinned primary, no older than sealMaxAge, and refuses plaintext.
func openTokens(root string, m *model.Model, in *TokensAnswer) ([]Token, error) {
	myPriv, pinned, paired := pairIdentity(root, m)
	switch {
	case in.Sealed == "" && paired && len(in.Tokens) > 0:
		return nil, errors.New("the primary sent its tokens unsealed although this node is paired with it: refused")
	case in.Sealed == "":
		return in.Tokens, nil
	case !paired:
		return nil, errors.New("the primary sealed its tokens to its paired node, but this node has no pair key and pin for it: run `dmzctl ha pair` first")
	}
	blob, err := base64.StdEncoding.DecodeString(in.Sealed)
	if err != nil {
		return nil, errors.New("the sealed tokens are not base64")
	}
	plain, err := seal.Open(myPriv, pinned, blob, []byte(tokenSealContext))
	if err != nil {
		return nil, err
	}
	var st sealedTokens
	if err := json.Unmarshal(plain, &st); err != nil {
		return nil, errors.New("the sealed tokens are not what was expected")
	}
	if age := time.Since(time.Unix(st.Issued, 0)); age > sealMaxAge || age < -sealMaxAge {
		return nil, fmt.Errorf("the sealed tokens were made %s ago: refused (a replay, or the clocks differ by more than %s)", age.Round(time.Second), sealMaxAge)
	}
	return st.Tokens, nil
}

// pullTokens makes the backup's replicated tokens the primary's common tokens. It runs with the key pull (same triggers, same switch, same result record).
func (s *Service) pullTokens(ctx context.Context, m *model.Model) (*TokenSyncResult, error) {
	pc, err := s.peer()
	if err != nil {
		return nil, err
	}
	var in TokensAnswer
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := pc.Do(cctx, "GET", "/v1/keys/tokens", nil, &in); err != nil {
		if strings.Contains(err.Error(), "the peer answered 404") { // a peer of the build before R-API-23 (the N-1 window, R-HA-31): nothing to take, nothing wrong
			return nil, nil
		}
		return nil, fmt.Errorf("tokens: %w", err)
	}
	list, err := openTokens(s.Root, m, &in)
	if err != nil {
		return nil, err
	}
	return s.tokens().Replace(list)
}
