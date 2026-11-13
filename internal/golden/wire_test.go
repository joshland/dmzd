// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() {
	ErrorsFunc = func(path string) ([]string, error) {
		doc, err := config.Load(path)
		if err != nil {
			// A document the loader refuses (R-CFG-48 aliases, R-CFG-47 budget) has one error: the loader's own line.
			return []string{err.Error()}, nil
		}
		return validate.Validate(doc), nil
	}
	RenderFunc = func(path string) (map[string][]byte, error) {
		doc, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		m, err := model.Resolve(doc)
		if err != nil {
			return nil, err
		}
		return render.Render(m).Snapshot(), nil
	}
	Implemented = render.Implemented()
	// DMZ_GOLDEN_COMPONENTS=network,dns also compares those components while their renderers are unfinished (missing files show up as
	// "missing file"): the way to work on one renderer.
	for _, c := range strings.Split(os.Getenv("DMZ_GOLDEN_COMPONENTS"), ",") {
		if c != "" {
			Implemented[c] = true
		}
	}
}
