// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() {
	ErrorsFunc = func(path string) ([]string, error) {
		doc, err := config.Load(path)
		if err != nil {
			return nil, err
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
}
