// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"os"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func envOr(v types.String, env string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	return os.Getenv(env)
}
