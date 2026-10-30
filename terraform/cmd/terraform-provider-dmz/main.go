// SPDX-License-Identifier: GPL-2.0-only

// Command terraform-provider-dmz is the Terraform provider for dmzd.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"git.ashbyte.com/Firewallers/dmzd/terraform/internal/provider"
)

var version = "dev"

func main() {
	debug := flag.Bool("debug", false, "run with a debugger attached")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{Address: "registry.terraform.io/firewallers/dmz", Debug: *debug})
	if err != nil {
		log.Fatal(err)
	}
}
