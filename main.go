package main

import (
	"context"
	"flag"
	"log"

	frameworkprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	openaiaccessprovider "github.com/vmvarela/terraform-provider-openai-access/internal/provider"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with debugger support")
	flag.Parse()

	if err := providerserver.Serve(context.Background(), func() frameworkprovider.Provider {
		return openaiaccessprovider.New(version)
	}, providerserver.ServeOpts{
		Address: "registry.terraform.io/vmvarela/openai-access",
		Debug:   debug,
	}); err != nil {
		log.Fatal(err)
	}
}
