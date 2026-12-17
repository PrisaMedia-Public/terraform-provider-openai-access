package main

import (
	"context"
	"flag"
	"log"

	openaiaccessprovider "github.com/PrisaMedia-Public/terraform-provider-openai-access/internal/provider"
	frameworkprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with debugger support")
	flag.Parse()

	if err := providerserver.Serve(context.Background(), func() frameworkprovider.Provider {
		return openaiaccessprovider.New(version)
	}, providerserver.ServeOpts{
		Address: "registry.terraform.io/prisamedia-public/openai-access",
		Debug:   debug,
	}); err != nil {
		log.Fatal(err)
	}
}
