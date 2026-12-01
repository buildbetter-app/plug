// openrpcgen generates the bootstrap server's OpenRPC document from its actual
// Go registry. Composed servers generate discovery from their bound handlers.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

func main() {
	output := flag.String("out", "", "output path (default stdout)")
	catalogPath := flag.String("catalog", "", "explicit reconciled catalog for schema generation")
	flag.Parse()
	var catalog *wire.Catalog
	var err error
	if *catalogPath == "" {
		catalog, err = wire.DefaultCatalog()
	} else {
		raw, readErr := os.ReadFile(*catalogPath)
		if readErr != nil {
			fail(readErr)
		}
		catalog, err = wire.ParseCatalog(raw)
	}
	if err != nil {
		fail(err)
	}
	document, err := rpc.BootstrapOpenRPC(catalog)
	if err != nil {
		fail(err)
	}
	document, err = catalog.AppendScopeCutover(document)
	if err != nil {
		fail(err)
	}
	if *output == "" {
		_, err = os.Stdout.Write(document)
	} else {
		err = os.WriteFile(*output, document, 0644)
	}
	if err != nil {
		fail(err)
	}
}
func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
