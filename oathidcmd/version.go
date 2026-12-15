package oathidcmd

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/oathid/oathid/module"
)

// printVersion writes the version of the binary, the newest core API version, the
// modules of the binary and the warnings of the modules. The first line does not
// change: scripts read it.
func printVersion(w io.Writer, b BuildInfo) error {
	return writeVersion(w, b, module.List(), module.Warnings())
}

func writeVersion(w io.Writer, b BuildInfo, mods []module.Entry, warnings []string) error {
	fmt.Fprintf(w, "oathid %s (commit %s, built %s)\n", b.Version, b.Commit, b.Date)
	fmt.Fprintf(w, "core API %s\n", module.CoreAPI())
	fmt.Fprintln(w, "modules:")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  ID\tINTERFACE\tCORE API")
	for _, m := range mods {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", m.ID, m.Interface, m.CoreAPI)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(warnings) > 0 {
		fmt.Fprintln(w, "warnings:")
		for _, s := range warnings {
			fmt.Fprintf(w, "  %s\n", s)
		}
	}
	return nil
}
