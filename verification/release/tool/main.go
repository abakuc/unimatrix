// Command release-tool runs the release candidate, promotion and inventory steps on
// GitHub-hosted runners. It replaces the Python scripts that did this work and
// produces the same files and evidence lines.
//
//	release-tool extract               verification/release/extract.py
//	release-tool extraction-controls   conformance/release-extraction.py
//	release-tool ledger-download       verification/release/ledger-download.py
//	release-tool ledger-controls       verification/release/test-ledger-download.py
//	release-tool package               verification/release/package.py
//	release-tool candidate-inventory T verification/candidate-inventory.py
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release-tool:", err)
		os.Exit(1)
	}
}

func dispatch(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: release-tool extract|extraction-controls|ledger-download|ledger-controls|package|candidate-inventory <target>")
	}
	switch args[0] {
	case "extract":
		return runExtract()
	case "extraction-controls":
		return runExtractionControls()
	case "ledger-download":
		return runLedgerDownload()
	case "ledger-controls":
		return runLedgerControls()
	case "package":
		return runPackage()
	case "candidate-inventory":
		return runCandidateInventory(args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}
