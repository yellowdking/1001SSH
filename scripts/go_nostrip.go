//go:build ignore

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func stripSymbolRemovalFlags(raw string) string {
	fields := strings.Fields(raw)
	kept := make([]string, 0, len(fields))
	for _, f := range fields {
		if f == "-s" || f == "-w" {
			continue
		}
		kept = append(kept, f)
	}
	return strings.Join(kept, " ")
}

func main() {
	goBin, err := exec.LookPath("go")
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-nostrip: find go binary: %v\n", err)
		os.Exit(1)
	}

	inArgs := os.Args[1:]
	outArgs := make([]string, 0, len(inArgs))
	for i := 0; i < len(inArgs); i++ {
		arg := inArgs[i]
		if arg == "-ldflags" && i+1 < len(inArgs) {
			cleaned := stripSymbolRemovalFlags(inArgs[i+1])
			if cleaned != "" {
				outArgs = append(outArgs, "-ldflags", cleaned)
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-ldflags=") {
			cleaned := stripSymbolRemovalFlags(strings.TrimPrefix(arg, "-ldflags="))
			if cleaned != "" {
				outArgs = append(outArgs, "-ldflags="+cleaned)
			}
			continue
		}
		outArgs = append(outArgs, arg)
	}

	cmd := exec.Command(goBin, outArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "go-nostrip: %v\n", err)
		os.Exit(1)
	}
}
