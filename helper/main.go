package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const helperVersion = "1.0.0"

type failResult struct {
	OK    bool   `json:"ok"`
	Stage string `json:"stage"`
	Error string `json:"error"`
}

func emit(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: warp-probe <register|check|version> [flags]")
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "version":
		emit(map[string]any{"ok": true, "version": helperVersion})
		return 0
	case "register":
		return cmdRegister(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "scan":
		return cmdScan(args[1:])
	default:
		usage()
		return 2
	}
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	timeout := fs.Duration("timeout", 12*time.Second, "total probe timeout")
	if err := fs.Parse(args); err != nil {
		emit(failResult{Stage: "args", Error: err.Error()})
		return 2
	}
	if fs.NArg() != 1 {
		emit(failResult{Stage: "args", Error: "expected config path (or - for stdin)"})
		return 2
	}
	var data []byte
	var err error
	if fs.Arg(0) == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		data, err = os.ReadFile(fs.Arg(0))
	}
	if err != nil {
		emit(failResult{Stage: "read", Error: err.Error()})
		return 1
	}
	if *timeout < 2*time.Second {
		*timeout = 2 * time.Second
	}
	if *timeout > 60*time.Second {
		*timeout = 60 * time.Second
	}
	conf, err := parseConf(string(data))
	if err != nil {
		emit(failResult{Stage: "parse", Error: err.Error()})
		return 1
	}
	res := runProbe(conf, *timeout)
	emit(res)
	if res.OK {
		return 0
	}
	return 1
}
