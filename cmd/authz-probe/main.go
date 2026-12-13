package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/chinwe/risk-platform/internal/probe"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	demo := flag.Bool("demo", false, "Run against built-in mock target server with 3 planted authorization defects")
	srcDir := flag.String("src", "", "Source directory to scan (Go AST + Spring annotations)")
	baseURL := flag.String("base-url", "", "Target staging base URL")
	tokenA := flag.String("token-a", "", "Tenant A bearer token")
	tokenB := flag.String("token-b", "", "Tenant B bearer token")
	otherMarker := flag.String("other-marker", "t_B", "Marker identifying Tenant B data in list responses")
	reportDir := flag.String("report-dir", "", "Optional directory to write report.md and report.json")
	var resources multiFlag
	flag.Var(&resources, "resource", "Resource seed pair in param=valA:valB format (repeatable)")
	flag.Parse()

	if *demo {
		rep, err := probe.RunDemo(*reportDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "demo error:", err)
			os.Exit(2)
		}
		fmt.Println(rep.RenderMarkdown())
		if rep.HasHighOrCritical() {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *srcDir == "" || *baseURL == "" || *tokenA == "" || *tokenB == "" {
		fmt.Fprintln(os.Stderr, "usage: authz-probe --demo | --src DIR --base-url URL --token-a A --token-b B [--resource k=a:b]")
		os.Exit(2)
	}

	seeds := make(map[string][2]string)
	for _, r := range resources {
		kv := strings.SplitN(r, "=", 2)
		if len(kv) != 2 {
			fmt.Fprintln(os.Stderr, "invalid --resource:", r)
			os.Exit(2)
		}
		pair := strings.SplitN(kv[1], ":", 2)
		if len(pair) != 2 {
			fmt.Fprintln(os.Stderr, "invalid --resource pair:", r)
			os.Exit(2)
		}
		seeds[kv[0]] = [2]string{pair[0], pair[1]}
	}

	cfg := probe.Config{
		SrcDir:      *srcDir,
		BaseURL:     *baseURL,
		TokenA:      *tokenA,
		TokenB:      *tokenB,
		Resources:   seeds,
		OtherMarker: *otherMarker,
		ReportDir:   *reportDir,
	}
	rep, err := probe.Run(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe error:", err)
		os.Exit(2)
	}
	fmt.Println(rep.RenderMarkdown())
	if rep.HasHighOrCritical() {
		os.Exit(1)
	}
	os.Exit(0)
}
