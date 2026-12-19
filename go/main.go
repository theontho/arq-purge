// Command arq-purge-go prints removal roots as JSON lines. It never rewrites a backup.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func password(env string, stdin bool) (*string, error) {
	if stdin {
		if env != "" {
			return nil, errors.New("choose one password source")
		}
		info, err := os.Stdin.Stat()
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeCharDevice != 0 {
			return nil, errors.New("password requires non-terminal stdin")
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			return nil, errors.New("cannot read password")
		}
		pass := strings.TrimRight(line, "\r\n")
		return &pass, nil
	}
	if env != "" {
		pass, ok := os.LookupEnv(env)
		if !ok {
			return nil, errors.New("password environment variable not set")
		}
		return &pass, nil
	}
	return nil, nil
}

// Include a trailing slash so comparisons stop at a component boundary.
func foldedPath(name string) string {
	clean := strings.TrimSuffix(strings.ToLower(filepath.Clean(name)), "/") + "/"
	if strings.HasPrefix(clean, "/system/volumes/data/") {
		return strings.TrimPrefix(clean, "/system/volumes/data")
	}
	return clean
}

// Reject aliases without following them to a potentially managed location.
func inputPath(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	roots := filepath.SplitList(os.Getenv("ARQ_PURGE_MANAGED_ROOTS"))
	folded := foldedPath(abs)
	for _, managed := range append(roots, "/Library/Application Support/ArqAgent") {
		if managed == "" {
			continue
		}
		if !filepath.IsAbs(managed) || strings.HasPrefix(folded, foldedPath(managed)) {
			return "", errors.New("invalid or managed input path")
		}
	}
	for i, r := range abs + "/" {
		if i == 0 || r != '/' {
			continue
		}
		info, err := os.Lstat(abs[:i])
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlink in input path")
		}
	}
	return abs, nil
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("arq-purge-go", flag.ContinueOnError)
	source := flags.String("source-root", "", "synthetic backup root")
	plan := flags.String("plan-uuid", "", "backup plan UUID")
	env := flags.String("password-env", "", "password environment variable name")
	stdin := flags.Bool("password-stdin", false, "read password from non-terminal stdin")
	var rs rules
	flags.BoolVar(&rs.insensitive, "case-insensitive", false, "case fold paths and rules")
	var files, patterns []string
	flags.Func("rules-file", "rules file (repeatable)", func(s string) error { files = append(files, s); return nil })
	flags.Func("exclude", "exclusion pattern (repeatable)", func(s string) error { patterns = append(patterns, s); return nil })
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *source == "" || !component(*plan) {
		return errors.New("expected --source-root and --plan-uuid and no positional arguments")
	}
	for _, file := range files {
		if err := rs.load(file); err != nil {
			return err
		}
	}
	for _, p := range patterns {
		if err := rs.add(p); err != nil {
			return err
		}
	}
	if len(rs.patterns) == 0 {
		return errors.New("provide --rules-file or --exclude")
	}
	pass, err := password(*env, *stdin)
	if err != nil {
		return err
	}
	abs, err := inputPath(*source)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return err
	}
	defer root.Close()
	store, err := openStore(root, *plan, pass)
	if err != nil {
		return err
	}
	report, err := store.walk(rs)
	if err != nil {
		return err
	}
	return report.write(out)
}

func main() {
	err := run(os.Args[1:], os.Stdout)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "arq-purge-go:", err)
		os.Exit(1)
	}
}
