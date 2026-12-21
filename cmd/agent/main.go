package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/austinkregel/compute-agent/internal/app"
	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/terminal"
	"github.com/austinkregel/compute-agent/pkg/version"
)

type agentRunner interface {
	Run(ctx context.Context) error
}

// newAgent is an indirection to make cmd/agent testable. cfgPath is the path
// the config was loaded from; self-update hands it to a downloaded binary's
// --check-config before installing it. It raises the alert for a config file
// that could not be migrated.
var newAgent = func(cfgPath string, cfg *config.Config, mig config.Migration, log *logging.Logger) (agentRunner, error) {
	a, err := app.New(cfg, cfgPath, log)
	if err != nil {
		return nil, err
	}
	a.RaiseConfigMigrationAlert(mig)
	return a, nil
}

// printVersion prints the version information and exits.
// Extracted for testability.
func printVersion() {
	fmt.Printf("compute-agent %s (%s) built=%s\n", version.Version, version.Commit, version.BuildDate)
}

// handleVersionFlag processes the version flag and returns true if the program should exit.
// Extracted for testability to ensure the return statement is covered.
func handleVersionFlag(showVersion bool) bool {
	if showVersion {
		printVersion()
		return true
	}
	return false
}

func main() {
	// The agent starts itself this way to hold a login terminal (see pkg/terminal).
	if len(os.Args) > 1 && os.Args[1] == terminal.Command {
		os.Exit(terminal.Main(os.Args[2:]))
	}

	// compute-agent pair|identity (see pair.go)
	if len(os.Args) > 1 && os.Args[1] == "pair" {
		os.Exit(runPair(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "identity" {
		os.Exit(runIdentity(os.Args[2:], os.Stdout, os.Stderr))
	}

	// compute-agent service install|uninstall|start|stop|status [--config PATH]
	if len(os.Args) > 1 && os.Args[1] == "service" {
		os.Exit(runServiceCommand(os.Args[2:]))
	}

	var cfgPath string
	var showVersion bool
	var checkConfig bool
	flag.StringVar(&cfgPath, "config", config.DefaultPath(), "Path to agent-config.json")
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.BoolVar(&checkConfig, "check-config", false, "Load the config as a start would, then exit: 0 if it can be used, 1 with the reason on stderr if not. Writes nothing and starts nothing")
	flag.Parse()

	if handleVersionFlag(showVersion) {
		return
	}

	if checkConfig {
		os.Exit(runCheckConfig(cfgPath))
	}

	// When started by the Windows SCM, run under the service dispatcher.
	if handled, err := runUnderServiceManager(cfgPath); handled {
		if err != nil {
			fmt.Fprintf(os.Stderr, "service dispatcher failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if code := runAgent(ctx, cfgPath); code != 0 {
		os.Exit(code)
	}
}

// runCheckConfig reports whether a start would accept the config: it makes
// every refusal runAgent makes before the agent runs, with the same message, in
// the same order, through the same functions. It must never write the config
// file or start anything: a running agent runs a downloaded release this way
// before installing it (see installVerified), so whatever this does happens on
// the machine before the operator has accepted the new release.
//
// What a start finds only by acquiring something is not checked: whether the
// log file can be created and opened (logging.New), and whatever app.New and
// Agent.Run find by binding listeners or starting the kiosk.
func runCheckConfig(cfgPath string) int {
	plan, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := logging.CheckOptions(loggingOptions(plan.Config)); err != nil {
		fmt.Fprintf(os.Stderr, "failed to init logger: %v\n", err)
		return 1
	}
	if err := app.CheckConfig(plan.Config); err != nil {
		fmt.Fprintf(os.Stderr, "startup failed: %v\n", err)
		return 1
	}
	return 0
}

// loadConfig is the one way both a start and --check-config read the config:
// it loads and validates it and works out the file's migration, writing
// nothing. A start then applies the migration; --check-config does not.
func loadConfig(cfgPath string) (*config.MigrationPlan, error) {
	plan, err := config.PlanMigration(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	return plan, nil
}

// loggingOptions is the logger's config, from the agent's.
func loggingOptions(cfg *config.Config) logging.Options {
	return logging.Options{
		File:  cfg.Logging.FilePath,
		Level: cfg.Logging.Level,
	}
}

// runAgent loads (and migrates) config, initializes logging, and runs the agent
// until ctx is canceled or the agent returns. It returns a process exit code (0
// on success).
func runAgent(ctx context.Context, cfgPath string) int {
	plan, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cfg := plan.Config
	mig := plan.Apply()

	log, err := logging.New(loggingOptions(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to init logger: %v\n", err)
		return 1
	}
	defer log.Sync() // best effort

	app.LogConfigMigration(log, mig)

	agent, err := newAgent(cfgPath, cfg, mig, log)
	if err != nil {
		log.Error("startup failed", "error", err)
		return 1
	}

	if err := agent.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("agent terminated with error", "error", err)
		return 1
	}
	return 0
}
