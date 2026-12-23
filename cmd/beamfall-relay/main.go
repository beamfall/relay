// Command beamfall-relay sets up and manages a self-hosted relay: the relayd
// service, its certificates and the home servers allowed to connect.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/operator"
)

const usage = `beamfall-relay sets up and manages a self-hosted Beamfall relay.

Usage: beamfall-relay <command> [options]

  setup                    install a relay on this machine
  add-server <hostname>    register a home server and write its connection file
  remove-server <hostname> stop accepting a home server
  list                     show the registered home servers
  check                    find problems and say how to fix them
  renew-certificate        replace the carrier certificate; homes need no change

Run "beamfall-relay <command> --help" for a command's options.
`

// errProblems means check already printed what is wrong.
var errProblems = errors.New("the relay cannot serve its home servers")

type cli struct {
	host        operator.Host
	in          *bufio.Reader
	out, errOut io.Writer
	interactive bool
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := cli{
		host: operator.LocalHost(), in: bufio.NewReader(os.Stdin), out: os.Stdout, errOut: os.Stderr,
		interactive: isTerminal(os.Stdin),
	}
	err := app.run(ctx, os.Args[1:])
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errProblems):
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "beamfall-relay:", err)
		os.Exit(1)
	}
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func (c *cli) run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(c.errOut, usage)
		return errors.New("a command is required")
	}
	command, args := args[0], args[1:]
	switch command {
	case "setup":
		return c.setup(args)
	case "add-server":
		return c.addServer(args)
	case "remove-server":
		return c.removeServer(args)
	case "list":
		return c.list(args)
	case "check":
		return c.check(ctx, args)
	case "renew-certificate":
		return c.renewCertificate(args)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(c.out, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q; run \"beamfall-relay help\"", command)
	}
}

// parse reads options before and after the positional arguments, and requires
// exactly the positional arguments named.
func (c *cli) parse(flags *flag.FlagSet, args []string, names ...string) ([]string, error) {
	flags.SetOutput(c.errOut)
	flags.Usage = func() {
		fmt.Fprintf(c.errOut, "Usage: beamfall-relay %s", flags.Name())
		for _, name := range names {
			fmt.Fprintf(c.errOut, " <%s>", name)
		}
		fmt.Fprintln(c.errOut, " [options]")
		flags.PrintDefaults()
	}
	var values []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		if flags.NArg() == 0 {
			break
		}
		values, args = append(values, flags.Arg(0)), flags.Args()[1:]
	}
	if len(values) < len(names) {
		return nil, fmt.Errorf("%s needs a %s", flags.Name(), names[len(values)])
	}
	if len(values) > len(names) {
		return nil, fmt.Errorf("unexpected argument %q", values[len(names)])
	}
	return values, nil
}

// open parses a command's options and loads the installation it works on.
func (c *cli) open(flags *flag.FlagSet, args []string, names ...string) (*operator.Installation, []string, error) {
	dir := flags.String("dir", operator.DefaultDir, "directory of the installation")
	values, err := c.parse(flags, args, names...)
	if err != nil {
		return nil, nil, err
	}
	installation, err := operator.Open(c.host, *dir)
	return installation, values, err
}

func (c *cli) setup(args []string) error {
	var options operator.Options
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.StringVar(&options.Address, "address", "", "hostname or IP address home servers use to reach this machine")
	flags.StringVar(&options.Layout, "layout", operator.LayoutSystemd, "how relayd runs: systemd or compose")
	flags.StringVar(&options.Dir, "dir", operator.DefaultDir, "directory to create the installation in")
	flags.IntVar(&options.PublicPort, "public-port", 443, "port visitors connect to")
	flags.IntVar(&options.CarrierPort, "carrier-port", 9443, "port home servers connect to, TCP and UDP")
	flags.StringVar(&options.Image, "image", "", "relay image to run, pinned by digest (compose only)")
	flags.BoolVar(&options.NoStart, "no-start", false, "write the files without starting relayd (systemd only)")
	server := flags.String("server", "", "hostname of the first home server to register")
	if _, err := c.parse(flags, args); err != nil {
		return err
	}
	if options.Layout == operator.LayoutSystemd && runtime.GOOS != "linux" {
		return errors.New("the systemd layout needs Linux; use --layout compose elsewhere")
	}
	if options.Address == "" {
		answer, err := c.ask("Hostname or IP address home servers use to reach this machine", "--address")
		if err != nil {
			return err
		}
		options.Address = answer
	}
	installation, err := operator.Setup(c.host, options)
	if installation == nil {
		return err
	}
	fmt.Fprintln(c.out, "Relay set up.")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nOpen these ports to the internet:\n  %d TCP          visitors\n  %d TCP and UDP  home servers\n",
		options.PublicPort, options.CarrierPort)
	if options.Layout == operator.LayoutCompose {
		fmt.Fprintln(c.out, "\nStart the relay from its directory: docker compose up -d")
	}
	fmt.Fprintf(c.out, "\nBack up %s: it holds the key that lets you renew the relay's certificate.\n", installation.OperatorDir())
	if *server != "" {
		fmt.Fprintln(c.out)
		return c.register(installation, *server, false, false)
	}
	fmt.Fprintf(c.out, "\nThen register a home server: %s\n", installation.Command("add-server home.example.com"))
	return nil
}

func (c *cli) ask(question, option string) (string, error) {
	if !c.interactive {
		return "", fmt.Errorf("%s is required", option)
	}
	fmt.Fprint(c.out, question+": ")
	answer, err := c.in.ReadString('\n')
	if answer = strings.TrimSpace(answer); answer != "" {
		return answer, nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return "", fmt.Errorf("%s is required", option)
}

func (c *cli) addServer(args []string) error {
	flags := flag.NewFlagSet("add-server", flag.ContinueOnError)
	replace := flags.Bool("replace", false, "give a registered home a new secret; its old connection file stops working")
	printCode := flags.Bool("print-code", false, "also print the connection as one line to paste; anyone who sees it can connect as this home")
	installation, values, err := c.open(flags, args, "hostname")
	if err != nil {
		return err
	}
	return c.register(installation, values[0], *replace, *printCode)
}

func (c *cli) register(installation *operator.Installation, hostname string, replace, printCode bool) error {
	connection, path, err := installation.AddServer(hostname, replace)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, `Registered %s. The relay accepts it within a few seconds.

Its connection file is %s.
Copy it to the home server over a private channel such as scp: anyone who has it can connect as this home.
In DNS, point %s at this relay.
`, connection.Hostname, installation.Display(path), connection.Hostname)
	if !printCode {
		return nil
	}
	code, err := connection.Code()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nConnection code (keep it private):\n%s\n", code)
	return nil
}

func (c *cli) removeServer(args []string) error {
	installation, values, err := c.open(flag.NewFlagSet("remove-server", flag.ContinueOnError), args, "hostname")
	if err != nil {
		return err
	}
	if err := installation.RemoveServer(values[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Removed %s. If it is connected now, it is cut off within 5 minutes.\n", values[0])
	return nil
}

func (c *cli) list(args []string) error {
	installation, _, err := c.open(flag.NewFlagSet("list", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	names, err := installation.Hostnames()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		fmt.Fprintln(c.errOut, "No home servers are registered.")
	}
	for _, name := range names {
		fmt.Fprintln(c.out, name)
	}
	return nil
}

func (c *cli) check(ctx context.Context, args []string) error {
	installation, _, err := c.open(flag.NewFlagSet("check", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	failed := false
	for _, finding := range installation.Check(ctx) {
		fmt.Fprintf(c.out, "%-8s %s\n", finding.Level, finding.Message)
		if finding.Fix != "" {
			fmt.Fprintf(c.out, "         fix: %s\n", finding.Fix)
		}
		failed = failed || finding.Level == operator.Failure
	}
	fmt.Fprintf(c.out, "\nThis cannot see firewalls in front of this machine. Home servers dial %s.\n", installation.Endpoint())
	if failed {
		return errProblems
	}
	return nil
}

func (c *cli) renewCertificate(args []string) error {
	installation, _, err := c.open(flag.NewFlagSet("renew-certificate", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	expiry, err := installation.RenewCertificate()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "The new carrier certificate is valid until %s. relayd picks it up within a minute.\n", expiry.UTC().Format(time.DateOnly))
	return nil
}
