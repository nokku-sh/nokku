package cmd

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	connectrpc "connectrpc.com/connect/v2"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/nokku-sh/nokku/cli/internal/client"
	"github.com/nokku-sh/nokku/cli/internal/manual"
	"github.com/nokku-sh/nokku/cli/internal/ssh"
	"github.com/nokku-sh/nokku/cli/internal/state"
	"github.com/nokku-sh/nokku/cli/internal/ui"
	"github.com/nokku-sh/nokku/internal/login"
)

const rootAccount = "root"

var (
	portFlag = &cli.StringFlag{Name: "port", Usage: "SSH port of the server, defaults to your ssh config or 22"}
	// errNoConnection is ssh's exit 255.
	errNoConnection = errors.New("could not connect")
)

type syncResult struct {
	Target string        `json:"target"`
	DryRun bool          `json:"dry_run"`
	Files  []manual.File `json:"files"`
	// Grants are the subjects a new target starts with, as they were typed.
	Grants map[string][]string `json:"grants,omitempty"`
}

// Uses the system ssh, so the operator's keys and config apply.
type remote struct {
	user string
	host string
	port string
	// dir holds this run's pinned known_hosts and control socket.
	dir    string
	opts   []string
	pinned bool
}

// plainWriter keeps escape sequences from the remote host off the terminal.
type plainWriter struct{ w io.Writer }

func syncCMD() *cli.Command {
	return &cli.Command{
		Name:  "sync",
		Usage: "Add a server to Nokku without the daemon, or refresh one you added",
		Description: "Connects as root with your own ssh, or as user@host with sudo, then writes the Nokku CA and an " +
			"sshd drop-in. Access changes need no rerun, a rotated CA does.",
		ArgsUsage: "<host | user@host | target-name | --stale>",
		// A --grant lists its subjects with commas.
		DisableSliceFlagSeparator: true,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "name", Usage: "Name for a new target, generated when empty"},
			&cli.StringSliceFlag{
				Name: "grant",
				Usage: "Who may log in to a new target, as account=subject,subject. " +
					"A subject is me, an email, team:<name>, or sa:<name>. You get root unless a grant names you",
			},
			&cli.StringSliceFlag{Name: "tag", Usage: "Tag for a new target"},
			portFlag,
			&cli.BoolFlag{Name: "dry-run", Usage: "Show what would be written and change nothing"},
			&cli.BoolFlag{
				Name: "accept-host-key",
				Usage: "Go on when the host key changed since the last sync, for a server you added. " +
					"Your own ssh checks the host, then the key it shows is pinned",
			},
			&cli.BoolFlag{
				Name: "stale",
				Usage: "Refresh every server set up with nk sync that was last synced before the CA was rotated, " +
					"after showing them",
			},
			&cli.BoolFlag{Name: "yes", Usage: "With --stale, go on without asking"},
			jsonFlag,
		},
		Action: targetSync,
	}
}

func targetSync(ctx context.Context, cmd *cli.Command) error {
	if cmd.Bool("stale") {
		return syncStale(ctx, cmd)
	}
	if cmd.Bool("yes") {
		return errors.New("--yes only goes with --stale")
	}
	at, err := remoteArg(cmd)
	if err != nil {
		return err
	}
	c, err := connect(ctx, cmd)
	if err != nil {
		return err
	}
	targets, err := c.ListAllTargets(ctx)
	if err != nil {
		return fmt.Errorf("listing targets: %w", err)
	}
	ca, err := c.WorkspaceCA(ctx)
	if err != nil {
		return fmt.Errorf("reading the certificate authority: %w", err)
	}
	return syncHost(ctx, cmd, c, targets, ca, at)
}

// One server that fails does not keep the rest on the old key.
func syncStale(ctx context.Context, cmd *cli.Command) error {
	if cmd.Args().Present() || cmd.IsSet("name") || cmd.IsSet("grant") || cmd.IsSet("tag") || cmd.IsSet("port") {
		return errors.New("--stale picks the servers itself, it takes no server, --name, --grant, --tag or --port")
	}
	c, err := connect(ctx, cmd)
	if err != nil {
		return err
	}
	targets, err := c.ListAllTargets(ctx)
	if err != nil {
		return fmt.Errorf("listing targets: %w", err)
	}
	ca, err := c.WorkspaceCA(ctx)
	if err != nil {
		return fmt.Errorf("reading the certificate authority: %w", err)
	}
	if ca == nil {
		return errors.New("the core sent no certificate authority")
	}
	behind := slices.DeleteFunc(slices.Clone(targets), func(t state.Target) bool { return !t.Behind(*ca) })
	if len(behind) > 0 && !cmd.Bool("yes") {
		var added map[string]string
		if added, err = c.CreatorNames(ctx, behind); err != nil {
			return fmt.Errorf("looking up who added the servers: %w", err)
		}
		// On stderr, stdout may carry JSON.
		printStale(os.Stderr, behind, added)
		if err = confirmStale(os.Stdin, term.IsTerminal(int(os.Stdin.Fd()))); err != nil {
			return err
		}
	}
	var failed []string
	synced := 0
	for i, t := range behind {
		name := t.Name
		fmt.Fprintf(os.Stderr, "%s\n", ui.Bold(fmt.Sprintf("%s, %d of %d", name, i+1, len(behind))))
		if err = syncHost(ctx, cmd, c, targets, ca, remote{host: name}); err != nil {
			if ctx.Err() != nil {
				return err
			}
			warnf("%s: %v", name, err)
			failed = append(failed, name)
			continue
		}
		synced++
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d servers still miss the new key: %s",
			len(failed), len(failed)+synced, strings.Join(failed, ", "))
	}
	if synced == 0 && !cmd.Bool(jsonFlag.Name) {
		fmt.Println("No server missed a rollover.")
	}
	return nil
}

// printStale shows where the run goes. An editor picks the addresses, only the operator knows which hosts are theirs.
func printStale(w io.Writer, targets []state.Target, added map[string]string) {
	fmt.Fprintln(w, "nk logs in to these servers as root and makes each trust the new Nokku CA:")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, t := range targets {
		at := "no address"
		if len(t.Endpoints) > 0 {
			at = t.Endpoints[0]
		}
		fmt.Fprintf(tw, "  %s\t%s\tadded by %s\n", t.Name, at, cmp.Or(added[t.CreatedBy], "someone who is gone"))
	}
	_ = tw.Flush()
}

func confirmStale(in io.Reader, terminal bool) error {
	if !terminal {
		return errors.New("nothing was changed. Without a terminal to ask on, check the list and pass --yes")
	}
	fmt.Fprint(os.Stderr, "Are these all your servers? [y/N] ")
	answer, _ := bufio.NewReader(in).ReadString('\n')
	if !slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(answer))) {
		return errors.New("nothing was changed")
	}
	return nil
}

func syncHost(
	ctx context.Context,
	cmd *cli.Command,
	c *client.Client,
	targets []state.Target,
	ca *state.CA,
	at remote,
) error {
	dryRun := cmd.Bool("dry-run")
	asJSON := cmd.Bool(jsonFlag.Name)
	var progress io.Writer = os.Stdout
	if asJSON {
		progress = os.Stderr
	}

	target, dest, err := findRemoteTarget(ctx, targets, at)
	if err != nil {
		return err
	}
	if ca == nil || strings.TrimSpace(ca.UserPublicKey) == "" {
		return errors.New("the core sent no certificate authority key, nothing was written")
	}
	var seeds []client.Grant
	if target == nil {
		if target, seeds, err = newTarget(ctx, c, cmd, dest); err != nil {
			return err
		}
	} else if err = knownTarget(c.State, cmd, target); err != nil {
		return err
	}

	if dest, err = dest.trust(target, cmd.Bool("accept-host-key")); err != nil {
		return err
	}
	defer dest.close(ctx)

	fmt.Fprintf(progress, "Connecting with: %s\n", dest)
	h, err := probe(ctx, dest, target.HostPublicKey, seeds, cmd.Bool("accept-host-key"))
	if err != nil {
		return err
	}

	created := false
	if target.ID == "" && !dryRun {
		target.HostPublicKey = h.HostKey
		if target, err = c.CreateTarget(ctx, target, cmd.StringSlice("tag"), seeds); err != nil {
			return err
		}
		created = true
		fmt.Fprintf(progress, "Added target %s\n", ui.Bold(target.Name))
		printGrants(progress, seeds)
	}
	plan, err := manual.NewPlan(ca.UserPublicKey, target.ID)
	if err != nil {
		return err
	}

	if !dryRun {
		if err = applyPlan(ctx, c, ca, target, created, dest, h, plan, progress); err != nil {
			return err
		}
	}
	if asJSON {
		return printJSON(newSyncResult(target, plan, seeds, dryRun))
	}
	if dryRun {
		printPlan(plan, seeds)
	}
	return nil
}

func probe(
	ctx context.Context,
	dest remote,
	pinnedKey string,
	seeds []client.Grant,
	acceptKey bool,
) (manual.Host, error) {
	// Asked first and without a prompt, or sudo would wait for a password nobody can type.
	if dest.user != "" {
		if _, err := dest.run(ctx, "true", ""); errors.Is(err, errNoConnection) {
			return manual.Host{}, err
		} else if err != nil {
			return manual.Host{}, fmt.Errorf("%s cannot become root on %s without a password. "+
				"Give it sudo without a password there, or connect as root: %w", dest.user, dest.host, err)
		}
	}
	out, err := dest.run(ctx, "sh -s", manual.ProbeCommand)
	if err != nil {
		return manual.Host{}, err
	}
	h, err := manual.ParseProbe(out)
	if err != nil {
		return h, fmt.Errorf("%s: %w", dest.host, err)
	}
	if err = checkHostKey(pinnedKey, h.HostKey, dest.host, acceptKey); err != nil {
		return h, err
	}
	for _, g := range seeds {
		// The probe ran as root, so root can log in even past the account cap.
		if g.Account != rootAccount && !slices.Contains(h.Accounts, g.Account) {
			return h, fmt.Errorf(
				"%s has no login account %s, nothing was written. It has: %s",
				dest.host, g.Account, strings.Join(h.Accounts, ", "),
			)
		}
	}
	return h, nil
}

// knownTarget checks the flags of a sync that found its target.
func knownTarget(s *state.State, cmd *cli.Command, target *state.Target) error {
	if err := machineOwns(s, target); err != nil {
		return err
	}
	if cmd.IsSet("grant") || cmd.IsSet("tag") {
		// The web app owns access after the first sync, so a rerun leaves it.
		warnf("%s is already a target, --grant and --tag only apply to a new one. "+
			"Change its access in the web app", target.Name)
	}
	if !cmd.Bool("accept-host-key") {
		return nil
	}
	return canRepin(s, target)
}

// canRepin stops --accept-host-key early, the core would refuse the new key only after the host was written.
func canRepin(s *state.State, target *state.Target) error {
	if target.HostPublicKey == "" || !someoneElses(s, target) {
		return nil
	}
	return fmt.Errorf(
		"%s was added by someone else, so you can't pin a new host key for it, nothing was written. "+
			"Forget its host key in the web app, in the server's settings, then run nk sync without --accept-host-key",
		target.Name,
	)
}

// machineOwns stops a service account before it writes to a server it did not add, the core refuses those.
func machineOwns(s *state.State, target *state.Target) error {
	sa := s.ServiceAccount
	// A CI session learns its id with the first sync.
	if sa == nil || sa.ID == "" || sa.ID == target.CreatedBy {
		return nil
	}
	return fmt.Errorf("%s was added by someone else. A service account only syncs and removes "+
		"the servers it added itself, nothing was written", target.Name)
}

// someoneElses is false for a service account and a session without its person, the core decides those.
func someoneElses(s *state.State, target *state.Target) bool {
	return s.ServiceAccount == nil && s.User != nil && s.User.ID != target.CreatedBy
}

// checkHostKey stops a sync that would hand a changed host key to every user.
func checkHostKey(pinned, seen, host string, accept bool) error {
	// Type and key, a comment is no part of what ssh checks.
	key := func(line string) string {
		f := strings.Fields(line)
		return strings.Join(f[:min(2, len(f))], " ")
	}
	if pinned == "" || key(pinned) == key(seen) {
		return nil
	}
	if !accept {
		return fmt.Errorf(
			"the host key of %s changed since the last sync, nothing was written. "+
				"If the server was reinstalled, run again with --accept-host-key to pin the new one",
			host,
		)
	}
	warnf("the host key of %s changed since the last sync, users will trust the new one", host)
	return nil
}

func printPlan(plan manual.Plan, seeds []client.Grant) {
	fmt.Println("Dry run, nothing was written. This sync would write:")
	for _, f := range plan.Files {
		fmt.Printf("\n%s\n%s", ui.Bold(f.Path), f.Content)
	}
	if len(seeds) > 0 {
		fmt.Println("\nThe new target starts with these grants:")
	}
	printGrants(os.Stdout, seeds)
}

func printGrants(w io.Writer, seeds []client.Grant) {
	for _, g := range seeds {
		fmt.Fprintf(w, "  %s: %s\n", g.Account, strings.Join(g.Subjects, ", "))
	}
}

// withCreator gives a person adding a server root on it, which they hold already.
func withCreator(seeds []client.Grant, s *state.State) []client.Grant {
	if s.User == nil || s.ServiceAccount != nil {
		return seeds
	}
	me := s.User.ID
	for _, g := range seeds {
		if slices.Contains(g.Users, me) {
			return seeds
		}
	}
	i := slices.IndexFunc(seeds, func(g client.Grant) bool { return g.Account == rootAccount })
	if i < 0 {
		return append(seeds, client.Grant{Account: rootAccount, Subjects: []string{"me"}, Users: []string{me}})
	}
	seeds[i].Subjects = append(seeds[i].Subjects, "me")
	seeds[i].Users = append(seeds[i].Users, me)
	return seeds
}

func newSyncResult(target *state.Target, plan manual.Plan, seeds []client.Grant, dryRun bool) syncResult {
	res := syncResult{
		Target: target.Name,
		DryRun: dryRun,
		Files:  plan.Files,
	}
	for _, g := range seeds {
		if res.Grants == nil {
			res.Grants = map[string][]string{}
		}
		res.Grants[g.Account] = g.Subjects
	}
	return res
}

// applyPlan writes the host first and reports to Nokku only once that worked.
func applyPlan(
	ctx context.Context,
	c *client.Client,
	ca *state.CA,
	target *state.Target,
	created bool,
	dest remote,
	h manual.Host,
	plan manual.Plan,
	progress io.Writer,
) error {
	undo := func(what string, err error) error {
		if !created {
			return fmt.Errorf("%s, nothing was reported to Nokku: %w", what, err)
		}
		if delErr := c.DeleteTarget(context.WithoutCancel(ctx), target); delErr != nil {
			return fmt.Errorf("%s and the new target %s is still in Nokku, remove it with nk rm %s --keep-host: %w",
				what, target.Name, target.Name, errors.Join(err, delErr))
		}
		return fmt.Errorf("%s, the new target %s was removed again: %w", what, target.Name, err)
	}
	out, err := dest.run(ctx, "sh -s", plan.Script())
	fmt.Fprint(progress, ui.Dim(ui.Plain(manual.Output(out))))
	if err != nil {
		return undo("writing to "+dest.host+" failed", err)
	}
	res := manual.ParseResult(out)
	// A config without the Include line takes the files and ignores them, nobody could log in.
	if !res.Verified {
		return undo("the files are on "+dest.host+", but its sshd does not read the Nokku drop-in", errors.New(
			"sshd older than OpenSSH 8.2 cannot read it and needs the Nokku daemon. On a newer one make sure "+
				"/etc/ssh/sshd_config has\n  Include /etc/ssh/sshd_config.d/*.conf\nnear the top, then run nk sync again",
		))
	}
	err = c.ReportTarget(ctx, target, h.Accounts, h.HostKey, ca.UserPublicKey)
	if connectrpc.CodeOf(err) == connectrpc.CodeFailedPrecondition {
		return errors.New("the keys of the certificate authority changed during this sync, run nk sync again")
	}
	if connectrpc.CodeOf(err) == connectrpc.CodePermissionDenied {
		return fmt.Errorf("the host is up to date, but Nokku refused the report: %w", err)
	}
	if err != nil {
		return fmt.Errorf("the host is up to date, but reporting to Nokku failed, run nk sync again: %w", err)
	}

	if !res.Reloaded {
		warnf("could not reload sshd, restart it on the host to apply the changes")
	}
	if len(res.HomeKeys) > 0 {
		warnf("sshd reads keys from home directories (%s), so a user granted an account here can add one "+
			"and keep access after a revoke. Move them to a root-owned file: "+
			"https://github.com/nokku-sh/nokku/blob/main/daemon/SECURITY.md#your-own-sshd",
			strings.Join(res.HomeKeys, " "))
	}

	// Refresh locally so nk ls, ssh_config, and the host key pin match at once.
	if err = c.SyncOrCache(ctx, false); err != nil {
		warnf("local refresh failed, run nk ls to update your ssh config")
	}
	fmt.Fprintf(
		progress,
		"%s %s is synced. Users connect with: ssh <user>@%s\n",
		ui.Green("✔"), target.Name, ssh.HostName(target.Name),
	)
	return nil
}

func rmCMD() *cli.Command {
	return &cli.Command{
		Name:  "rm",
		Usage: "Remove a server you added with nk sync",
		Description: "Connects as root with your own ssh, or as user@host with sudo, removes the Nokku CA and the sshd drop-in, " +
			"then deletes the target in Nokku. A server someone else added is cleaned the same way, " +
			"its target is then deleted in the web app.",
		ArgsUsage: "<host | user@host | target-name>",
		Flags: []cli.Flag{
			portFlag,
			&cli.BoolFlag{Name: "keep-host", Usage: "Delete the target only and leave the server as it is"},
			&cli.BoolFlag{
				Name:  "accept-host-key",
				Usage: "Go on when the host key changed since the last sync, your own ssh checks the host",
			},
		},
		Action: targetDelete,
	}
}

// Host first, so a target never leaves Nokku while its server trusts the CA.
func targetDelete(ctx context.Context, cmd *cli.Command) error {
	at, err := remoteArg(cmd)
	if err != nil {
		return err
	}

	c, err := connect(ctx, cmd)
	if err != nil {
		return err
	}
	targets, err := c.ListAllTargets(ctx)
	if err != nil {
		return fmt.Errorf("listing targets: %w", err)
	}
	target, dest, err := findRemoteTarget(ctx, targets, at)
	if err != nil {
		return err
	}
	if target == nil {
		return fmt.Errorf("no target matches %s, check the name in the Nokku web app", at.host)
	}
	if err = machineOwns(c.State, target); err != nil {
		return err
	}
	// The core lets nk delete only its person's servers. Cleaning the host is their own ssh and always runs.
	handoff := someoneElses(c.State, target)
	if handoff && cmd.Bool("keep-host") {
		return fmt.Errorf("%s was added by someone else, delete it in the web app", target.Name)
	}
	if handoff {
		fmt.Printf("%s was added by someone else. nk cleans the server, the target is then deleted in the web app\n",
			target.Name)
	}

	if !cmd.Bool("keep-host") {
		if dest, err = dest.trust(target, cmd.Bool("accept-host-key")); err != nil {
			return err
		}
		defer dest.close(ctx)
		fmt.Printf("Connecting with: %s\n", dest)
		// The address may reach another machine by now. Leave that one alone.
		if _, err = probe(ctx, dest, target.HostPublicKey, nil, cmd.Bool("accept-host-key")); err != nil {
			return err
		}
		out, runErr := dest.run(ctx, "sh -s", manual.RemoveScript)
		fmt.Print(ui.Dim(ui.Plain(manual.Output(out))))
		if runErr != nil {
			return fmt.Errorf(
				"cleaning up %s failed, the target was not deleted. Pass --keep-host to delete it anyway: %w",
				dest.host, runErr,
			)
		}
		if !manual.ParseResult(out).Reloaded {
			warnf("could not reload sshd, restart it on the host to apply the changes")
		}
	}

	if handoff {
		fmt.Printf("%s %s is clean, nothing of Nokku is left on it\n", ui.Green("✔"), target.Name)
		warnf("%s is still a target in Nokku. Delete it in the web app, in the server's settings", target.Name)
		return nil
	}
	if err = c.DeleteTarget(ctx, target); err != nil {
		return fmt.Errorf("deleting %s in Nokku failed, run it again with --keep-host: %w", target.Name, err)
	}
	if err = c.SyncOrCache(ctx, false); err != nil {
		warnf("local refresh failed, run nk ls to update your ssh config")
	}
	fmt.Printf("%s %s is deleted\n", ui.Green("✔"), target.Name)
	return nil
}

func remoteArg(cmd *cli.Command) (remote, error) {
	arg := cmd.Args().First()
	if arg == "" {
		return remote{}, fmt.Errorf("which server? For example: %s 10.0.0.5", cmd.FullName())
	}
	at := remote{host: arg, port: cmd.String("port")}
	if user, host, found := strings.Cut(arg, "@"); found {
		// The name goes on the ssh command line.
		if !login.ValidUsername(user) {
			return remote{}, fmt.Errorf("%q is no account name", user)
		}
		if host == "" {
			return remote{}, fmt.Errorf(
				"which server after %s@? For example: %s %s@10.0.0.5",
				user,
				cmd.FullName(),
				user,
			)
		}
		at.host = host
		if user != rootAccount {
			at.user = user
		}
	}
	return at, nil
}

func findRemoteTarget(ctx context.Context, targets []state.Target, dest remote) (*state.Target, remote, error) {
	target, at, err := findTarget(targets, dest)
	at.user = dest.user
	if target != nil || err != nil {
		return target, at, err
	}
	// Resolve an ssh alias to match stored addresses, but connect through it.
	target, _, err = findTarget(targets, dest.resolve(ctx))
	return target, dest, err
}

func findTarget(targets []state.Target, dest remote) (*state.Target, remote, error) {
	type match struct {
		t  *state.Target
		at remote
	}
	var named, reached []match
	for i := range targets {
		t := &targets[i]
		if t.Name == dest.host || strings.EqualFold(ssh.HostName(t.Name), dest.host) {
			at := dest
			if len(t.Endpoints) > 0 {
				at = endpointRemote(t.Endpoints[0], dest.port)
			}
			named = append(named, match{t, at})
		} else if at, ok := endpointMatch(t, dest); ok {
			reached = append(reached, match{t, at})
		}
	}
	matches := named
	if len(matches) == 0 {
		matches = reached
	}
	switch {
	case len(matches) == 0:
		return nil, dest, nil
	case len(matches) > 1:
		return nil, dest, fmt.Errorf("%s matches several targets, pass the target name or --port", dest.host)
	case !matches[0].t.Manual():
		return nil, dest, fmt.Errorf(
			"%s runs the Nokku daemon, this command is for servers without it", matches[0].t.Name,
		)
	}
	return matches[0].t, matches[0].at, nil
}

func endpointMatch(t *state.Target, dest remote) (remote, bool) {
	for _, ep := range t.Endpoints {
		r := endpointRemote(ep, "")
		if r.host == dest.host && (dest.port == "" || cmp.Or(r.port, "22") == dest.port) {
			return remote{host: r.host, port: cmp.Or(dest.port, r.port)}, true
		}
	}
	return remote{}, false
}

// Created on the core only once the host key is read, with the grants it starts with.
func newTarget(
	ctx context.Context,
	c *client.Client,
	cmd *cli.Command,
	dest remote,
) (*state.Target, []client.Grant, error) {
	seeds, err := c.ResolveGrants(ctx, cmd.StringSlice("grant"))
	if err != nil {
		return nil, nil, err
	}
	// Users dial the endpoint, so store the real address behind an ssh alias.
	addr := dest.resolve(ctx)
	endpoint := addr.host
	if addr.port != "" && addr.port != "22" {
		endpoint = net.JoinHostPort(addr.host, addr.port)
	}
	target := &state.Target{
		Name:      strings.TrimSpace(cmd.String("name")),
		Endpoints: []string{endpoint},
	}
	return target, withCreator(seeds, c.State), nil
}

func endpointRemote(ep, port string) remote {
	r := remote{host: ep, port: port}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		r.host = h
		r.port = cmp.Or(port, p)
	}
	return r
}

func (r remote) String() string {
	to := cmp.Or(r.user, rootAccount) + "@" + r.host
	if r.port == "" || r.port == "22" {
		return "ssh " + to
	}
	return "ssh -p " + r.port + " " + to
}

// Asks ssh where an operator's alias points, without connecting.
func (r remote) resolve(ctx context.Context) remote {
	//nolint:gosec // argv, not a shell, and -- ends the options
	out, err := exec.CommandContext(ctx, "ssh", append(r.portArgs(), "-G", "--", r.host)...).Output()
	if err != nil {
		return r
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(line), " "); k {
		case "hostname":
			r.host = v
		case "port":
			r.port = v
		}
	}
	return r
}

func (r remote) portArgs() []string {
	if r.port == "" {
		return nil
	}
	return []string{"-p", r.port}
}

// trust sets how this run checks the host: only the pinned key, or the
// operator's own known_hosts for a new target and with accept, as plain ssh does.
func (r remote) trust(target *state.Target, accept bool) (remote, error) {
	dir, err := os.MkdirTemp("", "nk-sync-")
	if err != nil {
		return r, err
	}
	r.dir = dir
	knownHosts := filepath.Join(dir, "known_hosts")
	switch {
	case target.ID == "" || target.HostPublicKey == "" || accept:
	default:
		if r.opts, err = ssh.PinnedHostOptions(target, knownHosts); err != nil {
			_ = os.RemoveAll(dir)
			return r, err
		}
		r.pinned = true
	}
	return r, nil
}

// Ends the shared connection, or it would outlive nk for ControlPersist.
func (r remote) close(ctx context.Context) {
	if r.dir == "" {
		return
	}
	if runtime.GOOS != "windows" {
		exitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		//nolint:gosec // argv, not a shell, and -- ends the options
		_ = exec.CommandContext(exitCtx, "ssh", "-o", r.controlPath(), "-O", "exit", "--", r.host).Run()
	}
	_ = os.RemoveAll(r.dir)
}

// One socket per run, a master from another run checked its host differently.
func (r remote) controlPath() string {
	return `ControlPath="` + filepath.Join(r.dir, "cm") + `"`
}

func (r remote) run(ctx context.Context, command, stdin string) (string, error) {
	args := append(r.portArgs(), "-l", cmp.Or(r.user, rootAccount))
	if r.user != "" {
		// Never with a prompt, the script comes in on stdin.
		command = "sudo -n " + command
	}
	// Whatever the operator's config says, root on a server being set up gets no agent and no forwards.
	args = append(args, "-T", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no")
	args = append(args, r.opts...)
	if runtime.GOOS != "windows" && r.dir != "" {
		// Share one connection, so a password or key prompt comes only once.
		args = append(args, "-o", "ControlMaster=auto", "-o", r.controlPath(), "-o", "ControlPersist=30s")
	}
	// -- keeps a host that starts with - from being read as a flag.
	args = append(args, "--", r.host, command)

	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stderr = plainWriter{os.Stderr}
	var out strings.Builder
	cmd.Stdout = &out
	err := cmd.Run()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok && ee.ExitCode() == 255 {
		if r.pinned {
			return out.String(), fmt.Errorf("%w, check that this works: %s. "+
				"If ssh refused the host key because the server was reinstalled, run again with --accept-host-key",
				errNoConnection, r)
		}
		return out.String(), fmt.Errorf("%w, check that this works: %s", errNoConnection, r)
	}
	return out.String(), err
}

func (p plainWriter) Write(b []byte) (int, error) {
	if _, err := io.WriteString(p.w, ui.Plain(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}
