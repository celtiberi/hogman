package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/celtiberi/hogman/core/registrar/internal/registrar"
)

const usage = `registrar: members, invites, devices and names for one Hogman network

  serve                                  run the server
  health                                 check mesh socket and home TLS readiness
  derp-map                               print the embedded mesh DERP map as JSON
  gate-cert [health]                     maintain (or check) the host front-door wildcard certificate

  member add <handle> [--role owner|admin|member]
  member list
  member suspend <handle> [reason...]    cut off all their devices; reversible
  member resume <handle>
  member kick <handle> [reason...]       end the membership, delete devices, and retire names
  member role <handle> <role>

  invite create [--role member|admin] [--ttl 168h] [--note text]
  invite list
  invite revoke <id>

  device key <handle> personal|server [--ttl 168h] [--replace-open]
                                         one-time key to join a device (personal: a member's
                                         first device only; there is no account recovery)
  device keys [--json]                   list open (unused, unrevoked, unexpired) device keys
  device cancel <id>                     revoke an open, unused device key
  device list
  device rm <id>

  name list
  name claim <handle> <name> <device-id> [--note text]
  name release <name>

  audit [count]
  sync [--accept-drift]                  reconcile with headscale now (--accept-drift interactively
                                         overrides a tripped mass-retirement circuit breaker)
`

func cliBad(f string, a ...any) error {
	return &registrar.Error{Kind: registrar.KindInvalid, Msg: fmt.Sprintf(f, a...)}
}

var boolFlags = map[string]bool{
	"replace-open": true,
	"json":         true,
	"accept-drift": true,
}

var valueFlags = map[string]bool{
	"role": true,
	"ttl":  true,
	"note": true,
}

// splitFlags pulls known "--name value", "--name=value", and boolean flags out
// of args, wherever they appear. Unknown "--..." flags and value flags missing
// their value fail closed with a usage error.
func splitFlags(args []string) (pos []string, flags map[string]string, err error) {
	flags = map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			raw := strings.TrimPrefix(arg, "--")
			name, val, hasEq := strings.Cut(raw, "=")
			switch {
			case boolFlags[name]:
				if hasEq {
					flags[name] = val
				} else {
					flags[name] = "true"
				}
			case valueFlags[name]:
				if hasEq {
					flags[name] = val
				} else if i+1 < len(args) {
					flags[name] = args[i+1]
					i++
				} else {
					return nil, nil, cliBad("flag --%s requires a value", name)
				}
			default:
				return nil, nil, cliBad("unknown flag --%s", name)
			}
			continue
		}
		pos = append(pos, arg)
	}
	return pos, flags, nil
}

func need(pos []string, n int, use string) error {
	if len(pos) < n {
		return cliBad("usage: registrar %s", use)
	}
	return nil
}

func checkExactArgs(pos []string, n int, use string) error {
	if len(pos) < n {
		return cliBad("usage: registrar %s", use)
	}
	if len(pos) > n {
		return cliBad("unexpected argument %q (usage: registrar %s)", pos[n], use)
	}
	return nil
}

func checkAllowedFlags(flags map[string]string, allowed ...string) error {
	if len(flags) == 0 {
		return nil
	}
	ok := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		ok[k] = true
	}
	keys := make([]string, 0, len(flags))
	for k := range flags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !ok[k] {
			return cliBad("unknown flag --%s", k)
		}
	}
	return nil
}

func parseBoolFlag(flags map[string]string, name string) (bool, error) {
	v, ok := flags[name]
	if !ok {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, cliBad("--%s: %v", name, err)
	}
	return b, nil
}

func table(rows [][]string) {
	tableTo(os.Stdout, rows)
}

func ts(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04") }

func parsePositiveID(raw, kind string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, cliBad("invalid %s id %q", kind, raw)
	}
	return id, nil
}

// isReadOnlyCLI reports whether args names a strictly read-only CLI command
// that can open the SQLite ledger via store.OpenReadOnly without taking a write
// lock or running migrations.
func isReadOnlyCLI(args []string) bool {
	pos, _, err := splitFlags(args)
	if err != nil || len(pos) < 1 {
		return false
	}
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
	}
	switch pos[0] {
	case "member", "invite", "name":
		return sub == "list"
	case "device":
		return sub == "list" || sub == "keys"
	case "audit":
		return true
	default:
		return false
	}
}

func cli(ctx context.Context, s *registrar.Service, args []string) error {
	a := registrar.Actor{CLI: true}
	pos, flags, err := splitFlags(args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return cliBad("missing command")
	}
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
	}
	rest := []string{}
	if len(pos) > 2 {
		rest = pos[2:]
	}

	var handled bool
	switch pos[0] {
	case "member":
		handled, err = cliMember(ctx, s, a, sub, rest, flags)
	case "invite":
		handled, err = cliInvite(s, a, sub, rest, flags)
	case "device":
		handled, err = cliDevice(ctx, s, a, sub, rest, flags)
	case "name":
		handled, err = cliName(s, a, sub, rest, flags)
	case "audit":
		return cliAudit(s, sub, rest, flags)
	case "sync":
		return cliSync(ctx, s, sub, rest, flags)
	}
	if handled {
		return err
	}
	fmt.Print(usage)
	return cliBad("unknown command %q", strings.TrimSpace(pos[0]+" "+sub))
}

func cliMember(ctx context.Context, s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "add":
		if err := checkExactArgs(rest, 1, "member add <handle> [--role owner|admin|member]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "role"); err != nil {
			return true, err
		}
		role := flags["role"]
		if role == "" {
			role = "member"
		}
		m, err := s.AddMember(ctx, a, rest[0], role)
		if err != nil {
			return true, err
		}
		fmt.Printf("added %s (%s)\n", m.Handle, m.Role)
	case "list":
		if err := checkExactArgs(rest, 0, "member list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ms, err := s.ListMembers()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ms)+1)
		rows = append(rows, []string{"ID", "HANDLE", "ROLE", "STATUS", "INVITED BY", "JOINED"})
		byID := make(map[int64]string, len(ms))
		for _, m := range ms {
			byID[m.ID] = m.Handle
		}
		for _, m := range ms {
			inv := "-"
			if m.InvitedBy != nil {
				inv = byID[*m.InvitedBy]
			}
			rows = append(rows, []string{strconv.FormatInt(m.ID, 10), m.Handle, m.Role, m.Status, inv, ts(m.CreatedAt)})
		}
		table(rows)
	case "suspend":
		if err := need(rest, 1, "member suspend <handle> [reason...]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Suspend(ctx, a, rest[0], strings.Join(rest[1:], " ")); err != nil {
			return true, err
		}
		fmt.Printf("suspended %s\n", rest[0])
	case "resume":
		if err := checkExactArgs(rest, 1, "member resume <handle>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Resume(ctx, a, rest[0]); err != nil {
			return true, err
		}
		fmt.Printf("resumed %s\n", rest[0])
	case "kick":
		if err := need(rest, 1, "member kick <handle> [reason...]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		rep, err := s.Kick(ctx, a, rest[0], strings.Join(rest[1:], " "))
		if err != nil {
			return true, err
		}
		fmt.Printf("removed %s: %d devices deleted, %d keys and %d invites revoked, %d names retired\n",
			rest[0], rep.Devices, rep.Keys, rep.Invites, rep.NamesRetired)
	case "role":
		if err := checkExactArgs(rest, 2, "member role <handle> <role>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.SetRole(ctx, a, rest[0], rest[1]); err != nil {
			return true, err
		}
		fmt.Printf("%s is now %s\n", rest[0], rest[1])
	default:
		return false, nil
	}
	return true, nil
}

func cliInvite(s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "create":
		if err := checkExactArgs(rest, 0, "invite create [--role member|admin] [--ttl 168h] [--note text]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "role", "ttl", "note"); err != nil {
			return true, err
		}
		var ttl time.Duration
		if v := flags["ttl"]; v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return true, cliBad("--ttl: %v", err)
			}
			ttl = d
		}
		inv, err := s.MintInvite(a, flags["role"], flags["note"], ttl)
		if err != nil {
			return true, err
		}
		fmt.Printf("invite %d (%s), expires %s\n", inv.ID, inv.Role, ts(inv.ExpiresAt))
		fmt.Printf("code:  %s\n", inv.Code)
		fmt.Printf("token: %s\n", inv.Token)
		fmt.Printf("link:  %s\n", inv.URL)
	case "list":
		if err := checkExactArgs(rest, 0, "invite list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		invs, err := s.ListInvites(nil)
		if err != nil {
			return true, err
		}
		names, err := handles(s)
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(invs)+1)
		rows = append(rows, []string{"ID", "ROLE", "STATE", "MINTED BY", "REDEEMED BY", "EXPIRES", "NOTE"})
		for _, i := range invs {
			rows = append(rows, []string{strconv.FormatInt(i.ID, 10), i.Role, i.State(),
				nameOr(names, i.MintedBy, "owner@cli"), nameOr(names, i.RedeemedBy, "-"), ts(i.ExpiresAt), i.Note})
		}
		table(rows)
	case "revoke":
		if err := checkExactArgs(rest, 1, "invite revoke <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "invite")
		if err != nil {
			return true, err
		}
		if err := s.RevokeInvite(a, id); err != nil {
			return true, err
		}
		fmt.Printf("revoked invite %d\n", id)
	default:
		return false, nil
	}
	return true, nil
}

func cliDevice(ctx context.Context, s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "key":
		if err := checkExactArgs(rest, 2, "device key <handle> personal|server [--ttl 168h] [--replace-open]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "ttl", "replace-open"); err != nil {
			return true, err
		}
		var opts registrar.DeviceKeyOptions
		if v, ok := flags["ttl"]; ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				return true, cliBad("--ttl: %v", err)
			}
			if d <= 0 {
				return true, cliBad("--ttl must be positive")
			}
			opts.TTL = d
		}
		replaceOpen, err := parseBoolFlag(flags, "replace-open")
		if err != nil {
			return true, err
		}
		opts.ReplaceOpen = replaceOpen
		rec, err := s.IssueDeviceCodeRecord(ctx, a, rest[0], rest[1], opts)
		if err != nil {
			return true, err
		}
		fmt.Printf("id:    %d\n", rec.ID)
		fmt.Printf("code:  %s\n", rec.Code)
		fmt.Printf("link:  %s\n", rec.JoinLink)
		fmt.Printf("valid until %s, single use\n", ts(rec.ExpiresAt))
	case "keys":
		if err := checkExactArgs(rest, 0, "device keys [--json]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "json"); err != nil {
			return true, err
		}
		asJSON, err := parseBoolFlag(flags, "json")
		if err != nil {
			return true, err
		}
		keys, err := s.ListAdminOpenDeviceKeys(a)
		if err != nil {
			return true, err
		}
		if asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(keys); err != nil {
				return true, err
			}
			return true, nil
		}
		rows := make([][]string, 0, len(keys)+1)
		rows = append(rows, []string{"ID", "MEMBER", "KIND", "CREATED", "EXPIRES"})
		for _, k := range keys {
			rows = append(rows, []string{strconv.FormatInt(k.ID, 10), k.Member, k.Kind, ts(k.CreatedAt), ts(k.ExpiresAt)})
		}
		table(rows)
	case "cancel":
		if err := checkExactArgs(rest, 1, "device cancel <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "device key")
		if err != nil {
			return true, err
		}
		if err := s.CancelDeviceKey(ctx, a, id); err != nil {
			return true, err
		}
		fmt.Printf("cancelled device key %d\n", id)
	case "list":
		if err := checkExactArgs(rest, 0, "device list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ds, err := s.ListLiveDevices()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ds)+1)
		rows = append(rows, []string{"ID", "MEMBER", "KIND", "NAME", "IPV4", "JOINED"})
		for _, d := range ds {
			rows = append(rows, []string{strconv.FormatInt(d.ID, 10), d.Member, d.Kind, d.Name, d.IPv4, ts(d.CreatedAt)})
		}
		table(rows)
	case "rm":
		if err := checkExactArgs(rest, 1, "device rm <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "device")
		if err != nil {
			return true, err
		}
		if err := s.RemoveDevice(ctx, a, id); err != nil {
			return true, err
		}
		fmt.Printf("removed device %d\n", id)
	default:
		return false, nil
	}
	return true, nil
}

func cliName(s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "list":
		if err := checkExactArgs(rest, 0, "name list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ns, err := s.ListNames()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ns)+1)
		rows = append(rows, []string{"NAME", "MEMBER", "POINTS AT", "STATE", "NOTE"})
		for _, n := range ns {
			state, at := "active", n.IPv4
			if n.RetiredAt != nil {
				state = "retired"
			}
			if at == "" {
				at = "-"
			}
			rows = append(rows, []string{n.Name + "." + s.Zone(), n.Member, at, state, n.Note})
		}
		table(rows)
	case "claim":
		if err := checkExactArgs(rest, 3, "name claim <handle> <name> <device-id> [--note text]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "note"); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[2], "device")
		if err != nil {
			return true, err
		}
		var note *string
		if v, ok := flags["note"]; ok {
			note = &v
		}
		fqdn, err := s.Claim(a, rest[0], rest[1], id, note)
		if err != nil {
			return true, err
		}
		fmt.Printf("%s -> device %d\n", fqdn, id)
	case "release":
		if err := checkExactArgs(rest, 1, "name release <name>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Release(a, rest[0]); err != nil {
			return true, err
		}
		fmt.Printf("released %s\n", rest[0])
	default:
		return false, nil
	}
	return true, nil
}

func cliAudit(s *registrar.Service, sub string, rest []string, flags map[string]string) error {
	if err := checkAllowedFlags(flags); err != nil {
		return err
	}
	if err := checkExactArgs(rest, 0, "audit [count]"); err != nil {
		return err
	}
	n := 50
	if sub != "" {
		var err error
		n, err = strconv.Atoi(sub)
		if err != nil || n <= 0 {
			return cliBad("invalid audit count %q", sub)
		}
	}
	entries, err := s.ListAuditLog(n)
	if err != nil {
		return err
	}
	rows := make([][]string, 0, len(entries)+1)
	rows = append(rows, []string{"WHEN", "ACTOR", "ACTION", "TARGET", "DETAIL"})
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		rows = append(rows, []string{ts(e.At), e.Actor, e.Action, e.Target, e.Detail})
	}
	table(rows)
	return nil
}

func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func sanitizeCLICell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func tableTo(w io.Writer, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		clean := make([]string, len(r))
		for i, cell := range r {
			clean[i] = sanitizeCLICell(cell)
		}
		fmt.Fprintln(tw, strings.Join(clean, "\t"))
	}
	tw.Flush()
}

func cliSync(ctx context.Context, s *registrar.Service, sub string, rest []string, flags map[string]string) error {
	return cliSyncWithIO(ctx, s, sub, rest, flags, os.Stdin, os.Stdout, os.Stderr, stdinIsTerminal)
}

func cliSyncWithIO(
	ctx context.Context,
	s *registrar.Service,
	sub string,
	rest []string,
	flags map[string]string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	isTTY func() bool,
) error {
	if err := checkAllowedFlags(flags, "accept-drift"); err != nil {
		return err
	}
	if sub != "" {
		return cliBad("unexpected argument %q (usage: registrar sync [--accept-drift])", sub)
	}
	if err := checkExactArgs(rest, 0, "sync [--accept-drift]"); err != nil {
		return err
	}
	acceptDrift, err := parseBoolFlag(flags, "accept-drift")
	if err != nil {
		return err
	}
	if !acceptDrift {
		if err := s.Sync(ctx); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "in sync")
		return nil
	}

	plan, err := s.PlanSyncRetirements(ctx)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		if err := s.Sync(ctx); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "in sync (no devices retired)")
		return nil
	}

	pen := s.PenName()
	if pen == "" {
		return cliBad("cannot determine pen name for confirmation")
	}
	fmt.Fprintf(stderr, "WARNING: The following %d live device(s) in pen %s will be retired:\n", len(plan), pen)
	rows := make([][]string, 0, len(plan)+1)
	rows = append(rows, []string{"ID", "MEMBER", "NAME", "KIND", "HS_NODE", "IPV4", "REASON"})
	for _, r := range plan {
		ip := r.IPv4
		if ip == "" {
			ip = "-"
		}
		rows = append(rows, []string{
			strconv.FormatInt(r.DeviceID, 10),
			sanitizeCLICell(r.Member),
			sanitizeCLICell(r.Name),
			sanitizeCLICell(r.Kind),
			sanitizeCLICell(r.HSNodeID),
			sanitizeCLICell(ip),
			sanitizeCLICell(r.Reason),
		})
	}
	tableTo(stderr, rows)

	if isTTY == nil || !isTTY() {
		return cliBad("sync --accept-drift requires an interactive terminal to confirm retiring %d device(s)", len(plan))
	}
	fmt.Fprintf(stderr, "Type the pen name (%s) to confirm: ", pen)
	line, readErr := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("read confirmation: %w", readErr)
	}
	confirm := strings.TrimRight(line, "\r\n")
	if confirm != pen {
		return cliBad("confirmation did not match %q; aborted", pen)
	}
	retired, err := s.SyncAcceptDrift(ctx, registrar.Actor{CLI: true}, plan)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "in sync (retired %d device(s))\n", retired)
	return nil
}

func handles(s *registrar.Service) (map[int64]string, error) {
	ms, err := s.ListMembers()
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(ms))
	for _, m := range ms {
		out[m.ID] = m.Handle
	}
	return out, nil
}

func nameOr(names map[int64]string, id *int64, def string) string {
	if id == nil {
		return def
	}
	return names[*id]
}
