package main

import (
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// CapsConfig holds certificate-name and EAB rate-limit caps across plans and
// the global fleet, plus the 7-day Let's Encrypt allowance used for alerting
// and Free-tier budget protection (D-59).
type CapsConfig struct {
	FreeHourlyCap          int // distinct new names per free pen per rolling hour
	FreeWeeklyCap          int // distinct new names per free pen per rolling 7 days
	FreeFQDNWeeklyCap      int // max issuance bursts per exact FQDN per rolling 7 days on free
	FreeRenewalHourlyCap   int // looser per-pen hourly cap on renewal-classified writes for free pens
	HourlyCap              int // distinct new names per personal pen per rolling hour
	WeeklyCap              int // distinct new names per personal pen per rolling 7 days
	RenewalHourlyCap       int // looser per-pen hourly cap on renewal-classified writes for personal pens
	WorkHourlyCap          int // distinct new names per work pen per rolling hour
	WorkWeeklyCap          int // distinct new names per work pen per rolling 7 days
	WorkRenewalHourlyCap   int // looser per-pen hourly cap on renewal-classified writes for work pens
	GlobalHourlyCap        int // soft global hourly cap across all pens
	GlobalHardHourlyCap    int // hard global hourly ceiling (headroom above soft is reserved for quiet pens)
	LEWeeklyAllowance      int // Let's Encrypt 7-day registered-domain allowance for 80% alerting & D-59
	PaidWeeklyReserveFloor int // minimum weekly new-cert headroom strictly reserved for paid pens
}

// DefaultCapsConfig returns the production default certificate caps.
func DefaultCapsConfig() CapsConfig {
	return CapsConfig{
		FreeHourlyCap:          defaultFreeHourlyCap,
		FreeWeeklyCap:          defaultFreeWeeklyCap,
		FreeFQDNWeeklyCap:      defaultFreeFQDNWeeklyCap,
		FreeRenewalHourlyCap:   defaultFreeRenewalHourlyCap,
		HourlyCap:              defaultHourlyCap,
		WeeklyCap:              defaultCapNames,
		RenewalHourlyCap:       defaultRenewalHourlyCap,
		WorkHourlyCap:          defaultWorkHourlyCap,
		WorkWeeklyCap:          defaultWorkWeeklyCap,
		WorkRenewalHourlyCap:   defaultWorkRenewalHourlyCap,
		GlobalHourlyCap:        defaultGlobalHourlyCap,
		GlobalHardHourlyCap:    defaultGlobalHardHourlyCap,
		LEWeeklyAllowance:      defaultLEWeeklyAllowance,
		PaidWeeklyReserveFloor: defaultPaidWeeklyReserveFloor,
	}
}

func defaultPositive[T ~int | ~int64](v *T, def T) {
	if *v <= 0 {
		*v = def
	}
}

// resolved fills zero fields with defaults and applies consistent ordering
// clamps so partial struct literals in tests behave predictably.
func (c CapsConfig) resolved() CapsConfig {
	out := c
	defaultPositive(&out.FreeWeeklyCap, defaultFreeWeeklyCap)
	defaultPositive(&out.FreeHourlyCap, defaultFreeHourlyCap)
	out.FreeHourlyCap = min(out.FreeHourlyCap, out.FreeWeeklyCap)
	defaultPositive(&out.FreeFQDNWeeklyCap, defaultFreeFQDNWeeklyCap)
	defaultPositive(&out.FreeRenewalHourlyCap, defaultFreeRenewalHourlyCap)
	defaultPositive(&out.WeeklyCap, defaultCapNames)
	defaultPositive(&out.HourlyCap, defaultHourlyCap)
	out.HourlyCap = min(out.HourlyCap, out.WeeklyCap)
	defaultPositive(&out.RenewalHourlyCap, defaultRenewalHourlyCap)
	defaultPositive(&out.WorkWeeklyCap, defaultWorkWeeklyCap)
	defaultPositive(&out.WorkHourlyCap, defaultWorkHourlyCap)
	out.WorkHourlyCap = min(out.WorkHourlyCap, out.WorkWeeklyCap)
	defaultPositive(&out.WorkRenewalHourlyCap, defaultWorkRenewalHourlyCap)
	softWasSet := out.GlobalHourlyCap > 0
	defaultPositive(&out.GlobalHourlyCap, defaultGlobalHourlyCap)
	if out.GlobalHardHourlyCap <= 0 {
		if softWasSet {
			out.GlobalHardHourlyCap = out.GlobalHourlyCap
		} else {
			out.GlobalHardHourlyCap = defaultGlobalHardHourlyCap
		}
	}
	out.GlobalHardHourlyCap = max(out.GlobalHardHourlyCap, out.GlobalHourlyCap)
	defaultPositive(&out.LEWeeklyAllowance, defaultLEWeeklyAllowance)
	defaultPositive(&out.PaidWeeklyReserveFloor, defaultPaidWeeklyReserveFloor)
	return out
}

// Validate checks bounds and cross-field ordering invariants on a fully
// populated CapsConfig.
func (c CapsConfig) Validate() error {
	checkRange := func(name string, v, maxVal int) error {
		if v < 1 || v > maxVal {
			return fmt.Errorf("%s must be an integer between 1 and %d (got %d)", name, maxVal, v)
		}
		return nil
	}
	if err := checkRange("CDNS_FREE_WEEKLY_CAP", c.FreeWeeklyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_FREE_HOURLY_CAP", c.FreeHourlyCap, 1000); err != nil {
		return err
	}
	if c.FreeHourlyCap > c.FreeWeeklyCap {
		return fmt.Errorf("CDNS_FREE_HOURLY_CAP (%d) must not exceed CDNS_FREE_WEEKLY_CAP (%d)", c.FreeHourlyCap, c.FreeWeeklyCap)
	}
	if err := checkRange("CDNS_FREE_FQDN_WEEKLY_CAP", c.FreeFQDNWeeklyCap, 20); err != nil {
		return err
	}
	if err := checkRange("CDNS_FREE_RENEWAL_HOURLY_CAP", c.FreeRenewalHourlyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_WEEKLY_CAP", c.WeeklyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_HOURLY_CAP", c.HourlyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_RENEWAL_HOURLY_CAP", c.RenewalHourlyCap, 1000); err != nil {
		return err
	}
	if c.HourlyCap > c.WeeklyCap {
		return fmt.Errorf("CDNS_HOURLY_CAP (%d) must not exceed CDNS_WEEKLY_CAP (%d)", c.HourlyCap, c.WeeklyCap)
	}
	if err := checkRange("CDNS_GLOBAL_HOURLY_CAP", c.GlobalHourlyCap, 10000); err != nil {
		return err
	}
	if c.GlobalHourlyCap < c.HourlyCap {
		return fmt.Errorf("CDNS_GLOBAL_HOURLY_CAP (%d) must be at least CDNS_HOURLY_CAP (%d)", c.GlobalHourlyCap, c.HourlyCap)
	}
	if err := checkRange("CDNS_GLOBAL_HARD_HOURLY_CAP", c.GlobalHardHourlyCap, 10000); err != nil {
		return err
	}
	if c.GlobalHardHourlyCap < c.GlobalHourlyCap {
		return fmt.Errorf("CDNS_GLOBAL_HARD_HOURLY_CAP (%d) must be at least CDNS_GLOBAL_HOURLY_CAP (%d)", c.GlobalHardHourlyCap, c.GlobalHourlyCap)
	}
	if err := checkRange("CDNS_WORK_WEEKLY_CAP", c.WorkWeeklyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_WORK_HOURLY_CAP", c.WorkHourlyCap, 1000); err != nil {
		return err
	}
	if err := checkRange("CDNS_WORK_RENEWAL_HOURLY_CAP", c.WorkRenewalHourlyCap, 1000); err != nil {
		return err
	}
	if c.WorkHourlyCap > c.WorkWeeklyCap {
		return fmt.Errorf("CDNS_WORK_HOURLY_CAP (%d) must not exceed CDNS_WORK_WEEKLY_CAP (%d)", c.WorkHourlyCap, c.WorkWeeklyCap)
	}
	if c.WorkHourlyCap > c.GlobalHourlyCap {
		return fmt.Errorf("CDNS_WORK_HOURLY_CAP (%d) must not exceed CDNS_GLOBAL_HOURLY_CAP (%d)", c.WorkHourlyCap, c.GlobalHourlyCap)
	}
	if err := checkRange("CDNS_LE_WEEKLY_ALLOWANCE", c.LEWeeklyAllowance, 100000); err != nil {
		return err
	}
	if err := checkRange("CDNS_PAID_WEEKLY_RESERVE_FLOOR", c.PaidWeeklyReserveFloor, 100000); err != nil {
		return err
	}
	if c.PaidWeeklyReserveFloor > c.LEWeeklyAllowance {
		return fmt.Errorf("CDNS_PAID_WEEKLY_RESERVE_FLOOR (%d) must not exceed CDNS_LE_WEEKLY_ALLOWANCE (%d)", c.PaidWeeklyReserveFloor, c.LEWeeklyAllowance)
	}
	return nil
}

func (c CapsConfig) FreeHourly() int                { return c.resolved().FreeHourlyCap }
func (c CapsConfig) FreeWeekly() int                { return c.resolved().FreeWeeklyCap }
func (c CapsConfig) FreeFQDNWeekly() int            { return c.resolved().FreeFQDNWeeklyCap }
func (c CapsConfig) FreeRenewalHourly() int         { return c.resolved().FreeRenewalHourlyCap }
func (c CapsConfig) Hourly() int                    { return c.resolved().HourlyCap }
func (c CapsConfig) Weekly() int                    { return c.resolved().WeeklyCap }
func (c CapsConfig) RenewalHourly() int             { return c.resolved().RenewalHourlyCap }
func (c CapsConfig) WorkHourly() int                { return c.resolved().WorkHourlyCap }
func (c CapsConfig) WorkWeekly() int                { return c.resolved().WorkWeeklyCap }
func (c CapsConfig) WorkRenewalHourly() int         { return c.resolved().WorkRenewalHourlyCap }
func (c CapsConfig) GlobalHourly() int              { return c.resolved().GlobalHourlyCap }
func (c CapsConfig) GlobalHardHourly() int          { return c.resolved().GlobalHardHourlyCap }
func (c CapsConfig) LEWeekly() int                  { return c.resolved().LEWeeklyAllowance }
func (c CapsConfig) PaidWeeklyReserveFloorVal() int { return c.resolved().PaidWeeklyReserveFloor }

func (c CapsConfig) UsableWeeklyBudget() int {
	return (c.LEWeekly() * weeklyAlertPct) / 100
}

// EffectivePaidReserve returns max(PaidWeeklyReserveFloor, ceil(1.5 * paidNew7d)).
func (c CapsConfig) EffectivePaidReserve(paidNew7d int) int {
	r := c.PaidWeeklyReserveFloorVal()
	if scaled := (paidNew7d*3 + 1) / 2; scaled > r {
		r = scaled
	}
	return r
}

// FreeGlobalWeeklyCap returns F_cap = max(0, B_usable - R_paid), guaranteeing
// Free pens can never consume headroom reserved for Paying pens.
func (c CapsConfig) FreeGlobalWeeklyCap(paidNew7d int) int {
	usable := c.UsableWeeklyBudget()
	reserve := c.EffectivePaidReserve(paidNew7d)
	if usable <= reserve {
		return 0
	}
	return usable - reserve
}

func (c CapsConfig) WeeklyFor(cred Cred) int {
	switch cred.Plan {
	case planFree:
		return c.FreeWeekly()
	case planWork:
		return c.WorkWeekly()
	default:
		return c.Weekly()
	}
}

func (c CapsConfig) HourlyFor(cred Cred) int {
	switch cred.Plan {
	case planFree:
		return c.FreeHourly()
	case planWork:
		return c.WorkHourly()
	default:
		return c.Hourly()
	}
}

func (c CapsConfig) RenewalHourlyFor(cred Cred) int {
	switch cred.Plan {
	case planFree:
		return c.FreeRenewalHourly()
	case planWork:
		return c.WorkRenewalHourly()
	default:
		return c.RenewalHourly()
	}
}

func (c CapsConfig) WeeklyAlertThreshold() int {
	allowance := c.LEWeekly()
	t := (allowance*weeklyAlertPct + 99) / 100
	if t < 1 {
		return 1
	}
	return t
}

func parseCap(envName, raw string, def, max int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > max {
		return 0, fmt.Errorf("%s must be an integer between 1 and %d (got %q)", envName, max, raw)
	}
	return n, nil
}

// CapsConfigFromEnv parses and validates all CDNS_* cap settings using lookup
// (typically os.Getenv). Unset dependent caps automatically clamp to stay
// valid against explicitly lowered/raised sibling settings.
func CapsConfigFromEnv(lookup func(string) string) (CapsConfig, error) {
	if lookup == nil {
		lookup = os.Getenv
	}
	freeWeekly, err := parseCap("CDNS_FREE_WEEKLY_CAP", lookup("CDNS_FREE_WEEKLY_CAP"), defaultFreeWeeklyCap, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	freeHourlyRaw := lookup("CDNS_FREE_HOURLY_CAP")
	freeHourlyDef := defaultFreeHourlyCap
	if freeHourlyRaw == "" && freeWeekly < freeHourlyDef {
		freeHourlyDef = freeWeekly
	}
	freeHourly, err := parseCap("CDNS_FREE_HOURLY_CAP", freeHourlyRaw, freeHourlyDef, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	freeFQDNWeekly, err := parseCap("CDNS_FREE_FQDN_WEEKLY_CAP", lookup("CDNS_FREE_FQDN_WEEKLY_CAP"), defaultFreeFQDNWeeklyCap, 20)
	if err != nil {
		return CapsConfig{}, err
	}
	freeRenewalHourly, err := parseCap("CDNS_FREE_RENEWAL_HOURLY_CAP", lookup("CDNS_FREE_RENEWAL_HOURLY_CAP"), defaultFreeRenewalHourlyCap, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	weekly, err := parseCap("CDNS_WEEKLY_CAP", lookup("CDNS_WEEKLY_CAP"), defaultCapNames, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	hourlyRaw := lookup("CDNS_HOURLY_CAP")
	hourlyDef := defaultHourlyCap
	if hourlyRaw == "" && weekly < hourlyDef {
		hourlyDef = weekly
	}
	hourly, err := parseCap("CDNS_HOURLY_CAP", hourlyRaw, hourlyDef, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	renewalHourly, err := parseCap("CDNS_RENEWAL_HOURLY_CAP", lookup("CDNS_RENEWAL_HOURLY_CAP"), defaultRenewalHourlyCap, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	globalHourly, err := parseCap("CDNS_GLOBAL_HOURLY_CAP", lookup("CDNS_GLOBAL_HOURLY_CAP"), defaultGlobalHourlyCap, 10000)
	if err != nil {
		return CapsConfig{}, err
	}
	globalHardRaw := lookup("CDNS_GLOBAL_HARD_HOURLY_CAP")
	globalHardDef := defaultGlobalHardHourlyCap
	if globalHardRaw == "" && globalHourly > globalHardDef {
		globalHardDef = globalHourly
	}
	globalHardHourly, err := parseCap("CDNS_GLOBAL_HARD_HOURLY_CAP", globalHardRaw, globalHardDef, 10000)
	if err != nil {
		return CapsConfig{}, err
	}
	workWeekly, err := parseCap("CDNS_WORK_WEEKLY_CAP", lookup("CDNS_WORK_WEEKLY_CAP"), defaultWorkWeeklyCap, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	workHourlyRaw := lookup("CDNS_WORK_HOURLY_CAP")
	workHourlyDef := defaultWorkHourlyCap
	if workHourlyRaw == "" {
		if workWeekly < workHourlyDef {
			workHourlyDef = workWeekly
		}
		if globalHourly < workHourlyDef {
			workHourlyDef = globalHourly
		}
	}
	workHourly, err := parseCap("CDNS_WORK_HOURLY_CAP", workHourlyRaw, workHourlyDef, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	workRenewalHourly, err := parseCap("CDNS_WORK_RENEWAL_HOURLY_CAP", lookup("CDNS_WORK_RENEWAL_HOURLY_CAP"), defaultWorkRenewalHourlyCap, 1000)
	if err != nil {
		return CapsConfig{}, err
	}
	leWeekly, err := parseCap("CDNS_LE_WEEKLY_ALLOWANCE", lookup("CDNS_LE_WEEKLY_ALLOWANCE"), defaultLEWeeklyAllowance, 100000)
	if err != nil {
		return CapsConfig{}, err
	}
	paidReserveRaw := lookup("CDNS_PAID_WEEKLY_RESERVE_FLOOR")
	paidReserveDef := defaultPaidWeeklyReserveFloor
	if paidReserveRaw == "" && leWeekly < paidReserveDef {
		paidReserveDef = leWeekly
	}
	paidReserve, err := parseCap("CDNS_PAID_WEEKLY_RESERVE_FLOOR", paidReserveRaw, paidReserveDef, 100000)
	if err != nil {
		return CapsConfig{}, err
	}
	cfg := CapsConfig{
		FreeHourlyCap:          freeHourly,
		FreeWeeklyCap:          freeWeekly,
		FreeFQDNWeeklyCap:      freeFQDNWeekly,
		FreeRenewalHourlyCap:   freeRenewalHourly,
		HourlyCap:              hourly,
		WeeklyCap:              weekly,
		RenewalHourlyCap:       renewalHourly,
		WorkHourlyCap:          workHourly,
		WorkWeeklyCap:          workWeekly,
		WorkRenewalHourlyCap:   workRenewalHourly,
		GlobalHourlyCap:        globalHourly,
		GlobalHardHourlyCap:    globalHardHourly,
		LEWeeklyAllowance:      leWeekly,
		PaidWeeklyReserveFloor: paidReserve,
	}
	if err := cfg.Validate(); err != nil {
		return CapsConfig{}, err
	}
	return cfg, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func zonesFromEnv() Zones {
	return Zones{
		Pens: normalize(env("CDNS_PENS_ZONE", "pens.hogman.network")),
		Gate: normalize(env("CDNS_GATE_NAME", "_acme-challenge.gate.hogman.network")),
	}
}

// parseContact checks the operator's contact address for fallback CA accounts:
// a bare address (no display name), or empty for none.
func parseContact(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	a, err := mail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw || strings.ContainsAny(raw, " ,;<>") {
		return "", fmt.Errorf("CDNS_GTS_CONTACT must be a plain email address like ops@example.com (got %q)", raw)
	}
	return raw, nil
}

func parseNtfyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path == "" || u.Path == "/" {
		return "", fmt.Errorf("CDNS_NTFY_URL must be an https:// URL with a topic path (got %q)", raw)
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		if u.Scheme != "http" || (host != "127.0.0.1" && host != "::1") {
			return "", fmt.Errorf("CDNS_NTFY_URL must use https:// (got %q)", raw)
		}
	}
	return raw, nil
}

// parsePSLTXT validates an optional RFC 8553 Public Suffix List verification
// TXT value served at _psl.<pens zone> (CDNS_PSL_TXT). Empty disables it.
func parsePSLTXT(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 255 {
		return "", fmt.Errorf("CDNS_PSL_TXT must be at most 255 ASCII bytes (got %d)", len(raw))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return "", fmt.Errorf("CDNS_PSL_TXT must contain only printable ASCII characters")
		}
	}
	return raw, nil
}
