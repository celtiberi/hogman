package main

// The rules, kept apart from DNS and HTTP so they are easy to test:
// credentials and what each may write (scope), the hourly/weekly caps on new
// names, and the challenge records themselves (in memory only).

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	txtTTL                        = 10 * time.Minute // a challenge record lives this long unless refreshed
	maxLivePer                    = 2                // live values per name (ACME may ask for two at once)
	hourlyWindow                  = time.Hour
	capWindow                     = 7 * 24 * time.Hour
	knownRetention                = 100 * 24 * time.Hour // ~90d cert lifetime + 10d slack (pruned + deleted on purge)
	validationRetryWindow         = 10 * time.Minute     // multi-challenge ACME validation retries within one burst
	defaultFreeHourlyCap          = 2                    // distinct new names per free pen per rolling hour (CDNS_FREE_HOURLY_CAP)
	defaultFreeWeeklyCap          = 4                    // distinct new names per free pen per 7 days (CDNS_FREE_WEEKLY_CAP)
	defaultFreeFQDNWeeklyCap      = 2                    // max issuance bursts per exact FQDN per 7 days on free (CDNS_FREE_FQDN_WEEKLY_CAP)
	defaultFreeRenewalHourlyCap   = 6                    // looser per-pen hourly cap on renewal-classified writes for free pens (CDNS_FREE_RENEWAL_HOURLY_CAP)
	defaultHourlyCap              = 5                    // distinct new names per personal pen per rolling hour (CDNS_HOURLY_CAP)
	defaultCapNames               = 20                   // distinct new names per personal pen per 7 days (CDNS_WEEKLY_CAP)
	defaultRenewalHourlyCap       = 15                   // looser per-pen hourly cap on renewal-classified writes for personal pens (CDNS_RENEWAL_HOURLY_CAP)
	defaultWorkHourlyCap          = 40                   // distinct new names per work pen per rolling hour (CDNS_WORK_HOURLY_CAP)
	defaultWorkWeeklyCap          = 120
	defaultWorkRenewalHourlyCap   = 60  // looser per-pen hourly cap on renewal-classified writes for work pens (CDNS_WORK_RENEWAL_HOURLY_CAP)
	defaultGlobalHourlyCap        = 80  // soft global hourly cap across all pens (CDNS_GLOBAL_HOURLY_CAP)
	defaultGlobalHardHourlyCap    = 120 // hard global hourly ceiling with reserved quiet-pen floor (CDNS_GLOBAL_HARD_HOURLY_CAP)
	defaultLEWeeklyAllowance      = 300 // Let's Encrypt 7-day registered-domain allowance (CDNS_LE_WEEKLY_ALLOWANCE)
	defaultPaidWeeklyReserveFloor = 140 // minimum weekly new-cert headroom reserved for paid pens (CDNS_PAID_WEEKLY_RESERVE_FLOOR)
	weeklyAlertPct                = 80  // alert threshold percentage of LE weekly allowance (240 of 300)
	globalBreakerPct              = 75  // D-59 waitlist admission pause threshold (225 of 300)
	freeBreakerPct                = 85  // D-59 free-pool waitlist admission pause threshold (85 of 100)
	weeklyAlertCooldown           = 24 * time.Hour
	quietPenHourlyFloor           = 2 // pens with <2 new names in the last hour may use soft..hard headroom
	planFree                      = "free"
	planPersonal                  = "personal"
	planWork                      = "work"
	acmePrefix                    = "_acme-challenge."
	pslPrefix                     = "_psl."
	maxSiteDepth                  = 4 // labels before the pen name, as site names allow
)

func normalizePlan(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", planPersonal:
		return "", nil
	case planFree:
		return planFree, nil
	case planWork:
		return planWork, nil
	default:
		return "", fmt.Errorf("unknown plan %q (want free, personal, or work): %w", raw, errInvalidInput)
	}
}

var (
	penRE               = regexp.MustCompile(`^[a-z][a-z0-9-]{1,28}[a-z0-9]$`)
	labelRE             = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	valueRE             = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	errScope            = errors.New("not allowed for this credential")
	errCap              = errors.New("this pen's weekly limit on new certificate names is reached")
	errHourlyCap        = errors.New("too many new certificate names for this pen in the last hour")
	errGlobalHourlyCap  = errors.New("the network is busy; too many new certificate names in the last hour")
	errFreeWeeklyCap    = errors.New("the free-tier weekly certificate pool is full; paid capacity is reserved")
	errFQDNRepeatCap    = errors.New("too many certificate re-issuance attempts for this hostname in the last 7 days")
	errRenewalHourlyCap = errors.New("too many certificate renewals for this pen in the last hour")
	errEABHourlyCap     = errors.New("too many fallback account keys for this credential in the last hour")
	errEABWeeklyCap     = errors.New("this credential's weekly allowance of fallback account keys is used")
	errFull             = errors.New("too many live challenge values for this name")
	errValue            = errors.New("challenge value must be 16-128 characters of A-Z a-z 0-9 _ -")
	errRevoked          = errors.New("credential revoked")
	errNotFound         = errors.New("not found")
	errInvalidInput     = errors.New("invalid input")
)

// rateLimitError pairs a rate-limit sentinel with a Retry-After duration.
type rateLimitError struct {
	cause      error
	retryAfter time.Duration
}

func (e *rateLimitError) Error() string { return e.cause.Error() }
func (e *rateLimitError) Unwrap() error { return e.cause }

func retryAfterFromOldest(oldest, now time.Time, window time.Duration) time.Duration {
	if oldest.IsZero() {
		return time.Minute
	}
	rem := oldest.Add(window).Sub(now)
	if rem < time.Second {
		return time.Second
	}
	return ((rem + time.Second - 1) / time.Second) * time.Second
}

// Cred is one API credential. Kind is "pen" (scoped to PenID) or "host"
// (only the front door's wildcard challenge). Only the token's hash is kept.
// Plan is "" (personal) or "work" (higher per-pen certificate caps).
type Cred struct {
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	PenID          string    `json:"pen_id,omitempty"`
	Plan           string    `json:"plan,omitempty"`
	Hash           string    `json:"hash"`
	Created        time.Time `json:"created"`
	EverChallenged bool      `json:"ever_challenged,omitempty"`
}

// state is what survives a restart, and deliberately little of it:
//   - credentials, as token hashes only;
//   - for the hourly and weekly caps, which names each pen wrote in the last
//     7 days (pruned as the window moves);
//   - recent fallback-key mints in the last 7 days;
//   - the names of pens that ever had a credential, so a deleted pen's name
//     is never given out again. Just the name: it's public in the certificate
//     logs anyway.
//
// Challenge values are never written to disk.
type state struct {
	Creds           []Cred                            `json:"creds"`
	Seen            map[string]map[string]time.Time   `json:"seen"`                        // cred ID -> fqdn -> first write in 7d new-cert window (conservatively counts attempts)
	Known           map[string]map[string]time.Time   `json:"known,omitempty"`             // cred ID -> canonical single-name identifier set -> last proven issuance via POST /v1/issued (pruned at 100d, deleted on purge)
	Repeats         map[string]map[string][]time.Time `json:"repeats,omitempty"`           // cred ID -> fqdn -> distinct issuance burst timestamps in 7d window
	RenewalHourly   map[string][]time.Time            `json:"renewal_hourly,omitempty"`    // cred ID -> renewal-classified burst timestamps in rolling 1h window
	EAB             map[string][]time.Time            `json:"eab"`                         // cred ID -> recent EAB mints
	Used            []string                          `json:"used"`                        // pen names ever credentialed, kept after removal
	LastWeeklyAlert time.Time                         `json:"last_weekly_alert,omitempty"` // last 80% global 7-day LE-budget alert
}

func cloneState(st state) state {
	out := state{
		Creds:           append([]Cred(nil), st.Creds...),
		Seen:            make(map[string]map[string]time.Time, len(st.Seen)),
		Known:           make(map[string]map[string]time.Time, len(st.Known)),
		Repeats:         make(map[string]map[string][]time.Time, len(st.Repeats)),
		RenewalHourly:   make(map[string][]time.Time, len(st.RenewalHourly)),
		EAB:             make(map[string][]time.Time, len(st.EAB)),
		Used:            append([]string(nil), st.Used...),
		LastWeeklyAlert: st.LastWeeklyAlert,
	}
	for id, names := range st.Seen {
		cp := make(map[string]time.Time, len(names))
		for k, v := range names {
			cp[k] = v
		}
		out.Seen[id] = cp
	}
	for id, names := range st.Known {
		cp := make(map[string]time.Time, len(names))
		for k, v := range names {
			cp[k] = v
		}
		out.Known[id] = cp
	}
	for id, perName := range st.Repeats {
		cp := make(map[string][]time.Time, len(perName))
		for k, times := range perName {
			cp[k] = append([]time.Time(nil), times...)
		}
		out.Repeats[id] = cp
	}
	for id, times := range st.RenewalHourly {
		out.RenewalHourly[id] = append([]time.Time(nil), times...)
	}
	for id, times := range st.EAB {
		out.EAB[id] = append([]time.Time(nil), times...)
	}
	return out
}

type txtValue struct {
	value   string
	expires time.Time
}

// Store holds the state (persisted) and the live challenge records (not).
// s.txtMu protects s.txt independently from s.mu so authoritative :53 DNS
// queries never block on state.json serialization or disk fsync.
type Store struct {
	mu            sync.Mutex
	txtMu         sync.RWMutex
	path          string
	zones         Zones
	st            state
	txt           map[string][]txtValue // fqdn -> live values (guarded by txtMu)
	inFlightEAB   map[string]int        // cred ID -> in-flight upstream EAB mints
	now           func() time.Time
	saveFile      func(path string, data []byte, mode os.FileMode) error // test hook; nil uses writeFileAtomic
	allowedRoots  *x509.CertPool                                         // pinned CA roots for POST /v1/issued; nil uses defaultIssuerRoots()
	caps          CapsConfig
	onWeeklyAlert func(used, allowance, threshold int) // invoked outside s.mu when 7-day global usage >= 80% of LE allowance
}

// Zones are the names this server answers for.
type Zones struct {
	Pens string // e.g. pens.hogman.network
	Gate string // e.g. _acme-challenge.gate.hogman.network
}

func (z Zones) gateTXT() string { return z.Gate }

func OpenStore(path string, z Zones) (*Store, error) {
	s := &Store{
		path:        path,
		zones:       z,
		txt:         map[string][]txtValue{},
		inFlightEAB: map[string]int{},
		now:         time.Now,
		st: state{
			Seen:          map[string]map[string]time.Time{},
			Known:         map[string]map[string]time.Time{},
			Repeats:       map[string]map[string][]time.Time{},
			RenewalHourly: map[string][]time.Time{},
			EAB:           map[string][]time.Time{},
		},
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked()
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.st.Seen == nil {
		s.st.Seen = map[string]map[string]time.Time{}
	}
	if s.st.Known == nil {
		s.st.Known = map[string]map[string]time.Time{}
	}
	if s.st.Repeats == nil {
		s.st.Repeats = map[string]map[string][]time.Time{}
	}
	if s.st.RenewalHourly == nil {
		s.st.RenewalHourly = map[string][]time.Time{}
	}
	if s.st.EAB == nil {
		s.st.EAB = map[string][]time.Time{}
	}
	return s, nil
}

// writeFileAtomic writes data to path via a same-directory temp file, fsyncing
// both the file and its parent directory so readers never observe partial state.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// saveLocked writes the state atomically, readable only by this process.
func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	if s.saveFile != nil {
		return s.saveFile(s.path, b, 0o600)
	}
	return writeFileAtomic(s.path, b, 0o600)
}

// mutateLocked snapshots persisted state, executes fn, and atomically writes
// the updated state to disk. Any error from fn or saveLocked rolls back s.st
// to the pre-mutation snapshot so memory and disk never diverge.
func (s *Store) mutateLocked(fn func() error) error {
	prev := cloneState(s.st)
	if err := fn(); err != nil {
		s.st = prev
		return err
	}
	if err := s.saveLocked(); err != nil {
		s.st = prev
		return err
	}
	return nil
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func newSecret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// AddCred makes a credential with the default (personal) plan and returns its
// token, which is shown once.
func (s *Store) AddCred(kind, penID string) (Cred, string, error) {
	return s.AddCredWithPlan(kind, penID, "")
}

// AddCredWithPlan makes a credential with an optional plan ("personal" or "work"
// for pen credentials) and returns its token, which is shown once.
func (s *Store) AddCredWithPlan(kind, penID, rawPlan string) (Cred, string, error) {
	plan, err := normalizePlan(rawPlan)
	if err != nil {
		return Cred{}, "", err
	}
	switch kind {
	case "pen":
		if !penRE.MatchString(penID) {
			return Cred{}, "", fmt.Errorf("pen name must be 3-30 lowercase letters, digits and dashes, starting with a letter: %w", errInvalidInput)
		}
	case "host":
		if plan != "" {
			return Cred{}, "", fmt.Errorf("host credentials do not take a plan: %w", errInvalidInput)
		}
		penID = ""
	default:
		return Cred{}, "", fmt.Errorf("kind must be pen or host: %w", errInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.st.Creds {
		if kind == "pen" && c.Kind == "pen" && c.PenID == penID {
			return Cred{}, "", fmt.Errorf("pen %s already has a credential (%s): %w", penID, c.ID, errInvalidInput)
		}
	}
	if kind == "pen" && s.usedLocked(penID) {
		return Cred{}, "", fmt.Errorf("the pen name %s was used before and is never given out again: %w", penID, errInvalidInput)
	}
	tok := "hcd_" + newSecret(32)
	c := Cred{ID: newSecret(6), Kind: kind, PenID: penID, Plan: plan, Hash: hashToken(tok), Created: s.now().UTC()}
	if err := s.mutateLocked(func() error {
		s.st.Creds = append(s.st.Creds, c)
		if kind == "pen" {
			s.st.Used = append(s.st.Used, penID) // marked the moment it's taken, not only on removal
		}
		return nil
	}); err != nil {
		return Cred{}, "", err
	}
	return c, tok, nil
}

// SetCredPlan updates the plan ("personal" or "work") of an existing pen
// credential (matched by credential ID or pen name) and persists it.
func (s *Store) SetCredPlan(idOrPen, rawPlan string) (Cred, error) {
	plan, err := normalizePlan(rawPlan)
	if err != nil {
		return Cred{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.st.Creds {
		c := &s.st.Creds[i]
		if c.ID == idOrPen || (c.Kind == "pen" && c.PenID == idOrPen) {
			if c.Kind != "pen" {
				return Cred{}, fmt.Errorf("credential %q is not a pen credential: %w", idOrPen, errInvalidInput)
			}
			idx = i
			break
		}
	}
	if idx < 0 {
		return Cred{}, fmt.Errorf("no pen credential %q: %w", idOrPen, errNotFound)
	}
	var updated Cred
	if err := s.mutateLocked(func() error {
		s.st.Creds[idx].Plan = plan
		updated = s.st.Creds[idx]
		return nil
	}); err != nil {
		return Cred{}, err
	}
	return updated, nil
}

func (s *Store) usedLocked(name string) bool {
	for _, n := range s.st.Used {
		if n == name {
			return true
		}
	}
	return false
}

// NameUsed reports whether a pen name was ever given out (sign-up checks this).
func (s *Store) NameUsed(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usedLocked(normalize(name))
}

// RemoveCred revokes a credential while keeping its pen name permanently
// retired.
func (s *Store) RemoveCred(id string) error {
	_, err := s.RemoveCredWithOptions(id, false)
	return err
}

// RemoveCredWithOptions revokes a credential. When releaseIfUnused is true
// (used only by failed-provision rollback) and the pen credential never wrote
// an ACME TXT challenge or minted a fallback EAB key, its pen name is released
// from Used so a host-side provisioning failure does not burn the buyer's
// chosen name. Once any challenge or EAB mint occurred, the name stays retired
// forever.
func (s *Store) RemoveCredWithOptions(id string, releaseIfUnused bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	var target Cred
	for i, c := range s.st.Creds {
		if c.ID == id {
			idx, target = i, c
			break
		}
	}
	if idx < 0 {
		return false, fmt.Errorf("no credential %q: %w", id, errNotFound)
	}
	canRelease := releaseIfUnused && target.Kind == "pen" && !target.EverChallenged &&
		len(s.st.Seen[id]) == 0 && len(s.st.Known[id]) == 0 && len(s.st.EAB[id]) == 0 && s.inFlightEAB[id] == 0
	if err := s.mutateLocked(func() error {
		s.st.Creds = append(s.st.Creds[:idx], s.st.Creds[idx+1:]...)
		delete(s.st.Seen, id)
		delete(s.st.Known, id)
		delete(s.st.Repeats, id)
		delete(s.st.RenewalHourly, id)
		delete(s.st.EAB, id)
		if canRelease {
			kept := make([]string, 0, len(s.st.Used))
			for _, n := range s.st.Used {
				if n != target.PenID {
					kept = append(kept, n)
				}
			}
			s.st.Used = kept
		}
		return nil
	}); err != nil {
		return false, err
	}
	// Immediately purge any live challenge TXT records in scope of the revoked credential.
	s.txtMu.Lock()
	for fqdn := range s.txt {
		if s.InScope(target, fqdn) {
			delete(s.txt, fqdn)
		}
	}
	s.txtMu.Unlock()
	return canRelease, nil
}

func (s *Store) credLocked(id string) (Cred, bool) {
	for _, c := range s.st.Creds {
		if c.ID == id {
			return c, true
		}
	}
	return Cred{}, false
}

func (s *Store) markChallengedLocked(id string) {
	for i := range s.st.Creds {
		if s.st.Creds[i].ID == id {
			s.st.Creds[i].EverChallenged = true
			return
		}
	}
}

func (s *Store) Creds() []Cred {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Cred(nil), s.st.Creds...)
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Auth finds the credential for a bearer token, comparing hashes in constant time.
func (s *Store) Auth(tok string) (Cred, bool) {
	if tok == "" {
		return Cred{}, false
	}
	h := hashToken(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	var found Cred
	ok := false
	for _, c := range s.st.Creds {
		if subtle.ConstantTimeCompare([]byte(c.Hash), []byte(h)) == 1 {
			found, ok = c, true
		}
	}
	return found, ok
}

// normalize lowercases a name and drops a trailing dot.
func normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// InScope reports whether a credential may write this challenge name.
//
//	pen <id>:  _acme-challenge.<1..4 labels>.<id>.<pens zone>
//	host:      exactly the gate challenge name (the front door's wildcard)
func (s *Store) InScope(c Cred, fqdn string) bool {
	fqdn = normalize(fqdn)
	switch c.Kind {
	case "host":
		return fqdn == s.zones.gateTXT()
	case "pen":
		suffix := "." + c.PenID + "." + s.zones.Pens
		rest, ok := strings.CutPrefix(fqdn, acmePrefix)
		if !ok {
			return false
		}
		site, ok := strings.CutSuffix(rest, suffix)
		if !ok || site == "" {
			return false
		}
		labels := strings.Split(site, ".")
		if len(labels) > maxSiteDepth {
			return false
		}
		for _, l := range labels {
			if !labelRE.MatchString(l) {
				return false
			}
		}
		return true
	}
	return false
}

type weeklyAlert struct {
	used      int
	allowance int
	threshold int
	fn        func(used, allowance, threshold int)
}

// PutTXT adds or refreshes a challenge value. Idempotent for a live value.
func (s *Store) PutTXT(c Cred, fqdn, value string) error {
	fqdn = normalize(fqdn)
	if !s.InScope(c, fqdn) {
		return errScope
	}
	if !valueRE.MatchString(value) {
		return errValue
	}
	alert, err := s.recordTXT(c, fqdn, value)
	if err != nil {
		return err
	}
	if alert.fn != nil {
		alert.fn(alert.used, alert.allowance, alert.threshold)
	}
	return nil
}

// identifierSetKey converts a single-name _acme-challenge.<host> FQDN into its
// canonical exact identifier-set key ("dns:<host>"). Let's Encrypt exempts
// renewals keyed on the exact set of identifiers (https://letsencrypt.org/docs/rate-limits/
// "Limit Exemptions for Renewals"). Asserting single-name canonical form here
// ensures a multi-SAN or malformed name can never silently inherit a single-name
// exemption.
func identifierSetKey(fqdn string) (string, error) {
	fqdn = normalize(fqdn)
	host, ok := strings.CutPrefix(fqdn, acmePrefix)
	if !ok || host == "" || strings.ContainsAny(host, ",* \t\r\n") {
		return "", errScope
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", errScope
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", errScope
		}
	}
	return "dns:" + host, nil
}

func (s *Store) recordTXT(c Cred, fqdn, value string) (weeklyAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	liveCred, ok := s.credLocked(c.ID)
	if !ok {
		return weeklyAlert{}, errRevoked
	}
	c = liveCred
	now := s.now()

	// Fast-path idempotent refresh and live-count check under txtMu only (never
	// holding txtMu across countLocked / state.json fsync).
	s.txtMu.Lock()
	live := s.liveTXTUnlocked(fqdn, now)
	for i := range live {
		if live[i].value == value {
			live[i].expires = now.Add(txtTTL)
			s.txt[fqdn] = live
			s.txtMu.Unlock()
			return weeklyAlert{}, nil
		}
	}
	if len(live) >= maxLivePer {
		s.txtMu.Unlock()
		return weeklyAlert{}, errFull
	}
	s.txtMu.Unlock()

	var alert weeklyAlert
	if c.Kind == "pen" {
		alertNeeded, alertUsed, err := s.countLocked(c, fqdn, now)
		if err != nil {
			return weeklyAlert{}, err
		}
		if alertNeeded && s.onWeeklyAlert != nil {
			alert = weeklyAlert{
				used:      alertUsed,
				allowance: s.caps.LEWeekly(),
				threshold: s.caps.WeeklyAlertThreshold(),
				fn:        s.onWeeklyAlert,
			}
		}
	}

	s.txtMu.Lock()
	live = s.liveTXTUnlocked(fqdn, now)
	for i := range live {
		if live[i].value == value {
			live[i].expires = now.Add(txtTTL)
			s.txt[fqdn] = live
			s.txtMu.Unlock()
			return alert, nil
		}
	}
	if len(live) >= maxLivePer {
		s.txtMu.Unlock()
		return weeklyAlert{}, errFull
	}
	s.txt[fqdn] = append(live, txtValue{value: value, expires: now.Add(txtTTL)})
	s.txtMu.Unlock()
	return alert, nil
}

// countLocked enforces per-pen hourly/weekly caps, hard Free-tier weekly pool
// protection (F_cap), Free per-FQDN repeat-burst caps, and global hourly caps,
// and triggers the 80% Let's Encrypt 7-day budget alert.
//
// Renewal exemption matches Let's Encrypt's published rate-limit rules
// (https://letsencrypt.org/docs/rate-limits/, "Limit Exemptions for Renewals"):
// both ARI renewals and Non-ARI exact-identifier-set renewals are exempt from
// "New Certificates per Registered Domain" (300/wk). Known exact single-name
// identifier sets are retained for knownRetention (100d, pruned automatically
// and deleted immediately on pen purge) so routine renewals do not inflate
// 7-day new-certificate counts or trip D-59's circuit breaker.
func (s *Store) countLocked(c Cred, fqdn string, now time.Time) (alertNeeded bool, globalWeekly int, err error) {
	identKey, err := identifierSetKey(fqdn)
	if err != nil {
		return false, 0, err
	}

	planByCred := make(map[string]string, len(s.st.Creds))
	for _, cr := range s.st.Creds {
		planByCred[cr.ID] = cr.Plan
	}

	// Prune expired 7-day Seen entries and compute global/paid/free counts.
	globalHourly := 0
	paidWeekly := 0
	freeWeekly := 0
	var oldestGlobalHourly, oldestFreeWeekly time.Time
	for id, m := range s.st.Seen {
		isFree := planByCred[id] == planFree
		for n, t := range m {
			if now.Sub(t) >= capWindow {
				delete(m, n)
				continue
			}
			globalWeekly++
			if isFree {
				freeWeekly++
				if oldestFreeWeekly.IsZero() || t.Before(oldestFreeWeekly) {
					oldestFreeWeekly = t
				}
			} else {
				paidWeekly++
			}
			if now.Sub(t) < hourlyWindow {
				globalHourly++
				if oldestGlobalHourly.IsZero() || t.Before(oldestGlobalHourly) {
					oldestGlobalHourly = t
				}
			}
		}
		if len(m) == 0 && id != c.ID {
			delete(s.st.Seen, id)
		}
	}

	// Prune expired 100-day Known identifier sets (keep-less-data).
	for id, m := range s.st.Known {
		for k, t := range m {
			if now.Sub(t) >= knownRetention {
				delete(m, k)
			}
		}
		if len(m) == 0 && id != c.ID {
			delete(s.st.Known, id)
		}
	}

	// Prune expired 7-day Repeat burst timestamps.
	for id, perName := range s.st.Repeats {
		for n, times := range perName {
			kept := times[:0]
			for _, t := range times {
				if now.Sub(t) < capWindow {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(perName, n)
			} else {
				perName[n] = kept
			}
		}
		if len(perName) == 0 && id != c.ID {
			delete(s.st.Repeats, id)
		}
	}

	// Prune expired 1-hour renewal burst timestamps.
	for id, times := range s.st.RenewalHourly {
		kept := times[:0]
		for _, t := range times {
			if now.Sub(t) < hourlyWindow {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 && id != c.ID {
			delete(s.st.RenewalHourly, id)
		} else {
			s.st.RenewalHourly[id] = kept
		}
	}

	seen := s.st.Seen[c.ID]
	if seen == nil {
		seen = map[string]time.Time{}
	}
	known := s.st.Known[c.ID]
	if known == nil {
		known = map[string]time.Time{}
	}
	repeats := s.st.Repeats[c.ID]
	if repeats == nil {
		repeats = map[string][]time.Time{}
	}

	_, alreadySeen := seen[fqdn]
	// Known is populated ONLY after verified cryptographic proof of issuance
	// via POST /v1/issued (never on a TXT write attempt), preventing attackers
	// from farming attempt-only names into renewal-exempt slots.
	_, isKnown := known[identKey]
	isNewIdentifier := !alreadySeen && !isKnown
	isRenewal := !alreadySeen && isKnown

	bursts := repeats[fqdn]
	sameBurst := len(bursts) > 0 && now.Sub(bursts[len(bursts)-1]) < validationRetryWindow

	if !isNewIdentifier && !sameBurst {
		// Repeat issuance burst (outside 10m multi-challenge validation window)
		// for an already-seen or known identifier set. Cap Free pens at
		// FreeFQDNWeeklyCap (default 2/7d) to prevent GTS failover churn.
		if c.Plan == planFree && len(bursts) >= s.caps.FreeFQDNWeekly() {
			return false, globalWeekly, &rateLimitError{
				cause:      errFQDNRepeatCap,
				retryAfter: retryAfterFromOldest(bursts[0], now, capWindow),
			}
		}
	}

	if isRenewal && !sameBurst {
		// Renewal-classified writes are exempt from weekly/F_cap/new-name hourly
		// caps, but still carry a looser per-pen hourly cap so a renewal storm
		// cannot burst unboundedly.
		renTimes := s.st.RenewalHourly[c.ID]
		if len(renTimes) >= s.caps.RenewalHourlyFor(c) {
			return false, globalWeekly, &rateLimitError{
				cause:      errRenewalHourlyCap,
				retryAfter: retryAfterFromOldest(renTimes[0], now, hourlyWindow),
			}
		}
	}

	if isNewIdentifier {
		penHourly := 0
		var oldestWeekly, oldestHourly time.Time
		for _, t := range seen {
			if oldestWeekly.IsZero() || t.Before(oldestWeekly) {
				oldestWeekly = t
			}
			if now.Sub(t) < hourlyWindow {
				penHourly++
				if oldestHourly.IsZero() || t.Before(oldestHourly) {
					oldestHourly = t
				}
			}
		}
		if len(seen) >= s.caps.WeeklyFor(c) {
			s.st.Seen[c.ID] = seen
			return false, globalWeekly, &rateLimitError{cause: errCap, retryAfter: retryAfterFromOldest(oldestWeekly, now, capWindow)}
		}
		if penHourly >= s.caps.HourlyFor(c) {
			s.st.Seen[c.ID] = seen
			return false, globalWeekly, &rateLimitError{cause: errHourlyCap, retryAfter: retryAfterFromOldest(oldestHourly, now, hourlyWindow)}
		}
		if c.Plan == planFree {
			freeCap := s.caps.FreeGlobalWeeklyCap(paidWeekly)
			if freeWeekly >= freeCap {
				s.st.Seen[c.ID] = seen
				return false, globalWeekly, &rateLimitError{cause: errFreeWeeklyCap, retryAfter: retryAfterFromOldest(oldestFreeWeekly, now, capWindow)}
			}
		}
		if globalHourly >= s.caps.GlobalHardHourly() {
			s.st.Seen[c.ID] = seen
			return false, globalWeekly, &rateLimitError{cause: errGlobalHourlyCap, retryAfter: retryAfterFromOldest(oldestGlobalHourly, now, hourlyWindow)}
		}
		if globalHourly >= s.caps.GlobalHourly() && penHourly >= quietPenHourlyFloor {
			s.st.Seen[c.ID] = seen
			return false, globalWeekly, &rateLimitError{cause: errGlobalHourlyCap, retryAfter: retryAfterFromOldest(oldestGlobalHourly, now, hourlyWindow)}
		}
		globalWeekly++
	}

	shouldAlert := globalWeekly >= s.caps.WeeklyAlertThreshold() &&
		(s.st.LastWeeklyAlert.IsZero() || now.Sub(s.st.LastWeeklyAlert) >= weeklyAlertCooldown)
	needPersist := isNewIdentifier || !sameBurst || !c.EverChallenged || shouldAlert
	if !needPersist {
		return false, globalWeekly, nil
	}
	if err := s.mutateLocked(func() error {
		if s.st.Seen[c.ID] == nil {
			s.st.Seen[c.ID] = seen
		}
		if s.st.Repeats[c.ID] == nil {
			s.st.Repeats[c.ID] = repeats
		}
		if isNewIdentifier {
			s.st.Seen[c.ID][fqdn] = now
		}
		if !sameBurst {
			s.st.Repeats[c.ID][fqdn] = append(s.st.Repeats[c.ID][fqdn], now)
			if isRenewal {
				s.st.RenewalHourly[c.ID] = append(s.st.RenewalHourly[c.ID], now)
			}
		}
		if shouldAlert {
			s.st.LastWeeklyAlert = now
		}
		s.markChallengedLocked(c.ID)
		return nil
	}); err != nil {
		return false, globalWeekly, err
	}
	return shouldAlert, globalWeekly, nil
}

// BudgetSnapshot holds live non-renewal 7-day certificate counts and D-59
// admission/breaker thresholds exposed on admin.sock (GET /admin/budget).
//
// Note: PaidNew7d, FreeNew7d, and TotalNew7d are derived from Seen, which
// conservatively counts non-renewal TXT validation attempts (failed validations
// over-count). Only names proven via POST /v1/issued are exempt as renewals.
type BudgetSnapshot struct {
	LEWeeklyAllowance      int `json:"le_weekly_allowance"`
	UsableWeeklyBudget     int `json:"usable_weekly_budget"`
	PaidReserveFloor       int `json:"paid_reserve_floor"`
	PaidNew7d              int `json:"paid_new_7d"`
	PaidReserveEffective   int `json:"paid_reserve_effective"`
	FreeWeeklyCap          int `json:"free_weekly_cap"`
	FreeNew7d              int `json:"free_new_7d"`
	TotalNew7d             int `json:"total_new_7d"`
	FreeBreakerThreshold   int `json:"free_breaker_threshold"`
	GlobalBreakerThreshold int `json:"global_breaker_threshold"`
}

// Budget returns the live rolling 7-day non-renewal certificate budget counts.
func (s *Store) Budget() BudgetSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	planByCred := make(map[string]string, len(s.st.Creds))
	for _, cr := range s.st.Creds {
		planByCred[cr.ID] = cr.Plan
	}
	paidNew := 0
	freeNew := 0
	for id, m := range s.st.Seen {
		isFree := planByCred[id] == planFree
		for _, t := range m {
			if now.Sub(t) >= capWindow {
				continue
			}
			if isFree {
				freeNew++
			} else {
				paidNew++
			}
		}
	}
	freeCap := s.caps.FreeGlobalWeeklyCap(paidNew)
	return BudgetSnapshot{
		LEWeeklyAllowance:      s.caps.LEWeekly(),
		UsableWeeklyBudget:     s.caps.UsableWeeklyBudget(),
		PaidReserveFloor:       s.caps.PaidWeeklyReserveFloorVal(),
		PaidNew7d:              paidNew,
		PaidReserveEffective:   s.caps.EffectivePaidReserve(paidNew),
		FreeWeeklyCap:          freeCap,
		FreeNew7d:              freeNew,
		TotalNew7d:             paidNew + freeNew,
		FreeBreakerThreshold:   (freeCap * freeBreakerPct) / 100,
		GlobalBreakerThreshold: (s.caps.LEWeekly() * globalBreakerPct) / 100,
	}
}

// DeleteTXT removes a value if present. Absent or expired is still success.
func (s *Store) DeleteTXT(c Cred, fqdn, value string) error {
	fqdn = normalize(fqdn)
	if !s.InScope(c, fqdn) {
		return errScope
	}
	s.mu.Lock()
	_, ok := s.credLocked(c.ID)
	now := s.now()
	s.mu.Unlock()
	if !ok {
		return errRevoked
	}
	s.txtMu.Lock()
	defer s.txtMu.Unlock()
	live := s.liveTXTUnlocked(fqdn, now)
	out := live[:0]
	for _, v := range live {
		if v.value != value {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		delete(s.txt, fqdn)
	} else {
		s.txt[fqdn] = out
	}
	return nil
}

// TXT returns the live values for a name (for DNS answers). Uses txtMu.RLock
// only so authoritative :53 reads never contend with state.json fsyncs.
func (s *Store) TXT(fqdn string) []string {
	fqdn = normalize(fqdn)
	now := s.now()
	s.txtMu.RLock()
	valsRaw := s.txt[fqdn]
	vals := make([]string, 0, len(valsRaw))
	for _, v := range valsRaw {
		if now.Before(v.expires) {
			vals = append(vals, v.value)
		}
	}
	s.txtMu.RUnlock()
	return vals
}

func (s *Store) liveTXTUnlocked(fqdn string, now time.Time) []txtValue {
	vals := s.txt[fqdn]
	out := vals[:0]
	for _, v := range vals {
		if now.Before(v.expires) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		delete(s.txt, fqdn)
		return nil
	}
	s.txt[fqdn] = out
	return out
}

func (s *Store) checkEABLocked(id string, now time.Time) (Cred, []time.Time, error) {
	liveCred, ok := s.credLocked(id)
	if !ok {
		return Cred{}, nil, errRevoked
	}
	recent := make([]time.Time, 0, len(s.st.EAB[id]))
	hourly := 0
	var oldestWeekly, oldestHourly time.Time
	for _, t := range s.st.EAB[id] {
		if now.Sub(t) < capWindow {
			recent = append(recent, t)
			if oldestWeekly.IsZero() || t.Before(oldestWeekly) {
				oldestWeekly = t
			}
			if now.Sub(t) < hourlyWindow {
				hourly++
				if oldestHourly.IsZero() || t.Before(oldestHourly) {
					oldestHourly = t
				}
			}
		}
	}
	inFlight := s.inFlightEAB[id]
	weeklyCap := s.caps.WeeklyFor(liveCred)
	if len(recent)+inFlight >= weeklyCap {
		s.st.EAB[id] = recent
		retry := retryAfterFromOldest(oldestWeekly, now, capWindow)
		if inFlight > 0 && len(recent) < weeklyCap && retry > 30*time.Second {
			retry = 30 * time.Second
		}
		return Cred{}, nil, &rateLimitError{cause: errEABWeeklyCap, retryAfter: retry}
	}
	hourlyCap := s.caps.HourlyFor(liveCred)
	if hourly+inFlight >= hourlyCap {
		s.st.EAB[id] = recent
		retry := retryAfterFromOldest(oldestHourly, now, hourlyWindow)
		if inFlight > 0 && hourly < hourlyCap && retry > 30*time.Second {
			retry = 30 * time.Second
		}
		return Cred{}, nil, &rateLimitError{cause: errEABHourlyCap, retryAfter: retry}
	}
	return liveCred, recent, nil
}

type eabReservationState int

const (
	eabPending eabReservationState = iota
	eabCanceled
	eabCommitted
)

// eabReservation holds an in-memory per-credential EAB cap slot while an
// upstream EAB mint is in flight. Calling Cancel releases the slot without
// burning quota or marking EverChallenged; calling Commit persists the mint.
type eabReservation struct {
	store  *Store
	credID string
	state  eabReservationState
}

// ReserveEAB validates that a credential is active and within its hourly/weekly
// EAB caps, reserving one in-flight slot without writing to disk.
func (s *Store) ReserveEAB(c Cred) (*eabReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, err := s.checkEABLocked(c.ID, s.now()); err != nil {
		return nil, err
	}
	if s.inFlightEAB == nil {
		s.inFlightEAB = map[string]int{}
	}
	s.inFlightEAB[c.ID]++
	return &eabReservation{store: s, credID: c.ID, state: eabPending}, nil
}

func (s *Store) releaseInFlightEABLocked(id string) {
	if n := s.inFlightEAB[id]; n <= 1 {
		delete(s.inFlightEAB, id)
	} else {
		s.inFlightEAB[id] = n - 1
	}
}

// Cancel releases an uncommitted EAB reservation. Safe to call more than once
// or after Commit.
func (r *eabReservation) Cancel() {
	if r == nil {
		return
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.state != eabPending {
		return
	}
	r.state = eabCanceled
	r.store.releaseInFlightEABLocked(r.credID)
}

// Commit converts a reserved EAB slot into a persisted EAB usage entry and
// marks the credential as EverChallenged. Because caps were already enforced
// at ReserveEAB time, Commit checks only that the credential has not been
// revoked while Mint was in flight.
func (r *eabReservation) Commit() error {
	if r == nil {
		return errors.New("nil EAB reservation")
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.state == eabCommitted {
		return nil
	}
	if r.state == eabCanceled {
		return errors.New("EAB reservation already canceled")
	}
	r.state = eabCommitted
	r.store.releaseInFlightEABLocked(r.credID)
	return r.store.persistEABLocked(r.credID, r.store.now())
}

func (s *Store) persistEABLocked(id string, now time.Time) error {
	if _, ok := s.credLocked(id); !ok {
		return errRevoked
	}
	recent := make([]time.Time, 0, len(s.st.EAB[id])+1)
	for _, t := range s.st.EAB[id] {
		if now.Sub(t) < capWindow {
			recent = append(recent, t)
		}
	}
	return s.mutateLocked(func() error {
		s.st.EAB[id] = append(recent, now)
		s.markChallengedLocked(id)
		return nil
	})
}

// AllowEAB records an EAB mint for a credential, gated by the same per-pen
// hourly and weekly caps as new certificate names.
func (s *Store) AllowEAB(c Cred) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if _, _, err := s.checkEABLocked(c.ID, now); err != nil {
		return err
	}
	return s.persistEABLocked(c.ID, now)
}
