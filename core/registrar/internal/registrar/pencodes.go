package registrar

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"hogman/registrar/internal/store"
)

const (
	// PenCodeAlphabet is true 32-symbol lowercase Crockford base32
	// (0-9, a-z excluding i, l, o, u), giving exactly 5 bits per character.
	PenCodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	PenCodeLength   = 12 // 12 * 5 = 60 bits exact

	PenCodeTokenPrefix    = "hmp_"
	PenCodeDefaultTTL     = 24 * time.Hour
	PenCodeMaxTTL         = 7 * 24 * time.Hour
	PenCodeDefaultMaxUses = 10
	PenCodeMaxUses        = 100
	PenCodeDeviceKeyTTL   = 15 * time.Minute

	hostedGateSuffix = ".gate.hogman.network"
)

var penCodeAlphaIndex [256]int8

func init() {
	for i := range penCodeAlphaIndex {
		penCodeAlphaIndex[i] = -1
	}
	for i := 0; i < len(PenCodeAlphabet); i++ {
		penCodeAlphaIndex[PenCodeAlphabet[i]] = int8(i)
	}
}

// GeneratePenCode returns a fresh 12-character canonical Crockford base32 pen
// code with 60 bits of unbiased entropy from crypto/rand.
func GeneratePenCode() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate pen code: %w", err)
	}
	v := binary.BigEndian.Uint64(buf[:])
	var out [PenCodeLength]byte
	for i := 0; i < PenCodeLength; i++ {
		shift := uint(5 * (PenCodeLength - 1 - i))
		out[i] = PenCodeAlphabet[(v>>shift)&0x1f]
	}
	return string(out[:]), nil
}

// CanonicalizePenCode normalizes a human-entered pen code (stripping whitespace
// and ASCII/Unicode hyphens, lowercasing, and applying Crockford confusable
// decoding o->0, i/l->1) and checks that the result is exactly 12 valid
// Crockford base32 characters.
func CanonicalizePenCode(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	var out [PenCodeLength]byte
	n := 0
	for _, r := range s {
		switch r {
		case '-', '\u2013', '\u2014':
			continue
		}
		if r > 0x7f {
			return "", false
		}
		b := byte(r)
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		switch b {
		case 'o':
			b = '0'
		case 'i', 'l':
			b = '1'
		}
		if penCodeAlphaIndex[b] < 0 {
			return "", false
		}
		if n >= PenCodeLength {
			return "", false
		}
		out[n] = b
		n++
	}
	if n != PenCodeLength {
		return "", false
	}
	return string(out[:]), true
}

// FormatPenCode groups a canonical 12-char pen code as xxxx-xxxx-xxxx.
func FormatPenCode(canonical string) string {
	if len(canonical) != PenCodeLength {
		return canonical
	}
	return canonical[0:4] + "-" + canonical[4:8] + "-" + canonical[8:12]
}

// HashPenCode computes the keyed HMAC-SHA256 hex digest stored in pen_codes.
func HashPenCode(key []byte, zone, canonical string) string {
	if len(key) != CodeHMACKeyBytes {
		panic(fmt.Sprintf("HashPenCode: invalid key length %d (want %d)", len(key), CodeHMACKeyBytes))
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("hogman-pencode-v2:"))
	mac.Write([]byte(zone))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// ParsePenCodeTTL validates an admin-selected pen code TTL preset.
// Allowed values: "1h", "24h" (or empty default), "7d".
func ParsePenCodeTTL(raw string) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "24h":
		return PenCodeDefaultTTL, nil
	case "1h":
		return time.Hour, nil
	case "7d":
		return PenCodeMaxTTL, nil
	default:
		return 0, bad("pen code duration must be 1h, 24h, or 7d")
	}
}

// PenCodeLink returns the web/QR URL carrying the pen code strictly in the #c= fragment.
func (s *Service) PenCodeLink(formattedCode string) string {
	return fmt.Sprintf("https://%s/join#c=%s", s.cfg.PublicHost, formattedCode)
}

// ShortPenJoin returns the short CLI join string: "<pen>/<code>" for hosted
// *.gate.hogman.network pens, or "<public_host>/<code>" for staging/self-hosted.
func (s *Service) ShortPenJoin(formattedCode string) string {
	host := strings.ToLower(strings.TrimSpace(s.cfg.PublicHost))
	if pen, ok := strings.CutSuffix(host, hostedGateSuffix); ok && pen != "" && !strings.ContainsAny(pen, ".:") {
		return pen + "/" + formattedCode
	}
	return host + "/" + formattedCode
}

func (s *Service) setActivePenCode(id int64, canonical string) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = id
	s.activePenCode = []byte(canonical)
}

func (s *Service) clearActivePenCode() {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = 0
	s.activePenCode = nil
}

func (s *Service) clearActivePenCodeIfID(id int64) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if s.activePenCodeID != id {
		return
	}
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = 0
	s.activePenCode = nil
}

func (s *Service) getActivePenCode(id int64) (string, bool) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if s.activePenCodeID != id || len(s.activePenCode) != PenCodeLength {
		return "", false
	}
	return string(s.activePenCode), true
}

// syncActivePenCodeRAM zeroes RAM plaintext if the previously cached pen code
// is no longer open in SQLite (e.g. after creator demotion).
func (s *Service) syncActivePenCodeRAM() {
	s.penCodeMu.Lock()
	cachedID := s.activePenCodeID
	s.penCodeMu.Unlock()
	if cachedID == 0 {
		return
	}
	pc, err := s.st.ActivePenCode()
	if err != nil || pc.ID != cachedID {
		s.clearActivePenCodeIfID(cachedID)
	}
}

// PenCodeClosedSummary exposes the most recently closed pen code that still has
// removable members, enabling post-close leak containment in the portal.
type PenCodeClosedSummary struct {
	ID                  int64    `json:"id"`
	ClosedAt            int64    `json:"closed_at"`
	CloseReason         string   `json:"close_reason"`
	UseCount            int      `json:"use_count"`
	RemovableHandles    []string `json:"removable_handles"`
	SkippedAdminHandles []string `json:"skipped_admin_handles,omitempty"`
}

// PenCodeView is the admin-only JSON view returned by /api/admin/pen-code.
type PenCodeView struct {
	Open                   bool                  `json:"open"`
	ID                     int64                 `json:"id,omitempty"`
	Code                   string                `json:"code,omitempty"`
	CodeHiddenAfterRestart bool                  `json:"code_hidden_after_restart,omitempty"`
	ShortJoin              string                `json:"short_join,omitempty"`
	URL                    string                `json:"url,omitempty"`
	CreatedBy              string                `json:"created_by,omitempty"`
	CreatedAt              int64                 `json:"created_at,omitempty"`
	ExpiresAt              int64                 `json:"expires_at,omitempty"`
	UseCount               int                   `json:"use_count,omitempty"`
	MaxUses                int                   `json:"max_uses,omitempty"`
	MembersUsed            int                   `json:"members_used"`
	MembersMax             int                   `json:"members_max"`
	DevicesUsed            int                   `json:"devices_used"`
	DevicesMax             int                   `json:"devices_max"`
	RemainingCapacity      int                   `json:"remaining_capacity"`
	CapacityBottleneck     string                `json:"capacity_bottleneck,omitempty"`
	RemovableHandles       []string              `json:"removable_handles,omitempty"`
	SkippedAdminHandles    []string              `json:"skipped_admin_handles,omitempty"`
	RecentClosed           *PenCodeClosedSummary `json:"recent_closed,omitempty"`
}

// PenCodeRevokeReport summarizes a bulk leak-containment removal.
type PenCodeRevokeReport struct {
	PenCodeID int64    `json:"pen_code_id"`
	Closed    bool     `json:"closed"`
	Removed   []string `json:"removed"`
	Skipped   []string `json:"skipped"`
}

func (s *Service) penCodeMembersSplit(penCodeID int64) (removable []string, skippedAdmins []string, err error) {
	members, err := s.st.MembersByPenCode(penCodeID)
	if err != nil {
		return nil, nil, err
	}
	removable = []string{}
	skippedAdmins = []string{}
	for _, m := range members {
		if m.Role == "admin" || m.Role == "owner" {
			skippedAdmins = append(skippedAdmins, m.Handle)
		} else {
			removable = append(removable, m.Handle)
		}
	}
	return removable, skippedAdmins, nil
}

func (s *Service) buildPenCodeViewLocked(pc *store.PenCode) (*PenCodeView, error) {
	membersUsed, err := s.st.CountActiveMembers()
	if err != nil {
		return nil, err
	}
	liveDevs, openKeys, err := s.st.CountDeviceSlots()
	if err != nil {
		return nil, err
	}
	devicesUsed := liveDevs + openKeys
	memberRem := max(0, s.cfg.MaxMembers-membersUsed)
	deviceRem := max(0, s.cfg.MaxDevices-devicesUsed)

	v := &PenCodeView{
		MembersUsed: membersUsed,
		MembersMax:  s.cfg.MaxMembers,
		DevicesUsed: devicesUsed,
		DevicesMax:  s.cfg.MaxDevices,
	}

	if pc != nil {
		codeRem := max(0, pc.MaxUses-pc.UseCount)
		rem := codeRem
		bottleneck := "pen_code_cap"
		if memberRem < rem {
			rem = memberRem
			bottleneck = "member_cap"
		}
		if deviceRem < rem {
			rem = deviceRem
			bottleneck = "device_cap"
		}
		removable, skippedAdmins, err := s.penCodeMembersSplit(pc.ID)
		if err != nil {
			return nil, err
		}
		v.Open = true
		v.ID = pc.ID
		v.CreatedBy = pc.CreatedByHandle
		if v.CreatedBy == "" {
			v.CreatedBy = "owner@cli"
		}
		v.CreatedAt = pc.CreatedAt
		v.ExpiresAt = pc.ExpiresAt
		v.UseCount = pc.UseCount
		v.MaxUses = pc.MaxUses
		v.RemainingCapacity = rem
		v.CapacityBottleneck = bottleneck
		v.RemovableHandles = removable
		v.SkippedAdminHandles = skippedAdmins
		if rawCode, ok := s.getActivePenCode(pc.ID); ok {
			formatted := FormatPenCode(rawCode)
			v.Code = formatted
			v.ShortJoin = s.ShortPenJoin(formatted)
			v.URL = s.PenCodeLink(formatted)
		} else {
			v.CodeHiddenAfterRestart = true
		}
	} else {
		rem := memberRem
		bottleneck := "member_cap"
		if deviceRem < rem {
			rem = deviceRem
			bottleneck = "device_cap"
		}
		v.RemainingCapacity = rem
		v.CapacityBottleneck = bottleneck
	}

	if closedPC, err := s.st.LatestClosedPenCodeWithMembers(); err == nil && closedPC != nil {
		removable, skippedAdmins, merr := s.penCodeMembersSplit(closedPC.ID)
		if merr == nil && len(removable) > 0 {
			var closedAt int64
			if closedPC.ClosedAt != nil {
				closedAt = *closedPC.ClosedAt
			}
			v.RecentClosed = &PenCodeClosedSummary{
				ID:                  closedPC.ID,
				ClosedAt:            closedAt,
				CloseReason:         closedPC.CloseReason,
				UseCount:            closedPC.UseCount,
				RemovableHandles:    removable,
				SkippedAdminHandles: skippedAdmins,
			}
		}
	}
	return v, nil
}

// ExpirePenCodes closes any expired pen code in SQLite and clears its RAM plaintext.
// Safe to call periodically without Headscale connectivity.
func (s *Service) ExpirePenCodes() {
	closedIDs, err := s.st.ExpirePenCodes()
	if err != nil {
		s.loggerOrDefault().Warn("expire pen codes failed", "err", err)
		return
	}
	for _, id := range closedIDs {
		s.clearActivePenCodeIfID(id)
	}
}

// PenCodeStatus returns the current pen code state for an admin/owner without
// blocking behind in-flight Headscale RPCs.
func (s *Service) PenCodeStatus(a Actor) (*PenCodeView, error) {
	s.ExpirePenCodes()
	var err error
	if a, err = s.refreshActorReadOnly(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	pc, err := s.st.ActivePenCode()
	if errors.Is(err, ErrNotFound) {
		pc = nil
	} else if err != nil {
		return nil, err
	}
	view, err := s.buildPenCodeViewLocked(pc)
	if err != nil {
		return nil, err
	}
	// Re-check actor status after reading RAM plaintext so an admin demoted or
	// suspended mid-request cannot receive a pen code minted after demotion.
	if a2, aerr := s.refreshActorReadOnly(a); aerr != nil {
		return nil, aerr
	} else if !a2.IsAdmin() {
		return nil, forbidden("admins only")
	}
	return view, nil
}

// OpenPenCode opens (or atomically rotates) the pen's active pen code.
func (s *Service) OpenPenCode(a Actor, ttl time.Duration, maxUses int) (*PenCodeView, error) {
	if ttl <= 0 {
		ttl = PenCodeDefaultTTL
	}
	if ttl != time.Hour && ttl != PenCodeDefaultTTL && ttl != PenCodeMaxTTL {
		return nil, bad("pen code duration must be 1h, 24h, or 7d")
	}
	if maxUses == 0 {
		maxUses = PenCodeDefaultMaxUses
	}
	if maxUses < 1 || maxUses > PenCodeMaxUses {
		return nil, bad("max_uses must be between 1 and %d", PenCodeMaxUses)
	}

	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	if count, err := s.st.CountActiveMembers(); err != nil {
		return nil, err
	} else if count >= s.cfg.MaxMembers {
		return nil, conflictCode("network_full", "this network has reached its member limit (%d)", s.cfg.MaxMembers)
	}
	if live, openKeys, err := s.st.CountDeviceSlots(); err != nil {
		return nil, err
	} else if live+openKeys >= s.cfg.MaxDevices {
		return nil, conflictCode("network_full", "this network has reached its device limit (%d)", s.cfg.MaxDevices)
	}

	canonical, err := GeneratePenCode()
	if err != nil {
		return nil, err
	}
	hash := s.HashPenCode(canonical)
	expiresAt := s.clock().Add(ttl).Unix()
	pc, _, err := s.st.OpenPenCode(hash, s.CodeHMACKeyID(), a.memberID(), expiresAt, maxUses, a.String())
	if err != nil {
		return nil, err
	}
	s.setActivePenCode(pc.ID, canonical)
	return s.buildPenCodeViewLocked(pc)
}

// ExtendPenCode resets expires_at on the currently open, unexpired pen code
// without rotating the code.
func (s *Service) ExtendPenCode(a Actor, ttl time.Duration) (*PenCodeView, error) {
	if ttl <= 0 {
		ttl = PenCodeDefaultTTL
	}
	if ttl != time.Hour && ttl != PenCodeDefaultTTL && ttl != PenCodeMaxTTL {
		return nil, bad("pen code duration must be 1h, 24h, or 7d")
	}
	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	newExp := s.clock().Add(ttl).Unix()
	pc, err := s.st.ExtendActivePenCode(newExp, a.String())
	if errors.Is(err, ErrNotFound) {
		s.clearActivePenCode()
		return nil, missing("no open pen code")
	}
	if err != nil {
		return nil, err
	}
	return s.buildPenCodeViewLocked(pc)
}

// ClosePenCode closes the currently open pen code (idempotent) and zeroes RAM plaintext.
func (s *Service) ClosePenCode(a Actor) error {
	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	if !a.IsAdmin() {
		return forbidden("admins only")
	}
	_, err = s.st.CloseActivePenCode(a.memberID(), "manual", a.String(), "manual close")
	if err != nil {
		return err
	}
	s.clearActivePenCode()
	return nil
}

// RevokePenCodeMembers closes penCodeID (if still open) and removes every
// active/suspended plain member who joined with it, removing their devices and
// writing per-member audit entries. Members promoted to admin or owner since
// joining are skipped and reported in Skipped. Idempotent on repeat calls.
func (s *Service) RevokePenCodeMembers(ctx context.Context, a Actor, penCodeID int64) (*PenCodeRevokeReport, error) {
	if penCodeID <= 0 {
		return nil, bad("pen_code_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	if _, err := s.st.PenCodeByID(penCodeID); errors.Is(err, ErrNotFound) {
		return nil, missing("no pen code %d", penCodeID)
	} else if err != nil {
		return nil, err
	}

	closed, err := s.st.ClosePenCodeByID(penCodeID, a.memberID(), "bulk_revoke", a.String(), "closed during member revocation")
	if err != nil {
		return nil, err
	}
	if closed {
		s.clearActivePenCodeIfID(penCodeID)
	}

	members, err := s.st.MembersByPenCode(penCodeID)
	if err != nil {
		return nil, err
	}
	rep := &PenCodeRevokeReport{
		PenCodeID: penCodeID,
		Closed:    closed,
		Removed:   []string{},
		Skipped:   []string{},
	}
	reason := fmt.Sprintf("pen_code#%d leak containment", penCodeID)
	targets := make([]*store.Member, 0, len(members))
	for _, m := range members {
		if m.Role == "admin" || m.Role == "owner" || a.Is(m) {
			rep.Skipped = append(rep.Skipped, m.Handle)
			continue
		}
		targets = append(targets, m)
	}
	removed, kerr := s.kickMembersBatchLocked(ctx, a, targets, reason)
	if kerr != nil {
		return rep, kerr
	}
	rep.Removed = append(rep.Removed, removed...)
	if rep.Closed || len(rep.Removed) > 0 {
		s.st.Audit(a.String(), "pen_code.revoke_members", fmt.Sprintf("pen_code#%d", penCodeID),
			fmt.Sprintf("removed=%d skipped=%d", len(rep.Removed), len(rep.Skipped)))
	}
	return rep, nil
}

// RecordPenCodeBruteForceAlert logs and audits a pen-wide failed pen-code burst
// at most once per 5 minutes without blocking legitimate redemptions.
func (s *Service) RecordPenCodeBruteForceAlert(windowDesc string) {
	now := s.clock()
	s.penCodeMu.Lock()
	if !s.lastBruteAlertAt.IsZero() && now.Sub(s.lastBruteAlertAt) < 5*time.Minute {
		s.penCodeMu.Unlock()
		return
	}
	s.lastBruteAlertAt = now
	s.penCodeMu.Unlock()

	s.loggerOrDefault().Warn("pen code failed-attempt burst detected (alert-only; valid codes unaffected)",
		"zone", s.cfg.Zone, "window", windowDesc)
	s.st.Audit("system", "pen_code.brute_force_alert", s.cfg.Zone, "failed pen-code burst ("+windowDesc+")")
}

func (s *Service) redeemPenCode(ctx context.Context, rawToken, handle string) (*Enrolment, error) {
	rawCode := strings.TrimPrefix(rawToken, PenCodeTokenPrefix)
	canonical, ok := CanonicalizePenCode(rawCode)
	if !ok {
		return nil, invalidToken()
	}
	hash := s.HashPenCode(canonical)
	now := s.clock().Unix()
	pc, err := s.st.PenCodeByHash(hash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if !pc.IsOpenAt(now) {
		if pc.ClosedAt == nil && pc.ExpiresAt <= now {
			s.ExpirePenCodes()
		}
		return nil, invalidToken()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Abort immediately if the client/edge timed out while waiting for s.mu so
	// we never create an unreturned ghost account or burn the caller's handle.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now = s.clock().Unix()
	pc, err = s.st.PenCodeByHash(hash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if !pc.IsOpenAt(now) {
		if pc.ClosedAt == nil && pc.ExpiresAt <= now {
			s.ExpirePenCodes()
		}
		return nil, invalidToken()
	}
	// CreatedBy == nil means exclusively "opened by owner via server CLI",
	// so the creator-active check is skipped only in that CLI path.
	if pc.CreatedBy != nil {
		creator, cerr := s.st.MemberByID(*pc.CreatedBy)
		if cerr != nil || creator.Status != "active" || (creator.Role != "owner" && creator.Role != "admin") {
			return nil, invalidToken()
		}
	}

	const redeemFullMsg = "this network cannot accept new members right now"
	if count, err := s.st.CountActiveMembers(); err != nil {
		return nil, err
	} else if count >= s.cfg.MaxMembers {
		return nil, conflictCode("network_full", redeemFullMsg)
	}
	if live, openKeys, err := s.st.CountDeviceSlots(); err != nil {
		return nil, err
	} else if live+openKeys >= s.cfg.MaxDevices {
		return nil, conflictCode("network_full", redeemFullMsg)
	}

	logger := s.loggerOrDefault()
	unlock, lockErr := s.st.LockMemberFile()
	if lockErr != nil {
		return nil, fmt.Errorf("lock member file: %w", lockErr)
	}
	defer unlock()

	m, err := s.createMemberWithPenCode(ctx, handle, "member", pc.CreatedBy, &pc.ID, s.cfg.MaxMembers, nil)
	if err != nil {
		if errors.Is(err, store.ErrMemberCapReached) {
			return nil, conflictCode("network_full", redeemFullMsg)
		}
		return nil, err
	}

	keyTTL := PenCodeDeviceKeyTTL
	if s.cfg.DeviceKeyTTL > 0 && s.cfg.DeviceKeyTTL < keyTTL {
		keyTTL = s.cfg.DeviceKeyTTL
	}
	hsKey, err := s.hs.CreateKey(ctx, m.HSUserID, nil, keyTTL)
	if err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("pen code redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if derr := s.st.DeleteMember(m.ID); derr != nil {
			logger.Warn("pen code redeem rollback member failed", "member_id", m.ID, "err", derr)
		}
		return nil, err
	}

	dk := &store.DeviceKey{
		MemberID:  m.ID,
		Kind:      "personal",
		HSKeyID:   hsKey.ID,
		ExpiresAt: s.clock().Add(keyTTL).Unix(),
	}
	autoClosed, err := s.st.InsertDeviceKeyAndClaimPenCode(dk, pc.ID, s.cfg.MaxDevices, s.cfg.MaxMembers, &store.AuditRecord{
		Actor:  handle,
		Action: "pen_code.redeem",
		Target: fmt.Sprintf("pen_code#%d", pc.ID),
	})
	if err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = s.hs.ExpireKey(rbCtx, hsKey.ID)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("pen code redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if derr := s.st.DeleteMember(m.ID); derr != nil {
			logger.Warn("pen code redeem rollback member failed", "member_id", m.ID, "err", derr)
		}
		switch {
		case errors.Is(err, store.ErrDeviceCapReached):
			return nil, conflictCode("network_full", redeemFullMsg)
		case errors.Is(err, store.ErrPenCodeUnavailable):
			s.clearActivePenCodeIfID(pc.ID)
			return nil, invalidToken()
		default:
			return nil, err
		}
	}
	if autoClosed {
		s.clearActivePenCodeIfID(pc.ID)
	}
	return &Enrolment{
		Handle:         handle,
		Kind:           "personal",
		Zone:           s.cfg.Zone,
		LoginServer:    s.LoginServer(),
		AuthKey:        hsKey.Key,
		AuthKeyExpires: dk.ExpiresAt,
		Portal:         "https://home." + s.cfg.Zone,
	}, nil
}
