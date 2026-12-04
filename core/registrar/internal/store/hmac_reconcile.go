package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// CodeHMACReconcileResult reports how many unredeemable open short codes were
// expired or closed because their stored hmac_key_id no longer matches the
// pen's active code_hmac.key.
type CodeHMACReconcileResult struct {
	InvitesExpired    int64
	DeviceKeysExpired int64
	PenCodesClosed    int64
	KeyChanged        bool
}

// Total returns the total number of unredeemable open codes cleaned up.
func (r CodeHMACReconcileResult) Total() int64 {
	return r.InvitesExpired + r.DeviceKeysExpired + r.PenCodesClosed
}

// ReconcileCodeHMACKey records currentKeyID in sync_state and marks any open
// short-code rows (invites, device_keys with code_hash, pen_codes) that were
// keyed under a different HMAC key as expired/closed so they neither stay
// displayed as "open" nor consume open-code/device caps.
//
// Legacy unkeyed hmi_ invites (hmac_key_id = ”) remain redeemable and are
// never expired here. When newlyCreatedKey is true (a pre-HMAC standalone pen
// just generated code_hmac.key for the first time) or sync_state recorded a
// different previous key ID, untagged open short-code device_keys and
// pen_codes are also expired/closed because those tables cannot be redeemed
// under the new key.
func (s *Store) ReconcileCodeHMACKey(currentKeyID string, newlyCreatedKey bool) (CodeHMACReconcileResult, error) {
	var out CodeHMACReconcileResult
	if currentKeyID == "" {
		return out, nil
	}
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()

		var prevKeyID string
		if err := c.QueryRowContext(ctx, `SELECT code_hmac_key_id FROM sync_state WHERE id = 1`).Scan(&prevKeyID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rotated := prevKeyID != "" && prevKeyID != currentKeyID
		out.KeyChanged = newlyCreatedKey || rotated

		// 1. Open invites explicitly tagged with a different HMAC key ID.
		// Legacy hmi_ invites (hmac_key_id = '') stay valid.
		res, err := c.ExecContext(ctx, `UPDATE invites SET expires_at = ?
			WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
			  AND hmac_key_id != '' AND hmac_key_id != ?`, ts, ts, currentKeyID)
		if err != nil {
			return err
		}
		out.InvitesExpired, _ = res.RowsAffected()

		// 2. Open short-code device keys (code_hash IS NOT NULL).
		if out.KeyChanged {
			res, err = c.ExecContext(ctx, `UPDATE device_keys SET expires_at = ?
				WHERE code_hash IS NOT NULL AND code_redeemed_at IS NULL
				  AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
				  AND hmac_key_id != ?`, ts, ts, currentKeyID)
		} else {
			res, err = c.ExecContext(ctx, `UPDATE device_keys SET expires_at = ?
				WHERE code_hash IS NOT NULL AND code_redeemed_at IS NULL
				  AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
				  AND hmac_key_id != '' AND hmac_key_id != ?`, ts, ts, currentKeyID)
		}
		if err != nil {
			return err
		}
		out.DeviceKeysExpired, _ = res.RowsAffected()

		// 3. Open pen codes.
		var openID int64
		var pcErr error
		if out.KeyChanged {
			pcErr = c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL AND hmac_key_id != ?`, currentKeyID).Scan(&openID)
		} else {
			pcErr = c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL AND hmac_key_id != '' AND hmac_key_id != ?`, currentKeyID).Scan(&openID)
		}
		if pcErr == nil {
			pcRes, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = 'key_rotated' WHERE id = ? AND closed_at IS NULL`, ts, openID)
			if err != nil {
				return err
			}
			if n, _ := pcRes.RowsAffected(); n > 0 {
				out.PenCodesClosed = n
				if err := insertAuditTx(ctx, c, ts, AuditRecord{
					Actor:  "system",
					Action: "pen_code.auto_close",
					Target: fmt.Sprintf("pen_code#%d", openID),
					Detail: "key_rotated",
				}); err != nil {
					return err
				}
			}
		} else if !errors.Is(pcErr, sql.ErrNoRows) && !isMissingTableErr(pcErr) {
			return pcErr
		}

		if out.Total() > 0 {
			if err := insertAuditTx(ctx, c, ts, AuditRecord{
				Actor:  "system",
				Action: "code_hmac.reconcile",
				Target: "code_hmac",
				Detail: fmt.Sprintf("invites=%d device_keys=%d pen_codes=%d", out.InvitesExpired, out.DeviceKeysExpired, out.PenCodesClosed),
			}); err != nil {
				return err
			}
		}

		if prevKeyID != currentKeyID {
			if _, err := c.ExecContext(ctx, `UPDATE sync_state SET code_hmac_key_id = ? WHERE id = 1`, currentKeyID); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}
