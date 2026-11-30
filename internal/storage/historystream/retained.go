package historystream

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
)

// RetainedImageDigest seals the physical changeset and version bytes visible at
// a pinned revision. Each query must return key, 20-digit decimal revision,
// and raw bytes ordered by key then numeric revision. Changesets have an empty key.
func RetainedImageDigest(ctx context.Context, tx *sql.Tx, at, changesets, versions string) (string, error) {
	hash := sha256.New()
	frame := func(value []byte) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		hash.Write(size[:])
		hash.Write(value)
	}
	for _, section := range []struct{ name, query string }{
		{"changesets", changesets}, {"versions", versions},
	} {
		frame([]byte(section.name))
		rows, err := tx.QueryContext(ctx, section.query, at)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var key, revision, raw sql.RawBytes
			if err := rows.Scan(&key, &revision, &raw); err != nil {
				rows.Close()
				return "", err
			}
			frame(key)
			frame(revision)
			frame(raw)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", err
		}
		if err := rows.Close(); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
