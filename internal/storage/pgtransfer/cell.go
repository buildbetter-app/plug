package pgtransfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"strconv"
	"time"
	"unicode/utf8"
)

// colKind is the logical type of one canonical column. Both engines convert
// their native values into the same canonical bytes, so SQLite padded-text
// revisions, PostgreSQL numeric values, BLOB and bytea payloads compare equal.
type colKind int

const (
	kBytes colKind = iota // BLOB, bytea, and opaque TEXT keys: raw bytes
	kText                 // valid UTF-8 text without NUL
	kNum                  // unsigned 64-bit decimal, no padding
	kBool                 // 1 or 0
	kTime                 // microseconds since the Unix epoch, decimal
	kJSON                 // normalized JSON text
)

type colSpec struct {
	name     string
	kind     colKind
	nullable bool
}

// cell is one canonical value. A null cell is distinct from an empty value.
type cell struct {
	null bool
	b    []byte
}

type row []cell

func nullCell() cell { return cell{null: true} }
func bytesCell(b []byte) cell {
	if b == nil {
		b = []byte{}
	}
	return cell{b: b}
}
func textCell(s string) cell      { return cell{b: []byte(s)} }
func numCell(n uint64) cell       { return cell{b: strconv.AppendUint(nil, n, 10)} }
func timeMicroCell(us int64) cell { return cell{b: strconv.AppendInt(nil, us, 10)} }
func boolCell(v bool) cell {
	if v {
		return cell{b: []byte{'1'}}
	}
	return cell{b: []byte{'0'}}
}

// parseUnsigned accepts SQLite's fixed-width decimal text and PostgreSQL's
// unpadded numeric text; both denote the same uint64.
func parseUnsigned(raw []byte) (uint64, error) {
	if len(raw) == 0 {
		return 0, fmt.Errorf("empty decimal")
	}
	return strconv.ParseUint(string(raw), 10, 64)
}

func rawBytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case string:
		return []byte(x), nil
	}
	return nil, fmt.Errorf("unexpected %T for a byte column", v)
}

func rawUint(v any) (uint64, error) {
	switch x := v.(type) {
	case int64:
		if x < 0 {
			return 0, fmt.Errorf("negative counter %d", x)
		}
		return uint64(x), nil
	case []byte:
		return parseUnsigned(x)
	case string:
		return parseUnsigned([]byte(x))
	}
	return 0, fmt.Errorf("unexpected %T for a counter column", v)
}

func rawBool(v any) (bool, error) {
	switch x := v.(type) {
	case bool:
		return x, nil
	case int64:
		if x == 0 || x == 1 {
			return x == 1, nil
		}
	}
	return false, fmt.Errorf("unexpected %v for a boolean column", v)
}

func rawMicros(v any) (int64, error) {
	switch x := v.(type) {
	case time.Time:
		return x.UnixMicro(), nil
	case int64:
		return x, nil
	}
	return 0, fmt.Errorf("unexpected %T for a time column", v)
}

// normalizeJSON gives a PostgreSQL jsonb text value and the value computed by
// this package one comparable spelling: sorted object keys, no whitespace.
func normalizeJSON(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func validText(b []byte) bool {
	return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
}

// convertCell converts one scanned engine value into its canonical cell. Both
// engines scan into any, so the same code reads SQLite and PostgreSQL rows.
func convertCell(c colSpec, v any) (cell, error) {
	if v == nil {
		if !c.nullable {
			return cell{}, fmt.Errorf("column %s is NULL", c.name)
		}
		return nullCell(), nil
	}
	switch c.kind {
	case kBytes:
		b, err := rawBytes(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		return bytesCell(bytes.Clone(b)), nil
	case kText:
		b, err := rawBytes(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		if !validText(b) {
			return cell{}, fmt.Errorf("column %s is not valid PostgreSQL text", c.name)
		}
		return textCell(string(b)), nil
	case kNum:
		n, err := rawUint(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		return numCell(n), nil
	case kBool:
		b, err := rawBool(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		return boolCell(b), nil
	case kTime:
		us, err := rawMicros(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		return timeMicroCell(us), nil
	case kJSON:
		b, err := rawBytes(v)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		norm, err := normalizeJSON(b)
		if err != nil {
			return cell{}, fmt.Errorf("column %s: %w", c.name, err)
		}
		return cell{b: norm}, nil
	}
	return cell{}, fmt.Errorf("column %s has an unknown kind", c.name)
}

func genericConvert(cols []colSpec) func([]any) (row, error) {
	return func(raw []any) (row, error) {
		if len(raw) != len(cols) {
			return nil, fmt.Errorf("scanned %d columns, want %d", len(raw), len(cols))
		}
		out := make(row, len(cols))
		for i, c := range cols {
			v, err := convertCell(c, raw[i])
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	}
}

func (r row) size() int {
	n := 16
	for _, c := range r {
		n += len(c.b) + 8
	}
	return n
}

// accumulator folds canonical rows into an order-independent multiset digest.
// Each row hashes to a SHA-256 over its length-prefixed cells. The plane sum is
// the 256-bit modular sum of those hashes, so the digest does not depend on row
// order, which differs between engines and collations. The plane digest is the
// SHA-256 of the plane name, the row count and that sum.
type accumulator struct {
	plane string
	count uint64
	sum   [4]uint64
}

func newAccumulator(plane string) *accumulator { return &accumulator{plane: plane} }

func rowDigest(plane string, r row) [32]byte {
	h := sha256.New()
	var scratch [binary.MaxVarintLen64]byte
	write := func(b []byte) {
		n := binary.PutUvarint(scratch[:], uint64(len(b)))
		h.Write(scratch[:n])
		h.Write(b)
	}
	write([]byte(plane))
	n := binary.PutUvarint(scratch[:], uint64(len(r)))
	h.Write(scratch[:n])
	for _, c := range r {
		if c.null {
			h.Write([]byte{0})
			continue
		}
		h.Write([]byte{1})
		write(c.b)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (a *accumulator) add(r row) {
	d := rowDigest(a.plane, r)
	var carry uint64
	for i := 3; i >= 0; i-- {
		limb := binary.BigEndian.Uint64(d[i*8 : (i+1)*8])
		a.sum[i], carry = bits.Add64(a.sum[i], limb, carry)
	}
	a.count++
}

func (a *accumulator) digest() string {
	h := sha256.New()
	h.Write([]byte("plug.pgtransfer.plane/v1\x00"))
	h.Write([]byte(a.plane))
	h.Write([]byte{0})
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], a.count)
	h.Write(buf[:])
	for _, limb := range a.sum {
		binary.BigEndian.PutUint64(buf[:], limb)
		h.Write(buf[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
