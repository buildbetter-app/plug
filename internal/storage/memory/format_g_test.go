package memory

import (
	"context"
	"errors"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestDriverOpenFormatGOptions(t *testing.T) {
	ctx := context.Background()
	store, err := (Driver{}).Open(ctx, driver.Config{
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open memory with format_edition=G: %v", err)
	}
	defer store.Close()

	if _, err := store.Meta(ctx); err != nil {
		t.Fatalf("meta on format G memory store: %v", err)
	}

	cases := []struct {
		name string
		cfg  driver.Config
	}{
		{name: "unknown option", cfg: driver.Config{Options: map[string]any{"unknown": "x"}}},
		{name: "invalid format_edition value", cfg: driver.Config{Options: map[string]any{gedition.OptionFormatEdition: "I"}}},
		{name: "non-string format_edition", cfg: driver.Config{Options: map[string]any{gedition.OptionFormatEdition: 5}}},
		{name: "unsupported DSN", cfg: driver.Config{DSN: "/tmp/file.db", Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := (Driver{}).Open(ctx, tc.cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("expected error for %s", tc.name)
			}
			if !errors.Is(err, driver.ErrUnsupported) {
				t.Fatalf("expected ErrUnsupported, got %v", err)
			}
		})
	}
}
