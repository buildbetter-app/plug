package driver

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// An inner scope binding must not hide an outer publication fence: both run,
// outer first, and an outer refusal stops before the inner callback.
func TestWorkflowScopeAuthorityCallbacksCompose(t *testing.T) {
	var calls []string
	outer := func(context.Context) error { calls = append(calls, "outer"); return nil }
	inner := func(context.Context) error { calls = append(calls, "inner"); return nil }
	ctx := WithWorkflowScopeAuthority(context.Background(), outer)
	ctx = WithWorkflowScopeAuthority(ctx, inner)
	if err := ValidateWorkflowScopeAuthority(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"outer", "inner"}) {
		t.Fatalf("calls = %v, want outer then inner", calls)
	}

	calls = nil
	refused := errors.New("outer fence refused")
	ctx = WithWorkflowScopeAuthority(context.Background(), func(context.Context) error { calls = append(calls, "outer"); return refused })
	ctx = WithWorkflowScopeAuthority(ctx, inner)
	if err := ValidateWorkflowScopeAuthority(ctx); !errors.Is(err, refused) {
		t.Fatalf("err = %v, want the outer refusal", err)
	}
	if !reflect.DeepEqual(calls, []string{"outer"}) {
		t.Fatalf("calls = %v, want only the refusing outer callback", calls)
	}

	calls = nil
	ctx = WithWorkflowScopeAuthority(WithWorkflowScopeAuthority(context.Background(), outer), nil)
	if err := ValidateWorkflowScopeAuthority(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"outer"}) {
		t.Fatalf("a nil binding cleared the outer callback: calls = %v", calls)
	}
	if err := ValidateWorkflowScopeAuthority(context.Background()); err != nil {
		t.Fatalf("no callback must validate: %v", err)
	}
}

// BindWorkflowScopeFence composes with an outer callback in the same way.
func TestBindWorkflowScopeFenceKeepsOuterAuthority(t *testing.T) {
	var calls []string
	ctx := WithWorkflowScopeAuthority(context.Background(), func(context.Context) error { calls = append(calls, "outer"); return nil })
	ctx, err := BindWorkflowScopeFence(ctx, CoreSnapshotExpectation{}, map[string]uint64{}, func(context.Context) error { calls = append(calls, "scope"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateWorkflowScopeAuthority(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"outer", "scope"}) {
		t.Fatalf("calls = %v, want outer then scope", calls)
	}
}
