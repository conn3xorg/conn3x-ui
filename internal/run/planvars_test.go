// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

func TestPlanVarEnv(t *testing.T) {
	p := store.Project{Name: "web", PlanVars: "app_version\nmaintenance\nLD_PRELOAD"}
	env, err := PlanVarEnv(p, map[string]string{"maintenance": "true", "app_version": "1.4.2", "LD_PRELOAD": ""})
	if err != nil || !slices.Equal(env, []string{"TF_VAR_app_version=1.4.2", "TF_VAR_maintenance=true"}) {
		t.Errorf("env %q, %v", env, err)
	}
	// Even a listed name that looks reserved only ever comes out as TF_VAR_.
	if env, _ := PlanVarEnv(p, map[string]string{"LD_PRELOAD": "/x.so"}); !slices.Equal(env, []string{"TF_VAR_LD_PRELOAD=/x.so"}) {
		t.Errorf("env %q", env)
	}
	if env, err := PlanVarEnv(p, nil); err != nil || env != nil {
		t.Errorf("no vars: %q, %v", env, err)
	}
	for what, vars := range map[string]map[string]string{
		"not on the list": {"allowed_cidrs": "0.0.0.0/0"},
		"PATH":            {"PATH": "/tmp"},
		"name with =":     {"app_version=x": "y"},
		"newline":         {"app_version": "1\nTF_VAR_x=y"},
		"NUL":             {"app_version": "1\x00"},
		"too long":        {"app_version": strings.Repeat("9", MaxPlanVar+1)},
	} {
		if env, err := PlanVarEnv(p, vars); !errors.Is(err, ErrPlanVar) || env != nil {
			t.Errorf("%s: %q, %v", what, env, err)
		}
	}
	if _, err := PlanVarEnv(p, map[string]string{"app_version": strings.Repeat("9", MaxPlanVar)}); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// A bad name in a stored list isn't honoured.
	if _, err := PlanVarEnv(store.Project{PlanVars: "a=b"}, map[string]string{"a=b": "c"}); err == nil {
		t.Error("a stored name that isn't an identifier was used")
	}
}

func TestValidatePlanVar(t *testing.T) {
	for _, ok := range []string{"app_version", "_x", "a-b", "A1"} {
		if err := ValidatePlanVar(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1a", "-a", "a b", "a=b", "a.b", "a\n", strings.Repeat("a", 65)} {
		if ValidatePlanVar(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
