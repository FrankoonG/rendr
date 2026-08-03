package tier6

import (
	"reflect"
	"testing"

	"github.com/FrankoonG/rendr/regress/internal/manifest"
)

var orderedCaseIDs = []string{
	"T6.graph.compat-mode",
	"T6.peak.A-to-bulk-bond",
	"T6.peak.nested-normal-to-C",
	"T6.failover.hot-standby",
	"T6.peak.composite-normal",
	"T6.peak.bad-speed",
	"T6.peak.stale-speed",
	"T6.peak.probe-budget",
	"T6.peak.slow-peak-revert",
	"T6.peak.rx-peer-policy",
}

func TestSpecsOrdered(t *testing.T) {
	specs := Specs()
	assertRequiredSpecs(t, specs)
	if got := specIDs(specs); !reflect.DeepEqual(got, orderedCaseIDs) {
		t.Fatalf("Specs IDs = %v, want %v", got, orderedCaseIDs)
	}
}

func TestSelectCaseDefs(t *testing.T) {
	t.Run("exact", func(t *testing.T) {
		defs, err := selectCaseDefs(Options{Case: orderedCaseIDs[3]})
		if err != nil {
			t.Fatal(err)
		}
		if got := defIDs(defs); !reflect.DeepEqual(got, orderedCaseIDs[3:4]) {
			t.Fatalf("selected IDs = %v, want %v", got, orderedCaseIDs[3:4])
		}
	})

	t.Run("inclusive resume", func(t *testing.T) {
		defs, err := selectCaseDefs(Options{FromCase: orderedCaseIDs[7]})
		if err != nil {
			t.Fatal(err)
		}
		if got := defIDs(defs); !reflect.DeepEqual(got, orderedCaseIDs[7:]) {
			t.Fatalf("selected IDs = %v, want %v", got, orderedCaseIDs[7:])
		}
	})

	t.Run("missing", func(t *testing.T) {
		if _, err := selectCaseDefs(Options{Case: "T6.missing"}); err == nil {
			t.Fatal("missing exact filter succeeded")
		}
		if _, err := selectCaseDefs(Options{FromCase: "T6.missing"}); err == nil {
			t.Fatal("missing resume filter succeeded")
		}
	})
}

func specIDs(specs []manifest.Spec) []string {
	ids := make([]string, len(specs))
	for i, spec := range specs {
		ids[i] = spec.ID
	}
	return ids
}

func assertRequiredSpecs(t *testing.T, specs []manifest.Spec) {
	t.Helper()
	if err := manifest.Validate(specs); err != nil {
		t.Fatal(err)
	}
	for _, spec := range specs {
		if !spec.Mandatory || spec.Suite != manifest.SuiteNormal || spec.Budget <= 0 {
			t.Fatalf("invalid required spec: %+v", spec)
		}
	}
}

func defIDs(defs []caseDef) []string {
	ids := make([]string, len(defs))
	for i, def := range defs {
		ids[i] = def.spec.ID
	}
	return ids
}
