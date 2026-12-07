package usprivacyassessments_test

import (
	"encoding/json"
	"slices"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
	assessments "github.com/jeffersongoncalves/laravel-go-us-privacy-assessments"
	notices "github.com/jeffersongoncalves/laravel-go-us-privacy-notices"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestScoresRisks(t *testing.T) {
	for _, c := range []struct {
		l, i int
		want assessments.RiskLevel
	}{{1, 2, assessments.Low}, {3, 1, assessments.Medium}, {2, 3, assessments.High}} {
		if got := must(assessments.Score(c.l, c.i)); got != c.want {
			t.Errorf("%d x %d = %s", c.l, c.i, got)
		}
	}
	if _, err := assessments.Score(4, 1); err == nil {
		t.Error("4 is out of range")
	}
}

func TestAssessmentLifecycleAndCandidates(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			usprivacy.New(func(cfg *usprivacy.Config) {
				cfg.Models = []privacy.Model{
					{Name: "Customer", Table: "customers", Fields: []privacy.Field{
						usprivacy.Describe(privacy.Field{Column: "location"}, usprivacy.Details{SensitiveType: usprivacy.PreciseGeolocation}),
					}},
					{Name: "Visitor", Table: "visitors", Fields: []privacy.Field{
						usprivacy.Describe(privacy.Field{Column: "ad_id"}, usprivacy.Details{TargetedAdvertising: true, Sold: true}),
						usprivacy.Describe(privacy.Field{Column: "score"}, usprivacy.Details{Profiling: true}),
					}},
				}
			}),
			notices.New(),
			assessments.New(func(cfg *assessments.Config) { cfg.ReviewEvery = privacy.Days(-1) }),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	a := assessments.From(ctx)

	delivery := must(notices.Add(ctx, notices.Activity{Name: "Delivery", Purpose: "Deliver orders", Models: []string{"Customer"}}))
	must(notices.Add(ctx, notices.Activity{Name: "Ads", Purpose: "Targeted advertising", Models: []string{"Visitor"}}))
	must(notices.Add(ctx, notices.Activity{Name: "Billing", Purpose: "Invoices"}))

	found := must(assessments.Candidates(ctx))
	if len(found) != 2 || found[0].Activity.Name != "Ads" ||
		!slices.Equal(found[0].Reasons, []string{"targeted_advertising", "sale", "profiling"}) ||
		found[1].Activity.Name != "Delivery" || !slices.Equal(found[1].Reasons, []string{"sensitive_data"}) {
		t.Fatalf("candidates = %+v", found)
	}

	content := assessments.Content{Title: "Precise location", ProcessingActivityID: &delivery.ID, Benefits: "Faster deliveries"}
	dpa := must(assessments.Draft(ctx, content))
	if a.Approve(ctx, &dpa, "Privacy team") == nil {
		t.Error("no risks yet")
	}
	bad := content
	bad.Risks = []assessments.Risk{{Title: "x", Likelihood: 0, Impact: 1}}
	if _, err := assessments.Draft(ctx, bad); err == nil {
		t.Error("likelihood 0")
	}

	content.Risks = []assessments.Risk{
		assessments.Risk{Title: "Location leak", Threat: assessments.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Coarse location after delivery", 1, 3),
	}
	ok(t, assessments.Revise(ctx, &dpa, content))
	if must(dpa.HighestRisk(false)) != assessments.High || must(dpa.HighestRisk(true)) != assessments.Medium {
		t.Error("highest risk")
	}

	ok(t, a.Approve(ctx, &dpa, "Privacy team"))
	if !dpa.IsApproved() || len(must(assessments.DueForReview(ctx))) != 1 {
		t.Error("approved, review interval of -1 day")
	}
	if n := len(must(assessments.Candidates(ctx))); n != 1 {
		t.Errorf("candidates = %d: delivery is assessed now", n)
	}

	var exported map[string]any
	ok(t, json.Unmarshal(must(json.Marshal(must(assessments.Export(ctx, dpa)))), &exported))
	risk := exported["risks"].([]any)[0].(map[string]any)
	if exported["processing_activity"] != "Delivery" || exported["benefits"] != "Faster deliveries" ||
		risk["level"] != "high" || exported["highest_residual_risk"] != "medium" {
		t.Errorf("exported = %v", exported)
	}
	client.Command("us-privacy:assessments").AssertSuccessful().
		AssertOutputContains("Precise location | approved (review due) | 1 risk(s) | highest residual medium").
		AssertOutputContains("No data protection assessment for Ads: targeted_advertising, sale, profiling")

	content.Necessity = "Needed to deliver"
	ok(t, assessments.Revise(ctx, &dpa, content))
	if dpa.IsApproved() || dpa.ApprovedBy != nil {
		t.Errorf("edits send it back to draft: %+v", dpa)
	}
}
