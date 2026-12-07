// Package usprivacyassessments is data protection assessments under the US state privacy laws for
// Laravel for Go: for processing that presents a heightened risk of harm to consumers (targeted
// advertising, sale, profiling, sensitive data), weigh the benefits against the risks (likelihood
// x impact, 1 to 3, LINDDUN threats) before and after the safeguards, approve it and review it
// periodically. Candidates lists the processing activities (laravel-go-us-privacy-notices) that
// likely need one.
package usprivacyassessments

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
	notices "github.com/jeffersongoncalves/laravel-go-us-privacy-notices"
)

// Statuses.
const (
	StatusDraft    = "draft"
	StatusApproved = "approved"
)

// Threat is a LINDDUN privacy threat category.
type Threat string

const (
	Linking        Threat = "linking"
	Identifying    Threat = "identifying"
	NonRepudiation Threat = "non_repudiation"
	Detecting      Threat = "detecting"
	DataDisclosure Threat = "data_disclosure"
	Unawareness    Threat = "unawareness"
	NonCompliance  Threat = "non_compliance"
)

// RiskLevel is low, medium or high (ordered).
type RiskLevel int

const (
	Low RiskLevel = iota + 1
	Medium
	High
)

func (l RiskLevel) String() string {
	switch l {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return ""
}

func (l RiskLevel) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Score is likelihood x impact: 6 or more is high, 3 or more medium, else low. Both go from 1 to 3.
func Score(likelihood, impact int) (RiskLevel, error) {
	if likelihood < 1 || likelihood > 3 || impact < 1 || impact > 3 {
		return 0, fmt.Errorf("usprivacyassessments: likelihood and impact go from 1 to 3, got %d x %d", likelihood, impact)
	}
	switch n := likelihood * impact; {
	case n >= 6:
		return High, nil
	case n >= 3:
		return Medium, nil
	}
	return Low, nil
}

// Risk is a risk as stored. The residual values (after the measures) default to the initial ones.
type Risk struct {
	Title              string `json:"title"`
	Threat             Threat `json:"threat,omitempty"`
	Likelihood         int    `json:"likelihood"`
	Impact             int    `json:"impact"`
	Measures           string `json:"measures,omitempty"`
	ResidualLikelihood int    `json:"residual_likelihood,omitempty"`
	ResidualImpact     int    `json:"residual_impact,omitempty"`
}

// Mitigated returns the risk with the measures taken and the likelihood and impact left after them.
func (r Risk) Mitigated(measures string, likelihood, impact int) Risk {
	r.Measures, r.ResidualLikelihood, r.ResidualImpact = measures, likelihood, impact
	return r
}

// Level is the risk before the measures.
func (r Risk) Level() (RiskLevel, error) { return Score(r.Likelihood, r.Impact) }

// ResidualLevel is the risk after the measures.
func (r Risk) ResidualLevel() (RiskLevel, error) {
	likelihood, impact := r.ResidualLikelihood, r.ResidualImpact
	if likelihood == 0 {
		likelihood = r.Likelihood
	}
	if impact == 0 {
		impact = r.Impact
	}
	return Score(likelihood, impact)
}

// Content is what an assessment says. Changing it after approval sends it back to draft.
type Content struct {
	Title                string
	ProcessingActivityID *int64
	// Description is the processing and the data it collects.
	Description string
	// Benefits to the controller, the consumer, other stakeholders and the public.
	Benefits string
	// Necessity and proportionality.
	Necessity string
	Risks     []Risk
}

// Assessment is a data protection assessment for processing that presents a heightened risk of
// harm to consumers: the benefits weighed against the risks, as mitigated by the safeguards.
type Assessment struct {
	ID    int64
	Title string
	// ProcessingActivityID is a notices.ProcessingActivity.
	ProcessingActivityID *int64
	Description          *string
	Benefits             *string
	Necessity            *string
	Risks                *db.JSON[[]Risk]
	Status               string
	ApprovedAt           *time.Time
	ApprovedBy           *string
	NextReviewAt         *time.Time
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

func (Assessment) TableName() string { return "us_privacy_assessments" }

// RiskList is the assessed risks.
func (a Assessment) RiskList() []Risk {
	if a.Risks == nil {
		return nil
	}
	return a.Risks.V
}

// HighestRisk is the highest level, after the measures (residual) or before; 0 without risks.
func (a Assessment) HighestRisk(residual bool) (RiskLevel, error) {
	var highest RiskLevel
	for _, r := range a.RiskList() {
		level, err := r.Level()
		if residual {
			level, err = r.ResidualLevel()
		}
		if err != nil {
			return 0, err
		}
		highest = max(highest, level)
	}
	return highest, nil
}

func (a Assessment) IsApproved() bool { return a.Status == StatusApproved }

// IsReviewDue reports an approved assessment past its review date.
func (a Assessment) IsReviewDue() bool {
	return a.IsApproved() && a.NextReviewAt != nil && a.NextReviewAt.Before(time.Now())
}

// Config is the review interval.
type Config struct {
	// ReviewEvery: default a year (Colorado expects a yearly review of profiling assessments);
	// US_PRIVACY_ASSESSMENTS_REVIEW_MONTHS sets it in months.
	ReviewEvery privacy.Period
}

// Package registers the us_privacy_assessments migration and us-privacy:assessments. Register
// usprivacy.New and notices.New too.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	p := &Package{configure: configure, config: Config{ReviewEvery: privacy.Years(1)}}
	for _, c := range configure {
		c(&p.config)
	}
	return p
}

// Register reads US_PRIVACY_ASSESSMENTS_REVIEW_MONTHS, adds the migration, the command and the
// service.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := Config{ReviewEvery: privacy.Years(1)}
	if months := app.Env().Int("US_PRIVACY_ASSESSMENTS_REVIEW_MONTHS", 0); months != 0 {
		cfg.ReviewEvery = privacy.Months(months)
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	app.Migrations(Migrations...)
	app.Commands(&AssessmentsCommand{})
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

func validate(risks []Risk) error {
	for _, r := range risks {
		if _, err := r.Level(); err != nil {
			return err
		}
		if _, err := r.ResidualLevel(); err != nil {
			return err
		}
	}
	return nil
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func risksOf(risks []Risk) *db.JSON[[]Risk] {
	if risks == nil {
		risks = []Risk{}
	}
	j := db.NewJSON(risks)
	return &j
}

// Draft starts an assessment, as a draft. It fails for a risk scored outside 1 to 3.
func Draft(ctx context.Context, c Content) (Assessment, error) {
	if err := validate(c.Risks); err != nil {
		return Assessment{}, err
	}
	a := Assessment{Title: c.Title, ProcessingActivityID: c.ProcessingActivityID, Description: opt(c.Description),
		Benefits: opt(c.Benefits), Necessity: opt(c.Necessity), Risks: risksOf(c.Risks), Status: StatusDraft}
	err := model.Create(ctx, &a)
	return a, err
}

// Revise replaces the content. An approved assessment goes back to draft: it must be approved again.
func Revise(ctx context.Context, a *Assessment, c Content) error {
	if err := validate(c.Risks); err != nil {
		return err
	}
	return model.Update(ctx, a, db.Values{"title": c.Title, "processing_activity_id": c.ProcessingActivityID,
		"description": opt(c.Description), "benefits": opt(c.Benefits), "necessity": opt(c.Necessity),
		"risks": risksOf(c.Risks), "status": StatusDraft, "approved_at": nil, "approved_by": nil, "next_review_at": nil})
}

// Approve approves the assessment, with the next review after ReviewEvery. It needs at least one
// assessed risk.
func (p *Package) Approve(ctx context.Context, a *Assessment, by string) error {
	if len(a.RiskList()) == 0 {
		return fmt.Errorf("usprivacyassessments: assess at least one risk before approving [%s]", a.Title)
	}
	now := date.Now(ctx).UTC()
	every := p.config.ReviewEvery
	return model.Update(ctx, a, db.Values{"status": StatusApproved, "approved_at": now, "approved_by": by,
		"next_review_at": now.AddDate(every.Years, every.Months, every.Days)})
}

// DueForReview returns the approved assessments past their review date.
func DueForReview(ctx context.Context) ([]Assessment, error) {
	return model.Query[Assessment]().WhereEq("status", StatusApproved).Where("next_review_at", "<", date.Now(ctx).UTC()).
		OrderBy("next_review_at").Get(ctx)
}

// Candidate is a processing activity without an assessment that the state laws require one for:
// targeted_advertising, sale, profiling and sensitive_data. Other processing with a heightened
// risk of harm still needs your judgment.
type Candidate struct {
	Activity notices.ProcessingActivity
	Reasons  []string
}

// Candidates lists the activities without an assessment that likely need one, by name.
func Candidates(ctx context.Context) ([]Candidate, error) {
	triggers := []struct {
		reason string
		hit    func(row map[string]string) bool
		models []string
	}{
		{reason: "targeted_advertising", hit: func(r map[string]string) bool { return r["targeted_advertising"] == "true" }},
		{reason: "sale", hit: func(r map[string]string) bool { return r["sold"] == "true" }},
		{reason: "profiling", hit: func(r map[string]string) bool { return r["profiling"] == "true" }},
		{reason: "sensitive_data", hit: func(r map[string]string) bool { return r["category"] == string(usprivacy.Sensitive) }},
	}
	for _, row := range privacy.From(ctx).Inventory() {
		for i := range triggers {
			if triggers[i].hit(row) {
				triggers[i].models = append(triggers[i].models, row["model"])
			}
		}
	}
	assessed, err := model.Query[Assessment]().WhereNotNull("processing_activity_id").Pluck[int64](ctx, "processing_activity_id")
	if err != nil {
		return nil, err
	}
	activities, err := model.Query[notices.ProcessingActivity]().OrderBy("name").Get(ctx)
	if err != nil {
		return nil, err
	}
	var found []Candidate
	for _, a := range activities {
		if slices.Contains(assessed, a.ID) {
			continue
		}
		var reasons []string
		for _, tr := range triggers {
			if slices.ContainsFunc(notices.List(a.Models), func(m string) bool { return slices.Contains(tr.models, m) }) {
				reasons = append(reasons, tr.reason)
			}
		}
		if reasons != nil {
			found = append(found, Candidate{a, reasons})
		}
	}
	return found, nil
}

// ScoredRisk is a risk with its levels.
type ScoredRisk struct {
	Risk
	Level         RiskLevel `json:"level"`
	ResidualLevel RiskLevel `json:"residual_level"`
}

// Exported is an assessment as JSON.
type Exported struct {
	Title               string       `json:"title"`
	ProcessingActivity  *string      `json:"processing_activity"`
	Description         *string      `json:"description"`
	Benefits            *string      `json:"benefits"`
	Necessity           *string      `json:"necessity"`
	Risks               []ScoredRisk `json:"risks"`
	HighestResidualRisk *RiskLevel   `json:"highest_residual_risk"`
	Status              string       `json:"status"`
	ApprovedAt          *time.Time   `json:"approved_at"`
	ApprovedBy          *string      `json:"approved_by"`
	NextReviewAt        *time.Time   `json:"next_review_at"`
}

// Export returns the assessment with each risk's level and residual level and the activity's name.
func Export(ctx context.Context, a Assessment) (Exported, error) {
	out := Exported{Title: a.Title, Description: a.Description, Benefits: a.Benefits, Necessity: a.Necessity,
		Risks: []ScoredRisk{}, Status: a.Status, ApprovedAt: a.ApprovedAt, ApprovedBy: a.ApprovedBy, NextReviewAt: a.NextReviewAt}
	if a.ProcessingActivityID != nil {
		activity, err := model.Find[notices.ProcessingActivity](ctx, *a.ProcessingActivityID)
		if err != nil && !db.IsNotFound(err) {
			return Exported{}, err
		}
		if err == nil {
			out.ProcessingActivity = &activity.Name
		}
	}
	for _, r := range a.RiskList() {
		level, err1 := r.Level()
		residual, err2 := r.ResidualLevel()
		if err := errors.Join(err1, err2); err != nil {
			return Exported{}, err
		}
		out.Risks = append(out.Risks, ScoredRisk{r, level, residual})
	}
	highest, err := a.HighestRisk(true)
	if err != nil {
		return Exported{}, err
	}
	if highest != 0 {
		out.HighestResidualRisk = &highest
	}
	return out, nil
}

// AssessmentsCommand is us-privacy:assessments [--json]: the assessments, then the activities
// still missing one.
type AssessmentsCommand struct{ json bool }

func (*AssessmentsCommand) Name() string { return "us-privacy:assessments" }
func (*AssessmentsCommand) Description() string {
	return "List the data protection assessments and the processing activities that may still need one"
}
func (c *AssessmentsCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.json, "json", false, "Print every assessment as JSON")
}
func (c *AssessmentsCommand) Run(ctx context.Context, out *console.Console) error {
	assessments, err := model.Query[Assessment]().OrderBy("title").Get(ctx)
	if err != nil {
		return err
	}
	if c.json {
		all := []Exported{}
		for _, a := range assessments {
			e, err := Export(ctx, a)
			if err != nil {
				return err
			}
			all = append(all, e)
		}
		b, err := json.MarshalIndent(all, "", "  ")
		if err != nil {
			return err
		}
		out.Line(string(b))
		return nil
	}
	for _, a := range assessments {
		due := ""
		if a.IsReviewDue() {
			due = " (review due)"
		}
		highest, err := a.HighestRisk(true)
		if err != nil {
			return err
		}
		level, next := highest.String(), "-"
		if level == "" {
			level = "-"
		}
		if a.NextReviewAt != nil {
			next = a.NextReviewAt.Format(time.DateOnly)
		}
		out.Linef("#%d %s | %s%s | %d risk(s) | highest residual %s | next review %s", a.ID, a.Title, a.Status, due,
			len(a.RiskList()), level, next)
	}
	candidates, err := Candidates(ctx)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		out.Linef("No data protection assessment for %s: %s", c.Activity.Name, strings.Join(c.Reasons, ", "))
	}
	return nil
}

// Migrations creates us_privacy_assessments; Register adds it.
var Migrations = []db.Migration{{Name: "2026_12_07_998000_create_us_privacy_assessments_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "us_privacy_assessments", func(t *schema.Blueprint) {
		t.ID()
		t.String("title")
		// notices.ProcessingActivity, no foreign key so the migration order doesn't matter.
		t.BigInteger("processing_activity_id").Nullable().Index()
		t.Text("description").Nullable()
		t.Text("benefits").Nullable()
		t.Text("necessity").Nullable()
		t.JSON("risks").Nullable()
		t.String("status").Length(10).Default("draft")
		t.Timestamp("approved_at").Nullable()
		t.String("approved_by").Nullable()
		t.Timestamp("next_review_at").Nullable().Index()
		t.Timestamps()
	})
}}}
