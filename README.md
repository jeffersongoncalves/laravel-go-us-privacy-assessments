![Laravel Go US Privacy Assessments](banners/laravel-go-us-privacy-assessments.png)

# Laravel Go US Privacy Assessments

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-us-privacy-assessments?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy-assessments/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-us-privacy-assessments/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy-assessments/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-us-privacy-assessments?style=flat-square)](LICENSE.md)

Data protection assessments under the US state privacy laws for [Laravel for Go](https://go.laravel.com): for processing that presents a heightened risk of harm to consumers (targeted advertising, sale of personal data, profiling, sensitive data), weigh the benefits to the business, the consumer and the public against the risks, scored likelihood x impact (1 to 3, LINDDUN threats) before and after the safeguards. Approve it, review it periodically, and let `Candidates` list the [laravel-go-us-privacy-notices](https://github.com/jeffersongoncalves/laravel-go-us-privacy-notices) processing activities that likely still need one.

Go port of [jeffersongoncalves/laravel-us-privacy-assessments](https://github.com/jeffersongoncalves/laravel-us-privacy-assessments).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-us-privacy-assessments
```

Register it next to `usprivacy.New` and `notices.New`. It adds the `us_privacy_assessments` migration and `us-privacy:assessments`.

```go
import (
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
	notices "github.com/jeffersongoncalves/laravel-go-us-privacy-notices"
	assessments "github.com/jeffersongoncalves/laravel-go-us-privacy-assessments"
)

laravel.Options{
	Packages: []laravel.Package{
		usprivacy.New(func(cfg *usprivacy.Config) { cfg.Models = models }),
		notices.New(),
		assessments.New(),
	},
}
```

| Env | Default | |
|---|---|---|
| `US_PRIVACY_ASSESSMENTS_REVIEW_MONTHS` | `12` | Months between approval and the next review |

## Usage

```go
dpa, _ := assessments.Draft(ctx, assessments.Content{
	Title: "Precise location", ProcessingActivityID: &delivery.ID,
	Benefits: "Faster deliveries", Necessity: "Needed to deliver",
	Risks: []assessments.Risk{
		assessments.Risk{Title: "Location leak", Threat: assessments.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Coarse location after delivery", 1, 3),
	},
})

dpa.HighestRisk(true)                                 // medium, after the safeguards
assessments.From(ctx).Approve(ctx, &dpa, "Privacy team") // next review in a year
assessments.Revise(ctx, &dpa, content)                // back to draft
assessments.DueForReview(ctx)
assessments.Candidates(ctx)                           // activities with targeted_advertising, sale, profiling, sensitive_data
assessments.Export(ctx, dpa)                          // JSON with each risk's level
```

```bash
go run . us-privacy:assessments [--json]
```

Errors come back as `error` (risk scores outside 1 to 3, approving without risks, query errors).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
