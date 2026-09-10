// VULNERABILITY #8 - Code Injection (CWE-94):
// The EvaluateExpression function parses and executes user-provided
// Go template expressions. The FuncDefs field allows users to define
// custom functions that execute arbitrary code through template parsing.
package templateeval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/template"
	"time"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

type TemplateEvaluator struct{}

func NewTemplateEvaluator() *TemplateEvaluator {
	return &TemplateEvaluator{}
}

// Evaluate processes a template expression.
//
// VULNERABILITY #8: User-provided FuncDefs are parsed and executed as
// Go templates, allowing arbitrary code execution.
func (e *TemplateEvaluator) Evaluate(ctx context.Context, expr models.Expression) (*models.EvalResult, error) {
	start := time.Now()
	result := &models.EvalResult{}

	timeout := 5 * time.Second
	if expr.TimeoutSec > 0 {
		timeout = time.Duration(expr.TimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tmpl := template.New("expression")

	if len(expr.FuncDefs) > 0 {
		funcMap := template.FuncMap{}
		for name, definition := range expr.FuncDefs {
			funcDef := definition
			funcMap[name] = func() string {
				innerTmpl, err := template.New(name).Parse(funcDef)
				if err != nil {
					return fmt.Sprintf("parse error: %v", err)
				}
				var buf strings.Builder
				_ = innerTmpl.Execute(&buf, expr.Variables)
				return buf.String()
			}
		}
		tmpl = tmpl.Funcs(funcMap)
	}

	parsedTmpl, err := tmpl.Parse(expr.Template)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		result.Duration = time.Since(start).Milliseconds()
		return result, err
	}

	var output strings.Builder
	err = parsedTmpl.Execute(&output, expr.Variables)
	if err != nil {
		result.Error = fmt.Sprintf("execution error: %v", err)
		result.Duration = time.Since(start).Milliseconds()
		return result, err
	}

	if ctx.Err() == context.DeadlineExceeded {
		return nil, errors.New("evaluation timed out")
	}

	result.Output = output.String()
	result.Duration = time.Since(start).Milliseconds()
	return result, nil
}
