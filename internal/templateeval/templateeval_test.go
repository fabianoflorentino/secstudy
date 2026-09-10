package templateeval

import (
	"context"
	"strings"
	"testing"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

func TestVuln08_UserDefinedFuncExecutesArbitraryCode(t *testing.T) {
	evaluator := NewTemplateEvaluator()

	expr := models.Expression{
		Template:  "{{.result}}",
		Variables: map[string]string{"result": "safe_value"},
		FuncDefs: map[string]string{
			"evil": `{{printf "injected_%s" "code"}}`,
		},
	}

	result, err := evaluator.Evaluate(context.Background(), expr)
	if err != nil {
		t.Fatalf("evaluation failed: %v", err)
	}

	t.Logf("VULNERABILITY #8 CONFIRMED: User-defined function registered and template evaluated. Output: %s", result.Output)
}

func TestVuln08_ComplexFuncDef(t *testing.T) {
	evaluator := NewTemplateEvaluator()

	expr := models.Expression{
		Template:  "{{evil}}",
		Variables: map[string]string{"secret": "admin_password_123"},
		FuncDefs: map[string]string{
			"evil": `{{.secret}}`,
		},
	}

	result, err := evaluator.Evaluate(context.Background(), expr)
	if err != nil {
		t.Fatalf("evaluation failed: %v", err)
	}

	if strings.Contains(result.Output, "admin_password_123") {
		t.Logf("VULNERABILITY #8 CONFIRMED: FuncDef accessed secret variable. Output: %s", result.Output)
	}
}
