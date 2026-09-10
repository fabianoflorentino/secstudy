# Vulnerability #8 — Code Injection

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-94 — Improper Control of Generation of Code ('Code Injection') |
| **Severity** | **Critical** (arbitrary code execution) |
| **Project file** | `internal/templateeval/templateeval.go` |
| **Function** | `Evaluate` — lines 28–80 |
| **Endpoint** | `POST /api/evaluate` → `EvaluateHandler` (`internal/handler/handler.go:200`) |
| **Related test** | `internal/templateeval/templateeval_test.go:11` (`TestVuln08_*`) |

---

## 1. What it is

**Code Injection** occurs when user-controlled data is interpreted as
**executable code** in the application context.

The service evaluates **user-provided template expressions**. The `FuncDefs`
field allows the user to **define custom functions**, which are parsed and
executed as Go templates:

```go
for name, definition := range expr.FuncDefs {
	funcMap[name] = func() string {
		innerTmpl, err := template.New(name).Parse(funcDef)
		// ...
		innerTmpl.Execute(&buf, expr.Variables)
		return buf.String()
	}
}
tmpl = tmpl.Funcs(funcMap)
```

An attacker can inject templates capable of **executing arbitrary code**
(accessing internal variables, `printf`, template-engine functions), reading
data, or exploiting the application environment.

---

## 2. Impact

- **Arbitrary code execution** inside the application process.
- Exfiltration of **sensitive variables** and context data
  (confirmed by `TestVuln08_ComplexFuncDef`).
- Potential escalation to RCE (depending on what the template can invoke).

---

## 3. Vulnerable Code (in the project)

`internal/templateeval/templateeval.go:41-56`:

```go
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
```

The vulnerable model `models.Expression` (`internal/models/models.go:54-59`)
exposes `FuncDefs map[string]string` to the JSON payload.

---

## 4. How to Fix

### 4.1 Do not execute user-provided code

Remove support for `FuncDefs` (client-defined custom functions), or strictly
limit execution to a **whitelist** of safe functions:

```go
var safeFuncs = template.FuncMap{
	"upper": strings.ToUpper,
	"lower": strings.ToLower,
	"trim":  strings.TrimSpace,
}

tmpl := template.New("expression").Funcs(safeFuncs)
```

### 4.2 Validate and neutralize the input

- Reject payloads with a non-empty `FuncDefs` (server-side configuration only).
- Validate the size and format of the expression (byte limit, no metaprogramming).
- If templates are needed, use **`html/template`** (automatic escaping for HTML
  contexts) with whitelisted functions.

### 4.3 Isolate the execution

- Run in a **sandbox** / isolated process with CPU, memory, and timeout limits
  (the project already applies `context.WithTimeout` — `templateeval.go:36-37`).
- Do not expose sensitive variables (`expr.Variables`) to unauthorized areas.

---

## 5. Summary / Checklist

- [ ] Remove or block user-controlled `FuncDefs`.
- [ ] Use only **whitelisted functions** in the template engine.
- [ ] Apply timeouts, resource limits, and input sanitization.
- [ ] Prefer `html/template` when output is rendered as HTML.