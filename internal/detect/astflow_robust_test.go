package detect

import (
	"math/rand"
	"strings"
	"testing"
)

func TestFlowParserRobustness(t *testing.T) {
	engine, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	rules := engine.text
	alphabet := []string{
		"function", "def", "return", "if", "else", "for", "while", "class", "{", "}", "(", ")",
		"[", "]", ";", ":", ",", ".", "=", "==", "=>", "+", "-", "*", "/", "'", "\"", "`", "\\",
		"#", "//", "/*", "*/", "\n", " ", "$", "@", "eval", "exec", "system", "cp.exec", "os.system",
		"req.query.x", "request.args", "$_POST", "input()", "code", "x", "0", "\x00", "\xff",
	}
	rng := rand.New(rand.NewSource(20261231))
	for _, language := range []string{"php", "javascript", "typescript", "python"} {
		for iteration := 0; iteration < 300; iteration++ {
			var builder strings.Builder
			for token := 0; token < 120; token++ {
				builder.WriteString(alphabet[rng.Intn(len(alphabet))])
			}
			source := builder.String()
			analyzeFlow(language, source, rules, 0, func(rule rule, member, line int) {})
		}
	}
	for _, language := range []string{"php", "javascript", "python"} {
		open, close := "{", "}"
		if language == "python" {
			open, close = "(", ")"
		}
		deep := strings.Repeat(open, 500) + "eval(x)" + strings.Repeat(close, 500)
		analyzeFlow(language, deep, rules, 0, func(rule rule, member, line int) {})
	}
}

func FuzzAnalyzeFlow(f *testing.F) {
	engine, err := Default()
	if err != nil {
		f.Fatal(err)
	}
	rules := engine.text
	f.Add("javascript", "function run(code) { eval(code); }\nconst c = req.body.cmd;\nrun(c);")
	f.Add("php", "<?php function run($code) { eval($code); }\n$c = $_POST['c'];\nrun($c);")
	f.Add("python", "def run(code):\n    eval(code)\n\nc = input()\nrun(c)\n")
	f.Fuzz(func(t *testing.T, language, source string) {
		switch language {
		case "php", "javascript", "typescript", "python":
		default:
			return
		}
		if len(source) > maxFlowBytes {
			source = source[:maxFlowBytes]
		}
		analyzeFlow(language, source, rules, 0, func(rule rule, member, line int) {})
	})
}
