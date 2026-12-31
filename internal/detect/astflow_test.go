package detect

import (
	"slices"
	"testing"
)

func TestBoundedStructuralDataflow(t *testing.T) {
	tests := []struct {
		name, file, source, rule string
		want                     bool
	}{
		{"js function parameter sink", "run.mjs",
			"function run(code) {\n  eval(code);\n}\nconst c = req.body.cmd;\nrun(c);\n",
			"javascript.tainted-sink", true},
		{"js function return flow", "pick.mjs",
			"function pick(x) {\n  return x;\n}\nconst c = req.body.cmd;\nconst d = pick(c);\neval(d);\n",
			"javascript.tainted-sink", true},
		{"js destructuring", "destructure.js",
			"const { code } = req.body;\neval(code);\n",
			"javascript.tainted-sink", true},
		{"js chained assignment", "chain.js",
			"let a = 0;\nlet b = 0;\na = b = req.query.cmd;\neval(b);\n",
			"javascript.tainted-sink", true},
		{"js sanitizer call clears taint", "safe.mjs",
			"const code = Number(req.body.id);\nconst x = 1;\nconst y = 2;\nconst z = 3;\neval(code);\n",
			"javascript.tainted-sink", false},
		{"js string literal is not a source", "literal.mjs",
			"const code = 'eval(req.body)';\nconst x = 1;\nconst y = 2;\nconst z = 3;\neval(code);\n",
			"javascript.tainted-sink", false},
		{"js property name does not alias tainted variable", "property.mjs",
			"const code = req.body.code;\nconst obj = {};\nconst x = obj.code;\nconst y = 1;\nconst z = 2;\neval(x);\n",
			"javascript.tainted-sink", false},
		{"js regexp exec is not a process sink", "regexp-exec.mjs",
			"const match = /^[a-z]+$/.exec(req.query.name);\n",
			"javascript.tainted-sink", false},
		{"js child_process exec with taint", "cp.mjs",
			"const cmd = req.query.cmd;\ncp.exec(cmd);\n",
			"javascript.tainted-sink", true},
		{"php function parameter sink", "run.php",
			"<?php\nfunction run($code) {\n  eval($code);\n}\n$c = $_POST['c'];\nrun($c);\n",
			"php.tainted-sink", true},
		{"php cast sanitizer", "cast.php",
			"<?php\n$c = (int) $_GET['id'];\n$x = 1;\n$y = 2;\n$z = 3;\nsystem($c);\n",
			"php.tainted-sink", false},
		{"php string literal source ignored", "literal.php",
			"<?php\n$c = '$_GET[id]';\n$x = 1;\n$y = 2;\n$z = 3;\nsystem($c);\n",
			"php.tainted-sink", false},
		{"python function parameter sink", "run.py",
			"def run(code):\n    eval(code)\n\nc = request.args['c']\nrun(c)\n",
			"python.tainted-sink", true},
		{"python function return flow", "pick.py",
			"def pick(x):\n    return x\n\nc = input()\nd = pick(c)\nexec(d)\n",
			"python.tainted-sink", true},
		{"python destructuring", "destructure.py",
			"a, b = request.form['x'], 1\nexec(b)\n",
			"python.tainted-sink", true},
		{"python sanitizer clears taint", "safe.py",
			"c = int(input())\nx = 1\ny = 2\nd = 3\nexec(c)\n",
			"python.tainted-sink", false},
		{"python string literal source ignored", "literal.py",
			"c = 'input()'\nx = 1\ny = 2\nd = 3\nexec(c)\n",
			"python.tainted-sink", false},
		{"python subprocess list args is safe", "subprocess-list.py",
			"subprocess.run(['ls', request.args['d']])\n",
			"python.tainted-sink", false},
		{"python subprocess shell true with taint", "subprocess-shell.py",
			"cmd = request.args['d']\nsubprocess.run(cmd, shell=True)\n",
			"python.tainted-sink", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids := ruleIDs(analyzeFixture(t, tt.file, tt.source, "text/plain"))
			if slices.Contains(ids, tt.rule) != tt.want {
				t.Fatalf("rule %s present=%v, want %v; findings=%v", tt.rule, slices.Contains(ids, tt.rule), tt.want, ids)
			}
		})
	}
}
