package detect

import (
	"bytes"
	"strings"
)

// astflow.go implements a bounded, language-aware structural pass for PHP, JavaScript,
// and TypeScript. It tokenizes the source, parses a simplified statement/function tree,
// and evaluates request-input taint through local assignments, destructuring, sanitizers,
// and local function parameters/returns. It is intentionally limited to the constructs
// needed for taint checking and does not attempt to be a complete language compiler.

const maxFlowBytes = 512 * 1024

type flowCapture struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *flowCapture) Write(data []byte) (int, error) {
	remaining := c.limit - c.buf.Len()
	if remaining <= 0 {
		c.truncated = true
		return len(data), nil
	}
	if len(data) > remaining {
		c.buf.Write(data[:remaining])
		c.truncated = true
		return len(data), nil
	}
	c.buf.Write(data)
	return len(data), nil
}

type flowToken struct {
	kind byte // i=identifier, n=number, s=string, p=punctuation/operator
	text string
	line int
}

func lexFlow(source, language string) []flowToken {
	var tokens []flowToken
	line := 1
	for index := 0; index < len(source); {
		value := source[index]
		if value == '\n' {
			line++
			index++
			continue
		}
		if value == ' ' || value == '\t' || value == '\r' {
			index++
			continue
		}
		if language == "php" {
			if strings.HasPrefix(source[index:], "<?php") {
				index += 5
				continue
			}
			if strings.HasPrefix(source[index:], "<?=") {
				index += 3
				continue
			}
			if strings.HasPrefix(source[index:], "?>") {
				index += 2
				continue
			}
		}
		if value == '/' && index+1 < len(source) && source[index+1] == '/' {
			for index < len(source) && source[index] != '\n' {
				index++
			}
			continue
		}
		if value == '/' && index+1 < len(source) && source[index+1] == '*' {
			index += 2
			for index+1 < len(source) && !(source[index] == '*' && source[index+1] == '/') {
				if source[index] == '\n' {
					line++
				}
				index++
			}
			if index+1 < len(source) {
				index += 2
			} else {
				index = len(source)
			}
			continue
		}
		if value == '#' && (language == "php") {
			for index < len(source) && source[index] != '\n' {
				index++
			}
			continue
		}
		if value == '\'' || value == '"' || value == '`' {
			quote := value
			startLine := line
			index++
			for index < len(source) {
				if source[index] == '\\' {
					index += 2
					continue
				}
				if source[index] == '\n' {
					line++
				}
				if source[index] == quote {
					index++
					break
				}
				index++
			}
			tokens = append(tokens, flowToken{kind: 's', text: `""`, line: startLine})
			continue
		}
		if isFlowIdentStart(value, language) {
			start := index
			index++
			for index < len(source) && isFlowIdentByte(source[index]) {
				index++
			}
			tokens = append(tokens, flowToken{kind: 'i', text: source[start:index], line: line})
			continue
		}
		if value >= '0' && value <= '9' {
			start := index
			index++
			for index < len(source) {
				char := source[index]
				if (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') ||
					(char >= 'A' && char <= 'F') || char == 'x' || char == 'X' || char == '.' || char == '_' {
					index++
				} else {
					break
				}
			}
			tokens = append(tokens, flowToken{kind: 'n', text: source[start:index], line: line})
			continue
		}
		start := index
		index++
		for _, operator := range []string{"===", "!==", "==", "!=", "<=", ">=", "=>", "->", "::", "&&", "||", "??", "+=", "-=", "*=", "/=", ".=", "++", "--"} {
			if strings.HasPrefix(source[start:], operator) {
				index = start + len(operator)
				break
			}
		}
		tokens = append(tokens, flowToken{kind: 'p', text: source[start:index], line: line})
	}
	return tokens
}

func isFlowIdentStart(value byte, language string) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value == '_' ||
		(value == '$' && language == "php")
}

func isFlowIdentByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' || value == '_' || value == '$'
}

type flowStmt struct {
	kind   string // expr, return, block, func
	tokens []flowToken
	body   []flowStmt
	name   string
	params []string
}

type flowParser struct {
	tokens []flowToken
	pos    int
	lang   string
	depth  int
}

func (p *flowParser) peek(offset int) (flowToken, bool) {
	if p.pos+offset >= len(p.tokens) {
		return flowToken{}, false
	}
	return p.tokens[p.pos+offset], true
}

func (p *flowParser) eof() bool { return p.pos >= len(p.tokens) }

func matchingFlowBracket(tokens []flowToken, start int) int {
	open := tokens[start].text
	close := map[string]string{"(": ")", "[": "]", "{": "}"}[open]
	if close == "" {
		return -1
	}
	depth := 0
	for index := start; index < len(tokens); index++ {
		if tokens[index].kind != 'p' {
			continue
		}
		if tokens[index].text == open {
			depth++
		} else if tokens[index].text == close {
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func parseFlowParams(tokens []flowToken) []string {
	var params []string
	start := 0
	depth := 0
	flush := func(end int) {
		segment := tokens[start:end]
		for index := 0; index < len(segment); index++ {
			if segment[index].kind == 'i' {
				name := segment[index].text
				if name == "..." {
					continue
				}
				if index+1 < len(segment) && (segment[index+1].text == ":" || segment[index+1].text == "=") {
					params = append(params, name)
				} else if index+1 >= len(segment) || segment[index+1].text == "," {
					params = append(params, name)
				} else if len(params) == 0 || segment[index-1].text == "." || segment[index-1].text == "..." {
					params = append(params, name)
				}
				if len(segment) > 0 && (index+1 >= len(segment) || segment[index+1].text != ".") {
					break
				}
			}
		}
	}
	for index, token := range tokens {
		if token.kind == 'p' {
			switch token.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			case ",":
				if depth == 0 {
					flush(index)
					start = index + 1
				}
			}
		}
	}
	if start < len(tokens) {
		flush(len(tokens))
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range params {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func (p *flowParser) parseBlock(stopAtBrace bool) []flowStmt {
	if p.depth > 128 {
		p.pos = len(p.tokens)
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	var statements []flowStmt
	for !p.eof() {
		token := p.tokens[p.pos]
		if token.kind == 'p' && token.text == ";" {
			p.pos++
			continue
		}
		if stopAtBrace && token.kind == 'p' && token.text == "}" {
			p.pos++
			break
		}
		if token.kind == 'i' && token.text == "async" {
			if next, ok := p.peek(1); ok && next.kind == 'i' && next.text == "function" {
				p.pos++
				continue
			}
		}
		if token.kind == 'i' && token.text == "function" {
			if stmt, ok := p.parseFunction(); ok {
				statements = append(statements, stmt)
				continue
			}
		}
		if token.kind == 'i' && (token.text == "if" || token.text == "for" || token.text == "while" ||
			token.text == "switch" || token.text == "catch" || token.text == "with") {
			p.pos++
			var condition []flowToken
			if open, ok := p.peek(0); ok && open.text == "(" {
				if end := matchingFlowBracket(p.tokens, p.pos); end > p.pos {
					condition = append(condition, p.tokens[p.pos+1:end]...)
					p.pos = end + 1
				}
			}
			body := p.parseBlock(true)
			statements = append(statements, flowStmt{kind: "block", tokens: condition, body: body})
			continue
		}
		if token.kind == 'i' && (token.text == "else" || token.text == "do" || token.text == "try" || token.text == "finally") {
			p.pos++
			if next, ok := p.peek(0); ok && next.text == "if" {
				continue
			}
			body := p.parseBlock(true)
			statements = append(statements, flowStmt{kind: "block", body: body})
			continue
		}
		if token.kind == 'p' && token.text == "{" {
			p.pos++
			body := p.parseBlock(true)
			statements = append(statements, flowStmt{kind: "block", body: body})
			continue
		}
		var collected []flowToken
		depth := 0
		for !p.eof() {
			current := p.tokens[p.pos]
			if current.kind == 'p' {
				if depth == 0 && current.text == "}" && stopAtBrace {
					break
				}
				if depth == 0 && current.text == ";" {
					p.pos++
					break
				}
				if current.text == "(" || current.text == "[" || current.text == "{" {
					depth++
				} else if current.text == ")" || current.text == "]" || current.text == "}" {
					if depth > 0 {
						depth--
					}
				}
			}
			if depth == 0 && len(collected) > 0 && current.line > collected[len(collected)-1].line &&
				!flowContinuationAfter(collected[len(collected)-1]) && !flowContinuationBefore(current) {
				break
			}
			collected = append(collected, current)
			p.pos++
		}
		if len(collected) == 0 {
			continue
		}
		if collected[0].kind == 'i' && collected[0].text == "return" {
			statements = append(statements, flowStmt{kind: "return", tokens: collected[1:]})
		} else {
			statements = append(statements, flowStmt{kind: "expr", tokens: collected})
		}
	}
	return statements
}

func flowContinuationAfter(token flowToken) bool {
	if token.kind == 'p' {
		switch token.text {
		case "=", "+", "-", "*", "/", "%", ".", ",", "&&", "||", "??", "=>", "?", ":", "(", "[", "{", "->", "::", "+=", "-=", "*=", "/=", ".=":
			return true
		}
	}
	if token.kind == 'i' {
		switch token.text {
		case "return", "new", "typeof", "instanceof", "in", "await", "yield":
			return true
		}
	}
	return false
}

func flowContinuationBefore(token flowToken) bool {
	if token.kind == 'p' {
		switch token.text {
		case "+", "-", "*", "/", "%", ".", ",", "&&", "||", "??", "?", ":", "=>", "->", "::":
			return true
		}
	}
	return false
}

func (p *flowParser) parseFunction() (flowStmt, bool) {
	start := p.pos
	p.pos++ // function
	if p.eof() {
		p.pos = start
		return flowStmt{}, false
	}
	name := ""
	if next, ok := p.peek(0); ok && next.kind == 'i' && next.text != "(" {
		name = next.text
		p.pos++
	}
	if name == "" {
		p.pos = start
		return flowStmt{}, false
	}
	if generic, ok := p.peek(0); ok && generic.text == "<" {
		depth := 1
		p.pos++
		for !p.eof() && depth > 0 {
			if p.tokens[p.pos].text == "<" {
				depth++
			} else if p.tokens[p.pos].text == ">" {
				depth--
			}
			p.pos++
		}
	}
	if open, ok := p.peek(0); ok && open.text == "(" {
		end := matchingFlowBracket(p.tokens, p.pos)
		if end < 0 {
			p.pos = start
			return flowStmt{}, false
		}
		params := parseFlowParams(p.tokens[p.pos+1 : end])
		p.pos = end + 1
		p.skipToBrace()
		if p.eof() || p.tokens[p.pos].text != "{" {
			p.pos = start
			return flowStmt{}, false
		}
		p.pos++
		body := p.parseBlock(true)
		return flowStmt{kind: "func", name: name, params: params, body: body}, true
	}
	p.pos = start
	return flowStmt{}, false
}

func (p *flowParser) skipToBrace() {
	depth := 0
	for !p.eof() {
		token := p.tokens[p.pos]
		if token.kind == 'p' {
			if token.text == "(" || token.text == "[" {
				depth++
			} else if token.text == ")" || token.text == "]" {
				if depth > 0 {
					depth--
				}
			} else if token.text == "{" && depth == 0 {
				return
			} else if token.text == ";" && depth == 0 {
				return
			}
		}
		p.pos++
	}
}

type flowFunctionSummary struct {
	params       []string
	sinkParams   map[int]bool
	returnParams map[int]bool
}

type flowResult struct {
	sinkLine        int
	returnedTainted bool
}

func collectFlowFunctions(statements []flowStmt, functions map[string]*flowFunctionSummary, direct func([]flowStmt)) {
	for _, statement := range statements {
		switch statement.kind {
		case "func":
			functions[statement.name] = &flowFunctionSummary{
				params: statement.params, sinkParams: map[int]bool{}, returnParams: map[int]bool{},
			}
			direct(statement.body)
			collectFlowFunctions(statement.body, functions, direct)
		case "block":
			collectFlowFunctions(statement.body, functions, direct)
		}
	}
}

func flowIdentifiers(tokens []flowToken) []string {
	var names []string
	seen := map[string]bool{}
	skip := map[string]bool{"const": true, "let": true, "var": true, "public": true, "private": true, "protected": true}
	for _, token := range tokens {
		if token.kind != 'i' || skip[token.text] {
			continue
		}
		if !seen[token.text] {
			seen[token.text] = true
			names = append(names, token.text)
		}
	}
	return names
}

func findTopLevelAssignment(tokens []flowToken) int {
	depth := 0
	for index, token := range tokens {
		if token.kind != 'p' {
			continue
		}
		switch token.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case "=":
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func parseFlowAssignment(tokens []flowToken) ([]string, []flowToken, bool) {
	index := findTopLevelAssignment(tokens)
	if index <= 0 {
		return nil, nil, false
	}
	lhs, rhs := tokens[:index], tokens[index+1:]
	// Reject likely comparisons or non-assignment control expressions.
	for _, token := range lhs {
		if token.kind == 'p' && token.text != "." && token.text != "[" && token.text != "]" {
			if token.text != "{" && token.text != "}" && token.text != "," {
				return nil, nil, false
			}
		}
	}
	// Only simple identifier/member/destructuring targets are supported.
	baseAllowed := true
	for _, token := range lhs {
		if token.kind == 'p' && token.text != "." && token.text != "[" && token.text != "]" && token.text != "{" && token.text != "}" && token.text != "," {
			baseAllowed = false
			break
		}
	}
	if !baseAllowed {
		return nil, nil, false
	}
	targets := flowIdentifiers(lhs)
	if len(targets) == 0 {
		// Member assignment: obj.prop = expr. Track the base object if it is a plain variable.
		for _, token := range lhs {
			if token.kind == 'i' {
				targets = []string{token.text}
				break
			}
		}
	}
	if len(targets) == 0 {
		return nil, nil, false
	}
	if chainTargets, chainRHS, ok := parseFlowAssignment(rhs); ok {
		return append(targets, chainTargets...), chainRHS, true
	}
	return targets, rhs, true
}

func splitFlowArgs(tokens []flowToken) [][]flowToken {
	var args [][]flowToken
	start, depth := 0, 0
	for index, token := range tokens {
		if token.kind != 'p' {
			continue
		}
		switch token.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				args = append(args, tokens[start:index])
				start = index + 1
			}
		}
	}
	if start < len(tokens) || len(args) > 0 {
		args = append(args, tokens[start:])
	}
	return args
}

func flowSanitizerCall(language, name string) bool {
	switch language {
	case "php":
		return name == "intval" || name == "floatval" || name == "boolval"
	case "javascript", "typescript":
		return name == "Number" || name == "parseInt" || name == "parseFloat" || name == "Boolean"
	default:
		return false
	}
}

func flowCastName(language, name string) bool {
	if language == "php" {
		return name == "int" || name == "integer" || name == "float" || name == "double" || name == "bool" || name == "boolean"
	}
	return false
}

type flowEvaluator struct {
	language  string
	env       map[string]bool
	functions map[string]*flowFunctionSummary
	sinkRule  compiledRule
	hasRule   bool
	record    bool
	member    int
	recordFn  func(rule rule, member, line int)
	result    *flowResult
	depth     int
}

func (e *flowEvaluator) sinkCall(tokens []flowToken, index int) bool {
	if !e.hasRule || !e.sinkRule.patterns[0].MatchString(tokens[index].text+"(") {
		return false
	}
	if (e.language == "javascript" || e.language == "typescript") &&
		(tokens[index].text == "exec" || tokens[index].text == "spawn") &&
		index >= 2 && tokens[index-1].kind == 'p' &&
		(tokens[index-1].text == "." || tokens[index-1].text == "?.") {
		base := tokens[index-2]
		return base.kind == 'i' && (base.text == "cp" || base.text == "child_process")
	}
	return true
}

func (e *flowEvaluator) flag(line int) {
	if e.result != nil && e.result.sinkLine == 0 {
		e.result.sinkLine = line
	}
	if e.record && e.hasRule {
		e.recordFn(e.sinkRule.rule, e.member, line)
	}
}

func (e *flowEvaluator) sourceAt(tokens []flowToken, index int) (bool, int) {
	token := tokens[index]
	if token.kind != 'i' {
		return false, 0
	}
	if index > 0 && tokens[index-1].kind == 'p' &&
		(tokens[index-1].text == "." || tokens[index-1].text == "->" || tokens[index-1].text == "::") {
		return false, 0
	}
	if e.language == "php" {
		switch token.text {
		case "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER":
			return true, 1
		}
		return false, 0
	}
	next := func(offset int) string {
		if index+offset < len(tokens) {
			return tokens[index+offset].text
		}
		return ""
	}
	switch token.text {
	case "req", "request":
		if next(1) == "." && (next(2) == "query" || next(2) == "body" || next(2) == "params" ||
			next(2) == "headers" || next(2) == "cookies") {
			return true, 3
		}
	case "process":
		if next(1) == "." && next(2) == "argv" {
			return true, 3
		}
	case "location":
		if next(1) == "." && next(2) == "search" {
			return true, 3
		}
	}
	return false, 0
}

func (e *flowEvaluator) evalTokens(tokens []flowToken) bool {
	if e.depth > 64 {
		return false
	}
	e.depth++
	defer func() { e.depth-- }()
	found := false
	for index := 0; index < len(tokens); {
		token := tokens[index]
		if e.language == "php" && token.kind == 'p' && token.text == "(" && index+2 < len(tokens) &&
			tokens[index+1].kind == 'i' && flowCastName(e.language, tokens[index+1].text) &&
			tokens[index+2].text == ")" {
			index += 3
			if index < len(tokens) && tokens[index].text == "(" {
				if end := matchingFlowBracket(tokens, index); end >= index {
					index = end + 1
				}
			} else if index < len(tokens) && tokens[index].kind == 'i' {
				index++
				for index+1 < len(tokens) && (tokens[index].text == "." || tokens[index].text == "->") {
					index += 2
				}
			}
			continue
		}
		if token.kind == 'i' {
			if index+1 < len(tokens) && tokens[index+1].text == "(" {
				end := matchingFlowBracket(tokens, index+1)
				if end > index {
					args := splitFlowArgs(tokens[index+2 : end])
					if flowSanitizerCall(e.language, token.text) {
						index = end + 1
						continue
					}
					argTainted := make([]bool, len(args))
					for argIndex, arg := range args {
						argTainted[argIndex] = e.evalTokens(arg)
					}
					if summary, ok := e.functions[token.text]; ok {
						for paramIndex := range summary.sinkParams {
							if paramIndex < len(argTainted) && argTainted[paramIndex] {
								e.flag(token.line)
							}
						}
						for paramIndex := range summary.returnParams {
							if paramIndex < len(argTainted) && argTainted[paramIndex] {
								found = true
							}
						}
					} else if e.sinkCall(tokens, index) {
						for _, tainted := range argTainted {
							if tainted {
								e.flag(token.line)
								break
							}
						}
					}
					index = end + 1
					continue
				}
			}
			if source, advance := e.sourceAt(tokens, index); source {
				found = true
				index += advance
				continue
			}
			if index > 0 && tokens[index-1].kind == 'p' &&
				(tokens[index-1].text == "." || tokens[index-1].text == "->" || tokens[index-1].text == "::") {
				index++
				continue
			}
			if e.env[token.text] {
				found = true
			}
		}
		index++
	}
	return found
}

func (e *flowEvaluator) analyzeStatements(statements []flowStmt) flowResult {
	var combined flowResult
	for _, statement := range statements {
		switch statement.kind {
		case "func":
			continue
		case "block":
			if len(statement.tokens) > 0 && e.evalTokens(statement.tokens) {
				// Conditions do not carry taint beyond a branch; sinks inside are flagged by evalTokens.
			}
			result := e.analyzeStatements(statement.body)
			if combined.sinkLine == 0 && result.sinkLine != 0 {
				combined.sinkLine = result.sinkLine
			}
			combined.returnedTainted = combined.returnedTainted || result.returnedTainted
		case "return":
			if e.evalTokens(statement.tokens) {
				combined.returnedTainted = true
			}
			if combined.sinkLine == 0 && e.result != nil && e.result.sinkLine != 0 {
				combined.sinkLine = e.result.sinkLine
			}
		default:
			targets, rhs, ok := parseFlowAssignment(statement.tokens)
			if ok {
				tainted := e.evalTokens(rhs)
				for _, target := range targets {
					if tainted {
						e.env[target] = true
					} else {
						delete(e.env, target)
					}
				}
			} else {
				e.evalTokens(statement.tokens)
			}
		}
		if e.result != nil && combined.sinkLine == 0 && e.result.sinkLine != 0 {
			combined.sinkLine = e.result.sinkLine
		}
	}
	return combined
}

func analyzeFlow(language, source string, rules []compiledRule, member int, record func(rule rule, member, line int)) {
	var sinkRules []compiledRule
	for _, rule := range rules {
		if rule.Kind == "dataflow" && (rule.Languages[0] == "all" ||
			containsString(rule.Languages, language)) {
			sinkRules = append(sinkRules, rule)
		}
	}
	if len(sinkRules) == 0 {
		return
	}
	tokens := lexFlow(source, language)
	if len(tokens) == 0 {
		return
	}
	parser := &flowParser{tokens: tokens, lang: language}
	statements := parser.parseBlock(false)
	functions := map[string]*flowFunctionSummary{}
	var directBodies [][]flowStmt
	collectFlowFunctions(statements, functions, func(body []flowStmt) {
		directBodies = append(directBodies, body)
	})
	evaluator := &flowEvaluator{
		language: language, functions: functions, sinkRule: sinkRules[0], hasRule: true,
		member: member, recordFn: record, result: &flowResult{},
	}
	// Resolve parameter-to-sink and parameter-to-return flow; iterate to a bounded fixed point.
	allFunctions := allFlowFunctions(statements)
	for pass := 0; pass < 4; pass++ {
		changed := false
		for _, statement := range allFunctions {
			summary := functions[statement.name]
			if summary == nil {
				continue
			}
			for paramIndex, param := range summary.params {
				evaluator.env = map[string]bool{param: true}
				evaluator.record = false
				evaluator.result = &flowResult{}
				result := evaluator.analyzeStatements(statement.body)
				if result.sinkLine != 0 && !summary.sinkParams[paramIndex] {
					summary.sinkParams[paramIndex] = true
					changed = true
				}
				if result.returnedTainted && !summary.returnParams[paramIndex] {
					summary.returnParams[paramIndex] = true
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	for _, body := range directBodies {
		evaluator.env = map[string]bool{}
		evaluator.record = true
		evaluator.result = &flowResult{}
		evaluator.analyzeStatements(body)
	}
	evaluator.env = map[string]bool{}
	evaluator.record = true
	evaluator.result = &flowResult{}
	evaluator.analyzeStatements(statements)
}

func allFlowFunctions(statements []flowStmt) []flowStmt {
	var out []flowStmt
	for _, statement := range statements {
		switch statement.kind {
		case "func":
			out = append(out, statement)
			out = append(out, allFlowFunctions(statement.body)...)
		case "block":
			out = append(out, allFlowFunctions(statement.body)...)
		}
	}
	return out
}
