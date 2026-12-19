// Package domainmatch identifies complete domain labels shared by every match.
package domainmatch

import (
	"regexp/syntax"
	"strings"
)

// RegexSuffix returns a conservative domain suffix guaranteed by pattern.
// An unanchored first label can also match the end of a longer label.
func RegexSuffix(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || re.Op != syntax.OpConcat || len(re.Sub) < 2 || re.Sub[len(re.Sub)-1].Op != syntax.OpEndText {
		return ""
	}
	last := re.Sub[len(re.Sub)-2]
	if last.Op != syntax.OpLiteral {
		return ""
	}
	tail := strings.ToLower(string(last.Rune))
	if len(re.Sub) == 3 && re.Sub[0].Op == syntax.OpBeginText {
		return strings.TrimPrefix(tail, ".")
	}
	_, suffix, _ := strings.Cut(tail, ".")
	return suffix
}
