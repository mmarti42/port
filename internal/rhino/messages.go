// Package rhino models the pinned Rhino resource bundles used by Ranger.
package rhino

import (
	"fmt"
	"regexp"
	"strings"
)

// MessageLocale selects the resources for the deployment's Java default locale.
// The zero value is the pinned container's English profile.
type MessageLocale uint8

const (
	English MessageLocale = iota
	French
	ChineseCN
)

const DefaultLocale = "en-US"

var localeTag = regexp.MustCompile(`(?i)^([a-z]{2,8})(?:-([a-z]{4}))?(?:-([a-z]{2}|[0-9]{3}))?$`)

// ParseMessageLocale accepts language, optional script and optional region.
// Ranger leaves Context's locale at Locale.getDefault(). JDK ResourceBundle
// infers CN for zh-Hans only when the caller supplied no region. All regional
// fallback paths with region CN can reach Messages_zh_CN, even zh-Hant-CN.
func ParseMessageLocale(name string) (MessageLocale, error) {
	if name == "" {
		name = DefaultLocale
	}
	parts := localeTag.FindStringSubmatch(name)
	if parts == nil {
		return English, fmt.Errorf("invalid Rhino locale %q: expected language[-Script][-REGION]", name)
	}
	switch strings.ToLower(parts[1]) {
	case "fr":
		return French, nil
	case "zh":
		if strings.EqualFold(parts[3], "CN") || parts[3] == "" && strings.EqualFold(parts[2], "Hans") {
			return ChineseCN, nil
		}
	}
	return English, nil
}

type MessageID uint8

const (
	UnknownMessage    MessageID = iota
	SyntaxError                 // msg.syntax
	MissingSemicolon            // msg.no.semi.stmt
	MissingJavaMethod           // msg.java.no_such_method
	JavaConversion              // msg.conversion.not.allowed
)

// org/mozilla/javascript/resources/Messages*.properties in Rhino 1.9.1.
// These two messages are identical in Messages_en and the root bundle.
var texts = [...][ChineseCN + 1]string{
	SyntaxError:       {English: "syntax error", French: "erreur de syntaxe", ChineseCN: "语法错误"},
	MissingSemicolon:  {English: "missing ; before statement", French: "il manque ';' avant une instruction", ChineseCN: "在语句前面缺少 “;”"},
	MissingJavaMethod: {English: "Can't find method %s.", French: "La méthode '%s' est introuvable", ChineseCN: "找不到方法 “%s”。"},
	JavaConversion:    {English: "Cannot convert %s to %s", French: "Impossible de convertir %s en %s", ChineseCN: "无法将 %s 转换为 %s"},
}

func (locale MessageLocale) Text(id MessageID) string {
	if int(id) >= len(texts) || locale > ChineseCN {
		return ""
	}
	return texts[id][locale]
}
