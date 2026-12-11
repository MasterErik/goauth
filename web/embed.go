// Встраивание шаблонов и ассетов в бинарник (//go:embed).
package web

import "embed"

//go:embed templates/*.html assets/*.css
var templateFS embed.FS
