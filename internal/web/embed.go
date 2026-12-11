// Package web embute a interface (HTML/CSS/JS) no binário do painel.
package web

import "embed"

//go:embed static
var Files embed.FS
