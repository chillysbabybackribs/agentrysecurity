package console

import "embed"

//go:embed ui/dist
var StaticFiles embed.FS
