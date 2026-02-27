module agentedr/console

go 1.22

require (
	agentedr/enforcer v0.0.0
	github.com/mattn/go-sqlite3 v1.14.34
)

replace agentedr/enforcer => ../enforcer
