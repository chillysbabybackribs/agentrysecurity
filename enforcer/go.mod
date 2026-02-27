module agentedr/enforcer

go 1.22

require (
	agentedr/console v0.0.0
	github.com/cilium/ebpf v0.16.0
	github.com/golang-jwt/jwt/v5 v5.2.1
	github.com/mattn/go-sqlite3 v1.14.34
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/exp v0.0.0-20230224173230-c95f2b4c22f2 // indirect
	golang.org/x/sys v0.20.0 // indirect
)

replace agentedr/console => ../console
