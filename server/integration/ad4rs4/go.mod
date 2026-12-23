module github.com/QF1987/terminal-agent-go/integration/ad4rs4

go 1.26.1

require (
	github.com/QF1987/device-agent/protectedtransport v0.0.0
	github.com/QF1987/deviceops-protected-proto v0.0.0
	github.com/QF1987/terminal-agent-go v0.0.0
	google.golang.org/grpc v1.80.0
	google.golang.org/protobuf v1.36.11
)

require (
	github.com/lib/pq v1.12.1 // indirect
	golang.org/x/net v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260120221211-b8f7ae30c516 // indirect
)

replace github.com/QF1987/terminal-agent-go => ../..

replace github.com/QF1987/device-agent/protectedtransport => ../../../device-agent/tools/protected-transport

replace github.com/QF1987/deviceops-protected-proto => ../../../protectedproto
