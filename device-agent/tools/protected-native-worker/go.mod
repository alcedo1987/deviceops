module github.com/QF1987/device-agent/protectedtransport/nativeworker

go 1.26.1

require modernc.org/sqlite v1.58.0

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/net v0.49.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.33.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260120221211-b8f7ae30c516 // indirect
	google.golang.org/grpc v1.80.0 // indirect
	modernc.org/libc v1.75.6 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

require github.com/QF1987/device-agent/protectedtransport v0.0.0

require github.com/QF1987/deviceops-protected-proto v0.0.0

require google.golang.org/protobuf v1.36.11

replace github.com/QF1987/device-agent/protectedtransport => ../protected-transport

replace github.com/QF1987/deviceops-protected-proto => ../../../protectedproto
