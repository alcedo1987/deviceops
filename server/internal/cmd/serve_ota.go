package cmd

import (
	"context"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func otaEnabled(value string) bool { return value == "1" || value == "true" }

func startFixtureOTA(ctx context.Context, srv *server.Server, st store.Store, storageDir string, otherCAs ...string) (func(), error) {
	noop := func() {}
	if v := os.Getenv("OTA_REAL_EXECUTION"); v != "" && v != "0" && v != "false" {
		return noop, errors.New("OTA native execution is unavailable in this build")
	}
	read, accept := otaEnabled(os.Getenv("OTA_READ")), otaEnabled(os.Getenv("OTA_ACCEPT_NEW"))
	if !read && !accept {
		return noop, nil
	}
	pg, ok := st.(*store.PGStore)
	if !ok || !read || os.Getenv("DEVICEOPS_OTA_L1_FIXTURE") != "1" {
		return noop, errors.New("OTA requires explicit L1 fixture mode and the PG Dashboard")
	}
	addr := os.Getenv("DEVICEOPS_OTA_TLS_ADDR")
	if accept && !deviceCarrierBind(addr, true, false) {
		return noop, errors.New("OTA fixture admission requires a dedicated loopback mTLS listener")
	}
	closeFiles, err := srv.EnableFixtureOTA(filepath.Join(storageDir, "ota-private"), accept)
	if err != nil {
		return noop, err
	}
	collector, cancel := context.WithCancel(ctx)
	if err := srv.StartOTAObjectGC(collector, pg); err != nil {
		cancel()
		closeFiles()
		return noop, err
	}
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-collector.Done():
				return
			case <-tick.C:
				short, done := context.WithTimeout(collector, 4*time.Second)
				err := pg.ExpireOTAFixtureAttempts(short)
				done()
				if err != nil && collector.Err() == nil {
					log.Print("OTA_FIXTURE_EXPIRY_UNAVAILABLE")
				}
			}
		}
	}()
	closeSpool := func() { cancel(); closeFiles() }
	if addr == "" {
		return closeSpool, nil
	}
	if !deviceCarrierBind(addr, true, false) {
		closeSpool()
		return noop, errors.New("OTA fixture listener must bind to loopback")
	}
	cert, err := loadDeviceCarrierKeyPair(os.Getenv("DEVICEOPS_OTA_TLS_CERT"), os.Getenv("DEVICEOPS_OTA_TLS_KEY"))
	if err != nil {
		closeSpool()
		return noop, errors.New("OTA fixture certificate unavailable")
	}
	data, err := os.ReadFile(os.Getenv("DEVICEOPS_OTA_CLIENT_CA"))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(data) {
		closeSpool()
		return noop, errors.New("OTA fixture client CA unavailable")
	}
	for _, other := range otherCAs {
		if other == "" {
			continue
		}
		ca, err := os.ReadFile(other)
		if err != nil || deviceCarrierCAOverlap(data, ca) {
			closeSpool()
			return noop, errors.New("OTA fixture client CA must be independent of other carriers")
		}
	}
	handler, stopRPC, err := srv.NewFixtureOTACarrier()
	if err != nil {
		closeSpool()
		return noop, err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		stopRPC()
		closeSpool()
		return noop, errors.New("OTA fixture listener unavailable")
	}
	httpSrv := newDeviceCarrierHTTPServer(handler, cert, pool)
	httpSrv.Protocols.SetHTTP1(true)
	httpSrv.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
	go func() {
		if err := httpSrv.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Print("OTA_FIXTURE_LISTENER_STOPPED")
		}
	}()
	return func() {
		stopRPC()
		shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if httpSrv.Shutdown(shutdown) != nil {
			_ = httpSrv.Close()
		}
		closeSpool()
	}, nil
}
