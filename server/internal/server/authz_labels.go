package server

import (
	"context"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (srv *Server) labelsForDeviceAuth(ctx context.Context, d *device.Device) ([]store.DeviceLabel, error) {
	labels, err := srv.store.ListDeviceLabels(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if d.Region != "" && !hasLabel(labels, "region") {
		labels = append(labels, store.DeviceLabel{DeviceID: d.ID, Key: "region", Value: d.Region, Source: store.LabelSourceImport})
	}
	return labels, nil
}

func hasLabel(labels []store.DeviceLabel, key string) bool {
	for _, label := range labels {
		if label.Key == key {
			return true
		}
	}
	return false
}
