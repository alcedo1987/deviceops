package device

import "strings"

// TaskLabDevicePrefix reserves synthetic identities for the opt-in task service.
const TaskLabDevicePrefix = "s4-lab-"

// IsTaskLabDevice prevents legacy command ownership of synthetic task targets.
func IsTaskLabDevice(id string) bool {
	return strings.HasPrefix(id, TaskLabDevicePrefix)
}
