// Package report summarizes already scoped data. It has no access to the device store.
package report

func Summarize(statuses []string) map[string]int {
	counts := map[string]int{"total": len(statuses), "online": 0, "offline": 0, "other": 0}
	for _, status := range statuses {
		switch status {
		case "online", "offline":
			counts[status]++
		default:
			counts["other"]++
		}
	}
	return counts
}
