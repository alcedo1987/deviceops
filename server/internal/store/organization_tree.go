package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

var ErrInvalidOrganizationPath = errors.New("invalid organization path")

type OrganizationScope struct {
	Global bool
	Nodes  []RBACDeviceNode
	Grants []UserLabelGrant
}

func (s OrganizationScope) AllowsLabels(labels map[string]string) bool {
	if s.Global {
		return true
	}
	for _, grant := range s.Grants {
		if value, ok := labels[grant.Key]; ok && (grant.Value == "" || grant.Value == value) {
			return true
		}
	}
	return false
}

func (s OrganizationScope) AllowsPath(projectID string, path []LabelValue) bool {
	if s.Nodes == nil || s.Global {
		return s.AllowsLabels(organizationPathLabels(path))
	}
	for _, node := range s.Nodes {
		if node.ProjectID != projectID || len(path) < len(node.PathKeys) ||
			!node.Descendants && len(path) != len(node.PathKeys) {
			continue
		}
		match := true
		for i, key := range node.PathKeys {
			if path[i].Key != key || path[i].Value != node.PathValues[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

type OrganizationTreeQuery struct {
	ProjectID string
	ParentID  string
	Search    string
	Page      int
	PageSize  int
}

type OrganizationNode struct {
	ID             string       `json:"id"`
	ParentID       *string      `json:"parent_id"`
	ProjectID      string       `json:"project_id"`
	Name           string       `json:"name"`
	Kind           string       `json:"kind"`
	Dimensions     []string     `json:"dimensions"`
	Path           []LabelValue `json:"path"`
	DeviceCount    int          `json:"device_count"`
	HasChildren    bool         `json:"has_children"`
	Selectable     bool         `json:"selectable"`
	PolicyBindable bool         `json:"policy_bindable"`
}

type OrganizationTreePage struct {
	Nodes     []OrganizationNode `json:"nodes"`
	Ancestors []OrganizationNode `json:"ancestors"`
	Page      int                `json:"page"`
	PageSize  int                `json:"page_size"`
	Total     int                `json:"total"`
}

type OrganizationDeviceQuery struct {
	KnownRemotePlatforms bool
	OrgNodeID            string
	ProjectID            string
	Platform             string
	DeviceIDExact        string
	NameExact            string
	NameContains         string
	Filters              device.DeviceFilters
	Page                 int
	PageSize             int
}

type OrganizationMembership struct {
	ProjectID string       `json:"project_id"`
	Path      []LabelValue `json:"path"`
}

type OrganizationDevice struct {
	Device                 device.Device
	OrganizationPath       []LabelValue
	OrganizationProjectID  string
	OrganizationCandidates []OrganizationMembership
}

type OrganizationDevicePage struct {
	Devices      []OrganizationDevice
	ProjectNames map[string]string
	Total        int
	Page         int
	PageSize     int
}

// OrganizationNodeID identifies the complete ordered path. A leaf value alone
// cannot distinguish the same name beneath different parents.
func OrganizationNodeID(projectID string, path []LabelValue) string {
	value, _ := json.Marshal(OrganizationMembership{ProjectID: projectID, Path: append([]LabelValue{}, path...)})
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func IsOrganizationNodeID(id string) bool {
	if len(id) != sha256.Size*2 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

type organizationDimension struct {
	controlled bool
	values     map[string]bool
}

type organizationTreeNode struct {
	node OrganizationNode
}

type organizationSnapshot struct {
	nodes       map[string]*organizationTreeNode
	memberships map[string]map[string]OrganizationMembership
	devices     []organizationDeviceRecord
}

type organizationDeviceRecord struct {
	device device.Device
	labels map[string]string
	tags   []string
}

func organizationValueValid(value string) bool {
	return utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) == -1
}

func validateOrganizationPathShape(project Project, path []LabelValue) error {
	if len(path) == 0 || len(path) > len(project.Dimensions) {
		return ErrInvalidOrganizationPath
	}
	seen := make(map[string]bool, len(path))
	for i, pair := range path {
		if pair.Key != project.Dimensions[i] || seen[pair.Key] ||
			validateLabelValue(pair.Key, pair.Value) != nil ||
			!organizationValueValid(pair.Key) || !organizationValueValid(pair.Value) {
			return ErrInvalidOrganizationPath
		}
		seen[pair.Key] = true
	}
	return nil
}

func organizationPathAllowed(dimensions map[string]organizationDimension, path []LabelValue) bool {
	for _, pair := range path {
		dimension, ok := dimensions[pair.Key]
		if !ok || !dimension.controlled || !dimension.values[pair.Value] {
			return false
		}
	}
	return true
}

func organizationPathLabels(path []LabelValue) map[string]string {
	labels := make(map[string]string, len(path))
	for _, pair := range path {
		labels[pair.Key] = pair.Value
	}
	return labels
}

func (s *organizationSnapshot) addPath(project Project, path []LabelValue, scope OrganizationScope, countDevice bool) {
	var parent *string
	for depth := 0; depth <= len(path); depth++ {
		prefix := path[:depth]
		id := OrganizationNodeID(project.ID, prefix)
		entry := s.nodes[id]
		if entry == nil {
			node := OrganizationNode{
				ID: id, ParentID: parent, ProjectID: project.ID, Name: project.DisplayName, Kind: "project",
				Dimensions: append([]string{}, project.Dimensions...), Path: append([]LabelValue{}, prefix...),
			}
			if depth != 0 {
				node.Kind, node.Name = "organization", path[depth-1].Value
				s.nodes[*parent].node.HasChildren = true
			}
			entry = &organizationTreeNode{node: node}
			s.nodes[id] = entry
		}
		entry.node.Selectable = scope.AllowsPath(project.ID, prefix)
		if countDevice {
			entry.node.DeviceCount++
		}
		parent = &id
	}
}

// organizationDevicePath separates full project membership from the safely
// traversable prefix. Missing dimensions never imply a parent or a sibling.
func organizationDevicePath(project Project, dimensions map[string]organizationDimension, labels map[string]string, scope OrganizationScope) ([]LabelValue, bool) {
	matchingDimensions := make(map[string]string)
	path := make([]LabelValue, 0, len(project.Dimensions))
	seen := make(map[string]bool, len(project.Dimensions))
	for i, key := range project.Dimensions {
		value := labels[key]
		if _, registered := dimensions[key]; !registered || value == "" {
			continue
		}
		matchingDimensions[key] = value
		if len(path) == i && !seen[key] {
			path = append(path, LabelValue{Key: key, Value: value})
		}
		seen[key] = true
	}
	if scope.Nodes != nil && !scope.Global {
		return path, len(matchingDimensions) != 0 && scope.AllowsPath(project.ID, path)
	}
	if len(matchingDimensions) == 0 || !scope.AllowsLabels(matchingDimensions) {
		return nil, false
	}
	if !scope.AllowsLabels(organizationPathLabels(path)) {
		return []LabelValue{}, true
	}
	return path, true
}

func projectOrganizationSnapshot(projects map[string]Project, dimensions map[string]organizationDimension, paths map[string]map[string][]LabelValue, records []organizationDeviceRecord, scope OrganizationScope) organizationSnapshot {
	snapshot := organizationSnapshot{
		nodes: make(map[string]*organizationTreeNode), memberships: make(map[string]map[string]OrganizationMembership),
		devices: records,
	}
	for _, project := range projects {
		if scope.Global {
			snapshot.addPath(project, nil, scope, false)
		}
		for _, path := range paths[project.ID] {
			if validateOrganizationPathShape(project, path) == nil &&
				organizationPathAllowed(dimensions, path) && scope.AllowsPath(project.ID, path) {
				snapshot.addPath(project, path, scope, false)
			}
		}
	}
	for _, record := range records {
		for _, project := range projects {
			path, ok := organizationDevicePath(project, dimensions, record.labels, scope)
			if !ok {
				continue
			}
			snapshot.addPath(project, path, scope, true)
			id := record.device.ID
			if snapshot.memberships[id] == nil {
				snapshot.memberships[id] = make(map[string]OrganizationMembership)
			}
			snapshot.memberships[id][project.ID] = OrganizationMembership{ProjectID: project.ID, Path: path}
		}
	}
	for id, entry := range snapshot.nodes {
		node := &entry.node
		if len(node.Path) == 0 {
			node.PolicyBindable = true
			continue
		}
		registered, exists := paths[node.ProjectID][id]
		node.PolicyBindable = exists && slices.Equal(node.Path, registered) &&
			validateOrganizationPathShape(projects[node.ProjectID], registered) == nil &&
			organizationPathAllowed(dimensions, registered)
	}
	return snapshot
}

func organizationPageBounds(page, size, total int) (int, int, int, int) {
	page = max(page, 1)
	if size != 10 && size != 20 && size != 50 {
		size = 10
	}
	_, offset := filePage(page, size)
	start := int(min(offset, int64(total)))
	return page, size, start, start + min(size, total-start)
}

func sortOrganizationNodes(nodes []OrganizationNode) {
	sort.Slice(nodes, func(i, j int) bool {
		left, right := nodes[i], nodes[j]
		if left.ProjectID != right.ProjectID {
			return left.ProjectID < right.ProjectID
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		return left.ID < right.ID
	})
}

func (s organizationSnapshot) withinNode(node OrganizationNode, ancestorID string) bool {
	for node.ParentID != nil {
		if *node.ParentID == ancestorID {
			return true
		}
		node = s.nodes[*node.ParentID].node
	}
	return false
}

func (s organizationSnapshot) treePage(query OrganizationTreeQuery) OrganizationTreePage {
	result := OrganizationTreePage{Nodes: []OrganizationNode{}, Ancestors: []OrganizationNode{}}
	result.Page, result.PageSize, _, _ = organizationPageBounds(query.Page, query.PageSize, 0)
	if query.ParentID != "" {
		parent, found := s.nodes[query.ParentID]
		if !found || query.ProjectID != "" && parent.node.ProjectID != query.ProjectID {
			return result
		}
	}

	search := strings.ToLower(strings.TrimSpace(query.Search))
	for _, entry := range s.nodes {
		node := entry.node
		if query.ProjectID != "" && node.ProjectID != query.ProjectID {
			continue
		}
		switch {
		case search != "":
			if !strings.Contains(strings.ToLower(node.Name), search) ||
				query.ParentID != "" && !s.withinNode(node, query.ParentID) {
				continue
			}
		case query.ParentID == "":
			if node.ParentID != nil {
				continue
			}
		default:
			if node.ParentID == nil || *node.ParentID != query.ParentID {
				continue
			}
		}
		result.Nodes = append(result.Nodes, node)
	}
	sortOrganizationNodes(result.Nodes)
	result.Total = len(result.Nodes)
	page, size, start, end := organizationPageBounds(query.Page, query.PageSize, result.Total)
	result.Page, result.PageSize, result.Nodes = page, size, result.Nodes[start:end]

	if search != "" {
		seen := make(map[string]bool, len(result.Nodes))
		for _, node := range result.Nodes {
			seen[node.ID] = true
		}
		for _, node := range result.Nodes {
			for parent := node.ParentID; parent != nil && !seen[*parent]; {
				seen[*parent] = true
				ancestor := s.nodes[*parent].node
				result.Ancestors = append(result.Ancestors, ancestor)
				parent = ancestor.ParentID
			}
		}
		sortOrganizationNodes(result.Ancestors)
	}
	return result
}

func organizationDeviceMatches(record organizationDeviceRecord, query OrganizationDeviceQuery, labels map[string]string, tags []string, search string) bool {
	d := record.device
	if query.KnownRemotePlatforms && capability.NormalizePlatform(d.Platform) == capability.PlatformUnknown {
		return false
	}
	if query.DeviceIDExact != "" && query.DeviceIDExact != d.ID ||
		query.NameExact != "" && query.NameExact != d.Name ||
		query.NameContains != "" && !strings.Contains(d.Name, query.NameContains) {
		return false
	}
	if query.Platform != "" && capability.NormalizePlatform(d.Platform) != capability.NormalizePlatform(query.Platform) {
		return false
	}
	if query.Filters.Type != "" && query.Filters.Type != d.Type || query.Filters.Status != "" && query.Filters.Status != d.Status {
		return false
	}
	if search != "" && !strings.Contains(strings.ToLower(d.ID), search) &&
		!strings.Contains(strings.ToLower(d.Name), search) && !strings.Contains(strings.ToLower(d.Address), search) {
		return false
	}
	for key, value := range labels {
		if record.labels[key] != value {
			return false
		}
	}
	for _, tag := range tags {
		if !slices.Contains(record.tags, tag) {
			return false
		}
	}
	return true
}

func (s organizationSnapshot) devicePage(query OrganizationDeviceQuery) OrganizationDevicePage {
	result := OrganizationDevicePage{Devices: []OrganizationDevice{}, ProjectNames: map[string]string{}}
	result.Page, result.PageSize, _, _ = organizationPageBounds(query.Page, query.PageSize, 0)
	var selected *organizationTreeNode
	if query.OrgNodeID != "" {
		selected = s.nodes[query.OrgNodeID]
		if selected == nil || query.ProjectID != "" && selected.node.ProjectID != query.ProjectID {
			return result
		}
	}
	labels := normalizedLabelFilters(query.Filters)
	tags := normalizedTags(query.Filters.Tags)
	search := strings.ToLower(query.Filters.Keyword)
	for _, record := range s.devices {
		if !organizationDeviceMatches(record, query, labels, tags, search) {
			continue
		}
		memberships := s.memberships[record.device.ID]
		row := OrganizationDevice{Device: record.device, OrganizationPath: []LabelValue{}}
		switch {
		case selected != nil:
			membership, ok := memberships[selected.node.ProjectID]
			if !ok || len(membership.Path) < len(selected.node.Path) ||
				!slices.Equal(membership.Path[:len(selected.node.Path)], selected.node.Path) {
				continue
			}
			row.OrganizationProjectID, row.OrganizationPath = membership.ProjectID, membership.Path
		case query.ProjectID != "":
			membership, ok := memberships[query.ProjectID]
			if !ok {
				continue
			}
			row.OrganizationProjectID, row.OrganizationPath = membership.ProjectID, membership.Path
		case len(memberships) == 1:
			for _, membership := range memberships {
				row.OrganizationProjectID, row.OrganizationPath = membership.ProjectID, membership.Path
			}
		case len(memberships) > 1:
			for _, membership := range memberships {
				row.OrganizationCandidates = append(row.OrganizationCandidates, membership)
			}
			sort.Slice(row.OrganizationCandidates, func(i, j int) bool {
				return row.OrganizationCandidates[i].ProjectID < row.OrganizationCandidates[j].ProjectID
			})
		}
		result.Devices = append(result.Devices, row)
	}
	sort.Slice(result.Devices, func(i, j int) bool { return result.Devices[i].Device.ID < result.Devices[j].Device.ID })
	result.Total = len(result.Devices)
	page, size, start, end := organizationPageBounds(query.Page, query.PageSize, result.Total)
	result.Page, result.PageSize, result.Devices = page, size, result.Devices[start:end]
	// Reuse the scoped tree and return names only for projects represented on this page.
	addProjectName := func(projectID string) {
		if projectID == "" || result.ProjectNames[projectID] != "" {
			return
		}
		if root := s.nodes[OrganizationNodeID(projectID, nil)]; root != nil {
			result.ProjectNames[projectID] = root.node.Name
		}
	}
	for _, row := range result.Devices {
		addProjectName(row.OrganizationProjectID)
		for _, membership := range row.OrganizationCandidates {
			addProjectName(membership.ProjectID)
		}
	}
	return result
}

func readOrganizationProjects(ctx context.Context, tx *sql.Tx) (map[string]Project, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, display_name, dimensions FROM fleet.projects`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := make(map[string]Project)
	for rows.Next() {
		var project Project
		if err := rows.Scan(&project.ID, &project.DisplayName, pq.Array(&project.Dimensions)); err != nil {
			return nil, err
		}
		projects[project.ID] = project
	}
	return projects, rows.Err()
}

func readOrganizationDimensions(ctx context.Context, tx *sql.Tx) (map[string]organizationDimension, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT k.key, k.controlled, v.value FROM fleet.label_keys k
		LEFT JOIN fleet.label_values v ON v.key = k.key AND k.controlled
		WHERE k.kind = 'dimension' AND EXISTS (SELECT 1 FROM fleet.projects p WHERE k.key = ANY(p.dimensions))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	dimensions := make(map[string]organizationDimension)
	for rows.Next() {
		var key string
		var controlled bool
		var value sql.NullString
		if err := rows.Scan(&key, &controlled, &value); err != nil {
			return nil, err
		}
		dimension, exists := dimensions[key]
		if !exists {
			dimension = organizationDimension{controlled: controlled, values: make(map[string]bool)}
			dimensions[key] = dimension
		}
		if value.Valid {
			dimension.values[value.String] = true
		}
	}
	return dimensions, rows.Err()
}

func readOrganizationPaths(ctx context.Context, tx *sql.Tx) (map[string]map[string][]LabelValue, error) {
	rows, err := tx.QueryContext(ctx, `SELECT project_id, node_id, path FROM fleet.project_organization_paths`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	paths := make(map[string]map[string][]LabelValue)
	for rows.Next() {
		var projectID, id string
		var raw []byte
		if err := rows.Scan(&projectID, &id, &raw); err != nil {
			return nil, err
		}
		var path []LabelValue
		if err := json.Unmarshal(raw, &path); err != nil {
			return nil, err
		}
		if paths[projectID] == nil {
			paths[projectID] = make(map[string][]LabelValue)
		}
		paths[projectID][id] = path
	}
	return paths, rows.Err()
}

// The native list and Jarvis reporting use the same label grant semijoin.
// Both relations alias the row's device ID as d.id.
const organizationGrantCTE = `grants AS (
	SELECT key, value FROM unnest($2::text[], $3::text[]) AS g(key, value)
)`

const organizationDeviceVisibilitySQL = `($1::boolean OR EXISTS (
	SELECT 1 FROM reporting.device_scope_labels_v label
	JOIN grants g ON label.key = g.key AND (g.value = '' OR label.value = g.value)
	WHERE label.device_id = d.id
))`

func readOrganizationDeviceRecords(ctx context.Context, tx *sql.Tx, scope OrganizationScope, includeTags bool) ([]organizationDeviceRecord, error) {
	keys, values := make([]string, 0, len(scope.Grants)), make([]string, 0, len(scope.Grants))
	for _, grant := range scope.Grants {
		keys, values = append(keys, grant.Key), append(values, grant.Value)
	}
	// Limit devices before labels or tags are aggregated.
	predicate := organizationDeviceVisibilitySQL
	grantCTE := organizationGrantCTE + ", "
	args := []any{scope.Global, pq.Array(keys), pq.Array(values), includeTags}
	includeTagsArgument := "$4"
	if scope.Nodes != nil {
		nodes, err := marshalRBACSelectors(scope.Nodes)
		if err != nil {
			return nil, err
		}
		predicate = "($1::boolean OR " + rbacNodePredicate("d.id", 2) + ")"
		grantCTE = ""
		args = []any{scope.Global, nodes, includeTags}
		includeTagsArgument = "$3"
	}
	rows, err := tx.QueryContext(ctx, `
		WITH `+grantCTE+`visible_devices AS MATERIALIZED (
			SELECT id, name, type, address, status, last_heartbeat, firmware, platform, os_arch, agent_version
			FROM fleet.devices d
			WHERE `+predicate+`
		)
		SELECT id, name, type, address, status, last_heartbeat, firmware, platform, os_arch, agent_version,
			COALESCE((SELECT jsonb_object_agg(dl.key, dl.value) FROM fleet.device_labels dl WHERE dl.device_id = d.id), '{}'::jsonb),
			CASE WHEN `+includeTagsArgument+`::boolean THEN COALESCE((SELECT jsonb_agg(dt.tag) FROM fleet.device_tags dt WHERE dt.device_id = d.id), '[]'::jsonb)
				ELSE '[]'::jsonb END
		FROM visible_devices d
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now()
	var records []organizationDeviceRecord
	for rows.Next() {
		var d device.Device
		var platform, osArch, agentVersion sql.NullString
		var labelsJSON, tagsJSON []byte
		if err := rows.Scan(&d.ID, &d.Name, &d.Type, &d.Address, &d.Status, &d.LastHeartbeat, &d.Firmware,
			&platform, &osArch, &agentVersion, &labelsJSON, &tagsJSON); err != nil {
			return nil, err
		}
		record := organizationDeviceRecord{device: d}
		if err := json.Unmarshal(labelsJSON, &record.labels); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(tagsJSON, &record.tags); err != nil {
			return nil, err
		}
		record.device.Region = record.labels["region"]
		record.device.Platform, record.device.OSArch, record.device.AgentVersion = platform.String, osArch.String, agentVersion.String
		applyEffectiveDeviceStatus(&record.device, now)
		records = append(records, record)
	}
	return records, rows.Err()
}

func loadOrganizationSnapshot(ctx context.Context, tx *sql.Tx, scope OrganizationScope) (organizationSnapshot, error) {
	return readOrganizationSnapshot(ctx, tx, scope, false)
}

func readOrganizationSnapshot(ctx context.Context, tx *sql.Tx, scope OrganizationScope, includeTags bool) (organizationSnapshot, error) {
	projects, err := readOrganizationProjects(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	dimensions, err := readOrganizationDimensions(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	paths, err := readOrganizationPaths(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	devices, err := readOrganizationDeviceRecords(ctx, tx, scope, includeTags)
	if err != nil {
		return organizationSnapshot{}, err
	}
	return projectOrganizationSnapshot(projects, dimensions, paths, devices, scope), nil
}

func (s *PGStore) ListOrganizationTree(ctx context.Context, scope OrganizationScope, query OrganizationTreeQuery) (OrganizationTreePage, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return OrganizationTreePage{}, err
	}
	defer tx.Rollback()
	snapshot, err := loadOrganizationSnapshot(ctx, tx, scope)
	if err != nil {
		return OrganizationTreePage{}, err
	}
	return snapshot.treePage(query), tx.Commit()
}

func (s *PGStore) ListOrganizationDevices(ctx context.Context, scope OrganizationScope, query OrganizationDeviceQuery) (OrganizationDevicePage, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return OrganizationDevicePage{}, err
	}
	defer tx.Rollback()
	snapshot, err := readOrganizationSnapshot(ctx, tx, scope, len(query.Filters.Tags) != 0)
	if err != nil {
		return OrganizationDevicePage{}, err
	}
	return snapshot.devicePage(query), tx.Commit()
}

// lockOrganizationPath protects the validated project definition and dictionary
// entries until the caller commits its path or enrollment update.
func lockOrganizationPath(ctx context.Context, tx *sql.Tx, projectID string, path []LabelValue) (Project, error) {
	return lockOrganizationPathDictionary(ctx, tx, projectID, path, false)
}

func lockOrganizationPathDictionary(ctx context.Context, tx *sql.Tx, projectID string, path []LabelValue, createLeafValue bool) (Project, error) {
	var project Project
	err := tx.QueryRowContext(ctx, `SELECT id, display_name, dimensions FROM fleet.projects WHERE id = $1 FOR SHARE`, projectID).
		Scan(&project.ID, &project.DisplayName, pq.Array(&project.Dimensions))
	if err != nil {
		return Project{}, err
	}
	if err := validateOrganizationPathShape(project, path); err != nil {
		return Project{}, err
	}
	sorted := slices.Clone(path)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	for _, pair := range sorted {
		var value string
		if createLeafValue && pair == path[len(path)-1] {
			// Fence metadata changes before inserting into the shared dictionary.
			err = tx.QueryRowContext(ctx, `
				SELECT key FROM fleet.label_keys WHERE key = $1 AND kind = 'dimension' AND controlled FOR SHARE
			`, pair.Key).Scan(&value)
			if errors.Is(err, sql.ErrNoRows) {
				return Project{}, ErrControlledLabelValue
			}
			if err != nil {
				return Project{}, err
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO fleet.label_values (key, value) VALUES ($1, $2) ON CONFLICT (key, value) DO NOTHING
			`, pair.Key, pair.Value)
			if err != nil {
				return Project{}, err
			}
		}
		err = tx.QueryRowContext(ctx, `
			SELECT v.value FROM fleet.label_keys k JOIN fleet.label_values v ON v.key = k.key
			WHERE k.key = $1 AND v.value = $2 AND k.kind = 'dimension' AND k.controlled
			FOR SHARE OF k, v`, pair.Key, pair.Value).Scan(&value)
		if errors.Is(err, sql.ErrNoRows) {
			return Project{}, ErrControlledLabelValue
		}
		if err != nil {
			return Project{}, err
		}
	}
	return project, nil
}

// OrganizationLeafValueRegistrar atomically registers an organization path and its final controlled value.
type OrganizationLeafValueRegistrar interface {
	RegisterOrganizationPathWithLeafValue(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error)
}

func (s *PGStore) RegisterOrganizationPath(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error) {
	return s.registerOrganizationPath(ctx, projectID, path, false)
}

func (s *PGStore) RegisterOrganizationPathWithLeafValue(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error) {
	return s.registerOrganizationPath(ctx, projectID, path, true)
}

func (s *PGStore) registerOrganizationPath(ctx context.Context, projectID string, path []LabelValue, createLeafValue bool) (OrganizationNode, bool, error) {
	var node OrganizationNode
	var created bool
	err := s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if _, err := lockOrganizationPathDictionary(ctx, tx, projectID, path, createLeafValue); err != nil {
			return err
		}
		for depth := 1; depth <= len(path); depth++ {
			prefix := path[:depth]
			raw, err := json.Marshal(prefix)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `
				INSERT INTO fleet.project_organization_paths (project_id, node_id, path)
				VALUES ($1, $2, $3::jsonb) ON CONFLICT (project_id, node_id) DO NOTHING
			`, projectID, OrganizationNodeID(projectID, prefix), string(raw))
			if err != nil {
				return err
			}
			count, err := res.RowsAffected()
			if err != nil {
				return err
			}
			*changed = *changed || count > 0
			if depth == len(path) {
				created = count == 1
			}
		}
		snapshot, err := loadOrganizationSnapshot(ctx, tx, OrganizationScope{Global: true})
		if err != nil {
			return err
		}
		matched := snapshot.nodes[OrganizationNodeID(projectID, path)]
		if matched == nil {
			return ErrInvalidOrganizationPath
		}
		node = matched.node
		return nil
	})
	if err != nil {
		return OrganizationNode{}, false, err
	}
	return node, created, nil
}

func (s *MockStore) organizationDimensionsLocked() map[string]organizationDimension {
	dimensions := make(map[string]organizationDimension)
	for key, info := range s.labelKeys {
		if info.Kind == LabelKindDimension {
			dimensions[key] = organizationDimension{controlled: info.Controlled, values: s.labelValues[key]}
		}
	}
	if _, exists := s.labelKeys["region"]; !exists {
		dimensions["region"] = organizationDimension{}
	}
	return dimensions
}

func (s *MockStore) organizationSnapshotLocked(scope OrganizationScope, includeTags bool) organizationSnapshot {
	now := time.Now()
	var records []organizationDeviceRecord
	for _, d := range s.devices {
		labels := make(map[string]string, len(s.deviceLabels[d.ID])+1)
		for key, label := range s.deviceLabels[d.ID] {
			labels[key] = label.Value
		}
		if _, hasRegion := labels["region"]; !hasRegion && d.Region != "" {
			labels["region"] = d.Region
		}
		if !scope.AllowsLabels(labels) {
			continue
		}
		d.Region = labels["region"]
		applyEffectiveDeviceStatus(&d, now)
		// The new projection needs only summary fields, without credentials.
		summary := device.Device{
			ID: d.ID, Name: d.Name, Type: d.Type, Region: d.Region, Address: d.Address,
			Status: d.Status, LastHeartbeat: d.LastHeartbeat, Firmware: d.Firmware,
			Platform: d.Platform, OSArch: d.OSArch, AgentVersion: d.AgentVersion,
		}
		record := organizationDeviceRecord{device: summary, labels: labels}
		if includeTags {
			for tag := range s.deviceTags[d.ID] {
				record.tags = append(record.tags, tag)
			}
		}
		records = append(records, record)
	}
	return projectOrganizationSnapshot(s.projects, s.organizationDimensionsLocked(), s.organizationPaths, records, scope)
}

func (s *MockStore) ListOrganizationTree(ctx context.Context, scope OrganizationScope, query OrganizationTreeQuery) (OrganizationTreePage, error) {
	if err := ctx.Err(); err != nil {
		return OrganizationTreePage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.organizationSnapshotLocked(scope, false).treePage(query), nil
}

func (s *MockStore) ListOrganizationDevices(ctx context.Context, scope OrganizationScope, query OrganizationDeviceQuery) (OrganizationDevicePage, error) {
	if err := ctx.Err(); err != nil {
		return OrganizationDevicePage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.organizationSnapshotLocked(scope, len(query.Filters.Tags) != 0).devicePage(query), nil
}

func (s *MockStore) RegisterOrganizationPath(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error) {
	return s.registerOrganizationPath(ctx, projectID, path, false)
}

func (s *MockStore) RegisterOrganizationPathWithLeafValue(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error) {
	return s.registerOrganizationPath(ctx, projectID, path, true)
}

func (s *MockStore) registerOrganizationPath(ctx context.Context, projectID string, path []LabelValue, createLeafValue bool) (OrganizationNode, bool, error) {
	if err := ctx.Err(); err != nil {
		return OrganizationNode{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	project, ok := s.projects[projectID]
	if !ok {
		return OrganizationNode{}, false, sql.ErrNoRows
	}
	if err := validateOrganizationPathShape(project, path); err != nil {
		return OrganizationNode{}, false, err
	}
	dimensions := s.organizationDimensionsLocked()
	strictPath := path
	if createLeafValue {
		strictPath = path[:len(path)-1]
	}
	if !organizationPathAllowed(dimensions, strictPath) {
		return OrganizationNode{}, false, ErrControlledLabelValue
	}
	if createLeafValue {
		leaf := path[len(path)-1]
		if dimension, ok := dimensions[leaf.Key]; !ok || !dimension.controlled {
			return OrganizationNode{}, false, ErrControlledLabelValue
		}
		if s.labelValues[leaf.Key] == nil {
			s.labelValues[leaf.Key] = make(map[string]bool)
		}
		s.labelValues[leaf.Key][leaf.Value] = true
	}
	if s.organizationPaths == nil {
		s.organizationPaths = make(map[string]map[string][]LabelValue)
	}
	if s.organizationPaths[projectID] == nil {
		s.organizationPaths[projectID] = make(map[string][]LabelValue)
	}
	paths := s.organizationPaths[projectID]
	id := OrganizationNodeID(projectID, path)
	_, exists := paths[id]
	for depth := 1; depth <= len(path); depth++ {
		prefix := path[:depth]
		paths[OrganizationNodeID(projectID, prefix)] = slices.Clone(prefix)
	}
	snapshot := s.organizationSnapshotLocked(OrganizationScope{Global: true}, false)
	return snapshot.nodes[id].node, !exists, nil
}
