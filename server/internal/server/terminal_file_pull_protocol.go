package server

import (
	"bytes"
	"context"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	terminalFileListType        = "terminal_file_list"
	terminalFilePullType        = "terminal_file_pull"
	terminalFileCarrierRequired = "TERMINAL_FILE_PULL_DEDICATED_CARRIER_REQUIRED"
	terminalFileMaxBytes        = 100 << 20
	terminalFileMaxEntries      = 200
	terminalFileMaxSelected     = 50
	terminalFileListMaxDuration = 20 * time.Second
	terminalFilePullMaxDuration = 8 * time.Minute
	terminalFileGrantMaxTTL     = 5 * time.Minute
)

var (
	terminalFileExtRE   = regexp.MustCompile(`^\*\.[a-z0-9]{1,12}$`)
	terminalFileGrantRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

func isTerminalFileCommandType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case terminalFileListType, terminalFilePullType:
		return true
	default:
		return false
	}
}

func isTerminalFileCommand(command *v1.Command) bool {
	return command.GetTerminalFile() != nil || isTerminalFileCommandType(command.GetCommandType())
}

func ordinaryCommandIDCarrier(ctx context.Context, st store.Store, commandID string) (string, error) {
	if commandID == "" || st == nil {
		return "", nil
	}
	if ledger, ok := st.(interface {
		TerminalConfigCommandKnown(context.Context, string) (bool, error)
	}); ok {
		if id, err := uuid.Parse(commandID); err == nil && id != uuid.Nil {
			short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
			defer cancel()
			known, err := ledger.TerminalConfigCommandKnown(short, id.String())
			if known || err != nil {
				return terminalConfigCarrierRequired, err
			}
		}
	}
	if known, err := otaCommandKnown(ctx, st, commandID); known || err != nil {
		return otaCarrierRequired, err
	}
	command, err := st.GetCommandByUUID(commandID)
	if err != nil || command == nil {
		return "", nil
	}
	switch {
	case isOTACommandType(command.CommandType):
		return otaCarrierRequired, nil
	case isTerminalFileCommandType(command.CommandType):
		return terminalFileCarrierRequired, nil
	case isTerminalConfigCommandType(command.CommandType):
		return terminalConfigCarrierRequired, nil
	default:
		return "", nil
	}
}

func validTerminalFileUUID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}

func validTerminalFileRevision(v uint64) bool { return v != 0 && v <= math.MaxInt64 }

func terminalFileText(v string, min, max int) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) >= min && utf8.RuneCountInString(v) <= max &&
		strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

func validTerminalFileQuery(q string) bool {
	if !terminalFileText(q, 0, 100) {
		return false
	}
	for _, r := range q {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) && !strings.ContainsRune(" *?._-()", r) {
			return false
		}
	}
	return true
}

func validTerminalFilePolicy(p *v1.TerminalFilePolicyBinding) bool {
	if p == nil || !validTerminalFileUUID(p.GetPolicyId()) || !validTerminalFileRevision(p.GetPolicyRevision()) ||
		!terminalFileText(p.GetRoot(), 1, 1024) || p.GetMaxBytes() == 0 || p.GetMaxBytes() > terminalFileMaxBytes ||
		len(p.GetExtensions()) < 1 || len(p.GetExtensions()) > 32 {
		return false
	}
	seen := make(map[string]bool, len(p.GetExtensions()))
	for _, ext := range p.GetExtensions() {
		if !terminalFileExtRE.MatchString(ext) || seen[ext] {
			return false
		}
		seen[ext] = true
	}
	return true
}

func terminalFileUnknownFields(m protoreflect.Message) bool {
	if len(m.GetUnknown()) != 0 {
		return true
	}
	found := false
	m.Range(func(field protoreflect.FieldDescriptor, val protoreflect.Value) bool {
		if field.Message() == nil {
			return true
		}
		if field.IsList() {
			list := val.List()
			for i := 0; i < list.Len() && !found; i++ {
				found = terminalFileUnknownFields(list.Get(i).Message())
			}
		} else {
			found = terminalFileUnknownFields(val.Message())
		}
		return !found
	})
	return found
}

func terminalFileDeadline(command *v1.Command) int64 {
	if l := command.GetTerminalFile().GetList(); l != nil {
		return l.GetDeadlineUnixMs()
	}
	return command.GetTerminalFile().GetPull().GetDeadlineUnixMs()
}

func ValidateTerminalFileCommand(command *v1.Command, deviceID string, now time.Time) error {
	if command.GetDeviceId() != deviceID {
		return ErrTerminalFileTargetMismatch
	}
	typed := command.GetTerminalFile()
	if !validTerminalFileUUID(command.GetCommandId()) || command.GetPayloadJson() != "" ||
		command.GetIssuedAt() <= 0 || command.GetIssuedAt() > now.Add(time.Second).UnixMilli() ||
		command.GetTimeoutSeconds() < 1 || command.GetTimeoutSeconds() > 600 ||
		command.GetOta() != nil || typed == nil || typed.GetVersion() != TerminalFilePullVersion || terminalFileUnknownFields(command.ProtoReflect()) ||
		proto.Size(command) > terminalFileMaxFrame {
		return ErrInvalidTerminalFileEnvelope
	}
	deadline := terminalFileDeadline(command)
	if deadline <= now.UnixMilli() || deadline <= command.GetIssuedAt() {
		return ErrInvalidTerminalFileEnvelope
	}
	switch command.GetCommandType() {
	case terminalFileListType:
		list := typed.GetList()
		if list == nil || !validTerminalFilePolicy(list.GetPolicy()) || !validTerminalFileUUID(list.GetListingId()) ||
			list.GetMaxEntries() < 1 || list.GetMaxEntries() > terminalFileMaxEntries ||
			list.GetEntryExpiresUnixMs() <= deadline || list.GetEntryExpiresUnixMs() > deadline+int64((2*time.Minute)/time.Millisecond) ||
			deadline-command.GetIssuedAt() > terminalFileListMaxDuration.Milliseconds() || !validTerminalFileQuery(list.GetQuery()) {
			return ErrInvalidTerminalFileEnvelope
		}
	case terminalFilePullType:
		pull := typed.GetPull()
		if pull == nil || !validTerminalFilePolicy(pull.GetPolicy()) || !validTerminalFileUUID(pull.GetPullId()) ||
			!validTerminalFileUUID(pull.GetListingId()) || len(pull.GetEntryIds()) < 1 || len(pull.GetEntryIds()) > terminalFileMaxSelected ||
			deadline-command.GetIssuedAt() > terminalFilePullMaxDuration.Milliseconds() {
			return ErrInvalidTerminalFileEnvelope
		}
		mode := pull.GetEncoding()
		if mode != v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_ZIP &&
			(mode != v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_RAW || len(pull.GetEntryIds()) != 1) {
			return ErrInvalidTerminalFileEnvelope
		}
		grant := pull.GetUpload()
		if grant == nil || !terminalFileGrantRE.MatchString(grant.GetCredential()) || !validTerminalFileUUID(grant.GetAttemptId()) ||
			grant.GetMaxBytes() == 0 || grant.GetMaxBytes() > pull.GetPolicy().GetMaxBytes() ||
			grant.GetExpiresUnixMs() <= now.UnixMilli() || grant.GetExpiresUnixMs() > deadline ||
			grant.GetExpiresUnixMs() > now.Add(terminalFileGrantMaxTTL).UnixMilli() {
			return ErrInvalidTerminalFileEnvelope
		}
		seen := make(map[string]bool, len(pull.GetEntryIds()))
		for _, id := range pull.GetEntryIds() {
			if !validTerminalFileUUID(id) || seen[id] {
				return ErrInvalidTerminalFileEnvelope
			}
			seen[id] = true
		}
	default:
		return ErrInvalidTerminalFileEnvelope
	}
	return nil
}

func validTerminalFileEntryName(name string) bool {
	return terminalFileText(name, 1, 255) && name == strings.TrimSpace(name) && !strings.HasPrefix(name, ".") &&
		!strings.HasSuffix(name, ".") && !strings.ContainsAny(name, `/\~:<>"|?*`)
}

func validTerminalFileEntries(entries []*v1.TerminalFileEntry, limit int) bool {
	if len(entries) > limit {
		return false
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !validTerminalFileUUID(e.GetEntryId()) || seen[e.GetEntryId()] || !validTerminalFileEntryName(e.GetName()) ||
			e.GetSizeBytes() > math.MaxInt64 {
			return false
		}
		seen[e.GetEntryId()] = true
	}
	return true
}

func validTerminalReceiptEnum(e v1.TerminalFileError) bool {
	return e >= v1.TerminalFileError_TERMINAL_FILE_ERROR_UNSPECIFIED && e <= v1.TerminalFileError_TERMINAL_FILE_ERROR_CANCELLED
}

func validateTerminalFileResultEnvelope(result *v1.CommandResult) error {
	r := result.GetTerminalFile()
	if !validTerminalFileUUID(result.GetCommandId()) || result.GetMessage() != "" || !terminalFileText(result.GetStatus(), 0, 32) ||
		r == nil || r.GetVersion() != TerminalFilePullVersion || r.GetSeq() < 1 || r.GetSeq() > 3 ||
		result.GetOta() != nil || proto.Size(result) > terminalFileMaxFrame || terminalFileUnknownFields(result.ProtoReflect()) {
		return ErrInvalidTerminalFileEnvelope
	}
	if list := r.GetListing(); list != nil {
		if !validTerminalFileUUID(list.GetListingId()) || !validTerminalFileUUID(list.GetPolicyId()) ||
			!validTerminalFileRevision(list.GetPolicyRevision()) || !validTerminalReceiptEnum(list.GetError()) ||
			!validTerminalFileEntries(list.GetEntries(), terminalFileMaxEntries) ||
			(list.GetError() != 0 && (len(list.GetEntries()) != 0 || list.GetTruncated())) {
			return ErrInvalidTerminalFileEnvelope
		}
		return nil
	}
	p := r.GetPull()
	if p == nil || !validTerminalFileUUID(p.GetPullId()) || !validTerminalFileUUID(p.GetPolicyId()) ||
		!validTerminalFileRevision(p.GetPolicyRevision()) || !validTerminalFileUUID(p.GetAttemptId()) ||
		!validTerminalReceiptEnum(p.GetError()) || !validTerminalFileEntries(p.GetManifest(), terminalFileMaxSelected) ||
		p.GetBytes() > terminalFileMaxBytes {
		return ErrInvalidTerminalFileEnvelope
	}
	switch p.GetPhase() {
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING:
		if p.GetError() != 0 || p.GetBytes() != 0 || len(p.GetSha256()) != 0 || len(p.GetManifest()) != 0 {
			return ErrInvalidTerminalFileEnvelope
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED:
		if p.GetError() != 0 || len(p.GetSha256()) != 32 || len(p.GetManifest()) == 0 {
			return ErrInvalidTerminalFileEnvelope
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED:
		if p.GetError() != 0 || len(p.GetSha256()) != 32 {
			return ErrInvalidTerminalFileEnvelope
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_FAILED:
		if p.GetError() == 0 || p.GetBytes() != 0 || len(p.GetSha256()) != 0 || len(p.GetManifest()) != 0 {
			return ErrInvalidTerminalFileEnvelope
		}
	default:
		return ErrInvalidTerminalFileEnvelope
	}
	return nil
}

func matchedTerminalFileExtension(name string, policy *v1.TerminalFilePolicyBinding) bool {
	dot := strings.LastIndexByte(name, '.')
	return dot > 0 && slices.Contains(policy.GetExtensions(), "*"+strings.ToLower(name[dot:]))
}

// ValidateTerminalFileReceipt is used under a locked reservation. The
// repository handles duplicate digests separately before applying transitions.
func ValidateTerminalFileReceipt(command *v1.Command, previous *v1.TerminalFileReceipt, result *v1.CommandResult) error {
	if command.GetCommandId() != result.GetCommandId() || command.GetDeviceId() != result.GetDeviceId() {
		return ErrTerminalFileTargetMismatch
	}
	if err := validateTerminalFileResultEnvelope(result); err != nil {
		return err
	}
	receipt := result.GetTerminalFile()
	if receipt.GetSeq() != previous.GetSeq()+1 {
		return ErrTerminalFileReceiptConflict
	}
	if listCmd := command.GetTerminalFile().GetList(); listCmd != nil {
		list := receipt.GetListing()
		p := listCmd.GetPolicy()
		if previous != nil || list == nil || list.GetListingId() != listCmd.GetListingId() || list.GetPolicyId() != p.GetPolicyId() ||
			list.GetPolicyRevision() != p.GetPolicyRevision() || len(list.GetEntries()) > int(listCmd.GetMaxEntries()) {
			return ErrTerminalFileReceiptConflict
		}
		for _, entry := range list.GetEntries() {
			if !matchedTerminalFileExtension(entry.GetName(), p) {
				return ErrInvalidTerminalFileEnvelope
			}
		}
		return nil
	}
	return validateTerminalPullTransition(command.GetTerminalFile().GetPull(), previous.GetPull(), receipt.GetPull())
}

func validateTerminalPullTransition(command *v1.TerminalFilePullCommand, last, current *v1.TerminalFilePullReceipt) error {
	p := command.GetPolicy()
	grant := command.GetUpload()
	if current == nil || command == nil || current.GetPullId() != command.GetPullId() || current.GetPolicyId() != p.GetPolicyId() ||
		current.GetPolicyRevision() != p.GetPolicyRevision() || current.GetAttemptId() != grant.GetAttemptId() {
		return ErrTerminalFileReceiptConflict
	}
	lastPhase := last.GetPhase()
	limit := min(p.GetMaxBytes(), grant.GetMaxBytes())
	switch current.GetPhase() {
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING:
		if last != nil {
			return ErrTerminalFileReceiptConflict
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED:
		if lastPhase != v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING {
			return ErrTerminalFileReceiptConflict
		}
		files := current.GetManifest()
		if current.GetBytes() > limit || len(files) != len(command.GetEntryIds()) {
			return ErrInvalidTerminalFileEnvelope
		}
		var total uint64
		for _, e := range files {
			if !slices.Contains(command.GetEntryIds(), e.GetEntryId()) || !matchedTerminalFileExtension(e.GetName(), p) ||
				e.GetSizeBytes() > limit-total {
				return ErrInvalidTerminalFileEnvelope
			}
			total += e.GetSizeBytes()
		}
		if command.GetEncoding() == v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_RAW && total != current.GetBytes() {
			return ErrInvalidTerminalFileEnvelope
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED:
		if lastPhase != v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED ||
			current.GetBytes() != last.GetBytes() || !bytes.Equal(current.GetSha256(), last.GetSha256()) ||
			(len(current.GetManifest()) > 0 && !slices.EqualFunc(current.GetManifest(), last.GetManifest(),
				func(a, b *v1.TerminalFileEntry) bool { return proto.Equal(a, b) })) {
			return ErrTerminalFileReceiptConflict
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_FAILED:
		if last != nil && lastPhase != v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING &&
			lastPhase != v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED {
			return ErrTerminalFileReceiptConflict
		}
	}
	return nil
}
