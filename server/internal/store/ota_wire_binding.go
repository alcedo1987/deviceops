package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"strconv"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/protobuf/proto"
)

func (c OTACommand) BindingProto() *v1.OTABinding {
	environment := v1.OTAEnvironment_OTA_ENVIRONMENT_FIXTURE
	if c.Environment == OTAEnvironmentRelease {
		environment = v1.OTAEnvironment_OTA_ENVIRONMENT_NATIVE
	}
	return &v1.OTABinding{
		JobId: c.JobID, AttemptId: c.AttemptID, ArtifactId: c.ArtifactID,
		ArtifactSha256: c.ArtifactSHA256[:], ManifestSha256: c.ManifestSHA256[:],
		ProfileId: c.ProfileID, ProfileRevision: uint32(c.ProfileRevision),
		Environment: environment, WindowRevision: uint32(c.WindowRevision),
		NotBeforeMs: c.WindowStart.UnixMilli(), ExpiresAtMs: c.WindowEnd.UnixMilli(),
		LeaseEpoch: strconv.FormatInt(c.LeaseEpoch, 10), FrozenTargetDigest: c.TargetSetDigest[:],
	}
}

func (c OTACommand) bindingDigest() ([32]byte, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c.BindingProto())
	return sha256.Sum256(raw), err
}

func otaStreamChallenge(peer OTADevicePeer, commandID string, bind [32]byte) [32]byte {
	h := hmac.New(sha256.New, peer.StreamSHA256[:])
	h.Write([]byte("deviceops.ota.stream.challenge.v1\x00"))
	h.Write([]byte(commandID))
	h.Write(bind[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
