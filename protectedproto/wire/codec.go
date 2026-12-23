package rs1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

const magic = "RS1-CANON-v1\x00"

type writer struct{ b []byte }

func (w *writer) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *writer) lp(v []byte) {
	w.b = binary.BigEndian.AppendUint32(w.b, uint32(len(v)))
	w.b = append(w.b, v...)
}
func (w *writer) str(v string)               { w.lp([]byte(v)) }
func (w *writer) field(tag uint16, v []byte) { w.b = binary.BigEndian.AppendUint16(w.b, tag); w.lp(v) }
func uintBytes(v uint64) []byte              { return binary.BigEndian.AppendUint64(nil, v) }
func bindingBytes(b Binding) []byte {
	w := writer{}
	w.b = append(w.b, b.SourceProfile[:]...)
	w.b = append(w.b, b.AppProfile[:]...)
	w.b = append(w.b, b.PolicyDigest[:]...)
	for _, s := range b.ids()[:15] {
		w.str(s)
	}
	w.u64(b.Attempt)
	w.str(b.Head.StoreGeneration)
	w.u64(b.Head.Version)
	w.u64(b.Head.AuthorityRevision)
	w.u64(b.Head.OwnerEpoch)
	w.str(b.ClockEpoch)
	w.u64(b.Issued)
	w.u64(b.Until)
	w.b = append(w.b, b.G[:]...)
	w.lp(b.OriginalIntent)
	w.lp(b.Definition)
	return w.b
}
func memberBytes(ms []Member) []byte {
	w := writer{b: binary.BigEndian.AppendUint32(nil, uint32(len(ms)))}
	for _, m := range ms {
		w.b = binary.BigEndian.AppendUint16(w.b, m.ID)
		w.b = append(w.b, byte(m.State))
	}
	return w.b
}

// Encode validates, then owns the returned bytes. Inputs must not be concurrently mutated.
func Encode(f Frame) ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	w := writer{}
	vs := [][]byte{uintBytes(f.Version), f.ContractRoot[:], uintBytes(uint64(f.Kind)), []byte(f.MessageID), bindingBytes(f.Binding), uintBytes(f.EventTick), uintBytes(f.Fence), uintBytes(uint64(f.Stage)), memberBytes(f.Members), f.Payload, []byte(f.Reason)}
	for n, v := range vs {
		w.field(uint16(n+1), v)
	}
	b := append([]byte(magic), binary.BigEndian.AppendUint32(nil, uint32(len(w.b)))...)
	b = append(b, w.b...)
	h := sha256.Sum256(b)
	b = append(b, h[:]...)
	if len(b) > MaxFrame {
		return nil, ErrWire
	}
	return b, nil
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) u64() uint64 {
	v := r.take(8)
	if r.bad {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}
func (r *reader) lp(max uint32) []byte {
	v := r.take(4)
	if r.bad {
		return nil
	}
	n := binary.BigEndian.Uint32(v)
	if n > max || uint64(n) > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	return r.take(int(n))
}
func (r *reader) str() string { return string(r.lp(128)) }
func (r *reader) hash() Hash  { var h Hash; copy(h[:], r.take(32)); return h }
func parseBinding(data []byte) (Binding, error) {
	r := reader{b: data}
	b := Binding{SourceProfile: r.hash(), AppProfile: r.hash(), PolicyDigest: r.hash()}
	ss := []*string{&b.Registry, &b.Tenant, &b.Device, &b.PEK, &b.Host, &b.BrokerGeneration, &b.Boot, &b.Channel, &b.Owner, &b.Operation, &b.Command, &b.Realm, &b.Enrollment, &b.Issuer, &b.Challenge}
	for _, s := range ss {
		*s = r.str()
	}
	b.Attempt = r.u64()
	b.Head = Head{r.str(), r.u64(), r.u64(), r.u64()}
	b.ClockEpoch = r.str()
	b.Issued = r.u64()
	b.Until = r.u64()
	b.G = r.hash()
	b.OriginalIntent = bytes.Clone(r.lp(8192))
	b.Definition = bytes.Clone(r.lp(4096))
	if r.bad || len(r.b) != 0 {
		return Binding{}, ErrWire
	}
	return b, nil
}
func parseMembers(data []byte) ([]Member, error) {
	r := reader{b: data}
	v := r.take(4)
	if r.bad {
		return nil, ErrWire
	}
	n := binary.BigEndian.Uint32(v)
	if n != 0 && n != 8 {
		return nil, ErrState
	}
	var ms []Member
	for i := uint32(0); i < n; i++ {
		p := r.take(3)
		if r.bad {
			return nil, ErrWire
		}
		ms = append(ms, Member{binary.BigEndian.Uint16(p), MemberState(p[2])})
	}
	if r.bad || len(r.b) != 0 {
		return nil, ErrWire
	}
	return ms, nil
}

// Decode yields owned DATA ONLY. Even an attacker-recomputed digest never mints a port/ticket.
func Decode(data []byte) (Frame, error) {
	if len(data) < len(magic)+4+32 || len(data) > MaxFrame || string(data[:len(magic)]) != magic {
		return Frame{}, ErrWire
	}
	n := binary.BigEndian.Uint32(data[len(magic) : len(magic)+4])
	if uint64(n) != uint64(len(data)-len(magic)-4-32) {
		return Frame{}, ErrWire
	}
	h := sha256.Sum256(data[:len(data)-32])
	if !bytes.Equal(h[:], data[len(data)-32:]) {
		return Frame{}, ErrWire
	}
	r := reader{b: data[len(magic)+4 : len(data)-32]}
	vs := make([][]byte, 11)
	for i := range vs {
		p := r.take(2)
		if r.bad || binary.BigEndian.Uint16(p) != uint16(i+1) {
			return Frame{}, ErrWire
		}
		vs[i] = r.lp(MaxFrame)
	}
	if r.bad || len(r.b) != 0 {
		return Frame{}, ErrWire
	}
	for _, i := range []int{0, 2, 5, 6, 7} {
		if len(vs[i]) != 8 {
			return Frame{}, ErrWire
		}
	}
	if len(vs[1]) != 32 {
		return Frame{}, ErrWire
	}
	b, e := parseBinding(vs[4])
	if e != nil {
		return Frame{}, e
	}
	ms, e := parseMembers(vs[8])
	if e != nil {
		return Frame{}, e
	}
	var payload []byte
	if len(vs[9]) != 0 {
		payload = bytes.Clone(vs[9])
	}
	f := Frame{Version: binary.BigEndian.Uint64(vs[0]), Kind: Kind(binary.BigEndian.Uint64(vs[2])), MessageID: string(vs[3]), Binding: b, EventTick: binary.BigEndian.Uint64(vs[5]), Fence: binary.BigEndian.Uint64(vs[6]), Stage: Stage(binary.BigEndian.Uint64(vs[7])), Members: ms, Payload: payload, Reason: string(vs[10])}
	copy(f.ContractRoot[:], vs[1])
	if e := f.validate(); e != nil {
		return Frame{}, e
	}
	return f, nil
}
