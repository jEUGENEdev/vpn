package platform

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// wf.Session has no public transaction API. Use a single non-dynamic engine
// handle for all reads and writes, without accessing private library fields.
// These are the fwpmtypes.h layouts for the 64-bit Windows agent. In
// FWPM_FILTER0 rawContext and providerContextKey share one 16-byte union.
type wfpDisplay struct{ name, description *uint16 }
type wfpBlob struct {
	size uint32
	data *uint16
}
type nativeProvider struct {
	id      wf.ProviderID
	display wfpDisplay
	flags   uint32
	data    wfpBlob
	service *uint16
}
type nativeSublayer struct {
	id       wf.SublayerID
	display  wfpDisplay
	flags    uint32
	provider *wf.ProviderID
	data     wfpBlob
	weight   uint16
}
type nativeCondition struct {
	field wf.FieldID
	op    wf.MatchType
	wfpValue
}
type wfpValue struct {
	typ   uint32
	value uintptr
}
type wfpWeight struct {
	typ   uint32
	value *uint64
}
type nativeFilter struct {
	id              wf.RuleID
	display         wfpDisplay
	flags           uint32
	provider        *wf.ProviderID
	data            wfpBlob
	layer           wf.LayerID
	sublayer        wf.SublayerID
	weight          wfpWeight
	count           uint32
	conditions      *nativeCondition
	action          wf.Action
	actionKey       windows.GUID
	context         [2]uint64
	reserved        *windows.GUID
	filterID        uint64
	effectiveWeight wfpWeight
}

const (
	persistent       = 1
	clearActionRight = 8
	// BFE may index filters during insertion. Only this lookup optimization
	// can differ on readback. Disabled and unknown flags must still fail.
	filterIndexed = 0x40 // FWPM_FILTER_FLAG_INDEXED
	fwpUint8      = 1
	fwpUint16     = 2
	fwpUint32     = 3
	fwpUint64     = 4
	fwpByteBlob   = 12
)

var fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

// These APIs return the DWORD error directly, not via GetLastError.
//
//go:uintptrescapes
func wfpCall(name string, args ...uintptr) error {
	code, _, _ := fwpuclnt.NewProc(name).Call(args...)
	if code != 0 {
		return fmt.Errorf("%s: %w", name, syscall.Errno(code))
	}
	return nil
}

type nativeWFP uintptr

func openWFP() (nativeWFP, error) {
	if unsafe.Sizeof(nativeFilter{}) != 200 || unsafe.Sizeof(nativeCondition{}) != 40 {
		return 0, errors.New("WFP: unsupported Windows ABI")
	}
	var s nativeWFP
	// RPC_C_AUTHN_WINNT, local engine, default non-dynamic session.
	err := wfpCall("FwpmEngineOpen0", 0, 10, 0, 0, uintptr(unsafe.Pointer(&s)))
	return s, err
}

func updateWFP(want []wfpObject) (err error) {
	s, err := openWFP()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.close()) }()
	return applyWFP(s, want)
}

func (s nativeWFP) close() error  { return wfpCall("FwpmEngineClose0", uintptr(s)) }
func (s nativeWFP) begin() error  { return wfpCall("FwpmTransactionBegin0", uintptr(s), 0) }
func (s nativeWFP) commit() error { return wfpCall("FwpmTransactionCommit0", uintptr(s)) }
func (s nativeWFP) abort() error  { return wfpCall("FwpmTransactionAbort0", uintptr(s)) }

func (s nativeWFP) remove(k wfpKey) error {
	proc := "FwpmFilterDeleteByKey0"
	switch k {
	case providerKey:
		proc = "FwpmProviderDeleteByKey0"
	case sublayerKey:
		proc = "FwpmSubLayerDeleteByKey0"
	}
	return wfpCall(proc, uintptr(s), uintptr(unsafe.Pointer(&k.ID)))
}

func (s nativeWFP) add(r wfpObject) error {
	display := wfpDisplay{name: windows.StringToUTF16Ptr("Сеть")}
	switch r.key {
	case providerKey:
		p := nativeProvider{id: provider, display: display, flags: persistent}
		return wfpCall("FwpmProviderAdd0", uintptr(s), uintptr(unsafe.Pointer(&p)), 0)
	case sublayerKey:
		sl := nativeSublayer{id: sublayer, display: display, flags: persistent, provider: &provider, weight: 65535}
		return wfpCall("FwpmSubLayerAdd0", uintptr(s), uintptr(unsafe.Pointer(&sl)), 0)
	}
	var pins runtime.Pinner
	defer pins.Unpin()
	f := makeFilter(r, &pins)
	return wfpCall("FwpmFilterAdd0", uintptr(s), uintptr(unsafe.Pointer(f)), 0, 0)
}

func makeFilter(r wfpObject, pins *runtime.Pinner) *nativeFilter {
	f := &nativeFilter{
		id:      *(*wf.RuleID)(unsafe.Pointer(&r.key.ID)),
		display: wfpDisplay{name: windows.StringToUTF16Ptr("Сеть " + r.kind)},
		flags:   persistent, provider: &provider, sublayer: sublayer,
		weight: wfpWeight{fwpUint64, &r.weight},
		layer:  wf.LayerALEAuthConnectV4, action: wf.ActionBlock,
	}
	if r.v6 {
		f.layer = wf.LayerALEAuthConnectV6
	}
	if r.kind == "deny" {
		return f
	}
	f.action = wf.ActionPermit
	f.flags |= clearActionRight
	// FWP_CONDITION_VALUE0 stores small integers inline. The pointer cases
	// must stay live and immobile while held in its untyped union.
	var cond []nativeCondition
	if r.app != "" {
		text := windows.StringToUTF16(r.app)
		blob := &wfpBlob{uint32(len(text) * 2), &text[0]}
		pins.Pin(blob)
		cond = append(cond, nativeCondition{wf.FieldALEAppID, wf.MatchTypeEqual, wfpValue{fwpByteBlob, uintptr(unsafe.Pointer(blob))}})
	}
	switch r.kind {
	case "loopback":
		cond = append(cond, nativeCondition{wf.FieldFlags, wf.MatchTypeFlagsAllSet, wfpValue{fwpUint32, uintptr(wf.ConditionFlagIsLoopback)}})
	case "tunnel":
		pins.Pin(&r.luid)
		cond = append(cond, nativeCondition{wf.FieldIPLocalInterface, wf.MatchTypeEqual, wfpValue{fwpUint64, uintptr(unsafe.Pointer(&r.luid))}})
	case "dhcp4", "dhcp6":
		cond = append(cond, nativeCondition{wf.FieldIPProtocol, wf.MatchTypeEqual, wfpValue{fwpUint8, uintptr(wf.IPProtoUDP)}},
			nativeCondition{wf.FieldIPLocalPort, wf.MatchTypeEqual, wfpValue{fwpUint16, uintptr(r.local)}},
			nativeCondition{wf.FieldIPRemotePort, wf.MatchTypeEqual, wfpValue{fwpUint16, uintptr(r.remote)}})
	}
	f.count = uint32(len(cond))
	f.conditions = &cond[0]
	return f
}

func (c nativeCondition) matches(w nativeCondition) bool {
	if c.field != w.field || c.op != w.op || c.typ != w.typ {
		return false
	}
	switch c.typ {
	case fwpByteBlob:
		a, b := *(**wfpBlob)(unsafe.Pointer(&c.value)), *(**wfpBlob)(unsafe.Pointer(&w.value))
		return a != nil && a.data != nil && a.size == b.size && slices.Equal(unsafe.Slice(a.data, a.size/2), unsafe.Slice(b.data, b.size/2))
	case fwpUint64:
		return c.value != 0 && **(**uint64)(unsafe.Pointer(&c.value)) == **(**uint64)(unsafe.Pointer(&w.value))
	case fwpUint8:
		return uint8(c.value) == uint8(w.value)
	case fwpUint16:
		return uint16(c.value) == uint16(w.value)
	case fwpUint32:
		return uint32(c.value) == uint32(w.value)
	}
	return false
}

func (f *nativeFilter) matches(r wfpObject) bool {
	var pins runtime.Pinner
	defer pins.Unpin()
	w := makeFilter(r, &pins)
	if f.id != w.id || f.provider == nil || *f.provider != provider || f.sublayer != w.sublayer ||
		f.flags&^filterIndexed != w.flags || f.layer != w.layer || f.action != w.action || f.count != w.count ||
		f.weight.typ != fwpUint64 || f.weight.value == nil || *f.weight.value != r.weight ||
		(f.count != 0 && f.conditions == nil) {
		return false
	}
	// Each expected field occurs exactly once. WFP may reorder the conditions.
	for _, wc := range unsafe.Slice(w.conditions, w.count) {
		if !slices.ContainsFunc(unsafe.Slice(f.conditions, f.count), func(c nativeCondition) bool { return c.matches(wc) }) {
			return false
		}
	}
	return true
}

// Inspect uses a new enumeration handle each time. Filter names and kernel
// IDs are display/runtime data, not evidence of ownership or correctness.
func (s nativeWFP) inspect(want []wfpObject) (seen map[wfpKey]bool, err error) {
	seen = make(map[wfpKey]bool)
	var p *nativeProvider
	err = wfpCall("FwpmProviderGetByKey0", uintptr(s), uintptr(unsafe.Pointer(&provider)), uintptr(unsafe.Pointer(&p)))
	if err == nil {
		defer fwpuclnt.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&p)))
		if p == nil || p.id != provider || (p.service != nil && *p.service != 0) {
			return nil, errors.New("WFP: provider conflict")
		}
		seen[providerKey] = len(want) != 0 && p.flags == persistent
	} else if !errors.Is(err, syscall.Errno(windows.FWP_E_PROVIDER_NOT_FOUND)) {
		return nil, err
	}

	var sl *nativeSublayer
	err = wfpCall("FwpmSubLayerGetByKey0", uintptr(s), uintptr(unsafe.Pointer(&sublayer)), uintptr(unsafe.Pointer(&sl)))
	if err == nil {
		defer fwpuclnt.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&sl)))
		if sl == nil || sl.id != sublayer || sl.provider == nil || *sl.provider != provider {
			return nil, errors.New("WFP: sublayer conflict")
		}
		seen[sublayerKey] = len(want) != 0 && sl.flags == persistent && sl.weight == 65535
	} else if !errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return nil, err
	}

	var enum windows.Handle
	if err = wfpCall("FwpmFilterCreateEnumHandle0", uintptr(s), 0, uintptr(unsafe.Pointer(&enum))); err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, wfpCall("FwpmFilterDestroyEnumHandle0", uintptr(s), uintptr(enum))) }()
	for {
		more, err := s.filterPage(enum, want, seen)
		if err != nil || !more {
			return seen, err
		}
	}
}

func (s nativeWFP) filterPage(enum windows.Handle, want []wfpObject, seen map[wfpKey]bool) (bool, error) {
	const pageSize = 128
	var page **nativeFilter
	var count uint32
	if err := wfpCall("FwpmFilterEnum0", uintptr(s), uintptr(enum), pageSize, uintptr(unsafe.Pointer(&page)), uintptr(unsafe.Pointer(&count))); err != nil {
		return false, err
	}
	if page != nil {
		defer fwpuclnt.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&page)))
	}
	if count > pageSize || (count != 0 && page == nil) {
		return false, errors.New("WFP: invalid enumeration")
	}
	for _, f := range unsafe.Slice(page, count) {
		if f == nil {
			return false, errors.New("WFP: missing filter")
		}
		if err := inspectFilter(f, want, seen); err != nil {
			return false, err
		}
	}
	return count == pageSize, nil
}

func inspectFilter(f *nativeFilter, want []wfpObject, seen map[wfpKey]bool) error {
	k := wfpKey{"filter", *(*[16]byte)(unsafe.Pointer(&f.id))}
	byProvider := f.provider != nil && *f.provider == provider
	bySublayer := f.sublayer == sublayer
	if !byProvider && !bySublayer {
		// A foreign GUID collision must not be deleted or mistaken for our rule.
		for _, r := range want {
			if r.key == k {
				return errors.New("WFP: filter GUID conflict")
			}
		}
		return nil
	}
	if !byProvider || !bySublayer {
		return errors.New("WFP: filter ownership conflict")
	}
	seen[k] = false
	for _, r := range want {
		if r.key == k {
			seen[k] = f.matches(r)
			break
		}
	}
	return nil
}
