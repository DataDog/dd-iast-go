// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package knobs provides test-only access to the woven runtime.
package knobs

import "unsafe"

var (
	HookWord        func(uint64, bool) uint64
	GoroutineSize   func() (uintptr, uintptr)
	SetHookOwner    func(uint64)
	OnStack         func(unsafe.Pointer) bool
	StackConcat     func() bool
	CleanStackGrow  func() bool
	SetRuneLength   func(bool)
	SetRuneGate     func(uint32)
	UnsafeContext   func(string, []rune, uint32) bool
	HookCounts      func(bool, uint32) uint64
	HookReady       func(uint64) bool
	CheckEpoch      func() bool
	ReclaimRound    func()
	PauseReclaimer  func(bool)
	PauseBatch      func(uint32)
	PauseReader     func(uint32)
	ReaderPaused    func() bool
	SkipReaderEpoch func(uint32)
	PausePublish    func(uint32)
	PublishPaused   func() bool
	BatchPaused     func() bool
	HoldEpoch       func()
	HoldStarted     func() bool
	ReleaseHold     func()
	PopRecord       func() uint32
	PausePop        func(uint32)
	PopPaused       func() bool
	PauseTimeout    func() bool
	SnapshotEntry   func(uint32) uint32
	Gate            func() uint32
	GateLiveCount   func() uint32
	Arm64HasAtomics func() bool
	SetGate         func(uint32)
	SetProbe        func(unsafe.Pointer, uintptr)
	OffReason       func() string
	MapSlab         func(bool) (bool, uint64)
	InitSlabWorker  func(uint64) (uint32, uint64, bool)
	MakeRecord      func(uint32, uint32, uint32) uint32
	RecordDetails   func(uint32, uint64, uint8, uint8, uint8, uint32) bool
	RecordRange     func(uint32, uint32, uint32, uint32, uint64, uint8, uint8, uint32) bool
	SpanPoison      func(unsafe.Pointer, bool) bool
	WatchReusable   func(bool)
	ReadReusable    func(*[256]uintptr) uint32
	FreegcEnabled   func() bool
	Freegc          func(unsafe.Pointer, uintptr) bool
	ClearHooksOff   func(uint32)
	ClearHookCounts func() (uint64, uint64, uint64, uint64)
	Retire          func(uint32, uint32, uint32) bool
	Retirement      func(uint32, uint32) (uint32, uint32, uint64, uint32, uint64)
	SetRangeLimit   func(uint32)
	ClearFailures   func(uint32)
	MarkFailures    func(uint32)
	WriteNoEntry    func(uint32)
	SetFailures     func(uint32)
	CopyFailures    func(uint32)
	MapFailures     func(uint32)
	SnapshotsOff    func(uint32)
	RangeCollapses  func() uint64
	Snapshot        func(uint32, uint64, unsafe.Pointer, uintptr) bool
	StoreSnapshot   func(uint32, uint64, unsafe.Pointer, uintptr) (uint32, bool)
	CompareEntry    func(unsafe.Pointer, uint32, uint32) bool
	PoisonEntry     func(unsafe.Pointer) (uint32, uint32, bool)
	PublishEntry    func(unsafe.Pointer, uint32, uint32) bool
	RetireOwn       func(uint32) bool
	ReadEntry       func(unsafe.Pointer) uint32
	EntryAt         func(uintptr) (uint32, bool)
	SlotAllocated   func(uintptr) bool
	SpanState       func(unsafe.Pointer) uint64
	CloneSpanTable  func(unsafe.Pointer, unsafe.Pointer) bool
	BindTable       func(uint32, uintptr) bool
	SpanRead        func(uint32) bool
	TableBase       func(uint32) uint64
	TableEntry      func(uint32, uint32, uint32, bool) uint32
	Classify        func(unsafe.Pointer, uintptr) (uintptr, uintptr, uint32, bool)
	ClassifyStack   func() bool
	QueueEntry      func(uint32) uint32
	PublishSlab     func(uintptr) bool
	AllocateUnits   func(uint32) uint32
	TailUnits       func() uint64
	SlabAddress     func(uint32) uintptr
	ReadySlabs      func() uint32
	RefillOnce      func()
	WorkerStats     func() (uint32, uint64)
	StartRefiller   func()
	PauseRefiller   func(bool)
)

var (
	MappedByOS         func() uint64
	AccountedBytes     func() uint64
	InitialWorkerStats func() (uint32, uint64)
	LoweringHookPoints func() uint64
	PlatformSupported  func() bool
	ClearOnProcessor   func(unsafe.Pointer, uint32) bool
	RecordDrops        func() uint64
	RecordCounts       func() (uint64, uint64, uint64)
	HeapSpanSize       func(unsafe.Pointer) uintptr
	SpanIdentity       func(unsafe.Pointer) uintptr
	SpanElements       func(unsafe.Pointer) uint32
	FreedSpanState     func(uintptr) (bool, bool)
	TablesCreated      func() uint64
	StaleSpanTable     func(unsafe.Pointer, uint32) bool
	ManualSpan         func() unsafe.Pointer
	FreeManualSpan     func(unsafe.Pointer)
)

var (
	PauseRetire        func(bool)
	RetirePaused       func() bool
	ClampedSamples     func() uint64
	ReadMemoryCounters func(*[14]uint64)
	QueueDepth         func(uint32) uint32
	FreeUnits          func() (uint64, bool)
	ChainLengths       func(uint32) (uint32, uint32)
	PauseSlab          func(bool)
	SlabPaused         func() bool
	SlabRemaining      func() uint32
	PublishedReady     func() uint32
	SlabBump           func(uint32) uint32
	AllocateLost       func(uint32) uint32
)

var (
	SweepFixtureReset   func() bool
	SweepFixtureRun     func()
	SweepFixtureEntries func(*[1024]uint32) uint64
	RetireTotals        func() (uint64, uint64)
)
