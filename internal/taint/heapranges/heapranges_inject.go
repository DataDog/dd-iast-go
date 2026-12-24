// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package heapranges

import (
	ddheapknobs "github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
	ddheapunsafe "unsafe"
)

//go:linkname testHookWord
func testHookWord(uint64, bool) uint64

//go:linkname testGoroutineSize
func testGoroutineSize() (uintptr, uintptr)

//go:linkname testSetHookOwner
func testSetHookOwner(uint64)

//go:linkname testOnStack
func testOnStack(ddheapunsafe.Pointer) bool

//go:linkname testUnsafeContext
func testUnsafeContext(string, []rune, uint32) bool

//go:linkname testSetRuneLength
func testSetRuneLength(bool)

//go:linkname testSetRuneGate
func testSetRuneGate(uint32)

//go:linkname testCleanStackGrow
func testCleanStackGrow() bool

//go:linkname testStackConcat
func testStackConcat() bool

//go:linkname testHookCounts
func testHookCounts(bool, uint32) uint64

//go:linkname testHookReady
func testHookReady(uint64) bool

//go:linkname runtimeGate
func runtimeGate() uint32

//go:linkname gateCompareAndSwap
func gateCompareAndSwap(uint32, uint32) bool

//go:linkname platformSupported
func platformSupported() bool

//go:linkname gateLiveCount
func gateLiveCount() uint32

//go:linkname arm64HasAtomics
func arm64HasAtomics() bool

//go:linkname tripPending
func tripPending() bool

//go:linkname needWovenRuntime runtime.ddiastHeapRangesNeedTheWovenRuntime
func needWovenRuntime()

//go:linkname accountSlab
func accountSlab()

//go:linkname testAccountedBytes
func testAccountedBytes() uint64

//go:linkname initEpoch
func initEpoch()

//go:linkname readMemoryCounters
//go:noescape
func readMemoryCounters(*[14]uint64)

//go:linkname testEpoch
func testEpoch() bool

//go:linkname takeReclaimBatch
//go:noescape
func takeReclaimBatch(*[1024]uint32)

//go:linkname reclaimBatch
//go:noescape
func reclaimBatch(*[1024]uint32)

//go:linkname testPopRecord
func testPopRecord() uint32

//go:linkname testPausePop
func testPausePop(uint32)

//go:linkname testPopPaused
func testPopPaused() bool

//go:linkname testQueueDepth
func testQueueDepth(uint32) uint32

//go:linkname testFreeUnits
func testFreeUnits() (uint64, bool)

//go:linkname testPauseRetire
func testPauseRetire(bool)

//go:linkname testRetirePaused
func testRetirePaused() bool

//go:linkname testPauseSlab
func testPauseSlab(bool)

//go:linkname testSlabPaused
func testSlabPaused() bool

//go:linkname testSlabRemaining
func testSlabRemaining() uint32

//go:linkname testPublishedReady
func testPublishedReady() uint32

//go:linkname testSlabBump
func testSlabBump(uint32) uint32

//go:linkname testAllocateLost
func testAllocateLost(uint32) uint32

//go:linkname testPauseTimeout
func testPauseTimeout() bool

//go:linkname testSnapshotEntry
func testSnapshotEntry(uint32) uint32

//go:linkname testPauseReader
func testPauseReader(uint32)

//go:linkname testReaderPaused
func testReaderPaused() bool

//go:linkname testSkipReaderEpoch
func testSkipReaderEpoch(uint32)

//go:linkname testPausePublish
func testPausePublish(uint32)

//go:linkname testPublishPaused
func testPublishPaused() bool

//go:linkname testPauseBatch
func testPauseBatch(uint32)

//go:linkname testBatchPaused
func testBatchPaused() bool

//go:linkname testHoldEpoch
func testHoldEpoch()

//go:linkname testHoldStarted
func testHoldStarted() bool

//go:linkname testReleaseHold
func testReleaseHold()

//go:linkname wovenAny
//go:noescape
func wovenAny(ddheapunsafe.Pointer, uintptr) bool

//go:linkname wovenRanges
//go:noescape
func wovenRanges(ddheapunsafe.Pointer, uintptr, ddheapunsafe.Pointer) uint32

//go:linkname wovenClear
//go:noescape
func wovenClear(ddheapunsafe.Pointer, uintptr, ddheapunsafe.Pointer)

//go:linkname wovenMark
//go:noescape
func wovenMark(ddheapunsafe.Pointer, uintptr, uint8, ddheapunsafe.Pointer) bool

//go:linkname wovenSet
//go:noescape
func wovenSet(ddheapunsafe.Pointer, uintptr, Origin, Kind, ddheapunsafe.Pointer) uint8

//go:linkname wovenCopy
//go:noescape
func wovenCopy(ddheapunsafe.Pointer, ddheapunsafe.Pointer, uintptr, Kind, Owner, ddheapunsafe.Pointer) bool

//go:linkname wovenMap
//go:noescape
func wovenMap(ddheapunsafe.Pointer, uintptr, []Input, []Segment, Kind, Owner, ddheapunsafe.Pointer) bool

//go:linkname wovenRecordRanges
//go:noescape
func wovenRecordRanges(ddheapunsafe.Pointer, ddheapunsafe.Pointer, uintptr, uint64, ddheapunsafe.Pointer)

//go:linkname wovenApplyRanges
//go:noescape
func wovenApplyRanges(ddheapunsafe.Pointer, ddheapunsafe.Pointer, uintptr, Kind, Owner, ddheapunsafe.Pointer) bool

//go:linkname wovenDroppedWrites
func wovenDroppedWrites() uint64

//go:linkname wovenSetExecutedCount
func wovenSetExecutedCount(bool)

//go:linkname wovenExecutedLowerings
func wovenExecutedLowerings() uint64

//go:linkname wovenSetReadAllReady
func wovenSetReadAllReady(bool)

//go:linkname wovenSetFmtReady
func wovenSetFmtReady(bool)

//go:linkname wovenSetStringsReady
func wovenSetStringsReady(bool)

//go:linkname wovenSetBytesReady
func wovenSetBytesReady(bool)

//go:linkname wovenSetStrconvReady
func wovenSetStrconvReady(bool)

//go:linkname wovenSetURLReady
func wovenSetURLReady(bool)

//go:linkname wovenSetReaderReady
func wovenSetReaderReady(bool)

//go:linkname wovenSetJSONReady
func wovenSetJSONReady(bool)

//go:linkname wovenSetGoroutinePrivateRead
func wovenSetGoroutinePrivateRead()

//go:linkname wovenTakeGoroutinePrivateRead
func wovenTakeGoroutinePrivateRead() bool

//go:linkname wovenSetJSONV2Ready
func wovenSetJSONV2Ready(bool)

//go:linkname wovenSetGoroutineDecoderMark
func wovenSetGoroutineDecoderMark(bool)

//go:linkname wovenGoroutineDecoderMark
func wovenGoroutineDecoderMark() bool

//go:linkname testRecord
func testRecord(uint32, uint32, uint32) uint32

//go:linkname testChainLengths
func testChainLengths(uint32) (uint32, uint32)

//go:linkname testRecordDetails
func testRecordDetails(uint32, uint64, uint8, uint8, uint8, uint32) bool

//go:linkname wovenGoroutineOwner
func wovenGoroutineOwner() Owner

//go:linkname wovenSetGoroutineOwner
func wovenSetGoroutineOwner(Owner)

//go:linkname wovenSetGoroutineToken
func wovenSetGoroutineToken(uint8)

//go:linkname wovenTakeGoroutineToken
func wovenTakeGoroutineToken(uint8) bool

//go:linkname wovenStartOwner
func wovenStartOwner(uint32, uint64) bool

//go:linkname wovenEndOwner
func wovenEndOwner(uint32, uint64) bool

//go:linkname wovenOwnerLive
func wovenOwnerLive(uint32, uint64) bool

//go:linkname wovenTakeOwnerTainted
func wovenTakeOwnerTainted(uint32) uint64

//go:linkname wovenAttachSnapshot
func wovenAttachSnapshot(uint32, uint64) bool

//go:linkname wovenRetireSnapshot
func wovenRetireSnapshot(uint32, uint64) bool

//go:linkname testWatchReusable
func testWatchReusable(bool)

//go:linkname testReadReusable
//go:noescape
func testReadReusable(*[256]uintptr) uint32

//go:linkname testFreegcEnabled
func testFreegcEnabled() bool

//go:linkname testFreegc
//go:noescape
func testFreegc(ddheapunsafe.Pointer, uintptr) bool

//go:linkname testClearHooksOff
func testClearHooksOff(uint32)

//go:linkname testClearHookCounts
func testClearHookCounts() (uint64, uint64, uint64, uint64)

//go:linkname testRetire
func testRetire(uint32, uint32, uint32) bool

//go:linkname testRetirement
func testRetirement(uint32, uint32) (uint32, uint32, uint64, uint32, uint64)

//go:linkname testSpanPoison
//go:noescape
func testSpanPoison(ddheapunsafe.Pointer, bool) bool

//go:linkname testRecordRange
func testRecordRange(uint32, uint32, uint32, uint32, uint64, uint8, uint8, uint32) bool

//go:linkname testClearFailures
func testClearFailures(uint32)

//go:linkname testMarkFailures
func testMarkFailures(uint32)

//go:linkname testWriteNoEntry
func testWriteNoEntry(uint32)

//go:linkname testSetFailures
func testSetFailures(uint32)

//go:linkname testCopyFailures
func testCopyFailures(uint32)

//go:linkname testMapFailures
func testMapFailures(uint32)

//go:linkname testSnapshotsOff
func testSnapshotsOff(uint32)

//go:linkname testRangeLimit
func testRangeLimit(uint32)

//go:linkname testRangeCollapses
func testRangeCollapses() uint64

//go:linkname testStoreSnapshot
//go:noescape
func testStoreSnapshot(uint32, uint64, ddheapunsafe.Pointer, uintptr) (uint32, bool)

//go:linkname testSnapshot
//go:noescape
func testSnapshot(uint32, uint64, ddheapunsafe.Pointer, uintptr) bool

//go:linkname wovenMayHaveTaint
//go:noescape
func wovenMayHaveTaint(ddheapunsafe.Pointer, uintptr) bool

//go:linkname testSetGate
func testSetGate(uint32)

//go:linkname testSetProbe
func testSetProbe(ddheapunsafe.Pointer, uintptr)

//go:linkname testPublishEntry
//go:noescape
func testPublishEntry(ddheapunsafe.Pointer, uint32, uint32) bool

//go:linkname testRetireOwn
func testRetireOwn(uint32) bool

//go:linkname testPoisonEntry
//go:noescape
func testPoisonEntry(ddheapunsafe.Pointer) (uint32, uint32, bool)

//go:linkname testCompareEntry
//go:noescape
func testCompareEntry(ddheapunsafe.Pointer, uint32, uint32) bool

//go:linkname testReadEntry
//go:noescape
func testReadEntry(ddheapunsafe.Pointer) uint32

//go:linkname testEntryAt
func testEntryAt(uintptr) (uint32, bool)

//go:linkname testSlotAllocated
func testSlotAllocated(uintptr) bool

//go:linkname testSpanState
//go:noescape
func testSpanState(ddheapunsafe.Pointer) uint64

//go:linkname testManualSpan
func testManualSpan() ddheapunsafe.Pointer

//go:linkname testFreeManualSpan
//go:noescape
func testFreeManualSpan(ddheapunsafe.Pointer)

//go:linkname testHeapSpanSize
//go:noescape
func testHeapSpanSize(ddheapunsafe.Pointer) uintptr

//go:linkname testSpanIdentity
//go:noescape
func testSpanIdentity(ddheapunsafe.Pointer) uintptr

//go:linkname testSpanElements
//go:noescape
func testSpanElements(ddheapunsafe.Pointer) uint32

//go:linkname testFreedSpanState
func testFreedSpanState(uintptr) (bool, bool)

//go:linkname testTablesCreated
func testTablesCreated() uint64

//go:linkname testStaleSpanTable
//go:noescape
func testStaleSpanTable(ddheapunsafe.Pointer, uint32) bool

//go:linkname testCloneSpanTable
//go:noescape
func testCloneSpanTable(ddheapunsafe.Pointer, ddheapunsafe.Pointer) bool

//go:linkname testBindTable
func testBindTable(uint32, uintptr) bool

//go:linkname testSpanRead
func testSpanRead(uint32) bool

//go:linkname testClearOnProcessor
//go:noescape
func testClearOnProcessor(ddheapunsafe.Pointer, uint32) bool

//go:linkname testRecordDrops
func testRecordDrops() uint64

//go:linkname testRecordCounts
func testRecordCounts() (uint64, uint64, uint64)

//go:linkname testSweepFixtureReset
func testSweepFixtureReset() bool

//go:linkname testSweepFixtureRun
func testSweepFixtureRun()

//go:linkname testSweepFixtureEntries
//go:noescape
func testSweepFixtureEntries(*[1024]uint32) uint64

//go:linkname testRetireTotals
func testRetireTotals() (uint64, uint64)

//go:linkname testTableBase
func testTableBase(uint32) uint64

//go:linkname testTableEntry
func testTableEntry(uint32, uint32, uint32, bool) uint32

//go:linkname inspectClassify
//go:noescape
func inspectClassify(ddheapunsafe.Pointer, uintptr) (uintptr, uintptr, uint32, bool)

//go:linkname stackClassify
func stackClassify() bool

//go:linkname publishSlab
func publishSlab(uintptr) bool

//go:linkname readySlabs
func readySlabs() uint32

//go:linkname takeRefill
func takeRefill() bool

//go:linkname tailUnits
func tailUnits() uint64

//go:linkname allocateUnits
func allocateUnits(uint32) uint32

//go:linkname slabAddress
func slabAddress(uint32) uintptr

//go:linkname setQueue
func setQueue(uint32, uint32) bool

//go:linkname queueEntry
func queueEntry(uint32) uint32

var _ = func() bool {
	needWovenRuntime()
	initEpoch()
	runtimeReadMemoryCounters = readMemoryCounters
	ddheapknobs.HookWord = testHookWord
	ddheapknobs.GoroutineSize = testGoroutineSize
	ddheapknobs.SetHookOwner = testSetHookOwner
	ddheapknobs.OnStack = testOnStack
	ddheapknobs.StackConcat = testStackConcat
	ddheapknobs.CleanStackGrow = testCleanStackGrow
	ddheapknobs.SetRuneLength = testSetRuneLength
	ddheapknobs.SetRuneGate = testSetRuneGate
	ddheapknobs.UnsafeContext = testUnsafeContext
	ddheapknobs.HookCounts = testHookCounts
	ddheapknobs.HookReady = testHookReady
	ddheapknobs.CheckEpoch = testEpoch
	runtimeTakeReclaimBatch = takeReclaimBatch
	runtimeReclaimBatch = reclaimBatch
	ddheapknobs.ReclaimRound = reclaimOnce
	ddheapknobs.PauseReclaimer = func(paused bool) { reclaimPaused.Store(paused) }
	ddheapknobs.PauseBatch = testPauseBatch
	ddheapknobs.PauseReader = testPauseReader
	ddheapknobs.ReaderPaused = testReaderPaused
	ddheapknobs.SkipReaderEpoch = testSkipReaderEpoch
	ddheapknobs.PausePublish = testPausePublish
	ddheapknobs.PublishPaused = testPublishPaused
	ddheapknobs.BatchPaused = testBatchPaused
	ddheapknobs.HoldEpoch = testHoldEpoch
	ddheapknobs.HoldStarted = testHoldStarted
	ddheapknobs.ReleaseHold = testReleaseHold
	ddheapknobs.PopRecord = testPopRecord
	ddheapknobs.PausePop = testPausePop
	ddheapknobs.PopPaused = testPopPaused
	ddheapknobs.PauseTimeout = testPauseTimeout
	ddheapknobs.PauseRetire = testPauseRetire
	ddheapknobs.RetirePaused = testRetirePaused
	ddheapknobs.PauseSlab = testPauseSlab
	ddheapknobs.SlabPaused = testSlabPaused
	ddheapknobs.SlabRemaining = testSlabRemaining
	ddheapknobs.PublishedReady = testPublishedReady
	ddheapknobs.SlabBump = testSlabBump
	ddheapknobs.AllocateLost = testAllocateLost
	ddheapknobs.ClampedSamples = ddiastClampedSamples.Load
	ddheapknobs.ReadMemoryCounters = readMemoryCounters
	ddheapknobs.QueueDepth = testQueueDepth
	ddheapknobs.FreeUnits = testFreeUnits
	ddheapknobs.SnapshotEntry = testSnapshotEntry
	runtimeGateCAS = gateCompareAndSwap
	runtimeGateState = runtimeGate
	runtimeTripPending = tripPending
	runtimePlatformSupported = platformSupported
	runtimeProbe = testSetProbe
	ddheapknobs.Gate = runtimeGate
	ddheapknobs.GateLiveCount = gateLiveCount
	ddheapknobs.Arm64HasAtomics = arm64HasAtomics
	ddheapknobs.OffReason = func() string { return offReason }
	ddheapknobs.LoweringHookPoints = func() uint64 { return loweringHookPoints }
	ddheapknobs.MappedByOS = mappedByOS.Load
	ddheapknobs.AccountedBytes = testAccountedBytes
	ddheapknobs.PlatformSupported = platformSupported
	ddheapknobs.InitialWorkerStats = func() (uint32, uint64) {
		return initialWorkerQueues.Load(), initialWorkerMapped.Load()
	}
	ddheapknobs.MapSlab = func(skipAccounting bool) (bool, uint64) {
		allocator := newSlabAllocator(slabSize)
		if skipAccounting {
			allocator.account = func() {}
		}
		_, ok := allocator.allocate()
		return ok, allocator.mapped.Load()
	}
	ddheapknobs.PauseRefiller = func(paused bool) {
		if worker := activeWorker.Load(); worker != nil {
			worker.paused.Store(paused)
		}
	}
	ddheapknobs.InitSlabWorker = func(limit uint64) (uint32, uint64, bool) {
		worker, ok := newSlabWorker(limit)
		if !ok {
			return 0, 0, false
		}
		ddheapknobs.RefillOnce = worker.refillOnce
		ddheapknobs.StartRefiller = func() { go worker.run() }
		ddheapknobs.PauseRefiller = func(paused bool) { worker.paused.Store(paused) }
		ddheapknobs.WorkerStats = func() (uint32, uint64) {
			return worker.queues.Load(), worker.allocator.mapped.Load()
		}
		return worker.queues.Load(), worker.allocator.mapped.Load(), true
	}
	runtimeAny = wovenAny
	runtimeRanges = wovenRanges
	runtimeClear = wovenClear
	runtimeMark = wovenMark
	runtimeSet = wovenSet
	runtimeCopy = wovenCopy
	runtimeMap = wovenMap
	runtimeRecordRanges = wovenRecordRanges
	runtimeApplyRanges = wovenApplyRanges
	runtimeDroppedWrites = wovenDroppedWrites
	runtimeSetExecutedCount = wovenSetExecutedCount
	runtimeExecutedLowerings = wovenExecutedLowerings
	runtimeSetReadAllReady = wovenSetReadAllReady
	runtimeSetFmtReady = wovenSetFmtReady
	runtimeSetStringsReady = wovenSetStringsReady
	runtimeSetBytesReady = wovenSetBytesReady
	runtimeSetStrconvReady = wovenSetStrconvReady
	runtimeSetURLReady = wovenSetURLReady
	runtimeSetReaderReady = wovenSetReaderReady
	runtimeSetJSONReady = wovenSetJSONReady
	runtimeSetPrivateRead = wovenSetGoroutinePrivateRead
	runtimeTakePrivateRead = wovenTakeGoroutinePrivateRead
	runtimeSetJSONV2Ready = wovenSetJSONV2Ready
	runtimeSetDecoderMark = wovenSetGoroutineDecoderMark
	runtimeDecoderMark = wovenGoroutineDecoderMark
	runtimeGoroutineOwner = wovenGoroutineOwner
	runtimeSetGoroutineOwner = wovenSetGoroutineOwner
	runtimeSetGoroutineToken = wovenSetGoroutineToken
	runtimeTakeGoroutineToken = wovenTakeGoroutineToken
	runtimeStartOwner = wovenStartOwner
	runtimeEndOwner = wovenEndOwner
	runtimeOwnerLive = wovenOwnerLive
	runtimeTakeOwnerTainted = wovenTakeOwnerTainted
	runtimeAttachSnapshot = wovenAttachSnapshot
	runtimeRetireSnapshot = wovenRetireSnapshot
	ddheapknobs.MakeRecord = testRecord
	ddheapknobs.ChainLengths = testChainLengths
	ddheapknobs.RecordDetails = testRecordDetails
	ddheapknobs.RecordRange = testRecordRange
	ddheapknobs.SpanPoison = testSpanPoison
	ddheapknobs.SetRangeLimit = testRangeLimit
	ddheapknobs.ClearFailures = testClearFailures
	ddheapknobs.MarkFailures = testMarkFailures
	ddheapknobs.WriteNoEntry = testWriteNoEntry
	ddheapknobs.SetFailures = testSetFailures
	ddheapknobs.CopyFailures = testCopyFailures
	ddheapknobs.MapFailures = testMapFailures
	ddheapknobs.SnapshotsOff = testSnapshotsOff
	ddheapknobs.RangeCollapses = testRangeCollapses
	ddheapknobs.Snapshot = testSnapshot
	ddheapknobs.StoreSnapshot = testStoreSnapshot
	ddheapknobs.WatchReusable = testWatchReusable
	ddheapknobs.ReadReusable = testReadReusable
	ddheapknobs.FreegcEnabled = testFreegcEnabled
	ddheapknobs.Freegc = testFreegc
	ddheapknobs.ClearHooksOff = testClearHooksOff
	ddheapknobs.ClearHookCounts = testClearHookCounts
	ddheapknobs.ClearOnProcessor = testClearOnProcessor
	ddheapknobs.Retire = testRetire
	ddheapknobs.Retirement = testRetirement
	runtimeMayHaveTaint = wovenMayHaveTaint
	ddheapknobs.SetGate = testSetGate
	ddheapknobs.SetProbe = testSetProbe
	ddheapknobs.CompareEntry = testCompareEntry
	ddheapknobs.PoisonEntry = testPoisonEntry
	ddheapknobs.PublishEntry = testPublishEntry
	ddheapknobs.RetireOwn = testRetireOwn
	ddheapknobs.ReadEntry = testReadEntry
	ddheapknobs.EntryAt = testEntryAt
	ddheapknobs.SlotAllocated = testSlotAllocated
	ddheapknobs.RecordDrops = testRecordDrops
	ddheapknobs.RecordCounts = testRecordCounts
	ddheapknobs.SweepFixtureReset = testSweepFixtureReset
	ddheapknobs.SweepFixtureRun = testSweepFixtureRun
	ddheapknobs.SweepFixtureEntries = testSweepFixtureEntries
	ddheapknobs.RetireTotals = testRetireTotals
	ddheapknobs.SpanState = testSpanState
	ddheapknobs.ManualSpan = testManualSpan
	ddheapknobs.FreeManualSpan = testFreeManualSpan
	ddheapknobs.HeapSpanSize = testHeapSpanSize
	ddheapknobs.SpanIdentity = testSpanIdentity
	ddheapknobs.SpanElements = testSpanElements
	ddheapknobs.FreedSpanState = testFreedSpanState
	ddheapknobs.TablesCreated = testTablesCreated
	ddheapknobs.StaleSpanTable = testStaleSpanTable
	ddheapknobs.CloneSpanTable = testCloneSpanTable
	ddheapknobs.BindTable = testBindTable
	ddheapknobs.SpanRead = testSpanRead
	ddheapknobs.TableBase = testTableBase
	ddheapknobs.TableEntry = testTableEntry
	ddheapknobs.Classify = inspectClassify
	ddheapknobs.ClassifyStack = stackClassify
	ddheapknobs.QueueEntry = queueEntry
	ddheapknobs.PublishSlab = publishSlab
	ddheapknobs.AllocateUnits = allocateUnits
	ddheapknobs.TailUnits = tailUnits
	ddheapknobs.SlabAddress = slabAddress
	ddheapknobs.ReadySlabs = readySlabs
	runtimeAccountSlab = accountSlab
	runtimePublishSlab = publishSlab
	runtimeReadySlabs = readySlabs
	runtimeTakeRefill = takeRefill
	runtimeAllocateUnits = allocateUnits
	runtimeSetQueue = setQueue
	runtimeEnabled = func() bool { return runtimeGate() == 1 }
	return true
}()
