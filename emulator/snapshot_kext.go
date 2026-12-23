package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
)

var kextHandlers = map[string]kextKPIHandler{
	// kext_fairplay.go
	"kpiWaitForService":                 kpiWaitForService,
	"kpiBufferMDWithBytes":              kpiBufferMDWithBytes,
	"kpiIOAESPerformIOMD":               kpiIOAESPerformIOMD,
	"kpiIOAESPerformPtr":                kpiIOAESPerformPtr,
	"kpiReadRandom":                     kpiReadRandom,
	"kpiRandom":                         kpiRandom,
	"kpiClockGetCalendarMicrotime":      kpiClockGetCalendarMicrotime,
	"kpiMicroUptime":                    kpiMicroUptime,
	"kpiHostPrivSelf":                   kpiHostPrivSelf,
	"kpiIPCPortReleaseSend":             kpiIPCPortReleaseSend,
	"kpiHostGetSpecialPort":             kpiHostGetSpecialPort,
	"kpiVMMapCopyin":                    kpiVMMapCopyin,
	"kpiVMMapCopyout":                   kpiVMMapCopyout,
	"kpiVMMapCopyDiscard":               kpiVMMapCopyDiscard,
	"kpiVMDeallocate":                   kpiVMDeallocate,
	"kpiMachMsgDestroyFromKernelProper": kpiMachMsgDestroyFromKernelProper,
	"kpiMachMsgRPCFromKernelProper":     kpiMachMsgRPCFromKernelProper,

	// kext_kpi.go
	"kpiReturnZero":                       kpiReturnZero,
	"kpiMemMapTaggedRelease":              kpiMemMapTaggedRelease,
	"kpiCurrentTaskRO":                    kpiCurrentTaskRO,
	"kpiLookupFakeKext":                   kpiLookupFakeKext,
	"kpiOSLogStripped":                    kpiOSLogStripped,
	"kpiReturnOne":                        kpiReturnOne,
	"kpiReturnNotWaiting":                 kpiReturnNotWaiting,
	"kpiReturnMinusOne":                   kpiReturnMinusOne,
	"kpiLockNoop":                         kpiLockNoop,
	"kpiLckSpinInit":                      kpiLckSpinInit,
	"kpiIdentityArg0":                     kpiIdentityArg0,
	"kpiOSMallocTagalloc":                 kpiOSMallocTagalloc,
	"kpiOSMallocTagfree":                  kpiOSMallocTagfree,
	"kpiOSMalloc":                         kpiOSMalloc,
	"kpiOSMallocNowait":                   kpiOSMallocNowait,
	"kpiOSFree":                           kpiOSFree,
	"kpiMalloc":                           kpiMalloc,
	"kpiMallocZero":                       kpiMallocZero,
	"kpiMallocAligned":                    kpiMallocAligned,
	"kpiMallocTypeImpl":                   kpiMallocTypeImpl,
	"kpiMallocTypeVarImpl":                kpiMallocTypeVarImpl,
	"kpiOSObjectTypedNew":                 kpiOSObjectTypedNew,
	"kpiFree":                             kpiFree,
	"kpiFreeSecondArg":                    kpiFreeSecondArg,
	"kpiKallocData":                       kpiKallocData,
	"kpiKallocExt":                        kpiKallocExt,
	"kpiKallocTypeImpl":                   kpiKallocTypeImpl,
	"kpiKallocTypeVarImpl":                kpiKallocTypeVarImpl,
	"kpiKfreeData":                        kpiKfreeData,
	"kpiKfreeExt":                         kpiKfreeExt,
	"kpiKreallocExt":                      kpiKreallocExt,
	"kpiKfreeTypeImpl":                    kpiKfreeTypeImpl,
	"kpiZallocFlags":                      kpiZallocFlags,
	"kpiZallocExt":                        kpiZallocExt,
	"kpiZfree":                            kpiZfree,
	"kpiZfreeExt":                         kpiZfreeExt,
	"kpiKmemAlloc":                        kpiKmemAlloc,
	"kpiKmemAllocGuard":                   kpiKmemAllocGuard,
	"kpiKmemReallocGuard":                 kpiKmemReallocGuard,
	"kpiKmemFreeGuard":                    kpiKmemFreeGuard,
	"kpiZoneCreate":                       kpiZoneCreate,
	"kpiZoneEnableSMR":                    kpiZoneEnableSMR,
	"kpiOSAddAtomic":                      kpiOSAddAtomic,
	"kpiOSAddAtomic64":                    kpiOSAddAtomic64,
	"kpiOSIncrementAtomic":                kpiOSIncrementAtomic,
	"kpiOSDecrementAtomic":                kpiOSDecrementAtomic,
	"kpiLockAlloc":                        kpiLockAlloc,
	"kpiLockFree":                         kpiLockFree,
	"kpiLckRWDestroy":                     kpiLckRWDestroy,
	"kpiRecLockLock":                      kpiRecLockLock,
	"kpiRecLockTryLock":                   kpiRecLockTryLock,
	"kpiRecLockUnlock":                    kpiRecLockUnlock,
	"kpiRecLockHaveLock":                  kpiRecLockHaveLock,
	"kpiLckRWLockShared":                  kpiLckRWLockShared,
	"kpiLckRWLockExclusiveToShared":       kpiLckRWLockExclusiveToShared,
	"kpiLckRWLockExclusive":               kpiLckRWLockExclusive,
	"kpiLckRWTryLockShared":               kpiLckRWTryLockShared,
	"kpiLckRWTryLockExclusive":            kpiLckRWTryLockExclusive,
	"kpiLckRWLockSharedToExclusive":       kpiLckRWLockSharedToExclusive,
	"kpiLckRWUnlockShared":                kpiLckRWUnlockShared,
	"kpiLckRWUnlockExclusive":             kpiLckRWUnlockExclusive,
	"kpiLckRWDone":                        kpiLckRWDone,
	"kpiBufferMDInTaskWithOptions":        kpiBufferMDInTaskWithOptions,
	"kpiBufferMDInitTaskWithPhysicalMask": kpiBufferMDInitTaskWithPhysicalMask,
	"kpiBufferMDWithOptions":              kpiBufferMDWithOptions,
	"kpiBufferMDWithCapacity":             kpiBufferMDWithCapacity,
	"kpiBufferMDGetBytesNoCopy":           kpiBufferMDGetBytesNoCopy,
	"kpiBufferMDGetBytesNoCopyRange":      kpiBufferMDGetBytesNoCopyRange,
	"kpiBufferMDGetCapacity":              kpiBufferMDGetCapacity,
	"kpiBufferMDSetLength":                kpiBufferMDSetLength,
	"kpiBufferMDAppendBytes":              kpiBufferMDAppendBytes,
	"kpiMDWithAddressRange":               kpiMDWithAddressRange,
	"kpiMDWithOptions":                    kpiMDWithOptions,
	"kpiSubMDWithSubRange":                kpiSubMDWithSubRange,
	"kpiMDCreateMappingInTask":            kpiMDCreateMappingInTask,
	"kpiMDMap":                            kpiMDMap,
	"kpiMDGetLength":                      kpiMDGetLength,
	"kpiMDGetDirection":                   kpiMDGetDirection,
	"kpiMDGetPageCounts":                  kpiMDGetPageCounts,
	"kpiMDGetID":                          kpiMDGetID,
	"kpiMDGetDMAMapLength":                kpiMDGetDMAMapLength,
	"kpiMDReadBytes":                      kpiMDReadBytes,
	"kpiMDWriteBytes":                     kpiMDWriteBytes,
	"kpiMemDescFree":                      kpiMemDescFree,
	"kpiMemMapGetAddress":                 kpiMemMapGetAddress,
	"kpiMemMapGetLength":                  kpiMemMapGetLength,
	"kpiMemMapGetPhysicalAddress":         kpiMemMapGetPhysicalAddress,
	"kpiMemMapUnmap":                      kpiMemMapUnmap,
	"kpiMemMapFree":                       kpiMemMapFree,
	"kpiMDSetOwnership":                   kpiMDSetOwnership,
	"kpiTaskOfTokenPort":                  kpiTaskOfTokenPort,
	"kpiTaskReference":                    kpiTaskReference,
	"kpiTaskDeallocate":                   kpiTaskDeallocate,
	"kpiCurrentProc":                      kpiCurrentProc,
	"kpiCurrentTask":                      kpiCurrentTask,
	"kpiTXMConfiguration":                 kpiTXMConfiguration,
	"kpiTXMEnter":                         kpiTXMEnter,
	"kpiTXMPhysical":                      kpiTXMPhysical,
	"kpiKernelSysctlByName":               kpiKernelSysctlByName,
	"kpiCommpagePrivAddress":              kpiCommpagePrivAddress,
	"kpiVnodeOpen":                        kpiVnodeOpen,
	"kpiVnodeGetWithRef":                  kpiVnodeGetWithRef,
	"kpiBufGetblk":                        kpiBufGetblk,
	"kpiBufBrelse":                        kpiBufBrelse,
	"kpiVnopStrategy":                     kpiVnopStrategy,
	"kpiBufBiowait":                       kpiBufBiowait,
	"kpiBufBiodone":                       kpiBufBiodone,
	"kpiBufBwrite":                        kpiBufBwrite,
	"kpiBufBawrite":                       kpiBufBawrite,
	"kpiBufFlushDirtyBlks":                kpiBufFlushDirtyBlks,
	"kpiBufValid":                         kpiBufValid,
	"kpiBufFlags":                         kpiBufFlags,
	"kpiBufSetFlags":                      kpiBufSetFlags,
	"kpiBufClearFlags":                    kpiBufClearFlags,
	"kpiBufMarkInvalid":                   kpiBufMarkInvalid,
	"kpiBufError":                         kpiBufError,
	"kpiBufSetError":                      kpiBufSetError,
	"kpiBufDataptr":                       kpiBufDataptr,
	"kpiBufCount":                         kpiBufCount,
	"kpiBufSize":                          kpiBufSize,
	"kpiBufResid":                         kpiBufResid,
	"kpiBufBlkno":                         kpiBufBlkno,
	"kpiBufLblkno":                        kpiBufLblkno,
	"kpiBufDevice":                        kpiBufDevice,
	"kpiBufVnode":                         kpiBufVnode,
	"kpiBufDrvData":                       kpiBufDrvData,
	"kpiBufFsPrivate":                     kpiBufFsPrivate,
	"kpiBufSetResid":                      kpiBufSetResid,
	"kpiBufSetBlkno":                      kpiBufSetBlkno,
	"kpiBufSetLblkno":                     kpiBufSetLblkno,
	"kpiBufSetDrvData":                    kpiBufSetDrvData,
	"kpiBufSetFsPrivate":                  kpiBufSetFsPrivate,
	"kpiBufUpl":                           kpiBufUpl,
	"kpiBufUplOffset":                     kpiBufUplOffset,
	"kpiBufSetCallback":                   kpiBufSetCallback,
	"kpiBufSetFilter":                     kpiBufSetFilter,
	"kpiBufAttr":                          kpiBufAttr,
	"kpiBufattrThrottled":                 kpiBufattrThrottled,
	"kpiBufattrDelayIdleSleep":            kpiBufattrDelayIdleSleep,
	"kpiBufattrMark":                      kpiBufattrMark,
	"kpiBufattrSetCpx":                    kpiBufattrSetCpx,
	"kpiBufattrSetCpOff":                  kpiBufattrSetCpOff,
	"kpiBufattrCpx":                       kpiBufattrCpx,
	"kpiBufattrCpOff":                     kpiBufattrCpOff,
	"kpiVfsEventSignal":                   kpiVfsEventSignal,
	"kpiZoneRequire":                      kpiZoneRequire,
	"kpiVfsContextCurrent":                kpiVfsContextCurrent,
	"kpiVfsContextCreate":                 kpiVfsContextCreate,
	"kpiVfsContextRele":                   kpiVfsContextRele,
	"kpiVfsContextProc":                   kpiVfsContextProc,
	"kpiVfsContextPid":                    kpiVfsContextPid,
	"kpiVfsContextSuser":                  kpiVfsContextSuser,
	"kpiVfsContextIsSuser":                kpiVfsContextIsSuser,
	"kpiVfsContextUcred":                  kpiVfsContextUcred,
	"kpiVnodeLookup":                      kpiVnodeLookup,
	"kpiVnodeVtype":                       kpiVnodeVtype,
	"kpiVnodeSpecRdev":                    kpiVnodeSpecRdev,
	"kpiVnodePut":                         kpiVnodePut,
	"kpiVnodeRef":                         kpiVnodeRef,
	"kpiVnodeRele":                        kpiVnodeRele,
	"kpiVnodeClose":                       kpiVnodeClose,
	"kpiVnodeSetMountedOn":                kpiVnodeSetMountedOn,
	"kpiVnodeClearMountedOn":              kpiVnodeClearMountedOn,
	"kpiTaskUpdateLogicalWrites":          kpiTaskUpdateLogicalWrites,
	"kpiVnopIoctl":                        kpiVnopIoctl,
	"kpiPerfControlSubmit":                kpiPerfControlSubmit,
	"kpiPerfControlRegister":              kpiPerfControlRegister,
	"kpiCurrentThread":                    kpiCurrentThread,
	"kpiGetBSDTaskInfo":                   kpiGetBSDTaskInfo,
	"kpiGetTaskMap":                       kpiGetTaskMap,
	"kpiVMMapPageSize":                    kpiVMMapPageSize,
	"kpiProcSelf":                         kpiProcSelf,
	"kpiProcPID":                          kpiProcPID,
	"kpiProcPIDVersion":                   kpiProcPIDVersion,
	"kpiProcSelfPID":                      kpiProcSelfPID,
	"kpiProcName":                         kpiProcName,
	"kpiProcSelfName":                     kpiProcSelfName,
	"kpiProcUniqueID":                     kpiProcUniqueID,
	"kpiCopyin":                           kpiCopyin,
	"kpiCopyout":                          kpiCopyout,
	"kpiClientHasPrivilege":               kpiClientHasPrivilege,
	"kpiTaskHasEntitlement":               kpiTaskHasEntitlement,
	"kpiCopyClientEntitlement":            kpiCopyClientEntitlement,
	"kpiCopyPortNameForObjectInTask":      kpiCopyPortNameForObjectInTask,
	"kpiIOKitMakeSendRight":               kpiIOKitMakeSendRight,
	"kpiCopyObjectForPortNameInTask":      kpiCopyObjectForPortNameInTask,
	"kpiExportObjectToClient":             kpiExportObjectToClient,
	"kpiRegisterService":                  kpiRegisterService,
	"kpiCopyNotifiers":                    kpiCopyNotifiers,
	"kpiWorkLoopAlloc":                    kpiWorkLoopAlloc,
	"kpiWorkLoopOpenGate":                 kpiWorkLoopOpenGate,
	"kpiCommandGateAlloc":                 kpiCommandGateAlloc,
	"kpiCommandGateRunAction":             kpiCommandGateRunAction,
	"kpiCommandGateRunCommand":            kpiCommandGateRunCommand,
	"kpiMachAbsoluteTime":                 kpiMachAbsoluteTime,
	"kpiClockIntervalToDeadline":          kpiClockIntervalToDeadline,
	"kpiClockGetUptime":                   kpiClockGetUptime,
	"kpiThreadCallAlloc":                  kpiThreadCallAlloc,
	"kpiThreadCallEnter":                  kpiThreadCallEnter,
	"kpiThreadCallCancel":                 kpiThreadCallCancel,
	"kpiThreadCallFree":                   kpiThreadCallFree,
	"kpiThreadCallLater":                  kpiThreadCallLater,
	"kpiWorkLoopEventSource":              kpiWorkLoopEventSource,
	"kpiWorkLoopSignal":                   kpiWorkLoopSignal,
	"kpiSysctlByName":                     kpiSysctlByName,
	"kpiSemaphoreCreate":                  kpiSemaphoreCreate,
	"kpiSemaphoreDestroy":                 kpiSemaphoreDestroy,
	"kpiSemaphoreSignal":                  kpiSemaphoreSignal,
	"kpiSemaphoreSignalAll":               kpiSemaphoreSignalAll,
	"kpiSemaphoreWait":                    kpiSemaphoreWait,
	"kpiSemaphoreTimedWait":               kpiSemaphoreTimedWait,
	"kpiKernelThreadStart":                kpiKernelThreadStart,
	"kpiKernelThreadStartPriority":        kpiKernelThreadStartPriority,
	"kpiLogNoop":                          kpiLogNoop,
	"kpiPanic":                            kpiPanic,
	// kext_kpi.go additions
	"kpiZallocPermanent":                     kpiZallocPermanent,
	"kpiMDWithAddress":                       kpiMDWithAddress,
	"kpiMDDMACommandOperation":               kpiMDDMACommandOperation,
	"kpiMDGetPhysicalSegment":                kpiMDGetPhysicalSegment,
	"kpiCSIdentityGet":                       kpiCSIdentityGet,
	"kpiCSGetCDHash":                         kpiCSGetCDHash,
	"kpiProcGetCDHash":                       kpiProcGetCDHash,
	"kpiThreadSetAllocationName":             kpiThreadSetAllocationName,
	"kpiWireLevelMonitor":                    kpiWireLevelMonitor,
	"kpiAbsolutetimeToNanoseconds":           kpiAbsolutetimeToNanoseconds,
	"kpiNanosecondsToAbsolutetime":           kpiNanosecondsToAbsolutetime,
	"kpiNanotimeToAbsolutetime":              kpiNanotimeToAbsolutetime,
	"kpiClockIntervalToAbsolutetimeInterval": kpiClockIntervalToAbsolutetimeInterval,
	"kpiClockAbsolutetimeIntervalToDeadline": kpiClockAbsolutetimeIntervalToDeadline,
	"kpiAbsolutetimeToMicrotime":             kpiAbsolutetimeToMicrotime,
	"kpiClockGetSystemMicrotime":             kpiClockGetSystemMicrotime,
	"kpiClockGetSystemNanotime":              kpiClockGetSystemNanotime,
	"kpiSetAsyncReference64Task":             kpiSetAsyncReference64Task,
	"kpiCommandGateInit":                     kpiCommandGateInit,
	"kpiThreadCallLaterInternal":             kpiThreadCallLaterInternal,
	"kpiWaitqWakeAll":                        kpiWaitqWakeAll,
	"kpiWaitqWakeupNThreads":                 kpiWaitqWakeupNThreads,
	"kpiSemaphoreWaitInternal":               kpiSemaphoreWaitInternal,
	"kpiPRNGGenerate":                        kpiPRNGGenerate,
	// kext_interest.go
	"kpiMatchHandler":    kpiMatchHandler,
	"kpiInterestHandler": kpiInterestHandler,
	// kext_devfs.go
	"kpiDevfsMakeNode":                     kpiDevfsMakeNode,
	"kpiDevfsMadeNode":                     kpiDevfsMadeNode,
	"kpiCdevswAddWithBdev":                 kpiCdevswAddWithBdev,
	"kpiCdevswAddedWithBdev":               kpiCdevswAddedWithBdev,
	"kpiDevfsRemove":                       kpiDevfsRemove,
	"kpiRegisterSleepWakeInterest":         kpiRegisterSleepWakeInterest,
	"kpiRegisterPrioritySleepWakeInterest": kpiRegisterPrioritySleepWakeInterest,
	// kext_mmio.go
	"kpiMDWithPhysicalAddress": kpiMDWithPhysicalAddress,
	"kpiPmapFindPhys":          kpiPmapFindPhys,
	// kext_threads.go
	"kpiThreadTerminate":                     kpiThreadTerminate,
	"kpiIOLockSleep":                         kpiIOLockSleep,
	"kpiIOSleep":                             kpiIOSleep,
	"kpiLckMtxSleep":                         kpiLckMtxSleep,
	"kpiThreadWakeupThread":                  kpiThreadWakeupThread,
	"kpiAssertWait":                          kpiAssertWait,
	"kpiAssertWaitDeadline":                  kpiAssertWaitDeadline,
	"kpiMachVMRegion":                        kpiMachVMRegion,
	"kpiMachMsgSendFromKernel":               kpiMachMsgSendFromKernel,
	"kpiMachMsgSendFromKernelProper":         kpiMachMsgSendFromKernelProper,
	"kpiKernelMachMsgSendWithBuilderOptions": kpiKernelMachMsgSendWithBuilderOptions,
	"kpiThreadBlock":                         kpiThreadBlock,
	"kpiThreadBlockParameter":                kpiThreadBlockParameter,
	"kpiIOLockWakeup":                        kpiIOLockWakeup,
	"kpiThreadWakeupPrim":                    kpiThreadWakeupPrim,
	// kext_zones.go
	"kpiZallocRO":          kpiZallocRO,
	"kpiZfreeRO":           kpiZfreeRO,
	"kpiZallocROMut":       kpiZallocROMut,
	"kpiZallocROClear":     kpiZallocROClear,
	"kpiZallocROMutAtomic": kpiZallocROMutAtomic,
	// kext_cred.go
	"kpiMacLabelGet":         kpiMacLabelGet,
	"kpiMacLabelSet":         kpiMacLabelSet,
	"kpiKauthCredProcRef":    kpiKauthCredProcRef,
	"kpiKauthCredGetWithRef": kpiKauthCredGetWithRef,
	"kpiKauthCredRef":        kpiKauthCredRef,
	"kpiKauthCredUnref":      kpiKauthCredUnref,
	"kpiKauthCredGetUID":     kpiKauthCredGetUID,
	"kpiKauthCredGetRUID":    kpiKauthCredGetRUID,
	"kpiKauthCredGetSVUID":   kpiKauthCredGetSVUID,
	"kpiKauthCredGetGID":     kpiKauthCredGetGID,
	"kpiKauthCredGetRGID":    kpiKauthCredGetRGID,
	"kpiKauthCredGetSVGID":   kpiKauthCredGetSVGID,
	"kpiKauthCredIsSuser":    kpiKauthCredIsSuser,
	// kext_interrupts.go
	"kpiCPUEventRegisterCallback": kpiCPUEventRegisterCallback,
	// kext_matching.go
	"kpiServiceMatchingOSString":   kpiServiceMatchingOSString,
	"kpiServiceMatchingCString":    kpiServiceMatchingCString,
	"kpiLookUpInterruptController": kpiLookUpInterruptController,
	// kext_platform.go
	"kpiOSKextLoadKextWithIdentifier": kpiOSKextLoadKextWithIdentifier,
	// resources.go
	"kpiIOResourcesGetWorkLoop":   kpiIOResourcesGetWorkLoop,
	"kpiGetPMRootDomain":          kpiGetPMRootDomain,
	"kpiGetPlatform":              kpiGetPlatform,
	"kpiResourceMatchingOSString": kpiResourceMatchingOSString,
	"kpiResourceMatchingCString":  kpiResourceMatchingCString,
	// kext_mbuf.go, kext_ifnet.go
	"kpiMbufGet":                       kpiMbufGet,
	"kpiMbufGetHdr":                    kpiMbufGetHdr,
	"kpiMbufGetPacket":                 kpiMbufGetPacket,
	"kpiMbufMclget":                    kpiMbufMclget,
	"kpiMbufAllocPacket":               kpiMbufAllocPacket,
	"kpiMbufFree":                      kpiMbufFree,
	"kpiMbufFreem":                     kpiMbufFreem,
	"kpiMbufFreemList":                 kpiMbufFreemList,
	"kpiMbufData":                      kpiMbufData,
	"kpiMbufLen":                       kpiMbufLen,
	"kpiMbufMaxLen":                    kpiMbufMaxLen,
	"kpiMbufSetLen":                    kpiMbufSetLen,
	"kpiMbufSetData":                   kpiMbufSetData,
	"kpiMbufNext":                      kpiMbufNext,
	"kpiMbufNextPkt":                   kpiMbufNextPkt,
	"kpiMbufSetNext":                   kpiMbufSetNext,
	"kpiMbufSetNextPkt":                kpiMbufSetNextPkt,
	"kpiMbufFlags":                     kpiMbufFlags,
	"kpiMbufSetFlags":                  kpiMbufSetFlags,
	"kpiMbufPkthdrLen":                 kpiMbufPkthdrLen,
	"kpiMbufPkthdrSetLen":              kpiMbufPkthdrSetLen,
	"kpiMbufPkthdrRcvif":               kpiMbufPkthdrRcvif,
	"kpiMbufPkthdrSetRcvif":            kpiMbufPkthdrSetRcvif,
	"kpiMbufPkthdrSetHeader":           kpiMbufPkthdrSetHeader,
	"kpiMbufCopyData":                  kpiMbufCopyData,
	"kpiMbufDataToPhysical":            kpiMbufDataToPhysical,
	"kpiMbufCopyPkthdr":                kpiMbufCopyPkthdr,
	"kpiMbufGetCsumRequested":          kpiMbufGetCsumRequested,
	"kpiMbufSetCsumPerformed":          kpiMbufSetCsumPerformed,
	"kpiMbufGetTSORequested":           kpiMbufGetTSORequested,
	"kpiMbufGetVLANTag":                kpiMbufGetVLANTag,
	"kpiMbufSetVLANTag":                kpiMbufSetVLANTag,
	"kpiIfnetAllocateExtended":         kpiIfnetAllocateExtended,
	"kpiIfnetAttach":                   kpiIfnetAttach,
	"kpiIfnetName":                     kpiIfnetName,
	"kpiIfnetUnit":                     kpiIfnetUnit,
	"kpiIfnetFamily":                   kpiIfnetFamily,
	"kpiIfnetFlags":                    kpiIfnetFlags,
	"kpiIfnetEflags":                   kpiIfnetEflags,
	"kpiIfnetMTU":                      kpiIfnetMTU,
	"kpiIfnetSoftc":                    kpiIfnetSoftc,
	"kpiIfnetHdrlen":                   kpiIfnetHdrlen,
	"kpiIfnetAddrlen":                  kpiIfnetAddrlen,
	"kpiIfnetSetFlags":                 kpiIfnetSetFlags,
	"kpiIfnetSetMTU":                   kpiIfnetSetMTU,
	"kpiIfnetSetHdrlen":                kpiIfnetSetHdrlen,
	"kpiIfnetSetAddrlen":               kpiIfnetSetAddrlen,
	"kpiIfnetSetLladdr":                kpiIfnetSetLladdr,
	"kpiIfnetSetBaudrate":              kpiIfnetSetBaudrate,
	"kpiIfnetSetBandwidths":            kpiIfnetSetBandwidths,
	"kpiIfnetSetCapabilitiesSupported": kpiIfnetSetCapabilitiesSupported,
	"kpiIfnetSetCapabilitiesEnabled":   kpiIfnetSetCapabilitiesEnabled,
	"kpiIfnetSetOffload":               kpiIfnetSetOffload,
	"kpiIfnetSetLinkQuality":           kpiIfnetSetLinkQuality,
	"kpiIfnetSetWakeFlags":             kpiIfnetSetWakeFlags,
	"kpiIfnetGetWakeFlags":             kpiIfnetGetWakeFlags,
	"kpiIfnetSetRcvqMaxlen":            kpiIfnetSetRcvqMaxlen,
	"kpiIfnetSetPollParams":            kpiIfnetSetPollParams,
	"kpiBpfAttach":                     kpiBpfAttach,
	"kpiIfnetEnqueue":                  kpiIfnetEnqueue,
	"kpiIfnetDequeue":                  kpiIfnetDequeue,
	"kpiIfnetDequeueMulti":             kpiIfnetDequeueMulti,
	"kpiIfmaddrAddress":                kpiIfmaddrAddress,
	"kpiIfnetGetSndqLen":               kpiIfnetGetSndqLen,
	"kpiIfnetPurge":                    kpiIfnetPurge,
	"kpiIfnetStart":                    kpiIfnetStart,
	"kpiIfnetInputExtended":            kpiIfnetInputExtended,
	"kpiIfnetStatIncrementOut":         kpiIfnetStatIncrementOut,
	"kpiIfnetGetMulticastList":         kpiIfnetGetMulticastList,
	"kpiIfnetFreeMulticastList":        kpiIfnetFreeMulticastList,
	"kpiIfnetIoctl":                    kpiIfnetIoctl,
	"kpiIfnetDetach":                   kpiIfnetDetach,
}

func kextHandlerName(h kextKPIHandler) (string, error) {
	if h == nil {
		return "", nil
	}
	pc := reflect.ValueOf(h).Pointer()
	fn := runtime.FuncForPC(pc)
	if fn == nil {
		return "", fmt.Errorf("unknown kext trap handler at %#x", pc)
	}
	name := fn.Name()
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	if _, ok := kextHandlers[name]; !ok {
		return "", fmt.Errorf("kext handler %q is not registered in kextHandlers", name)
	}
	return name, nil
}

type snapPageRef struct {
	Source  pageSource
	VPN     uint64
	Prot    uint32
	BlobIdx int32 // -1 means zero page
}

type kextTrapSnap struct {
	Addr        uint64
	Name        string
	HandlerName string
	Orig        uint32
}

type kextMemDescSnap struct {
	Addr         uint64
	SharedID     uint32
	KextAddr     uint64
	Size         uint64
	Capacity     uint64
	Options      uint32
	OwnerTask    uint64
	SubParentKey uint64 // address of subParent in MemDescs, or 0
	SubOffset    uint64
	UserProcID   uint32
	UserAddr     uint64
}

type kextMemMapSnap struct {
	Addr      uint64
	DescKey   uint64
	DescObj   uint64
	Task      uint64
	ProcID    uint32
	GuestAddr uint64
	KextAddr  uint64
	Offset    uint64
	Length    uint64
}

type kextSharedMapSnap struct {
	SharedID uint32
	Addr     uint64
	Size     uint64
	Refs     int
}

type kextMetaClassSnap struct {
	Name      string
	MetaAddr  uint64
	SuperAddr uint64
	Size      uint32
}

type kextMetaAllocSnap struct {
	Name     string
	MetaAddr uint64
	AllocFn  uint64
	ClassVT  uint64
}

type kextThreadCallSnap struct {
	Addr    uint64
	Fn      uint64
	Param0  uint64
	Param1  uint64
	Pending bool
	DueNs   int64 // relative to snapshot clock now (math.MinInt64 when zero)
}

type snapKextROPage struct {
	Base, N uint64
}

type snapKextROZones struct {
	RangeAt   uint64
	ParamsAt  uint64
	MetaAt    uint64
	ThreadOff uint64
	TaskOff   uint64
	ThreadZID uint16
	Start     uint64
	End       uint64
	Next      uint64
	Meta      uint64
	Sizes     map[uint16]uint64
	Pages     map[uint16]snapKextROPage
	Free      map[uint16][]uint64
}

type snapKextCred struct {
	UID, GID     uint32
	IDs          snapOtherIDs
	Refs         int
	Label        uint64
	Entitlements uint64
	DER          uint64
	Audit        uint64
	AuditSession uint32
	AuditMasks   [2]uint32
}

type snapKextInterest struct {
	ServiceClass string
	ServiceObj   uint64
	ProcID       uint32
	ToPortID     uint32
	Reference    []byte
	Notifier     uint64
	SelfPortID   uint32
	Removed      bool
}

type snapKextSavedRegs struct {
	X    [31]uint64
	V    [32][16]byte
	SP   uint64
	PC   uint64
	NZCV uint64
	FPCR uint64
	FPSR uint64
}

type snapKextKernelThread struct {
	Fn, Param  uint64
	Obj        uint64
	Stack      uint64
	Started    bool
	Regs       snapKextSavedRegs
	Event      uint64
	Sleeping   bool
	Depth      int
	WakeResult uint64
	DeadlineNs int64
	Asserted   uint64
	Woken      bool
	Cont       uint64
	ContParam  uint64
	Args       []uint64
	Terminated bool
	Again      uint64
	Reacquire  uint64
	Slept      *uint64
}

type snapKextCPUCallback struct {
	Fn, Param uint64
}

type snapVtSlot struct {
	Table string
	Slot  uint64
}

type snapKextRWLock struct {
	Readers   int
	Exclusive bool
}

type snapKextCmdGate struct {
	Owner, Action, Loop uint64
}

// kextContextSnap is a saved file context: whose it is, by the process's saved id (0 the
// kernel's).
type kextContextSnap struct {
	At     uint64
	Proc   uint32
	Made   bool
	Kernel bool
}

type kextHostSnap struct {
	AVP             *avpSnap // the virtual platform's devices, where it has them (snapshot_avp.go)
	KCBase          uint64
	Slide           uint64
	IsIOS           bool
	VtSlots         map[string]snapVtSlot
	ThreadCallsIdle bool
	Libraries       map[string][]string
	Inited          map[string]bool
	Categories      map[string]bool
	Drivers         map[string]uint64
	Registered      map[uint64]bool
	Trace           bool

	Pages []snapPageRef

	SymByName map[string]uint64
	SymByAddr map[uint64]string
	SymSorted []uint64

	Traps              []kextTrapSnap
	NextStub           uint64
	InternalZoneCreate uint64

	HeapNext   uint64
	HeapMapped uint64
	Allocs     map[uint64]uint64
	FreeLists  map[uint64][]uint64

	SharedNext uint64

	ProcToTask map[uint32]uint64
	TaskRefs   map[uint64]int
	ProcToBSD  map[uint32]uint64

	MemDescs   []kextMemDescSnap
	MemMaps    []kextMemMapSnap
	SharedMaps []kextSharedMapSnap

	ObjPorts         map[uint64]uint32 // OSObject* -> portID
	Services         map[string]uint64
	ServiceNames     map[string]uint64
	MetaClasses      map[string]kextMetaClassSnap
	MetaAlloc        []kextMetaAllocSnap
	GRegistryRoot    uint64
	IOStartIOKitAddr uint64

	ZoneOwners map[uint64]uint64
	ZoneSizes  map[uint64]uint64
	KtSizeOff  uint64
	KtStride   uint64
	SmrPCPUOff uint64

	LoadedKexts map[string]bool
	LoadedOrder []string

	ServicePorts     map[string]uint32
	IPCPorts         map[uint64]uint32
	IPCSends         map[uint64]uint64
	VMCopies         map[uint64][]byte
	IPCKernelMapAddr uint64

	RWLocks           map[uint64]snapKextRWLock
	RecLocks          map[uint64]int
	RecLockAt         *[2]uint64
	WlGateLockOff     uint64
	Semaphores        map[uint64]int64
	CmdGates          map[uint64]snapKextCmdGate
	ThreadCalls       []kextThreadCallSnap
	ThreadCallQueue   []uint64
	KernelThreads     []snapKextKernelThread
	RunnableThreads   []int
	EventSources      []uint64
	WorkToDo          bool
	RootDomain        uint64
	ResourcesWorkLoop uint64
	RootNub           uint64
	RO                *snapKextROZones
	Creds             map[uint64]snapKextCred
	KernelCred        uint64
	ProcCred          map[uint32]uint64
	Contexts          []kextContextSnap // the file contexts the kexts were given (kext_vnodes.go)
	ContextNext       uint64
	Labels            map[uint64]map[uint32]uint64
	Interests         []snapKextInterest
	CredLabelAt       uint64
	TXM               *snapTXM
	TXMErr            string
	CredLabelRead     bool
	IOKitBoots        bool
	KeysPending       bool
	MatchHandler      uint64
	InterestHandler   uint64
	AddDriversFn      uint64
	HandleRequestFn   uint64
	TokenCancelFn     uint64
	DevfsNodes        []*devfsNode
	DevfsMade         uint64
	CharToBlock       map[uint32]uint32
	CdevAdded         uint64
	PlatformIC        uint64
	ExternalInterrupt uint64
	CPUCallbacks      []snapKextCPUCallback
	Tpidrro           uint64
	AnswersSleep      bool
	PerfController    bool
	BusCatalogued     bool
	CommpagePriv      uint64
	LookedFor         map[string]bool
	Catalogued        map[string]bool
	Supers            map[string][2]string
	CSIdentities      map[string]uint64
	CdHashes          map[string]uint64

	SP        uint64
	TaskROBuf uint64
	FakeKext  uint64
}

func (e *snapEncoder) encodeKext(k *kextHost) (*kextHostSnap, error) {
	if k == nil {
		return nil, nil
	}
	if k.callDepth != 0 {
		return nil, fmt.Errorf("cannot snapshot kextHost mid-call (callDepth=%d)", k.callDepth)
	}
	if k.thread != nil || len(k.inPlace) != 0 {
		return nil, fmt.Errorf("cannot snapshot kextHost while a kernel thread is running")
	}
	if k.gfx != nil {
		// What the host's devices hold of the guest (its tasks, its surfaces, what it has
		// drawn) is the host's framework's, which gives no way to take it or put it back.
		return nil, fmt.Errorf("cannot snapshot kextHost once the host's graphics devices are in use")
	}
	if len(k.vnodes) != 0 || len(k.bufs) != 0 {
		// limit(snapshot): a machine whose kexts have a device's node open or a buffer of its blocks out is not snapshotted: what the node and the buffer are of is the device's, which is refused of its own (a disk)
		return nil, fmt.Errorf("cannot snapshot kextHost while a kext has a file open or a buffer out")
	}
	if len(k.mbufs) != 0 || len(k.ifnets) != 0 {
		// limit(snapshot): a machine whose kexts have made a network interface or hold packet buffers is not snapshotted: neither is kept in a snapshot
		return nil, fmt.Errorf("cannot snapshot kextHost once a kext has made a network interface or holds a packet buffer")
	}
	if len(k.devfsMakings) != 0 || len(k.cdevAddings) != 0 {
		return nil, fmt.Errorf("cannot snapshot kextHost while a device node or a device is being made")
	}
	if len(k.quietWaits) != 0 {
		// limit(snapshot): a machine on which a program waits for a busy service to be quiet is not snapshotted: the wait is answered by the host, which keeps no record of it in the snapshot
		return nil, fmt.Errorf("cannot snapshot kextHost while a program waits for a service to be quiet")
	}
	var avp *avpSnap
	if k.gic != nil || k.pcie != nil || len(k.devices) != 0 {
		var err error
		if avp, err = k.avpSnapshot(); err != nil {
			return nil, err
		}
	}
	ks := &kextHostSnap{
		AVP:                avp,
		KCBase:             k.kcBase,
		Slide:              k.slide,
		IsIOS:              k.isIOS,
		VtSlots:            make(map[string]snapVtSlot, len(k.vtSlots)),
		ThreadCallsIdle:    k.threadCallsIdle,
		Libraries:          cloneValues(k.libraries, slices.Clone),
		Inited:             maps.Clone(k.inited),
		Categories:         maps.Clone(k.categories),
		Drivers:            maps.Clone(k.drivers),
		Registered:         maps.Clone(k.registered),
		Trace:              k.trace,
		SymByName:          maps.Clone(k.symByName),
		SymByAddr:          maps.Clone(k.symByAddr),
		SymSorted:          slices.Clone(k.symSorted),
		NextStub:           k.nextStub,
		InternalZoneCreate: k.internalZoneCreate,
		HeapNext:           k.heapNext,
		HeapMapped:         k.heapMapped,
		Allocs:             maps.Clone(k.allocs),
		FreeLists:          cloneValues(k.freeLists, slices.Clone),
		SharedNext:         k.sharedNext,
		ProcToTask:         map[uint32]uint64{},
		TaskRefs:           maps.Clone(k.taskRefs),
		ProcToBSD:          map[uint32]uint64{},
		ObjPorts:           map[uint64]uint32{},
		Services:           maps.Clone(k.services),
		ServiceNames:       maps.Clone(k.serviceNames),
		MetaClasses:        map[string]kextMetaClassSnap{},
		GRegistryRoot:      k.gRegistryRootAddr,
		IOStartIOKitAddr:   k.ioStartIOKitAddr,
		ZoneSizes:          maps.Clone(k.zoneSizes),
		ZoneOwners:         maps.Clone(k.zoneOwners),
		KtSizeOff:          k.ktSizeOff,
		KtStride:           k.ktStride,
		SmrPCPUOff:         k.smrPCPUOff,
		LoadedKexts:        maps.Clone(k.loadedKexts),
		LoadedOrder:        slices.Clone(k.loadedOrder),
		ServicePorts:       map[string]uint32{},
		IPCPorts:           map[uint64]uint32{},
		IPCSends:           maps.Clone(k.ipcSends),
		VMCopies:           cloneValues(k.vmCopies, slices.Clone),
		IPCKernelMapAddr:   k.ipcKernelMapAddr,
		RWLocks:            make(map[uint64]snapKextRWLock, len(k.rwLocks)),
		RecLocks:           maps.Clone(k.recLocks),
		WlGateLockOff:      k.wlGateLockOff,
		Semaphores:         maps.Clone(k.semaphores),
		CmdGates:           make(map[uint64]snapKextCmdGate, len(k.cmdGates)),
		ThreadCallQueue:    slices.Clone(k.threadCallQueue),
		EventSources:       slices.Clone(k.eventSources),
		WorkToDo:           k.workToDo,
		RootDomain:         k.rootDomain,
		ResourcesWorkLoop:  k.resourcesWorkLoop,
		RootNub:            k.rootNub,
		CredLabelAt:        k.credLabelAt,
		TXM:                k.txm.snap(),
		TXMErr:             errText(k.txmErr),
		CredLabelRead:      k.credLabelRead,
		IOKitBoots:         k.iokitBoots,
		KeysPending:        k.keysPending,
		MatchHandler:       k.matchHandler,
		InterestHandler:    k.interestHandler,
		AddDriversFn:       k.addDriversFn,
		HandleRequestFn:    k.handleRequestFn,
		TokenCancelFn:      k.tokenCancelFn,
		DevfsNodes:         cloneDevfsNodes(k.devfsNodes),
		DevfsMade:          k.devfsMade,
		CharToBlock:        maps.Clone(k.charToBlock),
		CdevAdded:          k.cdevAdded,
		PlatformIC:         k.platformIC,
		ExternalInterrupt:  k.externalInterrupt,
		Tpidrro:            k.tpidrro,
		AnswersSleep:       k.answersSleep,
		PerfController:     k.perfController,
		BusCatalogued:      k.busCatalogued,
		CommpagePriv:       k.commpagePriv,
		LookedFor:          maps.Clone(k.lookedFor),
		Catalogued:         maps.Clone(k.catalogued),
		Supers:             maps.Clone(k.supers),
		KernelCred:         k.kernelCred,
		CSIdentities:       maps.Clone(k.csIdentities),
		CdHashes:           maps.Clone(k.cdhashes),
		SP:                 k.sp,
		TaskROBuf:          k.taskROBuf,
		FakeKext:           k.fakeKext,
	}
	if k.recLockAt != nil {
		v := *k.recLockAt
		ks.RecLockAt = &v
	}
	if k.ro != nil {
		ro := &snapKextROZones{
			RangeAt:   k.ro.rangeAt,
			ParamsAt:  k.ro.paramsAt,
			MetaAt:    k.ro.metaAt,
			ThreadOff: k.ro.threadOff,
			TaskOff:   k.ro.taskOff,
			ThreadZID: k.ro.threadZID,
			Start:     k.ro.start,
			End:       k.ro.end,
			Next:      k.ro.next,
			Meta:      k.ro.meta,
			Sizes:     maps.Clone(k.ro.sizes),
			Pages:     make(map[uint16]snapKextROPage, len(k.ro.pages)),
			Free:      make(map[uint16][]uint64, len(k.ro.free)),
		}
		for zid, pg := range k.ro.pages {
			if pg != nil {
				ro.Pages[zid] = snapKextROPage{Base: pg.base, N: pg.n}
			}
		}
		for zid, list := range k.ro.free {
			ro.Free[zid] = slices.Clone(list)
		}
		ks.RO = ro
	}
	if len(k.creds) > 0 {
		ks.Creds = make(map[uint64]snapKextCred, len(k.creds))
		for addr, c := range k.creds {
			if c == nil {
				continue
			}
			ks.Creds[addr] = snapKextCred{
				UID:          c.uid,
				GID:          c.gid,
				IDs:          snapOtherIDs{RUID: c.ids.ruid, SVUID: c.ids.svuid, RGID: c.ids.rgid, SVGID: c.ids.svgid},
				Refs:         c.refs,
				Label:        c.label,
				Entitlements: c.entitlements,
				DER:          c.der,
				Audit:        c.audit,
				AuditSession: c.auditSession,
				AuditMasks:   c.auditMasks,
			}
		}
	}
	ks.ContextNext = k.contextNext
	for at, c := range k.contexts {
		if c.p != nil && e.procID(c.p) == 0 {
			return nil, fmt.Errorf("cannot snapshot a retained VFS context of an exited process")
		}
		ks.Contexts = append(ks.Contexts, kextContextSnap{At: at, Proc: e.procID(c.p), Made: c.made, Kernel: c.kernel})
	}
	slices.SortFunc(ks.Contexts, func(a, b kextContextSnap) int { return cmp.Compare(a.At, b.At) })
	if len(k.procCred) > 0 {
		ks.ProcCred = make(map[uint32]uint64, len(k.procCred))
		for p, at := range k.procCred {
			if pid := e.procID(p); pid != 0 {
				ks.ProcCred[pid] = at
			}
		}
	}
	if len(k.labels) > 0 {
		ks.Labels = make(map[uint64]map[uint32]uint64, len(k.labels))
		for addr, slots := range k.labels {
			ks.Labels[addr] = maps.Clone(slots)
		}
	}
	for _, cb := range k.cpuCallbacks {
		ks.CPUCallbacks = append(ks.CPUCallbacks, snapKextCPUCallback{Fn: cb.fn, Param: cb.param})
	}
	ktIndex := make(map[*kextKernelThread]int, len(k.kernelThreads))
	for i, t := range k.kernelThreads {
		if t.done != nil {
			return nil, fmt.Errorf("cannot snapshot kext kernel thread with active completion callback")
		}
		ktIndex[t] = i
		var slept *uint64
		if t.slept != nil {
			v := *t.slept
			slept = &v
		}
		ks.KernelThreads = append(ks.KernelThreads, snapKextKernelThread{
			Fn:      t.fn,
			Param:   t.param,
			Obj:     t.obj,
			Stack:   t.stack,
			Started: t.started,
			Regs: snapKextSavedRegs{
				X: t.regs.x, V: t.regs.v, SP: t.regs.sp, PC: t.regs.pc,
				NZCV: t.regs.nzcv, FPCR: t.regs.fpcr, FPSR: t.regs.fpsr,
			},
			Event:      t.event,
			Sleeping:   t.sleeping,
			Depth:      t.depth,
			WakeResult: t.wakeResult,
			DeadlineNs: e.relTime(t.deadline),
			Asserted:   t.asserted,
			Woken:      t.woken,
			Cont:       t.cont,
			ContParam:  t.contParam,
			Args:       slices.Clone(t.args),
			Terminated: t.terminated,
			Again:      t.again,
			Reacquire:  t.reacquire,
			Slept:      slept,
		})
	}
	for _, t := range k.runnableThreads {
		if idx, ok := ktIndex[t]; ok {
			ks.RunnableThreads = append(ks.RunnableThreads, idx)
		}
	}

	for name, v := range k.vtSlots {
		ks.VtSlots[name] = snapVtSlot{Table: v.table, Slot: v.slot}
	}
	for id, rw := range k.rwLocks {
		ks.RWLocks[id] = snapKextRWLock{Readers: rw.readers, Exclusive: rw.exclusive}
	}
	for id, cg := range k.cmdGates {
		ks.CmdGates[id] = snapKextCmdGate{Owner: cg.owner, Action: cg.action, Loop: cg.loop}
	}

	// Collect shared VPNs so they are restored via memMapHost instead of private pages.
	sharedVPNs := map[uint64]bool{}
	for s, sm := range k.sharedMaps {
		if sm == nil || s == nil {
			continue
		}
		ks.SharedMaps = append(ks.SharedMaps, kextSharedMapSnap{
			SharedID: e.sharedID(s),
			Addr:     sm.addr,
			Size:     sm.size,
			Refs:     sm.refs,
		})
		end := sm.addr + align(sm.size, pageSize)
		for a := sm.addr; a < end; a += pageSize {
			sharedVPNs[a/pageSize] = true
		}
	}

	// Dump kext mapped pages sorted by VPN for deterministic page layout.
	vpns := make([]uint64, 0, len(k.mapped))
	for vpn := range k.mapped {
		if !sharedVPNs[vpn] {
			vpns = append(vpns, vpn)
		}
	}
	slices.Sort(vpns)
	buf := make([]byte, pageSize)
	for _, vpn := range vpns {
		prot := k.mapped[vpn]
		if err := k.uc.memReadInto(vpn*pageSize, buf); err != nil {
			return nil, fmt.Errorf("snapshot kext read page %#x: %w", vpn*pageSize, err)
		}
		blobIdx := e.pages.add(buf)
		ks.Pages = append(ks.Pages, snapPageRef{VPN: vpn, Prot: prot, BlobIdx: blobIdx})
	}

	// Traps
	trapAddrs := slices.Sorted(maps.Keys(k.traps))
	for _, addr := range trapAddrs {
		tr := k.traps[addr]
		hName, err := kextHandlerName(tr.handler)
		if err != nil {
			return nil, err
		}
		ks.Traps = append(ks.Traps, kextTrapSnap{
			Addr:        addr,
			Name:        tr.name,
			HandlerName: hName,
			Orig:        tr.orig,
		})
	}

	for p, task := range k.procToTask {
		if pid := e.procID(p); pid != 0 {
			ks.ProcToTask[pid] = task
		} else if p == nil {
			ks.ProcToTask[0] = task // kernel_task
		}
	}
	for p, bsd := range k.procToBSD {
		if pid := e.procID(p); pid != 0 {
			ks.ProcToBSD[pid] = bsd
		}
	}

	mdPtrs := map[*kextMemDesc]uint64{}
	mdAddrs := slices.Sorted(maps.Keys(k.memDescs))
	for _, addr := range mdAddrs {
		mdPtrs[k.memDescs[addr]] = addr
	}
	for _, addr := range mdAddrs {
		md := k.memDescs[addr]
		if md.pieces != nil {
			return nil, fmt.Errorf("cannot snapshot kextHost with a descriptor of a program's memory that is in several shared memories")
		}
		var subParentKey uint64
		if md.subParent != nil {
			subParentKey = mdPtrs[md.subParent]
		}
		ks.MemDescs = append(ks.MemDescs, kextMemDescSnap{
			Addr:         addr,
			SharedID:     e.sharedID(md.shared),
			KextAddr:     md.kextAddr,
			Size:         md.size,
			Capacity:     md.capacity,
			Options:      md.options,
			OwnerTask:    md.ownerTask,
			SubParentKey: subParentKey,
			SubOffset:    md.subOffset,
			UserProcID:   e.procID(md.userProc),
			UserAddr:     md.userAddr,
		})
	}

	for _, addr := range slices.Sorted(maps.Keys(k.memMaps)) {
		mm := k.memMaps[addr]
		var dKey uint64
		if mm.desc != nil {
			dKey = mdPtrs[mm.desc]
		}
		ks.MemMaps = append(ks.MemMaps, kextMemMapSnap{
			Addr:      addr,
			DescKey:   dKey,
			DescObj:   mm.descObj,
			Task:      mm.task,
			ProcID:    e.procID(mm.proc),
			GuestAddr: mm.guestAddr,
			KextAddr:  mm.kextAddr,
			Offset:    mm.offset,
			Length:    mm.length,
		})
	}

	for obj, q := range k.objPorts {
		ks.ObjPorts[obj] = e.portID(q)
	}
	for name, mc := range k.metaClasses {
		ks.MetaClasses[name] = kextMetaClassSnap{
			Name: mc.name, MetaAddr: mc.metaAddr, SuperAddr: mc.superAddr, Size: mc.size,
		}
	}
	for name, ma := range k.metaAlloc {
		ks.MetaAlloc = append(ks.MetaAlloc, kextMetaAllocSnap{
			Name: name, MetaAddr: ma.metaAddr, AllocFn: ma.allocFn, ClassVT: ma.classVT,
		})
	}
	for svc, q := range k.servicePorts {
		ks.ServicePorts[svc] = e.portID(q)
	}
	for ipc, q := range k.ipcPorts {
		ks.IPCPorts[ipc] = e.portID(q)
	}
	for _, addr := range slices.Sorted(maps.Keys(k.threadCalls)) {
		tc := k.threadCalls[addr]
		ks.ThreadCalls = append(ks.ThreadCalls, kextThreadCallSnap{
			Addr:    addr,
			Fn:      tc.fn,
			Param0:  tc.param0,
			Param1:  tc.param1,
			Pending: tc.pending,
			DueNs:   e.relTime(tc.due),
		})
	}
	for _, notifier := range slices.Sorted(maps.Keys(k.interests)) {
		ni := k.interests[notifier]
		if ni == nil {
			continue
		}
		ks.Interests = append(ks.Interests, snapKextInterest{
			ServiceClass: ni.s.class,
			ServiceObj:   ni.s.obj,
			ProcID:       e.procID(ni.p),
			ToPortID:     e.portID(ni.to),
			Reference:    slices.Clone(ni.reference),
			Notifier:     ni.notifier,
			SelfPortID:   e.portID(ni.self),
			Removed:      ni.removed,
		})
	}
	return ks, nil
}

func (d *snapDecoder) decodeKext(ks *kextHostSnap) (*kextHost, error) {
	if ks == nil {
		return nil, nil
	}
	k := &kextHost{
		m:                  d.m,
		kcBase:             ks.KCBase,
		slide:              ks.Slide,
		isIOS:              ks.IsIOS,
		vtSlots:            make(map[string]vtSlot, len(ks.VtSlots)),
		threadCallsIdle:    ks.ThreadCallsIdle,
		libraries:          cloneValues(ks.Libraries, slices.Clone),
		inited:             maps.Clone(ks.Inited),
		categories:         maps.Clone(ks.Categories),
		drivers:            maps.Clone(ks.Drivers),
		registered:         maps.Clone(ks.Registered),
		trace:              ks.Trace,
		mapped:             map[uint64]uint32{},
		symByName:          maps.Clone(ks.SymByName),
		symByAddr:          maps.Clone(ks.SymByAddr),
		symSorted:          slices.Clone(ks.SymSorted),
		traps:              map[uint64]*kextTrap{},
		nextStub:           ks.NextStub,
		internalZoneCreate: ks.InternalZoneCreate,
		heapNext:           ks.HeapNext,
		heapMapped:         ks.HeapMapped,
		allocs:             maps.Clone(ks.Allocs),
		freeLists:          cloneValues(ks.FreeLists, slices.Clone),
		sharedNext:         ks.SharedNext,
		procToTask:         map[*Process]uint64{},
		taskToProc:         map[uint64]*Process{},
		taskRefs:           maps.Clone(ks.TaskRefs),
		procToBSD:          map[*Process]uint64{},
		bsdToProc:          map[uint64]*Process{},
		memDescs:           map[uint64]*kextMemDesc{},
		memMaps:            map[uint64]*kextMemMap{},
		sharedMaps:         map[*sharedMemory]*kextSharedMap{},
		objPorts:           map[uint64]*port{},
		services:           maps.Clone(ks.Services),
		serviceNames:       maps.Clone(ks.ServiceNames),
		metaClasses:        map[string]*kextMetaClass{},
		metaByAddr:         map[uint64]*kextMetaClass{},
		metaAlloc:          map[string]kextMetaAlloc{},
		gRegistryRootAddr:  ks.GRegistryRoot,
		ioStartIOKitAddr:   ks.IOStartIOKitAddr,
		zoneSizes:          maps.Clone(ks.ZoneSizes),
		zoneOwners:         maps.Clone(ks.ZoneOwners),
		ktSizeOff:          ks.KtSizeOff,
		ktStride:           ks.KtStride,
		smrPCPUOff:         ks.SmrPCPUOff,
		loadedKexts:        maps.Clone(ks.LoadedKexts),
		loadedOrder:        slices.Clone(ks.LoadedOrder),
		loadedFiles:        map[string]*macho.File{},
		servicePorts:       map[string]*port{},
		ipcPorts:           map[uint64]*port{},
		ipcSends:           maps.Clone(ks.IPCSends),
		portToIPC:          map[*port]uint64{},
		vmCopies:           cloneValues(ks.VMCopies, slices.Clone),
		ipcKernelMapAddr:   ks.IPCKernelMapAddr,
		rwLocks:            make(map[uint64]kextRWLock, len(ks.RWLocks)),
		recLocks:           maps.Clone(ks.RecLocks),
		wlGateLockOff:      ks.WlGateLockOff,
		semaphores:         maps.Clone(ks.Semaphores),
		cmdGates:           make(map[uint64]kextCmdGate, len(ks.CmdGates)),
		threadCalls:        map[uint64]*kextThreadCall{},
		threadCallQueue:    slices.Clone(ks.ThreadCallQueue),
		eventSources:       slices.Clone(ks.EventSources),
		workToDo:           ks.WorkToDo,
		rootDomain:         ks.RootDomain,
		resourcesWorkLoop:  ks.ResourcesWorkLoop,
		rootNub:            ks.RootNub,
		creds:              map[uint64]*kextCred{},
		procCred:           map[*Process]uint64{},
		labels:             map[uint64]map[uint32]uint64{},
		interests:          map[uint64]*kextInterest{},
		credLabelAt:        ks.CredLabelAt,
		txm:                ks.TXM.host(),
		txmErr:             errFromText(ks.TXMErr),
		credLabelRead:      ks.CredLabelRead,
		iokitBoots:         ks.IOKitBoots,
		keysPending:        ks.KeysPending,
		matchHandler:       ks.MatchHandler,
		interestHandler:    ks.InterestHandler,
		addDriversFn:       ks.AddDriversFn,
		handleRequestFn:    ks.HandleRequestFn,
		tokenCancelFn:      ks.TokenCancelFn,
		devfsNodes:         cloneDevfsNodes(ks.DevfsNodes),
		devfsMade:          ks.DevfsMade,
		charToBlock:        maps.Clone(ks.CharToBlock),
		cdevAdded:          ks.CdevAdded,
		platformIC:         ks.PlatformIC,
		externalInterrupt:  ks.ExternalInterrupt,
		tpidrro:            ks.Tpidrro,
		answersSleep:       ks.AnswersSleep,
		perfController:     ks.PerfController,
		busCatalogued:      ks.BusCatalogued,
		commpagePriv:       ks.CommpagePriv,
		lookedFor:          maps.Clone(ks.LookedFor),
		catalogued:         maps.Clone(ks.Catalogued),
		supers:             maps.Clone(ks.Supers),
		kernelCred:         ks.KernelCred,
		csIdentities:       maps.Clone(ks.CSIdentities),
		cdhashes:           maps.Clone(ks.CdHashes),
		sp:                 ks.SP,
		taskROBuf:          ks.TaskROBuf,
		fakeKext:           ks.FakeKext,
	}
	if ks.RecLockAt != nil {
		v := *ks.RecLockAt
		k.recLockAt = &v
	}
	if ks.RO != nil {
		ro := &kextROZones{
			rangeAt:   ks.RO.RangeAt,
			paramsAt:  ks.RO.ParamsAt,
			metaAt:    ks.RO.MetaAt,
			threadOff: ks.RO.ThreadOff,
			taskOff:   ks.RO.TaskOff,
			threadZID: ks.RO.ThreadZID,
			start:     ks.RO.Start,
			end:       ks.RO.End,
			next:      ks.RO.Next,
			meta:      ks.RO.Meta,
			sizes:     maps.Clone(ks.RO.Sizes),
			pages:     make(map[uint16]*kextROPage, len(ks.RO.Pages)),
			free:      make(map[uint16][]uint64, len(ks.RO.Free)),
		}
		if ro.sizes == nil {
			ro.sizes = map[uint16]uint64{}
		}
		for zid, pg := range ks.RO.Pages {
			ro.pages[zid] = &kextROPage{base: pg.Base, n: pg.N}
		}
		for zid, list := range ks.RO.Free {
			ro.free[zid] = slices.Clone(list)
		}
		k.ro = ro
	}
	for addr, c := range ks.Creds {
		k.creds[addr] = &kextCred{
			uid:          c.UID,
			gid:          c.GID,
			ids:          otherIDs{ruid: c.IDs.RUID, svuid: c.IDs.SVUID, rgid: c.IDs.RGID, svgid: c.IDs.SVGID},
			refs:         c.Refs,
			label:        c.Label,
			entitlements: c.Entitlements,
			der:          c.DER,
			audit:        c.Audit,
			auditSession: c.AuditSession,
			auditMasks:   c.AuditMasks,
		}
	}
	for pid, at := range ks.ProcCred {
		if p := d.proc(pid); p != nil {
			k.procCred[p] = at
		}
	}
	k.contextNext = ks.ContextNext
	for _, c := range ks.Contexts {
		if k.contexts == nil {
			k.contexts = map[uint64]*kextContext{}
		}
		k.contexts[c.At] = &kextContext{p: d.proc(c.Proc), made: c.Made, kernel: c.Kernel}
	}
	for addr, slots := range ks.Labels {
		k.labels[addr] = maps.Clone(slots)
	}
	for _, cb := range ks.CPUCallbacks {
		k.cpuCallbacks = append(k.cpuCallbacks, kextCPUCallback{fn: cb.Fn, param: cb.Param})
	}
	for _, kt := range ks.KernelThreads {
		var slept *uint64
		if kt.Slept != nil {
			v := *kt.Slept
			slept = &v
		}
		k.kernelThreads = append(k.kernelThreads, &kextKernelThread{
			fn:      kt.Fn,
			param:   kt.Param,
			obj:     kt.Obj,
			stack:   kt.Stack,
			started: kt.Started,
			regs: kextSavedRegs{
				x: kt.Regs.X, v: kt.Regs.V, sp: kt.Regs.SP, pc: kt.Regs.PC,
				nzcv: kt.Regs.NZCV, fpcr: kt.Regs.FPCR, fpsr: kt.Regs.FPSR,
			},
			event:      kt.Event,
			sleeping:   kt.Sleeping,
			depth:      kt.Depth,
			wakeResult: kt.WakeResult,
			deadline:   d.absTime(kt.DeadlineNs),
			asserted:   kt.Asserted,
			woken:      kt.Woken,
			cont:       kt.Cont,
			contParam:  kt.ContParam,
			args:       slices.Clone(kt.Args),
			terminated: kt.Terminated,
			again:      kt.Again,
			reacquire:  kt.Reacquire,
			slept:      slept,
		})
	}
	for _, idx := range ks.RunnableThreads {
		if idx >= 0 && idx < len(k.kernelThreads) {
			k.runnableThreads = append(k.runnableThreads, k.kernelThreads[idx])
		}
	}

	for name, v := range ks.VtSlots {
		k.vtSlots[name] = vtSlot{table: v.Table, slot: v.Slot}
	}
	for id, rw := range ks.RWLocks {
		k.rwLocks[id] = kextRWLock{readers: rw.Readers, exclusive: rw.Exclusive}
	}
	for id, cg := range ks.CmdGates {
		k.cmdGates[id] = kextCmdGate{owner: cg.Owner, action: cg.Action, loop: cg.Loop}
	}

	uc, err := newEngine(d.m.backend, kextHooks{k})
	if err != nil {
		return nil, err
	}
	k.uc = uc
	if err := k.setupEngine(); err != nil {
		uc.close()
		return nil, err
	}

	// Restore private mapped pages (writing into stack/trampoline already mapped by setupEngine).
	if ve, ok := k.uc.(*vmEngine); ok {
		batch := make([]vmPageRestore, 0, len(ks.Pages))
		for _, ref := range ks.Pages {
			_, already := k.mapped[ref.VPN]
			k.mapped[ref.VPN] = ref.Prot
			var data []byte
			if ref.BlobIdx >= 0 {
				data = d.snap.pageBytes(ref.BlobIdx)
			}
			batch = append(batch, vmPageRestore{vpn: ref.VPN, prot: ref.Prot, data: data, zero: already && ref.BlobIdx < 0})
		}
		ve.restorePagesBatch(batch)
	} else {
		for _, ref := range ks.Pages {
			va := ref.VPN * pageSize
			prevProt, already := k.mapped[ref.VPN]
			if !already {
				k.uc.memMap(va, pageSize, ref.Prot)
				k.mapped[ref.VPN] = ref.Prot
			} else if prevProt != ref.Prot {
				k.uc.memProtect(va, pageSize, ref.Prot)
				k.mapped[ref.VPN] = ref.Prot
			}
			if ref.BlobIdx >= 0 {
				pageData := d.snap.pageBytes(ref.BlobIdx)
				k.uc.memWrite(va, pageData)
			} else if already {
				k.uc.memWrite(va, zeroPage[:])
			}
		}
	}

	// Re-map shared memory backing regions via memMapHost.
	for _, smSnap := range ks.SharedMaps {
		s := d.shared(smSnap.SharedID)
		if s == nil {
			continue
		}
		aligned := align(smSnap.Size, pageSize)
		k.uc.memMapHost(smSnap.Addr, s.data, 0, aligned, 3)
		for a := smSnap.Addr; a < smSnap.Addr+aligned; a += pageSize {
			k.mapped[a/pageSize] = 3
		}
		k.sharedMaps[s] = &kextSharedMap{addr: smSnap.Addr, size: smSnap.Size, refs: smSnap.Refs}
	}

	for _, tr := range ks.Traps {
		var h kextKPIHandler
		if tr.HandlerName != "" {
			var ok bool
			h, ok = kextHandlers[tr.HandlerName]
			if !ok {
				uc.close()
				return nil, fmt.Errorf("missing kext trap handler %q during restore", tr.HandlerName)
			}
		}
		k.traps[tr.Addr] = &kextTrap{name: tr.Name, handler: h, orig: tr.Orig}
	}

	for pid, task := range ks.ProcToTask {
		p := d.proc(pid)
		k.procToTask[p] = task
		k.taskToProc[task] = p
	}
	for pid, bsd := range ks.ProcToBSD {
		p := d.proc(pid)
		k.procToBSD[p] = bsd
		k.bsdToProc[bsd] = p
	}

	mdByAddr := map[uint64]*kextMemDesc{}
	for _, mds := range ks.MemDescs {
		md := &kextMemDesc{
			shared:    d.shared(mds.SharedID),
			kextAddr:  mds.KextAddr,
			size:      mds.Size,
			capacity:  mds.Capacity,
			options:   mds.Options,
			ownerTask: mds.OwnerTask,
			subOffset: mds.SubOffset,
			userProc:  d.proc(mds.UserProcID),
			userAddr:  mds.UserAddr,
		}
		mdByAddr[mds.Addr] = md
		k.memDescs[mds.Addr] = md
	}
	for _, mds := range ks.MemDescs {
		if mds.SubParentKey != 0 {
			mdByAddr[mds.Addr].subParent = mdByAddr[mds.SubParentKey]
		}
	}
	for _, mms := range ks.MemMaps {
		k.memMaps[mms.Addr] = &kextMemMap{
			desc:      mdByAddr[mms.DescKey],
			descObj:   mms.DescObj,
			task:      mms.Task,
			proc:      d.proc(mms.ProcID),
			guestAddr: mms.GuestAddr,
			kextAddr:  mms.KextAddr,
			offset:    mms.Offset,
			length:    mms.Length,
		}
	}
	for obj, pid := range ks.ObjPorts {
		k.objPorts[obj] = d.port(pid)
	}
	for name, mc := range ks.MetaClasses {
		m := &kextMetaClass{name: mc.Name, metaAddr: mc.MetaAddr, superAddr: mc.SuperAddr, size: mc.Size}
		k.metaClasses[name] = m
		k.metaByAddr[mc.MetaAddr] = m
	}
	for _, ma := range ks.MetaAlloc {
		k.metaAlloc[ma.Name] = kextMetaAlloc{metaAddr: ma.MetaAddr, allocFn: ma.AllocFn, classVT: ma.ClassVT}
	}
	for svc, pid := range ks.ServicePorts {
		k.servicePorts[svc] = d.port(pid)
	}
	for ipc, pid := range ks.IPCPorts {
		q := d.port(pid)
		k.ipcPorts[ipc] = q
		if q != nil {
			k.portToIPC[q] = ipc
		}
	}
	for _, tc := range ks.ThreadCalls {
		k.threadCalls[tc.Addr] = &kextThreadCall{
			fn:      tc.Fn,
			param0:  tc.Param0,
			param1:  tc.Param1,
			pending: tc.Pending,
			due:     d.absTime(tc.DueNs),
		}
	}
	for _, ni := range ks.Interests {
		k.interests[ni.Notifier] = &kextInterest{
			s:         kextService{k: k, class: ni.ServiceClass, obj: ni.ServiceObj},
			p:         d.proc(ni.ProcID),
			to:        d.port(ni.ToPortID),
			reference: slices.Clone(ni.Reference),
			notifier:  ni.Notifier,
			self:      d.port(ni.SelfPortID),
			removed:   ni.Removed,
		}
	}
	if ks.AVP != nil {
		if err := k.restoreAVP(ks.AVP); err != nil {
			return nil, err
		}
	}
	if k.sp == 0 {
		k.sp = kextStackTop - 0x100
	}
	return k, nil
}
