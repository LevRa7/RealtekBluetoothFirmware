//
//  RealtekBluetoothFirmware.cpp
//  RealtekBluetoothFirmware
//
//  macOS IOKit driver for loading firmware onto Realtek Bluetooth USB controllers.
//

#include "RealtekBluetoothFirmware.hpp"
#include "FirmwareData.h"

#include <mach/kmod.h>

extern "C" {
extern kern_return_t _start(kmod_info_t *ki, void *data);
extern kern_return_t _stop(kmod_info_t *ki, void *data);

__attribute__((visibility("hidden"))) kmod_start_func_t *_realmain = NULL;
__attribute__((visibility("hidden"))) kmod_stop_func_t *_antimain = NULL;
__attribute__((visibility("hidden"))) int _kext_apple_cc__ = __APPLE_CC__;

KMOD_EXPLICIT_DECL(com.lev.driver.RealtekBluetoothFirmware, "1.0.0", _start, _stop)
}

OSDefineMetaClassAndStructors(RealtekBluetoothFirmware, IOService)

namespace {

struct AsyncControlContext
{
    uint32_t allocSize;
    uint8_t  data[kBluetoothHCIMaxCommandPacketSize];
};

static inline uint16_t readLE16(const void *ptr, uintptr_t offset = 0)
{
    return OSReadLittleInt16(ptr, offset);
}

static inline uint32_t readLE32(const void *ptr, uintptr_t offset = 0)
{
    return OSReadLittleInt32(ptr, offset);
}

static inline const uint8_t *pullBytes(const uint8_t *&cursor, uint32_t &remaining, uint32_t len)
{
    if (remaining < len) {
        return NULL;
    }
    const uint8_t *ptr = cursor;
    cursor += len;
    remaining -= len;
    return ptr;
}

static void freeSubsectionList(RealtekBluetoothFirmware::RtlSubsectionNode *head)
{
    while (head != NULL) {
        RealtekBluetoothFirmware::RtlSubsectionNode *next = head->next;
        IOFree(head, sizeof(RealtekBluetoothFirmware::RtlSubsectionNode));
        head = next;
    }
}

static void insertOrderedSubsection(RealtekBluetoothFirmware::RtlSubsectionNode *&head,
                                    RealtekBluetoothFirmware::RtlSubsectionNode *node)
{
    RealtekBluetoothFirmware::RtlSubsectionNode **pp = &head;
    while (*pp != NULL && (*pp)->prio < node->prio) {
        pp = &((*pp)->next);
    }
    node->next = *pp;
    *pp = node;
}

static bool parseFirmwareV2Section(uint32_t opcode,
                                   const uint8_t *data,
                                   uint32_t len,
                                   uint8_t romVersion,
                                   uint8_t keyId,
                                   RealtekBluetoothFirmware::RtlSubsectionNode *&head,
                                   uint32_t &accumulatedLen)
{
    const uint8_t *cursor = data;
    uint32_t remaining = len;

    const RealtekBluetoothFirmware::RtlSectionHeader *hdr =
        reinterpret_cast<const RealtekBluetoothFirmware::RtlSectionHeader *>(
            pullBytes(cursor, remaining, sizeof(RealtekBluetoothFirmware::RtlSectionHeader)));
    if (hdr == NULL) {
        IOLog("RealtekBluetoothFirmware: v2 section (0x%08x) truncated header\n", opcode);
        return false;
    }

    const uint16_t numSubsecs = readLE16(&hdr->num);
    const uint32_t targetEco = static_cast<uint32_t>(romVersion) + 1U;

    for (uint16_t i = 0; i < numSubsecs; ++i) {
        const RealtekBluetoothFirmware::RtlCommonSubsec *commonSubsec =
            reinterpret_cast<const RealtekBluetoothFirmware::RtlCommonSubsec *>(
                pullBytes(cursor, remaining, sizeof(RealtekBluetoothFirmware::RtlCommonSubsec)));
        if (commonSubsec == NULL) {
            break;
        }

        const uint32_t subsecLen = readLE32(&commonSubsec->len);
        const uint8_t *payload = pullBytes(cursor, remaining, subsecLen);
        if (payload == NULL) {
            break;
        }

        if (static_cast<uint32_t>(commonSubsec->eco) != targetEco) {
            continue;
        }

        if (opcode == RealtekBluetoothFirmware::RTL_PATCH_SECURITY_HEADER) {
            const RealtekBluetoothFirmware::RtlSecurityHeader *secHdr =
                reinterpret_cast<const RealtekBluetoothFirmware::RtlSecurityHeader *>(commonSubsec);
            if (secHdr->keyId != keyId) {
                continue;
            }
        }

        if (subsecLen > UINT32_MAX - accumulatedLen) {
            IOLog("RealtekBluetoothFirmware: v2 firmware size overflow\n");
            return false;
        }

        RealtekBluetoothFirmware::RtlSubsectionNode *node =
            reinterpret_cast<RealtekBluetoothFirmware::RtlSubsectionNode *>(
                IOMalloc(sizeof(RealtekBluetoothFirmware::RtlSubsectionNode)));
        if (node == NULL) {
            IOLog("RealtekBluetoothFirmware: failed to allocate subsection node\n");
            return false;
        }

        node->opcode = opcode;
        node->len = subsecLen;
        node->prio = commonSubsec->prio;
        node->data = payload;
        node->next = NULL;

        insertOrderedSubsection(head, node);
        accumulatedLen += subsecLen;
    }

    return true;
}

static bool extractProjectId(const uint8_t *fwData,
                             uint32_t fwSize,
                             uint32_t minHeaderSize,
                             int32_t &outProjectId)
{
    outProjectId = -1;
    if (fwData == NULL || fwSize < minHeaderSize + sizeof(RTL_EPATCH_EXT_SIG) + 3U) {
        return false;
    }

    const uint8_t *extPtr = fwData + fwSize - sizeof(RTL_EPATCH_EXT_SIG);
    if (memcmp(extPtr, RTL_EPATCH_EXT_SIG, sizeof(RTL_EPATCH_EXT_SIG)) != 0) {
        IOLog("RealtekBluetoothFirmware: firmware extension signature mismatch\n");
        return false;
    }

    const uint8_t *fwptr = extPtr;
    const uint8_t *minBound = fwData + minHeaderSize;
    while (fwptr >= minBound + 3U) {
        const uint8_t opcode = *--fwptr;
        const uint8_t length = *--fwptr;
        const uint8_t data   = *--fwptr;

        if (opcode == 0xFF) {
            break;
        }

        if (length == 0) {
            IOLog("RealtekBluetoothFirmware: firmware trailer instruction has length 0\n");
            return false;
        }

        if (opcode == 0x00 && length == 0x01) {
            outProjectId = static_cast<int32_t>(data);
            return true;
        }

        if (static_cast<uintptr_t>(fwptr - fwData) < length) {
            break;
        }
        fwptr -= length;
    }

    return false;
}

static bool isFirmwareMarkedLoaded(IOUSBHostDevice *device)
{
    if (device == NULL) {
        return false;
    }

    OSObject *loadedProp = device->copyProperty(kRealtekFirmwareLoadedKey);
    if (loadedProp == NULL) {
        return false;
    }

    bool alreadyLoaded = (loadedProp == kOSBooleanTrue);
    if (!alreadyLoaded) {
        OSBoolean *loadedBool = OSDynamicCast(OSBoolean, loadedProp);
        alreadyLoaded = (loadedBool != NULL && loadedBool->isTrue());
    }
    OSSafeReleaseNULL(loadedProp);
    return alreadyLoaded;
}

static uint16_t buildHCIControlRequest(uint16_t opcode,
                                       const void *params,
                                       uint8_t paramLength,
                                       uint8_t *outCmdBuf,
                                       StandardUSB::DeviceRequest &outRequest)
{
    const uint16_t totalLen =
        static_cast<uint16_t>(sizeof(RealtekBluetoothFirmware::HCICommandHeader) + paramLength);

    OSWriteLittleInt16(outCmdBuf, 0, opcode);
    outCmdBuf[2] = paramLength;
    if (paramLength > 0 && params != NULL) {
        memcpy(outCmdBuf + sizeof(RealtekBluetoothFirmware::HCICommandHeader), params, paramLength);
    }

    outRequest.bmRequestType = makeDeviceRequestbmRequestType(
        kRequestDirectionOut, kRequestTypeClass, kRequestRecipientDevice);
    outRequest.bRequest = 0;
    outRequest.wValue   = 0;
    outRequest.wIndex   = 0;
    outRequest.wLength  = totalLen;

    return totalLen;
}

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

static uint32_t computeInterruptReadLength(IOUSBHostDevice *device,
                                           IOUSBHostPipe *pipe,
                                           IOBufferMemoryDescriptor *buffer)
{
    if (buffer == NULL) {
        return 0;
    }

    uint32_t readLen = static_cast<uint32_t>(buffer->getLength());
    if (device != NULL && pipe != NULL) {
        const StandardUSB::EndpointDescriptor *epDesc =
            pipe->getEndpointDescriptor(IOUSBHostPipe::kGetEndpointDescriptorOriginal);
        if (epDesc != NULL) {
            const uint16_t maxPacket = StandardUSB::getEndpointMaxPacketSize(device->getSpeed(), epDesc);
            if (maxPacket > 0 && maxPacket < readLen) {
                readLen = maxPacket;
            }
        }
    }
    return readLen;
}

static IOReturn armInterruptPipeRead(IOUSBHostDevice *device,
                                     IOUSBHostPipe *pipe,
                                     IOBufferMemoryDescriptor *buffer,
                                     IOUSBHostCompletion *completion,
                                     IOLock *eventLock,
                                     bool *eventPending,
                                     bool *eventReady,
                                     const bool *abortRequested)
{
    if (pipe == NULL || buffer == NULL || completion == NULL || eventLock == NULL ||
        eventPending == NULL || eventReady == NULL || abortRequested == NULL) {
        return kIOReturnBadArgument;
    }

    IOLockLock(eventLock);
    if (__atomic_load_n(abortRequested, __ATOMIC_ACQUIRE)) {
        IOLockUnlock(eventLock);
        return kIOReturnAborted;
    }
    if (*eventPending || *eventReady) {
        IOLockUnlock(eventLock);
        return kIOReturnSuccess;
    }
    *eventPending = true;
    IOLockUnlock(eventLock);

    const uint32_t readLen = computeInterruptReadLength(device, pipe, buffer);
    IOReturn err = pipe->io(buffer, readLen, completion, 0);
    if (err == kUSBHostReturnPipeStalled) {
        IOLog("RealtekBluetoothFirmware: interrupt pipe stalled; clearing stall\n");
        pipe->clearStall(true);
        err = pipe->io(buffer, readLen, completion, 0);
    }

    if (err != kIOReturnSuccess) {
        IOLockLock(eventLock);
        *eventPending = false;
        IOLockUnlock(eventLock);
        IOLog("RealtekBluetoothFirmware: interrupt pipe io() failed: 0x%08x\n", err);
    }

    return err;
}

static void abortInterruptPipeAndClear(IOUSBHostPipe *pipe,
                                       IOLock *eventLock,
                                       bool *eventPending,
                                       bool *eventReady)
{
    if (pipe != NULL) {
        pipe->abort(IOUSBHostIOSource::kAbortSynchronous);
    }
    if (eventLock != NULL) {
        IOLockLock(eventLock);
        if (eventPending != NULL) {
            *eventPending = false;
        }
        if (eventReady != NULL) {
            *eventReady = false;
        }
        IOLockUnlock(eventLock);
    }
}

#if defined(__clang__)
#pragma clang diagnostic pop
#endif

} // namespace

#pragma mark -
#pragma mark IOService Lifecycle

bool RealtekBluetoothFirmware::init(OSDictionary *dictionary)
{
    if (!super::init(dictionary)) {
        return false;
    }

    fUsbDevice = NULL;
    fUsbInterface = NULL;
    fInterruptPipe = NULL;
    fBulkInPipe = NULL;
    fBulkOutPipe = NULL;
    fInterruptBuffer = NULL;
    bzero(&fInterruptCompletion, sizeof(fInterruptCompletion));

    fFirmwareThreadCall = NULL;
    fWorkerThread = NULL;
    fStateLock = IOLockAlloc();
    fEventLock = IOLockAlloc();
    if (fStateLock == NULL || fEventLock == NULL) {
        IOLog("RealtekBluetoothFirmware: failed to allocate synchronization locks\n");
        return false;
    }

    fFirmwareState = kFirmwareStateIdle;
    fWorkerRunning = false;
    __atomic_store_n(&fAbortRequested, false, __ATOMIC_RELAXED);
    fDeviceOpened = false;
    fInterfaceOpened = false;
    fEventPending = false;
    fEventReady = false;
    fFirmwareDropped = false;

    fLastEventStatus = kIOReturnSuccess;
    fLastEventBytes = 0;
    bzero(fLastEventData, sizeof(fLastEventData));

    fLmpSubversion = 0;
    fHciRevision = 0;
    fRomVersion = 0;
    fKeyId = 0;
    fMsftOpcode = 0;
    fChipType = 0;
    bzero(&fLocalVersion, sizeof(fLocalVersion));

    return true;
}

void RealtekBluetoothFirmware::free(void)
{
    cancelBackgroundFirmwareLoad();
    releaseUSBResources();

    thread_call_t threadCall = NULL;
    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        threadCall = fFirmwareThreadCall;
        fFirmwareThreadCall = NULL;
        IOLockUnlock(fStateLock);
    } else {
        threadCall = fFirmwareThreadCall;
        fFirmwareThreadCall = NULL;
    }
    if (threadCall != NULL) {
        thread_call_free(threadCall);
    }

    if (fEventLock != NULL) {
        IOLockFree(fEventLock);
        fEventLock = NULL;
    }

    if (fStateLock != NULL) {
        IOLockFree(fStateLock);
        fStateLock = NULL;
    }

    super::free();
}

LIBKERN_RETURNS_NOT_RETAINED IOService *
RealtekBluetoothFirmware::probe(IOService *provider, SInt32 *score)
{
    if (super::probe(provider, score) == NULL) {
        return NULL;
    }

    IOUSBHostDevice *device = OSDynamicCast(IOUSBHostDevice, provider);
    if (device == NULL) {
        IOLog("RealtekBluetoothFirmware: probe rejected non-IOUSBHostDevice provider\n");
        return NULL;
    }

    if (isFirmwareMarkedLoaded(device)) {
        IOLog("RealtekBluetoothFirmware: %s is already true; yielding to Apple Bluetooth stack\n",
              kRealtekFirmwareLoadedKey);
        return NULL;
    }

    const StandardUSB::DeviceDescriptor *devDesc = device->getDeviceDescriptor();
    if (devDesc != NULL) {
        const uint16_t vid = OSSwapLittleToHostInt16(devDesc->idVendor);
        const uint16_t pid = OSSwapLittleToHostInt16(devDesc->idProduct);
        IOLog("RealtekBluetoothFirmware: probe matched USB device VID=0x%04x PID=0x%04x\n", vid, pid);
    }

    return this;
}

bool RealtekBluetoothFirmware::start(IOService *provider)
{
    if (!super::start(provider)) {
        return false;
    }

    IOUSBHostDevice *device = OSDynamicCast(IOUSBHostDevice, provider);
    if (device == NULL) {
        IOLog("RealtekBluetoothFirmware: start provider is not IOUSBHostDevice\n");
        return false;
    }

    if (isFirmwareMarkedLoaded(device)) {
        IOLog("RealtekBluetoothFirmware: start saw %s already true; declining start\n",
              kRealtekFirmwareLoadedKey);
        return false;
    }

    if (fEventLock != NULL) {
        IOLockLock(fEventLock);
        __atomic_store_n(&fAbortRequested, false, __ATOMIC_RELEASE);
        fEventPending = false;
        fEventReady = false;
        IOLockUnlock(fEventLock);
    } else {
        __atomic_store_n(&fAbortRequested, false, __ATOMIC_RELEASE);
    }
    fFirmwareDropped = false;
    setFirmwareState(kFirmwareStateIdle);

    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        fUsbDevice = device;
        fUsbDevice->retain();
        fDeviceOpened = false;
        IOLockUnlock(fStateLock);
    } else {
        fUsbDevice = device;
        fUsbDevice->retain();
    }

    if (!setupUSBTransport(device)) {
        IOLog("RealtekBluetoothFirmware: setupUSBTransport failed\n");
        releaseUSBResources();
        return false;
    }

    if (!scheduleBackgroundFirmwareLoad()) {
        IOLog("RealtekBluetoothFirmware: scheduleBackgroundFirmwareLoad failed\n");
        releaseUSBResources();
        return false;
    }

    IOLog("RealtekBluetoothFirmware: driver started; firmware upload scheduled\n");
    return true;
}

void RealtekBluetoothFirmware::stop(IOService *provider)
{
    IOLog("RealtekBluetoothFirmware: stop requested\n");

    setFirmwareState(kFirmwareStateStopping);

    if (fEventLock != NULL) {
        IOLockLock(fEventLock);
        __atomic_store_n(&fAbortRequested, true, __ATOMIC_RELEASE);
        fEventReady = true;
        fLastEventStatus = kIOReturnAborted;
        IOLockWakeup(fEventLock, &fEventReady, false);
        IOLockUnlock(fEventLock);
    } else {
        __atomic_store_n(&fAbortRequested, true, __ATOMIC_RELEASE);
    }

    IOUSBHostPipe *intPipe = NULL;
    IOUSBHostDevice *usbDevice = NULL;
    bool deviceOpened = false;

    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        if (fInterruptPipe != NULL) {
            intPipe = fInterruptPipe;
            intPipe->retain();
        }
        if (fUsbDevice != NULL) {
            usbDevice = fUsbDevice;
            usbDevice->retain();
            deviceOpened = fDeviceOpened;
        }
        IOLockUnlock(fStateLock);
    }

    if (intPipe != NULL) {
        intPipe->abort(IOUSBHostIOSource::kAbortAsynchronous);
        OSSafeReleaseNULL(intPipe);
    }

    if (usbDevice != NULL) {
        if (deviceOpened) {
            usbDevice->abortDeviceRequests(this, IOUSBHostIOSource::kAbortAsynchronous);
        }
        OSSafeReleaseNULL(usbDevice);
    }

    cancelBackgroundFirmwareLoad();
    releaseUSBResources();

    super::stop(provider);
}

#pragma mark -
#pragma mark Background Threading & State

void RealtekBluetoothFirmware::setFirmwareState(FirmwareState state)
{
    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        fFirmwareState = state;
        IOLockUnlock(fStateLock);
    } else {
        fFirmwareState = state;
    }
}

RealtekBluetoothFirmware::FirmwareState RealtekBluetoothFirmware::getFirmwareState(void) const
{
    FirmwareState state = kFirmwareStateIdle;
    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        state = fFirmwareState;
        IOLockUnlock(fStateLock);
    } else {
        state = fFirmwareState;
    }
    return state;
}

bool RealtekBluetoothFirmware::isAbortRequested(void) const
{
    return __atomic_load_n(&fAbortRequested, __ATOMIC_ACQUIRE);
}

bool RealtekBluetoothFirmware::scheduleBackgroundFirmwareLoad(void)
{
    if (fStateLock == NULL) {
        return false;
    }

    thread_call_t threadCall = thread_call_allocate(firmwareLoadThreadCall, this);
    if (threadCall == NULL) {
        IOLog("RealtekBluetoothFirmware: thread_call_allocate failed\n");
        return false;
    }

    IOLockLock(fStateLock);
    if (fFirmwareThreadCall != NULL || fWorkerRunning || fFirmwareState == kFirmwareStateStopping) {
        IOLockUnlock(fStateLock);
        thread_call_free(threadCall);
        return false;
    }

    fFirmwareThreadCall = threadCall;
    fFirmwareState = kFirmwareStateLoading;
    fWorkerRunning = true;
    fWorkerThread = NULL;
    retain();

    const boolean_t alreadyPending = thread_call_enter(fFirmwareThreadCall);
    IOLockUnlock(fStateLock);

    if (alreadyPending) {
        release();
    }

    return true;
}

void RealtekBluetoothFirmware::cancelBackgroundFirmwareLoad(void)
{
    if (fStateLock == NULL) {
        return;
    }

    bool needRelease = false;
    IOLockLock(fStateLock);
    thread_call_t threadCall = fFirmwareThreadCall;
    if (threadCall != NULL) {
        if (thread_call_cancel(threadCall)) {
            fWorkerRunning = false;
            fWorkerThread = NULL;
            IOLockWakeup(fStateLock, &fWorkerRunning, false);
            needRelease = true;
        }
    }

    while (fWorkerRunning && current_thread() != fWorkerThread) {
        IOLockSleep(fStateLock, &fWorkerRunning, THREAD_UNINT);
    }
    IOLockUnlock(fStateLock);

    if (needRelease) {
        release();
    }
}

void RealtekBluetoothFirmware::firmwareLoadThreadCall(thread_call_param_t param0,
                                                      thread_call_param_t param1)
{
    (void)param1;
    RealtekBluetoothFirmware *self = reinterpret_cast<RealtekBluetoothFirmware *>(param0);
    if (self == NULL) {
        return;
    }

    if (self->fStateLock != NULL) {
        IOLockLock(self->fStateLock);
        self->fWorkerThread = current_thread();
        IOLockUnlock(self->fStateLock);
    }

    self->loadFirmwareBackground();

    if (self->fStateLock != NULL) {
        IOLockLock(self->fStateLock);
        self->fWorkerRunning = false;
        self->fWorkerThread = NULL;
        IOLockWakeup(self->fStateLock, &self->fWorkerRunning, false);
        IOLockUnlock(self->fStateLock);
    }

    self->release();
}

void RealtekBluetoothFirmware::loadFirmwareBackground(void)
{
    if (isAbortRequested() || getFirmwareState() == kFirmwareStateStopping) {
        return;
    }

    IOReturn err = initializeRealtekController();
    if (isAbortRequested() || getFirmwareState() == kFirmwareStateStopping) {
        IOLog("RealtekBluetoothFirmware: firmware upload aborted during shutdown\n");
        return;
    }

    if (err == kIOReturnSuccess) {
        setFirmwareState(kFirmwareStateLoaded);
        IOLog("RealtekBluetoothFirmware: RTL8822CU initialization complete; handing off to Bluetooth stack\n");
    } else {
        setFirmwareState(kFirmwareStateFailed);
        IOLog("RealtekBluetoothFirmware: firmware initialization failed (0x%08x); releasing device for handoff\n",
              err);
    }

    handoffToBluetoothStack();
}

#pragma mark -
#pragma mark USB Transport

bool RealtekBluetoothFirmware::setupUSBTransport(IOUSBHostDevice *device)
{
    if (device == NULL || fStateLock == NULL) {
        return false;
    }

    if (!device->open(this)) {
        IOLog("RealtekBluetoothFirmware: failed to open IOUSBHostDevice\n");
        return false;
    }

    IOLockLock(fStateLock);
    if (fFirmwareState == kFirmwareStateStopping || fUsbDevice != device) {
        IOLockUnlock(fStateLock);
        device->close(this);
        return false;
    }
    fDeviceOpened = true;
    IOLockUnlock(fStateLock);

    const StandardUSB::ConfigurationDescriptor *configDesc = device->getConfigurationDescriptor();
    if (configDesc == NULL) {
        uint8_t configValue = 1;
        const StandardUSB::DeviceDescriptor *devDesc = device->getDeviceDescriptor();
        if (devDesc != NULL && devDesc->bNumConfigurations > 0) {
            const StandardUSB::ConfigurationDescriptor *firstConfig = device->getConfigurationDescriptor(0);
            if (firstConfig != NULL) {
                configValue = firstConfig->bConfigurationValue;
            }
        }

        IOLog("RealtekBluetoothFirmware: selecting USB configuration %u\n", configValue);
        const IOReturn cfgErr = device->setConfiguration(configValue, false);
        if (cfgErr != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: setConfiguration(%u) failed: 0x%08x\n", configValue, cfgErr);
            return false;
        }

        configDesc = device->getConfigurationDescriptor();
        if (configDesc == NULL) {
            IOLog("RealtekBluetoothFirmware: getConfigurationDescriptor() returned NULL after setConfiguration\n");
            return false;
        }
    }

    if (!findUSBInterfaceAndPipes(device)) {
        return false;
    }

    IOUSBHostInterface *usbInterface = NULL;
    IOUSBHostPipe *intPipe = NULL;
    IOLockLock(fStateLock);
    if (fUsbInterface != NULL && fInterruptPipe != NULL) {
        usbInterface = fUsbInterface;
        usbInterface->retain();
        intPipe = fInterruptPipe;
        intPipe->retain();
    }
    IOLockUnlock(fStateLock);

    if (usbInterface == NULL || intPipe == NULL) {
        OSSafeReleaseNULL(intPipe);
        OSSafeReleaseNULL(usbInterface);
        return false;
    }

    uint32_t intBufCapacity = kBluetoothHCIMaxEventPacketSize;
    const StandardUSB::EndpointDescriptor *intEpDesc =
        intPipe->getEndpointDescriptor(IOUSBHostPipe::kGetEndpointDescriptorOriginal);
    if (intEpDesc != NULL) {
        const uint16_t maxPacket = StandardUSB::getEndpointMaxPacketSize(device->getSpeed(), intEpDesc);
        if (maxPacket > intBufCapacity) {
            intBufCapacity = maxPacket;
        }
    }

    IOBufferMemoryDescriptor *intBuffer = usbInterface->createIOBuffer(kIODirectionIn, intBufCapacity);
    if (intBuffer == NULL) {
        intBuffer = IOBufferMemoryDescriptor::withCapacity(intBufCapacity, kIODirectionIn);
    }

    OSSafeReleaseNULL(intPipe);
    OSSafeReleaseNULL(usbInterface);

    if (intBuffer == NULL || intBuffer->getBytesNoCopy() == NULL) {
        IOLog("RealtekBluetoothFirmware: failed to allocate interrupt I/O buffer\n");
        OSSafeReleaseNULL(intBuffer);
        return false;
    }

    IOLockLock(fStateLock);
    if (fFirmwareState == kFirmwareStateStopping || fUsbInterface == NULL || fInterruptBuffer != NULL) {
        IOLockUnlock(fStateLock);
        OSSafeReleaseNULL(intBuffer);
        return false;
    }
    fInterruptBuffer = intBuffer;
    IOLockUnlock(fStateLock);

    fInterruptCompletion.owner = this;
    fInterruptCompletion.action = interruptReadComplete;
    fInterruptCompletion.parameter = NULL;

    return true;
}

bool RealtekBluetoothFirmware::findUSBInterfaceAndPipes(IOUSBHostDevice *device)
{
    if (device == NULL || fStateLock == NULL) {
        return false;
    }

    OSIterator *iterator = device->getChildIterator(gIOServicePlane);
    if (iterator == NULL) {
        IOLog("RealtekBluetoothFirmware: getChildIterator(gIOServicePlane) returned NULL\n");
        return false;
    }

    IOUSBHostInterface *hciInterface = NULL;
    IOUSBHostInterface *fallbackInterface = NULL;
    OSObject *candidate = NULL;

    while ((candidate = iterator->getNextObject()) != NULL) {
        IOUSBHostInterface *iface = OSDynamicCast(IOUSBHostInterface, candidate);
        if (iface == NULL) {
            continue;
        }

        const StandardUSB::InterfaceDescriptor *ifDesc = iface->getInterfaceDescriptor();
        if (ifDesc == NULL) {
            continue;
        }

        if (ifDesc->bInterfaceClass == 0xE0 &&
            ifDesc->bInterfaceSubClass == 0x01 &&
            ifDesc->bInterfaceProtocol == 0x01) {
            hciInterface = iface;
            break;
        }

        if (ifDesc->bInterfaceNumber == 0 && fallbackInterface == NULL) {
            fallbackInterface = iface;
        }
    }

    if (hciInterface == NULL) {
        hciInterface = fallbackInterface;
    }

    if (hciInterface != NULL) {
        hciInterface->retain();
    }
    OSSafeReleaseNULL(iterator);

    if (hciInterface == NULL) {
        IOLog("RealtekBluetoothFirmware: failed to locate Bluetooth HCI USB interface\n");
        return false;
    }

    if (!hciInterface->open(this)) {
        IOLog("RealtekBluetoothFirmware: failed to open IOUSBHostInterface\n");
        OSSafeReleaseNULL(hciInterface);
        return false;
    }

    const StandardUSB::ConfigurationDescriptor *cfgDesc = hciInterface->getConfigurationDescriptor();
    const StandardUSB::InterfaceDescriptor *ifDesc = hciInterface->getInterfaceDescriptor();
    if (cfgDesc == NULL || ifDesc == NULL) {
        IOLog("RealtekBluetoothFirmware: missing configuration/interface descriptor on HCI interface\n");
        hciInterface->close(this);
        OSSafeReleaseNULL(hciInterface);
        return false;
    }

    IOUSBHostPipe *intPipe = NULL;
    const StandardUSB::EndpointDescriptor *epDesc = NULL;
    while ((epDesc = StandardUSB::getNextEndpointDescriptor(cfgDesc, ifDesc, epDesc)) != NULL) {
        const uint8_t epType = StandardUSB::getEndpointType(epDesc);
        const uint8_t epDir  = StandardUSB::getEndpointDirection(epDesc);
        const uint8_t epAddr = StandardUSB::getEndpointAddress(epDesc);

        if (epType == kEndpointTypeInterrupt && epDir == kEndpointDirectionIn && intPipe == NULL) {
            intPipe = hciInterface->copyPipe(epAddr);
            if (intPipe == NULL) {
                IOLog("RealtekBluetoothFirmware: copyPipe failed for interrupt endpoint 0x%02x\n", epAddr);
                hciInterface->close(this);
                OSSafeReleaseNULL(hciInterface);
                return false;
            }
            IOLog("RealtekBluetoothFirmware: acquired HCI Interrupt IN pipe 0x%02x (maxPacket=%u)\n",
                  epAddr, StandardUSB::getEndpointMaxPacketSize(device->getSpeed(), epDesc));
        }
    }

    if (intPipe == NULL) {
        IOLog("RealtekBluetoothFirmware: no Interrupt IN pipe found on interface %u\n",
              ifDesc->bInterfaceNumber);
        hciInterface->close(this);
        OSSafeReleaseNULL(hciInterface);
        return false;
    }

    IOLockLock(fStateLock);
    if (fFirmwareState == kFirmwareStateStopping || fUsbInterface != NULL || fInterruptPipe != NULL) {
        IOLockUnlock(fStateLock);
        OSSafeReleaseNULL(intPipe);
        hciInterface->close(this);
        OSSafeReleaseNULL(hciInterface);
        return false;
    }
    fUsbInterface = hciInterface;
    fInterfaceOpened = true;
    fInterruptPipe = intPipe;
    IOLockUnlock(fStateLock);

    return true;
}

void RealtekBluetoothFirmware::releaseUSBResources(void)
{
    if (fEventLock != NULL) {
        IOLockLock(fEventLock);
        fEventReady = true;
        fLastEventStatus = kIOReturnAborted;
        IOLockWakeup(fEventLock, &fEventReady, false);
        IOLockUnlock(fEventLock);
    }

    IOUSBHostPipe            *intPipe = NULL;
    IOUSBHostPipe            *bulkInPipe = NULL;
    IOUSBHostPipe            *bulkOutPipe = NULL;
    IOBufferMemoryDescriptor *intBuffer = NULL;
    IOUSBHostInterface       *usbInterface = NULL;
    IOUSBHostDevice          *usbDevice = NULL;
    bool                      interfaceOpened = false;
    bool                      deviceOpened = false;

    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        intPipe = fInterruptPipe;
        fInterruptPipe = NULL;

        bulkInPipe = fBulkInPipe;
        fBulkInPipe = NULL;

        bulkOutPipe = fBulkOutPipe;
        fBulkOutPipe = NULL;

        intBuffer = fInterruptBuffer;
        fInterruptBuffer = NULL;

        usbInterface = fUsbInterface;
        fUsbInterface = NULL;
        interfaceOpened = fInterfaceOpened;
        fInterfaceOpened = false;

        usbDevice = fUsbDevice;
        fUsbDevice = NULL;
        deviceOpened = fDeviceOpened;
        fDeviceOpened = false;
        IOLockUnlock(fStateLock);
    } else {
        intPipe = fInterruptPipe;
        fInterruptPipe = NULL;

        bulkInPipe = fBulkInPipe;
        fBulkInPipe = NULL;

        bulkOutPipe = fBulkOutPipe;
        fBulkOutPipe = NULL;

        intBuffer = fInterruptBuffer;
        fInterruptBuffer = NULL;

        usbInterface = fUsbInterface;
        fUsbInterface = NULL;
        interfaceOpened = fInterfaceOpened;
        fInterfaceOpened = false;

        usbDevice = fUsbDevice;
        fUsbDevice = NULL;
        deviceOpened = fDeviceOpened;
        fDeviceOpened = false;
    }

    if (intPipe != NULL) {
        intPipe->abort(IOUSBHostIOSource::kAbortSynchronous);
        OSSafeReleaseNULL(intPipe);
    }

    if (bulkInPipe != NULL) {
        bulkInPipe->abort(IOUSBHostIOSource::kAbortSynchronous);
        OSSafeReleaseNULL(bulkInPipe);
    }

    if (bulkOutPipe != NULL) {
        bulkOutPipe->abort(IOUSBHostIOSource::kAbortSynchronous);
        OSSafeReleaseNULL(bulkOutPipe);
    }

    if (fEventLock != NULL) {
        IOLockLock(fEventLock);
        fEventPending = false;
        fEventReady = false;
        IOLockUnlock(fEventLock);
    }

    OSSafeReleaseNULL(intBuffer);

    if (usbInterface != NULL) {
        if (interfaceOpened) {
            usbInterface->close(this);
        }
        OSSafeReleaseNULL(usbInterface);
    }

    if (usbDevice != NULL) {
        if (deviceOpened) {
            usbDevice->abortDeviceRequests(this, IOUSBHostIOSource::kAbortSynchronous);
            usbDevice->close(this);
        }
        OSSafeReleaseNULL(usbDevice);
    }
}

void RealtekBluetoothFirmware::handoffToBluetoothStack(void)
{
    IOUSBHostDevice *device = NULL;
    if (fStateLock != NULL) {
        IOLockLock(fStateLock);
        if (fUsbDevice != NULL) {
            device = fUsbDevice;
            device->retain();
        }
        IOLockUnlock(fStateLock);
    }

    if (device != NULL) {
        if (!device->setProperty(kRealtekFirmwareLoadedKey, kOSBooleanTrue)) {
            IOLog("RealtekBluetoothFirmware: warning: failed to set %s on provider\n",
                  kRealtekFirmwareLoadedKey);
        }
    }

    releaseUSBResources();

    IOLog("RealtekBluetoothFirmware: terminating loader for Bluetooth stack handoff\n");
    terminate(kIOServiceAsynchronous | kIOServiceTerminateWithRematch);

    if (device != NULL) {
        device->registerService();
        OSSafeReleaseNULL(device);
    }
}

#pragma mark -
#pragma mark HCI Over USB

void RealtekBluetoothFirmware::interruptReadComplete(void *owner,
                                                     void *parameter,
                                                     IOReturn status,
                                                     uint32_t bytesTransferred)
{
    (void)parameter;
    RealtekBluetoothFirmware *self = reinterpret_cast<RealtekBluetoothFirmware *>(owner);
    if (self == NULL || self->fEventLock == NULL) {
        return;
    }

    IOBufferMemoryDescriptor *intBuffer = NULL;
    if (status == kIOReturnSuccess && bytesTransferred > 0 && self->fStateLock != NULL) {
        IOLockLock(self->fStateLock);
        if (self->fInterruptBuffer != NULL) {
            intBuffer = self->fInterruptBuffer;
            intBuffer->retain();
        }
        IOLockUnlock(self->fStateLock);
    }

    IOLockLock(self->fEventLock);

    self->fEventPending = false;
    self->fLastEventStatus = status;
    self->fLastEventBytes = 0;

    if (status == kIOReturnSuccess && bytesTransferred > 0 && intBuffer != NULL) {
        const void *rawBytes = intBuffer->getBytesNoCopy();
        if (rawBytes != NULL) {
            uint32_t copyLen = bytesTransferred;
            if (copyLen > sizeof(self->fLastEventData)) {
                copyLen = sizeof(self->fLastEventData);
            }
            memcpy(self->fLastEventData, rawBytes, copyLen);
            self->fLastEventBytes = copyLen;
        }
    }

    self->fEventReady = true;
    IOLockWakeup(self->fEventLock, &self->fEventReady, false);
    IOLockUnlock(self->fEventLock);

    OSSafeReleaseNULL(intBuffer);
}

void RealtekBluetoothFirmware::asyncControlComplete(void *owner,
                                                    void *parameter,
                                                    IOReturn status,
                                                    uint32_t bytesTransferred)
{
    (void)bytesTransferred;

    RealtekBluetoothFirmware *self = reinterpret_cast<RealtekBluetoothFirmware *>(owner);
    AsyncControlContext *ctx = reinterpret_cast<AsyncControlContext *>(parameter);
    if (status != kIOReturnSuccess && status != kIOReturnAborted) {
        IOLog("RealtekBluetoothFirmware: async control request completed with status 0x%08x\n", status);
    }

    if (ctx != NULL) {
        const uint32_t allocSize = ctx->allocSize;
        IOFree(ctx, allocSize);
    }

    if (self != NULL) {
        self->release();
    }
}

IOReturn RealtekBluetoothFirmware::sendHCICommand(uint16_t opcode,
                                                  const void *params,
                                                  uint8_t paramLength,
                                                  void *responseBuffer,
                                                  uint32_t *responseLength,
                                                  uint32_t timeoutMs)
{
    if (isAbortRequested()) {
        return kIOReturnAborted;
    }
    if (paramLength > 0 && params == NULL) {
        return kIOReturnBadArgument;
    }
    if (fStateLock == NULL || fEventLock == NULL) {
        return kIOReturnNotReady;
    }

    IOUSBHostDevice          *usbDevice = NULL;
    IOUSBHostPipe            *intPipe = NULL;
    IOBufferMemoryDescriptor *intBuffer = NULL;

    IOLockLock(fStateLock);
    if (fUsbDevice != NULL && fDeviceOpened && fInterruptPipe != NULL && fInterruptBuffer != NULL) {
        usbDevice = fUsbDevice;
        usbDevice->retain();
        intPipe = fInterruptPipe;
        intPipe->retain();
        intBuffer = fInterruptBuffer;
        intBuffer->retain();
    }
    IOLockUnlock(fStateLock);

    if (usbDevice == NULL || intPipe == NULL || intBuffer == NULL) {
        OSSafeReleaseNULL(intBuffer);
        OSSafeReleaseNULL(intPipe);
        OSSafeReleaseNULL(usbDevice);
        return kIOReturnNotReady;
    }

    uint8_t cmdBuf[sizeof(HCICommandHeader) + kBluetoothHCICommandPacketMaxDataSize];
    bzero(cmdBuf, sizeof(cmdBuf));
    StandardUSB::DeviceRequest request;
    buildHCIControlRequest(opcode, params, paramLength, cmdBuf, request);

    // Clear any stale event flag and arm the Interrupt IN pipe BEFORE submitting
    // the Control EP0 command so a fast Command Complete event is never missed.
    IOLockLock(fEventLock);
    const bool stalePending = fEventPending;
    fEventReady = false;
    fLastEventBytes = 0;
    fLastEventStatus = kIOReturnSuccess;
    IOLockUnlock(fEventLock);

    if (stalePending) {
        abortInterruptPipeAndClear(intPipe, fEventLock, &fEventPending, &fEventReady);
    }

    const IOReturn armErr = armInterruptPipeRead(usbDevice,
                                                 intPipe,
                                                 intBuffer,
                                                 &fInterruptCompletion,
                                                 fEventLock,
                                                 &fEventPending,
                                                 &fEventReady,
                                                 &fAbortRequested);
    if (armErr != kIOReturnSuccess) {
        OSSafeReleaseNULL(intBuffer);
        OSSafeReleaseNULL(intPipe);
        OSSafeReleaseNULL(usbDevice);
        return armErr;
    }

    uint32_t bytesTransferred = 0;
    const IOReturn ctrlErr = usbDevice->deviceRequest(this, request, cmdBuf, bytesTransferred, timeoutMs);
    if (ctrlErr != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: HCI cmd 0x%04x control transfer failed: 0x%08x\n", opcode, ctrlErr);
        abortInterruptPipeAndClear(intPipe, fEventLock, &fEventPending, &fEventReady);
        OSSafeReleaseNULL(intBuffer);
        OSSafeReleaseNULL(intPipe);
        OSSafeReleaseNULL(usbDevice);
        return ctrlErr;
    }

    OSSafeReleaseNULL(intBuffer);
    OSSafeReleaseNULL(intPipe);
    OSSafeReleaseNULL(usbDevice);

    return waitForHCICommandComplete(opcode, responseBuffer, responseLength, timeoutMs);
}

IOReturn RealtekBluetoothFirmware::sendHCICommandAsync(uint16_t opcode,
                                                       const void *params,
                                                       uint8_t paramLength,
                                                       uint32_t timeoutMs)
{
    if (isAbortRequested()) {
        return kIOReturnAborted;
    }
    if (paramLength > 0 && params == NULL) {
        return kIOReturnBadArgument;
    }
    if (fStateLock == NULL) {
        return kIOReturnNotReady;
    }

    IOUSBHostDevice *usbDevice = NULL;
    IOLockLock(fStateLock);
    if (fUsbDevice != NULL && fDeviceOpened) {
        usbDevice = fUsbDevice;
        usbDevice->retain();
    }
    IOLockUnlock(fStateLock);

    if (usbDevice == NULL) {
        return kIOReturnNotReady;
    }

    AsyncControlContext *ctx = reinterpret_cast<AsyncControlContext *>(IOMalloc(sizeof(AsyncControlContext)));
    if (ctx == NULL) {
        OSSafeReleaseNULL(usbDevice);
        return kIOReturnNoMemory;
    }

    bzero(ctx, sizeof(AsyncControlContext));
    ctx->allocSize = sizeof(AsyncControlContext);

    StandardUSB::DeviceRequest request;
    buildHCIControlRequest(opcode, params, paramLength, ctx->data, request);

    IOUSBHostCompletion completion;
    completion.owner = this;
    completion.action = asyncControlComplete;
    completion.parameter = ctx;

    this->retain();
    const IOReturn err = usbDevice->deviceRequest(this, request, ctx->data, &completion, timeoutMs);
    OSSafeReleaseNULL(usbDevice);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: async HCI cmd 0x%04x deviceRequest failed: 0x%08x\n", opcode, err);
        this->release();
        IOFree(ctx, ctx->allocSize);
        return err;
    }

    return kIOReturnSuccess;
}

IOReturn RealtekBluetoothFirmware::waitForHCICommandComplete(uint16_t expectedOpcode,
                                                             void *responseBuffer,
                                                             uint32_t *responseLength,
                                                             uint32_t timeoutMs)
{
    if (fStateLock == NULL || fEventLock == NULL) {
        return kIOReturnNotReady;
    }

    IOUSBHostDevice          *usbDevice = NULL;
    IOUSBHostPipe            *intPipe = NULL;
    IOBufferMemoryDescriptor *intBuffer = NULL;

    IOLockLock(fStateLock);
    if (fUsbDevice != NULL && fInterruptPipe != NULL && fInterruptBuffer != NULL) {
        usbDevice = fUsbDevice;
        usbDevice->retain();
        intPipe = fInterruptPipe;
        intPipe->retain();
        intBuffer = fInterruptBuffer;
        intBuffer->retain();
    }
    IOLockUnlock(fStateLock);

    if (usbDevice == NULL || intPipe == NULL || intBuffer == NULL) {
        OSSafeReleaseNULL(intBuffer);
        OSSafeReleaseNULL(intPipe);
        OSSafeReleaseNULL(usbDevice);
        return kIOReturnNotReady;
    }

    const uint32_t callerCapacity = (responseLength != NULL) ? *responseLength : 0;
    if (responseLength != NULL) {
        *responseLength = 0;
    }

    uint64_t deadline = 0;
    clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);

    uint8_t eventAccum[kBluetoothHCIMaxEventPacketSize];
    uint32_t accumLen = 0;
    IOReturn result = kIOReturnAborted;
    bool done = false;

    while (!done && !isAbortRequested()) {
        IOLockLock(fEventLock);

        while (!fEventReady && !isAbortRequested()) {
            if (!fEventPending) {
                IOLockUnlock(fEventLock);
                const IOReturn armErr = armInterruptPipeRead(usbDevice,
                                                             intPipe,
                                                             intBuffer,
                                                             &fInterruptCompletion,
                                                             fEventLock,
                                                             &fEventPending,
                                                             &fEventReady,
                                                             &fAbortRequested);
                if (armErr != kIOReturnSuccess) {
                    result = armErr;
                    done = true;
                    break;
                }
                IOLockLock(fEventLock);
                continue;
            }

            uint64_t now = 0;
            clock_get_uptime(&now);
            if (now >= deadline) {
                IOLockUnlock(fEventLock);
                abortInterruptPipeAndClear(intPipe, fEventLock, &fEventPending, &fEventReady);
                IOLog("RealtekBluetoothFirmware: timeout waiting for HCI Command Complete (0x%04x)\n",
                      expectedOpcode);
                result = kIOReturnTimeout;
                done = true;
                break;
            }

            const int waitRes = IOLockSleepDeadline(fEventLock, &fEventReady, deadline, THREAD_UNINT);
            if (waitRes == THREAD_TIMED_OUT && !fEventReady && !isAbortRequested()) {
                IOLockUnlock(fEventLock);
                abortInterruptPipeAndClear(intPipe, fEventLock, &fEventPending, &fEventReady);
                IOLog("RealtekBluetoothFirmware: timeout waiting for HCI Command Complete (0x%04x)\n",
                      expectedOpcode);
                result = kIOReturnTimeout;
                done = true;
                break;
            }
        }

        if (done) {
            break;
        }

        if (isAbortRequested()) {
            IOLockUnlock(fEventLock);
            abortInterruptPipeAndClear(intPipe, fEventLock, &fEventPending, &fEventReady);
            result = kIOReturnAborted;
            break;
        }

        const IOReturn chunkStatus = fLastEventStatus;
        const uint32_t chunkLen = fLastEventBytes;
        uint8_t chunkCopy[kBluetoothHCIMaxEventPacketSize];
        if (chunkLen > 0) {
            memcpy(chunkCopy, fLastEventData, chunkLen);
        }
        fEventReady = false;
        IOLockUnlock(fEventLock);

        if (chunkStatus == kUSBHostReturnPipeStalled) {
            IOLog("RealtekBluetoothFirmware: interrupt pipe stalled during wait; clearing stall\n");
            intPipe->clearStall(true);
            accumLen = 0;
            continue;
        }

        if (chunkStatus != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: interrupt read failed (0x%08x) waiting for 0x%04x\n",
                  chunkStatus, expectedOpcode);
            result = chunkStatus;
            break;
        }

        if (chunkLen == 0) {
            continue;
        }

        if (accumLen + chunkLen > sizeof(eventAccum)) {
            IOLog("RealtekBluetoothFirmware: HCI event packet exceeded %u bytes; resetting accumulator\n",
                  static_cast<uint32_t>(sizeof(eventAccum)));
            accumLen = 0;
            continue;
        }

        memcpy(eventAccum + accumLen, chunkCopy, chunkLen);
        accumLen += chunkLen;

        while (accumLen >= sizeof(HCIEventHeader)) {
            const HCIEventHeader *evtHdr = reinterpret_cast<const HCIEventHeader *>(eventAccum);
            const uint32_t fullEvtLen = static_cast<uint32_t>(sizeof(HCIEventHeader)) + evtHdr->paramLength;
            if (accumLen < fullEvtLen) {
                break;
            }

            // Copy the complete HCI event packet out and shift any trailing bytes
            // so additional events in the accumulator are preserved and parsed next.
            uint8_t pkt[kBluetoothHCIMaxEventPacketSize];
            memcpy(pkt, eventAccum, fullEvtLen);
            const uint8_t eventCode = evtHdr->eventCode;
            const uint32_t evtBytes = fullEvtLen;

            if (accumLen > fullEvtLen) {
                memmove(eventAccum, eventAccum + fullEvtLen, accumLen - fullEvtLen);
                accumLen -= fullEvtLen;
            } else {
                accumLen = 0;
            }

            if (eventCode == kHCIEventCommandComplete) {
                // Offset 0: eventCode (0x0E)
                // Offset 1: paramLength
                // Offset 2: numHCICommandPackets
                // Offset 3..4: opcode (LE)
                // Offset 5: status
                // Offset 6+: return parameters
                if (evtBytes < sizeof(HCIEventHeader) + sizeof(HCICommandCompleteHeader)) {
                    IOLog("RealtekBluetoothFirmware: truncated Command Complete event (%u bytes)\n", evtBytes);
                    continue;
                }

                const uint16_t respOpcode = readLE16(pkt, 3);
                if (respOpcode != expectedOpcode) {
                    continue;
                }

                const uint8_t hciStatus = pkt[5];
                const uint32_t payloadOffset = 5U; // Return params start at status byte (offset 5)
                const uint32_t retParamLen = evtBytes - payloadOffset;

                if (responseBuffer != NULL && callerCapacity > 0 && retParamLen > 0) {
                    const uint32_t copyLen = (retParamLen < callerCapacity) ? retParamLen : callerCapacity;
                    memcpy(responseBuffer, pkt + payloadOffset, copyLen);
                    if (responseLength != NULL) {
                        *responseLength = copyLen;
                    }
                } else if (responseLength != NULL) {
                    *responseLength = retParamLen;
                }

                if (hciStatus != 0x00) {
                    IOLog("RealtekBluetoothFirmware: HCI cmd 0x%04x returned HCI error status 0x%02x\n",
                          expectedOpcode, hciStatus);
                    result = kIOReturnDeviceError;
                } else {
                    result = kIOReturnSuccess;
                }
                done = true;
                break;
            }

            if (eventCode == kHCIEventCommandStatus && evtBytes >= 6U) {
                const uint16_t statusOpcode = readLE16(pkt, 4);
                const uint8_t cmdStatus = pkt[2];
                if (statusOpcode == expectedOpcode && cmdStatus != 0x00) {
                    IOLog("RealtekBluetoothFirmware: HCI cmd 0x%04x failed with Command Status 0x%02x\n",
                          expectedOpcode, cmdStatus);
                    result = kIOReturnDeviceError;
                    done = true;
                    break;
                }
            }
        }
    }

    OSSafeReleaseNULL(intBuffer);
    OSSafeReleaseNULL(intPipe);
    OSSafeReleaseNULL(usbDevice);
    return result;
}

#pragma mark -
#pragma mark Realtek HCI Commands & RTL8822CU Initialization

IOReturn RealtekBluetoothFirmware::readVendorReg16(const uint8_t params[5], uint16_t *outValue)
{
    if (params == NULL || outValue == NULL) {
        return kIOReturnBadArgument;
    }

    VendorReg16Response resp;
    bzero(&resp, sizeof(resp));
    uint32_t respLen = sizeof(resp);

    const IOReturn err = sendHCICommand(kHCIOpcodeVscReadReg16,
                                        params,
                                        sizeof(VendorReg16Command),
                                        &resp,
                                        &respLen,
                                        kHCICommandTimeoutMs);
    if (err != kIOReturnSuccess) {
        return err;
    }

    if (respLen != sizeof(VendorReg16Response) || resp.status != 0x00) {
        IOLog("RealtekBluetoothFirmware: 0xFC61 read reg16 mismatch (len=%u status=0x%02x)\n",
              respLen, resp.status);
        return kIOReturnIOError;
    }

    *outValue = OSSwapLittleToHostInt16(resp.value);
    return kIOReturnSuccess;
}

IOReturn RealtekBluetoothFirmware::readLocalVersion(LocalVersionResponse *outVersion)
{
    if (outVersion == NULL) {
        return kIOReturnBadArgument;
    }

    bzero(outVersion, sizeof(*outVersion));
    uint32_t respLen = sizeof(*outVersion);

    const IOReturn err = sendHCICommand(kHCIOpcodeReadLocalVersion,
                                        NULL,
                                        0,
                                        outVersion,
                                        &respLen,
                                        kHCICommandTimeoutMs);
    if (err != kIOReturnSuccess) {
        return err;
    }

    if (respLen != sizeof(LocalVersionResponse) || outVersion->status != 0x00) {
        IOLog("RealtekBluetoothFirmware: 0x1001 Read Local Version mismatch (len=%u status=0x%02x)\n",
              respLen, outVersion->status);
        return kIOReturnIOError;
    }

    return kIOReturnSuccess;
}

IOReturn RealtekBluetoothFirmware::dropFirmware(void)
{
    IOLog("RealtekBluetoothFirmware: dropping existing RAM firmware via 0xFC66\n");
    const IOReturn err = sendHCICommandAsync(kHCIOpcodeVscDropFirmware,
                                             NULL,
                                             0,
                                             kHCICommandTimeoutMs);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: failed to send 0xFC66 drop firmware: 0x%08x\n", err);
        return err;
    }

    fFirmwareDropped = true;
    IOSleep(kDropFirmwareDelayMs);
    return kIOReturnSuccess;
}

IOReturn RealtekBluetoothFirmware::readRomVersion(uint8_t *outVersion)
{
    if (outVersion == NULL) {
        return kIOReturnBadArgument;
    }

    RomVersionResponse resp;
    bzero(&resp, sizeof(resp));
    uint32_t respLen = sizeof(resp);

    const IOReturn err = sendHCICommand(kHCIOpcodeVscReadRomVer,
                                        NULL,
                                        0,
                                        &resp,
                                        &respLen,
                                        kHCICommandTimeoutMs);
    if (err != kIOReturnSuccess) {
        return err;
    }

    if (respLen != sizeof(RomVersionResponse) || resp.status != 0x00) {
        IOLog("RealtekBluetoothFirmware: 0xFC6D read ROM version mismatch (len=%u status=0x%02x)\n",
              respLen, resp.status);
        return kIOReturnIOError;
    }

    *outVersion = resp.version;
    return kIOReturnSuccess;
}

IOReturn RealtekBluetoothFirmware::resetController(void)
{
    uint8_t statusByte = 0xFF;
    uint32_t respLen = sizeof(statusByte);

    IOLog("RealtekBluetoothFirmware: issuing HCI_Reset (0x0C03)\n");
    const IOReturn err = sendHCICommand(kHCIOpcodeReset,
                                        NULL,
                                        0,
                                        &statusByte,
                                        &respLen,
                                        kHCICommandTimeoutMs);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: HCI_Reset failed: 0x%08x\n", err);
        return err;
    }

    IOSleep(kUSBResetDelayMs);
    return kIOReturnSuccess;
}

bool RealtekBluetoothFirmware::matchRTL8822CU(uint16_t lmpSubversion,
                                              uint16_t hciRevision,
                                              uint8_t hciVersion) const
{
    return (lmpSubversion == kRealtekLmpSubver8822 &&
            hciRevision == kRealtekHciRev8822C &&
            hciVersion == kRealtekHciVer51);
}

IOReturn RealtekBluetoothFirmware::initializeRealtekController(void)
{
    IOReturn err = kIOReturnSuccess;
    bool matched = false;

    for (uint32_t pass = 0; pass < 2; ++pass) {
        if (isAbortRequested()) {
            return kIOReturnAborted;
        }

        uint16_t chipSubver = 0;
        err = readVendorReg16(RTL_CHIP_SUBVER, &chipSubver);
        if (err != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: pass %u RTL_CHIP_SUBVER failed: 0x%08x\n", pass + 1, err);
            return err;
        }
        fLmpSubversion = chipSubver;

        uint16_t chipRev = 0;
        err = readVendorReg16(RTL_CHIP_REV, &chipRev);
        if (err != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: pass %u RTL_CHIP_REV failed: 0x%08x\n", pass + 1, err);
            return err;
        }
        fHciRevision = chipRev;

        LocalVersionResponse localVer;
        err = readLocalVersion(&localVer);
        if (err != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: pass %u Read Local Version failed: 0x%08x\n", pass + 1, err);
            return err;
        }

        fLocalVersion = localVer;
        const uint8_t hciVer = localVer.hciVersion;
        const uint16_t hciRev = OSSwapLittleToHostInt16(localVer.hciRevision);
        const uint16_t lmpSubver = OSSwapLittleToHostInt16(localVer.lmpSubversion);
        fHciRevision = hciRev;
        fLmpSubversion = lmpSubver;

        IOLog("RealtekBluetoothFirmware: pass %u chip_subver=0x%04x chip_rev=0x%04x "
              "hci_ver=0x%02x hci_rev=0x%04x lmp_ver=0x%02x lmp_subver=0x%04x\n",
              pass + 1, chipSubver, chipRev, hciVer, hciRev, localVer.lmpVersion, lmpSubver);

        if (matchRTL8822CU(lmpSubver, hciRev, hciVer)) {
            matched = true;
            break;
        }

        if (pass == 0) {
            IOLog("RealtekBluetoothFirmware: controller did not match cold-boot RTL8822CU; dropping firmware\n");
            err = dropFirmware();
            if (err != kIOReturnSuccess) {
                return err;
            }
        }
    }

    if (!matched) {
        IOLog("RealtekBluetoothFirmware: controller did not match RTL8822CU after firmware drop; "
              "skipping upload and proceeding to handoff\n");
        return kIOReturnSuccess;
    }

    err = readRomVersion(&fRomVersion);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: readRomVersion failed: 0x%08x\n", err);
        return err;
    }
    IOLog("RealtekBluetoothFirmware: silicon ROM version = %u\n", fRomVersion);

    uint16_t secProjVal = 0;
    err = readVendorReg16(RTL_SEC_PROJ, &secProjVal);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: RTL_SEC_PROJ read failed: 0x%08x\n", err);
        return err;
    }
    fKeyId = static_cast<uint8_t>(secProjVal & 0xFF);
    fMsftOpcode = kRealtekMsftOpcode;
    IOLog("RealtekBluetoothFirmware: security key_id = %u, MSFT opcode = 0x%04x\n",
          fKeyId, fMsftOpcode);

    uint32_t payloadLen = 0;
    uint8_t *payloadBuf = resolveFirmwareForHardware(&payloadLen);
    if (payloadBuf == NULL || payloadLen == 0) {
        IOLog("RealtekBluetoothFirmware: failed to parse RTL8822CU firmware image\n");
        if (payloadBuf != NULL) {
            IOFree(payloadBuf, payloadLen);
        }
        return kIOReturnInvalid;
    }

    IOLog("RealtekBluetoothFirmware: uploading %u-byte firmware image\n", payloadLen);
    err = downloadFirmwareImage(payloadBuf, payloadLen);
    IOFree(payloadBuf, payloadLen);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: downloadFirmwareImage failed: 0x%08x\n", err);
        return err;
    }

    LocalVersionResponse postVer;
    err = readLocalVersion(&postVer);
    if (err != kIOReturnSuccess) {
        IOLog("RealtekBluetoothFirmware: post-download Read Local Version failed: 0x%08x\n", err);
        return err;
    }

    fLocalVersion = postVer;
    fHciRevision = OSSwapLittleToHostInt16(postVer.hciRevision);
    fLmpSubversion = OSSwapLittleToHostInt16(postVer.lmpSubversion);
    IOLog("RealtekBluetoothFirmware: post-download fw version 0x%04x%04x (hci_ver=0x%02x lmp_ver=0x%02x)\n",
          fHciRevision, fLmpSubversion, postVer.hciVersion, postVer.lmpVersion);

    err = resetController();
    if (err != kIOReturnSuccess) {
        return err;
    }

    return kIOReturnSuccess;
}

#pragma mark -
#pragma mark Firmware Parsing & Download

uint8_t *RealtekBluetoothFirmware::parseFirmwareV1(const uint8_t *fwData,
                                                   uint32_t fwSize,
                                                   uint8_t romVersion,
                                                   uint8_t keyId,
                                                   const uint8_t *cfgData,
                                                   uint32_t cfgSize,
                                                   uint32_t *outLength)
{
    if (outLength != NULL) {
        *outLength = 0;
    }
    if (fwData == NULL || outLength == NULL) {
        return NULL;
    }

    const uint32_t minSize = static_cast<uint32_t>(sizeof(RtlEpatchHeaderV1) + sizeof(RTL_EPATCH_EXT_SIG) + 3U);
    if (fwSize < minSize) {
        IOLog("RealtekBluetoothFirmware: v1 firmware too small (%u bytes)\n", fwSize);
        return NULL;
    }

    if (memcmp(fwData, RTL_EPATCH_SIGNATURE, sizeof(RTL_EPATCH_SIGNATURE)) != 0) {
        IOLog("RealtekBluetoothFirmware: invalid v1 EPATCH signature\n");
        return NULL;
    }

    const RtlEpatchHeaderV1 *hdr = reinterpret_cast<const RtlEpatchHeaderV1 *>(fwData);
    const uint32_t fwVersion = readLE32(&hdr->fwVersion);
    const uint16_t numPatches = readLE16(&hdr->numPatches);

    if (numPatches == 0 || static_cast<uint32_t>(numPatches) > (UINT32_MAX - minSize) / 8U) {
        IOLog("RealtekBluetoothFirmware: invalid v1 numPatches=%u\n", numPatches);
        return NULL;
    }

    const uint32_t tableMinSize = minSize + (8U * static_cast<uint32_t>(numPatches));
    if (fwSize < tableMinSize) {
        IOLog("RealtekBluetoothFirmware: v1 firmware truncated before patch tables\n");
        return NULL;
    }

    const uint8_t *chipIdBase = fwData + sizeof(RtlEpatchHeaderV1);
    const uint8_t *patchLenBase = chipIdBase + (sizeof(uint16_t) * numPatches);
    const uint8_t *patchOffsetBase = patchLenBase + (sizeof(uint16_t) * numPatches);

    uint16_t patchLength = 0;
    uint32_t patchOffset = 0;
    const uint32_t targetChipId = static_cast<uint32_t>(romVersion) + 1U;

    for (uint16_t i = 0; i < numPatches; ++i) {
        const uint16_t chipId = readLE16(chipIdBase, static_cast<uintptr_t>(i) * sizeof(uint16_t));
        if (static_cast<uint32_t>(chipId) == targetChipId) {
            patchLength = readLE16(patchLenBase, static_cast<uintptr_t>(i) * sizeof(uint16_t));
            patchOffset = readLE32(patchOffsetBase, static_cast<uintptr_t>(i) * sizeof(uint32_t));
            break;
        }
    }

    if (patchOffset == 0 || patchLength < sizeof(hdr->fwVersion) ||
        patchOffset > fwSize || patchLength > fwSize - patchOffset) {
        IOLog("RealtekBluetoothFirmware: v1 patch not found or out of bounds for romVersion=%u\n", romVersion);
        return NULL;
    }

    const uint32_t appendCfgLen = (keyId == 0 && cfgData != NULL && cfgSize > 0) ? cfgSize : 0;
    if (appendCfgLen > UINT32_MAX - patchLength) {
        return NULL;
    }

    const uint32_t totalLen = static_cast<uint32_t>(patchLength) + appendCfgLen;
    uint8_t *outBuf = reinterpret_cast<uint8_t *>(IOMalloc(totalLen));
    if (outBuf == NULL) {
        return NULL;
    }

    const uint32_t bodyLen = static_cast<uint32_t>(patchLength) - sizeof(uint32_t);
    memcpy(outBuf, fwData + patchOffset, bodyLen);
    OSWriteLittleInt32(outBuf, bodyLen, fwVersion);
    if (appendCfgLen > 0) {
        memcpy(outBuf + patchLength, cfgData, appendCfgLen);
    }

    *outLength = totalLen;
    return outBuf;
}

uint8_t *RealtekBluetoothFirmware::parseFirmwareV2(const uint8_t *fwData,
                                                   uint32_t fwSize,
                                                   uint8_t romVersion,
                                                   uint8_t keyId,
                                                   const uint8_t *cfgData,
                                                   uint32_t cfgSize,
                                                   uint32_t *outLength)
{
    if (outLength != NULL) {
        *outLength = 0;
    }
    if (fwData == NULL || outLength == NULL) {
        return NULL;
    }

    if (fwSize < sizeof(RtlEpatchHeaderV2)) {
        IOLog("RealtekBluetoothFirmware: v2 firmware too small (%u bytes)\n", fwSize);
        return NULL;
    }

    if (memcmp(fwData, RTL_EPATCH_SIGNATURE_V2, sizeof(RTL_EPATCH_SIGNATURE_V2)) != 0) {
        IOLog("RealtekBluetoothFirmware: invalid v2 RTBTCore signature\n");
        return NULL;
    }

    // Match btrtl.c rtlbt_parse_firmware_v2: exclude the 7-byte trailer when present.
    uint32_t usableLen = fwSize;
    if (fwSize >= sizeof(RtlEpatchHeaderV2) + 7U &&
        memcmp(fwData + fwSize - sizeof(RTL_EPATCH_EXT_SIG),
               RTL_EPATCH_EXT_SIG,
               sizeof(RTL_EPATCH_EXT_SIG)) == 0) {
        usableLen = fwSize - 7U;
    }

    const uint8_t *cursor = fwData;
    uint32_t remaining = usableLen;

    const RtlEpatchHeaderV2 *hdr =
        reinterpret_cast<const RtlEpatchHeaderV2 *>(pullBytes(cursor, remaining, sizeof(RtlEpatchHeaderV2)));
    if (hdr == NULL) {
        return NULL;
    }

    const uint32_t numSections = readLE32(&hdr->numSections);
    const uint32_t fwVerLo = readLE32(hdr->fwVersion, 0);
    const uint32_t fwVerHi = readLE32(hdr->fwVersion, 4);
    IOLog("RealtekBluetoothFirmware: v2 firmware header version %08x-%08x, sections=%u\n",
          fwVerLo, fwVerHi, numSections);

    RtlSubsectionNode *subsecHead = NULL;
    uint32_t totalPatchLen = 0;

    for (uint32_t i = 0; i < numSections; ++i) {
        const RtlSection *section =
            reinterpret_cast<const RtlSection *>(pullBytes(cursor, remaining, sizeof(RtlSection)));
        if (section == NULL) {
            break;
        }

        const uint32_t opcode = readLE32(&section->opcode);
        const uint32_t sectionLen = readLE32(&section->len);
        const uint8_t *sectionData = pullBytes(cursor, remaining, sectionLen);
        if (sectionData == NULL) {
            break;
        }

        if (opcode == RTL_PATCH_SNIPPETS ||
            opcode == RTL_PATCH_DUMMY_HEADER ||
            (opcode == RTL_PATCH_SECURITY_HEADER && keyId != 0)) {
            if (!parseFirmwareV2Section(opcode,
                                        sectionData,
                                        sectionLen,
                                        romVersion,
                                        keyId,
                                        subsecHead,
                                        totalPatchLen)) {
                freeSubsectionList(subsecHead);
                return NULL;
            }
        }
    }

    if (totalPatchLen == 0 || subsecHead == NULL) {
        IOLog("RealtekBluetoothFirmware: no matching v2 subsections found for eco=%u keyId=%u\n",
              static_cast<uint32_t>(romVersion) + 1U, keyId);
        freeSubsectionList(subsecHead);
        return NULL;
    }

    const uint32_t appendCfgLen = (keyId == 0 && cfgData != NULL && cfgSize > 0) ? cfgSize : 0;
    if (appendCfgLen > UINT32_MAX - totalPatchLen) {
        freeSubsectionList(subsecHead);
        return NULL;
    }

    const uint32_t totalLen = totalPatchLen + appendCfgLen;
    uint8_t *outBuf = reinterpret_cast<uint8_t *>(IOMalloc(totalLen));
    if (outBuf == NULL) {
        freeSubsectionList(subsecHead);
        return NULL;
    }

    uint32_t writeOffset = 0;
    for (RtlSubsectionNode *node = subsecHead; node != NULL; node = node->next) {
        if (node->len > 0) {
            memcpy(outBuf + writeOffset, node->data, node->len);
            writeOffset += node->len;
        }
    }

    if (appendCfgLen > 0) {
        memcpy(outBuf + writeOffset, cfgData, appendCfgLen);
        writeOffset += appendCfgLen;
    }

    freeSubsectionList(subsecHead);
    *outLength = writeOffset;
    return outBuf;
}

uint8_t *RealtekBluetoothFirmware::resolveFirmwareForHardware(uint32_t *outLength)
{
    if (outLength == NULL) {
        return NULL;
    }
    *outLength = 0;

    const uint8_t *rawFw = rtl8822cu_fw_bin;
    const uint32_t rawFwLen = rtl8822cu_fw_bin_len;
    const uint8_t *rawCfg = (fKeyId == 0 && rtl8822cu_config_bin_len > 0) ? rtl8822cu_config_bin : NULL;
    const uint32_t rawCfgLen = (fKeyId == 0) ? rtl8822cu_config_bin_len : 0;

    if (rawFwLen <= 8U) {
        IOLog("RealtekBluetoothFirmware: embedded firmware binary is empty\n");
        return NULL;
    }

    const bool isV2 = (memcmp(rawFw, RTL_EPATCH_SIGNATURE_V2, sizeof(RTL_EPATCH_SIGNATURE_V2)) == 0);
    const bool isV1 = (!isV2 && memcmp(rawFw, RTL_EPATCH_SIGNATURE, sizeof(RTL_EPATCH_SIGNATURE)) == 0);
    if (!isV2 && !isV1) {
        IOLog("RealtekBluetoothFirmware: unrecognized firmware container signature\n");
        return NULL;
    }

    const uint32_t minHeader = isV2 ? sizeof(RtlEpatchHeaderV2) : sizeof(RtlEpatchHeaderV1);
    int32_t projectId = -1;
    if (!extractProjectId(rawFw, rawFwLen, minHeader, projectId)) {
        IOLog("RealtekBluetoothFirmware: failed to find project ID in firmware trailer\n");
        return NULL;
    }

    if (projectId != kRealtekChipId8822C) {
        IOLog("RealtekBluetoothFirmware: firmware project_id %d does not match RTL8822C (%d)\n",
              projectId, kRealtekChipId8822C);
        return NULL;
    }

    if (isV2) {
        return parseFirmwareV2(rawFw, rawFwLen, fRomVersion, fKeyId, rawCfg, rawCfgLen, outLength);
    }

    return parseFirmwareV1(rawFw, rawFwLen, fRomVersion, fKeyId, rawCfg, rawCfgLen, outLength);
}

IOReturn RealtekBluetoothFirmware::downloadFirmwareImage(const uint8_t *buf, uint32_t len)
{
    if (buf == NULL || len == 0) {
        return kIOReturnBadArgument;
    }

    const uint32_t fragNum = (len / kFirmwareFragmentLength) + 1U;
    uint32_t offset = 0;
    uint8_t seq = 0;

    FirmwareDownloadCommand cmd;
    for (uint32_t i = 0; i < fragNum; ++i) {
        if (isAbortRequested()) {
            return kIOReturnAborted;
        }

        bzero(&cmd, sizeof(cmd));
        cmd.index = seq++;
        if (cmd.index == kFirmwareSeqIndexMax) {
            seq = kFirmwareSeqIndexWrap;
        }

        uint32_t fragLen = kFirmwareFragmentLength;
        if (i == (fragNum - 1U)) {
            cmd.index |= kFirmwareEndMarkerBit;
            fragLen = len % kFirmwareFragmentLength;
        }

        if (fragLen > 0) {
            memcpy(cmd.data, buf + offset, fragLen);
        }

        const uint8_t paramLen = static_cast<uint8_t>(1U + fragLen);
        FirmwareDownloadResponse resp;
        bzero(&resp, sizeof(resp));
        uint32_t respLen = sizeof(resp);

        const IOReturn err = sendHCICommand(kHCIOpcodeVscDownloadFw,
                                            &cmd,
                                            paramLen,
                                            &resp,
                                            &respLen,
                                            kHCICommandTimeoutMs);
        if (err != kIOReturnSuccess) {
            IOLog("RealtekBluetoothFirmware: download chunk %u/%u (idx=0x%02x) failed: 0x%08x\n",
                  i + 1U, fragNum, cmd.index, err);
            return err;
        }

        if (respLen != sizeof(FirmwareDownloadResponse) || resp.status != 0x00) {
            IOLog("RealtekBluetoothFirmware: download chunk %u/%u invalid response "
                  "(len=%u status=0x%02x expected_idx=0x%02x got_idx=0x%02x)\n",
                  i + 1U, fragNum, respLen, resp.status, cmd.index, resp.index);
            return kIOReturnIOError;
        }

        if (resp.index != cmd.index) {
            IOLog("RealtekBluetoothFirmware: warning: download chunk %u/%u index mismatch "
                  "(expected_idx=0x%02x got_idx=0x%02x)\n",
                  i + 1U, fragNum, cmd.index, resp.index);
        }

        offset += kFirmwareFragmentLength;
    }

    return kIOReturnSuccess;
}
