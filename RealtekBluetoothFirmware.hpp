//
//  RealtekBluetoothFirmware.hpp
//  RealtekBluetoothFirmware
//
//  macOS IOKit driver for loading firmware onto Realtek Bluetooth USB controllers.
//

#ifndef RealtekBluetoothFirmware_hpp
#define RealtekBluetoothFirmware_hpp

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/bluetooth/Bluetooth.h>
#include <IOKit/usb/IOUSBHostDevice.h>
#include <IOKit/usb/IOUSBHostInterface.h>
#include <IOKit/usb/IOUSBHostPipe.h>
#include <IOKit/usb/StandardUSB.h>

#include <kern/thread.h>
#include <kern/thread_call.h>
#include <libkern/OSByteOrder.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSObject.h>
#include <stdint.h>
#include <string.h>

/*!
 * @brief   IORegistry property set on the IOUSBHostDevice provider after firmware upload
 *          and HCI_Reset so probe() yields to Apple's IOBluetoothHostControllerUSBTransport
 *          + BlueToolFixup during handoff.
 */
#define kRealtekFirmwareLoadedKey "RealtekFirmwareLoaded"

/*!
 * @brief   5-byte vendor register read parameter payloads for HCI opcode 0xFC61
 *          (btrtl_vendor_read_reg16), matching Linux drivers/bluetooth/btrtl.c.
 */
static const uint8_t RTL_CHIP_SUBVER[5] = { 0x10, 0x38, 0x04, 0x28, 0x80 };
static const uint8_t RTL_CHIP_REV[5]    = { 0x10, 0x3a, 0x04, 0x28, 0x80 };
static const uint8_t RTL_SEC_PROJ[5]    = { 0x10, 0xa4, 0xad, 0x00, 0xb0 };
static const uint8_t RTL_CHIP_TYPE[5]   = { 0x00, 0x94, 0xa0, 0x00, 0xb0 };

/*!
 * @brief   Realtek epatch container signatures and v1 extension trailer magic.
 */
static const uint8_t RTL_EPATCH_SIGNATURE[8]    = { 'R', 'e', 'a', 'l', 't', 'e', 'c', 'h' };
static const uint8_t RTL_EPATCH_SIGNATURE_V2[8] = { 'R', 'T', 'B', 'T', 'C', 'o', 'r', 'e' };
static const uint8_t RTL_EPATCH_EXT_SIG[4]      = { 0x51, 0x04, 0xFD, 0x77 };

/*!
 * @class       RealtekBluetoothFirmware
 * @brief       IOKit driver subclassing IOService (matching IOUSBHostDevice) to upload
 *              Realtek Bluetooth firmware over USB Control EP0 and Interrupt IN HCI events,
 *              issue HCI_Reset, and hand off to IOBluetoothHostControllerUSBTransport + BlueToolFixup.
 */
class RealtekBluetoothFirmware : public IOService
{
    OSDeclareDefaultStructors(RealtekBluetoothFirmware)

    typedef IOService super;

public:
    /*!
     * @enum        RealtekConstants
     * @brief       Hardware identifiers, HCI opcodes, btrtl.c matching values, and USB limits.
     */
    enum
    {
        kRealtekVendorID           = 0x1358,
        kRealtekProductID          = 0xC123,

        kRealtekLmpSubver8822      = 0x8822, /* RTL_ROM_LMP_8822B */
        kRealtekHciRev8822C        = 0x000C,
        kRealtekHciRev8822E        = 0x000E,
        kRealtekHciVer51           = 0x0A,
        kRealtekHciBusUSB          = 1,
        kRealtekChipId8822C        = 13,     /* CHIP_ID_8822C */
        kRealtekMsftOpcode         = 0xFCF0,
        kRealtekConfigMagic        = 0x8723AB55,

        kFirmwareFragmentLength    = 252,    /* RTL_FRAG_LEN */
        kFirmwareSeqIndexMax       = 0x7F,
        kFirmwareSeqIndexWrap      = 0x01,
        kFirmwareEndMarkerBit      = 0x80,
        kHCICommandTimeoutMs       = 2000,
        kUSBResetDelayMs           = 200,
        kDropFirmwareDelayMs       = 200,

        kHCIOpcodeReset            = 0x0C03,
        kHCIOpcodeReadLocalVersion = 0x1001,
        kHCIOpcodeVscDownloadFw    = 0xFC20,
        kHCIOpcodeVscReadReg16     = 0xFC61,
        kHCIOpcodeVscReadChipType  = 0xFC61,
        kHCIOpcodeVscDropFirmware  = 0xFC66,
        kHCIOpcodeVscReadRomVer    = 0xFC6D,
        kHCIOpcodeVscCoredump      = 0xFCFF,

        kHCIEventCommandComplete   = 0x0E,
        kHCIEventCommandStatus     = 0x0F
    };

    /*!
     * @enum        PatchSectionType
     * @brief       Section opcodes in Realtek v2 ("RTBTCore") epatch firmware containers.
     */
    enum PatchSectionType
    {
        RTL_PATCH_SNIPPETS        = 0x01,
        RTL_PATCH_DUMMY_HEADER    = 0x02,
        RTL_PATCH_SECURITY_HEADER = 0x03
    };

    /*!
     * @enum        FirmwareState
     * @brief       Lifecycle states for asynchronous firmware upload.
     */
    enum FirmwareState
    {
        kFirmwareStateIdle = 0,
        kFirmwareStateLoading,
        kFirmwareStateLoaded,
        kFirmwareStateFailed,
        kFirmwareStateStopping
    };

    /*!
     * @struct      HCICommandHeader
     * @brief       Standard 3-byte HCI command packet header.
     */
    struct __attribute__((packed)) HCICommandHeader
    {
        uint16_t opcode;
        uint8_t  paramLength;
    };

    /*!
     * @struct      HCIEventHeader
     * @brief       Standard 2-byte HCI event packet header.
     */
    struct __attribute__((packed)) HCIEventHeader
    {
        uint8_t eventCode;
        uint8_t paramLength;
    };

    /*!
     * @struct      HCICommandCompleteHeader
     * @brief       Prefix + status byte for HCI Command Complete events (0x0E).
     */
    struct __attribute__((packed)) HCICommandCompleteHeader
    {
        uint8_t  numHCICommandPackets;
        uint16_t opcode;
        uint8_t  status;
    };

    /*!
     * @struct      VendorReg16Command
     * @brief       5-byte parameter payload for vendor HCI command 0xFC61 (rtl_vendor_cmd).
     */
    struct __attribute__((packed)) VendorReg16Command
    {
        uint8_t param[5];
    };

    /*!
     * @struct      VendorReg16Response
     * @brief       3-byte return parameters for vendor HCI command 0xFC61.
     *              For RTL_SEC_PROJ, key_id is the low byte of value (reg_val[0]).
     */
    struct __attribute__((packed)) VendorReg16Response
    {
        uint8_t  status;
        uint16_t value;
    };

    /*!
     * @struct      FirmwareDownloadCommand
     * @brief       Payload for Realtek vendor HCI command 0xFC20 (rtl_download_cmd).
     */
    struct __attribute__((packed)) FirmwareDownloadCommand
    {
        uint8_t index;
        uint8_t data[kFirmwareFragmentLength];
    };

    /*!
     * @struct      FirmwareDownloadResponse
     * @brief       2-byte return parameters for vendor HCI command 0xFC20 (rtl_download_response).
     */
    struct __attribute__((packed)) FirmwareDownloadResponse
    {
        uint8_t status;
        uint8_t index;
    };

    /*!
     * @struct      RomVersionResponse
     * @brief       Response payload returned by vendor command 0xFC6D (rtl_rom_version_evt).
     */
    struct __attribute__((packed)) RomVersionResponse
    {
        uint8_t status;
        uint8_t version;
    };

    /*!
     * @struct      LocalVersionResponse
     * @brief       Response payload returned by HCI Read Local Version Information (0x1001).
     */
    struct __attribute__((packed)) LocalVersionResponse
    {
        uint8_t  status;
        uint8_t  hciVersion;
        uint16_t hciRevision;
        uint8_t  lmpVersion;
        uint16_t manufacturer;
        uint16_t lmpSubversion;
    };

    /*!
     * @struct      RtlEpatchHeaderV1
     * @brief       Realtek v1 ("Realtech") epatch firmware header (struct rtl_epatch_header).
     *              Followed by parallel arrays of numPatches elements:
     *              uint16_t chip_id[numPatches], uint16_t patch_length[numPatches],
     *              uint32_t patch_offset[numPatches].
     */
    struct __attribute__((packed)) RtlEpatchHeaderV1
    {
        uint8_t  signature[8];
        uint32_t fwVersion;
        uint16_t numPatches;
    };

    /*!
     * @struct      RtlEpatchHeaderV2
     * @brief       Realtek v2 ("RTBTCore") epatch firmware header (struct rtl_epatch_header_v2).
     */
    struct __attribute__((packed)) RtlEpatchHeaderV2
    {
        uint8_t  signature[8];
        uint8_t  fwVersion[8];
        uint32_t numSections;
    };

    /*!
     * @struct      RtlSection
     * @brief       Section header inside a v2 ("RTBTCore") firmware container (struct rtl_section).
     *              Followed immediately by len bytes of section payload.
     */
    struct __attribute__((packed)) RtlSection
    {
        uint32_t opcode;
        uint32_t len;
    };

    /*!
     * @struct      RtlSectionHeader
     * @brief       Subsection count header at the start of a v2 section payload (struct rtl_section_hdr).
     */
    struct __attribute__((packed)) RtlSectionHeader
    {
        uint16_t num;
        uint16_t reserved;
    };

    /*!
     * @struct      RtlCommonSubsec
     * @brief       Subsection header for RTL_PATCH_SNIPPETS (0x01) and RTL_PATCH_DUMMY_HEADER (0x02)
     *              (struct rtl_common_subsec). Followed immediately by len bytes of patch data.
     */
    struct __attribute__((packed)) RtlCommonSubsec
    {
        uint8_t  eco;
        uint8_t  prio;
        uint8_t  cb[2];
        uint32_t len;
    };

    /*!
     * @struct      RtlSecurityHeader
     * @brief       Subsection header for RTL_PATCH_SECURITY_HEADER (0x03) (struct rtl_sec_hdr).
     *              Followed immediately by len bytes of security header data.
     */
    struct __attribute__((packed)) RtlSecurityHeader
    {
        uint8_t  eco;
        uint8_t  prio;
        uint8_t  keyId;
        uint8_t  reserved;
        uint32_t len;
    };

    /*!
     * @struct      RtlVendorConfigHeader
     * @brief       Realtek config binary header (struct rtl_vendor_config, magic 0x8723AB55).
     */
    struct __attribute__((packed)) RtlVendorConfigHeader
    {
        uint32_t signature;
        uint16_t totalLen;
    };

    /*!
     * @struct      RtlVendorConfigEntry
     * @brief       Realtek config entry header (struct rtl_vendor_config_entry).
     */
    struct __attribute__((packed)) RtlVendorConfigEntry
    {
        uint16_t offset;
        uint8_t  len;
    };

    /*!
     * @struct      RtlSubsectionNode
     * @brief       In-memory node for collecting and priority-sorting matched v2 subsections.
     */
    struct RtlSubsectionNode
    {
        uint32_t           opcode;
        uint32_t           len;
        uint8_t            prio;
        const uint8_t     *data;
        RtlSubsectionNode *next;
    };

    static_assert(sizeof(HCICommandHeader) == 3, "HCICommandHeader must be 3 bytes");
    static_assert(sizeof(HCIEventHeader) == 2, "HCIEventHeader must be 2 bytes");
    static_assert(sizeof(HCICommandCompleteHeader) == 4, "HCICommandCompleteHeader must be 4 bytes");
    static_assert(sizeof(VendorReg16Command) == 5, "VendorReg16Command must be 5 bytes");
    static_assert(sizeof(VendorReg16Response) == 3, "VendorReg16Response must be 3 bytes");
    static_assert(sizeof(FirmwareDownloadCommand) == 253, "FirmwareDownloadCommand must be 253 bytes");
    static_assert(sizeof(FirmwareDownloadResponse) == 2, "FirmwareDownloadResponse must be 2 bytes");
    static_assert(sizeof(RomVersionResponse) == 2, "RomVersionResponse must be 2 bytes");
    static_assert(sizeof(LocalVersionResponse) == 9, "LocalVersionResponse must be 9 bytes");
    static_assert(sizeof(RtlEpatchHeaderV1) == 14, "RtlEpatchHeaderV1 must be 14 bytes");
    static_assert(sizeof(RtlEpatchHeaderV2) == 20, "RtlEpatchHeaderV2 must be 20 bytes");
    static_assert(sizeof(RtlSection) == 8, "RtlSection must be 8 bytes");
    static_assert(sizeof(RtlSectionHeader) == 4, "RtlSectionHeader must be 4 bytes");
    static_assert(sizeof(RtlCommonSubsec) == 8, "RtlCommonSubsec must be 8 bytes");
    static_assert(sizeof(RtlSecurityHeader) == 8, "RtlSecurityHeader must be 8 bytes");
    static_assert(sizeof(RtlVendorConfigHeader) == 6, "RtlVendorConfigHeader must be 6 bytes");
    static_assert(sizeof(RtlVendorConfigEntry) == 3, "RtlVendorConfigEntry must be 3 bytes");

public:
    /*!
     * @brief   Initializes driver instance state and synchronization primitives.
     * @param   dictionary Driver property dictionary from the I/O Registry.
     * @return  true if initialization succeeded, false otherwise.
     */
    virtual bool init(OSDictionary *dictionary = NULL) APPLE_KEXT_OVERRIDE;

    /*!
     * @brief   Releases resources allocated during init().
     */
    virtual void free(void) APPLE_KEXT_OVERRIDE;

    /*!
     * @brief   Verifies compatibility with the matched IOUSBHostDevice provider.
     *          Returns NULL if firmware has already been loaded for handoff.
     * @param   provider Matched provider service.
     * @param   score Pointer to probe score adjusted during matching.
     * @return  this if the device needs firmware loading, or NULL otherwise.
     */
    virtual LIBKERN_RETURNS_NOT_RETAINED IOService *probe(IOService *provider,
                                                          SInt32 *score) APPLE_KEXT_OVERRIDE;

    /*!
     * @brief   Starts the driver on the matched IOUSBHostDevice and schedules firmware loading.
     * @param   provider Matched IOUSBHostDevice provider.
     * @return  true if startup succeeded, false otherwise.
     */
    virtual bool start(IOService *provider) APPLE_KEXT_OVERRIDE;

    /*!
     * @brief   Cancels pending firmware work, closes USB sessions, and stops the service.
     * @param   provider Matched IOUSBHostDevice provider.
     */
    virtual void stop(IOService *provider) APPLE_KEXT_OVERRIDE;

    /*!
     * @brief   Executes the RTL8822CU firmware upload sequence on a background thread,
     *          issues HCI_Reset, and hands off the USB device to Apple's Bluetooth stack.
     */
    void loadFirmwareBackground(void);

protected:
    /*!
     * @brief   Static thread_call_t trampoline invoking loadFirmwareBackground().
     * @param   param0 Pointer to the RealtekBluetoothFirmware instance.
     * @param   param1 Unused context parameter.
     */
    static void firmwareLoadThreadCall(thread_call_param_t param0, thread_call_param_t param1);

    /*!
     * @brief   Asynchronous interrupt-pipe completion callback for HCI events.
     * @param   owner Pointer to the RealtekBluetoothFirmware instance.
     * @param   parameter Optional request context pointer.
     * @param   status Completion status from IOUSBHostPipe.
     * @param   bytesTransferred Number of bytes received from the interrupt endpoint.
     */
    static void interruptReadComplete(void *owner,
                                      void *parameter,
                                      IOReturn status,
                                      uint32_t bytesTransferred);

    /*!
     * @brief   Asynchronous USB control-pipe completion callback for fire-and-forget commands
     *          such as 0xFC66 (dropFirmware).
     * @param   owner Pointer to the RealtekBluetoothFirmware instance.
     * @param   parameter Heap-allocated command buffer or request context to free.
     * @param   status Completion status from IOUSBHostDevice::deviceRequest.
     * @param   bytesTransferred Number of bytes transferred on endpoint 0.
     */
    static void asyncControlComplete(void *owner,
                                     void *parameter,
                                     IOReturn status,
                                     uint32_t bytesTransferred);

    /*!
     * @brief   Allocates and dispatches the background firmware loading thread call.
     * @return  true if scheduled successfully, false otherwise.
     */
    bool scheduleBackgroundFirmwareLoad(void);

    /*!
     * @brief   Cancels any pending background firmware task and waits for completion.
     */
    void cancelBackgroundFirmwareLoad(void);

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

    /*!
     * @brief   Opens the USB device, ensures configuration, and locates HCI interface/pipes.
     * @param   device Matched IOUSBHostDevice provider.
     * @return  true if USB endpoints are ready for HCI command/event transfers.
     */
    bool setupUSBTransport(IOUSBHostDevice *device);

    /*!
     * @brief   Finds the primary Bluetooth HCI interface and interrupt/bulk pipes.
     * @param   device Configured IOUSBHostDevice provider.
     * @return  true if the interface and required pipes were acquired.
     */
    bool findUSBInterfaceAndPipes(IOUSBHostDevice *device);

#if defined(__clang__)
#pragma clang diagnostic pop
#endif

    /*!
     * @brief   Aborts pipe I/O, closes open USB sessions, and releases USB objects.
     */
    void releaseUSBResources(void);

    /*!
     * @brief   Marks the provider as firmware-loaded, releases USB sessions, and terminates
     *          this loader so IOBluetoothHostControllerUSBTransport + BlueToolFixup attach.
     */
    void handoffToBluetoothStack(void);

    /*!
     * @brief   Sends a synchronous HCI command via USB control endpoint 0 and awaits Command Complete.
     * @param   opcode HCI command opcode (host byte order).
     * @param   params Optional command parameter buffer.
     * @param   paramLength Length of command parameter buffer in bytes.
     * @param   responseBuffer Optional output buffer for Command Complete return parameters
     *          (starting at the status byte).
     * @param   responseLength In/out size of responseBuffer and bytes written.
     * @param   timeoutMs Timeout in milliseconds while awaiting the HCI event.
     * @return  IOReturn status code.
     */
    IOReturn sendHCICommand(uint16_t opcode,
                            const void *params,
                            uint8_t paramLength,
                            void *responseBuffer,
                            uint32_t *responseLength,
                            uint32_t timeoutMs = kHCICommandTimeoutMs);

    /*!
     * @brief   Sends an HCI command asynchronously over USB control endpoint 0 without
     *          waiting for an HCI Command Complete event on fInterruptPipe.
     * @param   opcode HCI command opcode (host byte order).
     * @param   params Optional command parameter buffer.
     * @param   paramLength Length of command parameter buffer in bytes.
     * @param   timeoutMs USB control transfer timeout in milliseconds.
     * @return  IOReturn status code.
     */
    IOReturn sendHCICommandAsync(uint16_t opcode,
                                 const void *params,
                                 uint8_t paramLength,
                                 uint32_t timeoutMs = kHCICommandTimeoutMs);

    /*!
     * @brief   Reads and matches the HCI Command Complete event from the interrupt endpoint.
     * @param   expectedOpcode Opcode expected in the Command Complete payload.
     * @param   responseBuffer Optional destination buffer for return parameters (starting at status).
     * @param   responseLength In/out size of responseBuffer and bytes copied.
     * @param   timeoutMs Maximum wait duration in milliseconds.
     * @return  IOReturn status code.
     */
    IOReturn waitForHCICommandComplete(uint16_t expectedOpcode,
                                         void *responseBuffer,
                                         uint32_t *responseLength,
                                         uint32_t timeoutMs);

    /*!
     * @brief   Reads a 16-bit Realtek vendor register via HCI command 0xFC61 (btrtl_vendor_read_reg16).
     *          Used with RTL_CHIP_SUBVER, RTL_CHIP_REV, and RTL_SEC_PROJ.
     * @param   params 5-byte register address payload (e.g., RTL_CHIP_SUBVER).
     * @param   outValue Receives the little-endian 16-bit register value in host byte order.
     * @return  IOReturn status code.
     */
    IOReturn readVendorReg16(const uint8_t params[5], uint16_t *outValue);

    /*!
     * @brief   Queries HCI_Read_Local_Version_Information (0x1001).
     * @param   outVersion Receives the 9-byte LocalVersionResponse payload.
     * @return  IOReturn status code.
     */
    IOReturn readLocalVersion(LocalVersionResponse *outVersion);

    /*!
     * @brief   Drops already-loaded RAM firmware via vendor command 0xFC66.
     *          Sends 0xFC66 asynchronously without waiting for Command Complete, then sleeps 200 ms.
     * @return  IOReturn status code.
     */
    IOReturn dropFirmware(void);

    /*!
     * @brief   Queries the Realtek silicon ROM version via vendor command 0xFC6D.
     * @param   outVersion Receives the 1-byte ROM version (used to match romVersion + 1).
     * @return  IOReturn status code.
     */
    IOReturn readRomVersion(uint8_t *outVersion);

    /*!
     * @brief   Issues HCI_Reset (0x0C03) to activate newly downloaded firmware.
     * @return  IOReturn status code.
     */
    IOReturn resetController(void);

    /*!
     * @brief   Checks whether version fields match RTL8822CU USB (lmp_subver=0x8822,
     *          hci_rev=0x000C, hci_ver=0x0A).
     * @param   lmpSubversion LMP subversion from 0xFC61 / 0x1001.
     * @param   hciRevision HCI revision from 0xFC61 / 0x1001.
     * @param   hciVersion HCI version from 0x1001.
     * @return  true if controller matches RTL8822CU cold-boot ROM state.
     */
    bool matchRTL8822CU(uint16_t lmpSubversion, uint16_t hciRevision, uint8_t hciVersion) const;

    /*!
     * @brief   Executes the full btrtl.c RTL8822CU initialization, firmware parse/download,
     *          post-download version check, and HCI_Reset sequence.
     * @return  IOReturn status code.
     */
    IOReturn initializeRealtekController(void);

    /*!
     * @brief   Parses a v1 ("Realtech") Realtek firmware image into an IOMalloc-allocated buffer.
     *          Matches chip_id == romVersion + 1, copies the patch body with fw_version,
     *          and appends rtl8822cu_config_bin when keyId == 0.
     * @param   fwData Pointer to raw v1 firmware binary bytes.
     * @param   fwSize Length of fwData in bytes.
     * @param   romVersion Silicon ROM version from 0xFC6D.
     * @param   keyId Security key ID from 0xFC61 RTL_SEC_PROJ (appends config when keyId == 0).
     * @param   cfgData Optional pointer to rtl8822cu_config_bin bytes.
     * @param   cfgSize Length of cfgData in bytes.
     * @param   outLength Receives allocated output buffer length in bytes.
     * @return  Heap-allocated buffer via IOMalloc(*outLength) (caller frees via IOFree), or NULL.
     */
    uint8_t *parseFirmwareV1(const uint8_t *fwData,
                             uint32_t fwSize,
                             uint8_t romVersion,
                             uint8_t keyId,
                             const uint8_t *cfgData,
                             uint32_t cfgSize,
                             uint32_t *outLength);

    /*!
     * @brief   Parses a v2 ("RTBTCore") Realtek firmware image into an IOMalloc-allocated buffer.
     *          Collects RTL_PATCH_SNIPPETS (0x01), RTL_PATCH_DUMMY_HEADER (0x02), and (when
     *          keyId != 0) RTL_PATCH_SECURITY_HEADER (0x03) subsections matching
     *          eco == romVersion + 1, sorted ascending by prio, and appends rtl8822cu_config_bin
     *          when keyId == 0.
     * @param   fwData Pointer to raw v2 firmware binary bytes.
     * @param   fwSize Length of fwData in bytes.
     * @param   romVersion Silicon ROM version from 0xFC6D.
     * @param   keyId Security key ID from 0xFC61 RTL_SEC_PROJ.
     * @param   cfgData Optional pointer to rtl8822cu_config_bin bytes.
     * @param   cfgSize Length of cfgData in bytes.
     * @param   outLength Receives allocated output buffer length in bytes.
     * @return  Heap-allocated buffer via IOMalloc(*outLength) (caller frees via IOFree), or NULL.
     */
    uint8_t *parseFirmwareV2(const uint8_t *fwData,
                             uint32_t fwSize,
                             uint8_t romVersion,
                             uint8_t keyId,
                             const uint8_t *cfgData,
                             uint32_t cfgSize,
                             uint32_t *outLength);

    /*!
     * @brief   Selects and parses the firmware (+ optional config) image for the detected chip.
     * @param   outLength Receives the byte length of the IOMalloc-allocated buffer.
     * @return  Heap-allocated firmware + config buffer (caller frees via IOFree), or NULL.
     */
    uint8_t *resolveFirmwareForHardware(uint32_t *outLength);

    /*!
     * @brief   Fragments and uploads the firmware + config payload using vendor command 0xFC20.
     *          Uses 252-byte chunks with sequence index 0x00..0x7F wrapping to 0x01 (not 0x00),
     *          sets index |= 0x80 on the final chunk, and waits synchronously for Command Complete
     *          on fInterruptPipe after each chunk.
     * @param   buf Pointer to combined firmware and config image.
     * @param   len Total size of buf in bytes.
     * @return  IOReturn status code.
     */
    IOReturn downloadFirmwareImage(const uint8_t *buf, uint32_t len);

    /*!
     * @brief   Thread-safe state setter for fFirmwareState.
     */
    void setFirmwareState(FirmwareState state);

    /*!
     * @brief   Thread-safe state getter for fFirmwareState.
     */
    FirmwareState getFirmwareState(void) const;

    /*!
     * @brief   Thread-safe atomic check for abort status.
     */
    bool isAbortRequested(void) const;

protected:
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    IOUSBHostDevice          *fUsbDevice;
    IOUSBHostInterface       *fUsbInterface;
    IOUSBHostPipe            *fInterruptPipe;
    IOUSBHostPipe            *fBulkInPipe;
    IOUSBHostPipe            *fBulkOutPipe;
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

    IOBufferMemoryDescriptor *fInterruptBuffer;
    IOUSBHostCompletion       fInterruptCompletion;

    thread_call_t             fFirmwareThreadCall;
    thread_t                  fWorkerThread;
    IOLock                   *fStateLock;
    IOLock                   *fEventLock;

    FirmwareState             fFirmwareState;
    bool                      fWorkerRunning;
    bool                      fAbortRequested;
    bool                      fDeviceOpened;
    bool                      fInterfaceOpened;
    bool                      fEventPending;
    bool                      fEventReady;
    bool                      fFirmwareDropped;

    IOReturn                  fLastEventStatus;
    uint32_t                  fLastEventBytes;
    uint8_t                   fLastEventData[kBluetoothHCIMaxEventPacketSize];

    uint16_t                  fLmpSubversion;
    uint16_t                  fHciRevision;
    uint8_t                   fRomVersion;
    uint8_t                   fKeyId;
    uint16_t                  fMsftOpcode;
    uint8_t                   fChipType;
    LocalVersionResponse      fLocalVersion;
};

#endif /* RealtekBluetoothFirmware_hpp */
