using System;
using System.IO;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Builds the standalone UEFI Secure Boot SetupMode key-enrollment EFI helper (SECENROL.EFI) used by QEMU OVMF SMM tests.</summary>
    internal static class SecBootEnrollerBuilder
    {
        /// <summary>Freestanding C UEFI application source that enrolls DB.AUTH, KEK.AUTH, and PK.AUTH via RuntimeServices SetVariable.</summary>
        private const string EnrollerSourceC = """
#include <stdint.h>

typedef uint64_t EFI_STATUS;
typedef uint64_t UINTN;
typedef uint16_t CHAR16;

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} EFI_GUID;

typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

struct EFI_FILE_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (__attribute__((ms_abi)) *Open)(EFI_FILE_PROTOCOL*, EFI_FILE_PROTOCOL**, CHAR16*, uint64_t, uint64_t);
    EFI_STATUS (__attribute__((ms_abi)) *Close)(EFI_FILE_PROTOCOL*);
    EFI_STATUS (__attribute__((ms_abi)) *Delete)(EFI_FILE_PROTOCOL*);
    EFI_STATUS (__attribute__((ms_abi)) *Read)(EFI_FILE_PROTOCOL*, UINTN*, void*);
    EFI_STATUS (__attribute__((ms_abi)) *Write)(EFI_FILE_PROTOCOL*, UINTN*, void*);
};

typedef struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (__attribute__((ms_abi)) *OpenVolume)(struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL*, EFI_FILE_PROTOCOL**);
} EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

typedef struct {
    uint32_t Revision;
    void* ParentHandle;
    void* SystemTable;
    void* DeviceHandle;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void* Pad0[6];
    EFI_STATUS (__attribute__((ms_abi)) *GetVariable)(CHAR16*, EFI_GUID*, uint32_t*, UINTN*, void*);
    void* GetNextVariableName;
    EFI_STATUS (__attribute__((ms_abi)) *SetVariable)(CHAR16*, EFI_GUID*, uint32_t, UINTN, void*);
} EFI_RUNTIME_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void* Pad0[16];
    EFI_STATUS (__attribute__((ms_abi)) *HandleProtocol)(void*, EFI_GUID*, void**);
} EFI_BOOT_SERVICES;

typedef struct {
    EFI_TABLE_HEADER Hdr;
    void* FirmwareVendor;
    uint32_t FirmwareRevision;
    uint32_t Pad1;
    void* ConsoleInHandle;
    void* ConIn;
    void* ConsoleOutHandle;
    void* ConOut;
    void* StandardErrorHandle;
    void* StdErr;
    EFI_RUNTIME_SERVICES* RuntimeServices;
    EFI_BOOT_SERVICES* BootServices;
} EFI_SYSTEM_TABLE;

static inline void OutB(uint16_t port, uint8_t val) {
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t InB(uint16_t port) {
    uint8_t v;
    __asm__ __volatile__("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static void SerialWriteChar(char c) {
    for (int i = 0; i < 100000; i++) {
        if ((InB(0x3F8 + 5) & 0x20) != 0) break;
    }
    OutB(0x3F8, (uint8_t)c);
}

static void SerialWrite(const char* s) {
    while (*s) {
        if (*s == '\n') SerialWriteChar('\r');
        SerialWriteChar(*s++);
    }
}

static void SerialWriteHex(uint64_t v) {
    const char* hex = "0123456789ABCDEF";
    SerialWrite("0x");
    for (int i = 60; i >= 0; i -= 4) {
        SerialWriteChar(hex[(v >> i) & 0xF]);
    }
}

static uint8_t g_buf[32768];

static int EnrollFromFile(
    EFI_FILE_PROTOCOL* root,
    EFI_RUNTIME_SERVICES* rt,
    CHAR16* filePath,
    CHAR16* varName,
    EFI_GUID* vendorGuid)
{
    EFI_FILE_PROTOCOL* f = 0;
    EFI_STATUS st = root->Open(root, &f, filePath, 1ULL, 0ULL);
    if (st != 0 || f == 0) {
        SerialWrite("[SECENROL] FAIL open st=");
        SerialWriteHex(st);
        SerialWrite("\n");
        return 0;
    }
    UINTN sz = sizeof(g_buf);
    st = f->Read(f, &sz, g_buf);
    f->Close(f);
    if (st != 0 || sz < 64 || sz >= sizeof(g_buf)) {
        SerialWrite("[SECENROL] FAIL read st=");
        SerialWriteHex(st);
        SerialWrite(" sz=");
        SerialWriteHex(sz);
        SerialWrite("\n");
        return 0;
    }
    st = rt->SetVariable(varName, vendorGuid, 0x00000027u, sz, g_buf);
    if (st != 0) {
        SerialWrite("[SECENROL] FAIL SetVariable st=");
        SerialWriteHex(st);
        SerialWrite("\n");
        return 0;
    }
    return 1;
}

EFI_STATUS __attribute__((ms_abi)) EfiMain(void* imageHandle, EFI_SYSTEM_TABLE* st) {
    EFI_GUID loadedGuid = { 0x5B1B31A1u, 0x9562u, 0x11D2u, { 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B } };
    EFI_GUID sfsGuid = { 0x964E5B22u, 0x6459u, 0x11D2u, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B } };
    EFI_GUID globalGuid = { 0x8BE4DF61u, 0x93CAu, 0x11D2u, { 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C } };
    EFI_GUID imgDbGuid = { 0xD719B2CBu, 0x3D3Au, 0x4596u, { 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F } };

    SerialWrite("[SECENROL] Start\n");
    void* loadedPtr = 0;
    if (st->BootServices->HandleProtocol(imageHandle, &loadedGuid, &loadedPtr) != 0 || loadedPtr == 0) {
        SerialWrite("[SECENROL] FAIL LoadedImage\n");
        OutB(0xF4, 0x21);
        for (;;) __asm__ __volatile__("hlt");
    }
    EFI_LOADED_IMAGE_PROTOCOL* li = (EFI_LOADED_IMAGE_PROTOCOL*)loadedPtr;
    void* sfsPtr = 0;
    if (st->BootServices->HandleProtocol(li->DeviceHandle, &sfsGuid, &sfsPtr) != 0 || sfsPtr == 0) {
        SerialWrite("[SECENROL] FAIL SFS\n");
        OutB(0xF4, 0x21);
        for (;;) __asm__ __volatile__("hlt");
    }
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* sfs = (EFI_SIMPLE_FILE_SYSTEM_PROTOCOL*)sfsPtr;
    EFI_FILE_PROTOCOL* root = 0;
    if (sfs->OpenVolume(sfs, &root) != 0 || root == 0) {
        SerialWrite("[SECENROL] FAIL OpenVolume\n");
        OutB(0xF4, 0x21);
        for (;;) __asm__ __volatile__("hlt");
    }

    CHAR16 pathDb[] = { '\\','E','F','I','\\','B','A','S','A','L','T','\\','D','B','.','A','U','T','H', 0 };
    CHAR16 pathKek[] = { '\\','E','F','I','\\','B','A','S','A','L','T','\\','K','E','K','.','A','U','T','H', 0 };
    CHAR16 pathPk[] = { '\\','E','F','I','\\','B','A','S','A','L','T','\\','P','K','.','A','U','T','H', 0 };
    CHAR16 varDb[] = { 'd','b', 0 };
    CHAR16 varKek[] = { 'K','E','K', 0 };
    CHAR16 varPk[] = { 'P','K', 0 };
    CHAR16 varSb[] = { 'S','e','c','u','r','e','B','o','o','t', 0 };
    CHAR16 varSm[] = { 'S','e','t','u','p','M','o','d','e', 0 };

    int ok = EnrollFromFile(root, st->RuntimeServices, pathDb, varDb, &imgDbGuid) &&
             EnrollFromFile(root, st->RuntimeServices, pathKek, varKek, &globalGuid) &&
             EnrollFromFile(root, st->RuntimeServices, pathPk, varPk, &globalGuid);
    root->Close(root);

    uint8_t sb = 0, sm = 1;
    UINTN s1 = 1, s2 = 1;
    uint32_t a1 = 0, a2 = 0;
    st->RuntimeServices->GetVariable(varSb, &globalGuid, &a1, &s1, &sb);
    st->RuntimeServices->GetVariable(varSm, &globalGuid, &a2, &s2, &sm);
    SerialWrite("[SECENROL] ok=");
    SerialWriteHex((uint64_t)ok);
    SerialWrite(" sb=");
    SerialWriteHex((uint64_t)sb);
    SerialWrite(" sm=");
    SerialWriteHex((uint64_t)sm);
    SerialWrite("\n");
    if (ok && sb == 1 && sm == 0) {
        SerialWrite("[SECENROL] PASS\n");
        OutB(0xF4, 0x10);
    } else {
        SerialWrite("[SECENROL] FAIL state\n");
        OutB(0xF4, 0x21);
    }
    for (;;) __asm__ __volatile__("hlt");
    return 0;
}
""";

        /// <summary>Compiles and links artifacts/obj/SECENROL.EFI deterministically using clang -Werror and lld-link /Brepro /WX.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate native object directory.</param>
        /// <param name="runProcess">Process runner callback.</param>
        internal static void Build(string repoRoot, string objDir, Action<string, string[], string> runProcess)
        {
            Directory.CreateDirectory(objDir);
            string srcPath = Path.Combine(objDir, "secenrol.c");
            string objPath = Path.Combine(objDir, "secenrol.obj");
            string efiPath = Path.Combine(objDir, "SECENROL.EFI");
            File.WriteAllText(srcPath, EnrollerSourceC, Encoding.ASCII);

            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-mno-red-zone",
                "-c", srcPath,
                "-o", objPath
            ], repoRoot);

            runProcess("lld-link", [
                objPath,
                $"/out:{efiPath}",
                "/subsystem:efi_application",
                "/entry:EfiMain",
                "/nodefaultlib",
                "/base:0x100000",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }
    }
}
