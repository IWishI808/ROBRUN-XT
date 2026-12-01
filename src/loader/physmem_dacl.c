/*
 * physmem_dacl.c — repair the \Device\PhysicalMemory security descriptor.
 *
 * AsIO2's map handler opens \Device\PhysicalMemory with SECTION_ALL_ACCESS
 * in the caller's security context. On current builds the section object
 * ships a DACL that denies even SYSTEM, so every map IOCTL fails with
 * STATUS_ACCESS_DENIED. We fix the object once per run:
 *   1. enable SeTakeOwnershipPrivilege,
 *   2. take ownership (WRITE_OWNER) for BUILTIN\Administrators,
 *   3. as owner, write a DACL: SYSTEM + Administrators full, Everyone
 *      SECTION_MAP_READ|WRITE.
 */
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdint.h>
#include "physmem_dacl.h"

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *fn_NtOpenSection)(PHANDLE, ACCESS_MASK, void*);
typedef NTSTATUS_ (NTAPI *fn_NtSetSecurityObject)(HANDLE, SECURITY_INFORMATION, void*);
typedef NTSTATUS_ (NTAPI *fn_NtQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, void*, ULONG, PULONG);

static int enable_privilege(const char* name) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return -1;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid)) {
        CloseHandle(tok);
        return -1;
    }
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(tok);
    return (ok && err == ERROR_SUCCESS) ? 0 : (int)err;
}

static HANDLE nt_open(uint32_t access_mask, LONG* status_out) {
    static fn_NtOpenSection p_open;
    if (!p_open)
        p_open = (fn_NtOpenSection)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                  "NtOpenSection");
    WCHAR path[] = L"\\Device\\PhysicalMemory";
    struct { USHORT len, max; ULONG pad; WCHAR* buf; } us;
    us.len = (USHORT)(lstrlenW(path) * 2);
    us.max = us.len + 2;
    us.pad = 0;
    us.buf = path;
    struct { ULONG len; void* root; void* name; ULONG attr; ULONG pad; void* sd; void* sqos; } oa;
    oa.len = sizeof(oa); oa.root = NULL; oa.name = &us;
    oa.attr = 0x40 /* OBJ_CASE_INSENSITIVE */; oa.pad = 0; oa.sd = NULL; oa.sqos = NULL;
    HANDLE h = NULL;
    LONG st = p_open(&h, access_mask, &oa);
    if (status_out) *status_out = st;
    return h;
}

static int nt_set_sec(HANDLE h, SECURITY_INFORMATION si, PSECURITY_DESCRIPTOR sd) {
    static fn_NtSetSecurityObject p_set;
    if (!p_set)
        p_set = (fn_NtSetSecurityObject)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                       "NtSetSecurityObject");
    return p_set(h, si, sd) >= 0 ? 0 : -1;
}

int robrun_ensure_physmem_dacl(void) {
    /* fast path: does a full-access open already work? */
    LONG st = 0;
    HANDLE h = nt_open(0xF001F, &st);
    if (h) {
        CloseHandle(h);
        printf("[physmem] section already openable\n");
        return 0;
    }
    printf("[physmem] full open denied (0x%lX), repairing\n", (unsigned long)st);

    if (enable_privilege("SeTakeOwnershipPrivilege") != 0 ||
        enable_privilege("SeRestorePrivilege") != 0 ||
        enable_privilege("SeSecurityPrivilege") != 0) {
        printf("[physmem] privilege enable failed\n");
        return 1;
    }

    /* 1. take ownership */
    h = nt_open(WRITE_OWNER, &st);
    if (!h) {
        printf("[physmem] WRITE_OWNER open failed (0x%lX)\n", (unsigned long)st);
        return 1;
    }
    PSID admins = NULL;
    if (!ConvertStringSidToSidA("S-1-5-32-544", &admins)) {
        CloseHandle(h);
        return 1;
    }
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sd, admins, FALSE);
    if (nt_set_sec(h, OWNER_SECURITY_INFORMATION, &sd) != 0) {
        printf("[physmem] take ownership failed\n");
        CloseHandle(h);
        LocalFree(admins);
        return 1;
    }
    CloseHandle(h);

    /* 2. write the DACL as the new owner */
    h = nt_open(WRITE_DAC | READ_CONTROL, &st);
    if (!h) {
        printf("[physmem] WRITE_DAC open failed\n");
        LocalFree(admins);
        return 1;
    }
    PSID system = NULL, everyone = NULL;
    ConvertStringSidToSidA("S-1-5-18", &system);
    ConvertStringSidToSidA("S-1-1-0", &everyone);
    DWORD acl_len = sizeof(ACL) + 3 * (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + 68;
    PACL acl = (PACL)LocalAlloc(LMEM_ZEROINIT, acl_len);
    if (!InitializeAcl(acl, acl_len, ACL_REVISION)) {
        printf("[physmem] InitializeAcl failed\n");
        goto fail;
    }
    if (!AddAccessAllowedAce(acl, ACL_REVISION, 0xF001F, system) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, 0xF001F, admins) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, 0x6 /* MAP_READ|MAP_WRITE */, everyone)) {
        printf("[physmem] AddAce failed\n");
        goto fail;
    }
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    if (nt_set_sec(h, DACL_SECURITY_INFORMATION, &sd) != 0) {
        printf("[physmem] DACL write failed\n");
        goto fail;
    }
    CloseHandle(h);
    LocalFree(acl);
    LocalFree(system);
    LocalFree(everyone);
    LocalFree(admins);

    /* 3. verify */
    h = nt_open(0xF001F, &st);
    if (!h) {
        printf("[physmem] still not openable after DACL fix\n");
        return 1;
    }
    CloseHandle(h);
    printf("[physmem] DACL repaired, section openable\n");
    return 0;

fail:
    CloseHandle(h);
    if (acl) LocalFree(acl);
    if (system) LocalFree(system);
    if (everyone) LocalFree(everyone);
    LocalFree(admins);
    return 1;
}
