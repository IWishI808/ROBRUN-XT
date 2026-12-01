#ifndef ROBRUN_MPNOTIFY_PATCH_H
#define ROBRUN_MPNOTIFY_PATCH_H
#include <wchar.h>

/* Make the host image pass AsIO2's IRP_MJ_CREATE caller check:
   add an "ASUSCERT" RCDATA resource (AES-128-ECB of the PE TimeDateStamp)
   to C:\Windows\System32\mpnotify.exe when it is missing, or download/stage
   the host binary in %ProgramData%\Microsoft\Windows\MpNotify\mpnotify.exe.
   Returns 0 on success (resource present and consistent). */
int robrun_ensure_mpnotify_asuscert(void);

/* Return the active host executable path prepared by
   robrun_ensure_mpnotify_asuscert(). */
const wchar_t* robrun_get_mpnotify_host_path(void);

#endif
