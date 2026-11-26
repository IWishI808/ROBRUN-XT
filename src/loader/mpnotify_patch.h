#ifndef ROBRUN_MPNOTIFY_PATCH_H
#define ROBRUN_MPNOTIFY_PATCH_H

/* Make the host image pass AsIO2's IRP_MJ_CREATE caller check:
   add an "ASUSCERT" RCDATA resource (AES-128-ECB of the PE TimeDateStamp)
   to C:\Windows\System32\mpnotify.exe when it is missing. The original
   file is backed up once as mpnotify.exe.orig.
   Returns 0 on success (resource present and consistent). */
int robrun_ensure_mpnotify_asuscert(void);

#endif
