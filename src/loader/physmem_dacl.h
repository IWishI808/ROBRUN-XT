#ifndef ROBRUN_PHYSMEM_DACl_H
#define ROBRUN_PHYSMEM_DACl_H

/* Ensure \Device\PhysicalMemory is openable with SECTION_ALL_ACCESS.
   Recent Windows builds ship a deny-all DACL on the section object, which
   breaks AsIO2's map path (ZwOpenSection 0xF001F -> ACCESS_DENIED).
   The loader takes ownership (SeTakeOwnershipPrivilege) and installs a DACL
   granting SYSTEM/Administrators full and Everyone map access.
   Returns 0 when the section is openable afterwards. */
int robrun_ensure_physmem_dacl(void);

#endif
