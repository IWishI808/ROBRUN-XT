#ifndef ROBRUN_SERVICE_UTIL_H
#define ROBRUN_SERVICE_UTIL_H
#include <stdint.h>

/* Ensure AsIO2.sys is on disk at C:\Windows\System32\drivers\AsIO2.sys with
   the exact analyzed bytes (embedded blob, SHA-256 verified) and that the
   manual-start kernel service "Asusgio2" is created and running — exactly
   how the ARTIC host obtained \Driver\Asusgio2.
   Returns 0 on success, nonzero with log output on failure. */
int robrun_ensure_asio2(void);

#endif
