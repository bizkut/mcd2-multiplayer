#pragma once
#include <stddef.h>

/* Fill the entire buffer from the operating-system cryptographic RNG.
 * Zero size succeeds without touching out. Failure returns -1/errno and clears
 * the entire output; no userspace generator or fallback is ever used. */
int mcd_os_random(void *out, size_t size);
