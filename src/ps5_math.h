#pragma once

/* Force-included only for the PS5 cJSON object. Keep SDK declarations intact,
 * but avoid its qualifier-sensitive _Generic classification macros. */
#include <math.h>

#undef isnan
#undef isinf
#define isnan(value) __builtin_isnan((value))
#define isinf(value) __builtin_isinf((value))
