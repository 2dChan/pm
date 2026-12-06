#if defined(__APPLE__)
#define __STDC_WANT_LIB_EXT1__ 1

#include <string.h>

#include "openbsd-compat/openbsd-compat.h"

void
explicit_bzero(void *p, size_t n)
{
	if (n == 0)
		return;
	(void)memset_s(p, n, 0, n);
}
#endif
