#ifndef OPENBSD_COMPAT_H
#define OPENBSD_COMPAT_H

#include <stddef.h>

#if defined(__APPLE__)
void	explicit_bzero(void *, size_t);
#endif

#endif
