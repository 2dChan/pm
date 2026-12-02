#include <sys/types.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "db.h"

static ssize_t	readupto(int, unsigned char *, size_t);

static ssize_t
readupto(int fd, unsigned char *buf, size_t size)
{
	size_t len;
	ssize_t n;

	if (size > SSIZE_MAX) {
		errno = EINVAL;
		return -1;
	}

	len = 0;
	while (len < size) {
		n = read(fd, buf + len, size - len);
		if (n == -1) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			break;
		len += n;
	}
	return (ssize_t)len;
}

/*
 * Read the database file without decrypting it.
 * Return 1 if it is absent, -1 on error, or 0 on success.
 */
int
dbread(struct db *db)
{
	char path[PATH_MAX];
	struct stat st;
	const char *home;
	ssize_t n;
	int fd, ret, save_errno;
	unsigned char extra;

	home = getenv("HOME");
	if (home == NULL || *home == '\0') {
		errno = EINVAL;
		return -1;
	}
	ret = snprintf(path, sizeof(path), "%s/.pm/db", home);
	if (ret < 0)
		return -1;
	if ((size_t)ret >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	if (fd == -1) {
		if (errno == ENOENT)
			return 1;
		return -1;
	}
	if (fstat(fd, &st) == -1)
		goto fail;
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		goto fail;
	}

	if ((n = readupto(fd, db->header, sizeof(db->header))) == -1)
		goto fail;
	if ((size_t)n != sizeof(db->header)) {
		errno = EINVAL;
		goto fail;
	}
	if (memcmp(db->header, DB_MAGIC, sizeof(DB_MAGIC) - 1) != 0 ||
	    db->header[DB_VERSION_OFFSET] != DB_VERSION) {
		errno = EINVAL;
		goto fail;
	}

	if ((n = readupto(fd, db->data, sizeof(db->data))) == -1)
		goto fail;
	db->len = (size_t)n;
	if (db->len == sizeof(db->data)) {
		if ((n = readupto(fd, &extra, sizeof(extra))) == -1)
			goto fail;
		if (n != 0) {
			errno = EFBIG;
			goto fail;
		}
	}
	if (db->len < DB_TAG_LEN) {
		errno = EINVAL;
		goto fail;
	}

	if (close(fd) == -1)
		return -1;

	return 0;

fail:
	save_errno = errno;
	close(fd);
	errno = save_errno;
	return -1;
}
