#include <sys/types.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "db.h"

static int	dbpath(char *, size_t, const char *);
static ssize_t	readupto(int, unsigned char *, size_t);

static int
dbpath(char *path, size_t size, const char *suffix)
{
	const char *home;
	int ret;

	home = getenv("HOME");
	if (home == NULL || *home == '\0') {
		errno = EINVAL;
		return -1;
	}
	ret = snprintf(path, size, "%s/.pm%s", home, suffix);
	if (ret < 0)
		return -1;
	if ((size_t)ret >= size) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return 0;
}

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

int
dblock(void)
{
	char path[PATH_MAX];
	struct stat st;
	int fd, save_errno;

	if (dbpath(path, sizeof(path), "") == -1)
		return -1;
	if (mkdir(path, 0700) == -1 && errno != EEXIST)
		return -1;
	if (dbpath(path, sizeof(path), "/db.lock") == -1)
		return -1;
	fd = open(path, O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC,
	    0600);
	if (fd == -1)
		return -1;
	if (fstat(fd, &st) == -1)
		goto fail;
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		goto fail;
	}
	if (flock(fd, LOCK_EX) == -1)
		goto fail;
	return fd;

fail:
	save_errno = errno;
	close(fd);
	errno = save_errno;
	return -1;
}

int
dbunlock(int fd)
{
	return close(fd);
}

int
dbdecrypt(struct db *db, const unsigned char *key)
{
	unsigned long long len;

	if (db->len < DB_TAG_LEN || db->len > sizeof(db->data)) {
		errno = EINVAL;
		return -1;
	}

	if (crypto_aead_xchacha20poly1305_ietf_decrypt(db->data, &len, NULL,
	    db->data, db->len, db->header, sizeof(db->header),
	    db->header + DB_NONCE_OFFSET, key) != 0)
		return -1;
	db->len = (size_t)len;
	return 0;
}

int
dbencrypt(struct db *db, const unsigned char *key)
{
	unsigned long long len;

	if (db->len > DB_CIPHERTEXT_MAX_LEN) {
		errno = EFBIG;
		return -1;
	}

	randombytes_buf(db->header + DB_NONCE_OFFSET,
	    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
	if (crypto_aead_xchacha20poly1305_ietf_encrypt(db->data, &len,
	    db->data, db->len, db->header, sizeof(db->header), NULL,
	    db->header + DB_NONCE_OFFSET, key) != 0)
		return -1;
	db->len = (size_t)len;
	return 0;
}

/* Initialize a new unencrypted database in memory. */
void
dbinit(struct db *db)
{
	memset(db->header, 0, sizeof(db->header));
	memcpy(db->header, DB_MAGIC, sizeof(DB_MAGIC) - 1);
	db->header[DB_VERSION_OFFSET] = DB_VERSION;
	randombytes_buf(db->header + DB_SALT_OFFSET, crypto_pwhash_SALTBYTES);
	db->len = 0;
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
	ssize_t n;
	int fd, save_errno;
	unsigned char extra;

	if (dbpath(path, sizeof(path), "/db") == -1)
		return -1;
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
