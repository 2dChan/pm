#include <sys/types.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "db.h"
#include "openbsd-compat/openbsd-compat.h"

#define FIELD_LEN_SIZE		2
#define ENTRY_PACKED_MAX_LEN	(FIELD_LEN_SIZE + ENTRY_NAME_MAX_LEN + \
				 FIELD_LEN_SIZE + ENTRY_USR_MAX_LEN + \
				 FIELD_LEN_SIZE + ENTRY_PASS_MAX_LEN + \
				 FIELD_LEN_SIZE + ENTRY_TOTP_MAX_LEN + \
				 FIELD_LEN_SIZE + ENTRY_NOTES_MAX_LEN)

enum {
	FIELD_NAME,
	FIELD_USR,
	FIELD_PASS,
	FIELD_TOTP,
	FIELD_NOTES,
	FIELD_COUNT
};

static struct {
	unsigned char ent[ENTRY_PACKED_MAX_LEN];
} sec;

static const size_t field_limits[FIELD_COUNT] = {
	[FIELD_NAME] = ENTRY_NAME_MAX_LEN,
	[FIELD_USR] = ENTRY_USR_MAX_LEN,
	[FIELD_PASS] = ENTRY_PASS_MAX_LEN,
	[FIELD_TOTP] = ENTRY_TOTP_MAX_LEN,
	[FIELD_NOTES] = ENTRY_NOTES_MAX_LEN
};

static ssize_t	readupto(int, unsigned char *, size_t);
static int	writeall(int, const unsigned char *, size_t);
static int	namecmp(struct field, struct field);
static int	validname(struct field);
static int	validutf8(struct field);
static int	readfield(const struct db *, size_t *, struct field *);
static ssize_t	packentry(unsigned char *, size_t, struct entry);
static int	dbcheck(const struct db *);
static int	dbscan(const struct db *, struct field, size_t *);
static int	opendbdir(void);
static int	checkdbfileat(int, const char *);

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

static int
writeall(int fd, const unsigned char *buf, size_t size)
{
	ssize_t n;

	while (size > 0) {
		n = write(fd, buf, size);
		if (n == -1) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		buf += n;
		size -= (size_t)n;
	}
	return 0;
}

/* Compare names in bytewise order. */
static int
namecmp(struct field a, struct field b)
{
	size_t len;
	int res;

	len = a.len < b.len ? a.len : b.len;
	res = memcmp(a.data, b.data, len);
	if (res != 0)
		return res;
	return (a.len > b.len) - (a.len < b.len);
}

static int
validname(struct field f)
{
	size_t i;
	unsigned char c;

	if (f.data == NULL || f.len == 0 || f.len > ENTRY_NAME_MAX_LEN ||
	    f.data[0] == '-')
		return 0;
	for (i = 0; i < f.len; i++) {
		c = f.data[i];
		if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		    c == '.' || c == '-' || c == '_' || c == '/' || c == '#')
			continue;
		return 0;
	}
	return 1;
}

/* Accept valid UTF-8 without control characters or line separators. */
static int
validutf8(struct field f)
{
	size_t i, n;
	unsigned int ch, min;

	for (i = 0; i < f.len;) {
		ch = f.data[i++];
		if (ch < 0x80)
			goto checkctrl;
		if (ch >= 0xc2 && ch <= 0xdf) {
			ch &= 0x1f;
			n = 1;
			min = 0x80;
		} else if (ch >= 0xe0 && ch <= 0xef) {
			ch &= 0x0f;
			n = 2;
			min = 0x800;
		} else if (ch >= 0xf0 && ch <= 0xf4) {
			ch &= 0x07;
			n = 3;
			min = 0x10000;
		} else
			return 0;
		if (n > f.len - i)
			return 0;
		/* Check continuation bytes and assemble the code point. */
		while (n-- > 0) {
			if ((f.data[i] & 0xc0) != 0x80)
				return 0;
			ch = (ch << 6) | (f.data[i++] & 0x3f);
		}
		/* Reject overlong sequences, surrogates, and invalid code points. */
		if (ch < min || ch > 0x10ffff || (ch >= 0xd800 && ch <= 0xdfff))
			return 0;
checkctrl:
		if (ch < 0x20 || (ch >= 0x7f && ch <= 0x9f) ||
		    ch == 0x2028 || ch == 0x2029)
			return 0;
	}
	return 1;
}

static int
readfield(const struct db *db, size_t *off, struct field *f)
{
	size_t pos, size;

	pos = *off;
	if (pos > db->len || db->len - pos < FIELD_LEN_SIZE)
		goto invalid;
	size = ((size_t)db->data[pos] << 8) | db->data[pos + 1];
	pos += FIELD_LEN_SIZE;
	if (size > db->len - pos)
		goto invalid;
	f->data = db->data + pos;
	f->len = size;
	*off = pos + size;
	return 0;

invalid:
	errno = EINVAL;
	return -1;
}

static ssize_t
packentry(unsigned char *data, size_t size, struct entry e)
{
	struct field f[FIELD_COUNT] = {
		[FIELD_NAME] = e.name,
		[FIELD_USR] = e.usr,
		[FIELD_PASS] = e.pass,
		[FIELD_TOTP] = e.totp,
		[FIELD_NOTES] = e.notes
	};
	size_t i, pos, total;

	for (i = 0; i < FIELD_COUNT; i++) {
		if (f[i].len > field_limits[i] ||
		    (f[i].len != 0 && f[i].data == NULL))
			goto invalid;
	}
	if (!validname(e.name))
		goto invalid;
	if (!validutf8(e.usr) || !validutf8(e.pass) || !validutf8(e.notes)) {
		errno = EILSEQ;
		return -1;
	}

	total = 0;
	for (i = 0; i < FIELD_COUNT; i++)
		total += FIELD_LEN_SIZE + f[i].len;
	if (total > size || total > SSIZE_MAX) {
		errno = EFBIG;
		return -1;
	}
	pos = 0;
	for (i = 0; i < FIELD_COUNT; i++) {
		data[pos++] = (unsigned char)(f[i].len >> 8);
		data[pos++] = (unsigned char)f[i].len;
		if (f[i].len != 0) {
			memcpy(data + pos, f[i].data, f[i].len);
			pos += f[i].len;
		}
	}
	return (ssize_t)total;

invalid:
	errno = EINVAL;
	return -1;
}

/* Validate the format of decrypted database entries. */
static int
dbcheck(const struct db *db)
{
	struct field curr, prev = { NULL, 0 };
	size_t i, off;

	if (db->len > DB_CIPHERTEXT_MAX_LEN) {
		errno = EFBIG;
		return -1;
	}

	for (off = 0; off < db->len;) {
		if (readfield(db, &off, &curr) == -1)
			return -1;
		if (!validname(curr) ||
		    (prev.data != NULL && namecmp(prev, curr) >= 0))
			goto invalid;
		prev = curr;

		for (i = 1; i < FIELD_COUNT; i++) {
			if (readfield(db, &off, &curr) == -1)
				return -1;
			if (curr.len > field_limits[i])
				goto invalid;
			if (i != FIELD_TOTP && !validutf8(curr))
				goto invalid;
		}
	}
	return 0;

invalid:
	errno = EINVAL;
	return -1;
}

/*
 * Find a name in a decrypted database and return its offset.
 * If absent, return the insertion offset.
 */
static int
dbscan(const struct db *db, struct field target, size_t *offset)
{
	struct field f;
	size_t i, off, pos;
	int cmp;

	if (db->len > DB_CIPHERTEXT_MAX_LEN || !validname(target))
		goto invalid;

	pos = db->len;
	for (off = 0; off < db->len;) {
		if (readfield(db, &off, &f) == -1)
			return -1;
		cmp = namecmp(f, target);
		if (cmp == 0) {
			*offset = (size_t)(f.data - db->data) - FIELD_LEN_SIZE;
			return 1;
		}
		if (cmp > 0) {
			pos = (size_t)(f.data - db->data) - FIELD_LEN_SIZE;
			break;
		}

		for (i = 1; i < FIELD_COUNT; i++) {
			if (readfield(db, &off, &f) == -1)
				return -1;
		}
	}
	*offset = pos;
	return 0;

invalid:
	errno = EINVAL;
	return -1;
}

static int
opendbdir(void)
{
	struct stat st;
	char path[PATH_MAX];
	int fd, save_errno;

	if (dbpath(path, sizeof(path)) == -1)
		return -1;
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd == -1)
		return -1;
	if (fstat(fd, &st) == -1)
		goto fail;
	if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
		errno = EACCES;
		goto fail;
	}
	return fd;

fail:
	save_errno = errno;
	close(fd);
	errno = save_errno;
	return -1;
}

static int
checkdbfileat(int dirfd, const char *name)
{
	struct stat st;

	if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
		if (errno == ENOENT)
			return 0;
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		return -1;
	}
	if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
		errno = EACCES;
		return -1;
	}
	return 0;
}

int
dbsecprotect(void)
{
	long page;
	uintptr_t addr;
	size_t off;

	page = sysconf(_SC_PAGESIZE);
	if (page <= 0)
		return -1;
	addr = (uintptr_t)&sec;
	off = addr % (size_t)page;
	return mlock((void *)(addr - off), sizeof(sec) + off);
}

void
dbseczero(void)
{
	volatile unsigned char *p = (volatile unsigned char *)&sec;
	size_t i;

	for (i = 0; i < sizeof(sec); i++)
		p[i] = 0;
}

int
dbpath(char *path, size_t size)
{
	const char *dir, *home, *comp;
	size_t len;
	int ret;

	dir = getenv("PM_DIR");
	if (dir != NULL && *dir != '\0') {
		if (*dir != '/')
			goto invalid;
		if (strlcpy(path, dir, size) >= size)
			goto toolong;
		len = strlen(path);
		while (len > 1 && path[len - 1] == '/')
			path[--len] = '\0';
		comp = strrchr(path, '/');
		comp = comp == NULL ? path : comp + 1;
		if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0)
			goto invalid;
		return 0;
	}
	home = getenv("HOME");
	if (home == NULL || *home != '/')
		goto invalid;
	ret = snprintf(path, size, "%s/.pm", home);
	if (ret < 0)
		return -1;
	if ((size_t)ret >= size)
		goto toolong;
	return 0;

toolong:
	errno = ENAMETOOLONG;
	return -1;
invalid:
	errno = EINVAL;
	return -1;
}

int
dblock(void)
{
	struct stat st;
	int dirfd, fd, save_errno;
	char path[PATH_MAX];

	if (dbpath(path, sizeof(path)) == -1)
		return -1;
	if (mkdir(path, 0700) == -1 && errno != EEXIST)
		return -1;
	if ((dirfd = opendbdir()) == -1)
		return -1;

	if ((fd = openat(dirfd, "db.lock", O_RDWR | O_CREAT | O_NONBLOCK |
	    O_NOFOLLOW | O_CLOEXEC, 0600)) == -1) {
		save_errno = errno;
		close(dirfd);
		errno = save_errno;
		return -1;
	}
	close(dirfd);
	if (fstat(fd, &st) == -1)
		goto fail;
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		goto fail;
	}
	if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
		errno = EACCES;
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
dbdecrypt(struct db *db, const unsigned char key[DB_KEY_LEN])
{
	EVP_CIPHER_CTX *ctx;
	const unsigned char *nonce = db->header + DB_NONCE_OFFSET;
	size_t ctlen;
	int finlen, len;

	if (db->len < DB_TAG_LEN || db->len > sizeof(db->data)) {
		errno = EINVAL;
		return -1;
	}

	ctlen = db->len - DB_TAG_LEN;
	if ((ctx = EVP_CIPHER_CTX_new()) == NULL) {
		errno = EIO;
		return -1;
	}
	if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1)
		goto fail_evp;
	if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, DB_TAG_LEN,
	    db->data + ctlen) != 1)
		goto fail_evp;
	if (EVP_DecryptUpdate(ctx, NULL, &len, db->header,
	    sizeof(db->header)) != 1)
		goto fail_evp;
	if (EVP_DecryptUpdate(ctx, db->data, &len, db->data, (int)ctlen) != 1)
		goto fail_evp;
	if (EVP_DecryptFinal_ex(ctx, db->data + len, &finlen) != 1) {
		errno = EBADMSG;
		goto fail;
	}
	db->len = (size_t)len + (size_t)finlen;

	if (dbcheck(db) == -1)
		goto fail;
	EVP_CIPHER_CTX_free(ctx);
	return 0;

fail_evp:
	errno = EIO;
fail:
	EVP_CIPHER_CTX_free(ctx);
	explicit_bzero(db->data, db->len);
	db->len = 0;
	return -1;
}

int
dbencrypt(struct db *db, const unsigned char key[DB_KEY_LEN])
{
	EVP_CIPHER_CTX *ctx;
	unsigned char *nonce = db->header + DB_NONCE_OFFSET;
	int finlen, len;

	if (dbcheck(db) == -1)
		return -1;

	if ((ctx = EVP_CIPHER_CTX_new()) == NULL) {
		errno = EIO;
		return -1;
	}
	arc4random_buf(nonce, DB_NONCE_LEN);
	if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1)
		goto fail;
	if (EVP_EncryptUpdate(ctx, NULL, &len, db->header,
	    sizeof(db->header)) != 1)
		goto fail;
	if (EVP_EncryptUpdate(ctx, db->data, &len, db->data, (int)db->len) != 1)
		goto fail;
	if (EVP_EncryptFinal_ex(ctx, db->data + len, &finlen) != 1)
		goto fail;
	if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, DB_TAG_LEN,
	    db->data + len + finlen) != 1)
		goto fail;
	EVP_CIPHER_CTX_free(ctx);
	db->len = (size_t)len + (size_t)finlen + DB_TAG_LEN;
	explicit_bzero(db->data + db->len, sizeof(db->data) - db->len);
	return 0;

fail:
	EVP_CIPHER_CTX_free(ctx);
	explicit_bzero(db->data, db->len);
	db->len = 0;
	errno = EIO;
	return -1;
}

/* Initialize a new unencrypted database in memory. */
void
dbinit(struct db *db)
{
	memset(db->header, 0, sizeof(db->header));
	memcpy(db->header, DB_MAGIC, sizeof(DB_MAGIC) - 1);
	db->header[DB_VERSION_OFFSET] = DB_VERSION;
	arc4random_buf(db->header + DB_SALT_OFFSET, DB_SALT_LEN);
	db->len = 0;
}

/*
 * Read the database file without decrypting it.
 * Return 1 if it is absent, -1 on error, or 0 on success.
 */
int
dbread(struct db *db)
{
	struct stat st;
	ssize_t n;
	int dirfd, fd, save_errno;
	unsigned char extra;

	if ((dirfd = opendbdir()) == -1)
		return errno == ENOENT ? 1 : -1;
	if ((fd = openat(dirfd, "db", O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
	    O_CLOEXEC)) == -1) {
		save_errno = errno;
		close(dirfd);
		errno = save_errno;
		if (errno == ENOENT)
			return 1;
		return -1;
	}
	close(dirfd);
	if (fstat(fd, &st) == -1)
		goto fail;
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		goto fail;
	}
	if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
		errno = EACCES;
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

/*
 * Write an encrypted database.
 * Return 0 on success, 1 if directory synchronization fails, or -1 on error.
 */
int
dbwrite(const struct db *db)
{
	int dirfd, fd, save_errno;

	if (db->len < DB_TAG_LEN || db->len > sizeof(db->data)) {
		errno = EINVAL;
		return -1;
	}
	if ((dirfd = opendbdir()) == -1)
		return -1;

	if (checkdbfileat(dirfd, "db") == -1)
		goto faildir;

	if (unlinkat(dirfd, "db.tmp", 0) == -1 && errno != ENOENT)
		goto faildir;
	if ((fd = openat(dirfd, "db.tmp", O_WRONLY | O_CREAT | O_EXCL |
	    O_CLOEXEC, 0600)) == -1)
		goto faildir;
	if (writeall(fd, db->header, sizeof(db->header)) == -1 ||
	    writeall(fd, db->data, db->len) == -1)
		goto failfile;
	if (fsync(fd) == -1)
		goto failfile;
	if (close(fd) == -1)
		goto failunlink;
	if (renameat(dirfd, "db.tmp", dirfd, "db") == -1)
		goto failunlink;
	if (fsync(dirfd) == -1) {
		save_errno = errno;
		close(dirfd);
		errno = save_errno;
		return 1;
	}
	close(dirfd);
	return 0;

failfile:
	save_errno = errno;
	close(fd);
	errno = save_errno;
failunlink:
	save_errno = errno;
	unlinkat(dirfd, "db.tmp", 0);
	errno = save_errno;
faildir:
	save_errno = errno;
	close(dirfd);
	errno = save_errno;
	return -1;
}

/* Add an entry to a decrypted database. */
int
dbadd(struct db *db, struct entry entry)
{
	size_t off, total;
	ssize_t n;

	switch (dbscan(db, entry.name, &off)) {
	case -1:
		return -1;
	case 1:
		errno = EEXIST;
		return -1;
	}
	if ((n = packentry(sec.ent, sizeof(sec.ent), entry)) == -1)
		return -1;
	total = (size_t)n;
	if (total > DB_CIPHERTEXT_MAX_LEN - db->len) {
		explicit_bzero(sec.ent, total);
		errno = EFBIG;
		return -1;
	}
	memmove(db->data + off + total, db->data + off, db->len - off);
	memcpy(db->data + off, sec.ent, total);
	db->len += total;

	explicit_bzero(sec.ent, total);
	return 0;
}

/*
 * Retrieve fields as views into a decrypted database.
 * Return 1 if found, 0 if absent, or -1 on error.
 */
int
dbget(const struct db *db, const char *name, struct entry *entry)
{
	struct field target;
	size_t off;
	int res;

	if (name == NULL || entry == NULL) {
		errno = EINVAL;
		return -1;
	}

	target.data = (const unsigned char *)name;
	target.len = strlen(name);
	res = dbscan(db, target, &off);
	if (res != 1)
		return res;
	if (readfield(db, &off, &entry->name) == -1 ||
	    readfield(db, &off, &entry->usr) == -1 ||
	    readfield(db, &off, &entry->pass) == -1 ||
	    readfield(db, &off, &entry->totp) == -1 ||
	    readfield(db, &off, &entry->notes) == -1)
		return -1;
	return 1;
}

/*
 * Replace an entry in a decrypted database.
 * Return 1 if found, 0 if absent, or -1 on error.
 */
int
dbedit(struct db *db, struct entry entry)
{
	struct field field;
	size_t diff, end, i, len, newlen, start;
	ssize_t n;
	int res;

	res = dbscan(db, entry.name, &start);
	if (res != 1)
		return res;
	end = start;
	for (i = 0; i < FIELD_COUNT; i++) {
		if (readfield(db, &end, &field) == -1)
			return -1;
	}
	if ((n = packentry(sec.ent, sizeof(sec.ent), entry)) == -1)
		return -1;
	newlen = (size_t)n;
	len = end - start;
	if (newlen > DB_CIPHERTEXT_MAX_LEN - db->len + len) {
		explicit_bzero(sec.ent, newlen);
		errno = EFBIG;
		return -1;
	}
	memmove(db->data + start + newlen, db->data + end, db->len - end);
	memcpy(db->data + start, sec.ent, newlen);
	explicit_bzero(sec.ent, newlen);
	if (newlen < len) {
		diff = len - newlen;
		explicit_bzero(db->data + db->len - diff, diff);
	}
	db->len = db->len - len + newlen;
	return 1;
}

/*
 * Remove an entry from a decrypted database.
 * Return 1 if found, 0 if absent, or -1 on error.
 */
int
dbrm(struct db *db, const char *name)
{
	struct field f, t;
	size_t end, i, len, start;
	int res;

	if (name == NULL) {
		errno = EINVAL;
		return -1;
	}
	t.data = (const unsigned char *)name;
	t.len = strlen(name);
	res = dbscan(db, t, &start);
	if (res != 1)
		return res;
	end = start;
	for (i = 0; i < FIELD_COUNT; i++) {
		if (readfield(db, &end, &f) == -1)
			return -1;
	}
	memmove(db->data + start, db->data + end, db->len - end);
	len = end - start;
	db->len -= len;
	explicit_bzero(db->data + db->len, len);
	return 1;
}

/*
 * Read the next entry name from a decrypted database.
 * Return 1 if found, 0 at the end, or -1 on error.
 */
int
dbnext(const struct db *db, size_t *offset, struct field *name)
{
	struct field field;
	size_t i, off;

	if (offset == NULL || name == NULL || db->len > DB_CIPHERTEXT_MAX_LEN ||
	    *offset > db->len) {
		errno = EINVAL;
		return -1;
	}
	off = *offset;
	if (off == db->len)
		return 0;
	if (readfield(db, &off, name) == -1)
		return -1;
	for (i = 1; i < FIELD_COUNT; i++) {
		if (readfield(db, &off, &field) == -1)
			return -1;
	}
	*offset = off;
	return 1;
}

/* Search a decrypted database: 1 if found, 0 if absent, -1 on error. */
int
dbfind(const struct db *db, const char *name)
{
	struct field t;
	size_t offset;

	if (name == NULL) {
		errno = EINVAL;
		return -1;
	}
	t.data = (const unsigned char *)name;
	t.len = strlen(name);
	return dbscan(db, t, &offset);
}
