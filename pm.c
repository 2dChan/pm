#include <err.h>
#include <errno.h>
#include <readpassphrase.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db.h"

#define PASSWORD_MAX_LEN 1024
#define KEY_LEN crypto_aead_xchacha20poly1305_ietf_KEYBYTES

static int		getname(char *, size_t);
static int		normalizename(char *);
static void		entryname(char *, size_t, int, char **);
static void		derivekey(unsigned char *, const unsigned char *, int);
static int		addentry(char *);
static _Noreturn void	usage(void);

/* TODO: Handle termination signals and clear sensitive data before exiting. */

static int
getname(char *buf, size_t size)
{
	size_t len;
	int ch;

	if (size == 0) {
		errno = EINVAL;
		return -1;
	}

	fprintf(stderr, "Name: ");
	len = 0;
	while ((ch = fgetc(stdin)) != EOF && ch != '\n') {
		if (ch == '\0' || len >= size - 1) {
			errno = EINVAL;
			return -1;
		}
		buf[len++] = ch;
	}
	if (ferror(stdin) || (ch == EOF && len == 0)) {
		errno = EIO;
		return -1;
	}
	buf[len] = '\0';
	return 0;
}

static int
normalizename(char *name)
{
	unsigned char *p;

	if (*name == '\0' || strlen(name) > ENTRY_NAME_MAX_LEN)
		return 0;

	for (p = (unsigned char *)name; *p != '\0'; p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p += 'a' - 'A';
		if ((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
		    *p == '.' || *p == '-' || *p == '_' || *p == '/' ||
		    *p == '#')
			continue;
		return 0;
	}
	return 1;
}

static void
entryname(char *name, size_t size, int argc, char **argv)
{
	if (argc > 1)
		usage();
	if (argc == 0 && getname(name, size) == -1)
		err(1, "failed to read entry name");
	if (argc == 1 && strlcpy(name, argv[0], size) >= size)
		errx(1, "invalid entry name");

	if (!normalizename(name))
		errx(1, "invalid entry name");
}

static void
derivekey(unsigned char *key, const unsigned char *salt, int confirm)
{
	char pass[PASSWORD_MAX_LEN + 2], pass2[PASSWORD_MAX_LEN + 2];
	const unsigned long long opslimit = 4;
	const size_t memlimit = 256U * 1024 * 1024;
	const char *p = confirm ? "New master password: " : "Master password: ";
	size_t len;
	int res;

	if (readpassphrase(p, pass, sizeof(pass), RPP_REQUIRE_TTY) == NULL) {
		sodium_memzero(pass, sizeof(pass));
		errx(1, "failed to read master password");
	}
	len = strlen(pass);
	if (len == 0) {
		sodium_memzero(pass, sizeof(pass));
		sodium_memzero(&len, sizeof(len));
		errx(1, "master password must not be empty");
	}
	if (len > PASSWORD_MAX_LEN) {
		sodium_memzero(pass, sizeof(pass));
		sodium_memzero(&len, sizeof(len));
		errx(1, "master password is too long");
	}

	if (confirm) {
		if (readpassphrase("Confirm master password: ", pass2,
		    sizeof(pass2), RPP_REQUIRE_TTY) == NULL) {
			sodium_memzero(pass, sizeof(pass));
			sodium_memzero(pass2, sizeof(pass2));
			sodium_memzero(&len, sizeof(len));
			errx(1, "failed to read master password");
		}
		if (strcmp(pass, pass2) != 0) {
			sodium_memzero(pass, sizeof(pass));
			sodium_memzero(pass2, sizeof(pass2));
			sodium_memzero(&len, sizeof(len));
			errx(1, "master passwords do not match");
		}
		sodium_memzero(pass2, sizeof(pass2));
	}

	res = crypto_pwhash(key, KEY_LEN, pass, len, salt, opslimit, memlimit,
	    crypto_pwhash_ALG_ARGON2ID13);
	sodium_memzero(pass, sizeof(pass));
	sodium_memzero(&len, sizeof(len));
	if (res != 0) {
		sodium_memzero(key, KEY_LEN);
		errx(1, "failed to derive database key");
	}
}

static int
addentry(char *name)
{
	static struct db db;
	unsigned char key[KEY_LEN];
	int ch, first, lockfd;

	if ((lockfd = dblock()) == -1)
		err(1, "lock database");

	switch (dbread(&db)) {
	case -1:
		err(1, "read database");
	case 0:
		derivekey(key, db.header + DB_SALT_OFFSET, 0);
		if (dbdecrypt(&db, key) == -1) {
			sodium_memzero(key, sizeof(key));
			errx(1, "invalid password or corrupted database");
		}
		break;
	case 1:
		fprintf(stderr, "Database not found. Create it? [y/N] ");
		first = ch = getchar();
		while (ch != '\n' && ch != EOF)
			ch = getchar();
		if (first != 'y' && first != 'Y')
			errx(1, "database creation declined");
		dbinit(&db);
		derivekey(key, db.header + DB_SALT_OFFSET, 1);
		break;
	}

	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);

	errx(1, "add not implemented");

	if (dbunlock(lockfd) == -1)
		err(1, "unlock database");

	return 0;
}

static _Noreturn void
usage(void)
{
	fprintf(stderr, "usage: pm {add|get|edit|rm} [name]\n"
	    "       pm {ls|passwd}\n");
	exit(1);
}

int
main(int argc, char *argv[])
{
	char name[ENTRY_NAME_MAX_LEN + 1];
	const char *cmd;

	if (sodium_init() < 0)
		errx(1, "failed to initialize libsodium");

	if (argc < 2)
		usage();

	cmd = argv[1];
	if (strcmp(cmd, "add") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		return addentry(name);
	}
	if (strcmp(cmd, "get") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		errx(1, "get not implemented");
	}
	if (strcmp(cmd, "edit") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		errx(1, "edit not implemented");
	}
	if (strcmp(cmd, "rm") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		errx(1, "rm not implemented");
	}
	if (strcmp(cmd, "ls") == 0) {
		if (argc != 2)
			usage();
		errx(1, "ls not implemented");
	}
	if (strcmp(cmd, "passwd") == 0) {
		if (argc != 2)
			usage();
		errx(1, "passwd not implemented");
	}

	usage();
}
