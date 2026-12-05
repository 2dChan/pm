#include <err.h>
#include <errno.h>
#include <readpassphrase.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db.h"

#define PASSWORD_MAX_LEN 1024

static int	confirm(const char *);
static int	getfield(const char *, char *, size_t);
static int	normalizename(char *);
static void	entryname(char *, size_t, int, char **);
static int	derivekey(unsigned char [DB_KEY_LEN],
    const unsigned char [DB_SALT_LEN],
    int);
static int	opendb(struct db *, unsigned char [DB_KEY_LEN]);
static int	savedb(struct db *, const unsigned char [DB_KEY_LEN]);
static int	addentry(char *);
static int	getentry(char *);
static int	editentry(char *);
static int	rmentry(char *);
static int	lsentries(void);
static int	passwd(void);

static _Noreturn void	usage(void);

/* TODO: Handle termination signals and clear sensitive data before exiting. */
/* TODO: Disable core dumps and protect sensitive data in memory. */
/* TODO: Verify database directory ownership and permissions and secure locking. */
/* TODO: Reject Unicode control characters in database text fields. */
/* TODO: Implement TOTP support. */
/* TODO: Add an explicit option to generate entry passwords. */

static int
confirm(const char *prompt)
{
	int ch, first;

	fprintf(stderr, "%s", prompt);
	first = ch = getchar();
	while (ch != '\n' && ch != EOF)
		ch = getchar();
	return first == 'y' || first == 'Y';
}

static int
getfield(const char *prompt, char *buf, size_t size)
{
	size_t len;
	int ch;

	if (size == 0) {
		errno = EINVAL;
		return -1;
	}

	fprintf(stderr, "%s", prompt);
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

	if (*name == '\0' || *name == '-' || strlen(name) > ENTRY_NAME_MAX_LEN)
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
	if (argc == 0 && getfield("Name: ", name, size) == -1)
		err(1, "failed to read entry name");
	if (argc == 1 && strlcpy(name, argv[0], size) >= size)
		errx(1, "invalid entry name");

	if (!normalizename(name))
		errx(1, "invalid entry name");
}

static int
derivekey(unsigned char key[DB_KEY_LEN],
    const unsigned char salt[DB_SALT_LEN], int isnew)
{
	const unsigned long long opslimit = 4;
	const size_t memlimit = 256U * 1024 * 1024;
	const char *p = isnew ? "New master password: " : "Master password: ";
	size_t len;
	char pass[PASSWORD_MAX_LEN + 2], pass2[PASSWORD_MAX_LEN + 2];

	if (readpassphrase(p, pass, sizeof(pass), RPP_REQUIRE_TTY) == NULL) {
		warnx("failed to read master password");
		goto fail;
	}
	len = strlen(pass);
	if (len == 0) {
		warnx("master password must not be empty");
		goto fail;
	}
	if (len > sizeof(pass) - 2) {
		warnx("master password is too long");
		goto fail;
	}

	if (isnew) {
		if (readpassphrase("Confirm master password: ", pass2,
		    sizeof(pass2), RPP_REQUIRE_TTY) == NULL) {
			warnx("failed to read master password");
			goto fail;
		}
		if (strcmp(pass, pass2) != 0) {
			warnx("master passwords do not match");
			goto fail;
		}
		sodium_memzero(pass2, sizeof(pass2));
	}

	if (crypto_pwhash(key, DB_KEY_LEN, pass, len, salt, opslimit, memlimit,
	    DB_KDF_ALG) != 0) {
		warnx("failed to derive database key");
		goto fail;
	}
	sodium_memzero(pass, sizeof(pass));
	sodium_memzero(&len, sizeof(len));
	return 0;

fail:
	sodium_memzero(pass, sizeof(pass));
	sodium_memzero(pass2, sizeof(pass2));
	sodium_memzero(&len, sizeof(len));
	return -1;
}

static int
opendb(struct db *db, unsigned char key[DB_KEY_LEN])
{
	switch (dbread(db)) {
	case -1:
		warn("read database");
		return -1;
	case 1:
		warnx("database not found");
		return -1;
	}
	if (derivekey(key, db->header + DB_SALT_OFFSET, 0) == -1)
		return -1;
	if (dbdecrypt(db, key) == -1) {
		warnx("invalid password or corrupted database");
		return -1;
	}
	return 0;
}

static int
savedb(struct db *db, const unsigned char key[DB_KEY_LEN])
{
	int res;

	if (dbencrypt(db, key) == -1) {
		warnx("encrypt database failed");
		return -1;
	}
	res = dbwrite(db);
	if (res == -1) {
		warn("write database");
		return -1;
	}
	if (res == 1)
		warn("sync database directory");
	return 0;
}

static int
addentry(char *name)
{
	static struct db db;
	struct entry entry = { 0 };
	int lockfd, res;
	unsigned char key[DB_KEY_LEN];
	char notes[ENTRY_NOTES_MAX_LEN + 1];
	char password[ENTRY_PASSWORD_MAX_LEN + 2];
	char username[ENTRY_USERNAME_MAX_LEN + 1];

	if ((lockfd = dblock()) == -1) {
		warn("lock database");
		return 1;
	}

	switch (dbread(&db)) {
	case -1:
		warn("read database");
		goto fail;
	case 0:
		if (derivekey(key, db.header + DB_SALT_OFFSET, 0) == -1)
			goto fail;
		if (dbdecrypt(&db, key) == -1) {
			warnx("invalid password or corrupted database");
			goto fail;
		}
		break;
	case 1:
		if (confirm("Database not found. Create it? [y/N] ") == 0) {
			warnx("database creation declined");
			goto fail;
		}
		dbinit(&db);
		if (derivekey(key, db.header + DB_SALT_OFFSET, 1) == -1)
			goto fail;
		break;
	}

	res = dbfind(&db, name);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 1) {
		warnx("entry already exists");
		goto fail;
	}

	entry.name.data = (const unsigned char *)name;
	entry.name.len = strlen(name);
	if (getfield("Username: ", username, sizeof(username)) == -1) {
		warn("read username");
		goto fail;
	}
	if (strcmp(username, "-") == 0) {
		warnx("username cannot be \"-\"");
		goto fail;
	}
	entry.username.data = (const unsigned char *)username;
	entry.username.len = strlen(username);
	if (readpassphrase("Password: ", password, sizeof(password),
	    RPP_REQUIRE_TTY) == NULL) {
		warn("read password");
		goto fail;
	}
	entry.password.len = strlen(password);
	if (entry.password.len > sizeof(password) - 2) {
		warnx("password is too long");
		goto fail;
	}
	if (strcmp(password, "-") == 0) {
		warnx("password cannot be \"-\"");
		goto fail;
	}
	entry.password.data = (const unsigned char *)password;
	if (getfield("Notes: ", notes, sizeof(notes)) == -1) {
		warn("read notes");
		goto fail;
	}
	if (strcmp(notes, "-") == 0) {
		warnx("notes cannot be \"-\"");
		goto fail;
	}
	entry.notes.data = (const unsigned char *)notes;
	entry.notes.len = strlen(notes);

	if (dbadd(&db, entry) == -1) {
		warn("add entry");
		goto fail;
	}
	sodium_memzero(username, sizeof(username));
	sodium_memzero(password, sizeof(password));
	sodium_memzero(notes, sizeof(notes));

	if (savedb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	sodium_memzero(username, sizeof(username));
	sodium_memzero(password, sizeof(password));
	sodium_memzero(notes, sizeof(notes));
	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
getentry(char *name)
{
	static struct db db;
	struct entry entry;
	unsigned char key[DB_KEY_LEN];
	int res;

	if (opendb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	res = dbget(&db, name, &entry);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	printf("Name: %.*s\n", (int)entry.name.len, entry.name.data);
	if (entry.username.len != 0)
		printf("Username: %.*s\n", (int)entry.username.len,
		    entry.username.data);
	if (entry.password.len != 0)
		printf("Password: %.*s\n", (int)entry.password.len,
		    entry.password.data);
	if (entry.notes.len != 0)
		printf("Notes: %.*s\n", (int)entry.notes.len, entry.notes.data);
	if (fflush(stdout) == EOF || ferror(stdout)) {
		warn("write entry");
		goto fail;
	}
	sodium_memzero(db.data, db.len);
	return 0;

fail:
	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);
	return 1;
}

static int
editentry(char *name)
{
	static struct db db;
	struct entry entry;
	int lockfd, res;
	unsigned char key[DB_KEY_LEN];
	char notes[ENTRY_NOTES_MAX_LEN + 1];
	char password[ENTRY_PASSWORD_MAX_LEN + 2];
	char username[ENTRY_USERNAME_MAX_LEN + 1];

	if ((lockfd = dblock()) == -1) {
		warn("lock database");
		return 1;
	}

	if (opendb(&db, key) == -1)
		goto fail;

	res = dbget(&db, name, &entry);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	fprintf(stderr, "Empty: keep, '-': clear\n");
	if (getfield("Username: ", username, sizeof(username)) == -1) {
		warn("read username");
		goto fail;
	}
	if (username[0] != '\0') {
		entry.username.data = (const unsigned char *)username;
		if (strcmp(username, "-") == 0)
			entry.username.len = 0;
		else
			entry.username.len = strlen(username);
	}
	if (readpassphrase("Password: ", password, sizeof(password),
	    RPP_REQUIRE_TTY) == NULL) {
		warn("read password");
		goto fail;
	}
	if (password[0] != '\0') {
		if (strlen(password) > sizeof(password) - 2) {
			warnx("password is too long");
			goto fail;
		}
		entry.password.data = (const unsigned char *)password;
		if (strcmp(password, "-") == 0)
			entry.password.len = 0;
		else
			entry.password.len = strlen(password);
	}
	if (getfield("Notes: ", notes, sizeof(notes)) == -1) {
		warn("read notes");
		goto fail;
	}
	if (notes[0] != '\0') {
		entry.notes.data = (const unsigned char *)notes;
		if (strcmp(notes, "-") == 0)
			entry.notes.len = 0;
		else
			entry.notes.len = strlen(notes);
	}

	res = dbedit(&db, entry);
	if (res == -1) {
		warn("edit entry");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}
	sodium_memzero(username, sizeof(username));
	sodium_memzero(password, sizeof(password));
	sodium_memzero(notes, sizeof(notes));

	if (savedb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	sodium_memzero(username, sizeof(username));
	sodium_memzero(password, sizeof(password));
	sodium_memzero(notes, sizeof(notes));
	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
rmentry(char *name)
{
	static struct db db;
	unsigned char key[DB_KEY_LEN];
	int lockfd, res;
	char prompt[ENTRY_NAME_MAX_LEN + 32];

	if ((lockfd = dblock()) == -1) {
		warn("lock database");
		return 1;
	}

	if (opendb(&db, key) == -1)
		goto fail;

	snprintf(prompt, sizeof(prompt), "Remove entry '%s'? [y/N] ", name);
	if (confirm(prompt) == 0) {
		warnx("entry removal declined");
		goto fail;
	}

	res = dbrm(&db, name);
	if (res == -1) {
		warn("remove entry");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	if (savedb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
lsentries(void)
{
	static struct db db;
	struct field name;
	size_t off;
	unsigned char key[DB_KEY_LEN];
	int res;

	res = opendb(&db, key);
	sodium_memzero(key, sizeof(key));
	if (res == -1) {
		sodium_memzero(db.data, db.len);
		return 1;
	}

	off = 0;
	while ((res = dbnext(&db, &off, &name)) == 1) {
		if (printf("%.*s\n", (int)name.len, name.data) < 0) {
			warn("write entry names");
			sodium_memzero(db.data, db.len);
			return 1;
		}
	}
	sodium_memzero(db.data, db.len);
	if (res == -1) {
		warn("read entry names");
		return 1;
	}
	if (fflush(stdout) == EOF) {
		warn("write entry names");
		return 1;
	}
	return 0;
}

static int
passwd(void)
{
	static struct db db;
	unsigned char key[DB_KEY_LEN];
	int lockfd;

	if ((lockfd = dblock()) == -1) {
		warn("lock database");
		return 1;
	}
	if (opendb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	randombytes_buf(db.header + DB_SALT_OFFSET, DB_SALT_LEN);
	if (derivekey(key, db.header + DB_SALT_OFFSET, 1) == -1)
		goto fail;
	if (savedb(&db, key) == -1)
		goto fail;
	sodium_memzero(key, sizeof(key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	sodium_memzero(key, sizeof(key));
	sodium_memzero(db.data, db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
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
	const char *cmd;
	char name[ENTRY_NAME_MAX_LEN + 1];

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
		return getentry(name);
	}
	if (strcmp(cmd, "edit") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		return editentry(name);
	}
	if (strcmp(cmd, "rm") == 0) {
		entryname(name, sizeof(name), argc - 2, argv + 2);
		return rmentry(name);
	}
	if (strcmp(cmd, "ls") == 0) {
		if (argc != 2)
			usage();
		return lsentries();
	}
	if (strcmp(cmd, "passwd") == 0) {
		if (argc != 2)
			usage();
		return passwd();
	}

	usage();
}
