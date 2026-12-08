#include <sys/mman.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifdef __APPLE__
#include <sys/ptrace.h>
#endif
#include <sys/resource.h>
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <readpassphrase.h>
#include <signal.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "db.h"
#include "io.h"
#include "openbsd-compat/openbsd-compat.h"

#define MASTER_MAX_LEN 1024
#define GENERATED_PASS_LEN 32

#define FLAG_USR	(1 << 0)
#define FLAG_PASS	(1 << 1)
#define FLAG_TOTP	(1 << 2)
#define FLAG_NOTES	(1 << 3)
#define FLAG_NAME	(1 << 4)
#define FLAG_GENERATE	(1 << 5)
#define	FLAG_ALL_FIELDS	(FLAG_USR | FLAG_PASS | FLAG_TOTP | \
			    FLAG_NOTES | FLAG_NAME)

static struct {
	struct db db;
	unsigned char key[DB_KEY_LEN];
	char master[MASTER_MAX_LEN + 2];
	char master2[MASTER_MAX_LEN + 2];
	char enote[ENTRY_NOTES_MAX_LEN + 2];
	char epass[ENTRY_PASS_MAX_LEN + 2];
	char eusr[ENTRY_USR_MAX_LEN + 1];
} sec;

static void	sigexit(int);
static void	sigsetup(void);
static void	protectprocess(void);
static int	sandbox(int);
static void	secprotect(void);
static void	seczero(void);

static int	confirm(const char *);
static int	readnotes(char *, size_t);
static int	readfield(const char *, char *, size_t);
static int	printfield(const char *, struct field);
static int	normalizename(char *);
static void	entryname(char *, size_t, int, char **);

static int	genpass(char *, size_t);
static int	derivekey(unsigned char [DB_KEY_LEN],
    const unsigned char [DB_SALT_LEN], int);
static int	dbpath(char *, size_t);
static int	opendbdir(int);
static int	opendb(int, struct db *, unsigned char [DB_KEY_LEN], int);
static int	savedb(int, struct db *, const unsigned char [DB_KEY_LEN]);

static int	addentry(int, char *, int);
static int	getentry(int, char *, int);
static int	editentry(int, char *, int);
static int	rmentry(int, char *);
static int	lsentries(int);
static int	passwd(int);

static _Noreturn void	usage(void);

/* TODO: Implement TOTP support. */
/* TODO: Replace libsodium's Argon2id with a custom implementation. */
/* TODO: Add readpassphrase to openbsd-compat for Linux. */

static void
sigexit(int sig)
{
	seczero();
	_exit(128 + sig);
}

static void
sigsetup(void)
{
	static const int sigs[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE };
	const size_t nsigs = sizeof(sigs) / sizeof(sigs[0]);
	struct sigaction sa;
	size_t i;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigexit;
	sigfillset(&sa.sa_mask);
	for (i = 0; i < nsigs; i++) {
		if (sigaction(sigs[i], &sa, NULL) == -1)
			err(1, "install signal handler");
	}
}

static void
protectprocess(void)
{
	const struct rlimit corelimit = { 0, 0 };

	if (setrlimit(RLIMIT_CORE, &corelimit) == -1)
		err(1, "setrlimit RLIMIT_CORE");
#ifdef __APPLE__
	if (ptrace(PT_DENY_ATTACH, 0, NULL, 0) == -1)
		err(1, "ptrace PT_DENY_ATTACH");
#endif
#ifdef __linux__
	if (prctl(PR_SET_DUMPABLE, 0L) == -1)
		err(1, "prctl PR_SET_DUMPABLE");
#endif
}

static int
sandbox(int rw)
{
#ifdef __OpenBSD__
	const char *perm;
	char path[PATH_MAX];

	if (dbpath(path, sizeof(path)) == -1 ||
	    unveil(path, rw ? "rwc" : "r") == -1 ||
	    unveil("/dev/tty", "rw") == -1 ||
	    unveil(NULL, NULL) == -1)
		return -1;

	perm = rw ? "stdio rpath wpath cpath flock tty" : "stdio rpath tty";
	if (pledge(perm, NULL) == -1)
		return -1;
#else
	(void)rw;
#endif
	return 0;
}

static void
secprotect(void)
{
	long page;
	uintptr_t addr;
	size_t off;

	page = sysconf(_SC_PAGESIZE);
	if (page <= 0)
		errx(1, "cannot determine memory page size");

	addr = (uintptr_t)&sec;
	off = addr % (size_t)page;
	if (mlock((void *)(addr - off), sizeof(sec) + off) == -1)
		err(1, "lock sensitive memory");

	if (dbsecprotect() == -1)
		err(1, "lock database sensitive memory");

	if (atexit(seczero) != 0)
		errx(1, "register sensitive memory cleanup");
}

static void
seczero(void)
{
	volatile unsigned char *p = (volatile unsigned char *)&sec;
	size_t i;

	for (i = 0; i < sizeof(sec); i++)
		p[i] = 0;
	dbseczero();
}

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
readnotes(char *buf, size_t size)
{
	size_t len;
	int ch;

	fprintf(stderr, "Notes (Ctrl+D to finish):\n");
	len = 0;
	while ((ch = fgetc(stdin)) != EOF) {
		if (len == 0 && ch == '\n')
			break;
		if (ch == '\0' || len >= size - 1) {
			errno = EINVAL;
			return -1;
		}
		buf[len++] = ch;
	}
	if (ferror(stdin)) {
		errno = EIO;
		return -1;
	}
	if (ch == EOF) {
		if (isatty(STDIN_FILENO) && (len == 0 || buf[len - 1] != '\n'))
			fputc('\n', stderr);
		clearerr(stdin);
	}
	if (len > 0 && buf[len - 1] == '\n')
		len--;
	if (len > ENTRY_NOTES_MAX_LEN) {
		errno = EINVAL;
		return -1;
	}
	buf[len] = '\0';
	return 0;
}

static int
readfield(const char *prompt, char *buf, size_t size)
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
	if (ferror(stdin)) {
		errno = EIO;
		return -1;
	}
	if (ch == EOF) {
		if (isatty(STDIN_FILENO))
			fputc('\n', stderr);
		clearerr(stdin);
	}
	buf[len] = '\0';
	return 0;
}

static int
printfield(const char *label, struct field field)
{
	if (field.len == 0)
		return 0;
	if (writeall(STDOUT_FILENO, label, strlen(label)) == -1 ||
	    writeall(STDOUT_FILENO, field.data, field.len) == -1 ||
	    writeall(STDOUT_FILENO, "\n", 1) == -1)
		return -1;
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
	if (argc == 0 && readfield("Name: ", name, size) == -1)
		err(1, "failed to read entry name");
	if (argc == 1 && strlcpy(name, argv[0], size) >= size)
		errx(1, "invalid entry name");

	if (!normalizename(name))
		errx(1, "invalid entry name");
}

static int
genpass(char *pass, size_t size)
{
	static const char chars[] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	    "!@#$%^&*()-_=+[]{}:,.?;~";
	size_t i;

	if (size <= GENERATED_PASS_LEN) {
		errno = EINVAL;
		return -1;
	}
	for (i = 0; i < GENERATED_PASS_LEN; i++)
		pass[i] = chars[arc4random_uniform(sizeof(chars) - 1)];
	pass[i] = '\0';
	return 0;
}

static int
derivekey(unsigned char key[DB_KEY_LEN],
    const unsigned char salt[DB_SALT_LEN], int isnew)
{
	const unsigned long long opslimit = 4;
	const size_t memlimit = 256U * 1024 * 1024;
	const char *p = isnew ? "New master password: " : "Master password: ";
	size_t len;

	if (readpassphrase(p, sec.master, sizeof(sec.master),
	    RPP_REQUIRE_TTY) == NULL) {
		warnx("failed to read master password");
		goto fail;
	}
	len = strlen(sec.master);
	if (len == 0) {
		warnx("master password must not be empty");
		goto fail;
	}
	if (len > sizeof(sec.master) - 2) {
		warnx("master password is too long");
		goto fail;
	}

	if (isnew) {
		if (readpassphrase("Confirm master password: ", sec.master2,
		    sizeof(sec.master2), RPP_REQUIRE_TTY) == NULL) {
			warnx("failed to read master password");
			goto fail;
		}
		if (strcmp(sec.master, sec.master2) != 0) {
			warnx("master passwords do not match");
			goto fail;
		}
		explicit_bzero(sec.master2, sizeof(sec.master2));
	}

	if (crypto_pwhash(key, DB_KEY_LEN, sec.master, len, salt, opslimit,
	    memlimit, crypto_pwhash_ALG_ARGON2ID13) != 0) {
		warnx("failed to derive database key");
		goto fail;
	}
	explicit_bzero(sec.master, sizeof(sec.master));
	explicit_bzero(&len, sizeof(len));
	return 0;

fail:
	explicit_bzero(sec.master, sizeof(sec.master));
	explicit_bzero(sec.master2, sizeof(sec.master2));
	explicit_bzero(&len, sizeof(len));
	return -1;
}

static int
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

static int
opendbdir(int create)
{
	struct stat st;
	char path[PATH_MAX];
	int fd, save_errno;

	if (dbpath(path, sizeof(path)) == -1)
		goto error;
	if (create && mkdir(path, 0700) == -1 && errno != EEXIST)
		goto error;
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd == -1)
		goto error;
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
error:
	if (!create && errno == ENOENT)
		warnx("database not found");
	else
		warn("open database directory");
	return -1;
}

static int
opendb(int dirfd, struct db *db, unsigned char key[DB_KEY_LEN], int create)
{
	switch (dbread(dirfd, db)) {
	case -1:
		warn("read database");
		return -1;
	case 1:
		if (!create) {
			warnx("database not found");
			return -1;
		}
		if (confirm("Database not found. Create it? [y/N] ") == 0) {
			warnx("database creation declined");
			return -1;
		}
		dbinit(db);
		return derivekey(key, db->header + DB_SALT_OFFSET, 1);
	}
	if (derivekey(key, db->header + DB_SALT_OFFSET, 0) == -1)
		return -1;
	if (dbdecrypt(db, key) == -1) {
		if (errno == EBADMSG)
			warnx("invalid password or corrupted database");
		else
			warn("decrypt database failed");
		return -1;
	}
	return 0;
}

static int
savedb(int dirfd, struct db *db, const unsigned char key[DB_KEY_LEN])
{
	int res;

	if (dbencrypt(db, key) == -1) {
		warn("encrypt database failed");
		return -1;
	}
	res = dbwrite(dirfd, db);
	if (res == -1) {
		warn("write database");
		return -1;
	}
	if (res == 1)
		warn("sync database directory");
	return 0;
}

static int
addentry(int dirfd, char *name, int flags)
{
	struct entry ent = { 0 };
	int lockfd, res;

	if ((lockfd = dblock(dirfd)) == -1) {
		warn("lock database");
		return 1;
	}

	if (opendb(dirfd, &sec.db, sec.key, 1) == -1)
		goto fail;
	res = dbfind(&sec.db, name);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 1) {
		warnx("entry already exists");
		goto fail;
	}

	ent.name.data = (const unsigned char *)name;
	ent.name.len = strlen(name);
	if (readfield("Username: ", sec.eusr, sizeof(sec.eusr)) == -1) {
		warn("read username");
		goto fail;
	}
	if (strcmp(sec.eusr, "-") == 0) {
		warnx("username cannot be \"-\"");
		goto fail;
	}
	ent.usr.data = (const unsigned char *)sec.eusr;
	ent.usr.len = strlen(sec.eusr);
	if (flags & FLAG_GENERATE) {
		if (genpass(sec.epass, sizeof(sec.epass)) == -1) {
			warn("generate password");
			goto fail;
		}
		ent.pass.data = (const unsigned char *)sec.epass;
		ent.pass.len = strlen(sec.epass);
		if (printfield("Password: ", ent.pass) == -1) {
			warn("failed to print password");
			goto fail;
		}
	} else {
		if (readpassphrase("Password: ", sec.epass, sizeof(sec.epass),
		    RPP_REQUIRE_TTY) == NULL) {
			warn("read password");
			goto fail;
		}
		ent.pass.len = strlen(sec.epass);
		if (ent.pass.len > sizeof(sec.epass) - 2) {
			warnx("password is too long");
			goto fail;
		}
		if (strcmp(sec.epass, "-") == 0) {
			warnx("password cannot be \"-\"");
			goto fail;
		}
		ent.pass.data = (const unsigned char *)sec.epass;
	}
	if (readnotes(sec.enote, sizeof(sec.enote)) == -1) {
		warn("read notes");
		goto fail;
	}
	if (strcmp(sec.enote, "-") == 0) {
		warnx("notes cannot be \"-\"");
		goto fail;
	}
	ent.notes.data = (const unsigned char *)sec.enote;
	ent.notes.len = strlen(sec.enote);

	if (dbadd(&sec.db, ent) == -1) {
		if (errno == EILSEQ)
			warnx("invalid field");
		else
			warn("add entry");
		goto fail;
	}
	explicit_bzero(sec.eusr, sizeof(sec.eusr));
	explicit_bzero(sec.enote, sizeof(sec.enote));

	explicit_bzero(sec.epass, sizeof(sec.epass));

	if (savedb(dirfd, &sec.db, sec.key) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	explicit_bzero(sec.eusr, sizeof(sec.eusr));
	explicit_bzero(sec.epass, sizeof(sec.epass));
	explicit_bzero(sec.enote, sizeof(sec.enote));
	explicit_bzero(sec.key, sizeof(sec.key));
	explicit_bzero(sec.db.data, sec.db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
getentry(int dirfd, char *name, int flags)
{
	struct entry ent;
	const char *p;
	int res, single;

	if (opendb(dirfd, &sec.db, sec.key, 0) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));
	res = dbget(&sec.db, name, &ent);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	single = flags != 0 && (flags & (flags - 1)) == 0;
	p = single ? "" : "Name: ";
	if ((flags & FLAG_NAME) && printfield(p, ent.name) == -1)
		goto writefail;
	p = single ? "" : "Username: ";
	if ((flags & FLAG_USR) && printfield(p, ent.usr) == -1)
		goto writefail;
	p = single ? "" : "Password: ";
	if ((flags & FLAG_PASS) && printfield(p, ent.pass) == -1)
		goto writefail;
	p = single ? "" : "Notes: ";
	if ((flags & FLAG_NOTES) && printfield(p, ent.notes) == -1)
		goto writefail;
	explicit_bzero(sec.db.data, sec.db.len);
	return 0;

writefail:
	warn("write entry");
fail:
	explicit_bzero(sec.key, sizeof(sec.key));
	explicit_bzero(sec.db.data, sec.db.len);
	return 1;
}

static int
editentry(int dirfd, char *name, int flags)
{
	struct entry ent;
	int lockfd, res;

	if ((lockfd = dblock(dirfd)) == -1) {
		warn("lock database");
		return 1;
	}

	if (opendb(dirfd, &sec.db, sec.key, 0) == -1)
		goto fail;
	res = dbget(&sec.db, name, &ent);
	if (res == -1) {
		warn("search database");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	fprintf(stderr, "Empty: keep; '-': clear\n");
	if (flags & FLAG_USR) {
		if (readfield("Username: ", sec.eusr, sizeof(sec.eusr)) == -1) {
			warn("read username");
			goto fail;
		}
		if (sec.eusr[0] != '\0') {
			ent.usr.data = (const unsigned char *)sec.eusr;
			if (strcmp(sec.eusr, "-") == 0)
				ent.usr.len = 0;
			else
				ent.usr.len = strlen(sec.eusr);
		}
	}
	if (flags & FLAG_GENERATE) {
		if (genpass(sec.epass, sizeof(sec.epass)) == -1) {
			warn("generate password");
			goto fail;
		}
		if (printfield("Old password: ", ent.pass) == -1) {
			warn("write old password");
			goto fail;
		}
		ent.pass.data = (const unsigned char *)sec.epass;
		ent.pass.len = strlen(sec.epass);
		if (printfield("New password: ", ent.pass) == -1) {
			warn("failed to print new password");
			goto fail;
		}
	} else if (flags & FLAG_PASS) {
		if (printfield("Old password: ", ent.pass) == -1) {
			warn("write old password");
			goto fail;
		}
		if (readpassphrase("New password: ", sec.epass,
		    sizeof(sec.epass), RPP_REQUIRE_TTY) == NULL) {
			warn("read password");
			goto fail;
		}
		if (strlen(sec.epass) > sizeof(sec.epass) - 2) {
			warnx("password is too long");
			goto fail;
		}
		if (sec.epass[0] != '\0') {
			ent.pass.data = (const unsigned char *)sec.epass;
			if (strcmp(sec.epass, "-") == 0)
				ent.pass.len = 0;
			else
				ent.pass.len = strlen(sec.epass);
		}
	}
	if (flags & FLAG_NOTES) {
		if (readnotes(sec.enote, sizeof(sec.enote)) == -1) {
			warn("read notes");
			goto fail;
		}
		if (sec.enote[0] != '\0') {
			ent.notes.data = (const unsigned char *)sec.enote;
			if (strcmp(sec.enote, "-") == 0)
				ent.notes.len = 0;
			else
				ent.notes.len = strlen(sec.enote);
		}
	}

	res = dbedit(&sec.db, ent);
	if (res == -1) {
		if (errno == EILSEQ)
			warnx("invalid field");
		else
			warn("edit entry");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}
	explicit_bzero(sec.eusr, sizeof(sec.eusr));
	explicit_bzero(sec.enote, sizeof(sec.enote));

	explicit_bzero(sec.epass, sizeof(sec.epass));

	if (savedb(dirfd, &sec.db, sec.key) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	explicit_bzero(sec.eusr, sizeof(sec.eusr));
	explicit_bzero(sec.epass, sizeof(sec.epass));
	explicit_bzero(sec.enote, sizeof(sec.enote));
	explicit_bzero(sec.key, sizeof(sec.key));
	explicit_bzero(sec.db.data, sec.db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
rmentry(int dirfd, char *name)
{
	int lockfd, res;
	char prompt[ENTRY_NAME_MAX_LEN + 32];

	if ((lockfd = dblock(dirfd)) == -1) {
		warn("lock database");
		return 1;
	}

	if (opendb(dirfd, &sec.db, sec.key, 0) == -1)
		goto fail;
	snprintf(prompt, sizeof(prompt), "Remove entry '%s'? [y/N] ", name);
	if (confirm(prompt) == 0) {
		warnx("entry removal declined");
		goto fail;
	}
	res = dbrm(&sec.db, name);
	if (res == -1) {
		warn("remove entry");
		goto fail;
	}
	if (res == 0) {
		warnx("entry not found");
		goto fail;
	}

	if (savedb(dirfd, &sec.db, sec.key) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	explicit_bzero(sec.key, sizeof(sec.key));
	explicit_bzero(sec.db.data, sec.db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static int
lsentries(int dirfd)
{
	struct field name;
	size_t off;
	int res;

	res = opendb(dirfd, &sec.db, sec.key, 0);
	explicit_bzero(sec.key, sizeof(sec.key));
	if (res == -1) {
		explicit_bzero(sec.db.data, sec.db.len);
		return 1;
	}

	off = 0;
	while ((res = dbnext(&sec.db, &off, &name)) == 1) {
		if (printf("%.*s\n", (int)name.len, name.data) < 0) {
			warn("write entry names");
			explicit_bzero(sec.db.data, sec.db.len);
			return 1;
		}
	}
	explicit_bzero(sec.db.data, sec.db.len);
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
passwd(int dirfd)
{
	int lockfd;

	if ((lockfd = dblock(dirfd)) == -1) {
		warn("lock database");
		return 1;
	}
	if (opendb(dirfd, &sec.db, sec.key, 0) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));

	arc4random_buf(sec.db.header + DB_SALT_OFFSET, DB_SALT_LEN);
	if (derivekey(sec.key, sec.db.header + DB_SALT_OFFSET, 1) == -1)
		goto fail;
	if (savedb(dirfd, &sec.db, sec.key) == -1)
		goto fail;
	explicit_bzero(sec.key, sizeof(sec.key));

	if (dbunlock(lockfd) == -1) {
		warn("unlock database");
		return 1;
	}
	return 0;

fail:
	explicit_bzero(sec.key, sizeof(sec.key));
	explicit_bzero(sec.db.data, sec.db.len);
	if (dbunlock(lockfd) == -1)
		warn("unlock database");
	return 1;
}

static _Noreturn void
usage(void)
{
	fprintf(stderr, "usage: pm add [-g] [name]\n"
	    "       pm get [-uptn] [name]\n"
	    "       pm edit [-guptn] [name]\n"
	    "       pm rm [name]\n"
	    "       pm {ls|passwd}\n");
	exit(1);
}

int
main(int argc, char *argv[])
{
	const char *cmd;
	int ch, dirfd, flags, res, rw;
	char name[ENTRY_NAME_MAX_LEN + 1];

	if (setvbuf(stdout, NULL, _IONBF, 0) != 0)
		errx(1, "failed to disable stdout buffering");
	if (setvbuf(stdin, NULL, _IONBF, 0) != 0)
		errx(1, "failed to disable stdin buffering");

	protectprocess();
	secprotect();
	sigsetup();

	if (sodium_init() < 0)
		errx(1, "failed to initialize libsodium");

	if (argc < 2)
		usage();
	argc--;
	argv++;
	cmd = argv[0];

	flags = 0;
	while ((ch = getopt(argc, argv, "gnptu")) != -1) {
		switch (ch) {
		case 'g':
			flags |= FLAG_GENERATE;
			break;
		case 'n':
			flags |= FLAG_NOTES;
			break;
		case 'p':
			flags |= FLAG_PASS;
			break;
		case 't':
			flags |= FLAG_TOTP;
			break;
		case 'u':
			flags |= FLAG_USR;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;

	rw = strcmp(cmd, "get") != 0 && strcmp(cmd, "ls") != 0;
	if ((dirfd = opendbdir(rw)) == -1)
		return 1;
	if (sandbox(rw) == -1) {
		warn("sandbox");
		close(dirfd);
		return 1;
	}

	if (strcmp(cmd, "add") == 0) {
		if (flags & ~FLAG_GENERATE)
			usage();
		entryname(name, sizeof(name), argc, argv);
		res = addentry(dirfd, name, flags);
	} else if (strcmp(cmd, "get") == 0) {
		if (flags & ~(FLAG_USR | FLAG_PASS | FLAG_TOTP | FLAG_NOTES))
			usage();
		if (flags == 0)
			flags = FLAG_ALL_FIELDS;
		entryname(name, sizeof(name), argc, argv);
		res = getentry(dirfd, name, flags);
	} else if (strcmp(cmd, "edit") == 0) {
		if (flags & ~(FLAG_USR | FLAG_PASS | FLAG_TOTP | FLAG_NOTES |
		    FLAG_GENERATE))
			usage();
		if (flags == 0)
			flags = FLAG_ALL_FIELDS;
		entryname(name, sizeof(name), argc, argv);
		res = editentry(dirfd, name, flags);
	} else if (strcmp(cmd, "rm") == 0) {
		if (flags != 0)
			usage();
		entryname(name, sizeof(name), argc, argv);
		res = rmentry(dirfd, name);
	} else if (strcmp(cmd, "ls") == 0) {
		if (flags != 0 || argc != 0)
			usage();
		res = lsentries(dirfd);
	} else if (strcmp(cmd, "passwd") == 0) {
		if (flags != 0 || argc != 0)
			usage();
		res = passwd(dirfd);
	} else
		usage();

	close(dirfd);
	return res;
}
