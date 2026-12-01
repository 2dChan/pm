#include <err.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

#define NAME_MAX_LEN 255

static void	 getname(char *);
static int	 normalizename(char *);

static void
getname(char *buf)
{
	size_t len;
	int ch;

	fprintf(stderr, "Name: ");
	len = 0;
	while ((ch = fgetc(stdin)) != EOF && ch != '\n') {
		if (ch == '\0' || len >= NAME_MAX_LEN)
			errx(1, "invalid entry name");
		buf[len++] = ch;
	}
	if (ferror(stdin) || (ch == EOF && len == 0))
		errx(1, "failed to read entry name");
	buf[len] = '\0';
}

static int
normalizename(char *name)
{
	unsigned char *p;

	if (*name == '\0' || strlen(name) > NAME_MAX_LEN)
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

int
main(int argc, char *argv[])
{
	const char *cmd;
	char buf[NAME_MAX_LEN + 1];
	char *name;

	if (sodium_init() < 0)
		errx(1, "failed to initialize libsodium");

	if (argc < 2)
		goto usage;

	cmd = argv[1];
	if (strcmp(cmd, "add") == 0) {
		if (argc > 3)
			goto usage;
		if (argc == 3)
			name = argv[2];
		else {
			getname(buf);
			name = buf;
		}
		if (!normalizename(name))
			errx(1, "invalid entry name");
		errx(1, "add not implemented");
	}
	if (strcmp(cmd, "get") == 0) {
		if (argc > 3)
			goto usage;
		if (argc == 3)
			name = argv[2];
		else {
			getname(buf);
			name = buf;
		}
		if (!normalizename(name))
			errx(1, "invalid entry name");
		errx(1, "get not implemented");
	}
	if (strcmp(cmd, "edit") == 0) {
		if (argc > 3)
			goto usage;
		if (argc == 3)
			name = argv[2];
		else {
			getname(buf);
			name = buf;
		}
		if (!normalizename(name))
			errx(1, "invalid entry name");
		errx(1, "edit not implemented");
	}
	if (strcmp(cmd, "rm") == 0) {
		if (argc > 3)
			goto usage;
		if (argc == 3)
			name = argv[2];
		else {
			getname(buf);
			name = buf;
		}
		if (!normalizename(name))
			errx(1, "invalid entry name");
		errx(1, "rm not implemented");
	}
	if (strcmp(cmd, "ls") == 0) {
		if (argc != 2)
			goto usage;
		errx(1, "ls not implemented");
	}
	if (strcmp(cmd, "passwd") == 0) {
		if (argc != 2)
			goto usage;
		errx(1, "passwd not implemented");
	}

usage:
	fprintf(stderr, "usage: pm {add|get|edit|rm} [name]\n"
	    "       pm {ls|passwd}\n");
	return 1;
}
