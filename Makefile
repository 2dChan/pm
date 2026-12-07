PROG=		pm
SRCS=		pm.c db.c io.c openbsd-compat/explicit_bzero.c
OBJS=		$(SRCS:.c=.o)

CC=		cc
CFLAGS=		-std=c17 -O2 -Wall -Wpointer-arith -Wuninitialized \
		-Wstrict-prototypes -Wmissing-prototypes -Wunused \
		-Wsign-compare -Wshadow -Werror=declaration-after-statement
CPPFLAGS+=	-I.
LDFLAGS=
LDLIBS=		-lsodium -lcrypto

PREFIX=		/usr/local
BINDIR=		$(PREFIX)/bin
MANDIR=		$(PREFIX)/man

all: $(PROG)

$(PROG): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

pm.o db.o: db.h io.h openbsd-compat/openbsd-compat.h
io.o: io.h
openbsd-compat/explicit_bzero.o: openbsd-compat/openbsd-compat.h

.c.o:
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

install: $(PROG)
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)/man1 \
	    $(DESTDIR)$(MANDIR)/man5
	install -m 755 $(PROG) $(DESTDIR)$(BINDIR)/$(PROG)
	install -m 644 pm.1 $(DESTDIR)$(MANDIR)/man1/pm.1
	install -m 644 pm.5 $(DESTDIR)$(MANDIR)/man5/pm.5

clean:
	rm -f $(PROG) $(OBJS)

.PHONY: all install clean
