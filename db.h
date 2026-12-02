#ifndef DB_H
#define DB_H

#include <stddef.h>
#include <sodium.h>

#define DB_MAGIC		"PMD"
#define DB_VERSION		1

#define DB_HEADER_LEN		44
#define DB_CIPHERTEXT_MAX_LEN	(16U * 1024 * 1024)
#define DB_TAG_LEN		crypto_aead_xchacha20poly1305_ietf_ABYTES

#define DB_VERSION_OFFSET	3
#define DB_SALT_OFFSET		4
#define DB_NONCE_OFFSET		20

struct db {
	unsigned char	header[DB_HEADER_LEN];
	unsigned char	data[DB_CIPHERTEXT_MAX_LEN + DB_TAG_LEN];
	size_t		len;
};

int	dblock(void);
int	dbunlock(int);
int	dbdecrypt(struct db *, const unsigned char *);
int	dbencrypt(struct db *, const unsigned char *);
void	dbinit(struct db *);
int	dbread(struct db *);

#endif
