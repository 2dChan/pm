#ifndef DB_H
#define DB_H

#include <stddef.h>
#include <sodium.h>

#define ENTRY_NAME_MAX_LEN	255
#define ENTRY_USERNAME_MAX_LEN	1024
#define ENTRY_PASSWORD_MAX_LEN	1024
#define ENTRY_TOTP_MAX_LEN	128
#define ENTRY_NOTES_MAX_LEN	(16U * 1024)

struct field {
	const unsigned char *data;
	size_t len;
};

struct entry {
	struct field name;
	struct field username;
	struct field password;
	struct field totp;
	struct field notes;
};

#define DB_MAGIC		"PMD"
#define DB_VERSION		1

#define DB_KDF_ALG		crypto_pwhash_ALG_ARGON2ID13
#define DB_SALT_LEN		crypto_pwhash_SALTBYTES
#define DB_KEY_LEN		crypto_aead_xchacha20poly1305_ietf_KEYBYTES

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
int	dbdecrypt(struct db *, const unsigned char [DB_KEY_LEN]);
int	dbencrypt(struct db *, const unsigned char [DB_KEY_LEN]);
void	dbinit(struct db *);
int	dbread(struct db *);
int	dbwrite(const struct db *);
int	dbadd(struct db *, struct entry);
int	dbget(const struct db *, const char *, struct entry *);
int	dbedit(struct db *, struct entry);
int	dbrm(struct db *, const char *);
int	dbnext(const struct db *, size_t *, struct field *);
int	dbfind(const struct db *, const char *);

#endif
