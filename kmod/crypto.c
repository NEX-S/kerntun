// SPDX-License-Identifier: GPL-2.0
#include <crypto/aes.h>
#include <linux/unaligned.h>

#include "kerntun.h"

int kt_key_init(struct kt_key *k, const struct kt_dir_keys *d)
{
	int err = aes_gcm_preparekey(&k->aead, d->key, sizeof(d->key), KT_TAG);

	if (err)
		return err;
	memcpy(k->iv, d->iv, sizeof(k->iv));
	k->cid = get_unaligned((const u32 *)d->cid);
	return aes_prepareenckey(&k->hp, d->hp, sizeof(d->hp));
}

static void nonce(const struct kt_key *k, u64 seq, u8 n[12])
{
	memcpy(n, k->iv, 12);
	put_unaligned_be64(get_unaligned_be64(n + 4) ^ seq, n + 4);
}

/* Encrypts data[0..len) in place and writes the tag at data[len]. */
void kt_seal(const struct kt_key *k, u64 seq, u8 *data, size_t len, const u8 *aad, size_t aad_len)
{
	u8 n[12];

	nonce(k, seq, n);
	aes_gcm_encrypt(data, data, len, data + len, aad, aad_len, n, &k->aead);
}

/* Decrypts data[0..len) in place, the tag follows at data[len]. */
int kt_open(const struct kt_key *k, u64 seq, u8 *data, size_t len, const u8 *aad, size_t aad_len)
{
	u8 n[12];

	nonce(k, seq, n);
	return aes_gcm_decrypt(data, data, len, data + len, aad, aad_len, n, &k->aead);
}
