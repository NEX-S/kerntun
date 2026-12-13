// SPDX-License-Identifier: GPL-2.0
#include <linux/scatterlist.h>
#include <linux/unaligned.h>

#include "kerntun.h"

int kt_key_init(struct kt_key *k, const struct kt_dir_keys *d)
{
	int err;

	k->aead = crypto_alloc_sync_aead("gcm(aes)", 0, 0);
	if (IS_ERR(k->aead))
		return PTR_ERR(k->aead);
	err = crypto_sync_aead_setkey(k->aead, d->key, sizeof(d->key));
	if (err)
		return err;
	err = crypto_sync_aead_setauthsize(k->aead, KT_TAG);
	if (err)
		return err;
	memcpy(k->iv, d->iv, sizeof(k->iv));
	k->cid = get_unaligned((const u32 *)d->cid);
	return aes_prepareenckey(&k->hp, d->hp, sizeof(d->hp));
}

/* The linear skb holds the authenticated header, payload and tag space.
 * Only decryption counts the tag as input. Requests may run in softirq.
 */
static int kt_crypt(const struct kt_key *k, u64 seq, struct sk_buff *skb,
		    unsigned int hdr_len, bool encrypt)
{
	SYNC_AEAD_REQUEST_ON_STACK(req, k->aead);
	struct scatterlist sg;
	u8 iv[sizeof(k->iv)];
	unsigned int len = skb->len - hdr_len;

	memcpy(iv, k->iv, sizeof(iv));
	put_unaligned_be64(get_unaligned_be64(iv + 4) ^ seq, iv + 4);
	sg_init_one(&sg, skb->data, skb->len);
	aead_request_set_callback(req, 0, NULL, NULL);
	aead_request_set_ad(req, hdr_len);
	aead_request_set_crypt(req, &sg, &sg, encrypt ? len - KT_TAG : len, iv);
	return encrypt ? crypto_aead_encrypt(req) : crypto_aead_decrypt(req);
}

int kt_seal(const struct kt_session *s, u64 seq, struct sk_buff *skb, unsigned int hdr_len)
{
	return kt_crypt(&s->tx, seq, skb, hdr_len, true);
}

int kt_open(const struct kt_session *s, u64 seq, struct sk_buff *skb, unsigned int hdr_len)
{
	return kt_crypt(&s->rx, seq, skb, hdr_len, false);
}
