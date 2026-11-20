// SPDX-License-Identifier: GPL-2.0
#include <net/tcp.h>

#include "kerntun.h"

/* Fixed-rate congestion control: pace at SO_MAX_PACING_RATE, never back off on loss. */

static void kt_cc_init(struct sock *sk)
{
	tcp_sk(sk)->snd_ssthresh = TCP_INFINITE_SSTHRESH;
	cmpxchg(&sk->sk_pacing_status, SK_PACING_NONE, SK_PACING_NEEDED);
}

static void kt_cc_control(struct sock *sk, u32 ack, int flag, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u64 rate = READ_ONCE(sk->sk_max_pacing_rate);
	u64 cwnd = div64_u64(2 * rate * (tp->srtt_us >> 3), USEC_PER_SEC * tp->mss_cache);

	tcp_snd_cwnd_set(tp, clamp_t(u64, cwnd, 4, tp->snd_cwnd_clamp));
	WRITE_ONCE(sk->sk_pacing_rate, rate);
}

static u32 kt_cc_cwnd(struct sock *sk)
{
	return tcp_snd_cwnd(tcp_sk(sk));
}

struct tcp_congestion_ops kt_cc_ops = {
	.name = "kerntun",
	.owner = THIS_MODULE,
	.init = kt_cc_init,
	.cong_control = kt_cc_control,
	.ssthresh = kt_cc_cwnd,
	.undo_cwnd = kt_cc_cwnd,
};
