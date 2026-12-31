package main

// Send pacing for lossy/bufferbloat-prone links (mobile modems, CGNAT
// uplinks). The overlay cannot measure the radio link directly, so it uses
// the one clean congestion signal available: PING/PONG RTT. Keepalives are
// written directly to the socket and bypass the send queue, so their RTT
// measures the real path, not our own pacing.
//
// Design (see the pace* constants in main.go):
//   - linkHealth (5 s tick) keeps a min-filter RTT baseline per peer and
//     flags a tick congested when any live peer's RTT rises well above its
//     baseline (a queue building up) or probe loss is severe.
//   - Pacing engages only after paceEngageTicks consecutive congested ticks,
//     so a single jittery sample on a stable link (cable) can never engage
//     it. A stable link pays nothing beyond one atomic load per send batch.
//   - While engaged the rate follows AIMD: halve on a congested tick, grow by
//     paceIncreaseFactor on a clean tick but never above the application's
//     push rate, converging on the sustainable rate. The initial rate is the
//     EWMA of that push rate, measured continuously at enqueue time so it is
//     fresh even right after a pacing episode, floored at paceMinRateBytesPS.
//   - The sender enforces the rate with a token bucket; the 16 MiB socket
//     buffer stays untouched, so bursts that fit the bucket pass instantly.
//
// Control traffic never passes through the paced queue, so keepalive timing
// and RTT measurement are not distorted by pacing.

import (
	"context"
	"math"
	"time"
)

// pacingEnabled gates the whole send-pacing feature. It ships off: field
// runs showed the RTT-based engagement throttling healthy WiFi links, where
// RTT inflation under ordinary load is normal buffering/scheduling rather
// than congestion, and an overlay rate limit then fights the inner TCP/QUIC
// congestion control instead of helping it. The mechanism (demand tracking,
// token bucket, AIMD) stays behind the switch for future retuning on links
// where bufferbloat is proven to hurt.
var pacingEnabled = false

// pacingCongested reports whether one peer's link-quality samples show a
// queue building up. rttMS is the EWMA-smoothed probe RTT, rttBaseMS the
// min-filter baseline of clean-path RTT; the offset keeps sub-25 ms jitter on
// fast links from ever engaging pacing.
func pacingCongested(p *peer) bool {
	if p == nil || !p.up || p.rttMS <= 0 || p.rttBaseMS <= 0 {
		return false
	}
	if p.rttMS > p.rttBaseMS*paceEngageRTTFactor+paceEngageRTTOffsetMS {
		return true
	}
	return p.lossEMA > paceEngageLossEMA
}

// updatePaceState folds one linkHealth tick's congestion verdict into the
// global pacing state. congested is the OR over all live peers.
func (n *node) updatePaceState(congested bool) {
	if !pacingEnabled {
		return
	}
	if congested {
		n.paceCleanStreak.Store(0)
		if n.paced.Load() {
			// Still congested while pacing: cut hard, the queue is growing.
			rate := math.Float64frombits(n.paceRateBits.Load()) * paceDecreaseFactor
			if rate < paceMinRateBytesPS {
				rate = paceMinRateBytesPS
			}
			n.paceRateBits.Store(math.Float64bits(rate))
		}
		if streak := n.paceEngageStreak.Add(1); streak >= paceEngageTicks && !n.paced.Swap(true) {
			rate := math.Float64frombits(n.paceDemandBits.Load())
			if rate < paceMinRateBytesPS {
				rate = paceMinRateBytesPS
			}
			n.paceRateBits.Store(math.Float64bits(rate))
			n.logf("send pacing engaged: RTT inflation, start rate %.0f B/s", rate)
		}
		return
	}
	n.paceEngageStreak.Store(0)
	clean := n.paceCleanStreak.Add(1)
	if !n.paced.Load() {
		return
	}
	if clean < paceDisengageTicks {
		// Engaged and clean: probe upward toward the sustainable rate, but
		// never above the rate the application is actually pushing — pacing
		// above demand throttles nothing and only prolongs the episode.
		rate := math.Float64frombits(n.paceRateBits.Load()) * paceIncreaseFactor
		if demand := math.Float64frombits(n.paceDemandBits.Load()); demand > 0 && rate > demand {
			rate = demand
		}
		n.paceRateBits.Store(math.Float64bits(rate))
		return
	}
	// Clean for long enough: release pacing and resume measuring demand.
	n.paced.Store(false)
	n.paceCleanStreak.Store(0)
	n.logf("send pacing released")
}

// updatePaceDemand folds the bytes enqueued since the last window into the
// demand EWMA that seeds the pacing rate and caps its recovery. Windows with
// no enqueued traffic leave the EWMA untouched: idleness carries no capacity
// information, and decaying demand toward zero would make the next episode
// start far below the application's actual push rate.
func (n *node) updatePaceDemand(window time.Duration) {
	if !pacingEnabled {
		return
	}
	instant := float64(n.paceEnqBytes.Swap(0)) / window.Seconds()
	if instant <= 0 {
		return
	}
	prev := math.Float64frombits(n.paceDemandBits.Load())
	if prev <= 0 {
		prev = instant
	}
	n.paceDemandBits.Store(math.Float64bits(prev*paceDemandSmooth + instant*(1-paceDemandSmooth)))
}

// paceBucket is the sender-side token bucket. Tokens accrue at the current
// paced rate and cap at one paceBurstMS window, so small frames pass without
// delay while a backlog is spread over time instead of being dumped into the
// modem's buffer.
type paceBucket struct {
	tokens  float64
	last    time.Time
	rate    float64
	engaged bool
}

// wait blocks until `needBytes` tokens are available or ctx is done. It
// reports false only on ctx cancellation; the caller then owns the frames.
func (b *paceBucket) wait(ctx context.Context, needBytes int) bool {
	for {
		rate := b.rate
		if rate <= 0 {
			return true
		}
		now := time.Now()
		if b.last.IsZero() {
			b.last = now
		}
		elapsed := now.Sub(b.last).Seconds()
		b.last = now
		// Idle tokens cap at one burst window so short frames pass smoothly.
		// A batch larger than the burst must still be payable: raise the cap
		// to the requested size, or the deficit could never be repaid and the
		// sender would sleep forever on a large batch over a slow link.
		capTokens := rate * paceBurstMS.Seconds()
		if need := float64(needBytes); need > capTokens {
			capTokens = need
		}
		b.tokens = math.Min(b.tokens+elapsed*rate, capTokens)
		if b.tokens >= float64(needBytes) {
			b.tokens -= float64(needBytes)
			return true
		}
		deficit := float64(needBytes) - b.tokens
		wait := time.Duration(deficit/rate*float64(time.Second)) + time.Millisecond
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false
		}
	}
}
