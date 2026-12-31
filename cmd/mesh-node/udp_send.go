package main

import (
	"context"
	"io"
	"math"
	"net"
	"time"
)

type udpBatchWriter interface {
	write([]outboundDatagram) (int, error)
}

// writeUDPBatch retries a successful short batch write (sendmmsg can send
// fewer datagrams than requested). Do not retry errors or zero progress:
// either could otherwise pin the single sender in an unbounded loop.
func writeUDPBatch(writer udpBatchWriter, batch []outboundDatagram) (int, error) {
	total := 0
	for total < len(batch) {
		sent, err := writer.write(batch[total:])
		if sent < 0 || sent > len(batch)-total {
			return total, io.ErrShortWrite
		}
		total += sent
		if err != nil {
			return total, err
		}
		if sent == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

// enqueueUDP takes ownership of frame.data, returning it to the pool on
// failure. Only locally originated traffic waits: blocking a relay worker here
// would couple receive-side progress to outgoing congestion.
func (n *node) enqueueUDP(frame outboundDatagram, wait bool) bool {
	// Demand accounting: bytes the application pushes toward the send queue,
	// counted whether pacing is active or not and whether the queue accepts
	// the frame, so the pacing start rate reflects real push demand even when
	// the queue is saturated. Control packets never come through here.
	if pacingEnabled {
		n.paceEnqBytes.Add(uint64(len(frame.data)))
	}
	if wait {
		select {
		case <-n.udpSendDone:
			if !frame.retained {
				n.returnFrame(frame.data)
			}
			return false
		default:
		}
		select {
		case n.udpSendQueue <- frame:
			return true
		case <-n.udpSendDone:
			if !frame.retained {
				n.returnFrame(frame.data)
			}
			return false
		}
	}
	select {
	case n.udpSendQueue <- frame:
		return true
	default:
		if !frame.retained {
			n.returnFrame(frame.data)
		}
		n.stats.queueDrops.Add(1)
		n.stats.txQueueDrops.Add(1)
		return false
	}
}

func (n *node) startUDPSender(ctx context.Context) {
	n.udpSendDone = ctx.Done()
	n.udpSendQueue = make(chan outboundDatagram, udpSendQueueSize)
	go func() {
		writers := make(map[*net.UDPConn]udpBatchWriter)
		batch := make([]outboundDatagram, 0, udpSendBatchSize)
		grouped := make(map[*net.UDPConn][]outboundDatagram)
		connOrder := make([]*net.UDPConn, 0, udpSendBatchSize)
		var bucket paceBucket
		var demandStart = time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case first, ok := <-n.udpSendQueue:
				if !ok {
					return
				}
				batch = append(batch[:0], first)
			}
			for len(batch) < cap(batch) {
				select {
				case frame, ok := <-n.udpSendQueue:
					if !ok {
						return
					}
					batch = append(batch, frame)
				default:
					goto send
				}
			}
		send:
			// Send pacing (mobile bufferbloat mitigation). Engaged only on a
			// confirmed congestion signal; a stable link takes one atomic load
			// per batch here and nothing else. Control keepalives bypass this
			// queue entirely, so pacing never distorts RTT measurement.
			totalBytes := 0
			for i := range batch {
				totalBytes += len(batch[i].data)
			}
			if n.paced.Load() {
				rate := math.Float64frombits(n.paceRateBits.Load())
				if rate <= 0 {
					rate = paceMinRateBytesPS
				}
				if !bucket.engaged {
					bucket.engaged = true
					bucket.tokens = rate * paceBurstMS.Seconds()
					bucket.last = time.Now()
				}
				bucket.rate = rate
				if !bucket.wait(ctx, totalBytes) {
					for i := range batch {
						if !batch[i].retained {
							n.returnFrame(batch[i].data)
						}
					}
					return
				}
			} else {
				bucket.engaged = false
			}
			// Demand tracking runs in both states off the enqueue counter: the
			// application's push rate must stay fresh while pacing is active,
			// or the next episode starts from a stale rate far below what the
			// application is actually sending.
			if elapsed := time.Since(demandStart); elapsed >= paceDemandWindow {
				// A window spanning a long idle gap would divide bytes by idle
				// time and crash the EWMA toward zero; discard it and start a
				// fresh window instead.
				if elapsed <= 3*paceDemandWindow {
					n.updatePaceDemand(elapsed)
				}
				demandStart = time.Now()
			}
			connOrder = connOrder[:0]
			for i := range batch {
				conn := batch[i].conn
				if _, exists := grouped[conn]; !exists {
					connOrder = append(connOrder, conn)
				}
				grouped[conn] = append(grouped[conn], batch[i])
			}
			for _, conn := range connOrder {
				frames := grouped[conn]
				writer := writers[conn]
				if writer == nil {
					writer = newUDPBatchWriter(conn)
					writers[conn] = writer
				}
				sent, err := writeUDPBatch(writer, frames)
				for i := 0; i < sent; i++ {
					n.stats.sentPackets.Add(1)
					n.stats.sentBytes.Add(uint64(len(frames[i].data)))
				}
				if err != nil {
					n.debugf("UDP batch send failed after %d/%d packets: %v", sent, len(frames), err)
				}
				delete(grouped, conn)
			}
			for i := range batch {
				if !batch[i].retained {
					n.returnFrame(batch[i].data)
				}
			}
		}
	}()
}
