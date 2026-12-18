; Streaming payment / salary drip v2 (R1-hardened: blocks over-claim,
; diversion, continuation-address hostage, and third-party watermark griefing).
; Watermark `self.state` tracks the last claimed epoch (initialized to start_epoch).
; Because `self.owner = recipient_addr = H(TAG_ADDR, [recipient_pk, recipient_nkc])`
; is bound by `SpendableBind` + `TxAuth`, only the holder of `recipient_nk` can
; open/spend this stream, and `out1.owner` is pinned to `recipient_addr`.
; p0 = H3(recipient_addr, stream_asset, STREAM_V2.contract_id())
; p1 = rate_per_epoch
; Fits in 29 slots, 2 LE lanes, 1 H lane (H3), 0 LDI lanes.
LDC r0, self.state
LDC r1, epoch
LE  r2, r0, r1              ; self.state <= epoch (prevents SUB wrap)
SUB r0, r1, r0              ; elapsed = epoch - self.state
LDC r3, p1
MUL r0, r0, r3              ; max_claim = rate * elapsed
LDC r3, out0.value          ; claimed
LE  r4, r3, r0              ; claimed <= max_claim
MUL r2, r2, r4
LDC r4, out1.value
ADD r4, r3, r4              ; out0.value + out1.value
LDC r5, self.value
EQ  r4, r4, r5              ; out0.value + out1.value == self.value (blocks diversion)
MUL r2, r2, r4
LDC r4, out1.state
EQ  r4, r4, r1              ; out1.state == epoch (advances watermark; blocks re-claiming)
MUL r2, r2, r4
LDC r4, out1.owner
LDC r5, out1.asset
LDC r6, out1.contract
H3  r4, r4, r5, r6          ; H3(out1.owner, out1.asset, out1.contract)
LDC r5, p0                  ; == H3(recipient_addr, stream_asset, STREAM_V2.contract_id())
EQ  r4, r4, r5
MUL r2, r2, r4
LDC r4, out1.params_hash
LDC r5, self.params_hash
EQ  r4, r4, r5              ; out1 keeps exact params_hash
MUL r2, r2, r4
ASSERT r2
