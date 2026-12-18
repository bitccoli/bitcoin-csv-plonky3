; Partial-fill limit order (v0.1, hardened for R1).
; Anyone can fill `fill = self.value - out1.value` (with out1.value <= self.value),
; paying maker in a plain coin (`out0.contract == 0`) at rate `fill * p2 <= out0.value * p3`.
; If out1.value > 0, the remainder must keep this exact offer contract, asset,
; maker address (`out1.owner`), and params (blocks remainder-hostage attack).
; p0 = H3(maker_addr, wanted_asset, 0)
; p1 = H3(PARTIAL_OFFER.contract_id(), offered_asset, maker_addr)
; p2 = price numerator, p3 = price denominator (both u64 at maker setup).
; Fits in 32 slots, 2 LE lanes, 2 H lanes (2 H3).
LDC r0, out0.owner
LDC r1, out0.asset
LDC r2, out0.contract
H3  r0, r0, r1, r2          ; H3(out0.owner, out0.asset, out0.contract)
LDC r1, p0                  ; == H3(maker_addr, wanted_asset, 0) (forces plain payout)
EQ  r0, r0, r1
LDC r1, out1.value
LDC r2, self.value
LE  r3, r1, r2              ; out1.value <= self.value (no underflow)
MUL r0, r0, r3
SUB r2, r2, r1              ; fill = self.value - out1.value
LDC r3, p2
MUL r2, r2, r3              ; fill * p2
LDC r3, out0.value
LDC r4, p3
MUL r3, r3, r4              ; out0.value * p3
LE  r2, r2, r3              ; fill * p2 <= out0.value * p3
MUL r0, r0, r2
ISZERO r1, r1               ; full_fill = (out1.value == 0)
LDC r2, out1.contract
LDC r3, out1.asset
LDC r4, out1.owner
H3  r2, r2, r3, r4          ; H3(out1.contract, out1.asset, out1.owner)
LDC r3, p1                  ; == H3(PARTIAL_OFFER.contract_id(), offered_asset, maker_addr)
EQ  r2, r2, r3
LDC r3, out1.params_hash
LDC r4, self.params_hash
EQ  r3, r3, r4
MUL r2, r2, r3              ; change keeps contract, asset, owner_addr, AND params
OR  r2, r1, r2              ; full_fill || change_preserved
MUL r0, r0, r2
ASSERT r0
