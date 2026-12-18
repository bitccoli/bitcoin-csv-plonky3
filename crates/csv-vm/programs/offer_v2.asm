; Non-interactive offer v2: pays maker p0 at least p2 of asset p1 in
; out0 (p3 = 0) or out1 (p3 = 1). Two OFFER_V2 coins (p3 = 0 and p3 = 1)
; match atomically in one dual-contract transaction with zero custom code.
LDC r0, p3                  ; 0 -> out0, 1 -> out1 (SEL enforces boolean)
LDC r1, out0.owner
LDC r2, out1.owner
SEL r1, r2, r1, r0
LDC r2, p0
EQ  r1, r1, r2              ; pays maker
LDC r2, out0.asset
LDC r3, out1.asset
SEL r2, r3, r2, r0
LDC r3, p1
EQ  r2, r2, r3              ; right asset
MUL r1, r1, r2
LDC r2, out0.value
LDC r3, out1.value
SEL r2, r3, r2, r0
LDC r3, p2
LE  r2, r3, r2              ; paid >= min_amount
MUL r1, r1, r2
LDC r2, out0.contract
LDC r3, out1.contract
SEL r2, r3, r2, r0
ISZERO r2, r2               ; payout must be a plain coin (blocks contract-override theft)
MUL r1, r1, r2
ASSERT r1
