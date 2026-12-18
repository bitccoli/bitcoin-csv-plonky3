; HTLC as a covenant (plans/02a §6.1).
; Anyone holding the preimage can claim, but the output must pay the claim
; owner the full value. After expiry, only the refund owner can be paid.
; p0 hashlock = H2(preimage, 0), p1 expiry epoch, p2 claim owner, p3 refund owner
; wit0 path (1 claim, 0 refund), wit1 preimage
LDW r0, 0           ; path
LDW r1, 1           ; preimage
H2  r1, r1, r7
LDC r2, p0
EQ  r1, r1, r2      ; preimage ok
LDC r2, p1
LDC r3, epoch
LE  r2, r2, r3      ; expired: expiry <= epoch
SEL r1, r1, r2, r0  ; condition for the chosen path
LDC r2, p2
LDC r3, p3
SEL r2, r2, r3, r0  ; who must be paid
LDC r3, out0.owner
EQ  r2, r2, r3      ; paid to the right party
MUL r1, r1, r2
LDC r2, out0.value
LDC r3, self.value
EQ  r2, r2, r3      ; full value
MUL r1, r1, r2
LDC r2, out0.asset
LDC r3, self.asset
EQ  r2, r2, r3      ; same asset (blocks 2-input dust swap)
MUL r1, r1, r2
LDC r2, out0.contract
ISZERO r2, r2       ; payout must be a plain coin (blocks contract-override theft)
MUL r1, r1, r2
ASSERT r1
