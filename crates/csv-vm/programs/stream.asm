; Linear streaming / vesting vault (v0.1).
; From start epoch p2 onward, recipient p0 may claim `self.value - out1.value`
; up to `p1 * (epoch - p2)`, returning the remainder in out1 with the same
; contract and params.
; p0 recipient, p1 rate per epoch, p2 start epoch
LDC r0, out0.owner
LDC r1, p0
EQ  r0, r0, r1
LDC r1, p2
LDC r2, epoch
LE  r3, r1, r2          ; start <= epoch
MUL r0, r0, r3
SUB r2, r2, r1          ; elapsed = epoch - start
LDC r1, p1
MUL r2, r2, r1          ; max_claim = rate * elapsed
LDC r1, self.value
LDC r3, out1.value
SUB r1, r1, r3          ; claimed = self.value - out1.value
LE  r1, r1, r2          ; claimed <= max_claim (also bounds claimed < 2^128)
MUL r0, r0, r1
ISZERO r3, r3           ; drained = (out1.value == 0)
LDC r1, out1.contract
LDC r2, self.contract
EQ  r1, r1, r2
LDC r2, out1.params_hash
LDC r4, self.params_hash
EQ  r2, r2, r4
MUL r1, r1, r2
OR  r1, r3, r1          ; drained || remainder_preserved
MUL r0, r0, r1
ASSERT r0
