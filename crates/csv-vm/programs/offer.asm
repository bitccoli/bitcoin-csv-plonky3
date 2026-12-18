; Non-interactive offer (plans/02a §6.3).
; Anyone can take this coin if the same transaction pays the maker at least
; p2 of asset p1 in output 0.
; p0 maker tag, p1 wanted asset, p2 minimum amount
LDC r0, out0.owner
LDC r1, p0
EQ  r0, r0, r1
LDC r1, out0.asset
LDC r2, p1
EQ  r1, r1, r2
MUL r0, r0, r1
LDC r1, p2
LDC r2, out0.value
LE  r1, r1, r2      ; paid at least p2
MUL r0, r0, r1
LDC r1, out0.contract
ISZERO r1, r1       ; payout must be a plain coin (blocks contract-override theft)
MUL r0, r0, r1
ASSERT r0
